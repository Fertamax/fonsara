// Attestation refresh API, jenis dua memasok jenis satu.
// Seller attestor mengirim bundle bertanda tangan, backend memvalidasi
// tanda tangan, kesegaran 3600 detik, deviasi oracle 200 bps, coverage
// cadangan, credential, revocation, dan provenance binding, lalu
// menyimpan bundle yang diterima sebagai latest per asset. Bundle
// ditolak tetap dicatat di indexer dengan alasannya, tidak menjadi
// latest, dan borrow tidak bisa memakai bundle yang ditolak itu.
// Backend tidak memegang private key attestor dan tidak menandatangani
// attestation sendiri. Keputusan borrow otoritatif tetap
// evaluateBorrow di combination-loop, validasi di sini adalah gerbang
// penerimaan refresh dengan parameter yang sama.

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import {
  COMBINATION_POLICY, attestationHash, attestationMessage, credentialMessage,
  oracleMessage, provenanceHash, provenanceMessage, revocationMessage,
} from "../../src/combination-loop.mjs";
import { bundleToJson } from "./serialize.mjs";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const COLLECTION = "attestations";
const LATEST_COLLECTION = "attestation_latest";

function isHex(value, bytes) {
  return typeof value === "string" && value.length === bytes * 2 && /^[0-9a-f]+$/i.test(value);
}

function verifySignature(publicKeyHex, message, signatureHex) {
  if (!isHex(publicKeyHex, 32) || !isHex(signatureHex, 64)) return false;
  try {
    const key = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex, "hex")]),
      format: "der", type: "spki",
    });
    return cryptoVerify(null, message, key, Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

export class AttestationService {
  constructor(store, indexer, registry, config, { nowSecs = () => Math.floor(Date.now() / 1000) } = {}) {
    this.store = store;
    this.indexer = indexer;
    this.registry = registry;
    this.config = config;
    this.nowSecs = nowSecs;
  }

  validate(bundle, now) {
    const P = COMBINATION_POLICY;
    const reasons = [];
    const checks = [];
    const add = (name, ok, failReason) => {
      checks.push({ name, ok: Boolean(ok), reason: ok ? "ok" : failReason });
      if (!ok) reasons.push(failReason);
    };
    const { credentials: creds, revocation, provenance: prov, attestation: att, oracle } = bundle;
    const revoked = new Set(revocation.revokedIds ?? []);

    add("asset_matches_config", att.assetContract === this.config.assetContract, "attestation_asset_mismatch");
    add("revocation_snapshot_signature",
      verifySignature(this.config.trustRootPublicKeyHex, revocationMessage(revocation), revocation.signatureHex),
      "revocation_signature_invalid");
    const revAge = now - revocation.issuedAt;
    add("revocation_snapshot_fresh", revAge >= -P.futureSkewSecs && revAge <= P.maxRevocationAgeSecs, "revocation_snapshot_stale");

    for (const [role, cred, expectedRole, expectedSubject] of [
      ["issuer", creds.issuer, "issuer", att.issuerId],
      ["attestor", creds.attestor, "attestor", att.attestorId],
      ["oracleSigner", creds.oracleSigner, "oracle_signer", oracle.oracleSignerId],
      ["bridgeOperator", creds.bridgeOperator, "bridge_operator", prov.bridgeOperatorId],
    ]) {
      const sigOk = verifySignature(this.config.trustRootPublicKeyHex, credentialMessage(cred), cred.signatureHex);
      add(`credential_${role}`,
        sigOk && cred.role === expectedRole && cred.subject === expectedSubject
          && cred.scopeAsset === this.config.assetContract
          && cred.expiresAt > now && !revoked.has(cred.id),
        !sigOk ? "credential_signature_invalid"
          : cred.expiresAt <= now ? "credential_expired"
          : revoked.has(cred.id) ? "credential_revoked" : "credential_mismatch");
    }

    const registryCheck = this.registry.checkAttestor(att.attestorId, creds.attestor.subjectPublicKeyHex);
    add("attestor_registry_active", registryCheck.ok, registryCheck.reason ?? "attestor_not_registered");

    const originAllowed = this.config.allowedOrigins.some((o) =>
      o.originChain === prov.originChain && o.bridgeId === prov.bridgeId && o.originAsset === prov.originAsset);
    add("provenance_origin_bridge_allowlisted", originAllowed, "provenance_origin_or_bridge_not_allowlisted");
    add("provenance_bound_in_attestation", att.provenanceHash === provenanceHash(prov), "provenance_not_bound_in_attestation");
    add("provenance_signature",
      verifySignature(creds.bridgeOperator.subjectPublicKeyHex, provenanceMessage(prov), prov.signatureHex),
      "provenance_signature_invalid");
    add("provenance_amount_covers_supply", prov.bridgedAmountBaseUnits >= att.supplyBaseUnits, "provenance_amount_below_supply");

    add("attestation_signature",
      verifySignature(creds.attestor.subjectPublicKeyHex, attestationMessage(att), att.signatureHex),
      "attestation_signature_invalid");
    const attAge = now - att.issuedAt;
    add("attestation_fresh", attAge >= -P.futureSkewSecs && attAge <= P.maxAttestationAgeSecs,
      attAge < -P.futureSkewSecs ? "attestation_from_future" : "attestation_stale");
    const requiredReserves = att.supplyBaseUnits > 0n && att.navScaled > 0n
      ? (att.supplyBaseUnits * att.navScaled) / P.scale : 0n;
    add("reserves_cover_supply_at_nav",
      att.navScaled > 0n && att.supplyBaseUnits > 0n && att.reservesScaled >= requiredReserves,
      "under_reserved");

    add("oracle_signer_distinct_from_attestor",
      oracle.oracleSignerId !== att.attestorId
        && creds.oracleSigner.subjectPublicKeyHex !== creds.attestor.subjectPublicKeyHex,
      "oracle_signer_not_distinct");
    add("oracle_bound_to_attestation", oracle.attestationHash === attestationHash(att), "oracle_not_bound_to_attestation");
    add("oracle_signature",
      verifySignature(creds.oracleSigner.subjectPublicKeyHex, oracleMessage(oracle), oracle.signatureHex),
      "oracle_signature_invalid");
    const oracleAge = now - oracle.issuedAt;
    add("oracle_fresh", oracleAge >= -P.futureSkewSecs && oracleAge <= P.maxOracleAgeSecs, "oracle_stale");
    const deviationBps = att.navScaled > 0n
      ? Number(((oracle.priceScaled > att.navScaled ? oracle.priceScaled - att.navScaled : att.navScaled - oracle.priceScaled) * 10000n) / att.navScaled)
      : Number.MAX_SAFE_INTEGER;
    add("oracle_deviation_within_200bps", deviationBps <= P.maxDeviationBps, "oracle_deviation");

    return { ok: reasons.length === 0, reasons, checks, attestationAgeSecs: attAge, deviationBps };
  }

  // Refresh diterima hanya bila semua cek lolos. Hash yang sama yang
  // dikirim ulang adalah replay idempoten, bukan bundle baru, dan
  // tetap dicatat sebagai duplicate.
  refresh(bundle, { sellerId = null, actor = null, requestId = null } = {}) {
    const now = this.nowSecs();
    const hash = attestationHash(bundle.attestation);
    const existing = this.store.get(COLLECTION, hash);
    if (existing) {
      this.indexer.record({
        type: "attestation_refresh", outcome: "duplicate", actor, requestId,
        subject: hash, detail: { assetContract: bundle.attestation.assetContract, sellerId },
      });
      return { accepted: true, duplicate: true, record: existing };
    }
    const validation = this.validate(bundle, now);
    if (!validation.ok) {
      this.indexer.record({
        type: "attestation_refresh", outcome: "rejected", actor, requestId,
        subject: hash,
        detail: {
          assetContract: bundle.attestation.assetContract ?? null,
          attestorId: bundle.attestation.attestorId ?? null,
          sellerId, reasons: validation.reasons,
        },
      });
      return { accepted: false, duplicate: false, attestationHash: hash, reasons: validation.reasons, checks: validation.checks };
    }
    const record = {
      attestationHash: hash,
      assetContract: bundle.attestation.assetContract,
      attestorId: bundle.attestation.attestorId,
      sellerId,
      issuedAt: bundle.attestation.issuedAt,
      expiresAt: bundle.attestation.issuedAt + COMBINATION_POLICY.maxAttestationAgeSecs,
      receivedAt: now,
      bundle: bundleToJson(bundle),
    };
    this.store.put(COLLECTION, hash, record);
    const latest = this.store.get(LATEST_COLLECTION, record.assetContract);
    if (!latest || record.issuedAt >= latest.issuedAt) {
      this.store.put(LATEST_COLLECTION, record.assetContract, {
        attestationHash: hash, issuedAt: record.issuedAt, expiresAt: record.expiresAt,
      });
    }
    this.indexer.record({
      type: "attestation_refresh", outcome: "accepted", actor, requestId,
      subject: hash,
      detail: { assetContract: record.assetContract, attestorId: record.attestorId, sellerId, expiresAt: record.expiresAt },
    });
    return { accepted: true, duplicate: false, record };
  }

  getByHash(hash) {
    return this.store.get(COLLECTION, hash);
  }

  latest(assetContract) {
    const pointer = this.store.get(LATEST_COLLECTION, assetContract);
    if (!pointer) return null;
    const record = this.store.get(COLLECTION, pointer.attestationHash);
    if (!record) return null;
    const now = this.nowSecs();
    return { ...record, ageSecs: now - record.issuedAt, fresh: now <= record.expiresAt };
  }
}
