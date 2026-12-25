// Fonsara combination loop, staging lokal 25 Dec 2026.
// Satu keputusan borrow fail-closed yang mengikat empat kategori Stellar:
// RWA collateral guard, oracle attestation, credential compliance, dan
// cross-chain provenance. Bukan empat panel terpisah: setiap bundle saling
// mengikat lewat hash dan tanda tangan, jadi komponen dari bundle lama tidak
// bisa dicampur ke bundle baru.
//
// Batas jujur: verifier lokal murni, tanpa jaringan, tanpa Soroban call,
// tanpa mainnet. Bukti onchain yang ada tetap spike guard 12/12 testnet
// (guard CBGJOWJSRRHTHKCWCLWR7T3ZNLPQWVUXAOT6CWCYR45JZEU6FZNAT5TS).
// Modul ini belum terpasang di kontrak guard dan tidak mengklaim hash baru.
// Agent payment tidak masuk gerbang keputusan (lihat dokumen kombinasi).
// ZK dan post-quantum excluded: tidak ada bukti hash testnet untuk keduanya,
// tanda tangan di sini ed25519 biasa dan hash sha256 bukan ZK.

import { createHash, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";

export const COMBINATION_POLICY = Object.freeze({
  maxAttestationAgeSecs: 3600,
  maxOracleAgeSecs: 3600,
  maxRevocationAgeSecs: 3600,
  maxDeviationBps: 200,
  ltvBps: 5000,
  futureSkewSecs: 300,
  scale: 10_000_000n,
});

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function assert(cond, msg) {
  if (!cond) throw new TypeError(`combination-loop: ${msg}`);
}
function isBig(v) { return typeof v === "bigint"; }
function isInt(v) { return Number.isSafeInteger(v); }
function isHex(v, bytes) {
  return typeof v === "string" && v.length === bytes * 2 && /^[0-9a-f]+$/i.test(v);
}

// Encoding kanonik deterministik: domain + pasangan key/value berurutan tetap
// dari kode pemanggil. BigInt ditandai eksplisit, tidak pernah float.
export function canonicalMessage(domain, fields) {
  assert(typeof domain === "string" && domain.length > 0, "domain wajib string");
  assert(Array.isArray(fields), "fields wajib array");
  const parts = fields.map(([k, v]) => {
    assert(typeof k === "string", "field key wajib string");
    if (typeof v === "bigint") return `${k}=bigint:${v.toString()}`;
    if (typeof v === "number") { assert(isInt(v), `field ${k} wajib integer`); return `${k}=int:${v}`; }
    assert(typeof v === "string", `field ${k} wajib string, bigint, atau integer`);
    return `${k}=str:${v}`;
  });
  return Buffer.from(`fonsara:combination:v1:${domain}\n${parts.join("\n")}`, "utf8");
}

export function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

export function publicKeyHexFromKeyObject(publicKey) {
  const der = publicKey.export({ format: "der", type: "spki" });
  return der.subarray(der.length - 32).toString("hex");
}

export function signMessage(privateKey, message) {
  return cryptoSign(null, message, privateKey).toString("hex");
}

function verifySignature(publicKeyHex, message, signatureHex) {
  if (!isHex(publicKeyHex, 32) || !isHex(signatureHex, 64)) return false;
  try {
    const key = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex, "hex")]),
      format: "der",
      type: "spki",
    });
    return cryptoVerify(null, message, key, Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

// --- Pesan yang ditandatangani tiap pihak. Urutan field adalah kontrak. ---

export function credentialMessage(cred) {
  return canonicalMessage("credential", [
    ["id", cred.id], ["subject", cred.subject], ["role", cred.role],
    ["scopeAsset", cred.scopeAsset], ["subjectPublicKeyHex", cred.subjectPublicKeyHex ?? ""],
    ["issuedAt", cred.issuedAt], ["expiresAt", cred.expiresAt],
  ]);
}

export function revocationMessage(snapshot) {
  return canonicalMessage("revocation-snapshot", [
    ["epoch", snapshot.epoch], ["issuedAt", snapshot.issuedAt],
    ["revokedIds", [...snapshot.revokedIds].sort().join(",")],
  ]);
}

export function provenanceMessage(prov) {
  return canonicalMessage("cross-chain-provenance", [
    ["assetContract", prov.assetContract], ["originChain", prov.originChain],
    ["originAsset", prov.originAsset], ["bridgeId", prov.bridgeId],
    ["sourceTxHash", prov.sourceTxHash.toLowerCase()],
    ["bridgedAmountBaseUnits", prov.bridgedAmountBaseUnits],
    ["issuerId", prov.issuerId], ["bridgeOperatorId", prov.bridgeOperatorId],
    ["issuedAt", prov.issuedAt],
  ]);
}

export function provenanceHash(prov) {
  return sha256Hex(provenanceMessage(prov));
}

export function attestationMessage(att) {
  return canonicalMessage("reserve-attestation", [
    ["assetContract", att.assetContract], ["issuerId", att.issuerId],
    ["attestorId", att.attestorId], ["reservesScaled", att.reservesScaled],
    ["navScaled", att.navScaled], ["supplyBaseUnits", att.supplyBaseUnits],
    ["provenanceHash", att.provenanceHash], ["issuedAt", att.issuedAt],
  ]);
}

export function attestationHash(att) {
  return sha256Hex(attestationMessage(att));
}

// Harga oracle ditandatangani signer terpisah dan terikat ke hash attestation
// persis ini. Oracle lama tidak bisa dipasangkan ke NAV baru.
export function oracleMessage(oracle) {
  return canonicalMessage("oracle-price", [
    ["assetContract", oracle.assetContract], ["oracleSignerId", oracle.oracleSignerId],
    ["priceScaled", oracle.priceScaled], ["attestationHash", oracle.attestationHash],
    ["issuedAt", oracle.issuedAt],
  ]);
}

// --- Verifikasi satu keputusan borrow ---

function validateShapes(config, bundle, request, now) {
  assert(config && typeof config === "object", "config wajib objek");
  assert(typeof config.assetContract === "string" && config.assetContract.length > 0, "config.assetContract wajib");
  assert(isHex(config.trustRootPublicKeyHex, 32), "config.trustRootPublicKeyHex wajib 32 byte hex");
  assert(Array.isArray(config.allowedOrigins) && config.allowedOrigins.length > 0, "config.allowedOrigins wajib non-kosong");
  for (const o of config.allowedOrigins) {
    assert(typeof o.originChain === "string" && typeof o.bridgeId === "string" && typeof o.originAsset === "string",
      "allowedOrigins wajib originChain, bridgeId, originAsset string");
  }
  assert(bundle && typeof bundle === "object", "bundle wajib objek");
  for (const k of ["credentials", "revocation", "provenance", "attestation", "oracle"]) {
    assert(bundle[k] && typeof bundle[k] === "object", `bundle.${k} wajib objek`);
  }
  for (const role of ["issuer", "attestor", "oracleSigner", "bridgeOperator", "borrower"]) {
    const c = bundle.credentials[role];
    assert(c && typeof c === "object", `credentials.${role} wajib objek`);
    assert(typeof c.id === "string" && typeof c.subject === "string" && typeof c.role === "string", `credentials.${role} id/subject/role wajib string`);
    assert(isInt(c.issuedAt) && isInt(c.expiresAt), `credentials.${role} issuedAt/expiresAt wajib integer`);
  }
  const att = bundle.attestation;
  assert(isBig(att.reservesScaled) && isBig(att.navScaled) && isBig(att.supplyBaseUnits), "attestation reserves/nav/supply wajib bigint");
  assert(isInt(att.issuedAt), "attestation.issuedAt wajib integer");
  assert(isBig(bundle.oracle.priceScaled) && isInt(bundle.oracle.issuedAt), "oracle priceScaled bigint, issuedAt integer");
  assert(isBig(bundle.provenance.bridgedAmountBaseUnits) && isInt(bundle.provenance.issuedAt), "provenance amount bigint, issuedAt integer");
  assert(Array.isArray(bundle.revocation.revokedIds), "revocation.revokedIds wajib array");
  assert(isInt(bundle.revocation.epoch) && isInt(bundle.revocation.issuedAt), "revocation epoch/issuedAt wajib integer");
  assert(request && typeof request.borrowerId === "string", "request.borrowerId wajib string");
  assert(isBig(request.collateralBaseUnits) && isBig(request.existingDebtScaled) && isBig(request.borrowAmountScaled),
    "request collateral/debt/borrow wajib bigint");
  assert(isInt(now), "now wajib integer unix seconds");
}

function credentialCheck(name, cred, expectedRole, expectedSubject, config, revoked, now, checks) {
  const sigOk = verifySignature(config.trustRootPublicKeyHex, credentialMessage(cred), cred.signatureHex);
  const ok = sigOk
    && cred.role === expectedRole
    && cred.subject === expectedSubject
    && cred.scopeAsset === config.assetContract
    && cred.issuedAt <= now + COMBINATION_POLICY.futureSkewSecs
    && cred.expiresAt > now
    && !revoked.has(cred.id);
  checks.push({
    name, ok,
    reason: ok ? "ok"
      : !sigOk ? "credential_signature_invalid"
      : cred.role !== expectedRole ? "credential_role_mismatch"
      : cred.subject !== expectedSubject ? "credential_subject_mismatch"
      : cred.scopeAsset !== config.assetContract ? "credential_scope_mismatch"
      : cred.expiresAt <= now ? "credential_expired"
      : revoked.has(cred.id) ? "credential_revoked"
      : "credential_not_yet_valid",
  });
  return ok;
}

export function evaluateBorrow(config, bundle, request, now, prevDecisionHash = "") {
  validateShapes(config, bundle, request, now);
  const P = COMBINATION_POLICY;
  const checks = [];
  const add = (name, ok, failReason) => checks.push({ name, ok: Boolean(ok), reason: ok ? "ok" : failReason });
  const { credentials: creds, revocation, provenance: prov, attestation: att, oracle } = bundle;
  const revoked = new Set(revocation.revokedIds);

  // Kategori 3, credential compliance. Snapshot revocation basi atau tanda
  // tangannya salah berarti status revocation tidak diketahui: fail closed.
  const revAge = now - revocation.issuedAt;
  add("revocation_snapshot_signature",
    verifySignature(config.trustRootPublicKeyHex, revocationMessage(revocation), revocation.signatureHex),
    "revocation_signature_invalid");
  add("revocation_snapshot_fresh",
    revAge >= -P.futureSkewSecs && revAge <= P.maxRevocationAgeSecs,
    "revocation_snapshot_stale");

  credentialCheck("credential_issuer", creds.issuer, "issuer", att.issuerId, config, revoked, now, checks);
  credentialCheck("credential_attestor", creds.attestor, "attestor", att.attestorId, config, revoked, now, checks);
  credentialCheck("credential_oracle_signer", creds.oracleSigner, "oracle_signer", oracle.oracleSignerId, config, revoked, now, checks);
  credentialCheck("credential_bridge_operator", creds.bridgeOperator, "bridge_operator", prov.bridgeOperatorId, config, revoked, now, checks);
  credentialCheck("credential_borrower", creds.borrower, "borrower", request.borrowerId, config, revoked, now, checks);

  // Kategori 4, cross-chain provenance terikat attestation.
  const originAllowed = config.allowedOrigins.some((o) =>
    o.originChain === prov.originChain && o.bridgeId === prov.bridgeId && o.originAsset === prov.originAsset);
  add("provenance_origin_bridge_allowlisted", originAllowed, "provenance_origin_or_bridge_not_allowlisted");
  add("provenance_destination_asset", prov.assetContract === config.assetContract, "provenance_asset_mismatch");
  add("provenance_source_tx_hash", isHex(prov.sourceTxHash, 32), "provenance_source_tx_hash_invalid");
  add("provenance_amount_covers_supply", prov.bridgedAmountBaseUnits >= att.supplyBaseUnits,
    "provenance_amount_below_supply");
  add("provenance_issuer_matches_attestation", prov.issuerId === att.issuerId, "provenance_issuer_mismatch");
  add("provenance_signature",
    verifySignature(creds.bridgeOperator.subjectPublicKeyHex, provenanceMessage(prov), prov.signatureHex),
    "provenance_signature_invalid");
  const provHash = provenanceHash(prov);
  add("provenance_bound_in_attestation", att.provenanceHash === provHash, "provenance_not_bound_in_attestation");

  // Kategori 1 dan 2, RWA guard plus oracle attestation signer terpisah.
  add("attestation_asset", att.assetContract === config.assetContract, "attestation_asset_mismatch");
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
  add("oracle_bound_to_attestation", oracle.attestationHash === attestationHash(att),
    "oracle_not_bound_to_attestation");
  add("oracle_signature",
    verifySignature(creds.oracleSigner.subjectPublicKeyHex, oracleMessage(oracle), oracle.signatureHex),
    "oracle_signature_invalid");
  const oracleAge = now - oracle.issuedAt;
  add("oracle_fresh", oracleAge >= -P.futureSkewSecs && oracleAge <= P.maxOracleAgeSecs,
    oracleAge < -P.futureSkewSecs ? "oracle_from_future" : "oracle_stale");
  const deviationBps = att.navScaled > 0n
    ? Number(((oracle.priceScaled > att.navScaled ? oracle.priceScaled - att.navScaled : att.navScaled - oracle.priceScaled) * 10000n) / att.navScaled)
    : Number.MAX_SAFE_INTEGER;
  add("oracle_deviation_within_200bps", deviationBps <= P.maxDeviationBps, "oracle_deviation");

  // Keputusan borrow itu sendiri, LTV 50 persen atas nilai collateral di NAV.
  const collateralValue = request.collateralBaseUnits > 0n && att.navScaled > 0n
    ? (request.collateralBaseUnits * att.navScaled) / P.scale : 0n;
  const maxDebt = (collateralValue * BigInt(P.ltvBps)) / 10000n;
  add("borrow_amount_positive", request.borrowAmountScaled > 0n, "borrow_amount_invalid");
  add("ltv_within_50_percent",
    request.existingDebtScaled >= 0n && request.existingDebtScaled + request.borrowAmountScaled <= maxDebt,
    "ltv_exceeded");

  const failed = checks.filter((c) => !c.ok);
  const open = failed.length === 0;
  const decision = {
    open,
    // Asimetri inti guard dipertahankan di kombinasi: hanya risiko baru yang
    // berhenti. Repay dan tambah collateral tidak pernah diblokir bundle.
    actions: { borrow: open, repay: true, addCollateral: true },
    reasons: failed.map((c) => c.reason),
    checks,
    metrics: {
      attestationAgeSecs: attAge,
      oracleAgeSecs: oracleAge,
      revocationAgeSecs: revAge,
      revocationEpoch: revocation.epoch,
      deviationBps,
      requiredReservesScaled: requiredReserves,
      maxDebtScaled: maxDebt,
    },
    binding: {
      provenanceHash: provHash,
      attestationHash: attestationHash(att),
      sourceTxHash: typeof prov.sourceTxHash === "string" ? prov.sourceTxHash.toLowerCase() : "",
      originChain: prov.originChain,
      bridgeId: prov.bridgeId,
      credentialIds: Object.fromEntries(Object.entries(creds).map(([k, c]) => [k, c.id])),
    },
    agentPayment: {
      includedInDecision: false,
      reason: "fee attestation adalah billing renewal, bukan syarat keselamatan borrow; memblokir borrow karena fee belum dibayar menyandera liveness tanpa menambah bukti cadangan",
    },
    excluded: ["zk_proof", "post_quantum_signature", "mainnet", "real_rwa", "oracle_feed_integration"],
    evaluatedAt: now,
    prevDecisionHash,
  };
  decision.decisionHash = sha256Hex(canonicalMessage("borrow-decision", [
    ["open", open ? "true" : "false"],
    ["checks", checks.map((c) => `${c.name}:${c.ok ? "pass" : c.reason}`).join(",")],
    ["attestationHash", decision.binding.attestationHash],
    ["provenanceHash", provHash],
    ["borrowerId", request.borrowerId],
    ["borrowAmountScaled", request.borrowAmountScaled],
    ["collateralBaseUnits", request.collateralBaseUnits],
    ["existingDebtScaled", request.existingDebtScaled],
    ["evaluatedAt", now],
    ["prevDecisionHash", prevDecisionHash],
  ]));
  return decision;
}

// Loop berkelanjutan: bundle renewal menggantikan bundle lama, setiap
// keputusan dirantai ke hash keputusan sebelumnya sebagai running record
// lokal. Borrow gagal tidak mengubah posisi. Repay dan deposit selalu boleh.
export class CombinationLoop {
  constructor(config) {
    assert(config && typeof config === "object", "config wajib objek");
    this.config = config;
    this.position = { collateralBaseUnits: 0n, debtScaled: 0n };
    this.history = [];
  }

  deposit(amountBaseUnits) {
    assert(isBig(amountBaseUnits) && amountBaseUnits > 0n, "deposit wajib bigint positif");
    this.position.collateralBaseUnits += amountBaseUnits;
    return { ...this.position };
  }

  repay(amountScaled) {
    assert(isBig(amountScaled) && amountScaled > 0n, "repay wajib bigint positif");
    this.position.debtScaled = amountScaled >= this.position.debtScaled ? 0n : this.position.debtScaled - amountScaled;
    return { ...this.position };
  }

  borrow(bundle, borrowerId, borrowAmountScaled, now) {
    const prev = this.history.length ? this.history[this.history.length - 1].decision.decisionHash : "";
    const decision = evaluateBorrow(this.config, bundle, {
      borrowerId,
      collateralBaseUnits: this.position.collateralBaseUnits,
      existingDebtScaled: this.position.debtScaled,
      borrowAmountScaled,
    }, now, prev);
    if (decision.open) this.position.debtScaled += borrowAmountScaled;
    const record = { decision, positionAfter: { ...this.position } };
    this.history.push(record);
    return record;
  }
}
