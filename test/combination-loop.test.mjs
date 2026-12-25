// Uji kombinasi Fonsara 25 Dec 2026. Semua pihak disimulasikan lokal dengan
// kunci ed25519 sekali pakai. Tidak ada jaringan, mainnet, atau RWA nyata.
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  CombinationLoop, evaluateBorrow, signMessage, publicKeyHexFromKeyObject,
  credentialMessage, revocationMessage, provenanceMessage, provenanceHash,
  attestationMessage, attestationHash, oracleMessage,
} from "../src/combination-loop.mjs";

const NOW = 1_800_000_000;
const ASSET = "CBSYOQZR3KDRN22OXT2KBNMY3IV4UCQTALEXFUYX2V4M7VWUZNNIWODO";
const S = 10_000_000n;

function party() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { privateKey, publicKeyHex: publicKeyHexFromKeyObject(publicKey) };
}

// Bundle sah penuh. Override diterapkan sebelum penandatanganan ulang supaya
// tiap uji gagal karena satu alasan yang dinamai, bukan tanda tangan rusak,
// kecuali uji tamper yang memang merusak sesudah tanda tangan.
function makeWorld(overrides = {}, keys = null, base = NOW) {
  const trustRoot = keys?.trustRoot ?? party(), attestor = keys?.attestor ?? party(), oracleSigner = keys?.oracleSigner ?? party(), bridge = keys?.bridge ?? party();
  const cred = (id, subject, role, keyHex, extra = {}) => {
    const c = {
      id, subject, role, scopeAsset: ASSET, subjectPublicKeyHex: keyHex ?? "",
      issuedAt: NOW - 86400, expiresAt: NOW + 864000, ...extra,
    };
    c.signatureHex = signMessage(trustRoot.privateKey, credentialMessage(c));
    return c;
  };
  const credentials = {
    issuer: cred("cred-issuer-1", "issuer-1", "issuer", ""),
    attestor: cred("cred-attestor-1", "attestor-1", "attestor", attestor.publicKeyHex),
    oracleSigner: cred("cred-oracle-1", "oracle-1", "oracle_signer", oracleSigner.publicKeyHex),
    bridgeOperator: cred("cred-bridge-1", "bridge-1", "bridge_operator", bridge.publicKeyHex),
    borrower: cred("cred-borrower-1", "borrower-1", "borrower", ""),
    ...(overrides.credentials ?? {}),
  };
  // Credential override yang belum bertanda tangan ditandatangani trust root,
  // kecuali override membawa signatureHex sendiri.
  for (const c of Object.values(credentials)) {
    if (!c.signatureHex) c.signatureHex = signMessage(trustRoot.privateKey, credentialMessage(c));
  }
  const revocation = { epoch: 7, issuedAt: base - 60, revokedIds: [], ...(overrides.revocation ?? {}) };
  if (!revocation.signatureHex) revocation.signatureHex = signMessage(trustRoot.privateKey, revocationMessage(revocation));

  const provenance = {
    assetContract: ASSET, originChain: "ethereum-sepolia", originAsset: "0xRWA-ORIGIN",
    bridgeId: "bridge-allowlisted-1", sourceTxHash: "ab".repeat(32),
    bridgedAmountBaseUnits: 100n * S, issuerId: "issuer-1", bridgeOperatorId: "bridge-1",
    issuedAt: base - 7200, ...(overrides.provenance ?? {}),
  };
  if (!provenance.signatureHex) provenance.signatureHex = signMessage(bridge.privateKey, provenanceMessage(provenance));

  const attestation = {
    assetContract: ASSET, issuerId: "issuer-1", attestorId: "attestor-1",
    reservesScaled: 105n * S, navScaled: 1n * S, supplyBaseUnits: 100n * S,
    provenanceHash: provenanceHash(provenance), issuedAt: base - 300,
    ...(overrides.attestation ?? {}),
  };
  if (!attestation.signatureHex) attestation.signatureHex = signMessage(attestor.privateKey, attestationMessage(attestation));

  const oracle = {
    assetContract: ASSET, oracleSignerId: "oracle-1", priceScaled: 101n * S / 100n,
    attestationHash: attestationHash(attestation), issuedAt: base - 120,
    ...(overrides.oracle ?? {}),
  };
  if (!oracle.signatureHex) {
    const signer = overrides.oracleSignedByAttestor ? attestor : oracleSigner;
    oracle.signatureHex = signMessage(signer.privateKey, oracleMessage(oracle));
  }

  const config = {
    assetContract: ASSET, trustRootPublicKeyHex: trustRoot.publicKeyHex,
    allowedOrigins: [{ originChain: "ethereum-sepolia", bridgeId: "bridge-allowlisted-1", originAsset: "0xRWA-ORIGIN" }],
  };
  const request = {
    borrowerId: "borrower-1", collateralBaseUnits: 15n * S,
    existingDebtScaled: 0n, borrowAmountScaled: 4n * S, ...(overrides.request ?? {}),
  };
  return { config, bundle: { credentials, revocation, provenance, attestation, oracle }, request, keys: { trustRoot, attestor, oracleSigner, bridge } };
}

const reasons = (d) => d.reasons;

test("bundle kombinasi sah membuka borrow, repay dan tambah collateral terbuka", () => {
  const { config, bundle, request } = makeWorld();
  const d = evaluateBorrow(config, bundle, request, NOW);
  assert.equal(d.open, true, JSON.stringify(d.checks.filter((c) => !c.ok)));
  assert.deepEqual(d.actions, { borrow: true, repay: true, addCollateral: true });
  assert.equal(d.metrics.deviationBps, 100);
  assert.match(d.decisionHash, /^[0-9a-f]{64}$/);
  assert.equal(d.agentPayment.includedInDecision, false);
});

test("attestation basi 7206 detik menutup borrow saja", () => {
  const w = makeWorld({ attestation: { issuedAt: NOW - 7206 } });
  // Oracle harus terikat attestation basi ini agar satu-satunya kegagalan staleness.
  const d = evaluateBorrow(w.config, w.bundle, w.request, NOW);
  assert.equal(d.open, false);
  assert.ok(reasons(d).includes("attestation_stale"));
  assert.equal(d.actions.repay, true);
  assert.equal(d.actions.addCollateral, true);
});

test("under-reserved dan deviasi oracle menutup borrow dengan alasan bernama", () => {
  let w = makeWorld({ attestation: { reservesScaled: 90n * S } });
  assert.ok(reasons(evaluateBorrow(w.config, w.bundle, w.request, NOW)).includes("under_reserved"));
  w = makeWorld({ oracle: { priceScaled: 110n * S / 100n } });
  const d = evaluateBorrow(w.config, w.bundle, w.request, NOW);
  assert.ok(reasons(d).includes("oracle_deviation"));
  assert.equal(d.metrics.deviationBps, 1000);
});

test("tamper cadangan sesudah tanda tangan gagal verifikasi", () => {
  const w = makeWorld();
  w.bundle.attestation.reservesScaled = 999n * S;
  const d = evaluateBorrow(w.config, w.bundle, w.request, NOW);
  assert.equal(d.open, false);
  assert.ok(reasons(d).includes("attestation_signature_invalid"));
});

test("credential borrower kedaluwarsa dan attestor dicabut menutup borrow", () => {
  let w = makeWorld({ credentials: { borrower: {
    id: "cred-borrower-1", subject: "borrower-1", role: "borrower", scopeAsset: ASSET,
    subjectPublicKeyHex: "", issuedAt: NOW - 90000, expiresAt: NOW - 1 } } });
  assert.ok(reasons(evaluateBorrow(w.config, w.bundle, w.request, NOW)).includes("credential_expired"));

  w = makeWorld({ revocation: { revokedIds: ["cred-attestor-1"] } });
  assert.ok(reasons(evaluateBorrow(w.config, w.bundle, w.request, NOW)).includes("credential_revoked"));
});

test("snapshot revocation basi fail closed walau semua lain sah", () => {
  const w = makeWorld({ revocation: { issuedAt: NOW - 7200 } });
  const d = evaluateBorrow(w.config, w.bundle, w.request, NOW);
  assert.equal(d.open, false);
  assert.deepEqual(reasons(d), ["revocation_snapshot_stale"]);
});

test("provenance bridge tidak allowlist, jumlah kurang, dan tidak terikat attestation ditolak", () => {
  let w = makeWorld({ provenance: { bridgeId: "bridge-asing" } });
  assert.ok(reasons(evaluateBorrow(w.config, w.bundle, w.request, NOW))
    .includes("provenance_origin_or_bridge_not_allowlisted"));

  w = makeWorld({ provenance: { bridgedAmountBaseUnits: 50n * S } });
  assert.ok(reasons(evaluateBorrow(w.config, w.bundle, w.request, NOW))
    .includes("provenance_amount_below_supply"));

  w = makeWorld();
  w.bundle.provenance.sourceTxHash = "cd".repeat(32); // diganti sesudah attestation mengikat hash lama
  const d = evaluateBorrow(w.config, w.bundle, w.request, NOW);
  assert.ok(reasons(d).includes("provenance_not_bound_in_attestation"));
  assert.ok(reasons(d).includes("provenance_signature_invalid"));
});

test("oracle dari attestor yang sama dan oracle bundle lama ditolak", () => {
  let w = makeWorld({ oracle: { oracleSignerId: "attestor-1" }, oracleSignedByAttestor: true });
  const d1 = evaluateBorrow(w.config, w.bundle, w.request, NOW);
  assert.ok(reasons(d1).includes("oracle_signer_not_distinct"));

  w = makeWorld();
  const fresh = makeWorld({ attestation: { reservesScaled: 106n * S } }); // attestation lain, oracle lama tidak terikat ke sana
  w.bundle.oracle.attestationHash = attestationHash(fresh.bundle.attestation);
  w.bundle.oracle.signatureHex = signMessage(w.keys.oracleSigner.privateKey, oracleMessage(w.bundle.oracle));
  assert.ok(reasons(evaluateBorrow(w.config, w.bundle, w.request, NOW))
    .includes("oracle_not_bound_to_attestation"));
});

test("LTV di atas 50 persen ditolak, tepat 50 persen lolos", () => {
  let w = makeWorld({ request: { borrowAmountScaled: 8n * S } }); // collateral 15, NAV 1, maks 7,5
  assert.ok(reasons(evaluateBorrow(w.config, w.bundle, w.request, NOW)).includes("ltv_exceeded"));
  w = makeWorld({ request: { borrowAmountScaled: 75n * S / 10n } });
  assert.equal(evaluateBorrow(w.config, w.bundle, w.request, NOW).open, true);
});

test("loop berkelanjutan: borrow, basi menutup, repay tetap, renewal membuka, hash berantai", () => {
  const w = makeWorld();
  const loop = new CombinationLoop(w.config);
  loop.deposit(15n * S);
  const r1 = loop.borrow(w.bundle, "borrower-1", 4n * S, NOW);
  assert.equal(r1.decision.open, true);
  assert.equal(r1.positionAfter.debtScaled, 4n * S);

  const stale = makeWorld({ attestation: { issuedAt: NOW - 7206 } });
  // Bundle basi memakai trust root lain, jadi pakai dunia yang sama: geser now.
  const r2 = loop.borrow(w.bundle, "borrower-1", 1n * S, NOW + 7206);
  assert.equal(r2.decision.open, false);
  assert.ok(r2.decision.reasons.includes("attestation_stale"));
  assert.equal(r2.positionAfter.debtScaled, 4n * S, "borrow gagal tidak mengubah posisi");
  assert.equal(r2.decision.prevDecisionHash, r1.decision.decisionHash);

  loop.repay(4n * S); // repay saat guard tertutup tetap boleh
  assert.equal(loop.position.debtScaled, 0n);
  loop.deposit(5n * S);
  assert.equal(loop.position.collateralBaseUnits, 20n * S);

  // Renewal bundle segar dari pihak yang sama membuka borrow lagi di loop
  // yang sama, dan keputusan ketiga berantai ke keputusan basi.
  const renewed = makeWorld({}, w.keys, NOW + 7206);
  const r3 = loop.borrow(renewed.bundle, "borrower-1", 4n * S, NOW + 7206);
  assert.equal(r3.decision.open, true, JSON.stringify(r3.decision.checks.filter((c) => !c.ok)));
  assert.equal(r3.positionAfter.debtScaled, 4n * S);
  assert.equal(r3.decision.prevDecisionHash, r2.decision.decisionHash);
  assert.equal(loop.history.length, 3);
  void stale;
});

test("input uang float ditolak keras, bukan dibulatkan", () => {
  const w = makeWorld();
  assert.throws(() => evaluateBorrow(w.config, w.bundle,
    { ...w.request, borrowAmountScaled: 4.5 }, NOW), TypeError);
});
