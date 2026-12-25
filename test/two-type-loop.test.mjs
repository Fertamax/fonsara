import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  CombinationLoop, signMessage, publicKeyHexFromKeyObject, credentialMessage,
  revocationMessage, provenanceMessage, provenanceHash, attestationMessage,
  attestationHash, oracleMessage,
} from "../src/combination-loop.mjs";
import { buyAttestationAndBorrow, twoTypeDigest } from "../src/two-type-loop.mjs";

const NOW = 1_800_000_000;
const ASSET = "CBSYOQZR3KDRN22OXT2KBNMY3IV4UCQTALEXFUYX2V4M7VWUZNNIWODO";
const S = 10_000_000n;
const party = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { privateKey, publicKeyHex: publicKeyHexFromKeyObject(publicKey) };
};
const trustRoot = party(), attestor = party(), oracleSigner = party(), bridge = party();
function credential(id, subject, role, keyHex = "") {
  const c = { id, subject, role, scopeAsset: ASSET, subjectPublicKeyHex: keyHex, issuedAt: NOW - 86400, expiresAt: NOW + 864000 };
  c.signatureHex = signMessage(trustRoot.privateKey, credentialMessage(c));
  return c;
}
function bundleAt(base) {
  const credentials = {
    issuer: credential("cred-issuer-1", "issuer-1", "issuer"),
    attestor: credential("cred-attestor-1", "attestor-1", "attestor", attestor.publicKeyHex),
    oracleSigner: credential("cred-oracle-1", "oracle-1", "oracle_signer", oracleSigner.publicKeyHex),
    bridgeOperator: credential("cred-bridge-1", "bridge-1", "bridge_operator", bridge.publicKeyHex),
    borrower: credential("cred-borrower-1", "borrower-1", "borrower"),
  };
  const revocation = { epoch: 7, issuedAt: base - 60, revokedIds: [] };
  revocation.signatureHex = signMessage(trustRoot.privateKey, revocationMessage(revocation));
  const provenance = {
    assetContract: ASSET, originChain: "ethereum-sepolia", originAsset: "0xRWA-ORIGIN",
    bridgeId: "bridge-allowlisted-1", sourceTxHash: "ab".repeat(32),
    bridgedAmountBaseUnits: 100n * S, issuerId: "issuer-1", bridgeOperatorId: "bridge-1", issuedAt: base - 7200,
  };
  provenance.signatureHex = signMessage(bridge.privateKey, provenanceMessage(provenance));
  const attestation = {
    assetContract: ASSET, issuerId: "issuer-1", attestorId: "attestor-1",
    reservesScaled: 105n * S, navScaled: 1n * S, supplyBaseUnits: 100n * S,
    provenanceHash: provenanceHash(provenance), issuedAt: base - 300,
  };
  attestation.signatureHex = signMessage(attestor.privateKey, attestationMessage(attestation));
  const oracle = {
    assetContract: ASSET, oracleSignerId: "oracle-1", priceScaled: 101n * S / 100n,
    attestationHash: attestationHash(attestation), issuedAt: base - 120,
  };
  oracle.signatureHex = signMessage(oracleSigner.privateKey, oracleMessage(oracle));
  return { credentials, revocation, provenance, attestation, oracle };
}
function freshLoop() {
  const loop = new CombinationLoop({
    assetContract: ASSET, trustRootPublicKeyHex: trustRoot.publicKeyHex,
    allowedOrigins: [{ originChain: "ethereum-sepolia", bridgeId: "bridge-allowlisted-1", originAsset: "0xRWA-ORIGIN" }],
  });
  loop.deposit(15n * S);
  return loop;
}
const purchase = {
  provenanceVerdict: "ALLOWED", paymentHash: "fa".repeat(32), merchantSignatures: 1,
  elapsedMs: 120, payer: "G".repeat(56), payTo: "G".repeat(56), nonce: 21,
  payoutHash: "9f".repeat(32), refundHash: "44".repeat(32),
};

test("two types one loop, attestation purchase opens borrow, digest binds all", () => {
  const r = buyAttestationAndBorrow({ loop: freshLoop(), bundle: bundleAt(NOW), borrowerId: "borrower-1", amountScaled: 4n * S, now: NOW, purchase });
  assert.equal(r.borrowOpen, true);
  assert.equal(r.outcome, "attestation_delivered_borrow_open");
  assert.equal(r.sellerShareBaseUnits, "80000");
  assert.match(r.digest, /^[0-9a-f]{64}$/);
  const tampered = { ...r, paymentHash: "00".repeat(32) };
  delete tampered.digest; delete tampered.actions; delete tampered.positionAfter;
  assert.notEqual(twoTypeDigest(tampered), r.digest);
});

test("stale attestation delivered, borrow closed, repay stays open", () => {
  const r = buyAttestationAndBorrow({ loop: freshLoop(), bundle: bundleAt(NOW), borrowerId: "borrower-1", amountScaled: 4n * S, now: NOW + 7206, purchase });
  assert.equal(r.borrowOpen, false);
  assert.equal(r.actions.repay, true);
  assert.equal(r.actions.addCollateral, true);
});

test("fake payment asset blocked before signing, zero signatures, no borrow", () => {
  const r = buyAttestationAndBorrow({
    loop: freshLoop(), bundle: bundleAt(NOW), borrowerId: "borrower-1", amountScaled: 4n * S, now: NOW,
    purchase: { ...purchase, provenanceVerdict: "BLOCKED", paymentHash: null, merchantSignatures: 0 },
  });
  assert.equal(r.outcome, "payment_blocked");
  assert.equal(r.merchantSignatures, 0);
  assert.equal(r.borrowOpen, false);
});

test("SLA breach refund component, borrow not attempted", () => {
  const loop = freshLoop();
  const r = buyAttestationAndBorrow({ loop, bundle: bundleAt(NOW), borrowerId: "borrower-1", amountScaled: 4n * S, now: NOW, purchase: { ...purchase, elapsedMs: 9999 } });
  assert.equal(r.outcome, "sla_breach_refund");
  assert.equal(r.borrowOpen, false);
  assert.equal(loop.history.length, 0);
});

test("strict authority flags close borrow, UNKNOWN never SAFE, exit stays open", async () => {
  const { buildAuthorityGraph } = await import("../src/authority-graph.mjs");
  const unknownGraph = buildAuthorityGraph();
  const blocked = buyAttestationAndBorrow({
    loop: freshLoop(), bundle: bundleAt(NOW), borrowerId: "borrower-1",
    amountScaled: 4n * S, now: NOW, purchase,
    authority: { graph: unknownGraph, strictFlags: { reject: ["clawback", "freeze"] } },
  });
  assert.equal(blocked.outcome, "authority_strict_blocked");
  assert.equal(blocked.borrowOpen, false);
  assert.equal(blocked.authorityVerdict, "UNKNOWN");
  assert.equal(blocked.actions.repay, true);
  assert.equal(blocked.actions.addCollateral, true);

  const namedGraph = buildAuthorityGraph({
    asset: {
      id: "CASSET", kind: "soroban", admin: "GADMIN",
      functions: ["transfer", "balance", "redeem"], functionsComplete: true,
    },
    guard: { id: "CGUARD", admin: "GADMIN", functions: ["borrow", "repay"], functionsComplete: true },
  });
  const open = buyAttestationAndBorrow({
    loop: freshLoop(), bundle: bundleAt(NOW), borrowerId: "borrower-1",
    amountScaled: 4n * S, now: NOW, purchase,
    authority: { graph: namedGraph, strictFlags: { reject: ["clawback", "freeze", "mint", "upgrade"] } },
  });
  assert.equal(open.borrowOpen, true);
});
