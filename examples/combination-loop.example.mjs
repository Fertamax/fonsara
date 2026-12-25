// Contoh integrasi kombinasi Fonsara, staging lokal 25 Dec 2026.
// Semua pihak (trust root, attestor, oracle signer, bridge operator)
// disimulasikan di satu proses dengan kunci sekali pakai supaya contoh bisa
// jalan tanpa jaringan. Di integrasi nyata tiap pihak menandatangani
// pesannya sendiri dan integrator lending hanya memanggil evaluateBorrow
// atau CombinationLoop sebagai preflight fail-closed sebelum borrow.
// Jalankan: node examples/combination-loop.example.mjs
import { generateKeyPairSync } from "node:crypto";
import {
  CombinationLoop, signMessage, publicKeyHexFromKeyObject, credentialMessage,
  revocationMessage, provenanceMessage, provenanceHash, attestationMessage,
  attestationHash, oracleMessage,
} from "../src/combination-loop.mjs";

const NOW = Math.floor(Date.now() / 1000);
const ASSET = "CBSYOQZR3KDRN22OXT2KBNMY3IV4UCQTALEXFUYX2V4M7VWUZNNIWODO"; // FTEST testnet, bukan RWA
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

function bundleAt(base, { revokedIds = [] } = {}) {
  const credentials = {
    issuer: credential("cred-issuer-1", "issuer-1", "issuer"),
    attestor: credential("cred-attestor-1", "attestor-1", "attestor", attestor.publicKeyHex),
    oracleSigner: credential("cred-oracle-1", "oracle-1", "oracle_signer", oracleSigner.publicKeyHex),
    bridgeOperator: credential("cred-bridge-1", "bridge-1", "bridge_operator", bridge.publicKeyHex),
    borrower: credential("cred-borrower-1", "borrower-1", "borrower"),
  };
  const revocation = { epoch: 7, issuedAt: base - 60, revokedIds };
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

const loop = new CombinationLoop({
  assetContract: ASSET,
  trustRootPublicKeyHex: trustRoot.publicKeyHex,
  allowedOrigins: [{ originChain: "ethereum-sepolia", bridgeId: "bridge-allowlisted-1", originAsset: "0xRWA-ORIGIN" }],
});
loop.deposit(15n * S);

const show = (label, record) => console.log(label, JSON.stringify({
  open: record.decision.open, reasons: record.decision.reasons,
  actions: record.decision.actions, deviationBps: record.decision.metrics.deviationBps,
  decisionHash: record.decision.decisionHash,
  debtScaled: record.positionAfter.debtScaled.toString(),
}, null, 2));

show("1 borrow bundle sah:", loop.borrow(bundleAt(NOW), "borrower-1", 4n * S, NOW));
show("2 borrow attestation basi:", loop.borrow(bundleAt(NOW), "borrower-1", 1n * S, NOW + 7206));
console.log("repay saat tertutup:", loop.repay(4n * S).debtScaled.toString());
show("3 borrow attestor dicabut:", loop.borrow(bundleAt(NOW + 7206, { revokedIds: ["cred-attestor-1"] }), "borrower-1", 4n * S, NOW + 7206));
show("4 borrow renewal sah:", loop.borrow(bundleAt(NOW + 7206), "borrower-1", 4n * S, NOW + 7206));
console.log("riwayat keputusan berantai:", loop.history.length);
