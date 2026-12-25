// Fonsara two project types, one loop, staging 25 Dec 2026.
//
// Type one, Attested Collateral Guard for repo and lending against a
// tokenized asset. Type two, API marketplace with agent payment and
// ML-DSA PQ receipt. They are one product here, not two displays:
// a lending agent buys a fresh reserve and NAV attestation from an
// attestor seller through the marketplace, the guard consumes exactly
// that attestation to decide borrow, and the PQ receipt digest binds
// payment hash, attestation hash, and guard decision together.
// Stale attestation, SLA breach, or fake payment asset means borrow
// stays closed, repay and add collateral stay open, refund is a
// component. Pure logic, no network, no secrets, no funds moved.
// Recorded testnet hashes for each type live in evidence files and
// are labeled recorded, this module does not invent fresh hashes.

import { createHash } from "node:crypto";
import { makePqReceipt, evaluateSla, splitPayout } from "./api-marketplace-pq.mjs";
import { attestationHash } from "./combination-loop.mjs";
import { evaluateStrictAuthority } from "./authority-graph.mjs";

export const TWO_TYPE_VERSION = "2026-12-25.1";
export const ATTESTATION_API = Object.freeze({
  id: "attestation-refresh",
  name: "Reserve and NAV attestation refresh API",
  assetCode: "USDC",
  priceBaseUnits: "100000", // 0.01 USDC testnet hypothesis, unvalidated
  slaMs: 2000,
  sellerShareBps: 8000,
});

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
}

export function twoTypeDigest(body) {
  return createHash("sha256").update(canonical(body)).digest("hex");
}

// One loop decision. loop is a CombinationLoop with collateral deposited.
// purchase carries the marketplace outcome recorded by the caller:
// provenanceVerdict, paymentHash (null when blocked before signing),
// merchantSignatures, elapsedMs, payer, payTo, nonce.
// bundle is the attestation bundle the API delivered.
// Returns borrow record only when purchase delivered inside SLA and
// guard opens. Otherwise borrow is not attempted on the position.
export function buyAttestationAndBorrow({ loop, bundle, borrowerId, amountScaled, now, purchase, authority = null }) {
  const base = {
    product: "Fonsara two types one loop",
    version: TWO_TYPE_VERSION,
    network: "stellar:testnet",
    catalogItem: ATTESTATION_API.id,
    customers: 0,
    payerMoat: "zero external payer, zero moat, price unvalidated",
  };
  if (purchase.provenanceVerdict !== "ALLOWED" || !purchase.paymentHash) {
    const body = { ...base, outcome: "payment_blocked", merchantSignatures: purchase.merchantSignatures ?? 0, borrowOpen: false, reasons: ["payment_asset_blocked_before_signing"] };
    return { ...body, digest: twoTypeDigest(body), actions: { borrow: false, repay: true, addCollateral: true } };
  }
  // Strict authority flags gate, bound before borrow is attempted.
  // UNKNOWN authority is never SAFE: strict mode closes borrow while
  // repay and adding collateral stay open. Omitting authority keeps
  // the earlier behavior and claims nothing about authority.
  if (authority) {
    const strict = evaluateStrictAuthority(authority.graph, authority.strictFlags ?? {});
    if (!strict.ok) {
      const body = { ...base, outcome: "authority_strict_blocked", paymentHash: purchase.paymentHash, authorityVerdict: strict.verdict, borrowOpen: false, reasons: strict.reasons };
      return { ...body, digest: twoTypeDigest(body), actions: strict.actions };
    }
  }
  const sla = evaluateSla(ATTESTATION_API, purchase.elapsedMs, true);
  const attHash = attestationHash(bundle.attestation);
  if (sla.breached) {
    const receipt = makePqReceipt({
      catalogItem: ATTESTATION_API.id, assetCode: "USDC",
      priceBaseUnits: ATTESTATION_API.priceBaseUnits, payer: purchase.payer,
      payTo: purchase.payTo, paymentHash: purchase.paymentHash,
      provenanceVerdict: purchase.provenanceVerdict, outcome: "sla_breach_refund",
      refundHash: purchase.refundHash ?? null, nonce: purchase.nonce,
    });
    const body = { ...base, outcome: "sla_breach_refund", paymentHash: purchase.paymentHash, attestationHash: attHash, receiptDigest: receipt.receiptDigest, borrowOpen: false, reasons: ["attestation_api_sla_breach"] };
    return { ...body, digest: twoTypeDigest(body), actions: { borrow: false, repay: true, addCollateral: true } };
  }
  const record = loop.borrow(bundle, borrowerId, amountScaled, now);
  const open = record.decision.open;
  const receipt = makePqReceipt({
    catalogItem: ATTESTATION_API.id, assetCode: "USDC",
    priceBaseUnits: ATTESTATION_API.priceBaseUnits, payer: purchase.payer,
    payTo: purchase.payTo, paymentHash: purchase.paymentHash,
    provenanceVerdict: purchase.provenanceVerdict,
    outcome: open ? "delivered_payout" : "sla_breach_refund",
    payoutHash: open ? (purchase.payoutHash ?? null) : null,
    refundHash: open ? null : (purchase.refundHash ?? null),
    nonce: purchase.nonce,
  });
  const split = splitPayout(BigInt(ATTESTATION_API.priceBaseUnits), ATTESTATION_API.sellerShareBps);
  const body = {
    ...base,
    outcome: open ? "attestation_delivered_borrow_open" : "attestation_delivered_borrow_closed_refund_component",
    paymentHash: purchase.paymentHash,
    attestationHash: attHash,
    receiptDigest: receipt.receiptDigest,
    guardDecisionHash: record.decision.decisionHash,
    borrowOpen: open,
    reasons: record.decision.reasons,
    sellerShareBaseUnits: split.seller,
    platformShareBaseUnits: split.platform,
  };
  return { ...body, digest: twoTypeDigest(body), actions: record.decision.actions, positionAfter: record.positionAfter };
}
