// Fonsara API marketplace with PQ receipt, staging loop logic 25 Dec 2026.
// One loop: catalog, agent buys an API through x402 after the asset
// provenance verdict allows signing, seller payout split or SLA refund as
// a component only, then a receipt binding the payment hash is signed
// with ML-DSA-44 and verified on Soroban (CAP-0087). This module is pure
// logic. It never signs, never moves funds, and never claims ZK, privacy,
// API delivery proof, customers, or revenue. The spike script performs
// the testnet transfers and records their hashes, failures included.

import { createHash } from "node:crypto";
import { splitPayout, evaluateSla, StoreRecord } from "./tool-store.mjs";

export { splitPayout, evaluateSla, StoreRecord };
export const API_PQ_VERSION = "2026-12-25.1";
export const PQ_DOMAIN = "fonsara:pq-receipt:v1:";
export const PQ_CONTEXT = "fonsara-pq-receipt-v1";

export const API_CATALOG = Object.freeze([
  Object.freeze({
    id: "provenance-report",
    name: "Asset provenance report API",
    assetCode: "USDC",
    priceBaseUnits: "100000", // 0.01 USDC testnet
    slaMs: 2000,
    sellerShareBps: 8000,
  }),
  Object.freeze({
    id: "slow-report",
    name: "Slow research report API",
    assetCode: "USDC",
    priceBaseUnits: "100000",
    slaMs: 400,
    sellerShareBps: 8000,
  }),
  Object.freeze({
    id: "fake-report",
    name: "Report API priced in fake USDC",
    assetCode: "USDC-FAKE",
    priceBaseUnits: "100000",
    slaMs: 2000,
    sellerShareBps: 8000,
  }),
]);

export function apiById(id) {
  return API_CATALOG.find((t) => t.id === id) ?? null;
}

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`)
    .join(",")}}`;
}

// Receipt body. Every field that matters to the buyer is inside the
// digest, so changing the payment hash, amount, payee, outcome, payout,
// or refund after signing changes the digest and breaks verification.
// The digest alone proves nothing; the ML-DSA signature over the message
// below, verified onchain, proves the registered signer signed it.
export function makePqReceipt({
  catalogItem,
  assetCode,
  priceBaseUnits,
  payer,
  payTo,
  paymentHash,
  provenanceVerdict,
  outcome,
  payoutHash = null,
  refundHash = null,
  nonce,
}) {
  if (!/^[0-9a-f]{64}$/.test(paymentHash)) throw new Error("paymentHash must be 64 hex chars");
  if (!Number.isInteger(nonce) || nonce <= 0) throw new Error("nonce must be a positive integer");
  const body = {
    product: "Fonsara API marketplace PQ receipt",
    version: API_PQ_VERSION,
    network: "stellar:testnet",
    catalogItem,
    assetCode,
    priceBaseUnits: String(priceBaseUnits),
    payer,
    payTo,
    paymentHash,
    provenanceVerdict,
    outcome, // delivered_payout | sla_breach_refund
    payoutHash,
    refundHash,
    nonce,
    customers: 0,
    note: "Staging testnet receipt. Signer operated by Fonsara. Not ZK, no privacy, payment stays public.",
  };
  const receiptDigest = createHash("sha256").update(canonical(body)).digest("hex");
  return { body, receiptDigest };
}

// Exact bytes signed by ML-DSA and rebuilt inside the Soroban contract:
// domain || paymentHash 32 || receiptDigest 32 || nonce u64 big-endian.
export function pqReceiptMessage(paymentHashHex, receiptDigestHex, nonce) {
  const nonceBuf = Buffer.alloc(8);
  nonceBuf.writeBigUInt64BE(BigInt(nonce));
  return Buffer.concat([
    Buffer.from(PQ_DOMAIN, "utf8"),
    Buffer.from(paymentHashHex, "hex"),
    Buffer.from(receiptDigestHex, "hex"),
    nonceBuf,
  ]);
}
