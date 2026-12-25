// Tests for the API marketplace PQ receipt loop logic, 25 Dec 2026.
// Pure logic only. Onchain ML-DSA verification is proven by
// scripts/spike-pq-receipt.mjs and scripts/spike-api-pq-marketplace.mjs
// with testnet hashes in evidence/, not by these unit tests.

import test from "node:test";
import assert from "node:assert/strict";
import {
  API_CATALOG,
  apiById,
  makePqReceipt,
  pqReceiptMessage,
  splitPayout,
  evaluateSla,
  StoreRecord,
} from "../src/api-marketplace-pq.mjs";

const base = {
  catalogItem: "provenance-report",
  assetCode: "USDC",
  priceBaseUnits: "100000",
  payer: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
  payTo: "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBV4A",
  paymentHash: "a".repeat(64),
  provenanceVerdict: "ALLOWED",
  outcome: "delivered_payout",
  payoutHash: "b".repeat(64),
  nonce: 10,
};

test("catalog has success, slow, and fake items", () => {
  assert.equal(API_CATALOG.length, 3);
  assert.equal(apiById("fake-report").assetCode, "USDC-FAKE");
  assert.equal(apiById("nope"), null);
});

test("receipt digest binds payment hash, amount, outcome, and nonce", () => {
  const r = makePqReceipt(base);
  assert.match(r.receiptDigest, /^[0-9a-f]{64}$/);
  assert.notEqual(makePqReceipt({ ...base, paymentHash: "c".repeat(64) }).receiptDigest, r.receiptDigest);
  assert.notEqual(makePqReceipt({ ...base, priceBaseUnits: "99999" }).receiptDigest, r.receiptDigest);
  assert.notEqual(makePqReceipt({ ...base, outcome: "sla_breach_refund" }).receiptDigest, r.receiptDigest);
  assert.notEqual(makePqReceipt({ ...base, nonce: 11 }).receiptDigest, r.receiptDigest);
  assert.equal(r.body.customers, 0);
});

test("receipt rejects bad payment hash and nonce", () => {
  assert.throws(() => makePqReceipt({ ...base, paymentHash: "xyz" }));
  assert.throws(() => makePqReceipt({ ...base, nonce: 0 }));
});

test("pq message format is domain, payment hash, digest, nonce BE", () => {
  const digest = "d".repeat(64);
  const msg = pqReceiptMessage("a".repeat(64), digest, 10);
  assert.equal(msg.subarray(0, 22).toString("utf8"), "fonsara:pq-receipt:v1:");
  assert.equal(msg.length, 22 + 32 + 32 + 8);
  assert.equal(msg.subarray(22, 54).toString("hex"), "a".repeat(64));
  assert.equal(msg.subarray(54, 86).toString("hex"), digest);
  assert.equal(msg.readBigUInt64BE(86), 10n);
});

test("payout split sums to price, sla breach named", () => {
  const split = splitPayout("100000", 8000);
  assert.equal(BigInt(split.seller) + BigInt(split.platform), 100000n);
  assert.equal(split.seller, "80000");
  assert.deepEqual(evaluateSla(apiById("slow-report"), 1600, true), {
    breached: true,
    reason: "sla_deadline_missed",
  });
  assert.equal(evaluateSla(apiById("provenance-report"), 100, true).breached, false);
});

test("record chain verifies and tampering breaks it", () => {
  const record = new StoreRecord();
  record.append("purchase_settled", { hash: "a".repeat(64) });
  record.append("purchase_blocked", { tool: "fake-report", merchantSignatures: 0 });
  assert.equal(record.verify(), true);
  record.entries[0].data.hash = "c".repeat(64);
  assert.equal(record.verify(), false);
});
