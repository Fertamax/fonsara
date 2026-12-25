// Fonsara refundable paid tool store, beta loop logic.
// One loop only: an agent buys a priced tool through x402, the provenance
// verdict is bound to the purchase context before signing, the tool runs,
// the seller is paid a split, an SLA breach refunds the buyer in full,
// a retry with the same idempotency key never settles twice, and the
// whole mandate is anchored. This module is pure logic plus an append
// only hash chained record. It never signs and never moves funds; the
// spike script performs the testnet transfers and records their hashes.

import { createHash } from "node:crypto";

export const TOOL_STORE_VERSION = "2026-12-24.1";
export const SELLER_SHARE_BPS = 8000; // seller 80 percent, platform 20

export const TOOL_CATALOG = Object.freeze([
  Object.freeze({
    id: "provenance-report",
    name: "Asset provenance report",
    assetCode: "USDC",
    priceBaseUnits: "100000", // 0.01 USDC
    slaMs: 2000,
    sellerShareBps: SELLER_SHARE_BPS,
  }),
  Object.freeze({
    id: "eurc-brief",
    name: "EURC market brief",
    assetCode: "EURC",
    priceBaseUnits: "100", // 0.00001 EURC, testnet liquidity is tiny
    slaMs: 2000,
    sellerShareBps: SELLER_SHARE_BPS,
  }),
  Object.freeze({
    id: "slow-report",
    name: "Slow research report",
    assetCode: "USDC",
    priceBaseUnits: "100000",
    slaMs: 400,
    sellerShareBps: SELLER_SHARE_BPS,
  }),
  Object.freeze({
    id: "fake-report",
    name: "Report priced in fake USDC",
    assetCode: "USDC-FAKE",
    priceBaseUnits: "100000",
    slaMs: 2000,
    sellerShareBps: SELLER_SHARE_BPS,
  }),
]);

export function toolById(id) {
  return TOOL_CATALOG.find((t) => t.id === id) ?? null;
}

// Exact integer split. Seller share floors, platform keeps the remainder,
// seller plus platform always equals the price. No float anywhere.
export function splitPayout(priceBaseUnits, sellerShareBps = SELLER_SHARE_BPS) {
  const price = BigInt(priceBaseUnits);
  if (price <= 0n) throw new Error("price must be positive");
  if (!Number.isInteger(sellerShareBps) || sellerShareBps < 0 || sellerShareBps > 10000) {
    throw new Error("sellerShareBps out of range");
  }
  const seller = (price * BigInt(sellerShareBps)) / 10000n;
  return { seller: seller.toString(), platform: (price - seller).toString() };
}

export function evaluateSla(tool, elapsedMs, toolOk) {
  if (!toolOk) return { breached: true, reason: "tool_failed" };
  if (elapsedMs > tool.slaMs) return { breached: true, reason: "sla_deadline_missed" };
  return { breached: false, reason: "within_sla" };
}

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
}

export function digestOf(value) {
  return createHash("sha256").update(canonical(value)).digest("hex");
}

// Append only record, hash chained, failures and zero-customer state are
// recorded the same as successes. Editing a past entry breaks verify().
export class StoreRecord {
  constructor() {
    this.entries = [];
  }
  append(type, data) {
    const prevHash = this.entries.length ? this.entries[this.entries.length - 1].hash : "0".repeat(64);
    const entry = { seq: this.entries.length + 1, at: new Date().toISOString(), type, data, prevHash };
    entry.hash = digestOf(entry);
    this.entries.push(entry);
    return entry;
  }
  verify() {
    let prev = "0".repeat(64);
    for (const e of this.entries) {
      if (e.prevHash !== prev) return false;
      const { hash, ...rest } = e;
      if (digestOf(rest) !== hash) return false;
      prev = hash;
    }
    return true;
  }
  summary() {
    const count = (t) => this.entries.filter((e) => e.type === t).length;
    return {
      events: this.entries.length,
      purchasesSettled: count("purchase_settled"),
      purchasesBlocked: count("purchase_blocked"),
      payouts: count("payout_split"),
      refunds: count("refund_issued"),
      retriesRejected: count("retry_rejected"),
      customers: 0,
      note: "Beta spike record. Zero external customers, zero external testers so far. Failures are recorded, not removed.",
    };
  }
}

// Idempotency claim store. First claim wins, a retry returns the first
// settlement hash and is rejected, so no second settlement can be made
// under the same key.
export class IdempotencyClaims {
  constructor() {
    this.claims = new Map();
  }
  claim(key, settlementHash) {
    if (this.claims.has(key)) {
      return { accepted: false, firstSettlementHash: this.claims.get(key) };
    }
    this.claims.set(key, settlementHash);
    return { accepted: true, firstSettlementHash: settlementHash };
  }
}
