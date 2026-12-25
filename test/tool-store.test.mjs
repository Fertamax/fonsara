import test from "node:test";
import assert from "node:assert/strict";
import { TOOL_CATALOG, toolById, splitPayout, evaluateSla, StoreRecord, IdempotencyClaims } from "../src/tool-store.mjs";

test("catalog has priced tools and a fake priced tool", () => {
  assert.equal(TOOL_CATALOG.length, 4);
  assert.equal(toolById("provenance-report").assetCode, "USDC");
  assert.equal(toolById("eurc-brief").assetCode, "EURC");
  assert.equal(toolById("nope"), null);
});

test("split payout is exact integer math", () => {
  assert.deepEqual(splitPayout("100000"), { seller: "80000", platform: "20000" });
  assert.deepEqual(splitPayout("100"), { seller: "80", platform: "20" });
  const odd = splitPayout("101");
  assert.equal(BigInt(odd.seller) + BigInt(odd.platform), 101n);
  assert.throws(() => splitPayout("0"));
});

test("sla breach on failure and deadline", () => {
  const tool = toolById("slow-report");
  assert.equal(evaluateSla(tool, 1600, true).breached, true);
  assert.equal(evaluateSla(tool, 100, false).breached, true);
  assert.equal(evaluateSla(tool, 100, true).breached, false);
});

test("record hash chain verifies and tamper breaks it", () => {
  const r = new StoreRecord();
  r.append("purchase_settled", { hash: "a" });
  r.append("refund_issued", { hash: "b" });
  assert.equal(r.verify(), true);
  r.entries[0].data.hash = "tampered";
  assert.equal(r.verify(), false);
  assert.equal(r.summary().customers, 0);
});

test("idempotency retry rejected with first hash", () => {
  const c = new IdempotencyClaims();
  assert.equal(c.claim("k1", "hash1").accepted, true);
  const retry = c.claim("k1", "hash2");
  assert.equal(retry.accepted, false);
  assert.equal(retry.firstSettlementHash, "hash1");
});
