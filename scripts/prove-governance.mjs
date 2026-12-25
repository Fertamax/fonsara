// Deterministic local proof for Fonsara spend governance, idempotency,
// and the payment indexer. No network, no keys, no funds move.
//
// What this proves, locally and repeatably:
//   (a) ten 0.1 payments against a 0.5 daily limit per asset plus payee
//       plus resource: five settle, five are governance-rejected, while
//       another payee and another resource still pass; a pending
//       reservation holds budget, releasing it frees budget, and spend
//       is committed only after a settlement hash is recorded; a global
//       per-asset limit also binds across payees.
//   (b) idempotency: the same claim at the same endpoint is rejected,
//       the same nonce at a different endpoint and resource is rejected,
//       a duplicate while the first is still pending is rejected, every
//       rejection returns the first settlement hash where one exists,
//       and no second settlement is recorded.
//   (c) the audit log and indexer hash chains verify, and tampering
//       with one entry breaks verification.
//   (d) the indexer records every event to JSONL, reloads it, and the
//       merchant summary matches an independent hand count.
//
// What this does not prove: anything onchain. Settlement hashes here
// are deterministic local stand-ins. The one onchain reference is read
// from evidence/arena-run.json, where replaying the same x402 payment
// signature on Stellar testnet was already rejected with status 402
// after the first settlement; this script runs no new payment.

import { createHash } from "node:crypto";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { OFFICIAL_TESTNET_USDC, paymentContext } from "../src/verifier.mjs";
import { AuditLog, PaymentGate, SpendGovernance } from "../src/governance.mjs";
import { PaymentIndexer } from "../src/indexer.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const evidenceDir = join(root, "evidence");
const indexerPath = join(evidenceDir, "governance-indexer.jsonl");
const proofPath = join(evidenceDir, "governance-proof.json");

// Public testnet addresses already published in evidence/arena-run.json,
// reused here only as payee fixtures. No secret is read anywhere.
const PAYEE_A = "GD2HIHCNFTCSJIYLT6BNBLWXHXQ4ESKLRFQAJJODVEVFB4EKGRFXPOMR";
const PAYEE_B = "GBT3Y6KXWWKX6P5AMZA2KI7XOAQ4ESWNGGSUIJM5TMP5GTY7WHKJ7M5V";
const PAYEE_C = PAYEE_B;
const ASSET = OFFICIAL_TESTNET_USDC.assetContract;
const DECIMALS = 7;
const AMOUNT_0_1 = "1000000"; // 0.1 in 7-decimal base units
const LIMIT_0_5 = "5000000"; // 0.5 in 7-decimal base units

let tick = 0;
const baseMs = Date.parse("2026-12-24T12:00:00.000Z");
const now = () => baseMs + (tick += 1) * 1000;

const checks = [];
function check(name, condition, detail) {
  checks.push({ name, pass: Boolean(condition), detail });
  console.log(`${condition ? "PASS" : "FAIL"} ${name} :: ${detail}`);
}
function localSettlementHash(label) {
  return createHash("sha256").update(`fonsara-local-settlement-${label}`).digest("hex");
}
function fmt(baseUnits) {
  const value = BigInt(baseUnits);
  const whole = value / 10n ** BigInt(DECIMALS);
  const frac = String(value % 10n ** BigInt(DECIMALS)).padStart(DECIMALS, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}
function contextFor({ payTo, resource, amount = AMOUNT_0_1, nonce }) {
  const url = `https://merchant.example${resource}`;
  return paymentContext(
    {
      network: "stellar:testnet",
      scheme: "exact",
      asset: ASSET,
      amount,
      payTo,
      nonce,
      expiresAt: "2026-12-25T00:00:00.000Z",
    },
    { endpoint: url, resource: { url, description: `resource ${resource}`, mimeType: "application/json" } },
  );
}

// Fresh indexer log for this proof run so counts are exact on re-runs.
rmSync(indexerPath, { force: true });
const indexer = new PaymentIndexer({ filePath: indexerPath, now });

// ---------- (a) spend governance: limit per asset + payee + resource ----------
const gateA = new PaymentGate({
  governance: new SpendGovernance({
    dailyLimitPerCombination: LIMIT_0_5,
    dailyLimitPerAsset: "20000000", // 2.0 global per asset, not the binding limit here
    now,
  }),
  indexer,
});

let settledA = 0;
let governanceRejectedA = 0;
for (let i = 1; i <= 10; i += 1) {
  const context = contextFor({ payTo: PAYEE_A, resource: "/official", nonce: `gov-${i}` });
  const authorized = gateA.authorizePayment(context);
  if (authorized.ok) {
    const recorded = gateA.recordSettlement(authorized.key, localSettlementHash(`gov-${i}`));
    if (recorded.ok) settledA += 1;
  } else if (authorized.stage === "governance") {
    governanceRejectedA += 1;
  }
}
check(
  "a1 ten 0.1 payments vs 0.5 limit per asset+payee+resource",
  settledA === 5 && governanceRejectedA === 5,
  `settled=${settledA} governanceRejected=${governanceRejectedA} of 10 attempts`,
);
const spentA = gateA.governance.spentFor({
  asset: ASSET, payTo: PAYEE_A, resource: "https://merchant.example/official",
});
check(
  "a2 committed spend stops exactly at the limit",
  spentA.committed === LIMIT_0_5 && spentA.reserved === "0" && spentA.remainingPerCombination === "0",
  `committed=${spentA.committed} (${fmt(spentA.committed)}) reserved=${spentA.reserved} remaining=${spentA.remainingPerCombination}`,
);

const otherPayee = gateA.authorizePayment(
  contextFor({ payTo: PAYEE_B, resource: "/official", nonce: "gov-other-payee" }),
);
const otherPayeeSettled = otherPayee.ok
  && gateA.recordSettlement(otherPayee.key, localSettlementHash("gov-other-payee")).ok;
check(
  "a3 a different payee still passes after the first payee hits the limit",
  otherPayeeSettled,
  `otherPayee authorized=${otherPayee.ok} settled=${Boolean(otherPayeeSettled)}`,
);

const otherResource = gateA.authorizePayment(
  contextFor({ payTo: PAYEE_A, resource: "/official-2", nonce: "gov-other-resource" }),
);
const otherResourceSettled = otherResource.ok
  && gateA.recordSettlement(otherResource.key, localSettlementHash("gov-other-resource")).ok;
check(
  "a4 the same payee on a different resource still passes",
  otherResourceSettled,
  `otherResource authorized=${otherResource.ok} settled=${Boolean(otherResourceSettled)}`,
);

// Reservation holds budget before settlement; spend commits only after a
// settlement hash exists; releasing a reservation frees the budget.
const hold = gateA.authorizePayment(
  contextFor({ payTo: PAYEE_C, resource: "/hold", amount: LIMIT_0_5, nonce: "gov-hold" }),
);
const holdSpent = gateA.governance.spentFor({
  asset: ASSET, payTo: PAYEE_C, resource: "https://merchant.example/hold",
});
check(
  "a5 authorized but unsettled payment reserves, does not commit",
  hold.ok && holdSpent.committed === "0" && holdSpent.reserved === LIMIT_0_5,
  `committed=${holdSpent.committed} reserved=${holdSpent.reserved} (${fmt(holdSpent.reserved)})`,
);
const blockedByReservation = gateA.authorizePayment(
  contextFor({ payTo: PAYEE_C, resource: "/hold", nonce: "gov-hold-2" }),
);
check(
  "a6 a pending reservation blocks spend beyond the limit",
  !blockedByReservation.ok && blockedByReservation.stage === "governance",
  `second authorize ok=${blockedByReservation.ok} stage=${blockedByReservation.stage}`,
);
const released = gateA.rejectPayment(hold.key, "signer aborted before signature, local proof");
const afterRelease = gateA.authorizePayment(
  contextFor({ payTo: PAYEE_C, resource: "/hold", nonce: "gov-hold-3" }),
);
const afterReleaseSettled = afterRelease.ok
  && gateA.recordSettlement(afterRelease.key, localSettlementHash("gov-hold-3")).ok;
const holdFinal = gateA.governance.spentFor({
  asset: ASSET, payTo: PAYEE_C, resource: "https://merchant.example/hold",
});
check(
  "a7 releasing the reservation frees budget, next payment settles",
  released.ok && afterReleaseSettled && holdFinal.committed === AMOUNT_0_1 && holdFinal.reserved === "0",
  `released=${released.ok} settled=${Boolean(afterReleaseSettled)} committed=${holdFinal.committed} reserved=${holdFinal.reserved}`,
);

// Global per-asset limit binds across payees even when each combination
// is far below its own limit. Separate gate, no indexer events.
const gateGlobal = new PaymentGate({
  governance: new SpendGovernance({
    dailyLimitPerCombination: "10000000", // 1.0 per combination
    dailyLimitPerAsset: "3000000", // 0.3 global per asset
    now,
  }),
});
const globalFirst = gateGlobal.authorizePayment(
  contextFor({ payTo: PAYEE_A, resource: "/official", amount: "2000000", nonce: "global-1" }),
);
if (globalFirst.ok) gateGlobal.recordSettlement(globalFirst.key, localSettlementHash("global-1"));
const globalSecond = gateGlobal.authorizePayment(
  contextFor({ payTo: PAYEE_B, resource: "/official", amount: "2000000", nonce: "global-2" }),
);
check(
  "a8 global per-asset limit rejects a second payee beyond 0.3 total",
  globalFirst.ok && !globalSecond.ok && globalSecond.stage === "governance"
    && globalSecond.reasons.join(" ").includes("global daily limit"),
  `first ok=${globalFirst.ok} second ok=${globalSecond.ok} reason=${globalSecond.reasons?.[0] ?? "none"}`,
);

// Daily rollover: the same combination is blocked on day one and free
// again on the next UTC day, with day-one spend kept in its own bucket.
let rolloverMs = Date.parse("2026-12-24T23:00:00.000Z");
const gateRollover = new PaymentGate({
  governance: new SpendGovernance({
    dailyLimitPerCombination: LIMIT_0_5,
    now: () => rolloverMs,
  }),
});
const dayOne = gateRollover.authorizePayment(
  contextFor({ payTo: PAYEE_A, resource: "/official", amount: LIMIT_0_5, nonce: "rollover-1" }),
);
if (dayOne.ok) gateRollover.recordSettlement(dayOne.key, localSettlementHash("rollover-1"));
const dayOneBlocked = gateRollover.authorizePayment(
  contextFor({ payTo: PAYEE_A, resource: "/official", nonce: "rollover-2" }),
);
rolloverMs = Date.parse("2026-12-25T01:00:00.000Z");
const dayTwo = gateRollover.authorizePayment(
  contextFor({ payTo: PAYEE_A, resource: "/official", nonce: "rollover-3" }),
);
const dayTwoSettled = dayTwo.ok
  && gateRollover.recordSettlement(dayTwo.key, localSettlementHash("rollover-3")).ok;
const dayOneBucket = gateRollover.governance.spentFor({
  asset: ASSET, payTo: PAYEE_A, resource: "https://merchant.example/official", day: "2026-12-24",
});
check(
  "a9 daily limit rolls over at UTC midnight, prior day bucket is kept",
  dayOne.ok && !dayOneBlocked.ok && dayTwoSettled && dayOneBucket.committed === LIMIT_0_5,
  `dayOne settled=${dayOne.ok} dayOne extra ok=${dayOneBlocked.ok} dayTwo settled=${Boolean(dayTwoSettled)} dayOneCommitted=${dayOneBucket.committed}`,
);

// ---------- (b) idempotency anti double-charge ----------
const gateB = new PaymentGate({
  governance: new SpendGovernance({
    dailyLimitPerCombination: LIMIT_0_5,
    dailyLimitPerAsset: "20000000",
    now,
  }),
  indexer,
});
const firstContext = contextFor({ payTo: PAYEE_A, resource: "/official", nonce: "idem-1" });
const first = gateB.authorizePayment(firstContext);
const firstHash = localSettlementHash("idem-1");
const firstSettled = first.ok && gateB.recordSettlement(first.key, firstHash).ok;

const replaySame = gateB.authorizePayment(firstContext);
check(
  "b1 replay at the same endpoint is rejected with the first settlement hash",
  firstSettled && !replaySame.ok && replaySame.stage === "idempotency"
    && replaySame.matchedBy === "key" && replaySame.settlementHash === firstHash,
  `replay ok=${replaySame.ok} matchedBy=${replaySame.matchedBy} settlementHash=${replaySame.settlementHash}`,
);

const crossEndpointContext = contextFor({
  payTo: PAYEE_A, resource: "/official-mirror", nonce: "idem-1",
});
const replayCross = gateB.authorizePayment(crossEndpointContext);
check(
  "b2 same nonce at a different endpoint and resource is rejected",
  !replayCross.ok && replayCross.stage === "idempotency"
    && replayCross.matchedBy === "nonce" && replayCross.settlementHash === firstHash
    && crossEndpointContext.digest !== firstContext.digest,
  `replay ok=${replayCross.ok} matchedBy=${replayCross.matchedBy} digestDiffers=${crossEndpointContext.digest !== firstContext.digest} settlementHash=${replayCross.settlementHash}`,
);

const pendingContext = contextFor({ payTo: PAYEE_A, resource: "/official", nonce: "idem-2" });
const pending = gateB.authorizePayment(pendingContext);
const pendingDuplicate = gateB.authorizePayment(pendingContext);
const pendingHash = localSettlementHash("idem-2");
const pendingSettled = pending.ok && gateB.recordSettlement(pending.key, pendingHash).ok;
check(
  "b3 duplicate while the first claim is still pending is rejected",
  pending.ok && !pendingDuplicate.ok && pendingDuplicate.status === "pending" && pendingSettled,
  `pending ok=${pending.ok} duplicate ok=${pendingDuplicate.ok} duplicateStatus=${pendingDuplicate.status} settled=${Boolean(pendingSettled)}`,
);

const reRecordSame = gateB.recordSettlement(first.key, firstHash);
const reRecordDifferent = gateB.recordSettlement(first.key, localSettlementHash("idem-1-second"));
const spentB = gateB.governance.spentFor({
  asset: ASSET, payTo: PAYEE_A, resource: "https://merchant.example/official",
});
check(
  "b4 no second settlement: same hash is a no-op, different hash refused, spend counted once per claim",
  reRecordSame.ok && reRecordSame.alreadySettled === true
    && !reRecordDifferent.ok && reRecordDifferent.settlementHash === firstHash
    && spentB.committed === "2000000",
  `reRecordSame alreadySettled=${reRecordSame.alreadySettled} reRecordDifferent ok=${reRecordDifferent.ok} committed=${spentB.committed} (${fmt(spentB.committed)} for 2 settled claims)`,
);

// ---------- manual verdict and local anchor events for the dashboard ----------
const arenaPath = join(evidenceDir, "arena-run.json");
const arena = existsSync(arenaPath) ? JSON.parse(readFileSync(arenaPath, "utf8")) : null;
const arenaReplay = arena?.results?.replaySameSignature ?? null;
indexer.record({
  type: "verdict",
  verdict: "BLOCKED",
  reasons: ["asset origin mismatch, local proof fixture mirroring the arena impostor verdict"],
  asset: arena?.impostorContract ?? "unknown-impostor-fixture",
  payTo: PAYEE_A,
  resource: "https://merchant.example/impostor",
  amount: AMOUNT_0_1,
  nonce: "verdict-fixture-1",
});
indexer.record({
  type: "anchor",
  status: "anchored-local",
  onchain: false,
  anchorHash: createHash("sha256").update(indexer.head).digest("hex"),
  note: "local hash anchor over the indexer chain head, not an onchain anchor",
});

// ---------- (c) hash chains verify, tampering fails ----------
const auditVerify = gateA.governance.audit.verify();
const tamperedAudit = gateA.governance.audit.entries.map((entry) => ({ ...entry, data: { ...entry.data } }));
const tamperTarget = tamperedAudit.find((entry) => entry.type === "spend-committed");
tamperTarget.data.amount = "1";
const tamperedAuditVerify = AuditLog.verifyChain(tamperedAudit);
check(
  "c1 audit log hash chain verifies and tampering one entry fails",
  auditVerify.ok && !tamperedAuditVerify.ok,
  `entries=${auditVerify.entries} head=${auditVerify.head} tampered ok=${tamperedAuditVerify.ok} atSeq=${tamperedAuditVerify.atSeq} reason=${tamperedAuditVerify.reason}`,
);

const indexerVerify = indexer.verify();
const tamperedEvents = indexer.events.map((event) => ({ ...event }));
const tamperedSettlement = tamperedEvents.find((event) => event.type === "settlement");
tamperedSettlement.amount = "999000000";
const tamperedIndexerVerify = PaymentIndexer.verifyChain(tamperedEvents);
check(
  "c2 indexer hash chain verifies and tampering one event fails",
  indexerVerify.ok && !tamperedIndexerVerify.ok,
  `events=${indexerVerify.events} head=${indexerVerify.head} tampered ok=${tamperedIndexerVerify.ok} atSeq=${tamperedIndexerVerify.atSeq} reason=${tamperedIndexerVerify.reason}`,
);

// ---------- (d) indexer counts and merchant summary ----------
const summary = indexer.merchantSummary();
const expected = {
  eventCount: 32,
  settledCount: 10,
  totalSettled: "10000000", // 1.0 across both gates
  verdictAllowed: 11,
  verdictBlocked: 1,
  blockedCount: 10, // 1 BLOCKED verdict + 3 replay + 6 governance
  replayRejectedCount: 3,
  governanceRejectedCount: 6,
  anchorCount: 1,
  onchainAnchorCount: 0,
};
check(
  "d1 merchant summary matches the hand count of every event",
  summary.eventCount === expected.eventCount
    && summary.settledCount === expected.settledCount
    && summary.totalSettledByAsset[ASSET] === expected.totalSettled
    && summary.verdictCounts.ALLOWED === expected.verdictAllowed
    && summary.verdictCounts.BLOCKED === expected.verdictBlocked
    && summary.blockedCount === expected.blockedCount
    && summary.replayRejectedCount === expected.replayRejectedCount
    && summary.governanceRejectedCount === expected.governanceRejectedCount
    && summary.anchorCount === expected.anchorCount
    && summary.onchainAnchorCount === expected.onchainAnchorCount,
  `events=${summary.eventCount} settled=${summary.settledCount} totalSettled=${summary.totalSettledByAsset[ASSET]} (${fmt(summary.totalSettledByAsset[ASSET])}) allowed=${summary.verdictCounts.ALLOWED} blockedVerdict=${summary.verdictCounts.BLOCKED} blocked=${summary.blockedCount} replayRejected=${summary.replayRejectedCount} governanceRejected=${summary.governanceRejectedCount} anchors=${summary.anchorCount} onchainAnchors=${summary.onchainAnchorCount}`,
);

const summaryA = indexer.merchantSummary(PAYEE_A);
check(
  "d2 per-merchant summary scopes to one payee",
  summaryA.settledCount === 8
    && summaryA.totalSettledByAsset[ASSET] === "8000000"
    && summaryA.blockedCount === 9
    && summaryA.replayRejectedCount === 3
    && summaryA.governanceRejectedCount === 5,
  `payeeA settled=${summaryA.settledCount} total=${summaryA.totalSettledByAsset[ASSET]} (${fmt(summaryA.totalSettledByAsset[ASSET])}) blocked=${summaryA.blockedCount} replayRejected=${summaryA.replayRejectedCount} governanceRejected=${summaryA.governanceRejectedCount} events=${summaryA.eventCount}`,
);

const reloaded = new PaymentIndexer({ filePath: indexerPath, now });
const reloadedSummary = reloaded.merchantSummary();
const queriedSettlements = reloaded.query({ payee: PAYEE_A, type: "settlement" });
const queriedBlocked = reloaded.query({ status: "BLOCKED" });
check(
  "d3 JSONL reload continues the chain and queries answer per payee, type, status",
  reloaded.verify().ok
    && reloadedSummary.eventCount === summary.eventCount
    && reloadedSummary.chainHead === summary.chainHead
    && queriedSettlements.length === 8
    && queriedBlocked.length === 1,
  `reloadedEvents=${reloadedSummary.eventCount} chainHeadMatches=${reloadedSummary.chainHead === summary.chainHead} payeeASettlements=${queriedSettlements.length} blockedVerdicts=${queriedBlocked.length}`,
);

const dashboard = indexer.merchantDashboard(PAYEE_A, { recentLimit: 5 });
check(
  "d4 dashboard data carries summary, per-resource rows, recent events",
  dashboard.summary.settledCount === 8
    && dashboard.byResource.length >= 3
    && dashboard.recentEvents.length === 5,
  `resources=${dashboard.byResource.map((row) => `${row.resource} settled=${row.settledCount} blocked=${row.blockedCount}`).join("; ")}`,
);

const snapshot = gateA.snapshot();
const snapshotRoundTrip = JSON.parse(JSON.stringify(snapshot));
check(
  "d5 governance snapshot exports as JSON with committed spend and audit head",
  snapshotRoundTrip.audit.verify.ok
    && snapshotRoundTrip.governance.combinations.some(
      (row) => row.payTo === PAYEE_A && row.committed === LIMIT_0_5,
    ),
  `combinations=${snapshotRoundTrip.governance.combinations.length} claims=${snapshotRoundTrip.idempotency.claims.length} auditEntries=${snapshotRoundTrip.audit.entries} auditHead=${snapshotRoundTrip.audit.head}`,
);

// ---------- onchain reference, read only ----------
check(
  "e1 arena testnet replay reference is present and was rejected after first settlement",
  arenaReplay != null && arenaReplay.status === 402
    && typeof arenaReplay.firstSettlementHash === "string"
    && arenaReplay.firstSettlementHash.length === 64,
  arenaReplay
    ? `source=evidence/arena-run.json recordedAt=${arena.recordedAt} replayStatus=${arenaReplay.status} firstSettlementHash=${arenaReplay.firstSettlementHash}`
    : "evidence/arena-run.json replaySameSignature missing",
);

const passed = checks.filter((entry) => entry.pass).length;
const proof = {
  product: "Fonsara",
  proof: "spend governance, idempotency anti double-charge, payment indexer",
  generatedAt: new Date().toISOString(),
  scope: {
    local: "All governance, idempotency, audit chain, and indexer checks in this file ran locally and deterministically with a fixed clock. Settlement hashes in the local checks are deterministic stand-ins, not transactions.",
    onchain: "No new payment was run. The only onchain reference is the earlier Stellar testnet arena run in evidence/arena-run.json, where replaying the same x402 payment signature after the first settlement was rejected with status 402.",
    mainnet: "No mainnet funds, keys, or signatures were used or claimed.",
  },
  parameters: {
    asset: ASSET,
    assetNote: "official Stellar testnet USDC contract, used as the asset identifier only",
    decimals: DECIMALS,
    amountPerPayment: AMOUNT_0_1,
    amountPerPaymentDisplay: fmt(AMOUNT_0_1),
    dailyLimitPerCombination: LIMIT_0_5,
    dailyLimitPerCombinationDisplay: fmt(LIMIT_0_5),
    payeeA: PAYEE_A,
    payeeB: PAYEE_B,
  },
  results: {
    governance: {
      attempts: 10,
      settled: settledA,
      governanceRejected: governanceRejectedA,
      committedAfterLimit: spentA.committed,
      otherPayeeSettled: Boolean(otherPayeeSettled),
      otherResourceSettled: Boolean(otherResourceSettled),
    },
    idempotency: {
      sameEndpointReplayRejected: !replaySame.ok,
      crossEndpointSameNonceRejected: !replayCross.ok,
      pendingDuplicateRejected: !pendingDuplicate.ok,
      firstSettlementHashReturned: replaySame.settlementHash === firstHash
        && replayCross.settlementHash === firstHash,
      committedForTwoSettledClaims: spentB.committed,
    },
    merchantSummary: summary,
    merchantSummaryPayeeA: summaryA,
    audit: {
      gateAEntries: auditVerify.entries,
      gateAHead: auditVerify.head,
      tamperDetected: !tamperedAuditVerify.ok,
    },
    indexer: {
      file: "evidence/governance-indexer.jsonl",
      events: indexerVerify.events,
      head: indexerVerify.head,
      tamperDetected: !tamperedIndexerVerify.ok,
    },
    arenaReference: arenaReplay
      ? {
          source: "evidence/arena-run.json",
          recordedAt: arena.recordedAt,
          network: arena.network,
          replayStatus: arenaReplay.status,
          firstSettlementHash: arenaReplay.firstSettlementHash,
        }
      : null,
  },
  checks,
  passed,
  total: checks.length,
  claimBoundaries: [
    "Governance and idempotency state is local and in-process, with JSON snapshot export. It is not an onchain control and does not survive a process restart unless the caller persists the snapshot or the indexer JSONL.",
    "Spend commits only when recordSettlement receives a settlement hash. This module does not verify that hash onchain; settlement verification belongs to the x402 and Stellar evidence flow.",
    "The indexer records events Fonsara itself produced. It is not a chain indexer and does not read Horizon or RPC.",
    "The anchor event in this proof is a local hash anchor with onchain false. No onchain anchor is claimed.",
    "Cross-endpoint replay protection requires the nonce in the payment context; authorizePayment fails closed without one.",
  ],
};
writeFileSync(proofPath, `${JSON.stringify(proof, null, 2)}\n`, "utf8");
console.log(`\n${passed}/${checks.length} checks passed`);
console.log(`evidence written: evidence/governance-proof.json, evidence/governance-indexer.jsonl`);
if (passed !== checks.length) process.exit(1);
