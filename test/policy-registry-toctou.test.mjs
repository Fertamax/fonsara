// Offline tests for policy validation, registry governance, recipient
// trustline checks, verdict expiry, and recheck-before-sign.
// No network: origin and Horizon reads are mocked.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  verifyPaymentRequirement,
  validatePolicy,
  createDailyLimitGuard,
  fetchRecipientTrustline,
  assertVerdictFresh,
  recheckBeforeSign,
  lookupProvenance,
  cctpPreflight,
  verifyMppChallenge,
  verifySettlementEvidence,
  validateRegistry,
  registryStatus,
  OFFICIAL_TESTNET_USDC,
  OFFICIAL_MAINNET_ASSETS,
  REGISTRY_CHANGELOG,
  REGISTRY_GOVERNANCE,
  REASON_CODES,
  FonsaraError,
} from "../src/verifier.mjs";

const PAY_TO = "GD2HIHCNFTCSJIYLT6BNBLWXHXQ4ESKLRFQAJJODVEVFB4EKGRFXPOMR";
const NOW = Date.parse("2026-12-24T12:00:00.000Z");
const req = {
  network: "stellar:testnet", scheme: "exact", amount: "100000",
  asset: OFFICIAL_TESTNET_USDC.assetContract, payTo: PAY_TO,
  expiresAt: new Date(NOW + 300_000).toISOString(), nonce: "toctou-1",
  resource: "https://merchant.example/official",
};
const identifyOrigin = async () => ({
  isSac: true, isNative: false, code: "USDC",
  issuer: OFFICIAL_TESTNET_USDC.issuer, symbol: "USDC", decimals: 7,
  derivedMatches: true,
  providerStatus: { quorumMet: true, agreement: true, degraded: false, disagreement: false, providers: [] },
});

function horizonFetch({ trustline = {}, recipientStatus = 200 } = {}) {
  return async (url) => {
    const u = String(url);
    if (u.includes(`/accounts/${PAY_TO}`)) {
      if (recipientStatus !== 200) {
        return { ok: false, status: recipientStatus, json: async () => ({}) };
      }
      return {
        ok: true, status: 200,
        json: async () => ({
          account_id: PAY_TO,
          balances: trustline === null ? [] : [{
            asset_code: "USDC", asset_issuer: OFFICIAL_TESTNET_USDC.issuer,
            balance: "0.0600000", limit: "922337203685.4775807",
            is_authorized: true, is_authorized_to_maintain_liabilities: true,
            ...trustline,
          }],
        }),
      };
    }
    if (u.includes("/accounts/")) {
      return {
        ok: true, status: 200,
        json: async () => ({
          account_id: OFFICIAL_TESTNET_USDC.issuer,
          home_domain: "centre.io",
          flags: {
            auth_required: false, auth_revocable: true,
            auth_immutable: false, auth_clawback_enabled: false,
          },
        }),
      };
    }
    throw new Error(`unexpected fetch ${u}`);
  };
}
const verifyOpts = (over = {}) => ({
  identifyOrigin,
  fetchImpl: horizonFetch(),
  endpoint: "https://merchant.example/official",
  resource: "https://merchant.example/official",
  now: NOW,
  policy: { requireProviderQuorum: false },
  ...over,
});

test("policy rejects negative and zero limits", () => {
  for (const policy of [{ perTxLimit: -1n }, { perTxLimit: 0n }, { dailyLimit: "-5" }, { dailyLimit: 0 }]) {
    const v = validatePolicy(policy);
    assert.equal(v.ok, false, JSON.stringify(policy, (_, x) => String(x)));
    assert.equal(v.reasons[0].code, REASON_CODES.POLICY_INVALID);
  }
});

test("policy rejects garbage spentToday", () => {
  for (const spentToday of [-1n, "0x10", " 5", 1.5, null, {}]) {
    assert.equal(validatePolicy({ spentToday }).ok, false, String(spentToday));
  }
  assert.equal(validatePolicy({ spentToday: "4900000" }).policy.spentToday, 4900000n);
});

test("policy rejects invalid allowedPayTo and unknown keys", () => {
  assert.equal(validatePolicy({ allowedPayTo: "not-an-address" }).ok, false);
  assert.equal(validatePolicy({ allowedPayTo: PAY_TO }).ok, true);
  assert.equal(validatePolicy({ perTxLimt: 5n }).ok, false);
  assert.equal(validatePolicy({ strictChallenge: "yes" }).ok, false);
});

test("policy rejects malformed expectedContext and endpoints", () => {
  assert.equal(validatePolicy({ expectedContext: { amount: "0x10" } }).ok, false);
  assert.equal(validatePolicy({ expectedContext: { payTo: "nope" } }).ok, false);
  assert.equal(validatePolicy({ expectedContext: { nonce: "" } }).ok, false);
  assert.equal(validatePolicy({ allowedEndpoints: ["not a url"] }).ok, false);
  assert.equal(validatePolicy({ allowedEndpoints: [] }).ok, false);
  assert.equal(validatePolicy({ verdictTtlMs: 10 * 60_000 }).ok, false);
});

test("invalid policy blocks verdict with code and no upstream read", async () => {
  let originReads = 0;
  const decision = await verifyPaymentRequirement(req, verifyOpts({
    identifyOrigin: async () => { originReads++; return identifyOrigin(); },
    policy: { perTxLimit: -100n, spentToday: "garbage", allowedPayTo: "nope" },
  }));
  assert.equal(decision.verdict, "BLOCKED");
  assert.ok(decision.reasons.every((r) => r.code === REASON_CODES.POLICY_INVALID));
  assert.equal(originReads, 0);
});

test("daily limit guard constructor throws coded error", () => {
  assert.throws(
    () => createDailyLimitGuard({ dailyLimit: -1n }),
    (err) => err instanceof FonsaraError && err.code === REASON_CODES.POLICY_INVALID,
  );
  assert.throws(() => createDailyLimitGuard({ spentToday: "0x10" }), FonsaraError);
});

test("registry is internally valid and governed", () => {
  assert.deepEqual(validateRegistry(), []);
  assert.equal(REGISTRY_GOVERNANCE.signed, false);
  assert.ok(REGISTRY_GOVERNANCE.reviewProcess.length >= 4);
  assert.ok(REGISTRY_CHANGELOG.length >= 2);
  assert.equal(registryStatus(NOW).expired, false);
  assert.equal(registryStatus(Date.parse("2027-02-01T00:00:00Z")).expired, true);
});

test("risky mainnet assets are labeled and never paymentAllowed", () => {
  const byCode = Object.fromEntries(OFFICIAL_MAINNET_ASSETS.map((a) => [a.assetCode, a]));
  for (const code of ["BENJI", "YLDS", "MGUSD", "USDY", "USDT0", "EURAU"]) {
    assert.equal(byCode[code].paymentAllowed, false, code);
    assert.ok(byCode[code].riskClass && byCode[code].riskLabel, code);
  }
  assert.match(byCode.BENJI.riskLabel, /fund share/);
  assert.match(byCode.YLDS.riskLabel, /[Yy]ield-bearing/);
  assert.match(byCode.MGUSD.riskLabel, /[Pp]ermissioned/);
  assert.match(byCode.USDT0.riskLabel, /[Bb]ridged/);
  assert.match(byCode.EURAU.riskLabel, /SEP-41/);
  assert.ok(OFFICIAL_MAINNET_ASSETS.every((a) => a.paymentAllowed === false));
});

test("expired registry blocks verdict and lookup", async () => {
  const later = Date.parse("2027-02-01T00:00:00Z");
  const decision = await verifyPaymentRequirement(
    { ...req, expiresAt: new Date(later + 300_000).toISOString() },
    verifyOpts({ now: later }),
  );
  assert.equal(decision.verdict, "BLOCKED");
  assert.equal(decision.reasons[0].code, REASON_CODES.REGISTRY_EXPIRED);
  const lookup = await lookupProvenance(OFFICIAL_TESTNET_USDC.assetContract, {
    identifyOrigin, now: later,
  });
  assert.equal(lookup.verdict, "unknown");
  assert.equal(lookup.reasonCode, REASON_CODES.REGISTRY_EXPIRED);
  assert.equal(lookup.paymentAllowed, false);
});

test("recipient trustline missing, frozen, limit, unreadable fail closed", async () => {
  const entry = { ...OFFICIAL_TESTNET_USDC, assetCode: "USDC" };
  const missing = await fetchRecipientTrustline(PAY_TO, entry, 100000n, {
    fetchImpl: horizonFetch({ trustline: null }),
  });
  assert.equal(missing.reasons[0].code, REASON_CODES.RECIPIENT_TRUSTLINE_MISSING);
  const frozen = await fetchRecipientTrustline(PAY_TO, entry, 100000n, {
    fetchImpl: horizonFetch({ trustline: { is_authorized: false } }),
  });
  assert.equal(frozen.reasons[0].code, REASON_CODES.RECIPIENT_TRUSTLINE_FROZEN);
  const limit = await fetchRecipientTrustline(PAY_TO, entry, 100000n, {
    fetchImpl: horizonFetch({ trustline: { balance: "0.9999999", limit: "1.0000000" } }),
  });
  assert.equal(limit.reasons[0].code, REASON_CODES.RECIPIENT_TRUSTLINE_LIMIT);
  const unreadable = await fetchRecipientTrustline(PAY_TO, entry, 100000n, {
    fetchImpl: horizonFetch({ recipientStatus: 404 }),
  });
  assert.equal(unreadable.reasons[0].code, REASON_CODES.RECIPIENT_UNREADABLE);
});

test("frozen recipient trustline blocks the payment verdict", async () => {
  const decision = await verifyPaymentRequirement(req, verifyOpts({
    fetchImpl: horizonFetch({ trustline: { is_authorized: false } }),
  }));
  assert.equal(decision.verdict, "BLOCKED");
  assert.ok(decision.reasons.some((r) => r.code === REASON_CODES.RECIPIENT_TRUSTLINE_FROZEN));
  assert.equal(decision.evidence.recipientTrustline.trustline.isAuthorized, false);
});

test("allowed verdict binds resource nonce amount payTo expiry", async () => {
  const decision = await verifyPaymentRequirement(req, verifyOpts());
  assert.equal(decision.verdict, "ALLOWED", JSON.stringify(decision.reasons));
  const b = decision.evidence.binding;
  assert.equal(b.resource, req.resource);
  assert.equal(b.nonce, req.nonce);
  assert.equal(b.amount, req.amount);
  assert.equal(b.payTo, PAY_TO);
  assert.equal(b.challengeExpiresAt, req.expiresAt);
  assert.equal(Date.parse(decision.verdictExpiresAt) - NOW, 30_000);
});

test("assertVerdictFresh catches stale and changed context", async () => {
  const decision = await verifyPaymentRequirement(req, verifyOpts());
  assert.equal(assertVerdictFresh(decision, req, { now: NOW + 1_000, endpoint: req.resource, resource: req.resource }).ok, true);
  const stale = assertVerdictFresh(decision, req, { now: NOW + 31_000, endpoint: req.resource, resource: req.resource });
  assert.equal(stale.ok, false);
  assert.equal(stale.reasons[0].code, REASON_CODES.VERDICT_STALE);
  const changed = assertVerdictFresh(decision, { ...req, amount: "100001" }, { now: NOW + 1_000, endpoint: req.resource, resource: req.resource });
  assert.equal(changed.ok, false);
  assert.equal(changed.reasons[0].code, REASON_CODES.VERDICT_CONTEXT_CHANGED);
});

test("recheckBeforeSign allows unchanged and blocks changed or stale", async () => {
  const decision = await verifyPaymentRequirement(req, verifyOpts());
  const ok = await recheckBeforeSign(decision, req, verifyOpts({ now: NOW + 5_000 }));
  assert.equal(ok.verdict, "ALLOWED", JSON.stringify(ok.reasons));
  const changed = await recheckBeforeSign(
    decision, { ...req, payTo: OFFICIAL_TESTNET_USDC.issuer },
    verifyOpts({ now: NOW + 5_000 }),
  );
  assert.equal(changed.verdict, "BLOCKED");
  assert.ok(changed.reasons.some((r) => r.code === REASON_CODES.VERDICT_CONTEXT_CHANGED));
  const stale = await recheckBeforeSign(decision, req, verifyOpts({ now: NOW + 31_000 }));
  assert.equal(stale.verdict, "BLOCKED");
  assert.ok(stale.reasons.some((r) => r.code === REASON_CODES.VERDICT_STALE));
});

test("cctp, mpp, settlement reasons are coded objects", async () => {
  const cctp = cctpPreflight({
    network: "stellar:testnet", spender: "nope", burnToken: "nope",
    destinationDomain: 27, amount: "0x10",
  });
  assert.ok(cctp.reasons.length > 0);
  assert.ok(cctp.reasons.every((r) => typeof r.code === "string" && typeof r.message === "string"));
  const mpp = await verifyMppChallenge(null, { now: NOW });
  assert.equal(mpp.reasons[0].code, REASON_CODES.MPP_CHALLENGE_UNREADABLE);
  const settlement = await verifySettlementEvidence({ hash: "xyz", sdk: {}, expected: {} });
  assert.equal(settlement.reasons[0].code, REASON_CODES.SETTLEMENT_HASH_INVALID);
});

test("package is 0.1.0 with types and zero runtime dependencies", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.version, "0.1.0");
  assert.equal(pkg.main, "src/guard-client.mjs");
  assert.equal(pkg.types, "src/guard-client.d.ts");
  assert.equal(pkg.exports["."].types, "./src/guard-client.d.ts");
  assert.equal(pkg.exports["./legacy-provenance"].types, "./src/verifier.d.ts");
  assert.equal(pkg.dependencies, undefined);
  assert.match(pkg.description, /Attested Collateral Guard/);
  assert.match(pkg.description, /no paying customers yet/);
  assert.doesNotMatch(pkg.description, /two (different )?(project|types)|type one|type two|hackathon/i);
});
