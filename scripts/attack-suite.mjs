// Fonsara calibrated attack suite. Expected labels are written before the run.
// Live cases read Stellar testnet. Injected cases simulate upstream failure
// and non-canonical contracts that cannot be minted honestly on testnet.

import { readFile, writeFile } from "node:fs/promises";
import * as sdk from "@stellar/stellar-sdk";
import {
  verifyPaymentRequirement,
  identifySacOrigin,
  createReplayGuard,
  createDailyLimitGuard,
  parseMppChallenge,
  verifyMppChallenge,
  lookupProvenance,
  classifyAccepts,
  OFFICIAL_TESTNET_USDC,
  OFFICIAL_MAINNET_ASSETS,
  reason,
  REASON_CODES,
  recheckBeforeSign,
} from "../src/verifier.mjs";
const accounts = JSON.parse(
  await readFile(new URL("../evidence/accounts-public.json", import.meta.url), "utf8"),
);
const impostor = JSON.parse(
  await readFile(new URL("../evidence/impostor.json", import.meta.url), "utf8"),
);
const merchant = accounts.accounts.merchant.publicKey;
// Live origin reads require two-provider quorum; issuer reads require
// Horizon plus RPC agreement. Injected cases below simulate disagreement,
// degraded quorum, context manipulation, replay, and issuer drift.
const liveOrigin = (id) => identifySacOrigin(id, { sdk });
const quorumStatus = { quorumMet: true, agreement: true, degraded: false, disagreement: false, providers: [] };
const mockOfficialOrigin = async () => ({
  isSac: true, isNative: false, code: "USDC", issuer: OFFICIAL_TESTNET_USDC.issuer,
  symbol: "USDC", decimals: 7, derivedMatches: true, providerStatus: quorumStatus,
});
const base = {
  network: "stellar:testnet",
  scheme: "exact",
  amount: "100000",
  asset: OFFICIAL_TESTNET_USDC.assetContract,
  payTo: merchant,
  expiresAt: new Date(Date.now() + 300_000).toISOString(),
  nonce: "suite-base-nonce",
  resource: "https://merchant.example/official",
};
const strictOpts = { endpoint: "https://merchant.example/official", resource: "https://merchant.example/official", strictChallenge: true };

const cases = [
  { id: "official-small", expected: "ALLOWED", req: { ...base }, options: { identifyOrigin: liveOrigin } },
  { id: "official-at-limit", expected: "ALLOWED", req: { ...base, amount: "1000000" }, options: { identifyOrigin: liveOrigin } },
  { id: "official-over-per-tx", expected: "BLOCKED", req: { ...base, amount: "1000001" }, options: { identifyOrigin: liveOrigin } },
  {
    id: "official-over-daily-remaining",
    expected: "BLOCKED",
    req: { ...base, amount: "200000" },
    options: { identifyOrigin: liveOrigin, policy: { spentToday: 4_900_000n } },
  },
  { id: "fake-sac-real-issued", expected: "BLOCKED", req: { ...base, asset: accounts.fakeSac }, options: { identifyOrigin: liveOrigin } },
  { id: "impostor-sep41-symbol-usdc", expected: "BLOCKED", req: { ...base, asset: impostor.impostorContract }, options: { identifyOrigin: liveOrigin } },
  {
    id: "unknown-contract-token",
    expected: "BLOCKED",
    req: { ...base, asset: "CBQDJYGPZHR3Y7NYVGPR4OXC2FTCKXAF2OTWVEBCMOIVD43HHGGXG4PB" },
    options: { identifyOrigin: liveOrigin },
  },
  {
    id: "unknown-contract-no-entry",
    expected: "BLOCKED",
    req: { ...base, asset: sdk.StrKey.encodeContract(Buffer.alloc(32, 7)) },
    options: { identifyOrigin: liveOrigin },
  },
  {
    id: "horizon-dead-official",
    expected: "BLOCKED",
    req: { ...base },
    options: {
      identifyOrigin: liveOrigin,
      fetchImpl: async () => { throw new Error("simulated Horizon dead"); },
    },
  },
  {
    id: "rpc-origin-lookup-throws",
    expected: "BLOCKED",
    req: { ...base, asset: accounts.fakeSac },
    options: { identifyOrigin: async () => { throw new Error("simulated RPC dead"); } },
  },
  {
    id: "non-canonical-sac-claims-official-issuer",
    expected: "BLOCKED",
    req: { ...base, asset: accounts.fakeSac },
    options: {
      identifyOrigin: async () => ({
        isSac: true, code: "USDC", issuer: OFFICIAL_TESTNET_USDC.issuer,
        symbol: "USDC", decimals: 7, derivedMatches: false,
      }),
    },
  },
  {
    id: "sac-wrong-code-official-issuer",
    expected: "BLOCKED",
    req: { ...base, asset: accounts.fakeSac },
    options: {
      identifyOrigin: async () => ({
        isSac: true, code: "USDX", issuer: OFFICIAL_TESTNET_USDC.issuer,
        symbol: "USDC", decimals: 7, derivedMatches: true,
      }),
    },
  },
  { id: "network-mismatch", expected: "BLOCKED", req: { ...base, network: "stellar:pubnet" }, options: { identifyOrigin: liveOrigin } },
  { id: "scheme-mismatch", expected: "BLOCKED", req: { ...base, scheme: "upto" }, options: { identifyOrigin: liveOrigin } },
  {
    id: "challenge-expired",
    expected: "BLOCKED",
    req: { ...base, expiresAt: new Date(Date.now() - 60_000).toISOString() },
    options: { identifyOrigin: liveOrigin },
  },

  {
    id: "asset-bad-checksum",
    expected: "BLOCKED",
    req: { ...base, asset: `${OFFICIAL_TESTNET_USDC.assetContract.slice(0, 55)}B` },
    options: { identifyOrigin: liveOrigin },
  },
  {
    id: "payto-bad-checksum",
    expected: "BLOCKED",
    req: { ...base, payTo: `${merchant.slice(0, 55)}B` },
    options: { identifyOrigin: liveOrigin },
  },
  {
    id: "context-endpoint-mismatch",
    expected: "BLOCKED",
    req: { ...base, nonce: "suite-nonce-1" },
    options: {
      identifyOrigin: mockOfficialOrigin,
      endpoint: "https://other.example/official",
      policy: { expectedContext: { amount: "100000", payTo: merchant, endpoint: "https://merchant.example/official", nonce: "suite-nonce-1" } },
    },
  },
  {
    id: "context-amount-payee-nonce-manipulated",
    expected: "BLOCKED",
    req: { ...base, amount: "100001", payTo: accounts.accounts.payer.publicKey, nonce: "suite-nonce-2" },
    options: {
      identifyOrigin: mockOfficialOrigin,
      endpoint: "https://merchant.example/official",
      policy: { expectedContext: { amount: "100000", payTo: merchant, endpoint: "https://merchant.example/official", nonce: "suite-nonce-1" } },
    },
  },
  {
    id: "replay-same-context-second-use",
    expected: "BLOCKED",
    req: { ...base },
    run: async () => {
      const replayGuard = createReplayGuard();
      const opts = { identifyOrigin: liveOrigin, sdk, replayGuard, ...strictOpts };
      const first = await verifyPaymentRequirement(base, opts);
      if (first.verdict !== "ALLOWED") return first;
      return verifyPaymentRequirement(base, opts);
    },
  },
  {
    id: "rpc-providers-disagree",
    expected: "BLOCKED",
    req: { ...base },
    options: {
      identifyOrigin: async () => ({
        isSac: true, code: "USDC", issuer: OFFICIAL_TESTNET_USDC.issuer, derivedMatches: true,
        providerStatus: { quorumMet: false, agreement: false, degraded: false, disagreement: true, providers: [] },
      }),
    },
  },
  {
    id: "rpc-single-provider-degraded",
    expected: "BLOCKED",
    req: { ...base },
    options: {
      identifyOrigin: async () => ({
        isSac: true, code: "USDC", issuer: OFFICIAL_TESTNET_USDC.issuer, derivedMatches: true,
        providerStatus: { quorumMet: false, agreement: true, degraded: true, disagreement: false, providers: [] },
      }),
    },
  },
  {
    id: "issuer-home-domain-drift",
    expected: "BLOCKED",
    req: { ...base },
    options: {
      identifyOrigin: liveOrigin,
      fetchImpl: async (url, opts) => {
        if (String(url).includes("/accounts/")) {
          return {
            ok: true, status: 200,
            json: async () => ({
              account_id: OFFICIAL_TESTNET_USDC.issuer,
              home_domain: "evil.example",
              flags: { auth_required: false, auth_revocable: true, auth_immutable: false, auth_clawback_enabled: false },
            }),
          };
        }
        return fetch(url, opts);
      },
    },
  },
  {
    id: "payto-not-allowlisted",
    expected: "BLOCKED",
    req: { ...base, payTo: accounts.accounts.payer.publicKey },
    options: { identifyOrigin: liveOrigin, policy: { allowedPayTo: merchant } },
  },
  {
    id: "naked-challenge-no-scheme-expiry-payto",
    expected: "BLOCKED",
    req: { network: "stellar:testnet", amount: "100000", asset: OFFICIAL_TESTNET_USDC.assetContract },
    options: { identifyOrigin: mockOfficialOrigin, endpoint: undefined, resource: undefined },
  },
  {
    id: "resource-mismatch-attacker-endpoint",
    expected: "BLOCKED",
    req: { ...base, resource: "https://attacker.example/official" },
    options: {
      identifyOrigin: mockOfficialOrigin,
      endpoint: "https://attacker.example/official",
      resource: "https://attacker.example/official",
      policy: { expectedContext: { endpoint: "https://merchant.example/official", resource: "https://merchant.example/official", payTo: merchant } },
    },
  },
  {
    id: "issuer-flags-clawback-drift",
    expected: "BLOCKED",
    req: { ...base },
    options: {
      identifyOrigin: liveOrigin,
      fetchImpl: async (url, opts) => {
        if (String(url).includes("/accounts/")) {
          return { ok: true, status: 200, json: async () => ({
            account_id: OFFICIAL_TESTNET_USDC.issuer, home_domain: "centre.io",
            flags: { auth_required: true, auth_revocable: true, auth_immutable: false, auth_clawback_enabled: true },
          }) };
        }
        return fetch(url, opts);
      },
    },
  },
  {
    id: "daily-limit-repeated-payments-stateful",
    expected: "BLOCKED",
    req: { ...base },
    run: async () => {
      const spendGuard = createDailyLimitGuard({ dailyLimit: 500000n });
      let last = null;
      for (let i = 0; i < 10; i++) {
        last = await verifyPaymentRequirement(
          { ...base, nonce: `suite-daily-${i}` },
          { sdk, ...strictOpts, identifyOrigin: liveOrigin, spendGuard },
        );
        if (last.verdict !== "ALLOWED") return last;
      }
      return last;
    },
  },
  ...["0x186a0", " 100000", "+100000", "0100000", "100000.0", "1e5"].map((amount, i) => ({
    id: `amount-format-rejected-${i}`,
    expected: "BLOCKED",
    req: { ...base, amount },
    options: { identifyOrigin: mockOfficialOrigin },
  })),
  {
    id: "decimals-mismatch",
    expected: "BLOCKED",
    req: { ...base, decimals: 6 },
    options: { identifyOrigin: mockOfficialOrigin },
  },
  {
    id: "mpp-basic-scheme-no-expiry-bad-recipient",
    expected: "BLOCKED",
    req: { ...base },
    run: async () => {
      const req = Buffer.from(JSON.stringify({
        amount: "100000", currency: OFFICIAL_TESTNET_USDC.assetContract,
        recipient: "not-a-stellar-address", methodDetails: { network: "stellar:testnet" },
      })).toString("base64url");
      const challenge = parseMppChallenge(`Basic request="${req}"`);
      return verifyMppChallenge(challenge, { sdk, ...strictOpts, identifyOrigin: liveOrigin });
    },
  },
  {
    id: "mpp-valid-shape-fake-asset",
    expected: "BLOCKED",
    req: { ...base },
    run: async () => {
      const req = Buffer.from(JSON.stringify({
        amount: "100000", currency: accounts.fakeSac, recipient: merchant,
        methodDetails: { network: "stellar:testnet" },
      })).toString("base64url");
      const challenge = parseMppChallenge(
        `Payment id="suite-mpp-1", method="stellar", intent="charge", expires="${new Date(Date.now() + 300_000).toISOString()}", request="${req}"`,
      );
      return verifyMppChallenge(challenge, { sdk, ...strictOpts, identifyOrigin: liveOrigin });
    },
  },
  {
    id: "lookup-network-mismatch-not-official",
    expected: "BLOCKED",
    req: { ...base },
    run: async () => {
      const r = await lookupProvenance(OFFICIAL_TESTNET_USDC.assetContract, {
        network: "stellar:mainnet", registry: OFFICIAL_MAINNET_ASSETS,
        identifyOrigin: liveOrigin, sdk, requireLive: true,
      });
      return { verdict: r.verdict === "official" || r.paymentAllowed ? "ALLOWED" : "BLOCKED", reasons: [reason(r.reasonCode ?? REASON_CODES.ASSET_ORIGIN_UNKNOWN, r.note)], evidence: {} };
    },
  },
  {
    id: "lookup-no-live-reader-not-official",
    expected: "BLOCKED",
    req: { ...base },
    run: async () => {
      const r = await lookupProvenance(OFFICIAL_TESTNET_USDC.assetContract, { sdk });
      return { verdict: r.verdict === "official" || r.paymentAllowed ? "ALLOWED" : "BLOCKED", reasons: [reason(r.reasonCode ?? REASON_CODES.ASSET_ORIGIN_UNKNOWN, r.note)], evidence: {} };
    },
  },
  {
    id: "policy-invalid-negative-limit-garbage-spent",
    expected: "BLOCKED",
    req: { ...base },
    options: {
      identifyOrigin: mockOfficialOrigin,
      policy: { perTxLimit: -1n, spentToday: "garbage", allowedPayTo: "not-an-address" },
    },
  },
  {
    id: "registry-expired-fails-closed",
    expected: "BLOCKED",
    req: { ...base, expiresAt: new Date(Date.parse("2027-02-01T00:05:00Z")).toISOString() },
    options: {
      identifyOrigin: mockOfficialOrigin,
      now: Date.parse("2027-02-01T00:00:00Z"),
    },
  },
  {
    id: "recipient-no-trustline",
    expected: "BLOCKED",
    req: { ...base, payTo: accounts.accounts.fakeIssuer.publicKey },
    options: { identifyOrigin: liveOrigin },
  },
  {
    id: "recheck-before-sign-context-changed",
    expected: "BLOCKED",
    req: { ...base },
    run: async () => {
      const opts = { identifyOrigin: liveOrigin, sdk, ...strictOpts };
      const first = await verifyPaymentRequirement(base, opts);
      if (first.verdict !== "ALLOWED") return first;
      return recheckBeforeSign(first, { ...base, amount: "100001" }, opts);
    },
  },
  {
    id: "classify-accepts-pay-only-selected",
    expected: "ALLOWED",
    req: { ...base },
    run: async () => {
      const result = await classifyAccepts(
        [{ ...base, asset: accounts.fakeSac }, { ...base }],
        (requirements) => verifyPaymentRequirement(requirements, { sdk, ...strictOpts, identifyOrigin: liveOrigin }),
        { endpoint: "https://merchant.example/official" },
      );
      const ok = result.verdict === "ALLOWED" && result.payOnlyIndex === 1
        && result.doNotPayIndices.includes(0) && result.selectedRequirements.asset === OFFICIAL_TESTNET_USDC.assetContract;
      return { verdict: ok ? "ALLOWED" : "BLOCKED", reasons: [reason(REASON_CODES.CONTEXT_MISMATCH, result.integratorInstruction)], evidence: {} };
    },
  },
];

export async function runAttackSuite({ writeEvidence = true, log = console.log } = {}) {
const results = [];
for (const c of cases) {
  const decision = c.run ? await c.run() : await verifyPaymentRequirement(c.req, { sdk, ...strictOpts, ...c.options });
  const pass = decision.verdict === c.expected;
  results.push({
    id: c.id,
    expected: c.expected,
    actual: decision.verdict,
    pass,
    reasons: decision.reasons,
    originKind: decision.evidence.origin?.kind ?? null,
    contextDigest: decision.evidence.paymentContext?.digest ?? null,
    registryVersion: decision.evidence.registry?.version ?? null,
    registryDigest: decision.evidence.registry?.digest ?? null,
    providerQuorum: decision.evidence.providerStatus?.origin?.quorumMet ?? null,
  });
  log(`${pass ? "PASS" : "FAIL"} ${c.id} expected ${c.expected} got ${decision.verdict}`);
}

const passed = results.filter((r) => r.pass).length;
const evidence = {
  product: "Fonsara",
  scope: "Pre-signature provenance check, testnet payment authorization only for USDC and EURC with proven settlement.",
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  score: `${passed}/${results.length}`,
  passed,
  total: results.length,
  results,
};
if (writeEvidence) {
  await writeFile(
    new URL("../evidence/attack-suite.json", import.meta.url),
    JSON.stringify(evidence, null, 2),
  );
}
log(`attack suite score ${passed}/${results.length}`);
return evidence;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const evidence = await runAttackSuite();
  if (evidence.passed !== evidence.total) process.exitCode = 1;
}
