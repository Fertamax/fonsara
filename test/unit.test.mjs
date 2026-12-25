// Fonsara offline unit tests. No network, no wallet, no payment.
// Covers the 24 Dec 2026 audit fixes with mocked providers: exact XDR
// origin parsing against decoys, StrKey checksums, two-provider quorum,
// timeouts, payment context binding, replay guard, registry digest, and
// the unsigned receipt label.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as sdk from "@stellar/stellar-sdk";
import {
  identifySacOrigin,
  parseSacOriginEntry,
  verifyPaymentRequirement,
  verifySettlementEvidence,
  createReplayGuard,
  createDailyLimitGuard,
  parseStrictAmount,
  parseMppChallenge,
  verifyMppChallenge,
  lookupProvenance,
  classifyAccepts,
  paymentContext,
  makeReceipt,
  makeLookupReceipt,
  verifyLookupReceipt,
  isValidAccountAddress,
  isValidContractAddress,
  decodeStrKey,
  registryInfo,
  OFFICIAL_TESTNET_USDC,
  OFFICIAL_MAINNET_ASSETS,
  NATIVE_XLM_SAC,
  formatReasons,
  REASON_CODES,
} from "../src/verifier.mjs";

function check(id, condition, detail = "") {
  test(id, () => assert.ok(condition, detail));
}
const hasReason = (decision, text) =>
  decision.reasons.some((r) => r.message.includes(text));
const hasCode = (decision, code) =>
  decision.reasons.some((r) => r.code === code);

const bytesObj = (bytes) => Uint8Array.from(bytes);
const sym = (s) => ({ type: 15, sym: s });
const str = (s) => ({ type: 14, str: s });
const mapVal = (entries) => ({
  type: 17,
  map: Object.entries(entries).map(([k, v]) => ({ key: sym(k), val: v })),
});

function sacEntryPlain(contractId, { name, symbol, assetInfo, extraStorage = [] }) {
  return {
    type: 6,
    contractData: {
      ext: { v: 0 },
      contract: { type: 1, contractId: bytesObj(decodeStrKey(contractId).key) },
      key: { type: 20 },
      durability: 1,
      val: {
        type: 19,
        instance: {
          executable: { type: 1 },
          storage: [
            { key: sym("METADATA"), val: mapVal({ decimal: { type: 3, u32: 7 }, name: str(name), symbol: str(symbol) }) },
            { key: { type: 16, vec: [sym("AssetInfo")] }, val: { type: 16, vec: assetInfo } },
            ...extraStorage,
          ],
        },
      },
    },
  };
}
const officialInfo = [
  sym("AlphaNum4"),
  mapVal({
    asset_code: str("USDC"),
    issuer: { type: 13, bytes: bytesObj(decodeStrKey(OFFICIAL_TESTNET_USDC.issuer).key) },
  }),
];
const officialPlain = (extraStorage = []) => sacEntryPlain(OFFICIAL_TESTNET_USDC.assetContract, {
  name: `USDC:${OFFICIAL_TESTNET_USDC.issuer}`,
  symbol: "USDC",
  assetInfo: officialInfo,
  extraStorage,
});

// StrKey checksum
check("strkey-contract-valid", isValidContractAddress(OFFICIAL_TESTNET_USDC.assetContract));
check("strkey-contract-bad-checksum", !isValidContractAddress(`${OFFICIAL_TESTNET_USDC.assetContract.slice(0, 55)}B`));
check("strkey-account-valid", isValidAccountAddress(OFFICIAL_TESTNET_USDC.issuer));
check("strkey-account-bad-checksum", !isValidAccountAddress(`${OFFICIAL_TESTNET_USDC.issuer.slice(0, 55)}B`));
check("strkey-lowercase-rejected", !isValidContractAddress(OFFICIAL_TESTNET_USDC.assetContract.toLowerCase()));

// Exact XDR parsing: decoys elsewhere in storage must not move the verdict.
const decoy = {
  key: { type: 16, vec: [sym("Decoy")] },
  val: mapVal({
    name: str(`USDC:${"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"}`),
    symbol: str("native"),
  }),
};
const parsed = parseSacOriginEntry(officialPlain([decoy]), OFFICIAL_TESTNET_USDC.assetContract, { sdk });
check("xdr-decoy-ignored", parsed.code === "USDC" && parsed.issuer === OFFICIAL_TESTNET_USDC.issuer && parsed.derivedMatches === true, JSON.stringify(parsed));

const dupMetadata = officialPlain([{ key: sym("METADATA"), val: mapVal({ name: str("native"), symbol: str("native"), decimal: { type: 3, u32: 7 } }) }]);
check("xdr-duplicate-metadata-invalid", parseSacOriginEntry(dupMetadata, OFFICIAL_TESTNET_USDC.assetContract, { sdk }).invalid === true);

const mismatch = sacEntryPlain(OFFICIAL_TESTNET_USDC.assetContract, {
  name: `USDC:${OFFICIAL_TESTNET_USDC.issuer}`,
  symbol: "USDC",
  assetInfo: [sym("AlphaNum4"), mapVal({
    asset_code: str("EURC"),
    issuer: { type: 13, bytes: bytesObj(decodeStrKey(OFFICIAL_TESTNET_USDC.issuer).key) },
  })],
});
check("xdr-metadata-assetinfo-mismatch-invalid", parseSacOriginEntry(mismatch, OFFICIAL_TESTNET_USDC.assetContract, { sdk }).invalid === true);

const nativePlain = sacEntryPlain(NATIVE_XLM_SAC, {
  name: "native", symbol: "native", assetInfo: [sym("Native")],
});
const nativeParsed = parseSacOriginEntry(nativePlain, NATIVE_XLM_SAC, { sdk });
check("xdr-native-exact-derived", nativeParsed.isNative === true && nativeParsed.derivedMatches === true);
const nativeClaimElsewhere = sacEntryPlain(OFFICIAL_TESTNET_USDC.assetContract, {
  name: "native", symbol: "native", assetInfo: [sym("Native")],
});
const nativeClaimParsed = parseSacOriginEntry(nativeClaimElsewhere, OFFICIAL_TESTNET_USDC.assetContract, { sdk });
check("xdr-native-claim-elsewhere-not-derived", nativeClaimParsed.isNative === true && nativeClaimParsed.derivedMatches === false);

// Two-provider quorum with mocked RPC fetch.
const entryB64 = sdk.xdr.LedgerEntryData.fromXdrObject(officialPlain()).toXdr("base64");
const keyB64 = sdk.xdr.LedgerKey.contractData(new sdk.xdr.LedgerKeyContractData({
  contract: sdk.Address.fromString(OFFICIAL_TESTNET_USDC.assetContract).toScAddress(),
  key: sdk.xdr.ScVal.scvLedgerKeyContractInstance(),
  durability: sdk.xdr.ContractDataDurability.persistent,
})).toXdr("base64");
const rpcResponse = (entries) => ({
  ok: true, status: 200,
  json: async () => ({ jsonrpc: "2.0", id: 1, result: { entries, latestLedger: 100 } }),
});
const entryFor = () => [{ key: keyB64, xdr: entryB64, lastModifiedLedgerSeq: 90, liveUntilLedgerSeq: 200 }];

const quorum = await identifySacOrigin(OFFICIAL_TESTNET_USDC.assetContract, {
  sdk,
  rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
  fetchImpl: async () => rpcResponse(entryFor()),
});
check("rpc-quorum-agreement", quorum.providerStatus.quorumMet === true && quorum.derivedMatches === true);

const disagreement = await identifySacOrigin(OFFICIAL_TESTNET_USDC.assetContract, {
  sdk,
  rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
  fetchImpl: async (url) => rpcResponse(url.includes("rpc-a") ? entryFor() : []),
});
check("rpc-disagreement-flagged", disagreement.providerStatus.disagreement === true && disagreement.providerStatus.quorumMet === false);

const degraded = await identifySacOrigin(OFFICIAL_TESTNET_USDC.assetContract, {
  sdk,
  rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
  fetchImpl: async (url) => {
    if (url.includes("rpc-b")) throw new Error("simulated provider down");
    return rpcResponse(entryFor());
  },
});
check("rpc-single-provider-degraded", degraded.providerStatus.degraded === true && degraded.providerStatus.quorumMet === false);

let timeoutError = null;
try {
  await identifySacOrigin(OFFICIAL_TESTNET_USDC.assetContract, {
    sdk,
    rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
    timeoutMs: 50,
    fetchImpl: () => new Promise(() => {}),
  });
} catch (err) { timeoutError = err; }
check("rpc-timeout-aborts", /timeout/.test(timeoutError?.message ?? ""), timeoutError?.message);

// Payment context binding with mocked quorum origin and issuer reads.
const accountPlain = {
  type: 0,
  account: {
    accountId: { type: 0, ed25519: bytesObj(decodeStrKey(OFFICIAL_TESTNET_USDC.issuer).key) },
    balance: 0n, seqNum: 0n, numSubEntries: 0, inflationDest: null,
    flags: 2, homeDomain: "centre.io",
    thresholds: Uint8Array.from([1, 0, 0, 0]), signers: [], ext: { v: 0 },
  },
};
const accountB64 = sdk.xdr.LedgerEntryData.fromXdrObject(accountPlain).toXdr("base64");
const accountKeyB64 = sdk.xdr.LedgerKey.account(new sdk.xdr.LedgerKeyAccount({
  accountId: sdk.Keypair.fromPublicKey(OFFICIAL_TESTNET_USDC.issuer).xdrPublicKey(),
})).toXdr("base64");

const PAY_TO = "GD2HIHCNFTCSJIYLT6BNBLWXHXQ4ESKLRFQAJJODVEVFB4EKGRFXPOMR";
function mockFetch(url, opts = {}) {
  if (String(url).includes(`/accounts/${PAY_TO}`)) {
    return Promise.resolve({
      ok: true, status: 200,
      json: async () => ({
        account_id: PAY_TO,
        balances: [{
          asset_code: "USDC", asset_issuer: OFFICIAL_TESTNET_USDC.issuer,
          balance: "0.0600000", limit: "922337203685.4775807",
          is_authorized: true, is_authorized_to_maintain_liabilities: true,
        }],
      }),
    });
  }
  if (String(url).includes("/accounts/")) {
    return Promise.resolve({
      ok: true, status: 200,
      json: async () => ({
        account_id: OFFICIAL_TESTNET_USDC.issuer,
        home_domain: "centre.io",
        flags: { auth_required: false, auth_revocable: true, auth_immutable: false, auth_clawback_enabled: false },
      }),
    });
  }
  const body = JSON.parse(opts.body);
  const key = body.params.keys[0];
  const entries = key === accountKeyB64
    ? [{ key, xdr: accountB64, lastModifiedLedgerSeq: 90 }]
    : entryFor();
  return Promise.resolve(rpcResponse(entries));
}
const identifyOrigin = (id) => identifySacOrigin(id, {
  sdk, rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"], fetchImpl: mockFetch,
});
const baseReq = {
  network: "stellar:testnet", scheme: "exact", amount: "100000",
  asset: OFFICIAL_TESTNET_USDC.assetContract, payTo: PAY_TO,
  expiresAt: new Date(Date.now() + 300_000).toISOString(), nonce: "nonce-1",
};
const expectedContext = {
  amount: "100000", payTo: PAY_TO, endpoint: "https://merchant.example/official",
  expiresAt: baseReq.expiresAt, nonce: "nonce-1",
};
const verifyOpts = () => ({
  identifyOrigin, sdk, fetchImpl: mockFetch,
  rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
  endpoint: "https://merchant.example/official",
  policy: { expectedContext },
});
const allowed = await verifyPaymentRequirement(baseReq, verifyOpts());
check("context-exact-allowed", allowed.verdict === "ALLOWED" && allowed.reasons.length === 0, formatReasons(allowed.reasons));
check("verdict-short-expiry-and-binding", Date.parse(allowed.verdictExpiresAt) - Date.parse(allowed.checkedAt) === 30_000
  && allowed.evidence.binding.payTo === PAY_TO && allowed.evidence.binding.amount === "100000"
  && allowed.evidence.binding.nonce === "nonce-1");
check("recipient-trustline-checked", allowed.evidence.recipientTrustline?.ok === true
  && allowed.evidence.recipientTrustline.trustline.isAuthorized === true);
check("verdict-carries-registry-digest", allowed.evidence.registry.digest === registryInfo().digest
  && allowed.evidence.registry.version === registryInfo().version);
check("verdict-carries-provider-status", allowed.evidence.providerStatus.origin.quorumMet === true
  && allowed.evidence.providerStatus.issuer.quorumMet === true);
check("verdict-context-digest-bound", allowed.evidence.paymentContext.digest === paymentContext(baseReq, { endpoint: "https://merchant.example/official" }).digest);

for (const [id, mutate] of [
  ["context-amount-mismatch-blocked", (r) => ({ ...r, amount: "100001" })],
  ["context-payee-mismatch-blocked", (r) => ({ ...r, payTo: OFFICIAL_TESTNET_USDC.issuer })],
  ["context-expiry-mismatch-blocked", (r) => ({ ...r, expiresAt: new Date(Date.now() + 600_000).toISOString() })],
  ["context-nonce-mismatch-blocked", (r) => ({ ...r, nonce: "nonce-2" })],
]) {
  const decision = await verifyPaymentRequirement(mutate(baseReq), verifyOpts());
  check(id, decision.verdict === "BLOCKED" && decision.reasons.some((r) => r.message.includes("payment context")), formatReasons(decision.reasons));
}
const endpointMismatch = await verifyPaymentRequirement(baseReq, {
  ...verifyOpts(), endpoint: "https://other.example/official",
});
check("context-endpoint-mismatch-blocked", endpointMismatch.verdict === "BLOCKED"
  && endpointMismatch.reasons.some((r) => r.message.includes("endpoint mismatch")), formatReasons(endpointMismatch.reasons));

// Replay guard: the same authorization cannot be consumed twice, and a
// replay to a different endpoint is a different context that the expected
// context pin rejects.
const guard = createReplayGuard();
const first = await verifyPaymentRequirement(baseReq, { ...verifyOpts(), replayGuard: guard });
const replay = await verifyPaymentRequirement(baseReq, { ...verifyOpts(), replayGuard: guard });
check("replay-same-context-blocked", first.verdict === "ALLOWED" && replay.verdict === "BLOCKED"
  && replay.reasons.some((r) => r.message.includes("replay")), formatReasons(replay.reasons));

// Issuer flag drift fails closed.
const driftFetch = (url, opts) => {
  if (String(url).includes("/accounts/")) {
    return Promise.resolve({
      ok: true, status: 200,
      json: async () => ({
        account_id: OFFICIAL_TESTNET_USDC.issuer, home_domain: "evil.example",
        flags: { auth_required: true, auth_revocable: true, auth_immutable: false, auth_clawback_enabled: true },
      }),
    });
  }
  return mockFetch(url, opts);
};
const drift = await verifyPaymentRequirement(baseReq, { ...verifyOpts(), fetchImpl: driftFetch });
check("issuer-flags-home-domain-drift-blocked", drift.verdict === "BLOCKED"
  && drift.reasons.some((r) => r.message.includes("home domain")), formatReasons(drift.reasons));

// Receipts are labeled unsigned and not anchored.
const receipt = makeReceipt({ challenge: baseReq, decision: allowed, settlementHash: null });
check("receipt-unsigned-label", receipt.proofStatus.signed === false
  && receipt.proofStatus.anchoredOnchain === false
  && receipt.proofStatus.label.includes("NOT ANCHORED"));
const lookupReceipt = makeLookupReceipt({
  network: "stellar:testnet", checkedAt: new Date().toISOString(),
  count: 0, summary: {}, results: [],
});
check("lookup-receipt-digest-and-label", verifyLookupReceipt(lookupReceipt)
  && lookupReceipt.proofStatus.label.includes("UNSIGNED")
  && lookupReceipt.registry.digest === registryInfo().digest);

// Settlement evidence: a successful hash with the wrong transfer inside
// must not verify. Mock Horizon returns a real recorded envelope shape via
// a locally built transaction envelope is heavy, so assert the hash and
// readability gates here; scripts/demo.mjs verifies recorded hashes live.
const badHash = await verifySettlementEvidence({ hash: "xyz", sdk, expected: {} });
check("settlement-bad-hash-rejected", badHash.verified === false);
const unreadable = await verifySettlementEvidence({
  hash: "a".repeat(64), sdk, expected: {},
  fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
});
check("settlement-unreadable-rejected", unreadable.verified === false);


// Harsh-critique policy holes, 24 Dec 2026.
const naked = await verifyPaymentRequirement(
  { network: "stellar:testnet", amount: "100000", asset: OFFICIAL_TESTNET_USDC.assetContract },
  { identifyOrigin, sdk, fetchImpl: mockFetch, rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"] },
);
check("strict-default-naked-challenge-blocked", naked.verdict === "BLOCKED"
  && hasCode(naked, REASON_CODES.SCHEME_MISSING)
  && hasCode(naked, REASON_CODES.PAYTO_MISSING)
  && hasCode(naked, REASON_CODES.EXPIRY_MISSING)
  && naked.reasons.some((r) => r.message.includes("scheme missing"))
  && naked.reasons.some((r) => r.message.includes("payTo missing"))
  && naked.reasons.some((r) => r.message.includes("expiry missing")), formatReasons(naked.reasons));

for (const [id, amount] of [["hex", "0x186a0"], ["space", " 100000"], ["plus", "+100000"], ["leading-zero", "0100000"], ["decimal", "100000.0"], ["exp", "1e5"]]) {
  check(`amount-format-${id}-rejected`, parseStrictAmount(amount) === null);
}
const badAmount = await verifyPaymentRequirement({ ...baseReq, amount: "0x186a0" }, verifyOpts());
check("amount-hex-verdict-blocked", badAmount.verdict === "BLOCKED");
const badDecimals = await verifyPaymentRequirement({ ...baseReq, decimals: 6 }, verifyOpts());
check("decimals-mismatch-blocked", badDecimals.verdict === "BLOCKED"
  && badDecimals.reasons.some((r) => r.message.includes("decimals mismatch")), formatReasons(badDecimals.reasons));

const dailyGuard = createDailyLimitGuard({ dailyLimit: 250000n });
let dailyVerdicts = [];
for (let i = 0; i < 4; i++) {
  const d = await verifyPaymentRequirement(
    { ...baseReq, nonce: `daily-${i}` },
    { ...verifyOpts(), spendGuard: dailyGuard, policy: { expectedContext: { ...expectedContext, nonce: `daily-${i}` } } },
  );
  dailyVerdicts.push(d.verdict);
}
check("daily-limit-stateful-repeated", dailyVerdicts.join(",") === "ALLOWED,ALLOWED,BLOCKED,BLOCKED"
  && dailyGuard.spentToday === 200000n, dailyVerdicts.join(","));

const resourceMismatch = await verifyPaymentRequirement(
  { ...baseReq, resource: "https://attacker.example/official" },
  { ...verifyOpts(), endpoint: "https://attacker.example/official", resource: "https://attacker.example/official",
    policy: { expectedContext: { ...expectedContext, resource: "https://merchant.example/official" } } },
);
check("resource-mismatch-blocked", resourceMismatch.verdict === "BLOCKED"
  && resourceMismatch.reasons.some((r) => r.message.includes("resource mismatch")), formatReasons(resourceMismatch.reasons));

const flagsFetch = (url, opts) => {
  if (String(url).includes("/accounts/")) {
    return Promise.resolve({ ok: true, status: 200, json: async () => ({
      account_id: OFFICIAL_TESTNET_USDC.issuer, home_domain: "centre.io",
      flags: { auth_required: true, auth_revocable: true, auth_immutable: false, auth_clawback_enabled: true },
    }) });
  }
  return mockFetch(url, opts);
};
const flagsDrift = await verifyPaymentRequirement(baseReq, { ...verifyOpts(), fetchImpl: flagsFetch });
check("issuer-flags-deviation-blocked", flagsDrift.verdict === "BLOCKED"
  && flagsDrift.reasons.some((r) => r.message.includes("auth_clawback_enabled")), formatReasons(flagsDrift.reasons));
check("issuer-risk-named-in-evidence", allowed.evidence.issuerRisk?.freezeCapable === true
  && allowed.evidence.issuerRisk?.clawbackEnabled === false);

const mppReq = (over = {}) => Buffer.from(JSON.stringify({
  amount: "100000", currency: OFFICIAL_TESTNET_USDC.assetContract, recipient: PAY_TO,
  methodDetails: { network: "stellar:testnet" }, ...over,
})).toString("base64url");
const mppExpiry = new Date(Date.now() + 300_000).toISOString();
check("mpp-basic-rejected", parseMppChallenge(`Basic request="${mppReq()}"`) === null);
check("mpp-no-expiry-rejected", parseMppChallenge(`Payment id="x1", method="stellar", intent="charge", request="${mppReq()}"`) === null);
check("mpp-bad-recipient-rejected", parseMppChallenge(`Payment id="x1", expires="${mppExpiry}", request="${mppReq({ recipient: "nope" })}"`) === null);
check("mpp-bad-amount-rejected", parseMppChallenge(`Payment id="x1", expires="${mppExpiry}", request="${mppReq({ amount: "0x10" })}"`) === null);
const mppOk = parseMppChallenge(`Payment id="x1", method="stellar", intent="charge", expires="${mppExpiry}", request="${mppReq()}"`);
check("mpp-valid-shape-parsed", mppOk?.recipient === PAY_TO && mppOk?.nonce === "x1");
const mppDecision = await verifyMppChallenge(mppOk, {
  identifyOrigin, sdk, fetchImpl: mockFetch,
  rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
  endpoint: "https://merchant.example/official", resource: "https://merchant.example/official",
});
check("mpp-official-allowed-strict", mppDecision.verdict === "ALLOWED", formatReasons(mppDecision.reasons));

const mismatchLookup = await lookupProvenance(OFFICIAL_TESTNET_USDC.assetContract, {
  network: "stellar:mainnet", registry: OFFICIAL_MAINNET_ASSETS, identifyOrigin, sdk,
});
check("lookup-network-mismatch-not-official", mismatchLookup.verdict !== "official" && mismatchLookup.paymentAllowed === false);
const noLiveLookup = await lookupProvenance(OFFICIAL_TESTNET_USDC.assetContract, { sdk });
check("lookup-no-live-reader-unknown", noLiveLookup.verdict === "unknown" && noLiveLookup.paymentAllowed === false);

const classified = await classifyAccepts(
  [{ ...baseReq, asset: "CD424UFIRMUPITHDXC6L5G4ZSDCSBXWEN5B5QFMK5FUNLCXP4MFCWLLI" }, baseReq],
  async (req, i) => i === 0
    ? { verdict: "BLOCKED", reasons: ["fake"], evidence: { origin: { kind: "foreign-sac" } } }
    : { verdict: "ALLOWED", reasons: [], evidence: { origin: { kind: "official-sac" } } },
  { endpoint: "https://merchant.example/official" },
);
check("classify-accepts-pay-only-selected", classified.payOnlyIndex === 1
  && classified.doNotPayIndices.includes(0)
  && classified.selectedRequirements.asset === OFFICIAL_TESTNET_USDC.assetContract
  && classified.integratorInstruction.includes("accepts[1]"));

// node:test reports the exact count and exits nonzero on any failure.
