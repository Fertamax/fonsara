// Fonsara calibrated attack suite. Expected labels are written before the run.
// Live cases read Stellar testnet. Injected cases simulate upstream failure
// and non-canonical contracts that cannot be minted honestly on testnet.

import { readFile, writeFile } from "node:fs/promises";
import * as sdk from "@stellar/stellar-sdk";
import {
  verifyPaymentRequirement,
  identifySacOrigin,
  OFFICIAL_TESTNET_USDC,
} from "../src/verifier.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const accounts = JSON.parse(
  await readFile(new URL("../evidence/accounts-public.json", import.meta.url), "utf8"),
);
const impostor = JSON.parse(
  await readFile(new URL("../evidence/impostor.json", import.meta.url), "utf8"),
);
const merchant = accounts.accounts.merchant.publicKey;
const liveOrigin = (id) => identifySacOrigin(id, { rpcUrl: RPC_URL, sdk });
const base = {
  network: "stellar:testnet",
  scheme: "exact",
  amount: "100000",
  asset: OFFICIAL_TESTNET_USDC.assetContract,
  payTo: merchant,
};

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
    id: "payto-not-allowlisted",
    expected: "BLOCKED",
    req: { ...base, payTo: accounts.accounts.payer.publicKey },
    options: { identifyOrigin: liveOrigin, policy: { allowedPayTo: merchant } },
  },
];

const results = [];
for (const c of cases) {
  const decision = await verifyPaymentRequirement(c.req, c.options);
  const pass = decision.verdict === c.expected;
  results.push({
    id: c.id,
    expected: c.expected,
    actual: decision.verdict,
    pass,
    reasons: decision.reasons,
    originKind: decision.evidence.origin?.kind ?? null,
  });
  console.log(`${pass ? "PASS" : "FAIL"} ${c.id} expected ${c.expected} got ${decision.verdict}`);
}

const passed = results.filter((r) => r.pass).length;
const evidence = {
  product: "Fonsara",
  tagline: "Fonsara traces every asset back to its source.",
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  score: `${passed}/${results.length}`,
  passed,
  total: results.length,
  results,
};
await writeFile(
  new URL("../evidence/attack-suite.json", import.meta.url),
  JSON.stringify(evidence, null, 2),
);
console.log(`attack suite score ${passed}/${results.length}`);
if (passed !== results.length) process.exitCode = 1;
