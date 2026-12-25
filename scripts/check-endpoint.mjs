// Fonsara thin endpoint checker for API sellers and agent builders.
// Usage: node scripts/check-endpoint.mjs https://example.com/paid
// Fetches the x402 challenge, verifies asset provenance, never pays.
// Bad input and unreachable upstream fail closed with clean JSON, no stack trace.

import * as sdk from "@stellar/stellar-sdk";
import { x402Client, x402HTTPClient } from "@x402/fetch";
import { verifyPaymentRequirement, identifySacOrigin, classifyAccepts } from "../src/verifier.mjs";

const rawUrl = process.argv[2];

function fail(verdict, reason, status = null, exitCode = 1) {
  console.log(JSON.stringify({ url: rawUrl ?? null, status, verdict, reason }, null, 2));
  process.exit(exitCode);
}

if (!rawUrl) {
  console.error("usage: node scripts/check-endpoint.mjs <url>");
  process.exit(2);
}

let url;
try {
  url = new URL(rawUrl);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("only http and https URLs are supported");
} catch (err) {
  fail("BLOCKED", `invalid endpoint URL: ${err.message}`, null, 2);
}

let res;
try {
  res = await fetch(url, { signal: AbortSignal.timeout(10000), redirect: "follow" });
} catch (err) {
  fail("BLOCKED", `endpoint unreachable, failing closed: ${err.cause?.code ?? err.message}`);
}

if (res.status !== 402) {
  console.log(JSON.stringify({ url: url.href, status: res.status, verdict: "NO_PAYMENT_CHALLENGE" }, null, 2));
  process.exit(0);
}

let accepts;
try {
  const httpClient = new x402HTTPClient(x402Client.fromConfig({ schemes: [] }));
  const challenge = httpClient.getPaymentRequiredResponse((name) => res.headers.get(name));
  accepts = Array.isArray(challenge.accepts) && challenge.accepts.length ? challenge.accepts : [challenge];
  if (!accepts.every((a) => a?.asset)) throw new Error("challenge does not name an asset contract in every accepts entry");
} catch (err) {
  fail("BLOCKED", `payment challenge unreadable, failing closed: ${err.message}`, res.status);
}

let result;
try {
  result = await classifyAccepts(accepts, (requirements) =>
    verifyPaymentRequirement(requirements, {
      identifyOrigin: (id) => identifySacOrigin(id, { sdk }),
      sdk,
      endpoint: url.href,
      strictChallenge: true,
      policy: { expectedContext: { endpoint: url.href } },
    }), { endpoint: url.href });
} catch (err) {
  fail("BLOCKED", `provenance check failed, failing closed: ${err.message}`, res.status);
}

console.log(JSON.stringify({ url: url.href, status: res.status, verdict: result.verdict,
  paymentAuthorized: result.paymentAuthorized, selectedIndex: result.selectedIndex, payOnlyIndex: result.payOnlyIndex, doNotPayIndices: result.doNotPayIndices, selectedRequirements: result.selectedRequirements, integratorInstruction: result.integratorInstruction,
  evaluated: result.evaluated, limits: "Every accepts entry is evaluated and bound to this endpoint, amount, payee, and expiry in the verdict context digest. ALLOWED and paymentAuthorized only for official USDC or EURC on stellar:testnet with proven settlement, under two-provider origin quorum, Horizon plus RPC issuer agreement, and a recipient trustline that can receive the amount. Official PYUSD is REGISTRY_ONLY. No expected recipient allowlist is configured in this checker, so ALLOWED does not prove the recipient is the one you intended. This checker never pays." }, null, 2));
if (result.verdict !== "ALLOWED") process.exitCode = 1;
