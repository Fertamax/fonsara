// Fonsara thin endpoint checker for API sellers and agent builders.
// Usage: node scripts/check-endpoint.mjs https://example.com/paid
// Fetches the x402 challenge, verifies asset provenance, never pays.
// Bad input and unreachable upstream fail closed with clean JSON, no stack trace.

import * as sdk from "@stellar/stellar-sdk";
import { x402Client, x402HTTPClient } from "@x402/fetch";
import { verifyPaymentRequirement, identifySacOrigin } from "../src/verifier.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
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
  res = await fetch(url);
} catch (err) {
  fail("BLOCKED", `endpoint unreachable, failing closed: ${err.cause?.code ?? err.message}`);
}

if (res.status !== 402) {
  console.log(JSON.stringify({ url: url.href, status: res.status, verdict: "NO_PAYMENT_CHALLENGE" }, null, 2));
  process.exit(0);
}

let requirements;
try {
  const httpClient = new x402HTTPClient(x402Client.fromConfig({ schemes: [] }));
  const challenge = httpClient.getPaymentRequiredResponse((name) => res.headers.get(name));
  requirements = challenge.accepts?.[0] ?? challenge;
  if (!requirements?.asset) throw new Error("challenge does not name an asset contract");
} catch (err) {
  fail("BLOCKED", `payment challenge unreadable, failing closed: ${err.message}`, res.status);
}

let decision;
try {
  decision = await verifyPaymentRequirement(requirements, {
    identifyOrigin: (id) => identifySacOrigin(id, { rpcUrl: RPC_URL, sdk }),
    strictChallenge: true,
  });
} catch (err) {
  fail("BLOCKED", `provenance check failed, failing closed: ${err.message}`, res.status);
}

console.log(JSON.stringify({ url: url.href, status: res.status, requirements, decision, limits: "payTo format is checked, but no expected recipient allowlist is configured in this checker, so ALLOWED does not prove the recipient is the one you intended." }, null, 2));
if (decision.verdict !== "ALLOWED") process.exitCode = 1;
