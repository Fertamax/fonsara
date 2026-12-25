// Fonsara MPP charge challenge checker. Read only, never pays or signs.
// Usage: node scripts/check-mpp.mjs https://example.com/paid
// Fetches the endpoint, parses the MPP WWW-Authenticate challenge
// (draft-stellar-charge-00), and runs the same provenance verifier as x402.
// Payment is authorized only for official USDC or EURC on stellar:testnet today.
import * as sdk from "@stellar/stellar-sdk";
import { parseMppChallenge, verifyMppChallenge, identifySacOrigin } from "../src/verifier.mjs";

const rawUrl = process.argv[2];
if (!rawUrl) {
  console.error("usage: node scripts/check-mpp.mjs <url>");
  process.exit(2);
}
let url;
try {
  url = new URL(rawUrl);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("only http and https URLs are supported");
} catch (err) {
  console.log(JSON.stringify({ url: rawUrl, verdict: "BLOCKED", reason: `invalid endpoint URL: ${err.message}` }, null, 2));
  process.exit(2);
}
let res;
try {
  res = await fetch(url, { signal: AbortSignal.timeout(10000), redirect: "follow" });
} catch (err) {
  console.log(JSON.stringify({ url: url.href, verdict: "BLOCKED", reason: `endpoint unreachable, failing closed: ${err.cause?.code ?? err.message}` }, null, 2));
  process.exit(1);
}
if (res.status !== 402) {
  console.log(JSON.stringify({ url: url.href, status: res.status, verdict: "NO_PAYMENT_CHALLENGE" }, null, 2));
  process.exit(0);
}
const header = res.headers.get("www-authenticate") ?? "";
const challenge = parseMppChallenge(header);
if (!challenge) {
  console.log(JSON.stringify({ url: url.href, status: res.status, verdict: "BLOCKED", reason: "MPP challenge unreadable, failing closed" }, null, 2));
  process.exit(1);
}
const decision = await verifyMppChallenge(challenge, {
  identifyOrigin: (id) => identifySacOrigin(id, { sdk }),
  sdk,
  endpoint: url.href,
  resource: url.href,
  strictChallenge: true,
  policy: { expectedContext: { endpoint: url.href, nonce: challenge.nonce ?? undefined } },
});
console.log(JSON.stringify({
  url: url.href, status: res.status, protocol: "MPP charge, draft-stellar-charge-00",
  challenge, decision,
  paymentAuthorized: decision.verdict === "ALLOWED",
  limits: "Checker never pays or signs. ALLOWED only for official USDC or EURC on stellar:testnet under provider quorum and recipient trustline check, bound to this endpoint, amount, recipient, expiry, and challenge id, and only until verdictExpiresAt. MPP settlement is not claimed.",
}, null, 2));
if (decision.verdict !== "ALLOWED") process.exitCode = 1;
