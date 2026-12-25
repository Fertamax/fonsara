// Minimal Fonsara integration example. Read only, no wallet, no payment.
// It verifies x402 payment requirements and every registry pair against live Stellar testnet:
// official USDC must be ALLOWED, the SEP-41 impostor must be BLOCKED.
// Run from a clean copy after npm install: npm run example

import * as sdk from "@stellar/stellar-sdk";
import {
  verifyPaymentRequirement,
  identifySacOrigin,
  lookupBatch,
  makeLookupReceipt,
  createReplayGuard,
  createDailyLimitGuard,
  OFFICIAL_TESTNET_USDC,
  OFFICIAL_TESTNET_ASSETS,
  OFFICIAL_MAINNET_ASSETS,
  formatReasons,
  recheckBeforeSign,
} from "../src/verifier.mjs";

// Two independent RPC providers must agree on origin, and Horizon plus RPC
// must agree on issuer flags and home domain, before ALLOWED.
const identifyOrigin = (id) => identifySacOrigin(id, { sdk });
const replayGuard = createReplayGuard();
const spendGuard = createDailyLimitGuard();
const ENDPOINT = "https://merchant.example/official";
const PAY_TO = "GD2HIHCNFTCSJIYLT6BNBLWXHXQ4ESKLRFQAJJODVEVFB4EKGRFXPOMR";
const IMPOSTOR_CONTRACT = "CCCPO4V3HHZJXAQXAL2AN4GIMR5ZRVXCYNEKCWWXUDC4DT4CQBEL3D7N";

async function guardBeforePaymentCreation(requirement) {
  const options = {
    identifyOrigin,
    sdk,
    endpoint: ENDPOINT,
    resource: ENDPOINT,
    strictChallenge: true,
    replayGuard,
    spendGuard,
    policy: {
      allowedPayTo: PAY_TO,
      // The verdict is bound to this exact amount, payee, endpoint, expiry,
      // and nonce. Changing any of them is a different context and blocks.
      expectedContext: {
        amount: requirement.amount, payTo: PAY_TO, endpoint: ENDPOINT,
        expiresAt: requirement.expiresAt, nonce: requirement.nonce,
      },
    },
  };
  const decision = await verifyPaymentRequirement(requirement, options);
  if (decision.verdict !== "ALLOWED") {
    // In a real x402 client this throw happens inside the hook that runs
    // before payment creation, so no payload and no signature exist.
    throw new Error(`Fonsara BLOCKED: ${formatReasons(decision.reasons)}`);
  }
  // TOCTOU narrowing: re-run the full live check immediately before
  // payload creation. A stale verdict or any changed bound field
  // (resource, nonce, amount, payTo, expiry) blocks here.
  const rechecked = await recheckBeforeSign(decision, requirement, options);
  if (rechecked.verdict !== "ALLOWED") {
    throw new Error(`Fonsara BLOCKED at recheck: ${formatReasons(rechecked.reasons)}`);
  }
  return rechecked;
}

const base = {
  network: "stellar:testnet", scheme: "exact", amount: "100000", payTo: PAY_TO,
  expiresAt: new Date(Date.now() + 300_000).toISOString(), nonce: "example-nonce-1",
};

const official = await guardBeforePaymentCreation({
  ...base,
  asset: OFFICIAL_TESTNET_USDC.assetContract,
});
console.log(`official USDC: ${official.verdict}`);
console.log(`context digest: ${official.evidence.paymentContext.digest}`);
console.log(`registry: version ${official.evidence.registry.version}, digest ${official.evidence.registry.digest}, signed=${official.evidence.registry.signed}`);
console.log(`provider quorum: origin=${official.evidence.providerStatus.origin.quorumMet}, issuer=${official.evidence.providerStatus.issuer.quorumMet}`);

try {
  await guardBeforePaymentCreation({ ...base, asset: IMPOSTOR_CONTRACT, nonce: "example-nonce-2" });
  console.log("impostor USDC: ALLOWED, this should not happen");
  process.exitCode = 1;
} catch (err) {
  console.log(`impostor USDC: BLOCKED before payment creation (${err.message})`);
}

// Multi-pair registry: every testnet pair traces official in one batch,
// and the exported receipt digest binds those exact verdicts.
const batch = await lookupBatch(
  OFFICIAL_TESTNET_ASSETS.map((a) => a.assetContract),
  { identifyOrigin, sdk },
);
for (const r of batch.results) {
  console.log(`registry ${r.code}: ${r.verdict}, settlementProven=${r.settlementProven}, paymentAllowed=${r.paymentAllowed}`);
  if (r.verdict !== "official") process.exitCode = 1;
}
console.log(`mainnet registry pairs (read only): ${OFFICIAL_MAINNET_ASSETS.map((a) => a.assetCode).join(", ")}`);
const receipt = makeLookupReceipt(batch);
console.log(`lookup receipt digest: ${receipt.receiptDigest}`);
console.log(`receipt proof status: ${receipt.proofStatus.label}`);
