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
  OFFICIAL_TESTNET_USDC,
  OFFICIAL_TESTNET_ASSETS,
  OFFICIAL_MAINNET_ASSETS,
} from "../src/verifier.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const identifyOrigin = (id) => identifySacOrigin(id, { rpcUrl: RPC_URL, sdk });
const PAY_TO = "GD2HIHCNFTCSJIYLT6BNBLWXHXQ4ESKLRFQAJJODVEVFB4EKGRFXPOMR";
const IMPOSTOR_CONTRACT = "CCCPO4V3HHZJXAQXAL2AN4GIMR5ZRVXCYNEKCWWXUDC4DT4CQBEL3D7N";

async function guardBeforePaymentCreation(requirement) {
  const decision = await verifyPaymentRequirement(requirement, {
    identifyOrigin,
    policy: { allowedPayTo: PAY_TO },
  });
  if (decision.verdict !== "ALLOWED") {
    // In a real x402 client this throw happens inside the hook that runs
    // before payment creation, so no payload and no signature exist.
    throw new Error(`Fonsara BLOCKED: ${decision.reasons.join("; ")}`);
  }
  return decision;
}

const base = { network: "stellar:testnet", scheme: "exact", amount: "100000", payTo: PAY_TO };

const official = await guardBeforePaymentCreation({
  ...base,
  asset: OFFICIAL_TESTNET_USDC.assetContract,
});
console.log(`official USDC: ${official.verdict}`);

try {
  await guardBeforePaymentCreation({ ...base, asset: IMPOSTOR_CONTRACT });
  console.log("impostor USDC: ALLOWED, this should not happen");
  process.exitCode = 1;
} catch (err) {
  console.log(`impostor USDC: BLOCKED before payment creation (${err.message})`);
}

// Multi-pair registry: every testnet pair traces official in one batch,
// and the exported receipt digest binds those exact verdicts.
const batch = await lookupBatch(
  OFFICIAL_TESTNET_ASSETS.map((a) => a.assetContract),
  { identifyOrigin },
);
for (const r of batch.results) {
  console.log(`registry ${r.code}: ${r.verdict}, settlementProven=${r.settlementProven}, paymentAllowed=${r.paymentAllowed}`);
  if (r.verdict !== "official") process.exitCode = 1;
}
console.log(`mainnet registry pairs (read only): ${OFFICIAL_MAINNET_ASSETS.map((a) => a.assetCode).join(", ")}`);
console.log(`lookup receipt digest: ${makeLookupReceipt(batch).receiptDigest}`);
