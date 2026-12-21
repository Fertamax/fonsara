// Minimal Fonsara integration example. Read only, no wallet, no payment.
// It verifies two x402 payment requirements against live Stellar testnet:
// official USDC must be ALLOWED, the SEP-41 impostor must be BLOCKED.
// Run from a clean copy after npm install: npm run example

import * as sdk from "@stellar/stellar-sdk";
import {
  verifyPaymentRequirement,
  identifySacOrigin,
  OFFICIAL_TESTNET_USDC,
} from "../src/verifier.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const PAY_TO = "GD2HIHCNFTCSJIYLT6BNBLWXHXQ4ESKLRFQAJJODVEVFB4EKGRFXPOMR";
const IMPOSTOR_CONTRACT = "CCCPO4V3HHZJXAQXAL2AN4GIMR5ZRVXCYNEKCWWXUDC4DT4CQBEL3D7N";

async function guardBeforePaymentCreation(requirement) {
  const decision = await verifyPaymentRequirement(requirement, {
    identifyOrigin: (id) => identifySacOrigin(id, { rpcUrl: RPC_URL, sdk }),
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
