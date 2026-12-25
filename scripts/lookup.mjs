// Read-only provenance lookup. No wallet, no payment, no API key.
// Usage: node scripts/lookup.mjs <contract address> [more addresses...]
//        node scripts/lookup.mjs --receipt <contract address> [...]
// With no address, runs the labeled examples live on testnet.
import * as sdk from "@stellar/stellar-sdk";
import { identifySacOrigin, lookupProvenance, lookupBatch, makeLookupReceipt, isValidContractAddress } from "../src/verifier.mjs";

// Two RPC providers must agree on origin; issuer flags and home domain are
// cross-checked on Horizon and RPC for registry assets.
const identifyOrigin = (id) => identifySacOrigin(id, { sdk });

const EXAMPLES = [
  ["official USDC", "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA", "official"],
  ["official EURC, registry verified, settlement proven at exactly 0.000045 EURC", "CCUUDM434BMZMYWYDITHFXHDMIVTGGD6T2I5UKNX5BSLXLW7HVR4MCGZ", "official"],
  ["official PYUSD, Paxos issued, registry verified, settlement not claimed", "CACZL3MGXXP3O6ROMB4Q36ROFULRWD6QARPE3AKWPSWMYZVF2474CBXP", "official"],
  ["fake USDC SAC", "CD424UFIRMUPITHDXC6L5G4ZSDCSBXWEN5B5QFMK5FUNLCXP4MFCWLLI", "foreign-sac"],
  ["impostor SEP-41 token", "CCCPO4V3HHZJXAQXAL2AN4GIMR5ZRVXCYNEKCWWXUDC4DT4CQBEL3D7N", "contract-token"],
  ["native XLM SAC", "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC", "native"],
  ["unknown contract", "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4", "unknown"],
];

const args = process.argv.slice(2);
const wantReceipt = args.includes("--receipt");
const addresses = args.filter((a) => a !== "--receipt");

if (addresses.length === 1 && !wantReceipt) {
  const arg = addresses[0];
  if (!isValidContractAddress(arg)) {
    console.log(JSON.stringify({ verdict: "unknown", assetContract: arg, paymentAllowed: false, note: "Not a valid contract address, StrKey checksum failed, failing closed." }, null, 2));
    process.exit(2);
  }
  console.log(JSON.stringify(await lookupProvenance(arg, { identifyOrigin, sdk, requireLive: true }), null, 2));
} else if (addresses.length > 0) {
  const batch = await lookupBatch(addresses, { identifyOrigin, sdk });
  console.log(JSON.stringify(wantReceipt ? makeLookupReceipt(batch) : batch, null, 2));
  if (batch.results.some((r) => r.verdict === "unknown" && r.note?.startsWith("Not a valid"))) process.exitCode = 2;
  if (wantReceipt) console.error("Receipt is UNSIGNED and NOT ANCHORED ONCHAIN. The digest only proves agreement with the recorded lookup.");
} else {
  let pass = 0;
  for (const [label, id, expected] of EXAMPLES) {
    const r = await lookupProvenance(id, { identifyOrigin, sdk, requireLive: true });
    const ok = r.verdict === expected;
    if (ok) pass++;
    console.log(ok ? "PASS" : "FAIL", label, JSON.stringify(r));
  }
  console.log(`lookup ${pass}/${EXAMPLES.length}`);
  process.exit(pass === EXAMPLES.length ? 0 : 1);
}
