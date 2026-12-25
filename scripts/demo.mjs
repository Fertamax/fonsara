// Fonsara one-command judge demo. No secrets, no wallet, no API key.
// It re-reads live Stellar testnet state under two-provider quorum and
// verifies the recorded hero settlement hashes by the transfer inside each
// transaction, not only by successful=true, so the proof is checked, not
// just printed.

import { readFile } from "node:fs/promises";
import * as sdk from "@stellar/stellar-sdk";
import {
  verifyPaymentRequirement,
  verifySettlementEvidence,
  identifySacOrigin,
  registryInfo,
  OFFICIAL_TESTNET_USDC,
  formatReasons,
} from "../src/verifier.mjs";

const started = Date.now();
const hero = JSON.parse(await readFile(new URL("../evidence/hero-run.json", import.meta.url), "utf8"));
const arena = JSON.parse(await readFile(new URL("../evidence/arena-run.json", import.meta.url), "utf8"));
const impostor = JSON.parse(await readFile(new URL("../evidence/impostor.json", import.meta.url), "utf8"));
const accounts = JSON.parse(await readFile(new URL("../evidence/accounts-public.json", import.meta.url), "utf8"));
const merchant = accounts.accounts.merchant.publicKey;
const payer = accounts.accounts.payer.publicKey;
const identifyOrigin = (id) => identifySacOrigin(id, { sdk });

console.log("Fonsara pre-signature provenance check for Stellar x402 payments.");
console.log("Know the issuer before your agent pays.\n");
const registry = registryInfo();
console.log(`Registry version ${registry.version}, digest ${registry.digest}, signed=${registry.signed}\n`);

// The receipt digest binds the hero run settlement, so that exact hash is
// the official settlement shown first. The arena official settlement is a
// separate recorded run used for the replay case, labeled as such below.
const officialHash = hero.receipt.settlementHash;
const arenaOfficialHash = arena.results.officialFirst.outcome.settle.transaction;
const baselineFake = hero.results.find((r) => r.path === "/fake" && !r.guarded);
const guardedFake = hero.results.find((r) => r.path === "/fake" && r.guarded);
const baselineImpostorHash = arena.results.baselineImpostor.outcome.settle?.transaction;

console.log("Recorded proof from 21 Dec 2026, transfer inside each hash re-verified on Horizon right now:");
let proofOk = true;
for (const [label, hash, assetContract] of [
  ["hero run, official USDC settlement with Fonsara", officialHash, OFFICIAL_TESTNET_USDC.assetContract],
  ["hero run, fake USDC settlement without Fonsara, baseline", baselineFake.outcome.settle.transaction, accounts.fakeSac],
  ["arena run, impostor USDC settlement without Fonsara, baseline", baselineImpostorHash, impostor.impostorContract],
  ["arena run, official USDC settlement used for the replay case", arenaOfficialHash, OFFICIAL_TESTNET_USDC.assetContract],
]) {
  const check = await verifySettlementEvidence({
    hash, sdk,
    expected: { assetContract, amount: "100000", payTo: merchant, payer },
  });
  if (!check.verified) proofOk = false;
  console.log(`${label}: verified=${check.verified} successful=${check.successful}${check.ledger ? ` ledger=${check.ledger}` : ""}`);
  if (check.transfer) {
    console.log(`  transfer asset=${check.transfer.assetContract} amount=${check.transfer.amount} from=${check.transfer.from} to=${check.transfer.to} authNonce=${check.transfer.authNonce}`);
  }
  if (check.reasons.length) console.log(`  mismatch: ${formatReasons(check.reasons)}`);
  console.log(`  https://stellar.expert/explorer/testnet/tx/${hash}`);
}
if (!proofOk) {
  console.log("Recorded proof re-verification failed, so this demo fails closed instead of claiming the proof was checked.");
  process.exitCode = 1;
}
console.log("\nRecorded outcomes from 21 Dec 2026, read from evidence, not re-run in this demo:");
console.log(
  `hero run, fake USDC with Fonsara: merchant payment signatures received = ${guardedFake.merchantPaymentSignaturesReceived}, payload never created`,
);
console.log(
  `arena run, impostor USDC with Fonsara: merchant payment signatures received = ${arena.results.guardedImpostor.merchantPaymentSignaturesReceived}, payload never created`,
);
console.log(
  `arena run, replay of the same payment signature to the same endpoint: status ${arena.results.replaySameSignature.status}, rejected, no second settlement`,
);
console.log("Attack suite run live in this demo, not read from evidence JSON:");
const { runAttackSuite } = await import("./attack-suite.mjs");
const suite = await runAttackSuite({ writeEvidence: false });
console.log(`attack suite live score: ${suite.score}\n`);
if (suite.passed !== suite.total) process.exitCode = 1;

console.log("Live provenance check right now, read only, two RPC providers must agree:");
for (const [label, asset] of [
  ["official USDC", OFFICIAL_TESTNET_USDC.assetContract],
  ["real issued fake USDC", accounts.fakeSac],
  ["SEP-41 impostor symbol USDC", impostor.impostorContract],
]) {
  const decision = await verifyPaymentRequirement(
    { network: "stellar:testnet", scheme: "exact", amount: "100000", asset, payTo: merchant, maxTimeoutSeconds: 300, nonce: `demo-${label}`, resource: "https://merchant.example/official" },
    {
      identifyOrigin, sdk,
      endpoint: "https://merchant.example/official",
      resource: "https://merchant.example/official",
      strictChallenge: true,
      policy: { expectedContext: { amount: "100000", payTo: merchant, asset, endpoint: "https://merchant.example/official", resource: "https://merchant.example/official" } },
    },
  );
  const originProviders = decision.evidence.providerStatus.origin;
  console.log(`${label}: ${decision.verdict}${decision.reasons.length ? ` (${formatReasons([decision.reasons[0]])})` : ""}`);
  console.log(`  context digest ${decision.evidence.paymentContext.digest}, origin quorum=${originProviders?.quorumMet ?? "n/a"}`);
}

console.log(`\nHero run receipt, recorded 21 Dec 2026:`);
console.log(`  settlement hash bound by the receipt: ${hero.receipt.settlementHash}`);
console.log(`  receipt digest: ${hero.receipt.receiptDigest}`);
console.log("  receipt itself is unsigned. This hero receipt digest is anchored onchain below, which proves the digest and settlement hash were recorded together, not that the verdict was correct.");
// Breakthrough proof added 24 Dec 2026, only hash-proven actions are claimed.
const anchor = JSON.parse(await readFile(new URL("../evidence/anchor.json", import.meta.url), "utf8"));
const spike = JSON.parse(await readFile(new URL("../evidence/multi-asset-spike.json", import.meta.url), "utf8"));
const { verifyAnchor, tamperHex } = await import("../src/anchor.mjs");
console.log("\nReceipt anchor on Soroban testnet, verified live by simulation, no secret:");
const anchorCheck = await verifyAnchor({ contractId: anchor.contractId, receiptDigest: anchor.receiptDigest, settlementHash: anchor.settlementHash });
const anchorTamper = await verifyAnchor({ contractId: anchor.contractId, receiptDigest: tamperHex(anchor.receiptDigest), settlementHash: anchor.settlementHash });
console.log(`anchor contract ${anchor.contractId}`);
console.log(`anchor tx ${anchor.anchorHash} ledger ${anchor.anchorLedger}: anchored=${anchorCheck.anchored} matches=${anchorCheck.matches}`);
console.log(`tampered digest: anchored=${anchorTamper.anchored} matches=${anchorTamper.matches}`);
console.log(`  https://stellar.expert/explorer/testnet/tx/${anchor.anchorHash}`);
if (!anchorCheck.anchored || !anchorCheck.matches || anchorTamper.matches) process.exitCode = 1;

const eurc = spike.assets.EURC;
console.log("\nSecond-asset settlement, exact proven amount only:");
const eurcCheck = await verifySettlementEvidence({
  hash: eurc.verdict.settlementHash, sdk,
  expected: { assetContract: eurc.contract, amount: "450", payTo: merchant, payer },
});
console.log(`official EURC x402 settlement ${eurc.verdict.settledAmount} EURC: verified=${eurcCheck.verified} successful=${eurcCheck.successful}${eurcCheck.ledger ? ` ledger=${eurcCheck.ledger}` : ""}`);
console.log(`  obtain hash ${eurc.verdict.obtainHash}, obtained ${eurc.verdict.obtainedAmount} EURC, target 0.01 EURC was not obtained and is not claimed`);
console.log(`  https://stellar.expert/explorer/testnet/tx/${eurc.verdict.settlementHash}`);
if (!eurcCheck.verified) process.exitCode = 1;
console.log("PYUSD settlement failed to prove on testnet and is not claimed. Run npm run spike-multi-asset for the exact blocked counts.");
console.log("Idempotency and spend governance proof is local deterministic, run npm run prove-governance. The onchain replay rejection above is the recorded arena 402.");

console.log(`Demo finished in ${((Date.now() - started) / 1000).toFixed(1)} seconds.`);
console.log("Full live settlement replay for builders: npm run setup, then npm run hero.");
