// Fonsara one-command judge demo. No secrets, no wallet, no API key.
// It re-reads live Stellar testnet state and verifies the recorded hero
// settlement hashes on Horizon, so the proof is checked, not just printed.

import { readFile } from "node:fs/promises";
import * as sdk from "@stellar/stellar-sdk";
import {
  verifyPaymentRequirement,
  identifySacOrigin,
  OFFICIAL_TESTNET_USDC,
} from "../src/verifier.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const started = Date.now();
const hero = JSON.parse(await readFile(new URL("../evidence/hero-run.json", import.meta.url), "utf8"));
const arena = JSON.parse(await readFile(new URL("../evidence/arena-run.json", import.meta.url), "utf8"));
const suite = JSON.parse(await readFile(new URL("../evidence/attack-suite.json", import.meta.url), "utf8"));
const impostor = JSON.parse(await readFile(new URL("../evidence/impostor.json", import.meta.url), "utf8"));
const accounts = JSON.parse(await readFile(new URL("../evidence/accounts-public.json", import.meta.url), "utf8"));
const merchant = accounts.accounts.merchant.publicKey;

console.log("Fonsara traces every asset back to its source.");
console.log("Know the issuer before your agent pays.\n");

async function horizonTx(hash) {
  try {
    const res = await fetch(`https://horizon-testnet.stellar.org/transactions/${hash}`);
    if (!res.ok) return { hash, successful: false, error: `Horizon HTTP ${res.status}` };
    const body = await res.json();
    return { hash, successful: body.successful, ledger: body.ledger };
  } catch (err) {
    return { hash, successful: false, error: `Horizon unreachable: ${err.cause?.code ?? err.message}` };
  }
}

// The receipt digest binds the hero run settlement, so that exact hash is
// the official settlement shown first. The arena official settlement is a
// separate recorded run used for the replay case, labeled as such below.
const officialHash = hero.receipt.settlementHash;
const arenaOfficialHash = arena.results.officialFirst.outcome.settle.transaction;
const baselineFake = hero.results.find((r) => r.path === "/fake" && !r.guarded);
const guardedFake = hero.results.find((r) => r.path === "/fake" && r.guarded);
const baselineImpostorHash = arena.results.baselineImpostor.outcome.settle?.transaction;

console.log("Recorded proof from 21 Dec 2026, hashes re-verified on Horizon right now:");
let horizonOk = true;
for (const [label, hash] of [
  ["hero run, official USDC settlement with Fonsara", officialHash],
  ["hero run, fake USDC settlement without Fonsara, baseline", baselineFake.outcome.settle.transaction],
  ["arena run, impostor USDC settlement without Fonsara, baseline", baselineImpostorHash],
  ["arena run, official USDC settlement used for the replay case", arenaOfficialHash],
]) {
  const check = await horizonTx(hash);
  if (check.successful !== true) horizonOk = false;
  console.log(`${label}: successful=${check.successful}${check.ledger ? ` ledger=${check.ledger}` : ""}${check.error ? ` (${check.error})` : ""}`);
  console.log(`  https://stellar.expert/explorer/testnet/tx/${hash}`);
}
if (!horizonOk) {
  console.log("Horizon re-verification could not complete, so this demo fails closed instead of claiming the recorded proof was checked.");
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
console.log(`calibrated attack suite, recorded score: ${suite.score}\n`);

console.log("Live provenance check right now, read only:");
for (const [label, asset] of [
  ["official USDC", OFFICIAL_TESTNET_USDC.assetContract],
  ["real issued fake USDC", accounts.fakeSac],
  ["SEP-41 impostor symbol USDC", impostor.impostorContract],
]) {
  const decision = await verifyPaymentRequirement(
    { network: "stellar:testnet", scheme: "exact", amount: "100000", asset, payTo: merchant },
    { identifyOrigin: (id) => identifySacOrigin(id, { rpcUrl: RPC_URL, sdk }) },
  );
  console.log(`${label}: ${decision.verdict}${decision.reasons.length ? ` (${decision.reasons[0]})` : ""}`);
}

console.log(`\nHero run receipt, recorded 21 Dec 2026:`);
console.log(`  settlement hash bound by the receipt: ${hero.receipt.settlementHash}`);
console.log(`  receipt digest: ${hero.receipt.receiptDigest}`);
console.log(`Demo finished in ${((Date.now() - started) / 1000).toFixed(1)} seconds.`);
console.log("Full live settlement replay for builders: npm run setup, then npm run hero.");
