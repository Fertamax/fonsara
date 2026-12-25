// Fonsara hero gate run: baseline versus guarded, same inputs, Stellar testnet.
// Fonsara pre-signature provenance check, Stellar testnet.
// Secrets are read from .secrets/accounts.json and never printed or saved to evidence.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import * as sdk from "@stellar/stellar-sdk";
import { x402Client, x402HTTPClient } from "@x402/fetch";
import { createEd25519Signer } from "@x402/stellar";
import { ExactStellarScheme } from "@x402/stellar/exact/client";
import { createMerchant } from "../src/merchant.mjs";
import {
  verifyPaymentRequirement,
  identifySacOrigin,
  makeReceipt,
  createReplayGuard,
  createDailyLimitGuard,
  fetchWithTimeout,
  OFFICIAL_TESTNET_USDC,
  formatReasons,
} from "../src/verifier.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const accounts = JSON.parse(
  await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"),
);
const publicEvidence = JSON.parse(
  await readFile(new URL("../evidence/accounts-public.json", import.meta.url), "utf8"),
);
const fakeSac = publicEvidence.fakeSac ?? "CD424UFIRMUPITHDXC6L5G4ZSDCSBXWEN5B5QFMK5FUNLCXP4MFCWLLI";
let impostorContract = process.env.FONSARA_IMPOSTOR_CONTRACT || null;
if (!impostorContract) {
  try {
    impostorContract = JSON.parse(
      await readFile(new URL("../evidence/impostor.json", import.meta.url), "utf8"),
    ).impostorContract;
  } catch {}
}

const { app, requestLog } = createMerchant({
  merchantAddress: accounts.merchant.publicKey,
  fakeSac,
  impostorContract,
});
const server = app.listen(0, "127.0.0.1");
await new Promise((resolve) => server.once("listening", resolve));
const base = `http://127.0.0.1:${server.address().port}`;
console.log(`merchant listening at ${base}`);

const signer = createEd25519Signer(accounts.payer.secret, "stellar:testnet");

const ROUTE_PRICES = { "/official": "100000", "/fake": "100000", "/official-expensive": "2000000", "/impostor": "100000" };

const spendGuard = createDailyLimitGuard();
function makeClient({ guarded, path }) {
  const decisions = [];
  const replayGuard = createReplayGuard();
  const client = x402Client.fromConfig({
    schemes: [
      { network: "stellar:*", client: new ExactStellarScheme(signer, { url: RPC_URL }) },
    ],
    // Allow non-default assets to reach the Fonsara hook so the rejection is
    // visibly Fonsara's decision, while keeping a small USD cap for defaults.
    // Fonsara policy is the cap that must be visible in the demo, so the SDK
    // USD cap is off and non-default assets may reach the hook.
    spendControls: { maxAmountPerPayment: false, allowedAssets: true },
  });
  if (guarded) {
    client.onBeforePaymentCreation(async ({ selectedRequirements }) => {
      const decision = await verifyPaymentRequirement(selectedRequirements, {
        identifyOrigin: (id) => identifySacOrigin(id, { sdk }),
        sdk,
        endpoint: `${base}${path}`,
        replayGuard,
        spendGuard,
        strictChallenge: true,
        resource: `${base}${path}`,
        policy: {
          expectedContext: {
            amount: ROUTE_PRICES[path],
            payTo: accounts.merchant.publicKey,
            endpoint: `${base}${path}`,
          },
        },
      });
      decisions.push({ requirements: selectedRequirements, decision });
      if (decision.verdict !== "ALLOWED") {
        return { abort: true, reason: `Fonsara BLOCKED: ${formatReasons(decision.reasons)}` };
      }
    });
  }
  return { client, httpClient: new x402HTTPClient(client), decisions };
}

async function attempt(path, { guarded }) {
  const { client, httpClient, decisions } = makeClient({ guarded, path });
  const signaturesBefore = requestLog.filter((r) => r.hasPaymentSignature).length;
  const first = await fetchWithTimeout(`${base}${path}`, {}, 10_000);
  const paymentRequired = httpClient.getPaymentRequiredResponse((name) =>
    first.headers.get(name),
  );
  let outcome;
  try {
    const payload = await client.createPaymentPayload(paymentRequired);
    const headers = httpClient.encodePaymentSignatureHeader(payload);
    const paid = await fetchWithTimeout(`${base}${path}`, { headers }, 30_000);
    const bodyText = await paid.text();
    let settle = null;
    let settleError = null;
    try {
      settle = httpClient.getPaymentSettleResponse((name) => paid.headers.get(name));
    } catch (err) {
      settleError = err.message;
    }
    outcome = {
      status: paid.status,
      body: bodyText.slice(0, 2000),
      settle,
      settleError,
    };
  } catch (err) {
    outcome = { status: first.status, error: err.message };
  }
  const signaturesAfter = requestLog.filter((r) => r.hasPaymentSignature).length;
  return {
    path,
    guarded,
    challenge: paymentRequired,
    decisions,
    merchantPaymentSignaturesReceived: signaturesAfter - signaturesBefore,
    outcome,
  };
}

const results = [];
try {
  console.log("baseline fake without Fonsara guard");
  results.push(await attempt("/fake", { guarded: false }));
  console.log(JSON.stringify(results.at(-1).outcome, null, 1));

  console.log("guarded fake with Fonsara");
  results.push(await attempt("/fake", { guarded: true }));
  console.log(JSON.stringify(results.at(-1), null, 1));

  console.log("guarded official with Fonsara");
  results.push(await attempt("/official", { guarded: true }));
  console.log(JSON.stringify(results.at(-1).outcome, null, 1));

  console.log("guarded official above policy limit");
  results.push(await attempt("/official-expensive", { guarded: true }));
  console.log(JSON.stringify(results.at(-1).outcome, null, 1));

  if (impostorContract) {
    console.log("guarded impostor token with Fonsara");
    results.push(await attempt("/impostor", { guarded: true }));
    console.log(JSON.stringify(results.at(-1), null, 1));
  }
} finally {
  server.close();
}

const officialRun = results.find((r) => r.path === "/official" && r.guarded);
const receipt = makeReceipt({
  challenge: officialRun.challenge,
  decision: officialRun.decisions[0].decision,
  settlementHash: officialRun.outcome.settle?.transaction ?? null,
});

const evidence = {
  product: "Fonsara",
  scope: "Pre-signature provenance check, testnet payment authorization only for USDC and EURC with proven settlement.",
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  facilitator: "https://x402.org/facilitator",
  officialUsdc: OFFICIAL_TESTNET_USDC,
  fakeSac,
  impostorContract,
  payer: accounts.payer.publicKey,
  merchant: accounts.merchant.publicKey,
  results,
  receipt,
  merchantRequestLog: requestLog,
};
await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
await writeFile(
  new URL("../evidence/hero-run.json", import.meta.url),
  JSON.stringify(evidence, null, 2),
);
console.log("receipt", JSON.stringify(receipt, null, 1));
console.log("evidence written to evidence/hero-run.json");
