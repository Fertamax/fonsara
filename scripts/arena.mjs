// Fonsara arena phase two: impostor token, replay, upstream dead.
// Testnet only. Secrets read from .secrets/accounts.json, never printed.

import { readFile, writeFile } from "node:fs/promises";
import * as sdk from "@stellar/stellar-sdk";
import { x402Client, x402HTTPClient } from "@x402/fetch";
import { createEd25519Signer } from "@x402/stellar";
import { ExactStellarScheme } from "@x402/stellar/exact/client";
import { createMerchant } from "../src/merchant.mjs";
import { verifyPaymentRequirement, identifySacOrigin, createReplayGuard, createDailyLimitGuard, fetchWithTimeout, formatReasons } from "../src/verifier.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const accounts = JSON.parse(
  await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"),
);
const publicEvidence = JSON.parse(
  await readFile(new URL("../evidence/accounts-public.json", import.meta.url), "utf8"),
);
const impostor = JSON.parse(
  await readFile(new URL("../evidence/impostor.json", import.meta.url), "utf8"),
);

const { app, requestLog } = createMerchant({
  merchantAddress: accounts.merchant.publicKey,
  fakeSac: publicEvidence.fakeSac,
  impostorContract: impostor.impostorContract,
});
const server = app.listen(0, "127.0.0.1");
await new Promise((resolve) => server.once("listening", resolve));
const base = `http://127.0.0.1:${server.address().port}`;
const signer = createEd25519Signer(accounts.payer.secret, "stellar:testnet");

const ROUTE_PRICES = { "/official": "100000", "/impostor": "100000" };

const spendGuard = createDailyLimitGuard();
function makeClient({ guarded, verifierOptions = {}, path = "/official" }) {
  const decisions = [];
  const replayGuard = createReplayGuard();
  const client = x402Client.fromConfig({
    schemes: [
      { network: "stellar:*", client: new ExactStellarScheme(signer, { url: RPC_URL }) },
    ],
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
        ...verifierOptions,
      });
      decisions.push({ requirements: selectedRequirements, decision });
      if (decision.verdict !== "ALLOWED") {
        return { abort: true, reason: `Fonsara BLOCKED: ${formatReasons(decision.reasons)}` };
      }
    });
  }
  return { client, httpClient: new x402HTTPClient(client), decisions };
}

async function attempt(path, { guarded, verifierOptions } = {}) {
  const { client, httpClient, decisions } = makeClient({ guarded, verifierOptions, path });
  const before = requestLog.filter((r) => r.hasPaymentSignature).length;
  const first = await fetchWithTimeout(`${base}${path}`, {}, 10_000);
  const paymentRequired = httpClient.getPaymentRequiredResponse((n) => first.headers.get(n));
  let outcome;
  let replayHeaders = null;
  try {
    const payload = await client.createPaymentPayload(paymentRequired);
    replayHeaders = httpClient.encodePaymentSignatureHeader(payload);
    const paid = await fetchWithTimeout(`${base}${path}`, { headers: replayHeaders }, 30_000);
    let settle = null;
    let settleError = null;
    try {
      settle = httpClient.getPaymentSettleResponse((n) => paid.headers.get(n));
    } catch (err) {
      settleError = err.message;
    }
    outcome = { status: paid.status, body: (await paid.text()).slice(0, 1000), settle, settleError };
  } catch (err) {
    outcome = { status: first.status, error: err.message };
  }
  const after = requestLog.filter((r) => r.hasPaymentSignature).length;
  return {
    path,
    guarded,
    challenge: paymentRequired,
    decisions,
    merchantPaymentSignaturesReceived: after - before,
    outcome,
    replayHeaders,
  };
}

const results = {};
try {
  console.log("guarded impostor");
  results.guardedImpostor = await attempt("/impostor", { guarded: true });
  console.log(JSON.stringify(results.guardedImpostor.outcome));

  console.log("baseline impostor without guard");
  results.baselineImpostor = await attempt("/impostor", { guarded: false });
  console.log(JSON.stringify(results.baselineImpostor.outcome));

  console.log("guarded official then replay same payment signature");
  const official = await attempt("/official", { guarded: true });
  results.officialFirst = official;
  console.log(JSON.stringify(official.outcome));
  if (official.replayHeaders) {
    const before = requestLog.filter((r) => r.hasPaymentSignature).length;
    const replay = await fetchWithTimeout(`${base}/official`, { headers: official.replayHeaders }, 30_000);
    const replayBody = (await replay.text()).slice(0, 2000);
    const { httpClient } = makeClient({ guarded: true });
    let replaySettle = null;
    let replaySettleError = null;
    try {
      replaySettle = httpClient.getPaymentSettleResponse((n) => replay.headers.get(n));
    } catch (err) {
      replaySettleError = err.message;
    }
    results.replaySameSignature = {
      status: replay.status,
      body: replayBody,
      settle: replaySettle,
      settleError: replaySettleError,
      merchantPaymentSignaturesReceived:
        requestLog.filter((r) => r.hasPaymentSignature).length - before,
      firstSettlementHash: official.outcome.settle?.transaction ?? null,
    };
    console.log("replay", JSON.stringify(results.replaySameSignature));
  }

  console.log("guarded official with Horizon upstream dead");
  results.upstreamDead = await attempt("/official", {
    guarded: true,
    verifierOptions: {
      fetchImpl: async () => {
        throw new Error("simulated upstream dead");
      },
    },
  });
  console.log(JSON.stringify(results.upstreamDead.outcome));
} finally {
  server.close();
}

// Replay headers carry a signed payload. Keep them out of public evidence.
for (const r of Object.values(results)) delete r.replayHeaders;

const evidence = {
  product: "Fonsara",
  scope: "Pre-signature provenance check, testnet payment authorization only for USDC and EURC with proven settlement.",
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  impostorContract: impostor.impostorContract,
  results,
  merchantRequestLog: requestLog,
};
await writeFile(
  new URL("../evidence/arena-run.json", import.meta.url),
  JSON.stringify(evidence, null, 2),
);
console.log("evidence written to evidence/arena-run.json");
