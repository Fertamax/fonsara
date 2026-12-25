// Fonsara API marketplace + PQ receipt loop, Stellar testnet, 25 Dec 2026.
// Loop: catalog, agent buys API through x402 only after asset provenance
// verdict ALLOWED before signing, payout split to seller on delivery,
// SLA breach refund as a component, fake asset blocked at 0 merchant
// signatures, each settled outcome bound in an ML-DSA-44 signed receipt
// verified on Soroban (CAP-0087) on the spike contract, replay rejected,
// hash chained record including the blocked failure.
// Boundaries: staging, zero external customers sellers payers testers,
// signer and seller operated by Fonsara, not ZK, no privacy, receipt
// proves signer signed the binding, not API delivery quality.
// Secrets stay in .secrets/, evidence carries public data and hashes.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import express from "express";
import * as sdk from "@stellar/stellar-sdk";
import { paymentMiddlewareFromConfig } from "@x402/express";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { ExactStellarScheme as ServerScheme } from "@x402/stellar/exact/server";
import { x402Client, x402HTTPClient } from "@x402/fetch";
import { createEd25519Signer } from "@x402/stellar";
import { ExactStellarScheme as ClientScheme } from "@x402/stellar/exact/client";
import {
  verifyPaymentRequirement,
  identifySacOrigin,
  createReplayGuard,
  fetchWithTimeout,
  formatReasons,
} from "../src/verifier.mjs";
import {
  API_CATALOG,
  apiById,
  makePqReceipt,
  pqReceiptMessage,
  splitPayout,
  evaluateSla,
  StoreRecord,
  PQ_CONTEXT,
} from "../src/api-marketplace-pq.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const HORIZON = "https://horizon-testnet.stellar.org";
const USDC = { code: "USDC", issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5", contract: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA" };
const FAKE_SAC = "CD424UFIRMUPITHDXC6L5G4ZSDCSBXWEN5B5QFMK5FUNLCXP4MFCWLLI";
const ASSETS = { USDC, "USDC-FAKE": { code: "USDC", issuer: "GDYWWM3FITCP4ACSP6FIJZ4BCL6ET4TV7Z5PSSKVWSI7YOOJF7MRGC2E", contract: FAKE_SAC } };

const accounts = JSON.parse(await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"));
const payerKp = sdk.Keypair.fromSecret(accounts.payer.secret);
const merchantKp = sdk.Keypair.fromSecret(accounts.merchant.secret);
const sellerKp = sdk.Keypair.fromSecret(
  JSON.parse(await readFile(new URL("../.secrets/tool-store-seller.json", import.meta.url), "utf8")).secret,
);
const pqSpike = JSON.parse(await readFile(new URL("../evidence/pq-receipt-spike.json", import.meta.url), "utf8"));
const PQ_CONTRACT = pqSpike.contract.contractId;
const signerBin = new URL("../tools/pq-signer/target/release/pq-signer", import.meta.url).pathname;
const seedFile = new URL("../.secrets/pq-receipt-seed.hex", import.meta.url).pathname;
const signerInfo = JSON.parse(execFileSync(signerBin, ["init", seedFile], { encoding: "utf8" }));
if (signerInfo.publicKeySha256 !== pqSpike.signer.publicKeySha256) throw new Error("pq signer key mismatch");

const horizon = new sdk.Horizon.Server(HORIZON);
const rpc = new sdk.rpc.Server(RPC_URL);
const record = new StoreRecord();
const evidence = {
  product: "Fonsara API marketplace with ML-DSA-44 PQ receipt (testnet staging loop)",
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  claimLimits: [
    "Zero external customers, sellers, payers, and testers. Agent, merchant, seller, and PQ signer are Fonsara staging accounts.",
    "PQ receipt proves the registered ML-DSA signer signed the payment binding and Soroban verified it. It does not prove API delivery quality or signer recognition.",
    "Not ZK and no privacy. Payer, payee, asset, and amount stay public. Stellar transaction signatures remain Ed25519.",
    "Payout and refund are components of the loop, not the product claim.",
  ],
  payer: payerKp.publicKey(),
  merchant: merchantKp.publicKey(),
  seller: sellerKp.publicKey(),
  pqContract: PQ_CONTRACT,
  pqSignerPublicKeySha256: signerInfo.publicKeySha256,
  catalog: API_CATALOG,
  steps: {},
  checks: {},
};
async function save() {
  await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
  evidence.recordSummary = record.summary();
  evidence.recordVerified = record.verify();
  evidence.record = record.entries;
  await writeFile(new URL("../evidence/api-pq-marketplace.json", import.meta.url), JSON.stringify(evidence, null, 2) + "\n");
}

async function classicPayment(fromKp, to, asset, amountBaseUnits, memo) {
  const account = await horizon.loadAccount(fromKp.publicKey());
  const amount = (Number(amountBaseUnits) / 1e7).toFixed(7);
  const tx = new sdk.TransactionBuilder(account, { fee: sdk.BASE_FEE, networkPassphrase: sdk.Networks.TESTNET })
    .addOperation(sdk.Operation.payment({ destination: to, asset: new sdk.Asset(asset.code, asset.issuer), amount }))
    .addMemo(sdk.Memo.text(memo.slice(0, 28)))
    .setTimeout(120)
    .build();
  tx.sign(fromKp);
  const res = await horizon.submitTransaction(tx);
  return { hash: res.hash, ledger: res.ledger, amount };
}

const bytesN = (buf) => sdk.nativeToScVal(buf, { type: "bytes" });
async function pqVerifyOnchain({ paymentHash, receiptDigest, nonce, signatureHex }) {
  const account = await rpc.getAccount(merchantKp.publicKey());
  const tx = new sdk.TransactionBuilder(account, { fee: "1000000", networkPassphrase: sdk.Networks.TESTNET })
    .addOperation(
      new sdk.Contract(PQ_CONTRACT).call(
        "verify_receipt",
        new sdk.Address(merchantKp.publicKey()).toScVal(),
        bytesN(Buffer.from(signerInfo.publicKeyHex, "hex")),
        bytesN(Buffer.from(paymentHash, "hex")),
        bytesN(Buffer.from(receiptDigest, "hex")),
        sdk.nativeToScVal(BigInt(nonce), { type: "u64" }),
        bytesN(Buffer.from(signatureHex, "hex")),
      ),
    )
    .setTimeout(120)
    .build();
  const prepared = await rpc.prepareTransaction(tx);
  prepared.sign(merchantKp);
  const sent = await rpc.sendTransaction(prepared);
  if (sent.status === "ERROR") throw new Error(`pq verify send error ${JSON.stringify(sent.errorResult ?? sent)}`);
  let got = await rpc.getTransaction(sent.hash);
  for (let i = 0; i < 30 && got.status === "NOT_FOUND"; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    got = await rpc.getTransaction(sent.hash);
  }
  if (got.status !== "SUCCESS") throw new Error(`pq verify status ${got.status} ${sent.hash}`);
  return { hash: sent.hash, ledger: got.ledger };
}
async function pqSimulate({ paymentHash, receiptDigest, nonce, signatureHex }) {
  const account = await rpc.getAccount(merchantKp.publicKey());
  const tx = new sdk.TransactionBuilder(account, { fee: "1000000", networkPassphrase: sdk.Networks.TESTNET })
    .addOperation(
      new sdk.Contract(PQ_CONTRACT).call(
        "verify_receipt",
        new sdk.Address(merchantKp.publicKey()).toScVal(),
        bytesN(Buffer.from(signerInfo.publicKeyHex, "hex")),
        bytesN(Buffer.from(paymentHash, "hex")),
        bytesN(Buffer.from(receiptDigest, "hex")),
        sdk.nativeToScVal(BigInt(nonce), { type: "u64" }),
        bytesN(Buffer.from(signatureHex, "hex")),
      ),
    )
    .setTimeout(120)
    .build();
  const sim = await rpc.simulateTransaction(tx);
  if (sdk.rpc.Api.isSimulationError(sim)) return { ok: false, error: String(sim.error).slice(0, 400) };
  return { ok: true };
}
function signReceipt(paymentHash, receiptDigest, nonce) {
  const message = pqReceiptMessage(paymentHash, receiptDigest, nonce);
  const signatureHex = execFileSync(
    signerBin,
    ["sign", seedFile, message.toString("hex"), PQ_CONTEXT],
    { encoding: "utf8" },
  ).trim();
  return { messageHex: message.toString("hex"), signatureHex };
}

// Marketplace server: free catalog, paid API routes.
const app = express();
const requestLog = [];
app.use((req, res, next) => {
  requestLog.push({ path: req.path, hasPaymentSignature: Boolean(req.headers["payment-signature"]) });
  next();
});
app.get("/api/catalog", (req, res) => res.json({ apis: API_CATALOG, customers: 0 }));
const routes = {};
for (const tool of API_CATALOG) {
  routes[`GET /api/${tool.id}/run`] = {
    accepts: {
      scheme: "exact",
      price: { asset: ASSETS[tool.assetCode].contract, amount: tool.priceBaseUnits },
      network: "stellar:testnet",
      payTo: merchantKp.publicKey(),
      maxTimeoutSeconds: 300,
    },
    description: `${tool.name}, PQ signed receipt, SLA ${tool.slaMs}ms refund`,
  };
}
app.use(paymentMiddlewareFromConfig(routes, new HTTPFacilitatorClient({ url: "https://x402.org/facilitator" }), [
  { network: "stellar:testnet", server: new ServerScheme() },
]));
for (const tool of API_CATALOG) {
  app.get(`/api/${tool.id}/run`, async (req, res) => {
    const started = Date.now();
    if (tool.id === "slow-report") await new Promise((r) => setTimeout(r, 1600));
    res.json({ ok: true, api: tool.id, result: `${tool.name} result`, toolElapsedMs: Date.now() - started });
  });
}
const server = app.listen(0, "127.0.0.1");
await new Promise((r) => server.once("listening", r));
const base = `http://127.0.0.1:${server.address().port}`;
console.log("marketplace at", base);

const signer = createEd25519Signer(accounts.payer.secret, "stellar:testnet");
async function buy(toolId) {
  const tool = apiById(toolId);
  const path = `/api/${toolId}/run`;
  const decisions = [];
  const client = x402Client.fromConfig({
    schemes: [{ network: "stellar:*", client: new ClientScheme(signer, { url: RPC_URL }) }],
    spendControls: { maxAmountPerPayment: false, allowedAssets: true },
  });
  client.onBeforePaymentCreation(async ({ selectedRequirements }) => {
    const decision = await verifyPaymentRequirement(selectedRequirements, {
      identifyOrigin: (id) => identifySacOrigin(id, { sdk }),
      sdk,
      endpoint: `${base}${path}`,
      replayGuard: createReplayGuard(),
      strictChallenge: true,
      resource: `${base}${path}`,
      policy: { expectedContext: { amount: tool.priceBaseUnits, payTo: merchantKp.publicKey(), endpoint: `${base}${path}` } },
    });
    decisions.push({ verdict: decision.verdict, reasons: formatReasons(decision.reasons) });
    if (decision.verdict !== "ALLOWED") return { abort: true, reason: `Fonsara BLOCKED: ${formatReasons(decision.reasons)}` };
  });
  const httpClient = new x402HTTPClient(client);
  const sigBefore = requestLog.filter((r) => r.hasPaymentSignature).length;
  const first = await fetchWithTimeout(`${base}${path}`, {}, 10000);
  const paymentRequired = httpClient.getPaymentRequiredResponse((n) => first.headers.get(n));
  let outcome;
  try {
    const payload = await client.createPaymentPayload(paymentRequired);
    const headers = httpClient.encodePaymentSignatureHeader(payload);
    const paid = await fetchWithTimeout(`${base}${path}`, { headers }, 30000);
    const body = await paid.json().catch(() => ({}));
    let settle = null;
    try { settle = httpClient.getPaymentSettleResponse((n) => paid.headers.get(n)); } catch {}
    outcome = { status: paid.status, body, settle };
  } catch (err) {
    outcome = { status: first.status, error: err.message };
  }
  return {
    tool,
    decisions,
    merchantSignatures: requestLog.filter((r) => r.hasPaymentSignature).length - sigBefore,
    ...outcome,
  };
}

try {
  const catalog = await (await fetchWithTimeout(`${base}/api/catalog`, {}, 10000)).json();
  evidence.steps.catalog = { apis: catalog.apis.length, customers: catalog.customers };
  record.append("catalog_listed", evidence.steps.catalog);

  // 1. Delivered API: provenance ALLOWED, x402 settle, payout split, PQ receipt.
  const buy1 = await buy("provenance-report");
  const settle1 = buy1.settle?.transaction ?? null;
  evidence.steps.purchaseDelivered = {
    verdict: buy1.decisions[0]?.verdict,
    status: buy1.status,
    settlementHash: settle1,
    merchantSignatures: buy1.merchantSignatures,
    toolElapsedMs: buy1.body?.toolElapsedMs ?? null,
  };
  console.log("buy delivered", JSON.stringify(evidence.steps.purchaseDelivered));
  if (!settle1) throw new Error("delivered purchase did not settle");
  record.append("purchase_settled", { api: "provenance-report", settlementHash: settle1, verdict: buy1.decisions[0]?.verdict });
  const split = splitPayout("100000", 8000);
  const payout = await classicPayment(merchantKp, sellerKp.publicKey(), USDC, split.seller, "fonsara api payout");
  evidence.steps.payoutSplit = { ...split, sellerPayout: payout };
  record.append("payout_split", { api: "provenance-report", sellerBaseUnits: split.seller, payoutHash: payout.hash });
  console.log("payout", payout.hash);
  const receipt1 = makePqReceipt({
    catalogItem: "provenance-report",
    assetCode: "USDC",
    priceBaseUnits: "100000",
    payer: payerKp.publicKey(),
    payTo: merchantKp.publicKey(),
    paymentHash: settle1,
    provenanceVerdict: buy1.decisions[0]?.verdict,
    outcome: "delivered_payout",
    payoutHash: payout.hash,
    nonce: 10,
  });
  const sig1 = signReceipt(settle1, receipt1.receiptDigest, 10);
  const pq1 = await pqVerifyOnchain({ paymentHash: settle1, receiptDigest: receipt1.receiptDigest, nonce: 10, signatureHex: sig1.signatureHex });
  evidence.steps.pqReceiptDelivered = { ...receipt1, ...sig1, verifyHash: pq1.hash, verifyLedger: pq1.ledger };
  record.append("pq_receipt_verified", { api: "provenance-report", receiptDigest: receipt1.receiptDigest, verifyHash: pq1.hash });
  console.log("pq receipt delivered", pq1.hash);
  await save();

  // 2. SLA breach: settle, refund component, PQ receipt binds refund outcome.
  const buy2 = await buy("slow-report");
  const settle2 = buy2.settle?.transaction ?? null;
  const sla = evaluateSla(buy2.tool, buy2.body?.toolElapsedMs ?? 99999, buy2.body?.ok === true);
  evidence.steps.purchaseSlow = {
    verdict: buy2.decisions[0]?.verdict,
    status: buy2.status,
    settlementHash: settle2,
    merchantSignatures: buy2.merchantSignatures,
    toolElapsedMs: buy2.body?.toolElapsedMs ?? null,
    sla,
  };
  console.log("buy slow", JSON.stringify(evidence.steps.purchaseSlow));
  if (!settle2) throw new Error("slow purchase did not settle");
  record.append("purchase_settled", { api: "slow-report", settlementHash: settle2, slaBreached: sla.breached });
  if (!sla.breached) throw new Error("slow report did not breach SLA, refund path unproven");
  const refund = await classicPayment(merchantKp, payerKp.publicKey(), USDC, "100000", "fonsara api refund");
  evidence.steps.refundSla = { refundBaseUnits: "100000", refund };
  record.append("refund_issued", { api: "slow-report", refundHash: refund.hash, settlementHash: settle2 });
  console.log("refund", refund.hash);
  const receipt2 = makePqReceipt({
    catalogItem: "slow-report",
    assetCode: "USDC",
    priceBaseUnits: "100000",
    payer: payerKp.publicKey(),
    payTo: merchantKp.publicKey(),
    paymentHash: settle2,
    provenanceVerdict: buy2.decisions[0]?.verdict,
    outcome: "sla_breach_refund",
    refundHash: refund.hash,
    nonce: 11,
  });
  const sig2 = signReceipt(settle2, receipt2.receiptDigest, 11);
  const pq2 = await pqVerifyOnchain({ paymentHash: settle2, receiptDigest: receipt2.receiptDigest, nonce: 11, signatureHex: sig2.signatureHex });
  evidence.steps.pqReceiptRefund = { ...receipt2, ...sig2, verifyHash: pq2.hash, verifyLedger: pq2.ledger };
  record.append("pq_receipt_verified", { api: "slow-report", receiptDigest: receipt2.receiptDigest, verifyHash: pq2.hash });
  console.log("pq receipt refund", pq2.hash);
  await save();

  // 3. Fake asset API: provenance blocks before signing, failure recorded.
  const buyFake = await buy("fake-report");
  evidence.steps.purchaseFake = {
    verdict: buyFake.decisions[0]?.verdict,
    reasons: buyFake.decisions[0]?.reasons,
    merchantSignatures: buyFake.merchantSignatures,
    settled: Boolean(buyFake.settle?.transaction),
  };
  record.append("purchase_blocked", { api: "fake-report", verdict: buyFake.decisions[0]?.verdict, merchantSignatures: buyFake.merchantSignatures });
  console.log("buy fake", JSON.stringify(evidence.steps.purchaseFake));

  // 4. Replay of the delivered PQ receipt must be rejected.
  const replay = await pqSimulate({ paymentHash: settle1, receiptDigest: receipt1.receiptDigest, nonce: 10, signatureHex: sig1.signatureHex });
  evidence.steps.pqReplay = replay;
  record.append("pq_replay_rejected", { receiptDigest: receipt1.receiptDigest, error: replay.error ?? null });
  console.log("pq replay", JSON.stringify(replay));

  evidence.checks = {
    deliveredSettled: Boolean(settle1),
    provenanceAllowedBeforeSigning: buy1.decisions[0]?.verdict === "ALLOWED",
    payoutHash: payout.hash,
    pqReceiptDeliveredHash: pq1.hash,
    slaRefundHash: refund.hash,
    pqReceiptRefundHash: pq2.hash,
    fakeBlockedZeroSignatures:
      buyFake.decisions[0]?.verdict !== "ALLOWED" && buyFake.merchantSignatures === 0 && !buyFake.settle?.transaction,
    pqReplayRejected: replay.ok === false,
    recordVerified: record.verify(),
    customers: 0,
  };
  await save();
} finally {
  server.close();
}
console.log("checks", JSON.stringify(evidence.checks, null, 2));
console.log("evidence written to evidence/api-pq-marketplace.json");
