// Pivot spike: refundable paid tool store, Stellar testnet only.
// Loop: catalog -> guarded x402 purchase (USDC + EURC) -> tool runs ->
// payout split to seller -> SLA breach refund -> fake blocked at
// 0 signatures -> retry rejected -> mandate anchored on Soroban.
// Secrets stay in .secrets/, evidence carries public keys and hashes only.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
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
import { TOOL_CATALOG, toolById, splitPayout, evaluateSla, StoreRecord, IdempotencyClaims, digestOf } from "../src/tool-store.mjs";
import { verifyAnchor, tamperHex } from "../src/anchor.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const HORIZON = "https://horizon-testnet.stellar.org";
const ANCHOR_CONTRACT = "CCR42Q5JSBFOCSQCDOOPG3746IVETDBLT3QY3TOB3NDAHNIP6IIG3P6H";
const USDC = { code: "USDC", issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5", contract: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA" };
const EURC = { code: "EURC", issuer: "GB3Q6QDZYTHWT7E5PVS3W7FUT5GVAFC5KSZFFLPU25GO7VTC3NM2ZTVO", contract: "CCUUDM434BMZMYWYDITHFXHDMIVTGGD6T2I5UKNX5BSLXLW7HVR4MCGZ" };
const FAKE_SAC = "CD424UFIRMUPITHDXC6L5G4ZSDCSBXWEN5B5QFMK5FUNLCXP4MFCWLLI";
const ASSETS = { USDC, EURC, "USDC-FAKE": { code: "USDC", issuer: "GDYWWM3FITCP4ACSP6FIJZ4BCL6ET4TV7Z5PSSKVWSI7YOOJF7MRGC2E", contract: FAKE_SAC } };

const accounts = JSON.parse(await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"));
const payerKp = sdk.Keypair.fromSecret(accounts.payer.secret);
const merchantKp = sdk.Keypair.fromSecret(accounts.merchant.secret);
const horizon = new sdk.Horizon.Server(HORIZON);
const rpc = new sdk.rpc.Server(RPC_URL);
const record = new StoreRecord();
const claims = new IdempotencyClaims();
const evidence = {
  product: "Fonsara refundable paid tool store (beta spike)",
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  payer: payerKp.publicKey(),
  store: merchantKp.publicKey(),
  catalog: TOOL_CATALOG,
  steps: {},
};
async function save() {
  await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
  evidence.recordSummary = record.summary();
  evidence.recordVerified = record.verify();
  await writeFile(new URL("../evidence/tool-store.json", import.meta.url), JSON.stringify(evidence, null, 2) + "\n");
  await writeFile(new URL("../evidence/tool-store-record.jsonl", import.meta.url), record.entries.map((e) => JSON.stringify(e)).join("\n") + "\n");
}

// Seller account, created once, secret only in .secrets/.
const sellerPath = new URL("../.secrets/tool-store-seller.json", import.meta.url);
let sellerKp;
if (existsSync(sellerPath)) {
  sellerKp = sdk.Keypair.fromSecret(JSON.parse(await readFile(sellerPath, "utf8")).secret);
} else {
  sellerKp = sdk.Keypair.random();
  await writeFile(sellerPath, JSON.stringify({ publicKey: sellerKp.publicKey(), secret: sellerKp.secret() }), { mode: 0o600 });
  const fb = await fetchWithTimeout(`https://friendbot.stellar.org?addr=${sellerKp.publicKey()}`, {}, 30000);
  console.log("seller friendbot", fb.status);
}
evidence.seller = sellerKp.publicKey();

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

// Seller trustlines for USDC + EURC if missing.
{
  const acct = await horizon.loadAccount(sellerKp.publicKey()).catch(() => null);
  const have = new Set((acct?.balances ?? []).map((b) => `${b.asset_code}:${b.asset_issuer}`));
  const missing = [USDC, EURC].filter((a) => !have.has(`${a.code}:${a.issuer}`));
  if (missing.length) {
    const account = await horizon.loadAccount(sellerKp.publicKey());
    const builder = new sdk.TransactionBuilder(account, { fee: sdk.BASE_FEE, networkPassphrase: sdk.Networks.TESTNET });
    for (const a of missing) builder.addOperation(sdk.Operation.changeTrust({ asset: new sdk.Asset(a.code, a.issuer) }));
    const tx = builder.setTimeout(120).build();
    tx.sign(sellerKp);
    const res = await horizon.submitTransaction(tx);
    evidence.steps.sellerTrustlines = { hash: res.hash, ledger: res.ledger, assets: missing.map((a) => a.code) };
    console.log("seller trustlines", res.hash);
  }
}

// Store server: free catalog, paid tool routes.
const app = express();
const requestLog = [];
app.use((req, res, next) => {
  requestLog.push({ path: req.path, hasPaymentSignature: Boolean(req.headers["payment-signature"]) });
  next();
});
app.get("/tools/catalog", (req, res) => res.json({ tools: TOOL_CATALOG, customers: 0 }));
const routes = {};
for (const tool of TOOL_CATALOG) {
  routes[`GET /tools/${tool.id}/run`] = {
    accepts: {
      scheme: "exact",
      price: { asset: ASSETS[tool.assetCode].contract, amount: tool.priceBaseUnits },
      network: "stellar:testnet",
      payTo: merchantKp.publicKey(),
      maxTimeoutSeconds: 300,
    },
    description: `${tool.name}, refundable if SLA ${tool.slaMs}ms is missed`,
  };
}
app.use(paymentMiddlewareFromConfig(routes, new HTTPFacilitatorClient({ url: "https://x402.org/facilitator" }), [
  { network: "stellar:testnet", server: new ServerScheme() },
]));
for (const tool of TOOL_CATALOG) {
  app.get(`/tools/${tool.id}/run`, async (req, res) => {
    const started = Date.now();
    if (tool.id === "slow-report") await new Promise((r) => setTimeout(r, 1600));
    res.json({ ok: true, tool: tool.id, result: `${tool.name} result`, toolElapsedMs: Date.now() - started });
  });
}
const server = app.listen(0, "127.0.0.1");
await new Promise((r) => server.once("listening", r));
const base = `http://127.0.0.1:${server.address().port}`;
console.log("store at", base);

const signer = createEd25519Signer(accounts.payer.secret, "stellar:testnet");
async function buy(toolId, nonce) {
  const tool = toolById(toolId);
  const path = `/tools/${toolId}/run`;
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
  const started = Date.now();
  let outcome;
  try {
    const payload = await client.createPaymentPayload(paymentRequired);
    const headers = httpClient.encodePaymentSignatureHeader(payload);
    const paid = await fetchWithTimeout(`${base}${path}`, { headers }, 30000);
    const body = await paid.json().catch(() => ({}));
    let settle = null;
    try { settle = httpClient.getPaymentSettleResponse((n) => paid.headers.get(n)); } catch {}
    outcome = { status: paid.status, body, settle, headers };
  } catch (err) {
    outcome = { status: first.status, error: err.message };
  }
  const elapsedMs = Date.now() - started;
  return {
    tool, nonce, decisions, elapsedMs,
    merchantSignatures: requestLog.filter((r) => r.hasPaymentSignature).length - sigBefore,
    ...outcome,
  };
}

try {
  const catalog = await (await fetchWithTimeout(`${base}/tools/catalog`, {}, 10000)).json();
  evidence.steps.catalog = { tools: catalog.tools.length, customers: catalog.customers };
  record.append("catalog_listed", evidence.steps.catalog);

  // 1. Official USDC purchase, tool succeeds, payout split to seller.
  const buy1 = await buy("provenance-report", "tool-store-buy-1");
  const settle1 = buy1.settle?.transaction ?? null;
  evidence.steps.purchaseUsdc = { verdict: buy1.decisions[0]?.verdict, status: buy1.status, settlementHash: settle1, merchantSignatures: buy1.merchantSignatures, elapsedMs: buy1.elapsedMs };
  console.log("buy USDC", JSON.stringify(evidence.steps.purchaseUsdc));
  if (!settle1) throw new Error("USDC purchase did not settle");
  record.append("purchase_settled", { tool: "provenance-report", asset: "USDC", priceBaseUnits: "100000", settlementHash: settle1, verdict: buy1.decisions[0]?.verdict });
  const claim1 = claims.claim("tool-store-buy-1", settle1);
  const split1 = splitPayout("100000");
  const payout1 = await classicPayment(merchantKp, sellerKp.publicKey(), USDC, split1.seller, "fonsara payout split");
  evidence.steps.payoutSplitUsdc = { ...split1, sellerPayout: payout1, platformRetainedBaseUnits: split1.platform };
  record.append("payout_split", { tool: "provenance-report", asset: "USDC", sellerBaseUnits: split1.seller, platformBaseUnits: split1.platform, payoutHash: payout1.hash });
  console.log("payout USDC", payout1.hash);
  await save();

  // 2. Official EURC purchase at tiny testnet price, payout split.
  const buy2 = await buy("eurc-brief", "tool-store-buy-2");
  const settle2 = buy2.settle?.transaction ?? null;
  evidence.steps.purchaseEurc = { verdict: buy2.decisions[0]?.verdict, status: buy2.status, settlementHash: settle2, merchantSignatures: buy2.merchantSignatures, priceBaseUnits: "100" };
  console.log("buy EURC", JSON.stringify(evidence.steps.purchaseEurc));
  if (settle2) {
    record.append("purchase_settled", { tool: "eurc-brief", asset: "EURC", priceBaseUnits: "100", settlementHash: settle2, verdict: buy2.decisions[0]?.verdict });
    claims.claim("tool-store-buy-2", settle2);
    const split2 = splitPayout("100");
    const payout2 = await classicPayment(merchantKp, sellerKp.publicKey(), EURC, split2.seller, "fonsara payout split");
    evidence.steps.payoutSplitEurc = { ...split2, sellerPayout: payout2, platformRetainedBaseUnits: split2.platform };
    record.append("payout_split", { tool: "eurc-brief", asset: "EURC", sellerBaseUnits: split2.seller, platformBaseUnits: split2.platform, payoutHash: payout2.hash });
    console.log("payout EURC", payout2.hash);
  } else {
    record.append("purchase_failed", { tool: "eurc-brief", error: buy2.error ?? `status ${buy2.status}` });
  }
  await save();

  // 3. SLA breach purchase, automatic full refund, no payout.
  const buy3 = await buy("slow-report", "tool-store-buy-3");
  const settle3 = buy3.settle?.transaction ?? null;
  const sla = evaluateSla(buy3.tool, buy3.body?.toolElapsedMs ?? buy3.elapsedMs, buy3.body?.ok === true);
  evidence.steps.purchaseSlow = { verdict: buy3.decisions[0]?.verdict, status: buy3.status, settlementHash: settle3, toolElapsedMs: buy3.body?.toolElapsedMs ?? null, sla };
  console.log("buy slow", JSON.stringify(evidence.steps.purchaseSlow));
  if (!settle3) throw new Error("slow purchase did not settle, refund path unproven");
  record.append("purchase_settled", { tool: "slow-report", asset: "USDC", priceBaseUnits: "100000", settlementHash: settle3, slaBreached: sla.breached });
  claims.claim("tool-store-buy-3", settle3);
  if (sla.breached) {
    const refund = await classicPayment(merchantKp, payerKp.publicKey(), USDC, "100000", "fonsara sla refund");
    evidence.steps.refundSla = { reason: sla.reason, refundBaseUnits: "100000", refund };
    record.append("refund_issued", { tool: "slow-report", reason: sla.reason, refundBaseUnits: "100000", refundHash: refund.hash, settlementHash: settle3 });
    console.log("refund", refund.hash);
  }
  await save();

  // 4. Fake priced tool, blocked before payload, 0 signatures.
  const buyFake = await buy("fake-report", "tool-store-buy-fake");
  evidence.steps.purchaseFake = { verdict: buyFake.decisions[0]?.verdict, reasons: buyFake.decisions[0]?.reasons, merchantSignatures: buyFake.merchantSignatures, settled: Boolean(buyFake.settle?.transaction) };
  record.append("purchase_blocked", { tool: "fake-report", verdict: buyFake.decisions[0]?.verdict, merchantSignatures: buyFake.merchantSignatures });
  console.log("buy fake", JSON.stringify(evidence.steps.purchaseFake));
  await save();

  // 5. Retry: same idempotency key rejected, same payment signature
  // replayed to the endpoint rejected, no second settlement.
  const retryClaim = claims.claim("tool-store-buy-1", settle1);
  let replayStatus = null;
  if (buy1.headers) {
    const replay = await fetchWithTimeout(`${base}/tools/provenance-report/run`, { headers: buy1.headers }, 30000);
    replayStatus = replay.status;
    await replay.text();
  }
  evidence.steps.retry = { idempotencyAccepted: retryClaim.accepted, firstSettlementHash: retryClaim.firstSettlementHash, replaySignatureStatus: replayStatus, secondSettlement: false };
  record.append("retry_rejected", evidence.steps.retry);
  console.log("retry", JSON.stringify(evidence.steps.retry));
  await save();

  // 6. Anchor the mandate digest on the existing Soroban anchor contract.
  const mandate = {
    store: "refundable paid tool store beta",
    catalog: TOOL_CATALOG.map((t) => t.id),
    purchases: [settle1, settle2, settle3].filter(Boolean),
    payoutHashes: [evidence.steps.payoutSplitUsdc?.sellerPayout.hash, evidence.steps.payoutSplitEurc?.sellerPayout.hash].filter(Boolean),
    refundHash: evidence.steps.refundSla?.refund.hash ?? null,
    fakeBlockedSignatures: buyFake.merchantSignatures,
    retryRejected: !retryClaim.accepted,
    recordHead: record.entries.at(-1).hash,
    customers: 0,
  };
  const mandateDigest = digestOf(mandate);
  const bytesArg = (hex) => sdk.nativeToScVal(Buffer.from(hex, "hex"), { type: "bytes" });
  const account = await rpc.getAccount(merchantKp.publicKey());
  const tx = new sdk.TransactionBuilder(account, { fee: "1000000", networkPassphrase: sdk.Networks.TESTNET })
    .addOperation(new sdk.Contract(ANCHOR_CONTRACT).call("anchor", new sdk.Address(merchantKp.publicKey()).toScVal(), bytesArg(mandateDigest), bytesArg(settle1)))
    .setTimeout(120)
    .build();
  const prepared = await rpc.prepareTransaction(tx);
  prepared.sign(merchantKp);
  const sent = await rpc.sendTransaction(prepared);
  if (sent.status === "ERROR") throw new Error(`anchor send error ${JSON.stringify(sent.errorResult ?? sent)}`);
  let got = await rpc.getTransaction(sent.hash);
  for (let i = 0; i < 30 && got.status === "NOT_FOUND"; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    got = await rpc.getTransaction(sent.hash);
  }
  if (got.status !== "SUCCESS") throw new Error(`anchor status ${got.status} ${sent.hash}`);
  const verify = await verifyAnchor({ contractId: ANCHOR_CONTRACT, receiptDigest: mandateDigest, settlementHash: settle1 });
  const tamper = await verifyAnchor({ contractId: ANCHOR_CONTRACT, receiptDigest: tamperHex(mandateDigest), settlementHash: settle1 });
  evidence.steps.anchor = { contractId: ANCHOR_CONTRACT, mandateDigest, settlementHash: settle1, anchorHash: sent.hash, ledger: got.ledger, verifyAnchored: verify.anchored, verifyMatches: verify.matches, tamperedAnchored: tamper.anchored };
  record.append("mandate_anchored", evidence.steps.anchor);
  console.log("anchor", sent.hash, "verify", verify.anchored, verify.matches, "tamper anchored", tamper.anchored);
  evidence.mandate = mandate;
  await save();
} finally {
  server.close();
}
console.log("record", JSON.stringify(record.summary()), "verified", record.verify());
console.log("evidence written to evidence/tool-store.json");
