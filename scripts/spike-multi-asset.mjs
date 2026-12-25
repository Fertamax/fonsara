// Fonsara multi-asset spike: can official EURC / PYUSD on Stellar testnet be
// obtained without a manual captcha faucet, then settled?
// Testnet only. No mainnet, no faucet, no hanging buy offers, no publication.
// Read-only checks first (Horizon order book, SDEX offers, strict-receive and
// strict-send paths, liquidity pools, trustlines, balances, Soroswap testnet
// aggregator probe). Execution only if a real path exists at a sane price:
// path payment to obtain 0.01, then a small settlement to the merchant
// (x402 exact first, SAC transfer fallback, classic payment last fallback,
// each labelled exactly). A settlement is claimed only with a confirmed hash.
// Secrets are read from .secrets/accounts.json only when execution is needed
// and are never printed or saved. Exit 0 even when blocked; blocked is a
// result. Non-zero only on script error.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import * as sdk from "@stellar/stellar-sdk";
import {
  OFFICIAL_TESTNET_ASSETS,
  OFFICIAL_TESTNET_USDC,
  NATIVE_XLM_SAC,
} from "../src/verifier.mjs";

const HORIZON = "https://horizon-testnet.stellar.org";
const RPC_URL = "https://soroban-testnet.stellar.org";
const NETWORK_PASSPHRASE = "Test SDF Network ; September 2015";
const TARGET_AMOUNT = "0.01";
const SETTLE_AMOUNT_STROOPS = "50000"; // 0.005 at 7 decimals
const CAPS = { USDC: "0.10", XLM: "5" }; // max source amount for 0.01 target
const LIMIT = 200;

const publicEvidence = JSON.parse(
  await readFile(new URL("../evidence/accounts-public.json", import.meta.url), "utf8"),
);
const payer = publicEvidence.accounts.payer.publicKey;
const merchant = publicEvidence.accounts.merchant.publicKey;
const usdc = OFFICIAL_TESTNET_USDC;
const targets = OFFICIAL_TESTNET_ASSETS.filter((a) => ["EURC", "PYUSD"].includes(a.assetCode));
if (targets.length !== 2) throw new Error("registry must contain EURC and PYUSD testnet entries");

async function fetchJson(url, { method = "GET", body = null, timeoutMs = 10_000, headers = {} } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method,
      signal: ctrl.signal,
      headers: { accept: "application/json", ...headers },
      body: body == null ? undefined : typeof body === "string" ? body : JSON.stringify(body),
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { endpoint: url, status: res.status, ok: res.ok, json, textSnippet: text.slice(0, 600), bytes: text.length, _fullText: text };
  } catch (err) {
    return { endpoint: url, status: null, ok: false, json: null, error: `${err.name}: ${err.message}`, textSnippet: "", bytes: 0 };
  } finally {
    clearTimeout(timer);
  }
}

const qs = (obj) => new URLSearchParams(obj).toString();
const creditParams = (prefix, code, issuer) => ({
  [`${prefix}_asset_type`]: code.length <= 4 ? "credit_alphanum4" : "credit_alphanum12",
  [`${prefix}_asset_code`]: code,
  [`${prefix}_asset_issuer`]: issuer,
});
const records = (r) => r.json?._embedded?.records ?? [];

function toStroops(decimal) {
  const [whole, frac = ""] = String(decimal).split(".");
  return BigInt(whole || "0") * 10_000_000n + BigInt((frac + "0000000").slice(0, 7) || "0");
}
function fromStroops(stroops) {
  const s = BigInt(stroops);
  const whole = s / 10_000_000n;
  const frac = String(s % 10_000_000n).padStart(7, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}

async function accountState(publicKey, asset) {
  const r = await fetchJson(`${HORIZON}/accounts/${publicKey}`);
  if (!r.ok) return { endpoint: r.endpoint, status: r.status, error: r.error ?? r.textSnippet, trustline: null, balance: null };
  const balances = r.json.balances ?? [];
  const line = balances.find((b) => b.asset_code === asset.assetCode && b.asset_issuer === asset.issuer) ?? null;
  const pick = (code, issuer) =>
    balances.find((b) => (code === "XLM" ? b.asset_type === "native" : b.asset_code === code && b.asset_issuer === issuer))?.balance ?? null;
  return {
    endpoint: r.endpoint,
    status: r.status,
    sequence: r.json.sequence,
    trustline: Boolean(line),
    balance: line?.balance ?? null,
    trustlineLimit: line?.limit ?? null,
    xlmBalance: pick("XLM"),
    usdcBalance: pick("USDC", usdc.issuer),
    balanceLines: balances.map((b) => ({
      asset: b.asset_type === "native" ? "XLM" : `${b.asset_code}:${b.asset_issuer}`,
      balance: b.balance,
    })),
  };
}

async function orderbook(selling, asset) {
  // selling = base (XLM or USDC), buying = counter (target asset).
  // bids = offers buying the base paying the target asset, i.e. target sellers.
  const params = selling === "XLM"
    ? { selling_asset_type: "native", ...creditParams("buying", asset.assetCode, asset.issuer), limit: LIMIT }
    : { ...creditParams("selling", "USDC", usdc.issuer), ...creditParams("buying", asset.assetCode, asset.issuer), limit: LIMIT };
  const r = await fetchJson(`${HORIZON}/order_book?${qs(params)}`);
  const bids = r.json?.bids ?? [];
  const asks = r.json?.asks ?? [];
  const top = (arr) => (arr.length ? { price: arr[0].price, amount: arr[0].amount } : null);
  return {
    endpoint: r.endpoint, status: r.status, error: r.error ?? null,
    base: selling, counter: asset.assetCode,
    bidsCount: bids.length, asksCount: asks.length,
    bidsNote: "bids buy base paying target asset = target-asset sellers",
    bestBid: top(bids), bestAsk: top(asks),
  };
}

async function offersSellingAsset(buying, asset) {
  const params = buying === "XLM"
    ? { ...creditParams("selling", asset.assetCode, asset.issuer), buying_asset_type: "native", limit: LIMIT }
    : { ...creditParams("selling", asset.assetCode, asset.issuer), ...creditParams("buying", "USDC", usdc.issuer), limit: LIMIT };
  const r = await fetchJson(`${HORIZON}/offers?${qs(params)}`);
  const recs = records(r);
  return {
    endpoint: r.endpoint, status: r.status, error: r.error ?? null,
    selling: asset.assetCode, buying, count: recs.length, countCappedAtLimit: recs.length >= LIMIT,
    first: recs.length
      ? { id: recs[0].id, seller: recs[0].seller, amount: recs[0].amount, price: recs[0].price }
      : null,
  };
}

async function strictReceive(source, asset, { destinationAccount = null, amount = TARGET_AMOUNT } = {}) {
  const params = {
    source_assets: source === "XLM" ? "native" : `USDC:${usdc.issuer}`,
    destination_amount: amount,
    ...(destinationAccount
      ? { destination_account: destinationAccount, ...creditParams("destination", asset.assetCode, asset.issuer) }
      : creditParams("destination", asset.assetCode, asset.issuer)),
  };
  const r = await fetchJson(`${HORIZON}/paths/strict-receive?${qs(params)}`);
  const recs = records(r);
  return {
    endpoint: r.endpoint, status: r.status, error: r.error ?? null,
    from: source, destinationAmount: amount,
    destinationAccount: destinationAccount ?? null,
    count: recs.length,
    paths: recs.slice(0, 5).map((p) => ({
      sourceAmount: p.source_amount,
      sourceAsset: p.source_asset_type === "native" ? "XLM" : `${p.source_asset_code}:${p.source_asset_issuer}`,
      path: (p.path ?? []).map((a) => (a.asset_type === "native" ? "XLM" : `${a.asset_code}:${a.asset_issuer}`)),
    })),
    raw: recs,
  };
}

async function strictSend(source, asset) {
  const sourceAmount = source === "XLM" ? "1" : "0.02";
  const params = {
    source_account: payer,
    source_amount: sourceAmount,
    destination_assets: `${asset.assetCode}:${asset.issuer}`,
    ...(source === "XLM" ? { source_asset_type: "native" } : creditParams("source", "USDC", usdc.issuer)),
  };
  const r = await fetchJson(`${HORIZON}/paths/strict-send?${qs(params)}`);
  const recs = records(r);
  return {
    endpoint: r.endpoint, status: r.status, error: r.error ?? null,
    from: source, sourceAmount, count: recs.length,
    paths: recs.slice(0, 5).map((p) => ({
      destinationAmount: p.destination_amount,
      path: (p.path ?? []).map((a) => (a.asset_type === "native" ? "XLM" : `${a.asset_code}:${a.asset_issuer}`)),
    })),
  };
}

async function pools(reserves, label) {
  const r = await fetchJson(`${HORIZON}/liquidity_pools?${qs({ reserves, limit: LIMIT })}`);
  const recs = records(r);
  return {
    endpoint: r.endpoint, status: r.status, error: r.error ?? null, label, reserves,
    count: recs.length,
    pools: recs.slice(0, 5).map((p) => ({
      id: p.id, totalShares: p.total_shares, totalTrustlines: p.total_trustlines,
      reserves: (p.reserves ?? []).map((x) => ({ asset: x.asset, amount: x.amount })),
    })),
  };
}

async function assetStats(asset) {
  const r = await fetchJson(`${HORIZON}/assets?${qs({ asset_code: asset.assetCode, asset_issuer: asset.issuer })}`);
  const rec = records(r)[0] ?? null;
  return {
    endpoint: r.endpoint, status: r.status, error: r.error ?? null,
    found: Boolean(rec),
    contractId: rec?.contract_id ?? null,
    balances: rec?.balances ?? null,
    accounts: rec?.accounts ?? null,
    numContracts: rec?.num_contracts ?? null,
    numClaimableBalances: rec?.num_claimable_balances ?? null,
    numLiquidityPools: rec?.num_liquidity_pools ?? null,
    flags: rec?.flags ?? null,
  };
}

async function aggregatorProbe(asset) {
  // Soroswap aggregator, testnet. Docs say every call needs a Bearer sk_ key
  // from console registration; probe without a key and record the exact reply.
  let quote = await fetchJson("https://api.soroswap.finance/quote?network=testnet", {
    method: "POST",
    timeoutMs: 15_000,
    headers: { "content-type": "application/json" },
    body: {
      assetIn: NATIVE_XLM_SAC,
      assetOut: asset.assetContract,
      amount: "100000",
      tradeType: "EXACT_OUT",
      protocols: ["soroswap", "sdex"],
    },
  });
  if (quote.status == null) {
    quote = await fetchJson("https://api.soroswap.finance/quote?network=testnet", {
      method: "POST", timeoutMs: 15_000, headers: { "content-type": "application/json" },
      body: { assetIn: NATIVE_XLM_SAC, assetOut: asset.assetContract, amount: "100000", tradeType: "EXACT_OUT", protocols: ["soroswap", "sdex"] },
    });
  }
  return {
    name: "Soroswap Aggregator API (testnet)",
    quoteEndpoint: quote.endpoint,
    quoteStatus: quote.status,
    quoteError: quote.error ?? null,
    quoteBodySnippet: quote.textSnippet,
    executableWithoutApiKey: quote.ok,
  };
}

async function aggregatorTokenList() {
  const r = await fetchJson("https://api.soroswap.finance/api/tokens?network=testnet", { timeoutMs: 15_000 });
  const full = r._fullText ?? "";
  return {
    endpoint: r.endpoint, status: r.status, error: r.error ?? null, bytes: r.bytes,
    snippet: r.textSnippet.slice(0, 300),
    contains: Object.fromEntries(targets.map((a) => [a.assetCode, {
      contract: full.includes(a.assetContract),
      code: full.includes(`"code":"${a.assetCode}"`),
    }])),
  };
}

// --- execution helpers (only reached with a real, sane-priced path) ---

let secretsCache = null;
async function loadSecrets() {
  if (!secretsCache) {
    secretsCache = JSON.parse(
      await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"),
    );
    if (secretsCache.payer.publicKey !== payer || secretsCache.merchant.publicKey !== merchant) {
      throw new Error("secret file public keys do not match evidence/accounts-public.json, refusing to sign");
    }
  }
  return secretsCache;
}

async function submitClassic(keypair, operations) {
  const acct = await fetchJson(`${HORIZON}/accounts/${keypair.publicKey()}`);
  if (!acct.ok) throw new Error(`load account ${keypair.publicKey()} failed: HTTP ${acct.status}`);
  const account = new sdk.Account(keypair.publicKey(), acct.json.sequence);
  const builder = new sdk.TransactionBuilder(account, {
    fee: "10000",
    networkPassphrase: NETWORK_PASSPHRASE,
  });
  for (const op of operations) builder.addOperation(op);
  const tx = builder.setTimeout(120).build();
  tx.sign(keypair);
  const r = await fetchJson(`${HORIZON}/transactions`, {
    method: "POST",
    timeoutMs: 30_000,
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: qs({ tx: tx.toXDR() }),
  });
  if (!r.ok) {
    const codes = r.json?.extras?.result_codes ?? null;
    throw new Error(`submit failed HTTP ${r.status} result_codes=${JSON.stringify(codes)}`);
  }
  return { hash: r.json.hash, ledger: r.json.ledger, successful: r.json.successful };
}

async function verifyTxHash(hash) {
  if (!hash) return { hash: null, confirmed: false };
  const r = await fetchJson(`${HORIZON}/transactions/${hash}`);
  return {
    hash, endpoint: r.endpoint, status: r.status,
    confirmed: r.ok && r.json?.successful === true,
    ledger: r.json?.ledger ?? null,
    createdAt: r.json?.created_at ?? null,
  };
}

const sdkAsset = (a) => (a === "XLM" ? sdk.Asset.native() : new sdk.Asset(a.assetCode ?? a.code, a.issuer));

async function executeObtainAndSettle(asset, chosen) {
  const secrets = await loadSecrets();
  const payerKp = sdk.Keypair.fromSecret(secrets.payer.secret);
  const merchantKp = sdk.Keypair.fromSecret(secrets.merchant.secret);
  const targetAsset = sdkAsset(asset);
  const exec = {
    attempted: true,
    chosenSource: chosen.source,
    destAmount: chosen.destAmount,
    settleAmount: fromStroops(chosen.settleStroops),
    quotedSourceAmount: chosen.record.source_amount,
    cap: CAPS[chosen.source],
    trustlineHashes: {},
    obtainHash: null,
    settlementAttempts: [],
    settlementType: null,
    settlementHash: null,
  };

  // Trustlines first if missing (payer to receive, merchant to be settled to).
  for (const [role, kp, pub] of [["payer", payerKp, payer], ["merchant", merchantKp, merchant]]) {
    const state = await accountState(pub, asset);
    if (!state.trustline) {
      const res = await submitClassic(kp, [sdk.Operation.changeTrust({ asset: targetAsset })]);
      exec.trustlineHashes[role] = res.hash;
    }
  }

  if (!chosen.preExisting) {
    const sendAsset = chosen.source === "XLM" ? sdk.Asset.native() : sdkAsset(usdc);
    const quoted = toStroops(chosen.record.source_amount);
    const sendMax = fromStroops((quoted * 105n) / 100n + 1n);
    const path = (chosen.record.path ?? []).map((a) =>
      a.asset_type === "native" ? sdk.Asset.native() : new sdk.Asset(a.asset_code, a.asset_issuer));
    const res = await submitClassic(payerKp, [
      sdk.Operation.pathPaymentStrictReceive({
        sendAsset,
        sendMax,
        destination: payer,
        destAsset: targetAsset,
        destAmount: chosen.destAmount,
        path,
      }),
    ]);
    exec.obtainHash = res.hash;
    exec.obtainLedger = res.ledger;
    const after = await accountState(payer, asset);
    exec.payerBalanceAfterObtain = after.balance;
    if (!after.balance || toStroops(after.balance) < BigInt(chosen.settleStroops)) {
      throw new Error(`obtain tx ${res.hash} did not credit payer, balance=${after.balance}`);
    }
  } else {
    exec.obtainNote = "payer already held >= 0.01 before this spike, no obtain transaction";
  }

  // Settlement attempt 1: x402 exact, hero pattern, merchant priced in asset.
  try {
    const hash = await settleViaX402(asset, secrets, chosen.settleStroops);
    const verified = await verifyTxHash(hash);
    exec.settlementAttempts.push({ type: "x402-exact (facilitator SAC transfer)", hash, verified });
    if (verified.confirmed) {
      exec.settlementType = "x402-exact (facilitator SAC transfer)";
      exec.settlementHash = hash;
      return exec;
    }
  } catch (err) {
    exec.settlementAttempts.push({ type: "x402-exact (facilitator SAC transfer)", error: err.message });
  }

  // Settlement attempt 2: direct SAC transfer via Soroban.
  try {
    const hash = await settleViaSacTransfer(asset, payerKp, chosen.settleStroops);
    const verified = await verifyTxHash(hash);
    exec.settlementAttempts.push({ type: "SAC transfer via Soroban (direct invoke)", hash, verified });
    if (verified.confirmed) {
      exec.settlementType = "SAC transfer via Soroban (direct invoke)";
      exec.settlementHash = hash;
      return exec;
    }
  } catch (err) {
    exec.settlementAttempts.push({ type: "SAC transfer via Soroban (direct invoke)", error: err.message });
  }

  // Settlement attempt 3: classic payment of the issued asset.
  const res = await submitClassic(payerKp, [
    sdk.Operation.payment({ destination: merchant, asset: targetAsset, amount: fromStroops(chosen.settleStroops) }),
  ]);
  const verified = await verifyTxHash(res.hash);
  exec.settlementAttempts.push({ type: "classic payment (issued asset, not x402, not SAC invoke)", hash: res.hash, verified });
  if (verified.confirmed) {
    exec.settlementType = "classic payment (issued asset, not x402, not SAC invoke)";
    exec.settlementHash = res.hash;
  }
  return exec;
}

async function settleViaX402(asset, secrets, settleStroops = SETTLE_AMOUNT_STROOPS) {
  const [{ default: express }, { paymentMiddlewareFromConfig }, { HTTPFacilitatorClient },
    { ExactStellarScheme: ServerScheme }, { x402Client, x402HTTPClient },
    { createEd25519Signer }, { ExactStellarScheme: ClientScheme }] = await Promise.all([
    import("express"),
    import("@x402/express"),
    import("@x402/core/server"),
    import("@x402/stellar/exact/server"),
    import("@x402/fetch"),
    import("@x402/stellar"),
    import("@x402/stellar/exact/client"),
  ]);
  const app = express();
  const route = `GET /spike-${asset.assetCode.toLowerCase()}`;
  app.use(paymentMiddlewareFromConfig(
    {
      [route]: {
        accepts: {
          scheme: "exact",
          price: { asset: asset.assetContract, amount: String(settleStroops) },
          network: "stellar:testnet",
          payTo: merchant,
          maxTimeoutSeconds: 300,
        },
        description: `Fonsara spike endpoint priced in official testnet ${asset.assetCode}`,
      },
    },
    new HTTPFacilitatorClient({ url: "https://x402.org/facilitator" }),
    [{ network: "stellar:testnet", server: new ServerScheme() }],
  ));
  app.get(route.slice(4), (req, res) => res.json({ ok: true, asset: asset.assetCode }));
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}${route.slice(4)}`;
    const signer = createEd25519Signer(secrets.payer.secret, "stellar:testnet");
    const client = x402Client.fromConfig({
      schemes: [{ network: "stellar:*", client: new ClientScheme(signer, { url: RPC_URL }) }],
      spendControls: { maxAmountPerPayment: false, allowedAssets: true },
    });
    const httpClient = new x402HTTPClient(client);
    const first = await fetch(base, { signal: AbortSignal.timeout(15_000) });
    const paymentRequired = httpClient.getPaymentRequiredResponse((name) => first.headers.get(name));
    const payload = await client.createPaymentPayload(paymentRequired);
    const headers = httpClient.encodePaymentSignatureHeader(payload);
    const paid = await fetch(base, { headers, signal: AbortSignal.timeout(60_000) });
    const bodyText = await paid.text();
    let settle = null;
    try { settle = httpClient.getPaymentSettleResponse((name) => paid.headers.get(name)); } catch {}
    const hash = settle?.transaction ?? settle?.txHash ?? settle?.hash ?? null;
    if (paid.status !== 200 || !hash) {
      throw new Error(`x402 paid status=${paid.status} settle=${JSON.stringify(settle)} body=${bodyText.slice(0, 300)}`);
    }
    return hash;
  } finally {
    server.close();
  }
}

async function settleViaSacTransfer(asset, payerKp, settleStroops = SETTLE_AMOUNT_STROOPS) {
  const server = new sdk.rpc.Server(RPC_URL);
  const acct = await fetchJson(`${HORIZON}/accounts/${payer}`);
  if (!acct.ok) throw new Error(`load payer failed HTTP ${acct.status}`);
  const account = new sdk.Account(payer, acct.json.sequence);
  const contract = new sdk.Contract(asset.assetContract);
  const op = contract.call(
    "transfer",
    sdk.Address.fromString(payer).toScVal(),
    sdk.Address.fromString(merchant).toScVal(),
    sdk.nativeToScVal(BigInt(settleStroops), { type: "i128" }),
  );
  const tx = new sdk.TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: NETWORK_PASSPHRASE,
  }).addOperation(op).setTimeout(120).build();
  const sim = await server.simulateTransaction(tx);
  if (sdk.rpc.Api.isSimulationError(sim)) throw new Error(`SAC simulate error: ${sim.error}`);
  const assembled = sdk.rpc.assembleTransaction(tx, sim).build();
  // Sign any address-credential auth entries for the payer.
  const latestLedger = sim.latestLedger ?? 0;
  for (const operation of assembled.operations) {
    for (const entry of operation.auth ?? []) {
      if (entry.credentials().switch() === sdk.xdr.SorobanCredentialsType.sorobanCredentialsAddress()) {
        const addr = sdk.Address.fromScAddress(entry.credentials().address().address()).toString();
        if (addr === payer) {
          await sdk.authorizeEntry(entry, payerKp, latestLedger + 100, NETWORK_PASSPHRASE);
        }
      }
    }
  }
  assembled.sign(payerKp);
  const sent = await server.sendTransaction(assembled);
  if (sent.status === "ERROR") throw new Error(`SAC send error: ${JSON.stringify(sent.errorResult ?? sent)}`);
  for (let i = 0; i < 30; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    const got = await server.getTransaction(sent.hash);
    if (got.status === "SUCCESS") return sent.hash;
    if (got.status === "FAILED") throw new Error(`SAC transfer failed on-chain hash=${sent.hash}`);
  }
  throw new Error(`SAC transfer not confirmed within 60s hash=${sent.hash}`);
}

// --- main ---

const checkedAt = new Date().toISOString();
const tokenList = await aggregatorTokenList();

const evidence = {
  checkedAt,
  network: "stellar:testnet",
  horizon: HORIZON,
  payer,
  merchant,
  targetAmount: TARGET_AMOUNT,
  sourceCaps: CAPS,
  method: "Horizon order_book, offers, paths/strict-receive, paths/strict-send, liquidity_pools, assets, accounts; Soroswap aggregator testnet quote probe without API key. No faucet, no captcha, no hanging offers, no mainnet.",
  aggregatorTokenList: tokenList,
  assets: {},
};

for (const asset of targets) {
  const payerState = await accountState(payer, asset);
  const merchantState = await accountState(merchant, asset);
  const [stats, obXlm, obUsdc, offersXlm, offersUsdc,
    srXlmAcct, srUsdcAcct, srXlmAsset, srUsdcAsset,
    ssXlm, ssUsdc, poolXlm, poolUsdc, poolOnly, agg] = await Promise.all([
    assetStats(asset),
    orderbook("XLM", asset),
    orderbook("USDC", asset),
    offersSellingAsset("XLM", asset),
    offersSellingAsset("USDC", asset),
    strictReceive("XLM", asset, { destinationAccount: payer }),
    strictReceive("USDC", asset, { destinationAccount: payer }),
    strictReceive("XLM", asset),
    strictReceive("USDC", asset),
    strictSend("XLM", asset),
    strictSend("USDC", asset),
    pools(`native,${asset.assetCode}:${asset.issuer}`, `XLM+${asset.assetCode}`),
    pools(`USDC:${usdc.issuer},${asset.assetCode}:${asset.issuer}`, `USDC+${asset.assetCode}`),
    pools(`${asset.assetCode}:${asset.issuer}`, `${asset.assetCode} only`),
    aggregatorProbe(asset),
  ]);

  const stripRaw = ({ raw, ...rest }) => rest;
  const entry = {
    assetCode: asset.assetCode,
    issuer: asset.issuer,
    issuerName: asset.issuerName,
    contract: asset.assetContract,
    decimals: asset.decimals,
    assetStats: stats,
    payerTrustline: payerState.trustline,
    payerBalance: payerState.balance,
    payerXlmBalance: payerState.xlmBalance,
    payerUsdcBalance: payerState.usdcBalance,
    payerBalanceLines: payerState.balanceLines,
    merchantTrustline: merchantState.trustline,
    merchantBalance: merchantState.balance,
    orderbook: { XLM: obXlm, USDC: obUsdc },
    offersSellingAsset: { forXLM: offersXlm, forUSDC: offersUsdc },
    pathsStrictReceive: {
      fromXLMtoPayer: stripRaw(srXlmAcct),
      fromUSDCtoPayer: stripRaw(srUsdcAcct),
      fromXLMDestinationAssetOnly: stripRaw(srXlmAsset),
      fromUSDCDestinationAssetOnly: stripRaw(srUsdcAsset),
    },
    pathsStrictSend: { fromXLM: ssXlm, fromUSDC: ssUsdc },
    pools: { withXLM: poolXlm, withUSDC: poolUsdc, assetOnly: poolOnly },
    aggregator: agg,
    execution: { attempted: false },
    verdict: null,
    checkedAt,
  };

  // Micro ladder: if 0.01 has no sane path, probe smaller destination
  // amounts. Visible sane liquidity can be far below 0.01 while a micro
  // obtain plus micro settlement still proves settlement with a hash.
  entry.microLadder = {};
  for (const amt of ["0.001", "0.0001", "0.00009", "0.00005", "0.00001"]) {
    const [mUsdc, mXlm] = await Promise.all([
      strictReceive("USDC", asset, { destinationAccount: payer, amount: amt }),
      strictReceive("XLM", asset, { destinationAccount: payer, amount: amt }),
    ]);
    entry.microLadder[amt] = {
      fromUSDC: { status: mUsdc.status, count: mUsdc.count, paths: mUsdc.paths },
      fromXLM: { status: mXlm.status, count: mXlm.count, paths: mXlm.paths },
      _rawUSDC: mUsdc.raw, _rawXLM: mXlm.raw,
    };
  }

  // Choose an executable path: pre-existing balance, else cheapest sane
  // strict-receive path to the payer (USDC preferred, then XLM).
  let chosen = null;
  if (payerState.balance && toStroops(payerState.balance) >= toStroops(TARGET_AMOUNT)) {
    chosen = { source: "pre-existing", preExisting: true, destAmount: TARGET_AMOUNT, settleStroops: SETTLE_AMOUNT_STROOPS, record: { source_amount: "0", path: [] } };
  } else {
    for (const [source, sr] of [["USDC", srUsdcAcct], ["XLM", srXlmAcct]]) {
      const rec = sr.raw.find((p) => toStroops(p.source_amount) <= toStroops(CAPS[source]));
      if (rec) { chosen = { source, preExisting: false, destAmount: TARGET_AMOUNT, settleStroops: SETTLE_AMOUNT_STROOPS, record: rec }; break; }
    }
  }
  if (!chosen) {
    // Micro fallback, sane price only: USDC cost at most 2x destination
    // amount (price <= 2 USDC per unit), XLM cost at most 20x. Largest
    // ladder amount first, USDC direct preferred over XLM routed.
    for (const amt of ["0.001", "0.0001", "0.00009", "0.00005", "0.00001"]) {
      const rung = entry.microLadder[amt];
      const usdcRec = rung._rawUSDC.find((p) => toStroops(p.source_amount) <= toStroops(amt) * 2n);
      const xlmRec = rung._rawXLM.find((p) => toStroops(p.source_amount) <= toStroops(amt) * 20n);
      const pick = usdcRec ? ["USDC", usdcRec] : xlmRec ? ["XLM", xlmRec] : null;
      if (pick) {
        chosen = {
          source: pick[0], preExisting: false, micro: true, destAmount: amt,
          settleStroops: String(toStroops(amt) / 2n), record: pick[1],
        };
        break;
      }
    }
  }
  for (const rung of Object.values(entry.microLadder)) { delete rung._rawUSDC; delete rung._rawXLM; }

  if (chosen) {
    try {
      entry.execution = await executeObtainAndSettle(asset, chosen);
    } catch (err) {
      entry.execution = { attempted: true, chosenSource: chosen.source, error: err.message };
    }
    const afterPayer = await accountState(payer, asset);
    const afterMerchant = await accountState(merchant, asset);
    entry.payerBalanceAfter = afterPayer.balance;
    entry.merchantBalanceAfter = afterMerchant.balance;
    if (entry.execution.settlementHash) {
      entry.verdict = {
        status: chosen.micro ? "obtained-micro+settled" : "obtained+settled",
        targetAmount: TARGET_AMOUNT,
        targetAmountObtained: !chosen.micro,
        obtainedAmount: chosen.destAmount,
        settledAmount: fromStroops(chosen.settleStroops),
        obtainHash: entry.execution.obtainHash ?? null,
        settlementType: entry.execution.settlementType,
        settlementHash: entry.execution.settlementHash,
        detail: chosen.preExisting
          ? "payer already held the asset; settlement confirmed on testnet"
          : chosen.micro
            ? `${TARGET_AMOUNT} ${asset.assetCode} has no sane-price path (see microLadder: larger amounts route into a skewed pool at absurd cost); obtained micro ${chosen.destAmount} ${asset.assetCode} via strict-receive path payment from ${chosen.source} for ${chosen.record.source_amount} ${chosen.source}, settled ${fromStroops(chosen.settleStroops)} ${asset.assetCode} to merchant, confirmed on testnet. This does not claim ${TARGET_AMOUNT} was obtained.`
            : `obtained ${TARGET_AMOUNT} ${asset.assetCode} via strict-receive path payment from ${chosen.source}, settlement confirmed on testnet`,
      };
    } else {
      entry.verdict = {
        status: "blocked",
        detail: `path existed but execution did not produce a confirmed settlement hash: ${entry.execution.error ?? JSON.stringify(entry.execution.settlementAttempts ?? [])}`,
      };
    }
  } else {
    const reasons = [];
    if (!payerState.trustline) reasons.push("payer has no trustline for this asset");
    reasons.push(
      `strict-receive to payer for ${TARGET_AMOUNT}: XLM paths=${srXlmAcct.count} (HTTP ${srXlmAcct.status}), USDC paths=${srUsdcAcct.count} (HTTP ${srUsdcAcct.status})`,
      `strict-receive destination-asset-only: XLM paths=${srXlmAsset.count}, USDC paths=${srUsdcAsset.count}`,
      `orderbook bids (asset sellers): XLM base=${obXlm.bidsCount}, USDC base=${obUsdc.bidsCount}; asks: XLM=${obXlm.asksCount}, USDC=${obUsdc.asksCount}`,
      `SDEX offers selling ${asset.assetCode}: for XLM=${offersXlm.count}, for USDC=${offersUsdc.count}`,
      `liquidity pools: with XLM=${poolXlm.count}, with USDC=${poolUsdc.count}, asset-only=${poolOnly.count} (HTTP ${poolOnly.status})`,
      `strict-send: 1 XLM paths=${ssXlm.count}, 0.02 USDC paths=${ssUsdc.count}`,
      `Soroswap aggregator testnet quote without API key: HTTP ${agg.quoteStatus}, not executable without a registered sk_ key`,
      `asset balances=${JSON.stringify(stats.balances)}, accounts=${JSON.stringify(stats.accounts)}, pools in asset stats=${stats.numLiquidityPools}`,
      `micro ladder sane-price path: none (see microLadder)`,
    );
    entry.verdict = {
      status: "blocked",
      detail: `no executable path to obtain ${TARGET_AMOUNT} ${asset.assetCode} on testnet without manual faucet/captcha or a registered aggregator API key. ${reasons.join("; ")}`,
    };
  }

  evidence.assets[asset.assetCode] = entry;
  console.log(
    `${asset.assetCode}: verdict=${entry.verdict.status}` +
    ` payerTrustline=${entry.payerTrustline} payerBalance=${entry.payerBalance}` +
    ` obBids XLM=${obXlm.bidsCount} USDC=${obUsdc.bidsCount} obAsks XLM=${obXlm.asksCount} USDC=${obUsdc.asksCount}` +
    ` offers forXLM=${offersXlm.count} forUSDC=${offersUsdc.count}` +
    ` srPaths XLM=${srXlmAcct.count}/${srXlmAsset.count} USDC=${srUsdcAcct.count}/${srUsdcAsset.count}` +
    ` pools XLM=${poolXlm.count} USDC=${poolUsdc.count}` +
    ` aggQuoteHTTP=${agg.quoteStatus}` +
    (entry.verdict.settlementHash ? ` settlementHash=${entry.verdict.settlementHash} type=${entry.verdict.settlementType}` : ""),
  );
}

evidence.summary = Object.fromEntries(
  Object.entries(evidence.assets).map(([code, e]) => [code, e.verdict]),
);

await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
await writeFile(
  new URL("../evidence/multi-asset-spike.json", import.meta.url),
  JSON.stringify(evidence, null, 2) + "\n",
);
console.log(`evidence written: evidence/multi-asset-spike.json checkedAt=${checkedAt}`);
