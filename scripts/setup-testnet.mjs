// Fonsara hero gate testnet setup. Testnet only, no real funds, no custody.
// Secrets stay in .secrets/accounts.json (gitignored, mode 600).
// Public evidence (addresses and hashes only) goes to evidence/accounts-public.json.

import { readFile, writeFile, mkdir, chmod } from "node:fs/promises";
import { existsSync } from "node:fs";
import * as sdk from "@stellar/stellar-sdk";
import { fetchWithTimeout } from "../src/verifier.mjs";

const HORIZON = "https://horizon-testnet.stellar.org";
const PASSPHRASE = sdk.Networks.TESTNET;
const OFFICIAL_ISSUER = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
const server = new sdk.Horizon.Server(HORIZON);
const officialUsdc = new sdk.Asset("USDC", OFFICIAL_ISSUER);

const secretPath = new URL("../.secrets/accounts.json", import.meta.url);
const publicPath = new URL("../evidence/accounts-public.json", import.meta.url);

async function loadOrCreateAccounts() {
  if (existsSync(secretPath)) {
    return JSON.parse(await readFile(secretPath, "utf8"));
  }
  const accounts = {};
  for (const role of ["payer", "merchant", "fakeIssuer"]) {
    const kp = sdk.Keypair.random();
    accounts[role] = { publicKey: kp.publicKey(), secret: kp.secret() };
  }
  await mkdir(new URL("../.secrets/", import.meta.url), { recursive: true });
  await writeFile(secretPath, JSON.stringify(accounts, null, 2), { mode: 0o600 });
  await chmod(secretPath, 0o600);
  return accounts;
}

async function accountExists(publicKey) {
  try {
    await server.loadAccount(publicKey);
    return true;
  } catch {
    return false;
  }
}

async function friendbot(publicKey) {
  if (await accountExists(publicKey)) return "already-funded";
  const res = await fetchWithTimeout(`https://friendbot.stellar.org/?addr=${publicKey}`, {}, 30_000);
  if (!res.ok) throw new Error(`Friendbot HTTP ${res.status} for ${publicKey}`);
  return "funded";
}

async function submit(kp, buildOps, label, hashes) {
  const account = await server.loadAccount(kp.publicKey());
  const builder = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: PASSPHRASE,
  });
  for (const op of buildOps()) builder.addOperation(op);
  const tx = builder.setTimeout(120).build();
  tx.sign(kp);
  const result = await server.submitTransaction(tx);
  hashes[label] = result.hash;
  console.log(`${label}: ${result.hash}`);
  return result;
}

async function balances(publicKey) {
  const account = await server.loadAccount(publicKey);
  return account.balances.map((b) => ({
    asset: b.asset_type === "native" ? "XLM" : `${b.asset_code}:${b.asset_issuer}`,
    balance: b.balance,
  }));
}

function hasTrustline(balanceList, code, issuer) {
  return balanceList.some((b) => b.asset === `${code}:${issuer}`);
}

const accounts = await loadOrCreateAccounts();
const kp = Object.fromEntries(
  Object.entries(accounts).map(([role, a]) => [role, sdk.Keypair.fromSecret(a.secret)]),
);
const fakeUsdc = new sdk.Asset("USDC", accounts.fakeIssuer.publicKey);
const hashes = {};

for (const role of ["payer", "merchant", "fakeIssuer"]) {
  console.log(role, accounts[role].publicKey, await friendbot(accounts[role].publicKey));
}

// Trustlines: payer and merchant for official USDC and for fake USDC.
for (const role of ["payer", "merchant"]) {
  const current = await balances(accounts[role].publicKey);
  const ops = [];
  if (!hasTrustline(current, "USDC", OFFICIAL_ISSUER)) {
    ops.push(() => sdk.Operation.changeTrust({ asset: officialUsdc }));
  }
  if (!hasTrustline(current, "USDC", accounts.fakeIssuer.publicKey)) {
    ops.push(() => sdk.Operation.changeTrust({ asset: fakeUsdc }));
  }
  if (ops.length) await submit(kp[role], () => ops.map((f) => f()), `${role}-trustlines`, hashes);
  else console.log(`${role}-trustlines: already present`);
}

// Issue fake USDC from the fake issuer to payer and merchant.
for (const [role, amount] of [["payer", "100"], ["merchant", "10"]]) {
  const current = await balances(accounts[role].publicKey);
  const fake = current.find((b) => b.asset === `USDC:${accounts.fakeIssuer.publicKey}`);
  if (!fake || Number(fake.balance) < Number(amount)) {
    await submit(
      kp.fakeIssuer,
      () => [sdk.Operation.payment({ destination: accounts[role].publicKey, asset: fakeUsdc, amount })],
      `fake-issue-to-${role}`,
      hashes,
    );
  } else {
    console.log(`fake-issue-to-${role}: balance already ${fake.balance}`);
  }
}

// Payer official USDC via path payment strict receive, XLM to USDC, capped.
{
  const current = await balances(accounts.payer.publicKey);
  const official = current.find((b) => b.asset === `USDC:${OFFICIAL_ISSUER}`);
  if (!official || Number(official.balance) < 1) {
    await submit(
      kp.payer,
      () => [
        sdk.Operation.pathPaymentStrictReceive({
          sendAsset: sdk.Asset.native(),
          sendMax: "5",
          destination: accounts.payer.publicKey,
          destAsset: officialUsdc,
          destAmount: "1",
          path: [],
        }),
      ],
      "payer-official-usdc-path-payment",
      hashes,
    );
  } else {
    console.log(`payer-official-usdc: balance already ${official.balance}`);
  }
}

const previousPublic = existsSync(publicPath)
  ? JSON.parse(await readFile(publicPath, "utf8"))
  : {};
const publicEvidence = {
  ...previousPublic,
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  officialUsdcIssuer: OFFICIAL_ISSUER,
  accounts: Object.fromEntries(
    await Promise.all(
      Object.entries(accounts).map(async ([role, a]) => [
        role,
        { publicKey: a.publicKey, balances: await balances(a.publicKey) },
      ]),
    ),
  ),
  fakeUsdcIssuer: accounts.fakeIssuer.publicKey,
  hashes,
};
await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
await writeFile(publicPath, JSON.stringify(publicEvidence, null, 2));
console.log(JSON.stringify(publicEvidence, null, 2));
