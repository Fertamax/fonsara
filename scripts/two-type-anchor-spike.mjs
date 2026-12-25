// Anchor the two-type one-loop digest on Stellar testnet.
// Digest binds recorded hashes from both project types: API marketplace
// agent payment and PQ receipt verify, attested collateral attestation
// and borrow. Anchor proves digest and payment hash recorded together,
// not that reserves are real or customers exist. Secrets never printed.
import { readFile, writeFile } from "node:fs/promises";
import * as sdk from "@stellar/stellar-sdk";
import { twoTypeDigest } from "../src/two-type-loop.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const server = new sdk.rpc.Server(RPC_URL);
const ANCHOR = "CCR42Q5JSBFOCSQCDOOPG3746IVETDBLT3QY3TOB3NDAHNIP6IIG3P6H";
const body = {
  product: "Fonsara two types one loop",
  version: "2026-12-25.1",
  network: "stellar:testnet",
  typeOne: "Attested Collateral Guard repo lending",
  typeTwo: "API marketplace agent payment PQ receipt",
  loop: "agent buys attestation refresh API, guard consumes attestation, borrow decision, PQ receipt binds payment attestation decision",
  paymentHash: "fa6a1d39bfe70c7074a79dee1c4c1e89b0b7fe04d81cd9a878b86e97bb21690e",
  pqReceiptVerifyHash: "3a8bc6ff1d14dc4c9024d1a9555fe43dafbcf1ddd2712a8524d247e8bd66e389",
  guardContract: "CAWV7HPU4EBQ6Y3K7C5JFGZA2ZJKJSIJJ2HENWV74QS45SZ3SSHYONK7",
  attestationHash: "830c3f81117b19fc64a8771b0f099b42395df286232cc0502525784bc0252482",
  borrowHash: "a8a0e45d1625e62f6ada5bfd6c04f9dd9131bfbc3b0a2f29f171a8ac4522ac47",
  customers: 0, payers: 0, moat: "none yet", mainnet: "future, not claimed", zk: "not claimed",
};
const digest = twoTypeDigest(body);
const accounts = JSON.parse(await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"));
const kp = sdk.Keypair.fromSecret(accounts.merchant.secret);

async function buildTx(op) {
  const account = await server.getAccount(kp.publicKey());
  return new sdk.TransactionBuilder(account, { fee: "1000000", networkPassphrase: sdk.Networks.TESTNET })
    .addOperation(op).setTimeout(120).build();
}
function invoke(fn, ...args) {
  return sdk.Operation.invokeContractFunction({ contract: ANCHOR, function: fn, args });
}
const bytes = (hex) => sdk.xdr.ScVal.scvBytes(Buffer.from(hex, "hex"));
async function simulate(op) {
  const tx = await buildTx(op);
  const sim = await server.simulateTransaction(tx);
  return sim;
}
async function send(op, label) {
  const tx = await buildTx(op);
  const prepared = await server.prepareTransaction(tx);
  prepared.sign(kp);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") throw new Error(`${label} ${JSON.stringify(sent.errorResult ?? sent)}`);
  let got = await server.getTransaction(sent.hash);
  for (let i = 0; i < 30 && got.status === "NOT_FOUND"; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    got = await server.getTransaction(sent.hash);
  }
  if (got.status !== "SUCCESS") throw new Error(`${label} status ${got.status} ${sent.hash}`);
  console.log(label, sent.hash, "ledger", got.ledger);
  return { hash: sent.hash, ledger: got.ledger };
}

let anchorTx = null;
const existing = await simulate(invoke("verify", bytes(digest), bytes(body.paymentHash)));
const already = existing.result?.retval ? sdk.scValToNative(existing.result.retval) : false;
if (already === true) {
  console.log("already anchored, digest", digest);
} else {
  anchorTx = await send(invoke("anchor", sdk.nativeToScVal(kp.publicKey(), { type: "address" }), bytes(digest), bytes(body.paymentHash)), "two-type-anchor");
}
const verifySim = await simulate(invoke("verify", bytes(digest), bytes(body.paymentHash)));
const verifyTrue = sdk.scValToNative(verifySim.result.retval);
const tamper = (body.paymentHash[0] === "0" ? "1" : "0") + body.paymentHash.slice(1);
const tamperSim = await simulate(invoke("verify", bytes(digest), bytes(tamper)));
const verifyTamper = sdk.scValToNative(tamperSim.result.retval);
console.log("digest", digest, "verify", verifyTrue, "tamper", verifyTamper);
const evidence = { ...body, digest, anchorContract: ANCHOR, anchorTx, verifyTrue, verifyTamper, recordedAt: new Date().toISOString(),
  limits: ["Anchor proves digest and payment hash recorded together, not reserve truth, API quality, customers, payer, or moat.", "Both type hashes are recorded testnet runs, combination loop logic local tests, website simulated."] };
await writeFile(new URL("../evidence/two-type-loop.json", import.meta.url), JSON.stringify(evidence, null, 2) + "\n");
if (verifyTrue !== true || verifyTamper !== false) process.exit(1);
