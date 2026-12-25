// Fonsara PQ receipt spike, Stellar testnet only, 25 Dec 2026.
// Proves or refutes one claim: a Soroban contract verifies an ML-DSA-44
// (FIPS 204, CAP-0087 host function, protocol 30) signature binding a real
// recorded testnet payment hash, a receipt digest, and a nonce, with
// tamper and replay rejected. The payment hash used here is the recorded
// x402 USDC settlement from evidence/tool-store.json, rechecked successful
// on Horizon before signing. The contract itself cannot read other
// transactions; that boundary is stated in the evidence.
// Secrets: Stellar secret in .secrets/accounts.json, ML-DSA seed in
// .secrets/pq-receipt-seed.hex. Neither is printed or saved to evidence.
// Public evidence: evidence/pq-receipt-spike.json (public key and
// signature included so anyone can re-verify offline).
//
// Build first:
//   export PATH=$HOME/.cargo/bin:$PATH STELLAR_CLI_VERSION=30.1.0
//   (cd contracts/pq-receipt-verifier && cargo build --target wasm32v1-none --release --offline)
//   (cd tools/pq-signer && cargo build --release --offline)
// Then: node scripts/spike-pq-receipt.mjs

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import * as sdk from "@stellar/stellar-sdk";

const RPC_URL = "https://soroban-testnet.stellar.org";
const HORIZON = "https://horizon-testnet.stellar.org";
const server = new sdk.rpc.Server(RPC_URL);
const DOMAIN = "fonsara:pq-receipt:v1:";
const CONTEXT = "fonsara-pq-receipt-v1";
const PAYMENT_HASH = "c2d02607d1bb2df0be957a81914cea34a58c2463675fcea7d357fb873014d8bc";

const accounts = JSON.parse(
  await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"),
);
const merchantKp = sdk.Keypair.fromSecret(accounts.merchant.secret);
const payerKp = sdk.Keypair.fromSecret(accounts.payer.secret);

const signerBin = new URL("../tools/pq-signer/target/release/pq-signer", import.meta.url).pathname;
const seedFile = new URL("../.secrets/pq-receipt-seed.hex", import.meta.url).pathname;
const signerInfo = JSON.parse(execFileSync(signerBin, ["init", seedFile], { encoding: "utf8" }));
console.log("ml-dsa-44 pk bytes", signerInfo.publicKeyBytes, "pk sha256", signerInfo.publicKeySha256);

function pqSign(messageBuf) {
  return execFileSync(signerBin, ["sign", seedFile, messageBuf.toString("hex"), CONTEXT], {
    encoding: "utf8",
  }).trim();
}
function receiptMessage(paymentHashHex, receiptDigestHex, nonce) {
  const nonceBuf = Buffer.alloc(8);
  nonceBuf.writeBigUInt64BE(BigInt(nonce));
  return Buffer.concat([
    Buffer.from(DOMAIN, "utf8"),
    Buffer.from(paymentHashHex, "hex"),
    Buffer.from(receiptDigestHex, "hex"),
    nonceBuf,
  ]);
}

const evidence = {
  product: "Fonsara PQ receipt verifier (testnet spike)",
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  claim:
    "Soroban contract verified an ML-DSA-44 signature (CAP-0087 host function) binding payment hash, receipt digest, and nonce; tamper and replay rejected.",
  claimLimits: [
    "Contract cannot read other transactions. Payment success was checked on Horizon by this script, not by the contract.",
    "Signature proves the registered signer signed this binding. It does not prove API delivery, signer honesty, or signer recognition.",
    "Not ZK. No privacy: payer, payee, asset, and amount of the underlying payment stay public.",
    "Stellar transaction signatures remain Ed25519. CAP-0087 is contract-level ML-DSA verification only.",
    "Zero external customers, payers, sellers, and testers. Signer is operated by Fonsara staging.",
  ],
  signer: {
    scheme: "ML-DSA-44 (FIPS 204, NIST category 2)",
    publicKeyBytes: signerInfo.publicKeyBytes,
    publicKeySha256: signerInfo.publicKeySha256,
    publicKeyHex: signerInfo.publicKeyHex,
    context: CONTEXT,
    messageFormat: "fonsara:pq-receipt:v1: || paymentHash32 || receiptDigest32 || nonce u64 BE",
  },
  recordedBy: merchantKp.publicKey(),
  payer: payerKp.publicKey(),
  steps: {},
  checks: {},
};
async function save() {
  await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
  await writeFile(
    new URL("../evidence/pq-receipt-spike.json", import.meta.url),
    JSON.stringify(evidence, null, 2) + "\n",
  );
}

function native(value) {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Map) return Object.fromEntries([...value.entries()].map(([k, v]) => [k, native(v)]));
  if (Array.isArray(value)) return value.map(native);
  if (value && typeof value === "object")
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, native(v)]));
  return value;
}
async function buildTx(kp, op) {
  const account = await server.getAccount(kp.publicKey());
  return new sdk.TransactionBuilder(account, {
    fee: "1000000",
    networkPassphrase: sdk.Networks.TESTNET,
  })
    .addOperation(op)
    .setTimeout(120)
    .build();
}
async function sendPrepared(tx, kp, label) {
  const prepared = await server.prepareTransaction(tx);
  prepared.sign(kp);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") throw new Error(`${label} send error: ${JSON.stringify(sent.errorResult ?? sent)}`);
  let got = await server.getTransaction(sent.hash);
  for (let i = 0; i < 30 && got.status === "NOT_FOUND"; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    got = await server.getTransaction(sent.hash);
  }
  if (got.status !== "SUCCESS") throw new Error(`${label} status ${got.status} hash ${sent.hash}`);
  console.log(`${label}: ${sent.hash} ledger ${got.ledger}`);
  return { hash: sent.hash, ledger: got.ledger, rawReturnValue: got.returnValue ?? null };
}
async function simulate(kp, op) {
  const tx = await buildTx(kp, op);
  const sim = await server.simulateTransaction(tx);
  if (sdk.rpc.Api.isSimulationError(sim)) return { ok: false, error: String(sim.error).slice(0, 600) };
  return { ok: true, returnValue: native(sdk.scValToNative(sim.result.retval)) };
}
const addr = (kp) => new sdk.Address(kp.publicKey()).toScVal();
const bytesN = (buf) => sdk.nativeToScVal(buf, { type: "bytes" });
const u64 = (v) => sdk.nativeToScVal(BigInt(v), { type: "u64" });

// 0. Recheck the recorded payment hash on Horizon.
{
  const res = await fetch(`${HORIZON}/transactions/${PAYMENT_HASH}`);
  const tx = await res.json();
  evidence.steps.paymentRecheck = {
    paymentHash: PAYMENT_HASH,
    horizonStatus: res.status,
    successful: tx.successful === true,
    ledger: tx.ledger,
    sourceAccount: tx.source_account,
    operationCount: tx.operation_count,
    note: "x402 SAC settlement, invoke_host_function. Amount and asset from evidence/tool-store.json purchaseUsdc, not re-derived here.",
  };
  evidence.checks.paymentHashSuccessfulOnHorizon = tx.successful === true;
  console.log("payment recheck", JSON.stringify(evidence.steps.paymentRecheck));
  if (!evidence.checks.paymentHashSuccessfulOnHorizon) throw new Error("payment hash not successful");
  await save();
}

// 1. Deploy verifier with signer pk hash.
const wasm = await readFile(
  new URL("../contracts/pq-receipt-verifier/target/wasm32v1-none/release/pq_receipt_verifier.wasm", import.meta.url),
);
const wasmHash = createHash("sha256").update(wasm).digest();
const upload = await sendPrepared(
  await buildTx(merchantKp, sdk.Operation.uploadContractWasm({ wasm })),
  merchantKp,
  "pq-verifier-wasm-upload",
);
const create = await sendPrepared(
  await buildTx(
    merchantKp,
    sdk.Operation.createCustomContract({
      address: new sdk.Address(merchantKp.publicKey()),
      wasmHash,
      salt: randomBytes(32),
      constructorArgs: [bytesN(Buffer.from(signerInfo.publicKeySha256, "hex"))],
    }),
  ),
  merchantKp,
  "pq-verifier-create",
);
const contractId = sdk.Address.fromScVal(create.rawReturnValue).toString();
evidence.contract = {
  contractId,
  wasmSha256: wasmHash.toString("hex"),
  wasmBytes: wasm.length,
  uploadHash: upload.hash,
  uploadLedger: upload.ledger,
  createHash: create.hash,
  createLedger: create.ledger,
};
console.log("contract", contractId);
await save();

// 2. Receipt digest for the recorded purchase, sign, verify onchain.
const receipt = {
  product: "Fonsara PQ receipt spike",
  catalogItem: "provenance-report",
  assetCode: "USDC",
  priceBaseUnits: "100000",
  payer: payerKp.publicKey(),
  payTo: merchantKp.publicKey(),
  paymentHash: PAYMENT_HASH,
  nonce: 1,
  note: "Receipt for recorded 24 Dec 2026 x402 settlement, re-signed 25 Dec 2026 for PQ spike. Not a new purchase.",
};
const receiptDigest = createHash("sha256").update(JSON.stringify(receipt)).digest("hex");
const message = receiptMessage(PAYMENT_HASH, receiptDigest, 1);
const signatureHex = pqSign(message);
console.log("receipt digest", receiptDigest, "sig bytes", signatureHex.length / 2);

const verifyOp = (paymentHashHex, digestHex, nonce, sigHex) =>
  new sdk.Contract(contractId).call(
    "verify_receipt",
    addr(merchantKp),
    bytesN(Buffer.from(signerInfo.publicKeyHex, "hex")),
    bytesN(Buffer.from(paymentHashHex, "hex")),
    bytesN(Buffer.from(digestHex, "hex")),
    u64(nonce),
    bytesN(Buffer.from(sigHex, "hex")),
  );

const verified = await sendPrepared(await buildTx(merchantKp, verifyOp(PAYMENT_HASH, receiptDigest, 1, signatureHex)), merchantKp, "pq-verify-receipt");
evidence.steps.verifyReceipt = {
  hash: verified.hash,
  ledger: verified.ledger,
  receipt,
  receiptDigest,
  messageHex: message.toString("hex"),
  signatureHex,
  signatureBytes: signatureHex.length / 2,
};
evidence.checks.mlDsaVerifyOnchainHash = verified.hash;
await save();

// 3. Negative checks by simulation, exact errors recorded.
const flip = (hex) => (hex[0] === "0" ? "1" : "0") + hex.slice(1);
// Fresh digest and nonce for tamper cases, so rejection must come from the
// ML-DSA host function, not from the already-recorded check.
const freshDigest = createHash("sha256").update("tamper-case").digest("hex");
const tamperPayment = await simulate(merchantKp, verifyOp(flip(PAYMENT_HASH), freshDigest, 2, signatureHex));
const tamperSig = await simulate(merchantKp, verifyOp(PAYMENT_HASH, createHash("sha256").update("other").digest("hex"), 3, flip(signatureHex)));
const replay = await simulate(merchantKp, verifyOp(PAYMENT_HASH, receiptDigest, 1, signatureHex));
// Valid signature over a fresh digest but reusing nonce 1: NonceReplay #2.
const nonceDigest = createHash("sha256").update("nonce-replay-case").digest("hex");
const nonceSig = pqSign(receiptMessage(PAYMENT_HASH, nonceDigest, 1));
const nonceReplay = await simulate(merchantKp, verifyOp(PAYMENT_HASH, nonceDigest, 1, nonceSig));
// One flipped public key byte: WrongSignerKey #3, before ML-DSA verify.
const wrongPkOp = new sdk.Contract(contractId).call(
  "verify_receipt",
  addr(merchantKp),
  bytesN(Buffer.from(flip(signerInfo.publicKeyHex), "hex")),
  bytesN(Buffer.from(PAYMENT_HASH, "hex")),
  bytesN(Buffer.from(freshDigest, "hex")),
  u64(4),
  bytesN(Buffer.from(signatureHex, "hex")),
);
const wrongSignerKey = await simulate(merchantKp, wrongPkOp);
const readBack = await simulate(
  merchantKp,
  new sdk.Contract(contractId).call("is_verified", bytesN(Buffer.from(receiptDigest, "hex")), bytesN(Buffer.from(PAYMENT_HASH, "hex")), u64(1)),
);
const readTamper = await simulate(
  merchantKp,
  new sdk.Contract(contractId).call("is_verified", bytesN(Buffer.from(receiptDigest, "hex")), bytesN(Buffer.from(flip(PAYMENT_HASH), "hex")), u64(1)),
);
evidence.steps.negativeChecks = { tamperPayment, tamperSig, replay, nonceReplay, wrongSignerKey, readBack, readTamper };
evidence.checks.tamperPaymentRejectedByMlDsa =
  tamperPayment.ok === false && tamperPayment.error.includes("Crypto");
evidence.checks.tamperSignatureRejectedByMlDsa =
  tamperSig.ok === false && tamperSig.error.includes("Crypto");
evidence.checks.replayRejected = replay.ok === false;
evidence.checks.nonceReplayRejected = nonceReplay.ok === false && nonceReplay.error.includes("#2");
evidence.checks.wrongSignerKeyRejected = wrongSignerKey.ok === false && wrongSignerKey.error.includes("#3");
evidence.checks.readBackVerified = readBack.ok === true && readBack.returnValue === true;
evidence.checks.readBackTamperFalse = readTamper.ok === true && readTamper.returnValue === false;
const passed = Object.values(evidence.checks).filter(Boolean).length;
evidence.checks.passed = `${passed}/${Object.keys(evidence.checks).length}`;
console.log("checks", JSON.stringify(evidence.checks, null, 2));
console.log("tamperPayment error", tamperPayment.error);
console.log("replay error", replay.error);
await save();
console.log("evidence written to evidence/pq-receipt-spike.json");
