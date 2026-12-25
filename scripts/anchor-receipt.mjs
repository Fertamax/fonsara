// Anchor the hero receipt digest onchain (Soroban, Stellar testnet only).
// Deploys contracts/receipt-anchor, anchors the receipt digest from
// evidence/hero-run.json to its settlement hash, then proves, read only,
// that the true pair verifies, tampered values do not, and anchoring the
// same digest twice is rejected. Idempotent: when evidence/anchor.json
// already points at a readable contract holding this anchor, that contract
// is reused and nothing is deployed or anchored again.
// Secrets stay in .secrets/accounts.json and are never printed or saved.
// Public evidence goes to evidence/anchor.json.
//
// Build the contract first:
//   cd contracts/receipt-anchor
//   STELLAR_CLI_VERSION=30.1.0 PATH=$HOME/.cargo/bin:$HOME/.local/bin:$PATH \
//     cargo build --target wasm32v1-none --release
// Then: node scripts/anchor-receipt.mjs

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import * as sdk from "@stellar/stellar-sdk";
import {
  verifyAnchor,
  tamperHex,
  recordMatchesSettlement,
  normalizeDigestHex,
  anchorEvidencePath,
} from "../src/anchor.mjs";

// Pure tamper logic self check, no network.
{
  const sample = "680674b32ff864b156f8492b9ba29a899be0dea54478f8d19b08a6eb78beda5d";
  assert.notEqual(tamperHex(sample), sample);
  assert.equal(tamperHex(sample).length, 64);
  assert.equal(tamperHex(tamperHex(sample)), sample);
  assert.equal(recordMatchesSettlement({ settlementHash: sample }, sample), true);
  assert.equal(recordMatchesSettlement({ settlementHash: sample }, tamperHex(sample)), false);
  assert.equal(recordMatchesSettlement(null, sample), false);
  assert.throws(() => normalizeDigestHex("abcd"));
  console.log("self-check: tamper logic ok");
}

const RPC_URL = "https://soroban-testnet.stellar.org";
const server = new sdk.rpc.Server(RPC_URL);
const hero = JSON.parse(
  await readFile(new URL("../evidence/hero-run.json", import.meta.url), "utf8"),
);
const receiptDigest = normalizeDigestHex(hero.receipt.receiptDigest, "hero receiptDigest");
const settlementHash = normalizeDigestHex(hero.receipt.settlementHash, "hero settlementHash");
const accounts = JSON.parse(
  await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"),
);
// The merchant issued the receipt, so the merchant anchors it.
const merchantKp = sdk.Keypair.fromSecret(accounts.merchant.secret);
const anchoredBy = merchantKp.publicKey();

async function sendPrepared(tx, kp, label) {
  const prepared = await server.prepareTransaction(tx);
  prepared.sign(kp);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`${label} send error: ${JSON.stringify(sent.errorResult ?? sent)}`);
  }
  let got = await server.getTransaction(sent.hash);
  for (let i = 0; i < 30 && got.status === "NOT_FOUND"; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    got = await server.getTransaction(sent.hash);
  }
  if (got.status !== "SUCCESS") {
    throw new Error(`${label} status ${got.status} hash ${sent.hash}`);
  }
  console.log(`${label}: ${sent.hash} ledger ${got.ledger}`);
  return { hash: sent.hash, ledger: got.ledger, returnValue: got.returnValue ?? null };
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

const bytesArg = (hex) => sdk.nativeToScVal(Buffer.from(hex, "hex"), { type: "bytes" });
const anchorOp = (contractId) =>
  new sdk.Contract(contractId).call(
    "anchor",
    new sdk.Address(anchoredBy).toScVal(),
    bytesArg(receiptDigest),
    bytesArg(settlementHash),
  );

async function writeEvidence(evidence) {
  await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
  await writeFile(anchorEvidencePath, JSON.stringify(evidence, null, 2) + "\n");
}

// Reuse an existing readable anchor instead of deploying again.
let evidence = null;
if (existsSync(anchorEvidencePath)) {
  const prior = JSON.parse(await readFile(anchorEvidencePath, "utf8"));
  if (prior.contractId && prior.receiptDigest === receiptDigest) {
    try {
      const check = await verifyAnchor({
        contractId: prior.contractId,
        receiptDigest,
        settlementHash,
      });
      if (check.anchored && check.matches) {
        console.log(`anchor already onchain, reusing contract ${prior.contractId}`);
        evidence = prior;
      } else if (!check.anchored) {
        console.log(`contract ${prior.contractId} readable but digest not anchored, anchoring now`);
        const anchor = await sendPrepared(
          await buildTx(merchantKp, anchorOp(prior.contractId)),
          merchantKp,
          "receipt-anchor",
        );
        evidence = {
          ...prior,
          anchorHash: anchor.hash,
          anchorLedger: anchor.ledger,
        };
        await writeEvidence(evidence);
      } else {
        throw new Error(
          `existing anchor on ${prior.contractId} does not match settlement ${settlementHash}, refusing to redeploy over it`,
        );
      }
    } catch (err) {
      if (String(err.message).includes("refusing to redeploy")) throw err;
      console.log(`prior anchor evidence unreadable (${err.message}), deploying fresh`);
      evidence = null;
    }
  }
}

if (!evidence) {
  const wasm = await readFile(
    new URL(
      "../contracts/receipt-anchor/target/wasm32v1-none/release/receipt_anchor.wasm",
      import.meta.url,
    ),
  );
  const wasmHash = createHash("sha256").update(wasm).digest();
  const upload = await sendPrepared(
    await buildTx(merchantKp, sdk.Operation.uploadContractWasm({ wasm })),
    merchantKp,
    "receipt-anchor-wasm-upload",
  );
  const create = await sendPrepared(
    await buildTx(
      merchantKp,
      sdk.Operation.createCustomContract({
        address: new sdk.Address(anchoredBy),
        wasmHash,
        salt: randomBytes(32),
      }),
    ),
    merchantKp,
    "receipt-anchor-create",
  );
  const contractId = create.returnValue
    ? sdk.Address.fromScVal(create.returnValue).toString()
    : null;
  if (!contractId) throw new Error("create return value did not carry contract address");
  console.log(`contract: ${contractId}`);

  const anchor = await sendPrepared(
    await buildTx(merchantKp, anchorOp(contractId)),
    merchantKp,
    "receipt-anchor",
  );

  evidence = {
    product: "Fonsara",
    network: "stellar:testnet",
    contract: "receipt-anchor",
    contractId,
    anchoredBy,
    receiptDigest,
    settlementHash,
    heroEvidence: "evidence/hero-run.json",
    wasmSha256: wasmHash.toString("hex"),
    uploadHash: upload.hash,
    uploadLedger: upload.ledger,
    createHash: create.hash,
    createLedger: create.ledger,
    anchorHash: anchor.hash,
    anchorLedger: anchor.ledger,
  };
  // Persist before the read back checks, so a failed check never causes a
  // duplicate deploy on rerun. The reuse path above recovers from here.
  await writeEvidence(evidence);
}

// Read back checks, all simulation only, no secret involved beyond this point.
const contractId = evidence.contractId;
const truth = await verifyAnchor({ contractId, receiptDigest, settlementHash });
const tamperedDigest = await verifyAnchor({
  contractId,
  receiptDigest: tamperHex(receiptDigest),
  settlementHash,
});
const tamperedSettlement = await verifyAnchor({
  contractId,
  receiptDigest,
  settlementHash: tamperHex(settlementHash),
});

// Anchoring the same digest again must be rejected with AlreadyAnchored.
let reAnchorError = null;
{
  const tx = await buildTx(merchantKp, anchorOp(contractId));
  const sim = await server.simulateTransaction(tx);
  if (sdk.rpc.Api.isSimulationError(sim)) reAnchorError = sim.error;
}
const reAnchorRejected = reAnchorError !== null;

const checks = {
  verifyTrue: truth.anchored === true && truth.matches === true,
  tamperedDigestFalse: tamperedDigest.anchored === false && tamperedDigest.matches === false,
  tamperedSettlementFalse:
    tamperedSettlement.anchored === true && tamperedSettlement.matches === false,
  reAnchorRejected,
};
console.log("checks:", JSON.stringify(checks));
if (reAnchorError) console.log(`re-anchor simulation error: ${reAnchorError}`);
assert.deepEqual(checks, {
  verifyTrue: true,
  tamperedDigestFalse: true,
  tamperedSettlementFalse: true,
  reAnchorRejected: true,
});

evidence = {
  ...evidence,
  recordedAt: new Date().toISOString(),
  record: truth.record,
  checks: {
    ...checks,
    reAnchorError,
    tamperedDigest: tamperHex(receiptDigest),
    tamperedSettlementHash: tamperHex(settlementHash),
  },
  explorer: {
    contract: `https://stellar.expert/explorer/testnet/contract/${contractId}`,
    upload: `https://stellar.expert/explorer/testnet/tx/${evidence.uploadHash}`,
    create: `https://stellar.expert/explorer/testnet/tx/${evidence.createHash}`,
    anchor: `https://stellar.expert/explorer/testnet/tx/${evidence.anchorHash}`,
    settlement: `https://stellar.expert/explorer/testnet/tx/${settlementHash}`,
  },
};
await writeEvidence(evidence);
console.log(JSON.stringify(evidence, null, 2));
