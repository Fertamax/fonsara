// Deploy the SEP-41 impostor token (symbol USDC) to Stellar testnet.
// Testnet only. Secrets stay in .secrets/accounts.json and are never printed.
// Public evidence goes to evidence/impostor.json.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import * as sdk from "@stellar/stellar-sdk";
import { identifySacOrigin, verifyPaymentRequirement } from "../src/verifier.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const server = new sdk.rpc.Server(RPC_URL);
const accounts = JSON.parse(
  await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"),
);
const adminKp = sdk.Keypair.fromSecret(accounts.fakeIssuer.secret);
const payerAddress = accounts.payer.publicKey;
const evidencePath = new URL("../evidence/impostor.json", import.meta.url);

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

let evidence = null;
if (existsSync(evidencePath)) {
  evidence = JSON.parse(await readFile(evidencePath, "utf8"));
  const origin = await identifySacOrigin(evidence.impostorContract, { sdk });
  if (origin && origin.isSac === false) {
    console.log(`impostor already deployed: ${evidence.impostorContract}`);
  } else {
    evidence = null;
  }
}

if (!evidence) {
  const wasm = await readFile(
    new URL(
      "../contracts/impostor-token/target/wasm32v1-none/release/impostor_token.wasm",
      import.meta.url,
    ),
  );
  const wasmHash = createHash("sha256").update(wasm).digest();
  const upload = await sendPrepared(
    await buildTx(adminKp, sdk.Operation.uploadContractWasm({ wasm })),
    adminKp,
    "impostor-wasm-upload",
  );
  const salt = randomBytes(32);
  const create = await sendPrepared(
    await buildTx(
      adminKp,
      sdk.Operation.createCustomContract({
        address: new sdk.Address(adminKp.publicKey()),
        wasmHash,
        salt,
        constructorArgs: [new sdk.Address(adminKp.publicKey()).toScVal()],
      }),
    ),
    adminKp,
    "impostor-create",
  );
  let impostorContract = null;
  if (create.returnValue) {
    impostorContract = sdk.Address.fromScVal(create.returnValue).toString();
  }
  if (!impostorContract) throw new Error("create return value did not carry contract address");

  const contract = new sdk.Contract(impostorContract);
  const mint = await sendPrepared(
    await buildTx(
      adminKp,
      contract.call(
        "mint",
        new sdk.Address(payerAddress).toScVal(),
        sdk.nativeToScVal(1_000_000_000n, { type: "i128" }),
      ),
    ),
    adminKp,
    "impostor-mint-to-payer",
  );

  evidence = {
    product: "Fonsara",
    network: "stellar:testnet",
    recordedAt: new Date().toISOString(),
    impostorContract,
    admin: adminKp.publicKey(),
    payer: payerAddress,
    wasmSha256: wasmHash.toString("hex"),
    uploadHash: upload.hash,
    createHash: create.hash,
    mintHash: mint.hash,
    explorer: {
      create: `https://stellar.expert/explorer/testnet/tx/${create.hash}`,
      mint: `https://stellar.expert/explorer/testnet/tx/${mint.hash}`,
    },
  };
}

// Read back symbol, name, decimals by simulation, no signature needed.
async function simulateRead(method) {
  const account = await server.getAccount(adminKp.publicKey());
  const tx = new sdk.TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: sdk.Networks.TESTNET,
  })
    .addOperation(new sdk.Contract(evidence.impostorContract).call(method))
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (sdk.rpc.Api.isSimulationError(sim)) throw new Error(`${method} sim error: ${sim.error}`);
  return sdk.scValToNative(sim.result.retval);
}

evidence.symbol = await simulateRead("symbol");
evidence.name = await simulateRead("name");
evidence.decimals = await simulateRead("decimals");
evidence.origin = await identifySacOrigin(evidence.impostorContract, { sdk });
evidence.verdict = await verifyPaymentRequirement(
  {
    network: "stellar:testnet",
    scheme: "exact",
    amount: "100000",
    asset: evidence.impostorContract,
    payTo: accounts.merchant.publicKey,
    expiresAt: new Date(Date.now() + 300_000).toISOString(),
    nonce: "deploy-impostor-check",
    resource: "https://merchant.example/impostor",
  },
  { identifyOrigin: (id) => identifySacOrigin(id, { sdk }), sdk },
);
evidence.recordedAt = new Date().toISOString();

await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
await writeFile(evidencePath, JSON.stringify(evidence, null, 2));
console.log(JSON.stringify(evidence, null, 2));
