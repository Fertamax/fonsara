// Verify exit governance evidence by transaction contents, not by
// successful flag alone. For every recorded hash this fetches the
// transaction from Soroban RPC testnet, decodes the envelope, and
// checks the invoked contract function name matches the recorded
// call, the ledger matches, and the status is SUCCESS. Read only, no
// signing, no new transaction. Fails closed as UNKNOWN when RPC
// cannot be reached or a hash cannot be decoded.

import { readFile } from "node:fs/promises";
import * as sdk from "@stellar/stellar-sdk";

const evidence = JSON.parse(
  await readFile(new URL("../evidence/exit-governance-run.json", import.meta.url), "utf8"),
);
const server = new sdk.rpc.Server("https://soroban-testnet.stellar.org");

const entries = [];
for (const [name, step] of Object.entries(evidence.steps)) {
  if (step.hash && step.call) entries.push({ name, ...step });
}
for (const [label, contract] of [["testAsset", evidence.testAsset], ["guard", evidence.guard]]) {
  if (contract?.uploadHash) entries.push({ name: `${label}Upload`, hash: contract.uploadHash, ledger: contract.uploadLedger, call: "upload_contract_wasm" });
  if (contract?.createHash) entries.push({ name: `${label}Create`, hash: contract.createHash, ledger: contract.createLedger, call: "create_contract" });
}

function decodeCall(envelopeXdr) {
  const xdr = typeof envelopeXdr === "string" ? envelopeXdr : envelopeXdr.toXDR("base64");
  const tx = sdk.TransactionBuilder.fromXDR(xdr, sdk.Networks.TESTNET);
  const ops = tx.operations;
  if (ops.length !== 1) return { functionName: null, note: `${ops.length} operations` };
  const op = ops[0];
  if (op.type !== "invokeHostFunction") return { functionName: null, note: op.type };
  const func = op.func;
  const kind = String(func.type ?? func.switch?.().name ?? "");
  if (kind.includes("UploadContractWasm")) return { functionName: "upload_contract_wasm" };
  if (kind.includes("CreateContract")) return { functionName: "create_contract" };
  const invoke = func.invokeContract ?? func.value;
  if (!invoke) return { functionName: null, note: kind };
  const contractId = sdk.Address.fromScAddress(invoke.contractAddress).toString();
  const functionName = invoke.functionName.toString();
  const args = invoke.args.map((arg) => {
    try {
      const value = sdk.scValToNative(arg);
      return typeof value === "bigint" ? value.toString() : value;
    } catch {
      return "<undecoded>";
    }
  });
  return { functionName, contractId, args };
}

let verified = 0;
const failures = [];
for (const entry of entries) {
  const expectedFunction = entry.call.includes(".") ? entry.call.split(".")[1] : entry.call;
  try {
    const got = await server.getTransaction(entry.hash);
    if (got.status !== "SUCCESS") {
      failures.push(`${entry.name}: status ${got.status}`);
      console.log(`${entry.name}: UNKNOWN status ${got.status} ${entry.hash}`);
      continue;
    }
    const decoded = decodeCall(got.envelopeXdr);
    const functionOk = decoded.functionName === expectedFunction;
    const ledgerOk = got.ledger === entry.ledger;
    const contractOk = !decoded.contractId
      || decoded.contractId === evidence.testAsset.contractId
      || decoded.contractId === evidence.guard.contractId;
    if (functionOk && ledgerOk && contractOk) {
      verified += 1;
      console.log(`${entry.name}: verified ${decoded.functionName} ledger ${got.ledger} ${entry.hash}`);
    } else {
      failures.push(`${entry.name}: function ${decoded.functionName} expected ${expectedFunction}, ledger ${got.ledger} expected ${entry.ledger}, contract ${decoded.contractId}`);
      console.log(`${entry.name}: MISMATCH decoded=${JSON.stringify(decoded)} expected=${expectedFunction}`);
    }
  } catch (error) {
    failures.push(`${entry.name}: UNKNOWN ${error.message}`);
    console.log(`${entry.name}: UNKNOWN ${error.message}`);
  }
}
console.log(`verified ${verified} of ${entries.length} transaction contents`);
if (failures.length) {
  console.error(`FAILURES:\n${failures.join("\n")}`);
  process.exit(1);
}
console.log("ALL_VERIFIED");
