// Public, read only verification of a Fonsara receipt anchor.
// No secret and no signature are needed: both reads are RPC simulations
// against the receipt-anchor contract on Stellar testnet. Anyone handed a
// receipt digest and a settlement hash can check that the pair was anchored
// onchain, and that neither value has been tampered with since.

import * as sdk from "@stellar/stellar-sdk";

export const ANCHOR_RPC_URLS = ["https://soroban-testnet.stellar.org"];
export const anchorEvidencePath = new URL("../evidence/anchor.json", import.meta.url);

const HEX32 = /^[0-9a-f]{64}$/;

export function normalizeDigestHex(value, label = "digest") {
  const hex = String(value ?? "").trim().toLowerCase().replace(/^0x/, "");
  if (!HEX32.test(hex)) {
    throw new Error(`${label} must be 32 bytes of hex, got ${JSON.stringify(value)}`);
  }
  return hex;
}

// Flip the first nibble. Used by self checks to prove a tampered digest or
// settlement hash does not verify. Pure, so it is unit testable offline.
export function tamperHex(value) {
  const hex = normalizeDigestHex(value);
  const flipped = (parseInt(hex[0], 16) ^ 1).toString(16);
  return flipped + hex.slice(1);
}

// Pure local cross check of a decoded anchor record against a settlement
// hash. The contract verify call is the authority; this catches a lying or
// confused RPC response that disagrees with its own get result.
export function recordMatchesSettlement(record, settlementHash) {
  if (!record) return false;
  try {
    return normalizeDigestHex(record.settlementHash, "record.settlementHash") ===
      normalizeDigestHex(settlementHash, "settlementHash");
  } catch {
    return false;
  }
}

function bytesToHex(value) {
  if (value == null) return null;
  if (typeof value === "string") return value.toLowerCase();
  return Buffer.from(value).toString("hex");
}

function decodeRecord(native) {
  if (!native) return null;
  const get = (key) => (native instanceof Map ? native.get(key) : native[key]);
  const anchoredAt = get("anchored_at");
  const ledger = get("ledger");
  return {
    settlementHash: bytesToHex(get("settlement_hash")),
    anchoredBy: String(get("anchored_by")),
    anchoredAt: anchoredAt == null ? null : Number(anchoredAt),
    anchoredAtIso:
      anchoredAt == null ? null : new Date(Number(anchoredAt) * 1000).toISOString(),
    ledger: ledger == null ? null : Number(ledger),
  };
}

async function simulateRead(rpcUrl, contractId, method, args, timeoutMs) {
  const server = new sdk.rpc.Server(rpcUrl);
  // Simulation needs a source account envelope only. A fresh random public
  // key works and keeps this check free of any real account or secret.
  const source = sdk.Keypair.random().publicKey();
  const tx = new sdk.TransactionBuilder(new sdk.Account(source, "0"), {
    fee: "100000",
    networkPassphrase: sdk.Networks.TESTNET,
  })
    .addOperation(new sdk.Contract(contractId).call(method, ...args))
    .setTimeout(60)
    .build();
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`${method} simulation timed out after ${timeoutMs}ms via ${rpcUrl}`)),
      timeoutMs,
    );
  });
  try {
    const sim = await Promise.race([server.simulateTransaction(tx), timeout]);
    if (sdk.rpc.Api.isSimulationError(sim)) {
      throw new Error(`${method} simulation error via ${rpcUrl}: ${sim.error}`);
    }
    return sdk.scValToNative(sim.result.retval);
  } finally {
    clearTimeout(timer);
  }
}

async function verifyViaRpc(rpcUrl, contractId, digest, settlement, timeoutMs) {
  const digestArg = sdk.nativeToScVal(Buffer.from(digest, "hex"), { type: "bytes" });
  const settlementArg = sdk.nativeToScVal(Buffer.from(settlement, "hex"), { type: "bytes" });
  const [rawRecord, verified] = await Promise.all([
    simulateRead(rpcUrl, contractId, "get", [digestArg], timeoutMs),
    simulateRead(rpcUrl, contractId, "verify", [digestArg, settlementArg], timeoutMs),
  ]);
  const record = decodeRecord(rawRecord);
  return {
    rpcUrl,
    anchored: record !== null,
    // Both the contract and the local cross check must agree.
    matches: verified === true && recordMatchesSettlement(record, settlement),
    contractVerify: verified === true,
    record,
  };
}

/**
 * Check that `receiptDigest` is anchored to `settlementHash` in `contractId`.
 * Options: rpcUrls (array, answers must agree when more than one responds),
 * timeoutMs per RPC call. Returns { anchored, matches, record, contractId,
 * receiptDigest, settlementHash, quorum } where quorum counts the RPC
 * endpoints that answered and agreed.
 */
export async function verifyAnchor({
  contractId,
  receiptDigest,
  settlementHash,
  rpcUrls = ANCHOR_RPC_URLS,
  timeoutMs = 15_000,
} = {}) {
  if (!/^C[A-Z2-7]{55}$/.test(String(contractId ?? ""))) {
    throw new Error(`contractId must be a Stellar contract address, got ${JSON.stringify(contractId)}`);
  }
  const digest = normalizeDigestHex(receiptDigest, "receiptDigest");
  const settlement = normalizeDigestHex(settlementHash, "settlementHash");
  const urls = [...new Set(rpcUrls)].filter(Boolean);
  if (urls.length === 0) throw new Error("verifyAnchor needs at least one rpcUrl");

  const settled = await Promise.allSettled(
    urls.map((url) => verifyViaRpc(url, contractId, digest, settlement, timeoutMs)),
  );
  const answers = settled.filter((s) => s.status === "fulfilled").map((s) => s.value);
  if (answers.length === 0) {
    const reasons = settled.map((s) => String(s.reason?.message ?? s.reason)).join("; ");
    throw new Error(`anchor verification failed on every RPC endpoint: ${reasons}`);
  }
  const fingerprint = (a) =>
    JSON.stringify([a.anchored, a.matches, a.record?.settlementHash ?? null, a.record?.anchoredBy ?? null]);
  const first = answers[0];
  const agreeing = answers.filter((a) => fingerprint(a) === fingerprint(first));
  if (agreeing.length !== answers.length) {
    throw new Error(
      `anchor verification RPC disagreement: ${answers.map((a) => `${a.rpcUrl} anchored=${a.anchored} matches=${a.matches}`).join("; ")}`,
    );
  }
  return {
    anchored: first.anchored,
    matches: first.matches,
    record: first.record,
    contractId,
    receiptDigest: digest,
    settlementHash: settlement,
    quorum: { answered: answers.length, agreed: agreeing.length, rpcUrls: answers.map((a) => a.rpcUrl) },
  };
}
