// Recorded settlement evidence verification.
//
// A successful=true flag is not proof. The transaction envelope is
// parsed with the official SDK and the transfer contract, amount,
// payer, and payee inside it must match expectations. Reasons are
// machine-readable { code, message } objects.

import { DEFAULT_TIMEOUT_MS, DEFAULT_HORIZON_URLS, NETWORK_PASSPHRASES, fetchJson } from "./network.mjs";
import { reason, REASON_CODES } from "./errors.mjs";

function plainBytes(value) {
  if (!value || typeof value !== "object") return null;
  if (value instanceof Uint8Array) return value;
  const keys = Object.keys(value).filter((k) => /^\d+$/.test(k)).sort((a, b) => a - b);
  if (!keys.length) return null;
  return Uint8Array.from(keys.map((k) => value[k]));
}

function decodeScAddress(plain, sdk) {
  if (plain?.type === 1) {
    const bytes = plainBytes(plain.contractId);
    return bytes ? sdk.StrKey.encodeContract(bytes) : null;
  }
  if (plain?.type === 0) {
    const bytes = plainBytes(plain.accountId?.ed25519);
    return bytes ? sdk.StrKey.encodeEd25519PublicKey(bytes) : null;
  }
  return null;
}

function transferFromEnvelope(envelopeXdr, sdk, networkPassphrase) {
  const tx = sdk.TransactionBuilder.fromXDR(envelopeXdr, networkPassphrase);
  const inner = tx.innerTransaction ?? tx;
  for (const op of inner.operations ?? []) {
    if (op.type === "invokeHostFunction" && op.func) {
      const plain = op.func.toXdrObject();
      const invoke = plain?.type === 0 ? plain.invokeContract : null;
      if (!invoke || String(invoke.functionName) !== "transfer") continue;
      const args = invoke.args ?? [];
      const amountArg = args[2];
      let amount = null;
      if (amountArg?.type === 10 && amountArg.i128) {
        amount = (BigInt(amountArg.i128.hi) << 64n) + BigInt(amountArg.i128.lo);
      }
      let authNonce = null;
      let signatureExpirationLedger = null;
      for (const auth of op.auth ?? []) {
        const authPlain = auth.toXdrObject?.();
        const creds = authPlain?.credentials;
        const addressCreds = creds?.addressV2 ?? creds?.address;
        if (addressCreds?.nonce != null) authNonce = String(addressCreds.nonce);
        if (addressCreds?.signatureExpirationLedger != null) {
          signatureExpirationLedger = addressCreds.signatureExpirationLedger;
        }
      }
      return {
        kind: "soroban-transfer",
        assetContract: decodeScAddress(invoke.contractAddress, sdk),
        from: args[0]?.type === 18 ? decodeScAddress(args[0].address, sdk) : null,
        to: args[1]?.type === 18 ? decodeScAddress(args[1].address, sdk) : null,
        amount: amount?.toString() ?? null,
        authNonce,
        signatureExpirationLedger,
      };
    }
    if (op.type === "payment") {
      return {
        kind: "classic-payment",
        assetContract: null,
        assetCode: op.asset?.code ?? null,
        assetIssuer: op.asset?.issuer ?? null,
        from: op.source ?? inner.source ?? null,
        to: op.destination ?? null,
        amount: op.amount ?? null,
        authNonce: null,
        signatureExpirationLedger: null,
      };
    }
  }
  return null;
}

// Verify a recorded settlement hash by what is inside the transaction, not
// only by successful=true. The envelope is parsed with the official SDK and
// the transfer contract, amount, payer, and payee must match expectations.
/**
 * Verify a recorded settlement hash by the transfer inside the
 * transaction, not only by successful=true.
 * @param {{hash: string, expected?: {assetContract?: string,
 *   amount?: string|bigint, payTo?: string, payer?: string},
 *   network?: string, sdk: object, horizonUrls?: string[],
 *   timeoutMs?: number, fetchImpl?: typeof fetch}} input
 * @returns {Promise<object>} verified flag plus coded reasons.
 */
export async function verifySettlementEvidence({ hash, expected = {}, network = "stellar:testnet", ...options }) {
  const reasons = [];
  if (!/^[0-9a-f]{64}$/i.test(hash ?? "")) reasons.push(reason(REASON_CODES.SETTLEMENT_HASH_INVALID, `settlement hash is not 64 hex characters: ${hash}`));
  const { sdk } = options;
  if (!sdk) reasons.push(reason(REASON_CODES.SETTLEMENT_SDK_MISSING, "settlement verification requires the @stellar/stellar-sdk module"));
  if (reasons.length) return { verified: false, hash, reasons };
  const horizonUrls = options.horizonUrls ?? DEFAULT_HORIZON_URLS[network] ?? DEFAULT_HORIZON_URLS["stellar:testnet"];
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? fetch;
  let body = null;
  let provider = null;
  const errors = [];
  for (const url of horizonUrls) {
    try {
      body = await fetchJson(`${url.replace(/\/$/, "")}/transactions/${hash}`, { fetchImpl, timeoutMs });
      provider = url;
      break;
    } catch (err) {
      errors.push(`${new URL(url).host}: ${err.message}`);
    }
  }
  if (!body) return { verified: false, hash, reasons: [reason(REASON_CODES.SETTLEMENT_UNREADABLE, `settlement hash unreadable on Horizon (${errors.join("; ")})`)] };
  if (body.hash !== hash) reasons.push(reason(REASON_CODES.SETTLEMENT_HASH_MISMATCH, `Horizon returned hash ${body.hash}, expected ${hash}`));
  if (body.successful !== true) reasons.push(reason(REASON_CODES.SETTLEMENT_NOT_SUCCESSFUL, "transaction is not successful"));
  let transfer = null;
  try {
    transfer = transferFromEnvelope(body.envelope_xdr, sdk, NETWORK_PASSPHRASES[network] ?? sdk.Networks.TESTNET);
  } catch (err) {
    reasons.push(reason(REASON_CODES.SETTLEMENT_ENVELOPE_UNREADABLE, `transaction envelope unreadable: ${err.message}`));
  }
  if (!transfer) reasons.push(reason(REASON_CODES.SETTLEMENT_TRANSFER_MISSING, "no transfer operation found inside the transaction"));
  else {
    if (expected.assetContract && transfer.assetContract !== expected.assetContract) {
      reasons.push(reason(REASON_CODES.SETTLEMENT_ASSET_MISMATCH, `transfer asset contract ${transfer.assetContract} does not match expected ${expected.assetContract}`));
    }
    if (expected.amount != null && transfer.amount !== String(expected.amount)) {
      reasons.push(reason(REASON_CODES.SETTLEMENT_AMOUNT_MISMATCH, `transfer amount ${transfer.amount} does not match expected ${expected.amount}`));
    }
    if (expected.payTo && transfer.to !== expected.payTo) {
      reasons.push(reason(REASON_CODES.SETTLEMENT_PAYEE_MISMATCH, `transfer payee ${transfer.to} does not match expected ${expected.payTo}`));
    }
    if (expected.payer && transfer.from !== expected.payer) {
      reasons.push(reason(REASON_CODES.SETTLEMENT_PAYER_MISMATCH, `transfer payer ${transfer.from} does not match expected ${expected.payer}`));
    }
  }
  return {
    verified: reasons.length === 0,
    hash,
    successful: body.successful === true,
    ledger: body.ledger ?? null,
    createdAt: body.created_at ?? null,
    transfer,
    provider,
    reasons,
  };
}
