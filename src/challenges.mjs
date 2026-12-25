// Adjacent challenge shapes: Circle CCTP preflight and MPP charge parsing.
// Both are pre-signature checks only. Neither approves, burns, mints,
// transfers, or settles anything.

import { isValidAccountAddress, isValidContractAddress } from "./strkey.mjs";
import { registryInfo } from "./registry.mjs";
import { parseStrictAmount } from "./policy.mjs";
import { reason, REASON_CODES } from "./errors.mjs";

export const CCTP_STELLAR = {
  "stellar:mainnet": {
    domain: 27,
    tokenMessengerMinter: "CAE2G5Z77UP7GYPYGFOWFGW7C7J6I4YP2AFGSADRKQY62SYUFLPNFTXL",
    messageTransmitter: "CACMENFFJPJMSDAJQLX4R7K3SFZIW2LJSE3R2UMLGSWHFHS353FVXAZV",
    cctpForwarder: "CBZL2IH7F6BIDAA3WBNXYKIXSATJGMSW7K5P5MJ6STX5RXN47TZJDF5T",
    usdcSac: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
  },
  "stellar:testnet": {
    domain: 27,
    tokenMessengerMinter: "CDNG7HXAPBWICI2E3AUBP3YZWZELJLYSB6F5CC7WLDTLTHVM74SLRTHP",
    messageTransmitter: "CBJ6MTCKKZG73PMDZCJMSFRD7DQEMI4FKDH7CGDSV4W6FHCRBCQAVVJY",
    cctpForwarder: "CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ",
    usdcSac: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
  },
};

// CCTP preflight before any approve signature. Pure check, never approves,
// burns, or mints. CCTP itself rejects non-canonical burn tokens; this
// stops an approve to a lookalike spender and argument mistakes first.
/**
 * CCTP preflight before any approve signature. Pure check.
 * @param {{network: string, spender: string, burnToken: string,
 *   destinationDomain: number, amount: string|bigint, decimals?: number}} input
 * @returns {{verdict: string, reasons: Array<{code: string, message: string}>}}
 */
export function cctpPreflight({ network, spender, burnToken, destinationDomain, amount, decimals = 7 }) {
  const cfg = CCTP_STELLAR[network];
  const reasons = [];
  if (!cfg) reasons.push(reason(REASON_CODES.CCTP_NETWORK_UNSUPPORTED, `network not supported by CCTP preflight: ${network}`));
  else {
    if (!isValidContractAddress(spender ?? "")) reasons.push(reason(REASON_CODES.CCTP_SPENDER_INVALID, `spender is not a valid contract address, StrKey checksum failed: ${spender}`));
    if (!isValidContractAddress(burnToken ?? "")) reasons.push(reason(REASON_CODES.CCTP_BURN_TOKEN_INVALID, `burn token is not a valid contract address, StrKey checksum failed: ${burnToken}`));
    if (spender !== cfg.tokenMessengerMinter) {
      reasons.push(reason(REASON_CODES.CCTP_SPENDER_MISMATCH, `spender mismatch: approve target ${spender} is not the official TokenMessengerMinter ${cfg.tokenMessengerMinter} on ${network}`));
    }
    if (burnToken !== cfg.usdcSac) {
      reasons.push(reason(REASON_CODES.CCTP_BURN_TOKEN_MISMATCH, `burn token mismatch: ${burnToken} is not the official USDC SAC ${cfg.usdcSac} on ${network}`));
    }
  }
  if (!Number.isInteger(destinationDomain) || destinationDomain < 0) {
    reasons.push(reason(REASON_CODES.CCTP_DESTINATION_INVALID, `destination domain unreadable: ${destinationDomain}`));
  } else if (destinationDomain === 27) {
    reasons.push(reason(REASON_CODES.CCTP_DESTINATION_INVALID, "destination domain 27 is Stellar itself, not a cross-chain destination"));
  }
  try {
    const value = parseStrictAmount(amount);
    if (value == null) throw new Error("non-canonical amount");
    if (value <= 0n) reasons.push(reason(REASON_CODES.AMOUNT_NOT_POSITIVE, `amount must be positive, got ${amount}`));
    if (decimals === 7 && value % 10n !== 0n) {
      reasons.push(reason(REASON_CODES.CCTP_AMOUNT_PRECISION, "amount has a 7th decimal digit CCTP cannot carry at 6 decimals, it would be rounded or refunded"));
    }
  } catch {
    reasons.push(reason(REASON_CODES.AMOUNT_INVALID, `amount is not an integer base-unit value: ${amount}`));
  }
  return {
    verdict: reasons.length === 0 ? "PREFLIGHT_OK" : "BLOCKED",
    reasons,
    network,
    official: cfg ?? null,
    registry: registryInfo(),
    note: "Preflight only. No approve, burn, mint, or transfer was performed or claimed.",
    checkedAt: new Date().toISOString(),
  };
}

// Parse an MPP charge challenge from a WWW-Authenticate header value.
// Spec draft-stellar-charge-00: request is base64url JSON with amount,
// currency (SEP-41 contract), recipient, methodDetails.network. The
// challenge id and expiry are carried into the payment context.
/**
 * Parse an MPP charge challenge from a WWW-Authenticate header value.
 * Strict shape: Payment scheme only, expiry and challenge id required,
 * recipient must be a Stellar account, currency a contract, amount a
 * canonical positive integer, network known. Anything else is null.
 * @param {string} headerValue
 * @returns {object|null}
 */
export function parseMppChallenge(headerValue) {
  if (!headerValue || typeof headerValue !== "string") return null;
  // Strict shape: a Payment challenge only. Basic or any other scheme,
  // a missing expiry, a missing challenge id, a non-Stellar recipient,
  // a non-contract currency, a non-canonical amount, or an unknown
  // network all fail closed as unreadable.
  if (!/^\s*Payment\b/i.test(headerValue)) return null;
  const param = (name) => headerValue.match(new RegExp(`(?:^|[\\s,])${name}="([^"]+)"`))?.[1]
    ?? headerValue.match(new RegExp(`(?:^|[\\s,])${name}=([^,\\s]+)`))?.[1] ?? null;
  const method = param("method");
  const intent = param("intent");
  if (method != null && method.toLowerCase() !== "stellar") return null;
  if (intent != null && intent.toLowerCase() !== "charge") return null;
  const encoded = param("request");
  if (!encoded) return null;
  try {
    const request = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    const expires = param("expires") ?? request.expires ?? null;
    const id = param("id") ?? request.id ?? request.nonce ?? null;
    const network = request.methodDetails?.network ?? request.network ?? null;
    if (!expires || !Number.isFinite(Date.parse(expires))) return null;
    if (!id || typeof id !== "string") return null;
    if (!["stellar:testnet", "stellar:pubnet", "stellar:mainnet"].includes(network)) return null;
    if (!isValidContractAddress(request.currency ?? "")) return null;
    if (!isValidAccountAddress(request.recipient ?? "")) return null;
    if (parseStrictAmount(request.amount) == null || parseStrictAmount(request.amount) <= 0n) return null;
    return {
      scheme: "Payment",
      method: method ?? "stellar",
      intent: intent ?? "charge",
      amount: String(request.amount),
      currency: request.currency,
      recipient: request.recipient,
      description: request.description ?? null,
      network,
      feePayer: request.methodDetails?.feePayer ?? false,
      expires,
      nonce: id,
    };
  } catch {
    return null;
  }
}

// Map an MPP charge challenge onto the same provenance verifier as x402.
// Payment is authorized only for official USDC or EURC on stellar:testnet today.
