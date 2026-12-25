// Live origin and issuer reads.
//
// SAC origin is parsed from the exact contract-instance XDR structure
// (METADATA map plus AssetInfo), never by regex over raw bytes and never
// by a loose "native" substring. Native is accepted only when the exact
// derived native SAC address matches. Origin reads query two independent
// Soroban RPC providers and require agreement for payment. Issuer flags
// and home domain are read from Horizon and cross-checked against the
// account ledger entry from both RPC providers. Recipient trustline,
// freeze state, balance, and limit headroom are read from Horizon.
// Every upstream fetch has a timeout. Disagreement or unreadable data
// is returned explicitly so callers fail closed.

import { canonicalJson } from "./util.mjs";
import { isValidAccountAddress, isValidContractAddress } from "./strkey.mjs";
import {
  DEFAULT_TIMEOUT_MS, DEFAULT_RPC_URLS, DEFAULT_HORIZON_URLS,
  NETWORK_PASSPHRASES, fetchJson, rpcCall,
} from "./network.mjs";
import { REGISTRY_VERSION } from "./registry.mjs";
import { parseDecimalToBaseUnits } from "./policy.mjs";
import { reason, REASON_CODES } from "./errors.mjs";

function plainBytes(value) {
  if (!value || typeof value !== "object") return null;
  if (value instanceof Uint8Array) return value;
  const keys = Object.keys(value).filter((k) => /^\d+$/.test(k)).sort((a, b) => a - b);
  if (!keys.length) return null;
  return Uint8Array.from(keys.map((k) => value[k]));
}
const scSym = (v) => (v?.type === 15 && v.sym != null ? String(v.sym) : null);
const scStr = (v) => (v?.type === 14 && v.str != null ? String(v.str) : null);

function mapEntries(scVal) {
  if (scVal?.type !== 17 || !Array.isArray(scVal.map)) return null;
  const out = new Map();
  for (const entry of scVal.map) {
    const key = scSym(entry.key);
    if (key == null || out.has(key)) return null; // duplicate or non-symbol key
    out.set(key, entry.val);
  }
  return out;
}

// Parse one contract-instance ledger entry, already decoded by the official
// @stellar/stellar-sdk XDR parser into its plain-object form. Only the exact
// METADATA and AssetInfo instance-storage entries are read; decoy strings
// anywhere else in storage are ignored, and the two entries must agree.
/**
 * Parse one contract-instance ledger entry, already decoded by the
 * official @stellar/stellar-sdk XDR parser into plain-object form.
 * Only the exact METADATA and AssetInfo entries are read; decoy strings
 * elsewhere in storage are ignored, and the two entries must agree.
 * @param {object} plain Decoded LedgerEntryData plain object.
 * @param {string} contractId Requested contract address.
 * @param {{sdk: object, networkPassphrase?: string}} options
 * @returns {object} Origin description, or {isSac: true, invalid: true}.
 */
export function parseSacOriginEntry(plain, contractId, { sdk, networkPassphrase } = {}) {
  const invalid = (reason) => ({ isSac: true, invalid: true, reason, code: null, issuer: null });
  const contractData = plain?.type === 6 ? plain.contractData : null;
  if (!contractData) return invalid("ledger entry is not contract data");
  const contractBytes = plainBytes(contractData.contract?.contractId);
  if (contractData.contract?.type !== 1 || !contractBytes || !sdk) {
    return invalid("ledger entry contract address unreadable");
  }
  if (sdk.StrKey.encodeContract(contractBytes) !== contractId) {
    return invalid("ledger entry is for a different contract than requested");
  }
  if (contractData.key?.type !== 20 || contractData.durability !== 1) {
    return invalid("ledger entry is not the persistent contract instance");
  }
  const instance = contractData.val?.type === 19 ? contractData.val.instance : null;
  if (!instance) return invalid("contract instance missing from ledger entry");
  const executableType = instance.executable?.type;
  if (executableType === 0) return { isSac: false, code: null, issuer: null };
  if (executableType !== 1) return invalid(`unknown contract executable type ${executableType}`);
  if (!Array.isArray(instance.storage)) return invalid("SAC instance storage missing");

  const metadataEntries = instance.storage.filter((m) => scSym(m.key) === "METADATA");
  const assetInfoEntries = instance.storage.filter(
    (m) => m.key?.type === 16 && Array.isArray(m.key.vec) && m.key.vec.length === 1 && scSym(m.key.vec[0]) === "AssetInfo",
  );
  if (metadataEntries.length !== 1) return invalid(`expected exactly one METADATA entry, found ${metadataEntries.length}`);
  if (assetInfoEntries.length !== 1) return invalid(`expected exactly one AssetInfo entry, found ${assetInfoEntries.length}`);

  const metadata = mapEntries(metadataEntries[0].val);
  if (!metadata) return invalid("METADATA is not a clean symbol map");
  const name = scStr(metadata.get("name"));
  const symbol = scStr(metadata.get("symbol"));
  const decimalVal = metadata.get("decimal");
  const decimals = decimalVal?.type === 3 && Number.isInteger(decimalVal.u32) ? decimalVal.u32 : null;
  if (name == null || symbol == null || decimals == null) {
    return invalid("METADATA name, symbol, or decimal missing or wrong type");
  }

  const infoVec = assetInfoEntries[0].val?.type === 16 ? assetInfoEntries[0].val.vec : null;
  if (!Array.isArray(infoVec) || !infoVec.length) return invalid("AssetInfo is not a vector");
  const kind = scSym(infoVec[0]);
  const passphrase = networkPassphrase ?? sdk.Networks.TESTNET;

  if (kind === "Native") {
    if (infoVec.length !== 1) return invalid("native AssetInfo carries extra fields");
    if (name !== "native" || symbol !== "native" || decimals !== 7) {
      return invalid(`native AssetInfo disagrees with METADATA name=${name} symbol=${symbol} decimal=${decimals}`);
    }
    const derivedSac = sdk.Asset.native().contractId(passphrase);
    return {
      isSac: true, isNative: true, code: "XLM", issuer: null, symbol, decimals,
      derivedSac, derivedMatches: derivedSac === contractId,
    };
  }
  if (kind !== "AlphaNum4" && kind !== "AlphaNum12") return invalid(`unknown AssetInfo kind ${kind}`);
  if (infoVec.length !== 2) return invalid("issued AssetInfo must carry exactly one detail map");
  const detail = mapEntries(infoVec[1]);
  // AssetInfo asset_code is NUL padded to 4 or 12 bytes. Strip trailing
  // padding only; an interior NUL still fails the code check below.
  const code = detail ? scStr(detail.get("asset_code"))?.replace(/\0+$/, "") : null;
  const issuerBytes = detail ? plainBytes(detail.get("issuer")?.bytes) : null;
  if (!code || !/^[A-Za-z0-9]{1,12}$/.test(code)) return invalid("AssetInfo asset_code unreadable");
  if (kind === "AlphaNum4" && code.length > 4) return invalid("AlphaNum4 asset_code longer than 4");
  if (kind === "AlphaNum12" && code.length <= 4) return invalid("AlphaNum12 asset_code not longer than 4");
  if (!issuerBytes || issuerBytes.length !== 32) return invalid("AssetInfo issuer is not 32 bytes");
  const issuer = sdk.StrKey.encodeEd25519PublicKey(issuerBytes);
  if (!isValidAccountAddress(issuer)) return invalid("AssetInfo issuer fails StrKey checksum");
  if (name !== `${code}:${issuer}`) return invalid("METADATA name disagrees with AssetInfo code and issuer");
  if (symbol !== code) return invalid("METADATA symbol disagrees with AssetInfo asset_code");
  let derivedSac = null;
  try {
    derivedSac = new sdk.Asset(code, issuer).contractId(passphrase);
  } catch {
    return invalid("canonical SAC address cannot be derived from AssetInfo");
  }
  return {
    isSac: true, isNative: false, code, issuer, symbol, decimals,
    derivedSac, derivedMatches: derivedSac === contractId,
  };
}

export function originSummary(origin) {
  if (!origin) return { notFound: true };
  return {
    isSac: origin.isSac === true,
    invalid: origin.invalid === true,
    isNative: origin.isNative === true,
    code: origin.code ?? null,
    issuer: origin.issuer ?? null,
    symbol: origin.symbol ?? null,
    decimals: origin.decimals ?? null,
    derivedMatches: origin.derivedMatches ?? null,
  };
}

// Identify a Stellar Asset Contract through two independent Soroban RPC
// providers. Both are queried in parallel with a timeout. Agreement of two
// providers sets providerStatus.quorumMet. One answering provider is a
// degraded fallback, labeled as such. Disagreement is returned explicitly
// so callers fail closed instead of picking a winner.
/**
 * Identify a Stellar Asset Contract through two independent Soroban RPC
 * providers, queried in parallel with a timeout. Agreement of two
 * providers sets providerStatus.quorumMet. One answering provider is a
 * degraded fallback, labeled as such. Disagreement is returned
 * explicitly so callers fail closed instead of picking a winner.
 * @param {string} contractId
 * @param {{sdk: object, network?: string, rpcUrls?: string[],
 *   rpcUrl?: string, timeoutMs?: number, fetchImpl?: typeof fetch,
 *   networkPassphrase?: string}} options sdk is required; Fonsara does
 *   not bundle the Stellar SDK as a runtime dependency.
 * @returns {Promise<object>}
 */
export async function identifySacOrigin(contractId, options = {}) {
  const { sdk } = options;
  if (!sdk) throw new Error("identifySacOrigin requires the @stellar/stellar-sdk module as options.sdk");
  if (!isValidContractAddress(contractId)) {
    throw new Error(`invalid contract address, StrKey checksum failed: ${contractId}`);
  }
  const network = options.network ?? "stellar:testnet";
  const networkPassphrase = options.networkPassphrase ?? NETWORK_PASSPHRASES[network] ?? sdk.Networks.TESTNET;
  const rpcUrls = options.rpcUrls ?? (options.rpcUrl ? [options.rpcUrl] : DEFAULT_RPC_URLS[network] ?? DEFAULT_RPC_URLS["stellar:testnet"]);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? fetch;

  const key = sdk.xdr.LedgerKey.contractData(
    new sdk.xdr.LedgerKeyContractData({
      contract: sdk.Address.fromString(contractId).toScAddress(),
      key: sdk.xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: sdk.xdr.ContractDataDurability.persistent,
    }),
  );
  const keyB64 = key.toXdr("base64");

  const providers = await Promise.all(rpcUrls.map(async (url) => {
    const started = Date.now();
    try {
      const result = await rpcCall(url, "getLedgerEntries", { keys: [keyB64] }, { fetchImpl, timeoutMs });
      const entries = result.entries ?? [];
      if (!Array.isArray(entries) || entries.length > 1) throw new Error("unexpected entries shape");
      let origin = null;
      if (entries.length === 1) {
        if (entries[0].key !== keyB64) throw new Error("returned ledger key does not match requested key");
        const plain = sdk.xdr.LedgerEntryData.fromXdr(entries[0].xdr, "base64").toXdrObject();
        origin = parseSacOriginEntry(plain, contractId, { sdk, networkPassphrase });
      }
      return {
        url, ok: true, latestLedger: result.latestLedger ?? null,
        latencyMs: Date.now() - started, origin,
      };
    } catch (err) {
      return { url, ok: false, latencyMs: Date.now() - started, error: err.message };
    }
  }));

  const answering = providers.filter((p) => p.ok);
  const summaries = answering.map((p) => canonicalJson(originSummary(p.origin)));
  const agreement = answering.length > 0 && summaries.every((s) => s === summaries[0]);
  const providerStatus = {
    kind: "soroban-rpc",
    queried: rpcUrls.length,
    answering: answering.length,
    agreement,
    quorumMet: answering.length >= 2 && agreement,
    degraded: answering.length === 1,
    disagreement: answering.length >= 2 && !agreement,
    providers: providers.map(({ origin, ...rest }) => rest),
  };
  if (!answering.length) {
    throw new Error(`all ${rpcUrls.length} RPC providers failed: ${providers.map((p) => `${new URL(p.url).host}: ${p.error}`).join("; ")}`);
  }
  const first = answering[0].origin;
  if (!first) return { notFound: true, isSac: null, code: null, issuer: null, providerStatus };
  return { ...first, providerStatus };
}

// ---------- issuer flags and home domain, all networks ----------

/**
 * Normalize Horizon issuer flags. freeze_capable names AUTH_REVOCABLE
 * explicitly: that flag is the issuer ability to freeze trustlines.
 * @param {object} raw
 * @returns {object}
 */
export function normalizeIssuerFlags(raw) {
  const flags = {
    auth_required: raw?.auth_required === true,
    auth_revocable: raw?.auth_revocable === true,
    auth_immutable: raw?.auth_immutable === true,
    auth_clawback_enabled: raw?.auth_clawback_enabled === true,
  };
  return {
    ...flags,
    // AUTH_REVOCABLE is the freeze capability: the issuer can freeze
    // trustlines. Named explicitly so a verdict never hides it.
    freeze_capable: flags.auth_revocable,
  };
}

function flagsFromBitmask(value) {
  return normalizeIssuerFlags({
    auth_required: (value & 1) !== 0,
    auth_revocable: (value & 2) !== 0,
    auth_immutable: (value & 4) !== 0,
    auth_clawback_enabled: (value & 8) !== 0,
  });
}

// Read an issuer account from Horizon and, when an SDK is supplied, cross
// check flags and home domain against the account ledger entry served by
// each RPC provider. Horizon must answer; RPC agreement is the quorum.
/**
 * Read an issuer account from Horizon and, when an SDK is supplied,
 * cross-check flags and home domain against the account ledger entry
 * served by each RPC provider. Horizon must answer; RPC agreement is
 * the quorum. Never throws for upstream failure; inspect quorumMet,
 * disagreement, and horizonOk and fail closed.
 * @param {string} issuer
 * @param {{sdk?: object, network?: string, horizonUrls?: string[],
 *   rpcUrls?: string[], timeoutMs?: number, fetchImpl?: typeof fetch}} [options]
 * @returns {Promise<object>}
 */
export async function fetchIssuerAccount(issuer, options = {}) {
  if (!isValidAccountAddress(issuer)) throw new Error(`invalid issuer address, StrKey checksum failed: ${issuer}`);
  const network = options.network ?? "stellar:testnet";
  const horizonUrls = options.horizonUrls ?? DEFAULT_HORIZON_URLS[network] ?? DEFAULT_HORIZON_URLS["stellar:testnet"];
  const rpcUrls = options.rpcUrls ?? DEFAULT_RPC_URLS[network] ?? [];
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? fetch;
  const { sdk } = options;
  const providers = [];

  for (const url of horizonUrls) {
    try {
      const account = await fetchJson(`${url.replace(/\/$/, "")}/accounts/${issuer}`, { fetchImpl, timeoutMs });
      if (account.account_id !== issuer) throw new Error("Horizon returned a different account");
      if (!account.flags || typeof account.flags !== "object") throw new Error("Horizon account has no flags");
      providers.push({
        kind: "horizon", url, ok: true,
        flags: normalizeIssuerFlags(account.flags),
        homeDomain: account.home_domain ? String(account.home_domain) : null,
      });
      break; // first answering Horizon is primary; RPC entries cross-check it
    } catch (err) {
      providers.push({ kind: "horizon", url, ok: false, error: err.message });
    }
  }

  if (sdk) {
    const key = sdk.xdr.LedgerKey.account(
      new sdk.xdr.LedgerKeyAccount({ accountId: sdk.Keypair.fromPublicKey(issuer).xdrPublicKey() }),
    );
    const keyB64 = key.toXdr("base64");
    const rpcProviders = await Promise.all(rpcUrls.map(async (url) => {
      try {
        const result = await rpcCall(url, "getLedgerEntries", { keys: [keyB64] }, { fetchImpl, timeoutMs });
        const entry = result.entries?.[0];
        if (!entry || entry.key !== keyB64) throw new Error("account ledger entry missing or key mismatch");
        const plain = sdk.xdr.LedgerEntryData.fromXdr(entry.xdr, "base64").toXdrObject();
        const account = plain?.type === 0 ? plain.account : null;
        if (!account) throw new Error("ledger entry is not an account");
        const accountBytes = plainBytes(account.accountId?.ed25519);
        if (!accountBytes || sdk.StrKey.encodeEd25519PublicKey(accountBytes) !== issuer) {
          throw new Error("account ledger entry is for a different account");
        }
        const homeDomain = account.homeDomain != null && String(account.homeDomain) !== ""
          ? String(account.homeDomain) : null;
        return {
          kind: "soroban-rpc", url, ok: true, latestLedger: result.latestLedger ?? null,
          flags: flagsFromBitmask(account.flags), homeDomain,
        };
      } catch (err) {
        return { kind: "soroban-rpc", url, ok: false, error: err.message };
      }
    }));
    providers.push(...rpcProviders);
  }

  const answering = providers.filter((p) => p.ok);
  const summaries = answering.map((p) => canonicalJson({ flags: p.flags, homeDomain: p.homeDomain }));
  const agreement = answering.length > 0 && summaries.every((s) => s === summaries[0]);
  const horizonOk = providers.some((p) => p.kind === "horizon" && p.ok);
  const first = answering[0] ?? null;
  return {
    issuer,
    network,
    flags: first?.flags ?? null,
    homeDomain: first?.homeDomain ?? null,
    horizonOk,
    agreement,
    disagreement: answering.length >= 2 && !agreement,
    // Quorum means Horizon answered and at least one independent RPC
    // account entry agrees with it, with no disagreeing provider.
    quorumMet: horizonOk && agreement && answering.length >= 2,
    degraded: answering.length < 2,
    providers,
  };
}


/**
 * Compare a live issuer read against the registry baseline.
 * @param {object} registryEntry
 * @param {object} issuerAccount Result of fetchIssuerAccount.
 * @returns {Array<{code: string, message: string}>} Empty when matching.
 */
export function issuerMismatchReasons(registryEntry, issuerAccount) {
  const reasons = [];
  if (!issuerAccount.horizonOk) {
    reasons.push(reason(REASON_CODES.ISSUER_UNREADABLE,
      "upstream unknown: issuer not readable on Horizon, failing closed"));
  }
  if (issuerAccount.disagreement) {
    reasons.push(reason(REASON_CODES.ISSUER_PROVIDER_DISAGREEMENT,
      "issuer providers disagree on flags or home domain, failing closed"));
  }
  if (!issuerAccount.flags) return reasons;
  const expected = registryEntry.expectedIssuerFlags;
  if (expected) {
    for (const field of ["auth_required", "auth_revocable", "auth_immutable", "auth_clawback_enabled"]) {
      if (issuerAccount.flags[field] !== expected[field]) {
        reasons.push(reason(REASON_CODES.ISSUER_FLAG_MISMATCH,
          `issuer flag ${field} is ${issuerAccount.flags[field]}, registry ${REGISTRY_VERSION} expects ${expected[field]}, failing closed`));
      }
    }
  }
  const expectedHome = registryEntry.homeDomain ?? null;
  if (issuerAccount.homeDomain !== expectedHome) {
    reasons.push(reason(REASON_CODES.ISSUER_HOME_DOMAIN_MISMATCH,
      `issuer home domain is ${issuerAccount.homeDomain ?? "none"}, registry ${REGISTRY_VERSION} expects ${expectedHome ?? "none"}, failing closed`));
  }
  return reasons;
}

/**
 * Check that a payment recipient can actually receive a registry asset:
 * the account exists, a trustline for the exact code and issuer exists,
 * the trustline is authorized (not frozen by the issuer), and balance
 * plus the payment amount fits inside the trustline limit. Any
 * unreadable state fails closed. A verdict that ignores this can say
 * ALLOWED for a payment that cannot settle.
 * @param {string} payTo Recipient account address.
 * @param {object} registryEntry Registry asset with assetCode and issuer.
 * @param {bigint|null} amount Payment amount in base units, if known.
 * @param {{network?: string, horizonUrls?: string[], timeoutMs?: number,
 *   fetchImpl?: typeof fetch}} [options]
 * @returns {Promise<{ok: boolean, payTo: string, assetCode: string,
 *   issuer: string, trustline: object|null,
 *   reasons: Array<{code: string, message: string}>}>}
 */
export async function fetchRecipientTrustline(payTo, registryEntry, amount = null, options = {}) {
  const base = { payTo, assetCode: registryEntry.assetCode, issuer: registryEntry.issuer };
  if (!isValidAccountAddress(payTo ?? "")) {
    return { ...base, ok: false, trustline: null, reasons: [reason(
      REASON_CODES.PAYTO_ADDRESS_INVALID,
      `payTo is not a valid Stellar account address, StrKey checksum failed: ${payTo}`)] };
  }
  if (!registryEntry.issuer) {
    return { ...base, ok: false, trustline: null, reasons: [reason(
      REASON_CODES.RECIPIENT_TRUSTLINE_MISSING,
      `${registryEntry.assetCode} has no classic issuer, recipient trustline cannot be checked, failing closed`)] };
  }
  const network = options.network ?? registryEntry.network ?? "stellar:testnet";
  const horizonUrls = options.horizonUrls ?? DEFAULT_HORIZON_URLS[network] ?? DEFAULT_HORIZON_URLS["stellar:testnet"];
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? fetch;
  const errors = [];
  let account = null;
  let provider = null;
  for (const url of horizonUrls) {
    try {
      account = await fetchJson(`${url.replace(/\/$/, "")}/accounts/${payTo}`, { fetchImpl, timeoutMs });
      provider = url;
      break;
    } catch (err) {
      errors.push(`${new URL(url).host}: ${err.message}`);
    }
  }
  if (!account) {
    return { ...base, ok: false, trustline: null, reasons: [reason(
      REASON_CODES.RECIPIENT_UNREADABLE,
      `recipient account unreadable on Horizon (${errors.join("; ")}), failing closed`)] };
  }
  if (account.account_id !== payTo || !Array.isArray(account.balances)) {
    return { ...base, ok: false, trustline: null, reasons: [reason(
      REASON_CODES.RECIPIENT_UNREADABLE,
      "Horizon returned a different recipient account or no balances, failing closed")] };
  }
  const line = account.balances.find(
    (b) => b.asset_code === registryEntry.assetCode && b.asset_issuer === registryEntry.issuer,
  );
  if (!line) {
    return { ...base, ok: false, trustline: null, provider, reasons: [reason(
      REASON_CODES.RECIPIENT_TRUSTLINE_MISSING,
      `recipient ${payTo} has no trustline for ${registryEntry.assetCode} issued by ${registryEntry.issuer}, payment cannot settle, failing closed`)] };
  }
  const decimals = registryEntry.decimals ?? 7;
  const balance = parseDecimalToBaseUnits(line.balance, decimals);
  const limit = line.limit != null ? parseDecimalToBaseUnits(line.limit, decimals) : null;
  const trustline = {
    assetCode: line.asset_code,
    issuer: line.asset_issuer,
    balance: line.balance ?? null,
    balanceBaseUnits: balance?.toString() ?? null,
    limit: line.limit ?? null,
    limitBaseUnits: limit?.toString() ?? null,
    headroomBaseUnits: balance != null && limit != null ? (limit - balance).toString() : null,
    isAuthorized: line.is_authorized === true,
    isAuthorizedToMaintainLiabilities: line.is_authorized_to_maintain_liabilities === true,
    buyingLiabilities: line.buying_liabilities ?? null,
    sellingLiabilities: line.selling_liabilities ?? null,
    provider,
  };
  const reasons = [];
  if (line.is_authorized !== true) {
    reasons.push(reason(REASON_CODES.RECIPIENT_TRUSTLINE_FROZEN,
      `recipient trustline for ${registryEntry.assetCode} is not authorized (frozen or pending issuer authorization), payment cannot settle, failing closed`));
  }
  if (balance == null || (line.limit != null && limit == null)) {
    reasons.push(reason(REASON_CODES.RECIPIENT_UNREADABLE,
      `recipient trustline balance or limit unreadable for ${registryEntry.assetCode}, failing closed`));
  } else if (amount != null && limit != null && balance + amount > limit) {
    reasons.push(reason(REASON_CODES.RECIPIENT_TRUSTLINE_LIMIT,
      `recipient trustline headroom ${limit - balance} base units is below payment amount ${amount} for ${registryEntry.assetCode}, failing closed`));
  }
  return { ...base, ok: reasons.length === 0, trustline, provider, reasons };
}
