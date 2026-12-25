// Read-only provenance lookup and accepts classification.
//
// Lookup verdicts: official, official-contract, foreign-sac,
// contract-token, native, unknown. Official requires live origin
// agreement with the registry under provider quorum plus issuer flags
// and home domain matching the registry, on testnet and mainnet alike.
// paymentAllowed is asset-level eligibility only and is false for every
// mainnet entry and every asset without proven settlement; a real
// payment still needs the context-bound verdict in verifier.mjs.
// An expired registry fails closed here too.

import { createHash } from "node:crypto";
import { canonicalJson } from "./util.mjs";
import { isValidContractAddress } from "./strkey.mjs";
import {
  OFFICIAL_TESTNET_ASSETS, NATIVE_XLM_SAC, NATIVE_XLM_MAINNET_SAC,
  registryInfo, registryStatus,
} from "./registry.mjs";
import { fetchIssuerAccount, issuerMismatchReasons } from "./origin.mjs";
import { RECEIPT_PROOF_STATUS } from "./receipt.mjs";
import { reason, normalizeReason, REASON_CODES } from "./errors.mjs";

export const MAX_LOOKUP_BATCH = 10;
export const DEFAULT_LOOKUP_CONCURRENCY = 3;

/**
 * Read-only provenance lookup for one contract address.
 * @param {string} assetContract
 * @param {{identifyOrigin?: Function, sdk?: object, network?: string,
 *   registry?: object[], requireLive?: boolean, checkIssuer?: boolean,
 *   horizonUrls?: string[], rpcUrls?: string[], timeoutMs?: number,
 *   fetchImpl?: typeof fetch, now?: Date|number|string}} [options]
 * @returns {Promise<object>} Lookup verdict with reasonCode and note.
 *   paymentAllowed is eligibility only, never a payment authorization.
 */
export async function lookupProvenance(assetContract, options = {}) {
  const registry = options.registry ?? OFFICIAL_TESTNET_ASSETS;
  const network = options.network ?? registry[0]?.network ?? "stellar:testnet";
  const requireLive = options.requireLive !== false;
  options = { ...options, requireLive };
  const regStatus = registryStatus(options.now);
  const base = {
    assetContract, network, settlementProven: false, paymentAllowed: false,
    paymentContextRequired: true, registry: registryInfo(options.now),
  };
  if (regStatus.expired) {
    return { ...base, verdict: "unknown", reasonCode: REASON_CODES.REGISTRY_EXPIRED,
      note: `Registry ${regStatus.version} expired at ${regStatus.expiresAt} and has not been re-verified, failing closed.` };
  }
  if (!isValidContractAddress(assetContract ?? "")) {
    return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_ADDRESS_INVALID, note: "Not a valid contract address, StrKey checksum failed, failing closed." };
  }
  const hit = registry.find((a) => a.assetContract === assetContract);
  if (hit && hit.network && hit.network !== network) {
    return {
      ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_NETWORK_MISMATCH, assetCode: hit.assetCode, issuer: hit.issuer,
      note: `Network mismatch: this contract is a ${hit.network} registry entry, lookup was asked for ${network}. Not official on ${network}, payment is not authorized, failing closed.`,
    };
  }
  if (registry.some((a) => a.network && a.network !== network) && !hit) {
    // A registry for another network can never bless this lookup.
    return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_NETWORK_MISMATCH, note: `Registry network does not match lookup network ${network}, failing closed.` };
  }
  const nativeSac = network === "stellar:mainnet" ? NATIVE_XLM_MAINNET_SAC : NATIVE_XLM_SAC;

  let origin = null;
  if (options.requireLive || hit || assetContract === nativeSac) {
    if (!options.identifyOrigin) {
      if (options.requireLive) {
        return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_LIVE_READER_UNAVAILABLE, note: "Live origin reader unavailable, failing closed." };
      }
    } else {
      try {
        origin = await options.identifyOrigin(assetContract);
      } catch (err) {
        return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_ORIGIN_UNREADABLE, error: err.message, note: "Origin could not be read live, failing closed." };
      }
    }
  }
  const providerStatus = origin?.providerStatus ?? null;
  if (providerStatus?.disagreement) {
    return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_PROVIDER_DISAGREEMENT, providerStatus, note: "RPC providers disagree on origin, failing closed." };
  }
  const quorumMet = providerStatus?.quorumMet === true;

  if (hit) {
    const derivedMatches = hit.officialContract
      ? origin?.isSac === false
      : origin?.derivedMatches === true && origin.code === hit.assetCode && origin.issuer === hit.issuer;
    if (options.requireLive && !derivedMatches) {
      return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_ORIGIN_MISMATCH, providerStatus, note: "Live origin does not match the registry entry, failing closed." };
    }
    if (options.requireLive && !quorumMet) {
      return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_QUORUM_NOT_MET, providerStatus, note: "Origin read did not reach two-provider quorum, failing closed." };
    }
    let issuerAccount = null;
    if (hit.issuer && options.checkIssuer !== false) {
      try {
        issuerAccount = await fetchIssuerAccount(hit.issuer, {
          network, horizonUrls: options.horizonUrls, rpcUrls: options.rpcUrls,
          fetchImpl: options.fetchImpl, timeoutMs: options.timeoutMs, sdk: options.sdk,
        });
      } catch (err) {
        return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_ISSUER_UNREADABLE, providerStatus, error: err.message, note: "Issuer could not be read, failing closed." };
      }
      const mismatches = issuerMismatchReasons(hit, issuerAccount);
      if (mismatches.length || (options.requireLive && !issuerAccount.quorumMet)) {
        return {
          ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_ISSUER_MISMATCH,
          reasons: mismatches, providerStatus,
          issuer: issuerAccount,
          note: mismatches[0] ?? "Issuer read did not reach Horizon plus RPC quorum, failing closed.",
        };
      }
    }
    return {
      ...base,
      verdict: hit.officialContract ? "official-contract" : "official",
      reasonCode: REASON_CODES.LOOKUP_OK,
      code: hit.assetCode,
      issuer: hit.issuer,
      decimals: hit.decimals ?? null,
      homeDomain: issuerAccount?.homeDomain ?? hit.homeDomain ?? null,
      issuerFlags: issuerAccount?.flags ?? null,
      derivedMatches: options.requireLive ? derivedMatches : null,
      basis: hit.officialContract ? "official-contract-registry" : "live-origin-and-registry",
      providerStatus,
      issuerProviderStatus: issuerAccount
        ? { horizonOk: issuerAccount.horizonOk, agreement: issuerAccount.agreement, quorumMet: issuerAccount.quorumMet, degraded: issuerAccount.degraded }
        : null,
      settlementProven: hit.settlementProven === true,
      paymentAllowed: hit.paymentAllowed === true && hit.settlementProven === true && quorumMet,
      assetClass: hit.assetClass ?? null,
      riskClass: hit.riskClass ?? null,
      riskLabel: hit.riskLabel ?? null,
      issuerName: hit.issuerName ?? null,
      note: hit.settlementProven
        ? `${hit.issuerName ?? "Official"} issued, in the official registry, x402 settlement proven on testnet. Final payment still needs the context-bound verdict.`
        : `${hit.issuerName ?? "Official"} issued, in the official registry, verified live. Settlement is not claimed yet.`,
    };
  }

  if (assetContract === nativeSac) {
    if (options.requireLive && !(origin?.isNative && origin.derivedMatches && quorumMet)) {
      return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_QUORUM_NOT_MET, providerStatus, note: "Native SAC origin not confirmed under quorum, failing closed." };
    }
    return {
      ...base, verdict: "native", reasonCode: REASON_CODES.ASSET_NOT_IN_PAYMENT_POLICY, code: "XLM", issuer: null, providerStatus,
      derivedMatches: true,
      note: "Native XLM has no issuer. Exact derived native SAC only. Recognized by lookup, not in the stablecoin payment policy.",
    };
  }
  if (!origin && options.identifyOrigin) {
    try { origin = await options.identifyOrigin(assetContract); }
    catch (err) {
      return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_ORIGIN_UNREADABLE, error: err.message, note: "Origin could not be read, failing closed." };
    }
  }
  if (origin?.providerStatus?.disagreement) {
    return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_PROVIDER_DISAGREEMENT, providerStatus: origin.providerStatus, note: "RPC providers disagree on origin, failing closed." };
  }
  if (origin?.isNative) {
    return {
      ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_NATIVE_MISMATCH, code: "XLM", issuer: null,
      derivedMatches: origin.derivedMatches, providerStatus: origin.providerStatus ?? null,
      note: "Claims native XLM but is not the exact derived native SAC, failing closed.",
    };
  }
  if (origin?.isSac && origin.issuer && !origin.invalid) {
    return {
      ...base, verdict: "foreign-sac", reasonCode: REASON_CODES.LOOKUP_FOREIGN_SAC, code: origin.code, issuer: origin.issuer,
      derivedMatches: origin.derivedMatches, providerStatus: origin.providerStatus ?? null,
      note: origin.derivedMatches
        ? "Canonical Stellar Asset Contract, but the issuer is not in the official registry."
        : "Claims an asset origin but is not the canonical Stellar Asset Contract for it.",
    };
  }
  if (origin && origin.isSac === false && !origin.notFound) {
    return {
      ...base, verdict: "contract-token", reasonCode: REASON_CODES.LOOKUP_CONTRACT_TOKEN, providerStatus: origin.providerStatus ?? null,
      note: "SEP-41 contract token with no SAC origin. A symbol proves nothing.",
    };
  }
  return { ...base, verdict: "unknown", reasonCode: REASON_CODES.LOOKUP_ORIGIN_UNKNOWN, providerStatus: origin?.providerStatus ?? null, note: "Origin could not be established, failing closed." };
}

// Batch provenance lookup: trace many pair contracts in one call.
// Cap 10 unique addresses, dedupe, concurrency 3, live origin required
// for official verdicts. Summary counts never upgrade a verdict.
/**
 * Batch lookup, capped at MAX_LOOKUP_BATCH unique addresses.
 * @param {string[]} assetContracts
 * @param {object} [options] lookupProvenance options plus concurrency 1-5.
 * @returns {Promise<object>}
 */
export async function lookupBatch(assetContracts, options = {}) {
  const seen = new Set();
  const unique = [];
  for (const a of assetContracts) {
    const key = String(a ?? "").trim();
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(key);
  }
  if (unique.length > MAX_LOOKUP_BATCH) {
    throw new Error(`batch lookup is capped at ${MAX_LOOKUP_BATCH} unique addresses, got ${unique.length}`);
  }
  const concurrency = options.concurrency ?? DEFAULT_LOOKUP_CONCURRENCY;
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 5) {
    throw new Error(`batch lookup concurrency must be an integer between 1 and 5, got ${concurrency}`);
  }
  const network = options.network ?? (options.registry ?? OFFICIAL_TESTNET_ASSETS)[0]?.network ?? "stellar:testnet";
  const results = new Array(unique.length);
  let next = 0;
  async function worker() {
    while (next < unique.length) {
      const i = next++;
      results[i] = await lookupProvenance(unique[i], { ...options, network, requireLive: true });
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, unique.length) }, worker));
  const summary = {};
  for (const r of results) summary[r.verdict] = (summary[r.verdict] ?? 0) + 1;
  return {
    checkedAt: new Date().toISOString(), network, count: results.length,
    summary, registry: registryInfo(), results,
  };
}

// Exportable lookup receipt. The digest binds verdicts, network, registry
// version and digest, and the claim boundary. It is unsigned and not
// anchored onchain, and the receipt says so in plain words.
/**
 * Exportable unsigned lookup receipt; digest binds the exact verdicts.
 * @param {object} batch Result of lookupBatch.
 * @returns {object}
 */
export function makeLookupReceipt(batch) {
  const body = {
    product: "Fonsara",
    kind: "provenance-lookup-receipt",
    network: batch.network ?? "stellar:testnet",
    source: "Two-provider Soroban RPC origin quorum plus Horizon and RPC issuer cross-check, against the versioned registry",
    registry: batch.registry ?? registryInfo(),
    claimBoundary: "Lookup receipt only. Settlement proven with a hash is official USDC and exactly 0.000045 EURC on stellar:testnet. No mainnet settlement is claimed.",
    proofStatus: RECEIPT_PROOF_STATUS,
    checkedAt: batch.checkedAt,
    count: batch.count,
    summary: batch.summary,
    results: batch.results,
  };
  const digest = createHash("sha256").update(canonicalJson(body)).digest("hex");
  return { ...body, receiptDigest: digest };
}

/**
 * Recompute a lookup receipt digest. True only proves the receipt was
 * not edited after creation, not that its verdicts were correct.
 * @param {object} receipt
 * @returns {boolean}
 */
export function verifyLookupReceipt(receipt) {
  if (!receipt || typeof receipt !== "object" || !receipt.receiptDigest) return false;
  const { receiptDigest, ...body } = receipt;
  return createHash("sha256").update(canonicalJson(body)).digest("hex") === receiptDigest;
}

// Classify every x402 accepts entry, never only accepts[0].
// ALLOWED only where payment is authorized today: official USDC or EURC
// on testnet with proven settlement, under the full context verdict.
// REGISTRY_ONLY means official registry asset, settlement not claimed.
// The resource endpoint is bound into every evaluated context.
/**
 * Classify every x402 accepts entry, never only accepts[0]. The only
 * entry an integrator may pay is payOnlyIndex, and only when
 * paymentAuthorized is true.
 * @param {object|object[]} accepts
 * @param {(req: object, index: number) => Promise<object>} classifyOne
 * @param {{endpoint?: string}} [options]
 * @returns {Promise<object>}
 */
export async function classifyAccepts(accepts, classifyOne, options = {}) {
  const list = Array.isArray(accepts) ? accepts : [accepts];
  const evaluated = [];
  for (let i = 0; i < list.length; i++) {
    const rawDecision = await classifyOne(list[i], i);
    const decision = { ...rawDecision, reasons: (rawDecision.reasons ?? []).map((r) => normalizeReason(r)) };
    const cls = decision.verdict === "ALLOWED" ? "ALLOWED"
      : decision.evidence?.origin?.kind === "official-registry" ? "REGISTRY_ONLY"
      : "BLOCKED";
    evaluated.push({ index: i, class: cls, requirements: list[i], decision });
  }
  const allowed = evaluated.find((e) => e.class === "ALLOWED");
  const registryOnly = evaluated.find((e) => e.class === "REGISTRY_ONLY");
  const selected = allowed ?? registryOnly ?? evaluated[0] ?? null;
  return {
    verdict: allowed ? "ALLOWED"
      : registryOnly ? "REGISTRY_VERIFIED_SETTLEMENT_NOT_CLAIMED"
      : "BLOCKED",
    paymentAuthorized: Boolean(allowed),
    selectedIndex: selected ? selected.index : null,
    // The only entry an integrator may pay is selectedIndex, and only
    // when paymentAuthorized is true. Every other entry, including
    // accepts[0] when it is not selected, must not be paid.
    payOnlyIndex: allowed ? allowed.index : null,
    doNotPayIndices: evaluated.filter((e) => !allowed || e.index !== allowed.index).map((e) => e.index),
    selectedRequirements: selected ? selected.requirements : null,
    integratorInstruction: allowed
      ? `Pay only accepts[${allowed.index}], the exact entry this verdict evaluated. Do not pay any other accepts entry.`
      : "Do not pay any accepts entry. No entry is authorized.",
    endpoint: options.endpoint ?? null,
    registry: registryInfo(),
    evaluated,
  };
}

// Circle CCTP on Stellar, contract addresses from Circle docs updated
// 2026-12-18, linked from Stellar docs. Domain 27 is Stellar.
