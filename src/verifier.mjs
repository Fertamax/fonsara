// Fonsara pre-signature asset provenance and policy verifier for
// Stellar x402 payment requirements.
//
// Scope, narrow on purpose: Fonsara checks, before any payment payload
// or signature exists, that a challenge asks for a registry asset whose
// live SAC origin, issuer flags, and home domain match the versioned
// registry under provider quorum, that the recipient can receive it,
// and that amount, payee, resource, nonce, and expiry fit policy.
// Payment authorization today is testnet only, for official USDC and
// official EURC with proven settlement. Mainnet registry entries are
// lookup only. Fonsara is not a facilitator, not custody, and does not
// settle payments. Fail closed on unknown, stale, disagreeing,
// expired-registry, or single-source upstream data.
//
// TOCTOU and facilitator discovery, stated plainly:
// - Discovery data (accepts entries, endpoint metadata, facilitator
//   lists) is untrusted input. A verdict binds the exact resource,
//   nonce, amount, payTo, asset, network, scheme, and expiry it
//   evaluated in evidence.binding and the payment context digest.
//   Paying any other entry or field is paying something else.
// - A verdict is a snapshot. Issuer flags, trustline freeze state,
//   registry freshness, and challenge expiry can change between check,
//   payload creation, signing, facilitator verify, and settle.
//   verdictExpiresAt is therefore short (30 seconds by default, never
//   past challenge expiry). Call recheckBeforeSign immediately before
//   signing; it re-runs the full live check and refuses if the binding
//   changed or the first verdict went stale.
// - The facilitator is still trusted to verify and settle honestly and
//   promptly. Fonsara sits before the facilitator and cannot stop a
//   facilitator that lies, delays past auth expiry, or settles after
//   the resource changed. Auth-entry expiry ledger and replay across
//   endpoints remain signer and facilitator responsibility, with the
//   replay guard and context binding narrowing the window.
//
// Module map: registry.mjs (single source, governance, expiry),
// policy.mjs (defaults, validation, context, guards), origin.mjs (SAC
// origin, issuer, recipient trustline), lookup.mjs, challenges.mjs
// (CCTP, MPP parsing), settlement.mjs, receipt.mjs, errors.mjs (stable
// reason codes), network.mjs, strkey.mjs, util.mjs. This file keeps the
// payment verdict and re-exports the public API for compatibility.

import { isValidAccountAddress, isValidContractAddress } from "./strkey.mjs";
import {
  OFFICIAL_TESTNET_USDC, OFFICIAL_TESTNET_ASSETS,
  registryInfo, registryStatus, validateRegistry,
} from "./registry.mjs";
import {
  validatePolicy, paymentContext, challengeExpiry,
  contextMismatchReasons, parseStrictAmount,
} from "./policy.mjs";
import {
  fetchIssuerAccount, fetchRecipientTrustline,
  issuerMismatchReasons, originSummary,
} from "./origin.mjs";
import { reason, normalizeReason, REASON_CODES } from "./errors.mjs";

export * from "./errors.mjs";
export * from "./strkey.mjs";
export * from "./util.mjs";
export {
  DEFAULT_TIMEOUT_MS, DEFAULT_RPC_URLS, DEFAULT_HORIZON_URLS,
  NETWORK_PASSPHRASES, fetchWithTimeout,
} from "./network.mjs";
export * from "./registry.mjs";
export * from "./policy.mjs";
export {
  parseSacOriginEntry, identifySacOrigin, normalizeIssuerFlags,
  fetchIssuerAccount, fetchRecipientTrustline, issuerMismatchReasons,
} from "./origin.mjs";
export * from "./receipt.mjs";
export * from "./lookup.mjs";
export * from "./challenges.mjs";
export * from "./settlement.mjs";

function toNowMs(now) {
  if (now == null) return Date.now();
  if (now instanceof Date) return now.getTime();
  if (typeof now === "number") return now;
  const parsed = Date.parse(now);
  return Number.isFinite(parsed) ? parsed : Date.now();
}

/**
 * Verify one x402 payment requirement before payload creation.
 *
 * ALLOWED means only this: at checkedAt, for the exact bound context,
 * the asset origin and issuer matched the unexpired registry under
 * provider quorum, the recipient trustline could receive the amount,
 * and policy limits and pins passed. It expires at verdictExpiresAt.
 * It does not prove the merchant is honest, the resource is worth the
 * price, the facilitator will settle, or the payment will succeed.
 *
 * @param {object} req Payment requirement: network, scheme, asset,
 *   amount (canonical integer base-unit string), payTo, expiresAt or
 *   maxTimeoutSeconds, nonce, resource or endpoint, decimals.
 * @param {object} [options]
 * @param {Function} [options.identifyOrigin] Live SAC origin reader,
 *   normally `(id) => identifySacOrigin(id, { sdk })`. Without it the
 *   verdict blocks: registry membership alone never authorizes.
 * @param {object} [options.sdk] @stellar/stellar-sdk module, supplied
 *   by the caller; Fonsara has no runtime dependencies.
 * @param {object} [options.policy] Partial policy, strictly validated
 *   by validatePolicy. Invalid policy blocks with POLICY_INVALID.
 * @param {boolean} [options.strictChallenge] Override policy strictness.
 * @param {string} [options.endpoint] Endpoint the challenge came from.
 * @param {string|object} [options.resource] Resource being paid for.
 * @param {object} [options.replayGuard] From createReplayGuard.
 * @param {object} [options.spendGuard] From createDailyLimitGuard.
 * @param {string[]} [options.horizonUrls]
 * @param {string[]} [options.rpcUrls]
 * @param {number} [options.timeoutMs]
 * @param {typeof fetch} [options.fetchImpl]
 * @param {Date|number|string} [options.now] Clock injection for tests.
 * @returns {Promise<{verdict: "ALLOWED"|"BLOCKED",
 *   reasons: Array<{code: string, message: string}>, evidence: object,
 *   checkedAt: string, verdictExpiresAt: string}>}
 */
export async function verifyPaymentRequirement(req, options = {}) {
  const nowMs = toNowMs(options.now);
  const checkedAt = new Date(nowMs).toISOString();
  const context = paymentContext(req ?? {}, options);
  const expiry = challengeExpiry(req ?? {});
  const reasons = [];
  const evidence = {
    registry: registryInfo(nowMs),
    paymentContext: context,
    providerStatus: {},
  };

  const validation = validatePolicy(options.policy ?? {});
  if (!validation.ok) reasons.push(...validation.reasons);
  const policy = validation.policy ?? validatePolicy({}).policy;
  if (options.strictChallenge !== undefined && typeof options.strictChallenge !== "boolean") {
    reasons.push(reason(REASON_CODES.POLICY_INVALID,
      `strictChallenge option must be a boolean, got ${JSON.stringify(options.strictChallenge)}`));
  }
  const strict = typeof options.strictChallenge === "boolean"
    ? options.strictChallenge : policy.strictChallenge;

  const regStatus = registryStatus(nowMs);
  if (regStatus.expired) {
    reasons.push(reason(REASON_CODES.REGISTRY_EXPIRED,
      `registry ${regStatus.version} expired at ${regStatus.expiresAt} and has not been re-verified, failing closed`));
  }
  reasons.push(...validateRegistry());

  let verdictExpiresMs = nowMs + policy.verdictTtlMs;
  if (Number.isFinite(expiry.expiryMs)) verdictExpiresMs = Math.min(verdictExpiresMs, expiry.expiryMs);
  if (expiry.expiryWindowSeconds != null && expiry.expiryWindowSeconds > 0) {
    verdictExpiresMs = Math.min(verdictExpiresMs, nowMs + expiry.expiryWindowSeconds * 1000);
  }
  const verdictExpiresAt = new Date(verdictExpiresMs).toISOString();
  evidence.binding = {
    network: context.network,
    scheme: context.scheme,
    asset: context.asset,
    amount: context.amount,
    payTo: context.payTo,
    endpoint: context.endpoint,
    resource: context.resource,
    nonce: context.nonce,
    challengeExpiresAt: context.expiresAt,
    contextDigest: context.digest,
    registryVersion: evidence.registry.version,
    registryDigest: evidence.registry.digest,
    checkedAt,
    verdictExpiresAt,
  };

  const finish = () => ({
    verdict: reasons.length === 0 ? "ALLOWED" : "BLOCKED",
    reasons, evidence, checkedAt, verdictExpiresAt,
  });
  // A malformed policy or expired registry never reaches upstream reads
  // as an authorization path; block with the coded reason only.
  if (!validation.ok || regStatus.expired) return finish();

  if (req.network !== OFFICIAL_TESTNET_USDC.network) {
    reasons.push(reason(REASON_CODES.NETWORK_MISMATCH,
      `network mismatch: expected ${OFFICIAL_TESTNET_USDC.network}, got ${req.network}`));
  }
  if (strict && !req.scheme) {
    reasons.push(reason(REASON_CODES.SCHEME_MISSING, "scheme missing from challenge, failing closed"));
  }
  if (req.scheme && req.scheme !== "exact") {
    reasons.push(reason(REASON_CODES.SCHEME_UNSUPPORTED, `scheme not supported by policy: ${req.scheme}`));
  }
  if (!isValidContractAddress(req.asset ?? "")) {
    reasons.push(reason(REASON_CODES.ASSET_ADDRESS_INVALID,
      `asset is not a valid contract address, StrKey checksum failed: ${req.asset}`));
  }
  if (req.payTo != null && !isValidAccountAddress(req.payTo)) {
    reasons.push(reason(REASON_CODES.PAYTO_ADDRESS_INVALID,
      `payTo is not a valid Stellar account address, StrKey checksum failed: ${req.payTo}`));
  }
  if (strict && !isValidAccountAddress(req.payTo ?? "")) {
    reasons.push(reason(REASON_CODES.PAYTO_MISSING, "payTo missing or invalid in challenge, failing closed"));
  }
  if (strict && !context.endpoint && !context.resource) {
    reasons.push(reason(REASON_CODES.RESOURCE_MISSING,
      "endpoint/resource missing from challenge context, failing closed"));
  }
  if (strict && policy.requireNonce && context.nonce == null) {
    reasons.push(reason(REASON_CODES.NONCE_MISSING,
      "nonce missing from challenge and policy requires one, failing closed"));
  }
  if (strict && expiry.expiresAt == null && expiry.expiryWindowSeconds == null) {
    reasons.push(reason(REASON_CODES.EXPIRY_MISSING, "expiry missing from challenge, failing closed"));
  }
  if (expiry.raw != null && (!Number.isFinite(expiry.expiryMs) || expiry.expiryMs <= nowMs)) {
    reasons.push(reason(REASON_CODES.CHALLENGE_EXPIRED,
      `challenge expired or expiry unreadable: ${expiry.raw}`));
  }
  if (expiry.expiryWindowSeconds != null && !(expiry.expiryWindowSeconds > 0)) {
    reasons.push(reason(REASON_CODES.EXPIRY_INVALID,
      `challenge expiry window unreadable: ${req.maxTimeoutSeconds}`));
  }
  if (policy.allowedPayTo && req.payTo !== policy.allowedPayTo) {
    reasons.push(reason(REASON_CODES.PAYTO_NOT_ALLOWED,
      `payTo mismatch: expected ${policy.allowedPayTo}, got ${req.payTo}`));
  }
  reasons.push(...contextMismatchReasons(context, policy));
  if (options.replayGuard) {
    const replay = options.replayGuard.check(context, nowMs);
    if (replay) reasons.push(normalizeReason(replay, REASON_CODES.REPLAY_REJECTED));
  }

  const amount = parseStrictAmount(req.amount);
  if (amount == null) {
    reasons.push(reason(REASON_CODES.AMOUNT_INVALID,
      `amount is not a canonical integer base-unit string: ${JSON.stringify(req.amount)}`));
  } else {
    if (amount <= 0n) {
      reasons.push(reason(REASON_CODES.AMOUNT_NOT_POSITIVE, `amount must be positive, got ${req.amount}`));
    }
    if (amount > policy.perTxLimit) {
      reasons.push(reason(REASON_CODES.PER_TX_LIMIT_EXCEEDED,
        `amount ${amount} exceeds per-transaction limit ${policy.perTxLimit}`));
    }
    if (options.spendGuard) {
      const daily = options.spendGuard.check(amount);
      if (daily) reasons.push(normalizeReason(daily, REASON_CODES.DAILY_LIMIT_EXCEEDED));
      evidence.dailyLimit = {
        stateful: true,
        spentToday: String(options.spendGuard.spentToday),
        dailyLimit: String(options.spendGuard.dailyLimit),
        remainingToday: String(options.spendGuard.remainingToday),
      };
    } else {
      if (policy.spentToday + amount > policy.dailyLimit) {
        reasons.push(reason(REASON_CODES.DAILY_LIMIT_EXCEEDED,
          `amount ${amount} exceeds remaining daily limit ${policy.dailyLimit - policy.spentToday}`));
      }
      evidence.dailyLimit = {
        stateful: false,
        spentToday: String(policy.spentToday),
        dailyLimit: String(policy.dailyLimit),
      };
    }
  }
  const declaredDecimals = req.decimals ?? req.extra?.decimals ?? null;
  if (declaredDecimals != null
    && (!Number.isInteger(declaredDecimals) || declaredDecimals < 0 || declaredDecimals > 18)) {
    reasons.push(reason(REASON_CODES.DECIMALS_INVALID,
      `declared decimals unreadable: ${JSON.stringify(declaredDecimals)}`));
  }

  // Provenance. The asset contract is the identity, the symbol is never
  // trusted, and registry membership alone never authorizes: the live
  // origin must agree with the registry under provider quorum.
  const registryHit = OFFICIAL_TESTNET_ASSETS.find((a) => a.assetContract === req.asset) ?? null;
  let origin = null;
  if (options.identifyOrigin) {
    try {
      origin = await options.identifyOrigin(req.asset);
    } catch (err) {
      evidence.originLookupError = err.message;
    }
  }
  if (origin?.providerStatus) evidence.providerStatus.origin = origin.providerStatus;
  if (origin?.providerStatus?.disagreement) {
    reasons.push(reason(REASON_CODES.ORIGIN_PROVIDER_DISAGREEMENT,
      "RPC providers disagree on asset origin, failing closed"));
  } else if (policy.requireProviderQuorum && origin && origin.providerStatus?.quorumMet !== true) {
    reasons.push(reason(REASON_CODES.ORIGIN_QUORUM_NOT_MET,
      "asset origin read did not reach two-provider quorum, failing closed"));
  }

  if (registryHit) {
    evidence.origin = {
      kind: registryHit.settlementProven ? "official-sac" : "official-registry",
      code: registryHit.assetCode,
      issuer: registryHit.issuer,
      assetContract: req.asset,
    };
    evidence.assetRisk = {
      assetClass: registryHit.assetClass ?? null,
      riskClass: registryHit.riskClass ?? null,
      riskLabel: registryHit.riskLabel ?? null,
      paymentAllowed: registryHit.paymentAllowed === true,
      settlementProven: registryHit.settlementProven === true,
    };
    if (declaredDecimals != null && registryHit.decimals != null
      && declaredDecimals !== registryHit.decimals) {
      reasons.push(reason(REASON_CODES.DECIMALS_MISMATCH,
        `decimals mismatch: challenge declares ${declaredDecimals}, registry asset has ${registryHit.decimals}, failing closed`));
    }
    if (origin && origin.decimals != null && registryHit.decimals != null
      && origin.decimals !== registryHit.decimals) {
      reasons.push(reason(REASON_CODES.DECIMALS_MISMATCH,
        `decimals mismatch: live origin reports ${origin.decimals}, registry asset has ${registryHit.decimals}, failing closed`));
    }
    if (!options.identifyOrigin) {
      reasons.push(reason(REASON_CODES.ORIGIN_READER_UNAVAILABLE,
        "live origin reader unavailable, registry match alone does not authorize payment"));
    } else if (!origin || origin.notFound || origin.invalid || origin.isSac !== true
      || origin.code !== registryHit.assetCode || origin.issuer !== registryHit.issuer
      || origin.derivedMatches !== true) {
      reasons.push(reason(REASON_CODES.ORIGIN_REGISTRY_MISMATCH,
        "live origin does not match the registry entry, failing closed"));
    }
    try {
      const issuerAccount = await fetchIssuerAccount(registryHit.issuer, {
        network: registryHit.network,
        horizonUrls: options.horizonUrls,
        rpcUrls: options.rpcUrls,
        fetchImpl: options.fetchImpl,
        timeoutMs: options.timeoutMs,
        sdk: options.sdk,
      });
      evidence.issuer = issuerAccount;
      evidence.issuerFlags = issuerAccount.flags;
      if (issuerAccount.flags) {
        evidence.issuerRisk = {
          freezeCapable: issuerAccount.flags.freeze_capable === true,
          clawbackEnabled: issuerAccount.flags.auth_clawback_enabled === true,
          authRequired: issuerAccount.flags.auth_required === true,
          note: "Issuer flags are evaluated against the registry baseline; any deviation blocks. Freeze or clawback capability inside the baseline is named here, never hidden.",
        };
        if (policy.rejectClawback && issuerAccount.flags.auth_clawback_enabled) {
          reasons.push(reason(REASON_CODES.ISSUER_CLAWBACK_REJECTED,
            "issuer clawback is enabled and policy rejects clawback assets, failing closed"));
        }
        if (policy.rejectFreeze && issuerAccount.flags.freeze_capable) {
          reasons.push(reason(REASON_CODES.ISSUER_FREEZE_REJECTED,
            "issuer can freeze trustlines and policy rejects freeze-capable assets, failing closed"));
        }
      }
      evidence.providerStatus.issuer = {
        horizonOk: issuerAccount.horizonOk,
        agreement: issuerAccount.agreement,
        quorumMet: issuerAccount.quorumMet,
        degraded: issuerAccount.degraded,
        providers: issuerAccount.providers.map(({ flags, ...rest }) => rest),
      };
      reasons.push(...issuerMismatchReasons(registryHit, issuerAccount));
      if (policy.requireProviderQuorum && !issuerAccount.quorumMet && !issuerAccount.disagreement) {
        reasons.push(reason(REASON_CODES.ISSUER_QUORUM_NOT_MET,
          "issuer read did not reach Horizon plus RPC quorum, failing closed"));
      }
    } catch (err) {
      reasons.push(reason(REASON_CODES.ISSUER_UNREADABLE,
        `upstream unknown: official issuer not readable (${err.message})`));
    }
    // Recipient can actually receive: trustline exists, is authorized
    // (not frozen), and balance plus amount fits the trustline limit.
    if (policy.requireRecipientTrustline && isValidAccountAddress(req.payTo ?? "")) {
      const recipient = await fetchRecipientTrustline(req.payTo, registryHit, amount, {
        network: registryHit.network,
        horizonUrls: options.horizonUrls,
        fetchImpl: options.fetchImpl,
        timeoutMs: options.timeoutMs,
      });
      evidence.recipientTrustline = recipient;
      reasons.push(...recipient.reasons);
    }
    if (!registryHit.settlementProven || registryHit.paymentAllowed !== true) {
      evidence.registryAsset = {
        code: registryHit.assetCode, issuer: registryHit.issuer,
        issuerName: registryHit.issuerName, settlementProven: false,
        paymentAllowed: false, riskClass: registryHit.riskClass ?? null,
      };
      reasons.push(reason(REASON_CODES.SETTLEMENT_NOT_PROVEN,
        `official ${registryHit.assetCode} issued by ${registryHit.issuerName} is in the verified registry, `
        + "but x402 settlement is proven only for official USDC and exactly 0.000045 EURC on testnet, "
        + "so payment is not authorized yet"));
    }
  } else if (origin?.isSac && origin.issuer && !origin.invalid) {
    evidence.origin = { kind: "foreign-sac", ...originSummary(origin), assetContract: req.asset };
    reasons.push(reason(REASON_CODES.ASSET_ORIGIN_MISMATCH, origin.derivedMatches === false
      ? `asset origin mismatch: ${req.asset} claims ${origin.code} issued by ${origin.issuer} but is not the canonical Stellar Asset Contract for that asset`
      : `asset origin mismatch: challenge asks for ${origin.code} issued by ${origin.issuer}, not a payment-authorized registry asset`));
  } else if (origin?.isNative) {
    evidence.origin = { kind: "native", ...originSummary(origin), assetContract: req.asset };
    reasons.push(reason(
      origin.derivedMatches ? REASON_CODES.ASSET_NOT_IN_PAYMENT_POLICY : REASON_CODES.ASSET_ORIGIN_MISMATCH,
      origin.derivedMatches
        ? "native XLM is recognized by lookup, not in the stablecoin payment policy"
        : `asset origin mismatch: ${req.asset} claims native XLM but is not the exact derived native SAC`));
  } else if (origin && origin.isSac === false && !origin.notFound) {
    evidence.origin = { kind: "contract-token", assetContract: req.asset };
    reasons.push(reason(REASON_CODES.ASSET_ORIGIN_MISMATCH,
      "asset origin mismatch: contract token, not a payment-authorized registry Stellar Asset Contract"));
  } else {
    evidence.origin = { kind: "unknown", assetContract: req.asset };
    reasons.push(reason(REASON_CODES.ASSET_ORIGIN_UNKNOWN,
      `asset origin unknown: ${req.asset} is not a payment-authorized registry contract and its origin could not be established, failing closed`));
  }

  const result = finish();
  if (result.verdict === "ALLOWED" && options.replayGuard) {
    options.replayGuard.record(context, nowMs);
  }
  if (result.verdict === "ALLOWED" && options.spendGuard && amount != null) {
    options.spendGuard.record(amount);
    evidence.dailyLimit = {
      stateful: true,
      spentToday: String(options.spendGuard.spentToday),
      dailyLimit: String(options.spendGuard.dailyLimit),
      remainingToday: String(options.spendGuard.remainingToday),
    };
  }
  return result;
}

/**
 * Synchronous freshness and binding check for an existing verdict.
 * Does not re-read upstream state; use recheckBeforeSign for that.
 * @param {object} decision Result of verifyPaymentRequirement.
 * @param {object} req The requirement about to be signed.
 * @param {{endpoint?: string, resource?: string|object,
 *   now?: Date|number|string}} [options]
 * @returns {{ok: boolean, reasons: Array<{code: string, message: string}>}}
 */
export function assertVerdictFresh(decision, req, options = {}) {
  const reasons = [];
  const nowMs = toNowMs(options.now);
  if (!decision || decision.verdict !== "ALLOWED") {
    reasons.push(reason(REASON_CODES.VERDICT_STALE, "verdict is not ALLOWED, do not sign"));
    return { ok: false, reasons };
  }
  const expiresMs = Date.parse(decision.verdictExpiresAt ?? "");
  if (!Number.isFinite(expiresMs) || nowMs > expiresMs) {
    reasons.push(reason(REASON_CODES.VERDICT_STALE,
      `verdict expired at ${decision.verdictExpiresAt ?? "unknown"}, recheck before signing`));
  }
  const context = paymentContext(req ?? {}, options);
  const binding = decision.evidence?.binding;
  if (!binding || binding.contextDigest !== context.digest) {
    reasons.push(reason(REASON_CODES.VERDICT_CONTEXT_CHANGED,
      "payment context changed since the verdict (resource, nonce, amount, payTo, asset, or expiry), do not sign the old verdict"));
  }
  return { ok: reasons.length === 0, reasons };
}

/**
 * Re-run the full live verdict immediately before signing and refuse if
 * the first verdict went stale or the bound context changed. This is
 * the TOCTOU narrowing step between discovery, verdict, and signature.
 * Replay and spend guards are not consumed twice: they were consumed
 * by the first ALLOWED verdict, so the recheck runs without them and
 * relies on the binding comparison plus fresh upstream reads. Policy
 * limits from options.policy still apply.
 * @param {object} decision First verdict.
 * @param {object} req Requirement about to be signed.
 * @param {object} [options] Same options as verifyPaymentRequirement.
 * @returns {Promise<object>} Fresh verdict with recheckedAt and, when
 *   blocked by staleness or context change, coded reasons prepended.
 */
export async function recheckBeforeSign(decision, req, options = {}) {
  const fresh = assertVerdictFresh(decision, req, options);
  const { replayGuard, spendGuard, ...rest } = options;
  const rechecked = await verifyPaymentRequirement(req, rest);
  const reasons = [...fresh.reasons, ...rechecked.reasons];
  return {
    ...rechecked,
    verdict: reasons.length === 0 ? "ALLOWED" : "BLOCKED",
    reasons,
    recheckedAt: rechecked.checkedAt,
    previousVerdictExpiresAt: decision?.verdictExpiresAt ?? null,
  };
}

/**
 * Map an MPP charge challenge onto the same provenance verifier as x402.
 * Payment is authorized only for registry assets with proven testnet
 * settlement (official USDC and EURC today).
 * @param {object|null} challenge Result of parseMppChallenge.
 * @param {object} [options] verifyPaymentRequirement options.
 * @returns {Promise<object>} Verdict with coded reasons.
 */
export async function verifyMppChallenge(challenge, options = {}) {
  const nowMs = toNowMs(options.now);
  if (!challenge) {
    const checkedAt = new Date(nowMs).toISOString();
    return {
      verdict: "BLOCKED",
      reasons: [reason(REASON_CODES.MPP_CHALLENGE_UNREADABLE,
        "MPP challenge unreadable, failing closed")],
      evidence: { registry: registryInfo(nowMs) },
      checkedAt,
      verdictExpiresAt: checkedAt,
    };
  }
  const network = challenge.network === "stellar:pubnet" ? "stellar:mainnet" : challenge.network;
  return verifyPaymentRequirement(
    {
      network,
      scheme: "exact",
      amount: challenge.amount,
      asset: challenge.currency,
      payTo: challenge.recipient,
      expiresAt: challenge.expires ?? undefined,
      nonce: challenge.nonce ?? undefined,
      resource: options.resource ?? options.endpoint ?? challenge.description ?? undefined,
    },
    { ...options, strictChallenge: options.strictChallenge ?? true },
  );
}
