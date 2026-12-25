// Payment policy: defaults, strict configuration validation, context
// binding, replay guard, and the stateful daily limit.
//
// Default limits, explained instead of magic:
// - Per transaction 1,000,000 base units = 0.1 token at 7 decimals. That
//   matches the demo route price and caps one agent micropayment at a
//   small, reviewable amount. It is a starting cap, not a safety claim
//   for any real treasury; integrators must set their own limit.
// - Daily 5,000,000 base units = 0.5 token at 7 decimals, exactly five
//   maximum-size payments per UTC day under the default per-tx cap.
// - Verdict TTL 30 seconds. A verdict is a snapshot of upstream state;
//   it expires quickly so flags, trustlines, price, or endpoint content
//   cannot drift far between check and signature. See recheckBeforeSign.
// Amounts are always integer base units. A limit written for a 7-decimal
// asset is wrong for a 6-decimal asset; validatePolicy cannot know the
// asset, so the caller owns that choice and the verdict names the asset.

import { createHash } from "node:crypto";
import { canonicalJson } from "./util.mjs";
import { isValidAccountAddress, isValidContractAddress } from "./strkey.mjs";
import { reason, REASON_CODES, FonsaraError } from "./errors.mjs";

export const DEFAULT_PER_TX_LIMIT_BASE_UNITS = 1_000_000n;
export const DEFAULT_DAILY_LIMIT_BASE_UNITS = 5_000_000n;
export const DEFAULT_VERDICT_TTL_MS = 30_000;
export const MAX_VERDICT_TTL_MS = 120_000;
export const DEFAULT_REPLAY_TTL_MS = 10 * 60_000;

export const DEFAULT_POLICY = Object.freeze({
  perTxLimit: DEFAULT_PER_TX_LIMIT_BASE_UNITS,
  dailyLimit: DEFAULT_DAILY_LIMIT_BASE_UNITS,
  spentToday: 0n,
  // Payment requires two agreeing RPC providers for origin and an issuer
  // read that Horizon and at least one RPC agree on. Set false only for
  // read-only diagnostics, never for authorizing a payment.
  requireProviderQuorum: true,
  requireNonce: false,
  // Strict challenge shape is the default on every surface. A naked
  // challenge (no scheme, no expiry, no payTo, no endpoint/resource)
  // is BLOCKED unless a caller explicitly opts out for diagnostics.
  strictChallenge: true,
  // When payTo is present, the recipient trustline, its authorization
  // (freeze) state, balance, and limit headroom are checked live.
  requireRecipientTrustline: true,
  rejectClawback: false,
  rejectFreeze: false,
  allowedPayTo: null,
  allowedEndpoints: null,
  expectedContext: null,
  verdictTtlMs: DEFAULT_VERDICT_TTL_MS,
});

const POLICY_KEYS = new Set(Object.keys(DEFAULT_POLICY));
const EXPECTED_CONTEXT_KEYS = new Set([
  "network", "scheme", "asset", "amount", "payTo", "endpoint", "resource", "expiresAt", "nonce",
]);

function policyAmount(value) {
  if (typeof value === "bigint") return value;
  if (typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value)) return BigInt(value);
  if (typeof value === "number" && Number.isSafeInteger(value)) return BigInt(value);
  return null;
}

/**
 * Validate and normalize a policy object. Unknown keys, negative or
 * non-integer limits, a garbage spentToday, an invalid allowedPayTo, and
 * malformed expectedContext are all rejected instead of being silently
 * interpreted. The verifier turns a failed validation into a BLOCKED
 * verdict with code POLICY_INVALID; it never guesses what was meant.
 * @param {object} [input] Partial policy merged over DEFAULT_POLICY.
 * @returns {{ok: boolean, policy: object|null,
 *   reasons: Array<{code: string, message: string}>}}
 */
export function validatePolicy(input = {}) {
  const reasons = [];
  const fail = (message) => reasons.push(reason(REASON_CODES.POLICY_INVALID, message));
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, policy: null, reasons: [reason(REASON_CODES.POLICY_INVALID, "policy must be an object")] };
  }
  for (const key of Object.keys(input)) {
    if (!POLICY_KEYS.has(key)) fail(`unknown policy key ${JSON.stringify(key)}, refusing to guess its meaning`);
  }
  const merged = { ...DEFAULT_POLICY, ...input };
  const policy = { ...merged };

  for (const field of ["perTxLimit", "dailyLimit"]) {
    const value = policyAmount(merged[field]);
    if (value == null || value <= 0n) fail(`${field} must be a positive integer base-unit amount, got ${JSON.stringify(String(merged[field]))}`);
    else policy[field] = value;
  }
  const spent = policyAmount(merged.spentToday);
  if (spent == null || spent < 0n) fail(`spentToday must be a non-negative integer base-unit amount, got ${JSON.stringify(String(merged.spentToday))}`);
  else policy.spentToday = spent;

  for (const field of ["requireProviderQuorum", "requireNonce", "strictChallenge",
    "requireRecipientTrustline", "rejectClawback", "rejectFreeze"]) {
    if (typeof merged[field] !== "boolean") fail(`${field} must be a boolean, got ${JSON.stringify(merged[field])}`);
  }
  if (merged.allowedPayTo != null && !isValidAccountAddress(merged.allowedPayTo)) {
    fail(`allowedPayTo is not a valid Stellar account address, StrKey checksum failed: ${merged.allowedPayTo}`);
  }
  if (merged.allowedEndpoints != null) {
    if (!Array.isArray(merged.allowedEndpoints) || merged.allowedEndpoints.length === 0) {
      fail("allowedEndpoints must be a non-empty array of endpoint URLs or null");
    } else {
      const normalized = merged.allowedEndpoints.map((e) => normalizeEndpoint(e));
      if (normalized.some((e) => e == null)) fail("allowedEndpoints contains an unreadable or non-http endpoint URL");
      else policy.allowedEndpoints = [...new Set(normalized)];
    }
  }
  if (!Number.isInteger(merged.verdictTtlMs) || merged.verdictTtlMs < 1_000 || merged.verdictTtlMs > MAX_VERDICT_TTL_MS) {
    fail(`verdictTtlMs must be an integer between 1000 and ${MAX_VERDICT_TTL_MS}, got ${JSON.stringify(merged.verdictTtlMs)}`);
  }
  if (merged.expectedContext != null) {
    const ec = merged.expectedContext;
    if (typeof ec !== "object" || Array.isArray(ec)) {
      fail("expectedContext must be an object or null");
    } else {
      for (const key of Object.keys(ec)) {
        if (!EXPECTED_CONTEXT_KEYS.has(key)) fail(`unknown expectedContext key ${JSON.stringify(key)}`);
      }
      if (ec.asset !== undefined && !isValidContractAddress(ec.asset ?? "")) fail(`expectedContext.asset is not a valid contract address: ${ec.asset}`);
      if (ec.payTo !== undefined && !isValidAccountAddress(ec.payTo ?? "")) fail(`expectedContext.payTo is not a valid account address: ${ec.payTo}`);
      if (ec.amount !== undefined && (policyAmount(ec.amount) == null || policyAmount(ec.amount) <= 0n)) {
        fail(`expectedContext.amount must be a positive integer base-unit amount, got ${JSON.stringify(String(ec.amount))}`);
      }
      if (ec.endpoint !== undefined && normalizeEndpoint(ec.endpoint) == null) fail(`expectedContext.endpoint is not a valid http(s) URL: ${ec.endpoint}`);
      if (ec.expiresAt !== undefined && !Number.isFinite(Date.parse(ec.expiresAt))) fail(`expectedContext.expiresAt is not a readable date: ${ec.expiresAt}`);
      if (ec.nonce !== undefined && (typeof ec.nonce !== "string" || ec.nonce.length === 0)) fail("expectedContext.nonce must be a non-empty string");
      for (const field of ["network", "scheme"]) {
        if (ec[field] !== undefined && (typeof ec[field] !== "string" || ec[field].length === 0)) {
          fail(`expectedContext.${field} must be a non-empty string`);
        }
      }
    }
  }
  return { ok: reasons.length === 0, policy: reasons.length === 0 ? Object.freeze(policy) : null, reasons };
}

/** Normalize a resource descriptor for context binding. @param {unknown} value @returns {string|object|null} */
export function normalizeResource(value) {
  if (value == null) return null;
  if (typeof value === "string") return value.trim() || null;
  if (typeof value === "object") {
    const url = normalizeEndpoint(value.url ?? value.href ?? null);
    const description = value.description != null ? String(value.description) : null;
    const mimeType = value.mimeType != null ? String(value.mimeType) : null;
    if (!url && !description && !mimeType) return null;
    return { url, description, mimeType };
  }
  return String(value);
}

export function normalizeEndpoint(value) {
  if (value == null) return null;
  try {
    const url = new URL(String(value));
    if (!["http:", "https:"].includes(url.protocol)) return null;
    url.hash = "";
    return url.href;
  } catch {
    return null;
  }
}

export function challengeExpiry(req) {
  const raw = req.expiresAt ?? req.validBefore ?? req.extra?.expiresAt ?? null;
  if (raw != null) {
    const ms = typeof raw === "number" ? raw * (raw < 1e12 ? 1000 : 1) : Date.parse(raw);
    return { expiresAt: Number.isFinite(ms) ? new Date(ms).toISOString() : null, expiryMs: ms, raw };
  }
  if (req.maxTimeoutSeconds != null) {
    const window = Number(req.maxTimeoutSeconds);
    const issuedMs = req.issuedAt != null ? Date.parse(req.issuedAt) : null;
    const expiryMs = Number.isFinite(window) && Number.isFinite(issuedMs) ? issuedMs + window * 1000 : null;
    return {
      expiresAt: expiryMs ? new Date(expiryMs).toISOString() : null,
      expiryMs,
      expiryWindowSeconds: Number.isFinite(window) ? window : null,
      raw: null,
    };
  }
  return { expiresAt: null, expiryMs: null, raw: null };
}

// The exact payment a verdict authorizes. Changing amount, payee, endpoint,
// expiry, or nonce produces a different digest, so a verdict captured for
// one challenge cannot be presented as approval for another.
/**
 * The exact payment a verdict authorizes: network, scheme, asset, amount,
 * payTo, endpoint, resource, expiry, and nonce, plus a SHA-256 digest.
 * Changing any bound field produces a different digest.
 * @param {object} req Payment requirement / challenge fields.
 * @param {{endpoint?: string, resource?: string|object}} [options]
 * @returns {object} Context fields plus `digest`.
 */
export function paymentContext(req, options = {}) {
  const expiry = challengeExpiry(req);
  const endpointRaw = options.endpoint ?? req.endpoint ?? req.resourceUrl ?? req.resource?.url ?? null;
  const resourceRaw = options.resource ?? req.resource ?? endpointRaw;
  const context = {
    network: req.network ?? null,
    scheme: req.scheme ?? null,
    asset: req.asset ?? null,
    amount: req.amount != null ? String(req.amount) : null,
    payTo: req.payTo ?? null,
    endpoint: normalizeEndpoint(endpointRaw),
    resource: normalizeResource(resourceRaw),
    expiresAt: expiry.expiresAt,
    expiryWindowSeconds: expiry.expiryWindowSeconds ?? null,
    nonce: req.nonce ?? req.extra?.nonce ?? req.id ?? null,
  };
  return { ...context, digest: createHash("sha256").update(canonicalJson(context)).digest("hex") };
}

// One-time authorization store. A context digest or nonce that already
// produced an ALLOWED verdict is rejected on reuse until it expires.
/**
 * One-time authorization store. A context digest or nonce that already
 * produced an ALLOWED verdict is rejected on reuse until it expires.
 * In-process only; a multi-process signer needs shared storage.
 * @param {{ttlMs?: number}} [options]
 * @returns {{check: Function, record: Function, size: number}}
 */
export function createReplayGuard({ ttlMs = DEFAULT_REPLAY_TTL_MS } = {}) {
  if (!Number.isInteger(ttlMs) || ttlMs <= 0) {
    throw new FonsaraError(REASON_CODES.POLICY_INVALID, `replay guard ttlMs must be a positive integer, got ${ttlMs}`);
  }
  const seen = new Map();
  const prune = (now) => {
    for (const [key, until] of seen) if (until <= now) seen.delete(key);
  };
  return {
    check(context, now = Date.now()) {
      prune(now);
      if (seen.has(`ctx:${context.digest}`)) return reason(REASON_CODES.REPLAY_REJECTED, "payment context already authorized once, replay rejected");
      if (context.nonce != null && seen.has(`nonce:${context.nonce}`)) {
        return reason(REASON_CODES.REPLAY_REJECTED, "payment nonce already authorized once, replay rejected");
      }
      return null;
    },
    record(context, now = Date.now()) {
      const expiryMs = context.expiresAt ? Date.parse(context.expiresAt) : null;
      const until = Math.max(now + ttlMs, Number.isFinite(expiryMs) ? expiryMs : 0);
      seen.set(`ctx:${context.digest}`, until);
      if (context.nonce != null) seen.set(`nonce:${context.nonce}`, until);
    },
    get size() {
      prune(Date.now());
      return seen.size;
    },
  };
}

export function contextMismatchReasons(context, policy) {
  const reasons = [];
  const expected = policy.expectedContext;
  if (expected) {
    for (const field of ["network", "scheme", "asset", "amount", "payTo", "endpoint", "resource", "expiresAt", "nonce"]) {
      if (expected[field] === undefined) continue;
      const want = field === "endpoint" ? normalizeEndpoint(expected[field])
        : field === "resource" ? normalizeResource(expected[field])
        : field === "amount" ? String(expected[field])
        : expected[field];
      const got = context[field];
      const same = (got && typeof got === "object") || (want && typeof want === "object")
        ? canonicalJson(got) === canonicalJson(want) : got === want;
      if (!same) {
        reasons.push(reason(REASON_CODES.CONTEXT_MISMATCH, `payment context ${field} mismatch: expected ${JSON.stringify(want)}, challenge carries ${JSON.stringify(context[field])}`));
      }
    }
  }
  if (policy.allowedEndpoints?.length) {
    const allowed = policy.allowedEndpoints.map(normalizeEndpoint);
    if (!context.endpoint || !allowed.includes(context.endpoint)) {
      reasons.push(reason(REASON_CODES.ENDPOINT_NOT_ALLOWED, `endpoint ${context.endpoint ?? "missing"} is not in the policy endpoint allowlist`));
    }
  }
  if (policy.requireNonce && context.nonce == null) {
    reasons.push(reason(REASON_CODES.NONCE_MISSING, "nonce missing from challenge and policy requires one, failing closed"));
  }
  return reasons;
}

// ---------- strict amount and stateful daily limit ----------

// Amounts are integer base units as a canonical decimal string. Hex,
// whitespace, a leading plus, leading zeros, decimals points, and
// exponent forms are rejected, so the verifier and the signer can
// never disagree about what number was authorized.
export function parseStrictAmount(value) {
  if (typeof value === "bigint") return value;
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value)) return null;
  return BigInt(value);
}


// Stateful daily spend guard. One guard instance tracks every ALLOWED
// authorization it records and blocks once the UTC day limit is spent,
// rolling over at UTC midnight. A stateless spentToday snapshot in
// policy is only a caller supplied starting point, never the limit
// mechanism by itself in the bundled surfaces.
/**
 * @param {{dailyLimit?: bigint|string|number, spentToday?: bigint|string|number,
 *   now?: () => number}} [options]
 * @returns {object} Guard with check(amount) returning a coded reason or
 *   null, record(amount), spentToday, dailyLimit, remainingToday.
 * @throws {FonsaraError} On a negative or non-integer limit or spentToday.
 */
export function createDailyLimitGuard({ dailyLimit = DEFAULT_POLICY.dailyLimit, spentToday = 0n, now = () => Date.now() } = {}) {
  const limit = policyAmount(dailyLimit);
  if (limit == null || limit <= 0n) {
    throw new FonsaraError(REASON_CODES.POLICY_INVALID, `dailyLimit must be a positive integer base-unit amount, got ${String(dailyLimit)}`);
  }
  const initialSpent = policyAmount(spentToday);
  if (initialSpent == null || initialSpent < 0n) {
    throw new FonsaraError(REASON_CODES.POLICY_INVALID, `spentToday must be a non-negative integer base-unit amount, got ${String(spentToday)}`);
  }
  if (typeof now !== "function") {
    throw new FonsaraError(REASON_CODES.POLICY_INVALID, "daily limit guard now must be a function");
  }
  let day = new Date(now()).toISOString().slice(0, 10);
  let spent = initialSpent;
  const roll = () => {
    const today = new Date(now()).toISOString().slice(0, 10);
    if (today !== day) { day = today; spent = 0n; }
  };
  return {
    get dailyLimit() { return limit; },
    get spentToday() { roll(); return spent; },
    get remainingToday() { roll(); return limit - spent; },
    check(amount) {
      roll();
      if (spent + amount > limit) {
        return reason(
          REASON_CODES.DAILY_LIMIT_EXCEEDED,
          `amount ${amount} exceeds remaining daily limit ${limit - spent} (stateful daily guard, spent ${spent} of ${limit} today)`,
        );
      }
      return null;
    },
    record(amount) { roll(); spent += amount; return spent; },
  };
}
export const createSpendGuard = createDailyLimitGuard;

/**
 * Parse a Horizon decimal balance string into integer base units.
 * @param {string} value Decimal string such as "1.2500000".
 * @param {number} decimals Asset decimals, 0 to 18.
 * @returns {bigint|null} Null when unreadable or more precise than decimals.
 */
export function parseDecimalToBaseUnits(value, decimals) {
  if (typeof value !== "string" || !Number.isInteger(decimals) || decimals < 0 || decimals > 18) return null;
  const match = /^(0|[1-9][0-9]*)(?:\.([0-9]+))?$/.exec(value);
  if (!match) return null;
  const frac = match[2] ?? "";
  if (frac.length > decimals && /[1-9]/.test(frac.slice(decimals))) return null;
  const scaled = frac.slice(0, decimals).padEnd(decimals, "0");
  return BigInt(match[1]) * 10n ** BigInt(decimals) + (scaled ? BigInt(scaled) : 0n);
}
