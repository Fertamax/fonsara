// Fonsara spend governance and idempotency.
//
// This module closes three gaps a stateless verdict cannot close on its own:
//
// 1. Idempotency anti double-charge. A payment context digest plus nonce
//    plus resource can be claimed exactly once. A second claim is rejected
//    whether it arrives at the same endpoint or a different one, because
//    the nonce index is independent of endpoint and resource. The first
//    settlement hash is returned to the rejected replay, and no second
//    settlement is ever recorded for the same claim.
//
// 2. Stateful spend governance. Daily limits apply per asset plus payee
//    plus resource combination, and globally per asset. Authorizing a
//    payment only reserves against the limit; spend is committed only
//    when recordSettlement is called with a settlement hash, so a payment
//    that never settles never consumes the daily budget permanently, and
//    a payment that does settle cannot be spent twice against the limit.
//
// 3. Append-only audit log with a hash chain. Every reserve, commit,
//    release, claim, and rejection is chained to the previous entry, so
//    editing any past entry breaks verification of the whole log.
//
// Scope honesty: this is local, in-process state. It proves the policy
// logic deterministically and can be persisted through snapshot export,
// but it is not an onchain control and it does not move funds. Settlement
// hashes recorded here are whatever the caller proved elsewhere (for
// Fonsara, the x402 testnet settlement flow); this module never signs.

import { createHash } from "node:crypto";
import { canonicalJson } from "./util.mjs";
import { parseStrictAmount } from "./policy.mjs";

export const GOVERNANCE_VERSION = "2026-12-24.1";
const GENESIS_HASH = "0".repeat(64);

function sha256Hex(text) {
  return createHash("sha256").update(text).digest("hex");
}

// Resource identity for limits and idempotency. A resource object from
// paymentContext carries a normalized url; a plain string is used as-is.
export function resourceKeyOf(context) {
  const resource = context?.resource ?? null;
  if (resource && typeof resource === "object") {
    return resource.url ?? canonicalJson(resource);
  }
  if (typeof resource === "string" && resource.trim()) return resource.trim();
  if (typeof context?.endpoint === "string" && context.endpoint.trim()) {
    return context.endpoint.trim();
  }
  return null;
}

// The idempotency key binds the exact authorized payment: context digest
// (network, scheme, asset, amount, payTo, resource, endpoint, expiry,
// nonce), the nonce again on its own, and the resource. The store also
// indexes the bare nonce, which is what catches a replay that changes
// endpoint or resource while reusing the nonce.
export function idempotencyKeyFor(context) {
  return sha256Hex(
    canonicalJson({
      digest: context?.digest ?? null,
      nonce: context?.nonce ?? null,
      resource: resourceKeyOf(context),
    }),
  );
}

function dayKeyOf(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}

function amountOf(context) {
  return parseStrictAmount(context?.amount);
}

function contextProblems(context, { requireNonce = true } = {}) {
  const problems = [];
  if (!context || typeof context !== "object") return ["payment context missing"];
  if (!context.asset) problems.push("asset missing from payment context, failing closed");
  if (!context.payTo) problems.push("payTo missing from payment context, failing closed");
  if (!resourceKeyOf(context)) {
    problems.push("resource/endpoint missing from payment context, failing closed");
  }
  if (requireNonce && (context.nonce == null || context.nonce === "")) {
    problems.push(
      "nonce missing from payment context, idempotency cannot bind this payment, failing closed",
    );
  }
  const amount = amountOf(context);
  if (amount == null) {
    problems.push(`amount is not a canonical integer base-unit string: ${JSON.stringify(context.amount)}`);
  } else if (amount <= 0n) {
    problems.push(`amount must be positive, got ${context.amount}`);
  }
  return problems;
}

// Append-only hash-chained audit log shared by governance and idempotency.
export class AuditLog {
  constructor({ now = () => Date.now() } = {}) {
    this.now = now;
    this.entries = [];
  }

  append(type, data) {
    const prevHash = this.entries.length ? this.entries[this.entries.length - 1].hash : GENESIS_HASH;
    const entry = {
      seq: this.entries.length + 1,
      at: new Date(this.now()).toISOString(),
      type,
      data,
      prevHash,
    };
    entry.hash = sha256Hex(canonicalJson(entry));
    this.entries.push(entry);
    return entry;
  }

  get head() {
    return this.entries.length ? this.entries[this.entries.length - 1].hash : GENESIS_HASH;
  }

  verify(entries = this.entries) {
    return AuditLog.verifyChain(entries);
  }

  static verifyChain(entries) {
    let prevHash = GENESIS_HASH;
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (entry.seq !== i + 1) return { ok: false, atSeq: entry.seq ?? i + 1, reason: "sequence gap" };
      if (entry.prevHash !== prevHash) {
        return { ok: false, atSeq: entry.seq, reason: "prevHash does not match previous entry hash" };
      }
      const { hash, ...unsigned } = entry;
      if (sha256Hex(canonicalJson(unsigned)) !== hash) {
        return { ok: false, atSeq: entry.seq, reason: "entry hash mismatch, entry was modified" };
      }
      prevHash = hash;
    }
    return { ok: true, entries: entries.length, head: prevHash };
  }
}

// Stateful daily spend governance.
//
// Limits are integer base units (BigInt or canonical string), enforced
// per UTC day in two scopes at once:
//   - per combination: asset + payTo + resource
//   - global per asset: every payee and resource for that asset
// A reservation counts against both scopes until it is committed (spend
// recorded, still counts) or released (no longer counts). Committed
// spend is recorded only through commit(), which the combined gate calls
// only after a settlement hash exists.
export class SpendGovernance {
  constructor({
    dailyLimitPerCombination,
    dailyLimitPerAsset = null,
    now = () => Date.now(),
    auditLog = null,
  } = {}) {
    const perCombination = parseStrictAmount(dailyLimitPerCombination);
    if (perCombination == null || perCombination <= 0n) {
      throw new Error("dailyLimitPerCombination must be a positive integer base-unit amount");
    }
    const perAsset = dailyLimitPerAsset == null ? null : parseStrictAmount(dailyLimitPerAsset);
    if (dailyLimitPerAsset != null && (perAsset == null || perAsset <= 0n)) {
      throw new Error("dailyLimitPerAsset must be a positive integer base-unit amount");
    }
    this.dailyLimitPerCombination = perCombination;
    this.dailyLimitPerAsset = perAsset;
    this.now = now;
    this.audit = auditLog ?? new AuditLog({ now });
    // bucketKey -> { day, asset, payTo, resource, committed, reserved }
    this.combinationBuckets = new Map();
    // `${day}|${asset}` -> { day, asset, committed, reserved }
    this.assetBuckets = new Map();
    // reservationId -> reservation record
    this.reservations = new Map();
    this.reservationSeq = 0;
  }

  combinationKey(day, asset, payTo, resource) {
    return `${day}|${asset}|${payTo}|${resource}`;
  }

  bucketFor(context, day = dayKeyOf(this.now())) {
    const resource = resourceKeyOf(context);
    const key = this.combinationKey(day, context.asset, context.payTo, resource);
    if (!this.combinationBuckets.has(key)) {
      this.combinationBuckets.set(key, {
        day, asset: context.asset, payTo: context.payTo, resource,
        committed: 0n, reserved: 0n,
      });
    }
    return this.combinationBuckets.get(key);
  }

  assetBucketFor(asset, day = dayKeyOf(this.now())) {
    const key = `${day}|${asset}`;
    if (!this.assetBuckets.has(key)) {
      this.assetBuckets.set(key, { day, asset, committed: 0n, reserved: 0n });
    }
    return this.assetBuckets.get(key);
  }

  // Read-only view of one combination for today (or a given day).
  spentFor({ asset, payTo, resource, day = dayKeyOf(this.now()) }) {
    const bucket = this.combinationBuckets.get(
      this.combinationKey(day, asset, payTo, resource),
    ) ?? { committed: 0n, reserved: 0n };
    const assetBucket = this.assetBuckets.get(`${day}|${asset}`) ?? { committed: 0n, reserved: 0n };
    return {
      day,
      asset,
      payTo,
      resource,
      committed: String(bucket.committed),
      reserved: String(bucket.reserved),
      dailyLimitPerCombination: String(this.dailyLimitPerCombination),
      remainingPerCombination: String(
        this.dailyLimitPerCombination - bucket.committed - bucket.reserved,
      ),
      assetCommitted: String(assetBucket.committed),
      assetReserved: String(assetBucket.reserved),
      dailyLimitPerAsset: this.dailyLimitPerAsset == null ? null : String(this.dailyLimitPerAsset),
      remainingPerAsset: this.dailyLimitPerAsset == null
        ? null
        : String(this.dailyLimitPerAsset - assetBucket.committed - assetBucket.reserved),
    };
  }

  // Reserve against both scopes. Returns { ok: true, reservationId } or
  // { ok: false, reasons } without mutating spend on rejection.
  reserve(context) {
    const problems = contextProblems(context, { requireNonce: false });
    if (problems.length) {
      this.audit.append("governance-rejected", { reasons: problems, digest: context?.digest ?? null });
      return { ok: false, reasons: problems };
    }
    const amount = amountOf(context);
    const day = dayKeyOf(this.now());
    const bucket = this.bucketFor(context, day);
    const assetBucket = this.assetBucketFor(context.asset, day);
    const reasons = [];
    if (bucket.committed + bucket.reserved + amount > this.dailyLimitPerCombination) {
      reasons.push(
        `amount ${amount} exceeds remaining daily limit ${this.dailyLimitPerCombination - bucket.committed - bucket.reserved} ` +
          `for asset ${context.asset} payee ${context.payTo} resource ${bucket.resource} ` +
          `(committed ${bucket.committed}, reserved ${bucket.reserved}, limit ${this.dailyLimitPerCombination}, day ${day})`,
      );
    }
    if (
      this.dailyLimitPerAsset != null &&
      assetBucket.committed + assetBucket.reserved + amount > this.dailyLimitPerAsset
    ) {
      reasons.push(
        `amount ${amount} exceeds remaining global daily limit ${this.dailyLimitPerAsset - assetBucket.committed - assetBucket.reserved} ` +
          `for asset ${context.asset} (committed ${assetBucket.committed}, reserved ${assetBucket.reserved}, ` +
          `limit ${this.dailyLimitPerAsset}, day ${day})`,
      );
    }
    if (reasons.length) {
      this.audit.append("governance-rejected", {
        reasons,
        asset: context.asset,
        payTo: context.payTo,
        resource: bucket.resource,
        amount: String(amount),
        digest: context.digest ?? null,
        nonce: context.nonce ?? null,
      });
      return { ok: false, reasons };
    }
    this.reservationSeq += 1;
    const reservationId = `res-${this.reservationSeq}`;
    bucket.reserved += amount;
    assetBucket.reserved += amount;
    const reservation = {
      reservationId,
      day,
      asset: context.asset,
      payTo: context.payTo,
      resource: bucket.resource,
      amount,
      digest: context.digest ?? null,
      nonce: context.nonce ?? null,
      status: "reserved",
      settlementHash: null,
    };
    this.reservations.set(reservationId, reservation);
    this.audit.append("spend-reserved", {
      reservationId,
      asset: reservation.asset,
      payTo: reservation.payTo,
      resource: reservation.resource,
      amount: String(amount),
      digest: reservation.digest,
      nonce: reservation.nonce,
      day,
    });
    return { ok: true, reservationId, day, amount: String(amount) };
  }

  // Commit a reservation as real spend. Called only with a settlement
  // hash, so budget is consumed by proven settlement, not by intent.
  // Committing twice with the same hash is a no-op that returns the
  // original record; a different hash for the same reservation is
  // rejected, which is the second line of defence against double-charge.
  commit(reservationId, settlementHash) {
    const reservation = this.reservations.get(reservationId);
    if (!reservation) return { ok: false, reasons: [`unknown reservation ${reservationId}`] };
    if (!settlementHash || typeof settlementHash !== "string") {
      return { ok: false, reasons: ["settlement hash missing, spend is not committed without proof"] };
    }
    if (reservation.status === "committed") {
      if (reservation.settlementHash === settlementHash) {
        return { ok: true, alreadyCommitted: true, reservationId, settlementHash };
      }
      return {
        ok: false,
        reasons: [
          `reservation ${reservationId} already committed with settlement ${reservation.settlementHash}, ` +
            `refusing second settlement ${settlementHash}`,
        ],
        settlementHash: reservation.settlementHash,
      };
    }
    if (reservation.status !== "reserved") {
      return { ok: false, reasons: [`reservation ${reservationId} is ${reservation.status}, cannot commit`] };
    }
    const bucket = this.bucketFor(reservation, reservation.day);
    const assetBucket = this.assetBucketFor(reservation.asset, reservation.day);
    bucket.reserved -= reservation.amount;
    bucket.committed += reservation.amount;
    assetBucket.reserved -= reservation.amount;
    assetBucket.committed += reservation.amount;
    reservation.status = "committed";
    reservation.settlementHash = settlementHash;
    this.audit.append("spend-committed", {
      reservationId,
      asset: reservation.asset,
      payTo: reservation.payTo,
      resource: reservation.resource,
      amount: String(reservation.amount),
      settlementHash,
      day: reservation.day,
    });
    return { ok: true, alreadyCommitted: false, reservationId, settlementHash };
  }

  // Release a reservation that will not settle (for example the signer
  // aborted before any signature). Frees the reserved budget. A committed
  // reservation can never be released.
  release(reservationId, reason = "released by caller") {
    const reservation = this.reservations.get(reservationId);
    if (!reservation) return { ok: false, reasons: [`unknown reservation ${reservationId}`] };
    if (reservation.status === "committed") {
      return { ok: false, reasons: [`reservation ${reservationId} already committed, cannot release`] };
    }
    if (reservation.status === "released") return { ok: true, alreadyReleased: true, reservationId };
    const bucket = this.bucketFor(reservation, reservation.day);
    const assetBucket = this.assetBucketFor(reservation.asset, reservation.day);
    bucket.reserved -= reservation.amount;
    assetBucket.reserved -= reservation.amount;
    reservation.status = "released";
    this.audit.append("spend-released", {
      reservationId,
      asset: reservation.asset,
      payTo: reservation.payTo,
      resource: reservation.resource,
      amount: String(reservation.amount),
      reason,
      day: reservation.day,
    });
    return { ok: true, alreadyReleased: false, reservationId };
  }

  snapshot() {
    return {
      version: GOVERNANCE_VERSION,
      exportedAt: new Date(this.now()).toISOString(),
      dailyLimitPerCombination: String(this.dailyLimitPerCombination),
      dailyLimitPerAsset: this.dailyLimitPerAsset == null ? null : String(this.dailyLimitPerAsset),
      combinations: [...this.combinationBuckets.values()].map((b) => ({
        day: b.day, asset: b.asset, payTo: b.payTo, resource: b.resource,
        committed: String(b.committed), reserved: String(b.reserved),
      })),
      assets: [...this.assetBuckets.values()].map((b) => ({
        day: b.day, asset: b.asset,
        committed: String(b.committed), reserved: String(b.reserved),
      })),
      reservations: [...this.reservations.values()].map((r) => ({
        reservationId: r.reservationId, day: r.day, asset: r.asset, payTo: r.payTo,
        resource: r.resource, amount: String(r.amount), digest: r.digest, nonce: r.nonce,
        status: r.status, settlementHash: r.settlementHash,
      })),
      audit: { entries: this.audit.entries.length, head: this.audit.head },
    };
  }
}

// One-time claim store. The first claim for a key (or for a nonce, on any
// endpoint) wins; every later claim is rejected and told the status and
// settlement hash of the first. Statuses: pending (claimed, not settled
// yet), settled (settlement hash recorded), rejected (claimed then
// explicitly rejected; the nonce stays burned, fail closed, because a
// caller that cannot prove no settlement happened must not retry the
// same nonce and risk a double charge).
export class IdempotencyStore {
  constructor({ now = () => Date.now(), auditLog = null } = {}) {
    this.now = now;
    this.audit = auditLog ?? new AuditLog({ now });
    this.byKey = new Map();
    this.byNonce = new Map();
    this.byDigest = new Map();
  }

  // Look without claiming. Returns the existing record that would block
  // this context, or null.
  peek(context) {
    const key = idempotencyKeyFor(context);
    if (this.byKey.has(key)) return { record: this.byKey.get(key), matchedBy: "key" };
    if (context?.nonce != null && this.byNonce.has(String(context.nonce))) {
      return { record: this.byNonce.get(String(context.nonce)), matchedBy: "nonce" };
    }
    if (context?.digest && this.byDigest.has(context.digest)) {
      return { record: this.byDigest.get(context.digest), matchedBy: "digest" };
    }
    return null;
  }

  // Claim a payment context exactly once. Accepts a context object (the
  // normal path) or a bare key string for callers that derived the key
  // themselves; a bare key has no nonce index, so cross-endpoint replay
  // protection requires the context form.
  claim(input) {
    const isContext = input && typeof input === "object";
    const key = isContext ? idempotencyKeyFor(input) : String(input);
    const existing = isContext
      ? this.peek(input)
      : this.byKey.has(key)
        ? { record: this.byKey.get(key), matchedBy: "key" }
        : null;
    if (existing) {
      const { record, matchedBy } = existing;
      const reasons = [
        `idempotency replay rejected: this payment was already claimed (matched by ${matchedBy}, ` +
          `status ${record.status}` +
          (record.settlementHash ? `, first settlement ${record.settlementHash}` : "") +
          `), no second charge is authorized`,
      ];
      this.audit.append("idempotency-rejected", {
        key,
        matchedBy,
        firstKey: record.key,
        status: record.status,
        settlementHash: record.settlementHash,
        nonce: isContext ? input.nonce ?? null : null,
        resource: isContext ? resourceKeyOf(input) : null,
        endpoint: isContext ? input.endpoint ?? null : null,
      });
      return {
        ok: false,
        key,
        matchedBy,
        status: record.status,
        settlementHash: record.settlementHash,
        firstKey: record.key,
        reasons,
      };
    }
    const record = {
      key,
      status: "pending",
      settlementHash: null,
      digest: isContext ? input.digest ?? null : null,
      nonce: isContext ? input.nonce ?? null : null,
      resource: isContext ? resourceKeyOf(input) : null,
      endpoint: isContext ? input.endpoint ?? null : null,
      asset: isContext ? input.asset ?? null : null,
      payTo: isContext ? input.payTo ?? null : null,
      amount: isContext && input.amount != null ? String(input.amount) : null,
      claimedAt: new Date(this.now()).toISOString(),
      settledAt: null,
      rejectionReason: null,
    };
    this.byKey.set(key, record);
    if (record.nonce != null) this.byNonce.set(String(record.nonce), record);
    if (record.digest) this.byDigest.set(record.digest, record);
    this.audit.append("idempotency-claimed", {
      key, nonce: record.nonce, resource: record.resource,
      asset: record.asset, payTo: record.payTo, amount: record.amount,
    });
    return { ok: true, key, status: "pending" };
  }

  markSettled(key, settlementHash) {
    const record = this.byKey.get(key);
    if (!record) return { ok: false, reasons: [`unknown idempotency key ${key}`] };
    if (!settlementHash || typeof settlementHash !== "string") {
      return { ok: false, reasons: ["settlement hash missing, claim stays pending"] };
    }
    if (record.status === "settled") {
      if (record.settlementHash === settlementHash) {
        return { ok: true, alreadySettled: true, key, settlementHash };
      }
      return {
        ok: false,
        reasons: [
          `claim already settled with ${record.settlementHash}, refusing second settlement ${settlementHash}`,
        ],
        settlementHash: record.settlementHash,
      };
    }
    if (record.status === "rejected") {
      return { ok: false, reasons: ["claim was rejected, it cannot settle afterwards"] };
    }
    record.status = "settled";
    record.settlementHash = settlementHash;
    record.settledAt = new Date(this.now()).toISOString();
    this.audit.append("idempotency-settled", { key, settlementHash, nonce: record.nonce });
    return { ok: true, alreadySettled: false, key, settlementHash };
  }

  markRejected(key, reason = "rejected by caller") {
    const record = this.byKey.get(key);
    if (!record) return { ok: false, reasons: [`unknown idempotency key ${key}`] };
    if (record.status === "settled") {
      return { ok: false, reasons: ["claim already settled, it cannot be rejected afterwards"] };
    }
    if (record.status === "rejected") return { ok: true, alreadyRejected: true, key };
    record.status = "rejected";
    record.rejectionReason = reason;
    this.audit.append("idempotency-marked-rejected", { key, reason, nonce: record.nonce });
    return { ok: true, alreadyRejected: false, key };
  }

  get(key) {
    const record = this.byKey.get(key);
    return record ? { ...record } : null;
  }

  snapshot() {
    return {
      version: GOVERNANCE_VERSION,
      exportedAt: new Date(this.now()).toISOString(),
      claims: [...this.byKey.values()].map((r) => ({ ...r })),
      audit: { entries: this.audit.entries.length, head: this.audit.head },
    };
  }
}

// Combined gate used before any signature exists.
//
// authorizePayment(context) order matters and is atomic in-process:
//   1. validate the context (nonce required, fail closed),
//   2. peek idempotency, a replay is rejected before anything is reserved,
//   3. reserve governance budget, a limit rejection does not burn the
//      nonce, so the same payment may be retried after the daily reset,
//   4. claim idempotency as pending.
// Only then may the caller sign and settle. recordSettlement(key, hash)
// commits the spend and settles the claim together; calling it again
// with the same hash is a no-op, with a different hash it is rejected.
export class PaymentGate {
  constructor({ governance, idempotency = null, indexer = null, requireNonce = true } = {}) {
    if (!governance) throw new Error("PaymentGate requires a SpendGovernance instance");
    this.governance = governance;
    // Share one audit chain across governance and idempotency by default.
    this.idempotency = idempotency ?? new IdempotencyStore({
      now: governance.now,
      auditLog: governance.audit,
    });
    this.indexer = indexer;
    this.requireNonce = requireNonce;
    this.pendingByKey = new Map(); // key -> { reservationId, context }
  }

  emit(event) {
    if (this.indexer) this.indexer.record(event);
  }

  authorizePayment(context) {
    const problems = contextProblems(context, { requireNonce: this.requireNonce });
    if (problems.length) {
      this.governance.audit.append("authorization-rejected", {
        reasons: problems, digest: context?.digest ?? null,
      });
      this.emit({
        type: "verdict", verdict: "BLOCKED", reasons: problems,
        asset: context?.asset ?? null, payTo: context?.payTo ?? null,
        resource: resourceKeyOf(context), amount: context?.amount ?? null,
        nonce: context?.nonce ?? null, digest: context?.digest ?? null,
      });
      return { ok: false, stage: "context", reasons: problems };
    }

    const replay = this.idempotency.peek(context);
    if (replay) {
      // claim() performs the rejection bookkeeping and audit entry.
      const rejected = this.idempotency.claim(context);
      this.emit({
        type: "idempotency-rejection", reasons: rejected.reasons,
        asset: context.asset, payTo: context.payTo, resource: resourceKeyOf(context),
        endpoint: context.endpoint ?? null, amount: String(context.amount),
        nonce: context.nonce, digest: context.digest ?? null,
        key: rejected.key, firstKey: rejected.firstKey,
        status: rejected.status, settlementHash: rejected.settlementHash,
        matchedBy: rejected.matchedBy,
      });
      return { ok: false, stage: "idempotency", ...rejected };
    }

    const reservation = this.governance.reserve(context);
    if (!reservation.ok) {
      this.emit({
        type: "governance-rejection", reasons: reservation.reasons,
        asset: context.asset, payTo: context.payTo, resource: resourceKeyOf(context),
        endpoint: context.endpoint ?? null, amount: String(context.amount),
        nonce: context.nonce, digest: context.digest ?? null,
      });
      return { ok: false, stage: "governance", reasons: reservation.reasons };
    }

    const claim = this.idempotency.claim(context);
    if (!claim.ok) {
      // Cannot happen after a clean peek in one process, but never leave
      // a dangling reservation if it somehow does.
      this.governance.release(reservation.reservationId, "idempotency claim failed after reserve");
      return { ok: false, stage: "idempotency", ...claim };
    }

    this.pendingByKey.set(claim.key, { reservationId: reservation.reservationId, context });
    this.governance.audit.append("payment-authorized", {
      key: claim.key,
      reservationId: reservation.reservationId,
      asset: context.asset,
      payTo: context.payTo,
      resource: resourceKeyOf(context),
      amount: String(context.amount),
      nonce: context.nonce,
    });
    this.emit({
      type: "verdict", verdict: "ALLOWED", reasons: [],
      asset: context.asset, payTo: context.payTo, resource: resourceKeyOf(context),
      endpoint: context.endpoint ?? null, amount: String(context.amount),
      nonce: context.nonce, digest: context.digest ?? null, key: claim.key,
    });
    return {
      ok: true,
      key: claim.key,
      reservationId: reservation.reservationId,
      status: "pending",
    };
  }

  recordSettlement(key, settlementHash) {
    const pending = this.pendingByKey.get(key);
    const claim = this.idempotency.get(key);
    if (!claim) return { ok: false, reasons: [`unknown idempotency key ${key}`] };
    if (claim.status === "settled") {
      // Idempotent re-record: same hash is a no-op, different is refused.
      return this.idempotency.markSettled(key, settlementHash);
    }
    if (!pending) {
      return { ok: false, reasons: [`no pending authorization for key ${key}, status ${claim.status}`] };
    }
    const committed = this.governance.commit(pending.reservationId, settlementHash);
    if (!committed.ok) return committed;
    const settled = this.idempotency.markSettled(key, settlementHash);
    if (!settled.ok) return settled;
    this.pendingByKey.delete(key);
    this.emit({
      type: "settlement", status: "settled",
      asset: claim.asset, payTo: claim.payTo, resource: claim.resource,
      endpoint: claim.endpoint, amount: claim.amount,
      nonce: claim.nonce, digest: claim.digest, key, settlementHash,
    });
    return { ok: true, key, settlementHash, alreadySettled: false };
  }

  // The payment will not settle (signer aborted, facilitator refused
  // before settlement). Budget is released; the nonce stays burned.
  rejectPayment(key, reason = "payment did not settle") {
    const pending = this.pendingByKey.get(key);
    const claim = this.idempotency.get(key);
    if (!claim) return { ok: false, reasons: [`unknown idempotency key ${key}`] };
    if (claim.status === "settled") {
      return { ok: false, reasons: ["payment already settled, it cannot be rejected afterwards"] };
    }
    if (pending) {
      this.governance.release(pending.reservationId, reason);
      this.pendingByKey.delete(key);
    }
    return this.idempotency.markRejected(key, reason);
  }

  snapshot() {
    return {
      version: GOVERNANCE_VERSION,
      exportedAt: new Date(this.governance.now()).toISOString(),
      governance: this.governance.snapshot(),
      idempotency: this.idempotency.snapshot(),
      audit: {
        entries: this.governance.audit.entries.length,
        head: this.governance.audit.head,
        verify: this.governance.audit.verify(),
      },
    };
  }
}

export function createPaymentGate(options) {
  return new PaymentGate(options);
}
