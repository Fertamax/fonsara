// Fonsara registry governance mirror, staging 25 Dec 2026.
//
// Local, deterministic mirror of the guard registry rules: attestor,
// credential, and origin records with rotate, revoke, expiry, and an
// append-only hash chained audit log. It exists so governance
// decisions can be rehearsed and audited offline with the same
// semantics the Soroban guard enforces on testnet: rotation bumps the
// version and kills the old key immediately, credential revoke is
// terminal for that id, expiry closes the record at expiresAt, and
// every change is chained so editing history breaks verification.
//
// Honesty: this mirror is not the onchain registry and proves nothing
// about chain state. The recorded testnet hashes are the evidence for
// onchain behavior. Zero external payer, zero moat.

import { createHash } from "node:crypto";
import { canonicalJson } from "./util.mjs";

export const REGISTRY_GOVERNANCE_VERSION = "2026-12-25.1";
const GENESIS = "0".repeat(64);

function digestOf(value) {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

export class RegistryGovernance {
  constructor() {
    this.attestors = new Map();
    this.credentials = new Map();
    this.origins = new Map();
    this.audit = [];
  }

  #record(action, detail, now) {
    const prevHash = this.audit.length ? this.audit[this.audit.length - 1].hash : GENESIS;
    const entry = { index: this.audit.length, action, detail, at: now, prevHash };
    entry.hash = digestOf(entry);
    this.audit.push(entry);
    return entry;
  }

  #activeAttestorCount() {
    return [...this.attestors.values()].filter((r) => r.active).length;
  }

  addAttestor(key, { expiresAt = 0, now } = {}) {
    if (!key) throw new Error("attestor key required");
    if (expiresAt !== 0 && expiresAt <= now) throw new Error("InvalidConfig: attestor expiry in the past");
    const existing = this.attestors.get(key);
    if (existing?.active) throw new Error("AttestorAlreadyRegistered");
    const record = {
      key,
      active: true,
      version: existing ? existing.version + 1 : 1,
      addedAt: existing?.addedAt ?? now,
      updatedAt: now,
      expiresAt,
    };
    this.attestors.set(key, record);
    this.#record("attestor_added", { key, version: record.version, expiresAt }, now);
    return { ...record };
  }

  removeAttestor(key, { now } = {}) {
    const record = this.attestors.get(key);
    if (!record) throw new Error("UnknownAttestor");
    if (!record.active) throw new Error("AttestorInactive");
    if (this.#activeAttestorCount() <= 1) throw new Error("LastAttestor");
    record.active = false;
    record.updatedAt = now;
    this.#record("attestor_removed", { key, version: record.version }, now);
    return { ...record };
  }

  // Atomic rotate: old key inactive immediately, new key carries the
  // next version. Attestations bound to the old key or old version
  // stop being recognized from this moment.
  rotateAttestor(oldKey, newKey, { expiresAt = 0, now } = {}) {
    if (oldKey === newKey || !newKey) throw new Error("InvalidConfig: rotate target");
    if (expiresAt !== 0 && expiresAt <= now) throw new Error("InvalidConfig: attestor expiry in the past");
    const old = this.attestors.get(oldKey);
    if (!old) throw new Error("UnknownAttestor");
    if (!old.active) throw new Error("AttestorInactive");
    if (this.attestors.get(newKey)?.active) throw new Error("AttestorAlreadyRegistered");
    old.active = false;
    old.updatedAt = now;
    const record = {
      key: newKey,
      active: true,
      version: old.version + 1,
      addedAt: now,
      updatedAt: now,
      expiresAt,
    };
    this.attestors.set(newKey, record);
    this.#record("attestor_rotated", { oldKey, newKey, oldVersion: old.version, newVersion: record.version, expiresAt }, now);
    return { ...record };
  }

  attestorStatusAt(key, now, expectedVersion = null) {
    const record = this.attestors.get(key);
    if (!record) return { recognized: false, reason: "UnknownAttestor" };
    if (!record.active) return { recognized: false, reason: "AttestorInactive", version: record.version };
    if (record.expiresAt !== 0 && now >= record.expiresAt) {
      return { recognized: false, reason: "AttestorExpired", version: record.version };
    }
    if (expectedVersion !== null && expectedVersion !== record.version) {
      return { recognized: false, reason: "AttestorVersionMismatch", version: record.version };
    }
    return { recognized: true, reason: "active", version: record.version };
  }

  registerCredential(id, { subject, issuerHash, scopeHash, expiresAt, now } = {}) {
    if (!id || !subject) throw new Error("InvalidConfig: credential id and subject required");
    if (!(expiresAt > now)) throw new Error("InvalidConfig: credentials always expire in the future");
    if (this.credentials.has(id)) throw new Error("CredentialAlreadyRegistered");
    const record = {
      id, subject, issuerHash, scopeHash,
      status: 0, version: 1, issuedAt: now, expiresAt, updatedAt: now,
    };
    this.credentials.set(id, record);
    this.#record("credential_registered", { id, subject, version: 1, expiresAt }, now);
    return { ...record };
  }

  // Status 0 active, 1 suspended, 2 revoked. Every change bumps the
  // version. Revoked is terminal for this credential id.
  setCredentialStatus(id, status, { now } = {}) {
    if (![0, 1, 2].includes(status)) throw new Error("InvalidConfig: credential status");
    const record = this.credentials.get(id);
    if (!record) throw new Error("CredentialUnknown");
    if (record.status === 2 && status !== 2) throw new Error("CredentialRevoked: terminal");
    record.status = status;
    record.version += 1;
    record.updatedAt = now;
    this.#record("credential_status_changed", { id, status, version: record.version }, now);
    return { ...record };
  }

  credentialStatusAt(id, now, { subject = null, expectedVersion = null } = {}) {
    const record = this.credentials.get(id);
    if (!record) return { valid: false, reason: "CredentialUnknown" };
    if (subject !== null && record.subject !== subject) {
      return { valid: false, reason: "CredentialSubjectMismatch", version: record.version };
    }
    if (expectedVersion !== null && expectedVersion !== record.version) {
      return { valid: false, reason: "CredentialVersionMismatch", version: record.version };
    }
    if (record.status === 2) return { valid: false, reason: "CredentialRevoked", version: record.version };
    if (record.status === 1) return { valid: false, reason: "CredentialSuspended", version: record.version };
    if (now >= record.expiresAt) return { valid: false, reason: "CredentialExpired", version: record.version };
    return { valid: true, reason: "active", version: record.version };
  }

  registerOrigin(id, { chainId, bridgeHash, originAssetHash, expiresAt = 0, now } = {}) {
    if (!id || !bridgeHash || !originAssetHash) throw new Error("InvalidConfig: origin fields required");
    if (expiresAt !== 0 && expiresAt <= now) throw new Error("InvalidConfig: origin expiry in the past");
    if (this.origins.has(id)) throw new Error("OriginAlreadyRegistered");
    const record = {
      id, chainId, bridgeHash, originAssetHash,
      active: true, version: 1, expiresAt, updatedAt: now,
    };
    this.origins.set(id, record);
    this.#record("origin_registered", { id, chainId, version: 1, expiresAt }, now);
    return { ...record };
  }

  setOriginActive(id, active, { now } = {}) {
    const record = this.origins.get(id);
    if (!record) throw new Error("OriginUnknown");
    record.active = active === true;
    record.version += 1;
    record.updatedAt = now;
    this.#record("origin_active_changed", { id, active: record.active, version: record.version }, now);
    return { ...record };
  }

  originStatusAt(id, now) {
    const record = this.origins.get(id);
    if (!record) return { valid: false, reason: "OriginUnknown" };
    if (!record.active) return { valid: false, reason: "OriginInactive", version: record.version };
    if (record.expiresAt !== 0 && now >= record.expiresAt) {
      return { valid: false, reason: "OriginExpired", version: record.version };
    }
    return { valid: true, reason: "active", version: record.version };
  }

  // Expiry sweep: every record that is expired at now, named, so a
  // renewal decision is made before borrowing depends on it.
  expiryReport(now, withinSecs = 0) {
    const horizon = now + withinSecs;
    const expiring = [];
    for (const r of this.attestors.values()) {
      if (r.active && r.expiresAt !== 0 && r.expiresAt <= horizon) {
        expiring.push({ kind: "attestor", id: r.key, expiresAt: r.expiresAt, expired: now >= r.expiresAt });
      }
    }
    for (const r of this.credentials.values()) {
      if (r.status !== 2 && r.expiresAt <= horizon) {
        expiring.push({ kind: "credential", id: r.id, expiresAt: r.expiresAt, expired: now >= r.expiresAt });
      }
    }
    for (const r of this.origins.values()) {
      if (r.active && r.expiresAt !== 0 && r.expiresAt <= horizon) {
        expiring.push({ kind: "origin", id: r.id, expiresAt: r.expiresAt, expired: now >= r.expiresAt });
      }
    }
    return expiring.sort((a, b) => a.expiresAt - b.expiresAt);
  }

  verifyAuditChain() {
    let prevHash = GENESIS;
    for (const entry of this.audit) {
      if (entry.prevHash !== prevHash) return { valid: false, atIndex: entry.index, reason: "prev_hash_mismatch" };
      const { hash, ...body } = entry;
      if (digestOf(body) !== hash) return { valid: false, atIndex: entry.index, reason: "hash_mismatch" };
      prevHash = hash;
    }
    return { valid: true, entries: this.audit.length, headHash: prevHash };
  }

  snapshot() {
    return {
      version: REGISTRY_GOVERNANCE_VERSION,
      attestors: [...this.attestors.values()].map((r) => ({ ...r })),
      credentials: [...this.credentials.values()].map((r) => ({ ...r })),
      origins: [...this.origins.values()].map((r) => ({ ...r })),
      audit: this.audit.map((e) => ({ ...e, detail: { ...e.detail } })),
      auditHead: this.audit.length ? this.audit[this.audit.length - 1].hash : GENESIS,
    };
  }
}
