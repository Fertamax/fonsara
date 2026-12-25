// Registry tata kelola pusat data.
// Entry adalah pihak atau aset yang diakui backend: attestor, oracle
// signer, bridge operator, issuer, seller, asset. Tata kelola admin:
// buat, rotate kunci publik, revoke, expiry. Setiap operasi termasuk
// yang ditolak masuk indexer sebagai audit trail, dan audit dibaca
// dari indexer itu sendiri, bukan tabel kedua yang bisa berbeda.
// Status efektif dihitung dari waktu: entry aktif yang expiresAt nya
// lewat berarti expired walaupun sweep belum berjalan. Revoke dan
// expired sama sama fail closed untuk refresh attestation.

import { HttpError, requireInt, requireString } from "./serialize.mjs";

export const REGISTRY_KINDS = ["attestor", "oracle_signer", "bridge_operator", "issuer", "seller", "asset"];
const COLLECTION = "registry";

export function effectiveStatus(entry, nowSecs) {
  if (entry.status === "revoked") return "revoked";
  if (entry.expiresAt !== null && entry.expiresAt <= nowSecs) return "expired";
  if (entry.status === "expired") return "expired";
  return "active";
}

export class RegistryService {
  constructor(store, indexer, { nowSecs = () => Math.floor(Date.now() / 1000) } = {}) {
    this.store = store;
    this.indexer = indexer;
    this.nowSecs = nowSecs;
  }

  present(entry) {
    return { ...entry, effectiveStatus: effectiveStatus(entry, this.nowSecs()) };
  }

  get(id) {
    const entry = this.store.get(COLLECTION, id);
    return entry ? this.present(entry) : null;
  }

  list({ kind = null, status = null } = {}) {
    return this.store.list(COLLECTION)
      .map((entry) => this.present(entry))
      .filter((entry) => (!kind || entry.kind === kind) && (!status || entry.effectiveStatus === status))
      .sort((a, b) => a.id.localeCompare(b.id));
  }

  create(input, actor, requestId) {
    const id = requireString(input.id, "id", { maxLength: 128 });
    const kind = requireString(input.kind, "kind", { maxLength: 32 });
    if (!REGISTRY_KINDS.includes(kind)) {
      throw new HttpError(400, "invalid_kind", `kind must be one of ${REGISTRY_KINDS.join(", ")}`);
    }
    const publicKeyHex = input.publicKeyHex ?? null;
    if (publicKeyHex !== null && !/^[0-9a-f]{64}$/i.test(publicKeyHex)) {
      throw new HttpError(400, "invalid_public_key", "publicKeyHex must be 32 byte hex or null");
    }
    const expiresAt = input.expiresAt ?? null;
    if (expiresAt !== null) requireInt(expiresAt, "expiresAt");
    if (this.store.get(COLLECTION, id)) {
      this.indexer.record({ type: "registry_op", outcome: "create_rejected_duplicate", actor, requestId, subject: id, detail: { kind } });
      throw new HttpError(409, "registry_entry_exists", `registry entry ${id} already exists`);
    }
    const now = this.nowSecs();
    const entry = {
      id, kind,
      publicKeyHex: publicKeyHex ? publicKeyHex.toLowerCase() : null,
      status: "active",
      version: 1,
      expiresAt,
      createdAt: now,
      updatedAt: now,
      revokedAt: null,
      revokeReason: null,
      previousPublicKeyHex: null,
    };
    this.store.put(COLLECTION, id, entry);
    this.indexer.record({
      type: "registry_op", outcome: "created", actor, requestId, subject: id,
      detail: { kind, version: 1, expiresAt, publicKeyHex: entry.publicKeyHex },
    });
    return this.present(entry);
  }

  rotate(id, input, actor, requestId) {
    const entry = this.mustGet(id, "rotate", actor, requestId);
    const newPublicKeyHex = requireString(input.newPublicKeyHex, "newPublicKeyHex", { maxLength: 64 });
    if (!/^[0-9a-f]{64}$/i.test(newPublicKeyHex)) {
      throw new HttpError(400, "invalid_public_key", "newPublicKeyHex must be 32 byte hex");
    }
    if (effectiveStatus(entry, this.nowSecs()) !== "active") {
      this.indexer.record({ type: "registry_op", outcome: "rotate_rejected_not_active", actor, requestId, subject: id, detail: { status: effectiveStatus(entry, this.nowSecs()) } });
      throw new HttpError(409, "registry_entry_not_active", `registry entry ${id} is not active and cannot rotate`);
    }
    const expiresAt = input.expiresAt ?? entry.expiresAt;
    if (expiresAt !== null) requireInt(expiresAt, "expiresAt");
    const updated = {
      ...entry,
      previousPublicKeyHex: entry.publicKeyHex,
      publicKeyHex: newPublicKeyHex.toLowerCase(),
      version: entry.version + 1,
      expiresAt,
      updatedAt: this.nowSecs(),
    };
    this.store.put(COLLECTION, id, updated);
    this.indexer.record({
      type: "registry_op", outcome: "rotated", actor, requestId, subject: id,
      detail: { kind: entry.kind, version: updated.version, previousPublicKeyHex: entry.publicKeyHex, publicKeyHex: updated.publicKeyHex, expiresAt },
    });
    return this.present(updated);
  }

  revoke(id, input, actor, requestId) {
    const entry = this.mustGet(id, "revoke", actor, requestId);
    const reason = requireString(input.reason ?? "revoked_by_admin", "reason", { maxLength: 256 });
    if (entry.status === "revoked") {
      this.indexer.record({ type: "registry_op", outcome: "revoke_rejected_already_revoked", actor, requestId, subject: id, detail: {} });
      throw new HttpError(409, "registry_entry_already_revoked", `registry entry ${id} is already revoked`);
    }
    const now = this.nowSecs();
    const updated = { ...entry, status: "revoked", revokedAt: now, revokeReason: reason, updatedAt: now };
    this.store.put(COLLECTION, id, updated);
    this.indexer.record({
      type: "registry_op", outcome: "revoked", actor, requestId, subject: id,
      detail: { kind: entry.kind, version: entry.version, reason },
    });
    return this.present(updated);
  }

  // Tandai entry yang expiresAt nya sudah lewat sebagai expired.
  // Status efektif sudah expired sebelum sweep, sweep hanya membuat
  // keadaan itu eksplisit dan teraudit per entry.
  expireSweep(actor, requestId) {
    const now = this.nowSecs();
    const expired = [];
    for (const entry of this.store.list(COLLECTION)) {
      if (entry.status === "active" && entry.expiresAt !== null && entry.expiresAt <= now) {
        const updated = { ...entry, status: "expired", updatedAt: now };
        this.store.put(COLLECTION, entry.id, updated);
        this.indexer.record({
          type: "registry_op", outcome: "expired", actor, requestId, subject: entry.id,
          detail: { kind: entry.kind, version: entry.version, expiresAt: entry.expiresAt },
        });
        expired.push(entry.id);
      }
    }
    return { expired, sweptAt: now };
  }

  audit({ limit = 100, subject = null } = {}) {
    return this.indexer.list({ limit: 500, type: "registry_op" })
      .filter((record) => !subject || record.subject === subject)
      .slice(-Math.min(Math.max(1, limit), 500));
  }

  mustGet(id, op, actor, requestId) {
    const entry = this.store.get(COLLECTION, id);
    if (!entry) {
      this.indexer.record({ type: "registry_op", outcome: `${op}_rejected_not_found`, actor, requestId, subject: id, detail: {} });
      throw new HttpError(404, "registry_entry_not_found", `registry entry ${id} not found`);
    }
    return entry;
  }

  // Gerbang refresh: attestor harus terdaftar, aktif, belum expired,
  // dan kunci publik registry sama dengan kunci di credential bundle.
  // Registry kosong untuk attestor itu berarti tidak diakui, fail
  // closed, bukan dianggap lolos.
  checkAttestor(attestorId, credentialPublicKeyHex) {
    const entry = this.store.get(COLLECTION, attestorId);
    if (!entry || entry.kind !== "attestor") return { ok: false, reason: "attestor_not_registered" };
    const status = effectiveStatus(entry, this.nowSecs());
    if (status === "revoked") return { ok: false, reason: "attestor_revoked" };
    if (status === "expired") return { ok: false, reason: "attestor_expired" };
    if (entry.publicKeyHex && credentialPublicKeyHex
      && entry.publicKeyHex !== String(credentialPublicKeyHex).toLowerCase()) {
      return { ok: false, reason: "attestor_key_mismatch_after_rotation" };
    }
    return { ok: true, entry: this.present(entry) };
  }
}
