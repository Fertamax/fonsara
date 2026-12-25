// Indexer record hash chain pusat data.
// Setiap kejadian penting dicatat, termasuk yang gagal: refresh
// ditolak, keputusan guard tertutup, payment blocked, SLA breach,
// quorum gagal, auth gagal, operasi registry. Record gagal tidak
// dibuang, itu running record yang bisa diaudit ulang.
// Hash tiap record mengikat isi record dan hash record sebelumnya,
// jadi edit diam diam di tengah rantai terdeteksi saat verify.
// Ini indexer lokal atas kejadian backend sendiri, bukan chain
// indexer dan tidak membaca Horizon atau RPC.

import { createHash } from "node:crypto";
import { canonicalJson } from "../../src/util.mjs";

export const GENESIS_HASH = "0".repeat(64);
export const RECORD_TYPES = [
  "attestation_refresh",
  "guard_decision",
  "loop_record",
  "bridge_checkout",
  "registry_op",
  "rpc_quorum",
  "auth_failure",
  "rate_limited",
  "validation_failure",
];
const SECRET_FIELD = /secret|private|seed|password|mnemonic|api[-_]?key/i;

function assertNoSecrets(value, path = "record") {
  if (!value || typeof value !== "object") return;
  for (const [field, inner] of Object.entries(value)) {
    if (SECRET_FIELD.test(field)) {
      throw new Error(`indexer refuses secret-looking field ${path}.${field}`);
    }
    assertNoSecrets(inner, `${path}.${field}`);
  }
}

export function recordHash(recordWithoutHash) {
  return createHash("sha256").update(canonicalJson(recordWithoutHash)).digest("hex");
}

export function verifyChain(records) {
  let prevHash = GENESIS_HASH;
  for (let i = 0; i < records.length; i += 1) {
    const record = records[i];
    if (record.seq !== i + 1) return { ok: false, atSeq: record.seq ?? i + 1, reason: "sequence_gap", records: records.length, head: prevHash };
    if (record.prevHash !== prevHash) return { ok: false, atSeq: record.seq, reason: "prev_hash_mismatch", records: records.length, head: prevHash };
    const { hash, ...unsigned } = record;
    if (recordHash(unsigned) !== hash) return { ok: false, atSeq: record.seq, reason: "record_hash_mismatch", records: records.length, head: prevHash };
    prevHash = hash;
  }
  return { ok: true, records: records.length, head: prevHash };
}

export class IndexerService {
  constructor(store, { now = () => Date.now(), onRecord = null } = {}) {
    this.store = store;
    this.now = now;
    this.onRecord = onRecord;
    const existing = store.listRecords();
    const check = verifyChain(existing);
    if (!check.ok) {
      // Rantai rusak saat startup berarti berhenti, bukan mulai rantai
      // baru yang menyembunyikan kerusakan.
      throw new Error(`indexer chain fails verification at seq ${check.atSeq}: ${check.reason}`);
    }
    this.head = check.head;
    this.count = existing.length;
  }

  record({ type, outcome, actor = null, requestId = null, subject = null, detail = {} }) {
    if (!RECORD_TYPES.includes(type)) throw new Error(`unknown indexer record type ${type}`);
    if (typeof outcome !== "string" || !outcome) throw new Error("indexer record outcome wajib string");
    assertNoSecrets(detail, "detail");
    const unsigned = {
      seq: this.count + 1,
      ts: new Date(this.now()).toISOString(),
      type,
      outcome,
      actor,
      requestId,
      subject,
      detail,
      prevHash: this.head,
    };
    const record = { ...unsigned, hash: recordHash(unsigned) };
    this.store.appendRecord(record);
    this.head = record.hash;
    this.count += 1;
    if (this.onRecord) this.onRecord(record);
    return record;
  }

  list({ limit = 50, type = null, outcome = null, afterSeq = 0 } = {}) {
    const capped = Math.min(Math.max(1, limit), 500);
    return this.store.listRecords()
      .filter((r) => r.seq > afterSeq && (!type || r.type === type) && (!outcome || r.outcome === outcome))
      .slice(-capped);
  }

  verify() {
    return verifyChain(this.store.listRecords());
  }
}
