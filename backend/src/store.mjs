// Persistence pusat data tanpa dependency baru.
// Urutan pilihan backend auto: SQLite lewat node:sqlite bila runtime
// menyediakan (Node 22.5 ke atas), selain itu file JSON atomik.
// Backend file menulis ulang seluruh state tiap mutasi, cukup untuk
// staging lokal satu proses dan dinyatakan apa adanya di README.
// Semua operasi sinkron dan satu proses, jadi tidak ada race antar
// request di dalam proses yang sama. Multi instance butuh database
// sungguhan dan tidak diklaim di sini.

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, openSync, fsyncSync, closeSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname } from "node:path";

const require = createRequire(import.meta.url);

export function sqliteAvailable() {
  try {
    const { DatabaseSync } = require("node:sqlite");
    return typeof DatabaseSync === "function";
  } catch {
    return false;
  }
}

class MemoryStore {
  constructor() {
    this.kind = "memory";
    this.collections = new Map();
    this.records = [];
  }
  coll(name) {
    if (!this.collections.has(name)) this.collections.set(name, new Map());
    return this.collections.get(name);
  }
  get(name, key) {
    const value = this.coll(name).get(key);
    return value === undefined ? null : structuredClone(value);
  }
  put(name, key, value) { this.coll(name).set(key, structuredClone(value)); }
  delete(name, key) { return this.coll(name).delete(key); }
  list(name) { return [...this.coll(name).values()].map((v) => structuredClone(v)); }
  appendRecord(record) { this.records.push(structuredClone(record)); }
  listRecords() { return this.records.map((r) => structuredClone(r)); }
  close() {}
}

class FileStore extends MemoryStore {
  constructor(path) {
    super();
    this.kind = "file";
    this.path = path;
    mkdirSync(dirname(path), { recursive: true });
    if (existsSync(path)) {
      const raw = readFileSync(path, "utf8").trim();
      if (raw) {
        let parsed;
        try { parsed = JSON.parse(raw); }
        catch { throw new Error(`store file ${path} is corrupt JSON, refusing to restart empty`); }
        for (const [name, entries] of Object.entries(parsed.collections ?? {})) {
          this.collections.set(name, new Map(Object.entries(entries)));
        }
        this.records = parsed.records ?? [];
      }
    }
  }
  persist() {
    const state = {
      collections: Object.fromEntries(
        [...this.collections.entries()].map(([name, map]) => [name, Object.fromEntries(map)]),
      ),
      records: this.records,
    };
    const tmp = `${this.path}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify(state));
    const fd = openSync(tmp, "r");
    try { fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(tmp, this.path);
  }
  put(name, key, value) { super.put(name, key, value); this.persist(); }
  delete(name, key) {
    const deleted = super.delete(name, key);
    if (deleted) this.persist();
    return deleted;
  }
  appendRecord(record) { super.appendRecord(record); this.persist(); }
}

class SqliteStore {
  constructor(path) {
    this.kind = "sqlite";
    this.path = path;
    mkdirSync(dirname(path), { recursive: true });
    const { DatabaseSync } = require("node:sqlite");
    this.db = new DatabaseSync(path);
    this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
    this.db.exec(`CREATE TABLE IF NOT EXISTS kv (
      collection TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL,
      PRIMARY KEY (collection, key));
      CREATE TABLE IF NOT EXISTS indexer_records (
      seq INTEGER PRIMARY KEY, hash TEXT NOT NULL, record TEXT NOT NULL);`);
    this.stmtGet = this.db.prepare("SELECT value FROM kv WHERE collection = ? AND key = ?");
    this.stmtPut = this.db.prepare(
      "INSERT INTO kv (collection, key, value) VALUES (?, ?, ?) ON CONFLICT(collection, key) DO UPDATE SET value = excluded.value",
    );
    this.stmtDelete = this.db.prepare("DELETE FROM kv WHERE collection = ? AND key = ?");
    this.stmtList = this.db.prepare("SELECT value FROM kv WHERE collection = ? ORDER BY key");
    this.stmtAppend = this.db.prepare("INSERT INTO indexer_records (seq, hash, record) VALUES (?, ?, ?)");
    this.stmtRecords = this.db.prepare("SELECT record FROM indexer_records ORDER BY seq");
  }
  get(name, key) {
    const row = this.stmtGet.get(name, key);
    return row ? JSON.parse(row.value) : null;
  }
  put(name, key, value) { this.stmtPut.run(name, key, JSON.stringify(value)); }
  delete(name, key) { return this.stmtDelete.run(name, key).changes > 0; }
  list(name) { return this.stmtList.all(name).map((row) => JSON.parse(row.value)); }
  appendRecord(record) { this.stmtAppend.run(record.seq, record.hash, JSON.stringify(record)); }
  listRecords() { return this.stmtRecords.all().map((row) => JSON.parse(row.record)); }
  close() { this.db.close(); }
}

// backend: auto, sqlite, file, memory. sqlite diminta tapi runtime
// tidak menyediakan node:sqlite berarti fallback file JSON di path
// yang sama ditambah .json, dan kind yang dilaporkan adalah file,
// tidak pernah mengaku sqlite.
export function createStore({ backend = "auto", path = "backend/data/fonsara-backend.sqlite", logger = null } = {}) {
  if (backend === "memory") return new MemoryStore();
  const wantsSqlite = backend === "sqlite" || (backend === "auto" && /\.(sqlite|db)$/i.test(path));
  if (wantsSqlite && sqliteAvailable()) return new SqliteStore(path);
  if (wantsSqlite && logger) {
    logger({ level: "warn", msg: "node:sqlite unavailable, falling back to file store", path: `${path}.json` });
  }
  return new FileStore(wantsSqlite ? `${path}.json` : path);
}
