// Fonsara central data, Cloudflare Pages advanced mode worker.
// Same origin as the published site: API paths run the real backend
// modules from backend/src (copied and mechanically patched by
// build.mjs), every other path serves the static site through the
// ASSETS binding. State persists in one D1 row as a versioned JSON
// blob, the same whole state shape the local file store writes.
// Optimistic version check on write, retry on conflict, fail closed
// after retries. Beta testnet data plane configuration comes only
// from deployment environment bindings, API key hashes and the guard
// trust root as secret_text, asset contract and allowed origins as
// configuration. No secret value lives in this repo. Without that
// configuration health is degraded, readyz is 503, and every
// protected endpoint stays closed. Malformed configuration also
// fails closed. Testnet only, no mainnet, no custody, no private
// keys held by the backend, bridge settlement stays simulated.

import { createBackend } from "./_worker/backend/app.mjs";
import { loadConfig } from "./_worker/backend/config.mjs";

const API_PATHS = [/^\/healthz$/, /^\/readyz$/, /^\/openapi\.json$/, /^\/metrics$/, /^\/v1\//];

// Replicates site/_headers, which advanced mode workers must not
// rely on being applied to asset responses.
const SECURITY_HEADERS = {
  "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://horizon-testnet.stellar.org https://soroban-testnet.stellar.org https://soroban-rpc.testnet.stellar.gateway.fm; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; worker-src 'none'; manifest-src 'none'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "x-permitted-cross-domain-policies": "none",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
};

class BlobStore {
  constructor(state) {
    this.kind = "d1";
    this.collections = new Map();
    for (const [name, entries] of Object.entries(state?.collections ?? {})) {
      this.collections.set(name, new Map(Object.entries(entries)));
    }
    this.records = state?.records ?? [];
    this.dirty = false;
  }
  coll(name) {
    if (!this.collections.has(name)) this.collections.set(name, new Map());
    return this.collections.get(name);
  }
  get(name, key) {
    const value = this.coll(name).get(key);
    return value === undefined ? null : structuredClone(value);
  }
  put(name, key, value) { this.coll(name).set(key, structuredClone(value)); this.dirty = true; }
  delete(name, key) {
    const deleted = this.coll(name).delete(key);
    if (deleted) this.dirty = true;
    return deleted;
  }
  list(name) { return [...this.coll(name).values()].map((v) => structuredClone(v)); }
  appendRecord(record) { this.records.push(structuredClone(record)); this.dirty = true; }
  listRecords() { return this.records.map((r) => structuredClone(r)); }
  close() {}
  snapshot() {
    return {
      collections: Object.fromEntries(
        [...this.collections.entries()].map(([name, map]) => [name, Object.fromEntries(map)]),
      ),
      records: this.records,
    };
  }
}

const schemaReadyFor = new WeakSet();
async function ensureSchema(db) {
  if (schemaReadyFor.has(db)) return;
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS fonsara_state (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, state TEXT NOT NULL, updated_at TEXT NOT NULL)",
  ).run();
  await db.prepare(
    "INSERT OR IGNORE INTO fonsara_state (id, version, state, updated_at) VALUES (1, 0, ?, ?)",
  ).bind(JSON.stringify({ collections: {}, records: [] }), new Date().toISOString()).run();
  schemaReadyFor.add(db);
}

function errorResponse(status, code, message) {
  return new Response(JSON.stringify({ error: { code, message } }), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" },
  });
}

async function runBackend(request, env) {
  if (!env.DB) return errorResponse(503, "central_store_unavailable", "central data store binding missing, fail closed");
  const bodyBytes = request.method === "POST" ? new Uint8Array(await request.arrayBuffer()) : new Uint8Array(0);
  const headers = Object.fromEntries(request.headers.entries());
  for (let attempt = 0; attempt < 3; attempt += 1) {
    await ensureSchema(env.DB);
    const row = await env.DB.prepare("SELECT version, state FROM fonsara_state WHERE id = 1").first();
    if (!row) return errorResponse(503, "central_store_unavailable", "central data state row missing, fail closed");
    let parsed;
    try { parsed = JSON.parse(row.state); }
    catch { return errorResponse(503, "central_store_corrupt", "central data state is corrupt, refusing to restart empty"); }
    const store = new BlobStore(parsed);
    let config;
    try {
      config = loadConfig(env, {
        host: "127.0.0.1", port: 0, storeBackend: "memory", logLevel: "silent",
      });
    } catch {
      return errorResponse(503, "central_config_invalid", "central data deployment configuration is invalid, fail closed");
    }
    const backend = createBackend(config, { store, logger: () => {} });
    const req = {
      method: request.method,
      url: new URL(request.url).pathname + new URL(request.url).search,
      headers,
      socket: { remoteAddress: headers["cf-connecting-ip"] ?? "unknown" },
      async *[Symbol.asyncIterator]() { if (bodyBytes.length) yield bodyBytes; },
    };
    let status = 500, responseHeaders = {}, chunks = [];
    const res = {
      headersSent: false,
      writeHead(code, hdrs) { status = code; responseHeaders = hdrs ?? {}; this.headersSent = true; },
      end(chunk) { if (chunk !== undefined) chunks.push(chunk); },
    };
    await backend.handle(req, res);
    if (store.dirty) {
      const updated = await env.DB.prepare(
        "UPDATE fonsara_state SET version = version + 1, state = ?, updated_at = ? WHERE id = 1 AND version = ?",
      ).bind(JSON.stringify(store.snapshot()), new Date().toISOString(), row.version).run();
      const changed = updated?.meta?.changes ?? 0;
      if (changed !== 1) continue; // lost a concurrent write, rerun on fresh state
    }
    return new Response(chunks.join(""), { status, headers: responseHeaders });
  }
  return errorResponse(503, "central_store_conflict", "central data write conflict after retries, fail closed");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/_worker.js" || url.pathname.startsWith("/_worker/")) {
      return new Response("not found", { status: 404, headers: { "content-type": "text/plain", ...SECURITY_HEADERS } });
    }
    if (API_PATHS.some((re) => re.test(url.pathname))) {
      try { return await runBackend(request, env); }
      catch { return errorResponse(503, "central_backend_error", "central backend failed, fail closed"); }
    }
    if (!env.ASSETS) return errorResponse(503, "assets_unavailable", "static assets binding missing");
    const asset = await env.ASSETS.fetch(request);
    const headers = new Headers(asset.headers);
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
      if (!headers.has(name)) headers.set(name, value);
    }
    return new Response(asset.body, { status: asset.status, headers });
  },
};
