// Local test of the built Pages worker with a fake D1 and fake ASSETS.
// Run node backend/deploy/build.mjs first, then
// node --test backend/deploy/worker.test.mjs. No network, no secret.

import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import worker from "./dist/_worker.js";

const hashKey = (key) => createHash("sha256").update(key).digest("hex");
const BETA_KEYS = { reader: "worker-test-reader", writer: "worker-test-writer", admin: "worker-test-admin" };
function betaEnv(extra = {}) {
  return {
    DB: fakeDb(),
    ASSETS: assets,
    FONSARA_API_KEY_HASHES: Object.entries(BETA_KEYS)
      .map(([role, key]) => `beta-${role}:${role}:${hashKey(key)}`).join(","),
    FONSARA_TRUST_ROOT_PUBLIC_KEY_HEX: "ab".repeat(32),
    FONSARA_ASSET_CONTRACT: "CBSYOQZR3KDRN22OXT2KBNMY3IV4UCQTALEXFUYX2V4M7VWUZNNIWODO",
    FONSARA_ALLOWED_ORIGINS_JSON: JSON.stringify([
      { originChain: "ethereum-sepolia", bridgeId: "bridge-allowlisted-1", originAsset: "0xRWA-ORIGIN" },
    ]),
    ...extra,
  };
}
const bearer = (key, extra = {}) => ({ authorization: `Bearer ${key}`, ...extra });

function fakeDb() {
  let row = null;
  return {
    prepare(sql) {
      return {
        bind(...args) { this.args = args; return this; },
        async first() { return row ? { version: row.version, state: row.state } : null; },
        async run() {
          if (sql.startsWith("CREATE TABLE")) return { meta: { changes: 0 } };
          if (sql.startsWith("INSERT OR IGNORE")) {
            if (!row) { row = { version: 0, state: this.args[0] }; return { meta: { changes: 1 } }; }
            return { meta: { changes: 0 } };
          }
          if (sql.startsWith("UPDATE")) {
            const [state, , version] = this.args;
            if (!row || row.version !== version) return { meta: { changes: 0 } };
            row = { version: version + 1, state };
            return { meta: { changes: 1 } };
          }
          throw new Error(`unexpected sql ${sql}`);
        },
      };
    },
    row: () => row,
  };
}

const assets = {
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/" || path === "/index.html") {
      return new Response("<title>Fonsara</title>", { status: 200, headers: { "content-type": "text/html" } });
    }
    return new Response("not found", { status: 404, headers: { "content-type": "text/html" } });
  },
};

test("worker serves degraded health, closed protected routes, site with security headers", async () => {
  const env = { DB: fakeDb(), ASSETS: assets };

  const health = await worker.fetch(new Request("https://fonsara.pages.dev/healthz"), env);
  assert.equal(health.status, 200);
  const healthBody = await health.json();
  assert.equal(healthBody.status, "degraded");
  assert.equal(healthBody.network, "stellar:testnet");
  assert.equal(healthBody.store, "d1");
  assert.equal(healthBody.guardConfigured, false);
  assert.equal(healthBody.authConfigured, false);
  assert.equal(healthBody.customers, 0);
  assert.equal(healthBody.indexer.records, 0);

  const ready = await worker.fetch(new Request("https://fonsara.pages.dev/readyz"), env);
  assert.equal(ready.status, 503);
  assert.deepEqual((await ready.json()).reasons, ["auth_not_configured", "guard_not_configured"]);

  const openapi = await worker.fetch(new Request("https://fonsara.pages.dev/openapi.json"), env);
  assert.equal(openapi.status, 200);
  assert.ok(Object.keys((await openapi.json()).paths).length >= 24);

  const catalog = await worker.fetch(new Request("https://fonsara.pages.dev/v1/catalog"), env);
  assert.equal(catalog.status, 503);
  assert.equal((await catalog.json()).error.code, "auth_not_configured");

  const refresh = await worker.fetch(new Request("https://fonsara.pages.dev/v1/attestations/refresh", {
    method: "POST", headers: { "content-type": "application/json" }, body: "{}",
  }), env);
  assert.equal(refresh.status, 503);

  const home = await worker.fetch(new Request("https://fonsara.pages.dev/"), env);
  assert.equal(home.status, 200);
  assert.match(home.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.equal(home.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  assert.match(await home.text(), /Fonsara/);

  const missing = await worker.fetch(new Request("https://fonsara.pages.dev/nope"), env);
  assert.equal(missing.status, 404);
});

test("worker without DB binding fails closed, never fakes health", async () => {
  const res = await worker.fetch(new Request("https://fonsara.pages.dev/healthz"), { ASSETS: assets });
  assert.equal(res.status, 503);
  assert.equal((await res.json()).error.code, "central_store_unavailable");
});

test("worker beta testnet configured opens data plane with auth, metrics, idempotency", async () => {
  const env = betaEnv();

  const health = await worker.fetch(new Request("https://fonsara.pages.dev/healthz"), env);
  assert.equal(health.status, 200);
  const healthBody = await health.json();
  assert.equal(healthBody.status, "ok");
  assert.equal(healthBody.dataPlane, "beta_testnet_open");
  assert.equal(healthBody.guardConfigured, true);
  assert.equal(healthBody.authConfigured, true);
  assert.equal(healthBody.network, "stellar:testnet");

  const ready = await worker.fetch(new Request("https://fonsara.pages.dev/readyz"), env);
  assert.equal(ready.status, 200);
  assert.equal((await ready.json()).ready, true);

  assert.equal((await worker.fetch(new Request("https://fonsara.pages.dev/v1/catalog"), env)).status, 401);
  assert.equal((await worker.fetch(new Request("https://fonsara.pages.dev/v1/catalog", {
    headers: bearer("wrong-key"),
  }), env)).status, 401);
  const catalog = await worker.fetch(new Request("https://fonsara.pages.dev/v1/catalog", {
    headers: bearer(BETA_KEYS.reader),
  }), env);
  assert.equal(catalog.status, 200);
  assert.equal((await catalog.json()).items[0].id, "attestation-refresh");

  // Reader cannot write, writer quote is idempotent, key reuse with a
  // different body conflicts, and the record lands in the indexer.
  const quoteBody = { routeId: "idr_anchor_onramp", amountIn: "1600000", nonce: "worker-beta-1" };
  const quoteInit = (key, body) => ({
    method: "POST",
    headers: bearer(key, { "content-type": "application/json", "idempotency-key": "worker-quote-1" }),
    body: JSON.stringify(body),
  });
  assert.equal((await worker.fetch(new Request(
    "https://fonsara.pages.dev/v1/bridge/quotes", quoteInit(BETA_KEYS.reader, quoteBody)), env)).status, 403);
  const quote = await worker.fetch(new Request(
    "https://fonsara.pages.dev/v1/bridge/quotes", quoteInit(BETA_KEYS.writer, quoteBody)), env);
  assert.equal(quote.status, 201);
  const replay = await worker.fetch(new Request(
    "https://fonsara.pages.dev/v1/bridge/quotes", quoteInit(BETA_KEYS.writer, quoteBody)), env);
  assert.equal(replay.status, 201);
  assert.equal(replay.headers.get("idempotent-replay"), "true");
  assert.equal((await worker.fetch(new Request(
    "https://fonsara.pages.dev/v1/bridge/quotes",
    quoteInit(BETA_KEYS.writer, { ...quoteBody, amountIn: "3200000" })), env)).status, 409);

  const verify = await worker.fetch(new Request("https://fonsara.pages.dev/v1/indexer/verify", {
    headers: bearer(BETA_KEYS.reader),
  }), env);
  assert.equal(verify.status, 200);
  assert.equal((await verify.json()).ok, true);

  // Metrics counters persist across separate worker invocations on
  // the same D1 state, they do not reset per request.
  const metrics = await worker.fetch(new Request("https://fonsara.pages.dev/metrics", {
    headers: bearer(BETA_KEYS.reader),
  }), env);
  assert.equal(metrics.status, 200);
  const metricsText = await metrics.text();
  assert.match(metricsText, /fonsara_http_requests_total\{method="GET",route="\/v1\/catalog",status="200"\} 1/);
  assert.match(metricsText, /fonsara_bridge_checkouts_total\{result="quoted_simulated_testnet"\} 1/);
  assert.match(metricsText, /fonsara_indexer_records \d+/);
});

test("worker rate limit persists across requests and is per key plus IP", async () => {
  const env = betaEnv({ FONSARA_RATE_LIMIT_MAX: "3", FONSARA_RATE_LIMIT_WINDOW_MS: "60000" });
  const catalogFrom = (ip) => worker.fetch(new Request("https://fonsara.pages.dev/v1/catalog", {
    headers: bearer(BETA_KEYS.reader, { "cf-connecting-ip": ip }),
  }), env);
  for (let i = 0; i < 3; i += 1) assert.equal((await catalogFrom("203.0.113.10")).status, 200);
  const limited = await catalogFrom("203.0.113.10");
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get("retry-after")) >= 1);
  // Same shared beta reader key from another IP is a separate bucket.
  assert.equal((await catalogFrom("203.0.113.11")).status, 200);
  assert.equal((await worker.fetch(new Request("https://fonsara.pages.dev/healthz"), env)).status, 200);
});

test("worker malformed deployment configuration fails closed", async () => {
  const env = betaEnv({ FONSARA_API_KEY_HASHES: "not-a-valid-entry" });
  const res = await worker.fetch(new Request("https://fonsara.pages.dev/healthz"), env);
  assert.equal(res.status, 503);
  assert.equal((await res.json()).error.code, "central_config_invalid");
});
