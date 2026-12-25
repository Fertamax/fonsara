// Local test of the built Pages worker with a fake D1 and fake ASSETS.
// Run node backend/deploy/build.mjs first, then
// node --test backend/deploy/worker.test.mjs. No network, no secret.

import test from "node:test";
import assert from "node:assert/strict";
import worker from "./dist/_worker.js";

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
