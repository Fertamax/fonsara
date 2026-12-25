// Test backend pusat data dua jenis satu loop, staging lokal.
// Semua lokal, fetch RPC dipalsukan, tidak ada jaringan luar,
// tidak ada secret asli, key test hanya untuk proses test ini.

import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  signMessage, publicKeyHexFromKeyObject, credentialMessage, revocationMessage,
  provenanceMessage, provenanceHash, attestationMessage, attestationHash, oracleMessage,
} from "../src/combination-loop.mjs";
import { createBackend } from "../backend/src/app.mjs";
import { hashApiKey } from "../backend/src/auth.mjs";
import { loadConfig, parseApiKeyHashes } from "../backend/src/config.mjs";
import { createStore, sqliteAvailable } from "../backend/src/store.mjs";
import { IndexerService, verifyChain } from "../backend/src/indexer.mjs";

const NOW = 1_800_000_000;
const ASSET = "CBSYOQZR3KDRN22OXT2KBNMY3IV4UCQTALEXFUYX2V4M7VWUZNNIWODO";
const S = 10_000_000n;
const party = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { privateKey, publicKeyHex: publicKeyHexFromKeyObject(publicKey) };
};
const trustRoot = party(), attestor = party(), oracleSigner = party(), bridge = party(), stranger = party();

function credential(id, subject, role, keyHex = "") {
  const c = { id, subject, role, scopeAsset: ASSET, subjectPublicKeyHex: keyHex, issuedAt: NOW - 86400, expiresAt: NOW + 864000 };
  c.signatureHex = signMessage(trustRoot.privateKey, credentialMessage(c));
  return c;
}
function bundleAt(base) {
  const credentials = {
    issuer: credential("cred-issuer-1", "issuer-1", "issuer"),
    attestor: credential("cred-attestor-1", "attestor-1", "attestor", attestor.publicKeyHex),
    oracleSigner: credential("cred-oracle-1", "oracle-1", "oracle_signer", oracleSigner.publicKeyHex),
    bridgeOperator: credential("cred-bridge-1", "bridge-1", "bridge_operator", bridge.publicKeyHex),
    borrower: credential("cred-borrower-1", "borrower-1", "borrower"),
  };
  const revocation = { epoch: 7, issuedAt: base - 60, revokedIds: [] };
  revocation.signatureHex = signMessage(trustRoot.privateKey, revocationMessage(revocation));
  const provenance = {
    assetContract: ASSET, originChain: "ethereum-sepolia", originAsset: "0xRWA-ORIGIN",
    bridgeId: "bridge-allowlisted-1", sourceTxHash: "ab".repeat(32),
    bridgedAmountBaseUnits: 100n * S, issuerId: "issuer-1", bridgeOperatorId: "bridge-1", issuedAt: base - 7200,
  };
  provenance.signatureHex = signMessage(bridge.privateKey, provenanceMessage(provenance));
  const attestation = {
    assetContract: ASSET, issuerId: "issuer-1", attestorId: "attestor-1",
    reservesScaled: 105n * S, navScaled: 1n * S, supplyBaseUnits: 100n * S,
    provenanceHash: provenanceHash(provenance), issuedAt: base - 300,
  };
  attestation.signatureHex = signMessage(attestor.privateKey, attestationMessage(attestation));
  const oracle = {
    assetContract: ASSET, oracleSignerId: "oracle-1", priceScaled: 101n * S / 100n,
    attestationHash: attestationHash(attestation), issuedAt: base - 120,
  };
  oracle.signatureHex = signMessage(oracleSigner.privateKey, oracleMessage(oracle));
  return { credentials, revocation, provenance, attestation, oracle };
}
const toJson = (value) => JSON.parse(JSON.stringify(value, (_, v) => (typeof v === "bigint" ? v.toString() : v)));

const KEYS = { reader: "test-reader-key", writer: "test-writer-key", admin: "test-admin-key" };
function baseOverrides(extra = {}) {
  return {
    host: "127.0.0.1", port: 0, storeBackend: "memory",
    apiKeys: Object.entries(KEYS).map(([role, key]) => ({ id: `${role}-1`, role, hashHex: hashApiKey(key) })),
    trustRootPublicKeyHex: trustRoot.publicKeyHex,
    assetContract: ASSET,
    allowedOrigins: [{ originChain: "ethereum-sepolia", bridgeId: "bridge-allowlisted-1", originAsset: "0xRWA-ORIGIN" }],
    rpcUrls: ["https://rpc1.testnet.example", "https://rpc2.testnet.example", "https://rpc3.testnet.example"],
    rpcTimeoutMs: 100, rateLimitMax: 1000, logLevel: "silent",
    ...extra,
  };
}
async function start(extra = {}, deps = {}) {
  const logs = [];
  const backend = createBackend(baseOverrides(extra), {
    logger: (entry) => logs.push(entry),
    now: () => NOW * 1000,
    ...deps,
  });
  const address = await backend.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${address.port}`;
  const req = async (method, path, { key, body, headers = {}, rawBody } = {}) => {
    const res = await fetch(`${base}${path}`, {
      method,
      headers: {
        ...(key ? { authorization: `Bearer ${key}` } : {}),
        ...(body !== undefined || rawBody !== undefined ? { "content-type": "application/json" } : {}),
        ...headers,
      },
      body: rawBody ?? (body !== undefined ? JSON.stringify(body) : undefined),
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* metrics text */ }
    return { status: res.status, json, text, headers: res.headers };
  };
  return { backend, base, req, logs };
}

test("config menolak mainnet dan parse hash key", () => {
  assert.throws(() => loadConfig({}, { rpcUrls: ["https://soroban-rpc.mainnet.example"] }), /mainnet/);
  const parsed = parseApiKeyHashes(`reader-1:reader:${"a".repeat(64)}`);
  assert.equal(parsed[0].role, "reader");
  assert.throws(() => parseApiKeyHashes("x:superuser:zz"), /FONSARA_API_KEY_HASHES/);
});

test("hash chain terdeteksi bila record diubah", () => {
  const store = createStore({ backend: "memory" });
  const indexer = new IndexerService(store, { now: () => NOW * 1000 });
  indexer.record({ type: "guard_decision", outcome: "closed", detail: { reasons: ["attestation_stale"] } });
  indexer.record({ type: "loop_record", outcome: "payment_blocked", detail: {} });
  assert.equal(indexer.verify().ok, true);
  const tampered = store.listRecords();
  tampered[0].outcome = "open";
  const check = verifyChain(tampered);
  assert.equal(check.ok, false);
  assert.equal(check.reason, "record_hash_mismatch");
  assert.throws(
    () => indexer.record({ type: "guard_decision", outcome: "open", detail: { privateKey: "x" } }),
    /secret-looking/,
  );
});

test("backend dua jenis satu loop ujung ke ujung termasuk gagal tercatat", async (t) => {
  let rpcMode = "agree";
  const fetchImpl = async (url) => {
    const host = new URL(url).host;
    if (rpcMode === "timeout") return new Promise(() => {});
    const ledger = rpcMode === "disagree" && host.startsWith("rpc3") ? 999 : 12345;
    if (rpcMode === "one-down" && host.startsWith("rpc3")) throw new Error("down");
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { status: "healthy", latestLedger: ledger } }),
      { status: 200, headers: { "content-type": "application/json" } });
  };
  const { backend, req, logs } = await start({}, { fetchImpl });
  t.after(() => backend.close());

  // Health publik, openapi publik, request id diteruskan.
  const health = await req("GET", "/healthz", { headers: { "x-request-id": "req-test-1" } });
  assert.equal(health.status, 200);
  assert.equal(health.json.status, "ok");
  assert.equal(health.json.network, "stellar:testnet");
  assert.equal(health.headers.get("x-request-id"), "req-test-1");
  const openapi = await req("GET", "/openapi.json");
  assert.equal(openapi.json.openapi, "3.1.0");
  assert.ok(openapi.json.paths["/v1/loop/buy-and-borrow"]);
  const ready = await req("GET", "/readyz");
  assert.equal(ready.json.ready, true);

  // Auth dan role.
  assert.equal((await req("GET", "/v1/catalog")).status, 401);
  assert.equal((await req("GET", "/v1/catalog", { key: "salah" })).status, 401);
  assert.equal((await req("POST", "/v1/registry/entries", { key: KEYS.reader, body: { id: "x", kind: "seller" } })).status, 403);
  const catalog = await req("GET", "/v1/catalog", { key: KEYS.reader });
  assert.equal(catalog.json.items[0].id, "attestation-refresh");
  assert.equal(catalog.json.customers, 0);

  // Registry tata kelola, rotate, expiry, audit.
  const created = await req("POST", "/v1/registry/entries", {
    key: KEYS.admin,
    body: { id: "attestor-1", kind: "attestor", publicKeyHex: attestor.publicKeyHex, expiresAt: NOW + 86400 },
  });
  assert.equal(created.status, 201);
  assert.equal(created.json.effectiveStatus, "active");
  assert.equal((await req("POST", "/v1/registry/entries", {
    key: KEYS.admin, body: { id: "attestor-1", kind: "attestor" },
  })).status, 409);
  await req("POST", "/v1/registry/entries", { key: KEYS.admin, body: { id: "seller-1", kind: "seller" } });
  await req("POST", "/v1/registry/entries", {
    key: KEYS.admin, body: { id: "issuer-old", kind: "issuer", expiresAt: NOW - 10 },
  });
  const sweep = await req("POST", "/v1/registry/expire-sweep", { key: KEYS.admin, body: {} });
  assert.deepEqual(sweep.json.expired, ["issuer-old"]);

  // Rotate ke kunci salah menutup refresh, rotate balik membuka.
  const bundle = toJson(bundleAt(NOW));
  const rotatedWrong = await req("POST", "/v1/registry/entries/attestor-1/rotate", {
    key: KEYS.admin, body: { newPublicKeyHex: stranger.publicKeyHex },
  });
  assert.equal(rotatedWrong.json.version, 2);
  const rejectedRotate = await req("POST", "/v1/attestations/refresh", {
    key: KEYS.writer, body: { bundle, sellerId: "seller-1" },
  });
  assert.equal(rejectedRotate.status, 422);
  assert.ok(rejectedRotate.json.reasons.includes("attestor_key_mismatch_after_rotation"));
  await req("POST", "/v1/registry/entries/attestor-1/rotate", {
    key: KEYS.admin, body: { newPublicKeyHex: attestor.publicKeyHex },
  });

  // Refresh diterima, latest segar, replay idempoten, key sama body beda 409.
  const refreshed = await req("POST", "/v1/attestations/refresh", {
    key: KEYS.writer, body: { bundle, sellerId: "seller-1" },
    headers: { "idempotency-key": "refresh-1" },
  });
  assert.equal(refreshed.status, 201);
  assert.equal(refreshed.json.accepted, true);
  const attHash = refreshed.json.attestationHash;
  const replay = await req("POST", "/v1/attestations/refresh", {
    key: KEYS.writer, body: { bundle, sellerId: "seller-1" },
    headers: { "idempotency-key": "refresh-1" },
  });
  assert.equal(replay.status, 201);
  assert.equal(replay.headers.get("idempotent-replay"), "true");
  assert.equal((await req("POST", "/v1/attestations/refresh", {
    key: KEYS.writer, body: { bundle }, headers: { "idempotency-key": "refresh-1" },
  })).status, 409);
  const latest = await req("GET", "/v1/attestations/latest", { key: KEYS.reader });
  assert.equal(latest.json.attestationHash, attHash);
  assert.equal(latest.json.fresh, true);

  // Bundle dirusak ditolak dan tercatat, bukan jadi latest.
  const tampered = structuredClone(bundle);
  tampered.attestation.reservesScaled = "1";
  const rejected = await req("POST", "/v1/attestations/refresh", { key: KEYS.writer, body: { bundle: tampered } });
  assert.equal(rejected.status, 422);
  assert.ok(rejected.json.reasons.includes("attestation_signature_invalid"));

  // Guard decision terbuka dari hash tersimpan, tertutup dari bundle basi.
  const open = await req("POST", "/v1/guard/decisions", {
    key: KEYS.writer,
    body: {
      attestationHash: attHash, borrowerId: "borrower-1",
      collateralBaseUnits: (15n * S).toString(), existingDebtScaled: "0",
      borrowAmountScaled: (4n * S).toString(),
    },
  });
  assert.equal(open.status, 201);
  assert.equal(open.json.open, true);
  const stale = await req("POST", "/v1/guard/decisions", {
    key: KEYS.writer,
    body: {
      bundle: toJson(bundleAt(NOW - 7200)), borrowerId: "borrower-1",
      collateralBaseUnits: (15n * S).toString(), borrowAmountScaled: (4n * S).toString(),
    },
  });
  assert.equal(stale.json.open, false);
  assert.ok(stale.json.reasons.includes("attestation_stale"));
  assert.equal(stale.json.actions.repay, true);
  assert.equal(stale.json.actions.addCollateral, true);
  const fetchedDecision = await req("GET", `/v1/guard/decisions/${open.json.decisionHash}`, { key: KEYS.reader });
  assert.equal(fetchedDecision.json.decisionHash, open.json.decisionHash);

  // Satu loop, terbuka, payment blocked, SLA breach, semua tercatat.
  const purchase = {
    provenanceVerdict: "ALLOWED", paymentHash: "fa".repeat(32), merchantSignatures: 1,
    elapsedMs: 120, payer: "G".repeat(56), payTo: "G".repeat(56), nonce: 21,
    payoutHash: "9f".repeat(32), refundHash: "44".repeat(32),
  };
  const loopBody = {
    attestationHash: attHash, borrowerId: "borrower-1",
    amountScaled: (4n * S).toString(), collateralBaseUnits: (15n * S).toString(), purchase,
  };
  const loopOpen = await req("POST", "/v1/loop/buy-and-borrow", { key: KEYS.writer, body: loopBody });
  assert.equal(loopOpen.status, 201);
  assert.equal(loopOpen.json.outcome, "attestation_delivered_borrow_open");
  assert.equal(loopOpen.json.borrowOpen, true);
  assert.match(loopOpen.json.digest, /^[0-9a-f]{64}$/);
  const blocked = await req("POST", "/v1/loop/buy-and-borrow", {
    key: KEYS.writer,
    body: { ...loopBody, purchase: { ...purchase, provenanceVerdict: "BLOCKED", paymentHash: null, merchantSignatures: 0 } },
  });
  assert.equal(blocked.json.outcome, "payment_blocked");
  assert.equal(blocked.json.merchantSignatures, 0);
  const sla = await req("POST", "/v1/loop/buy-and-borrow", {
    key: KEYS.writer, body: { ...loopBody, purchase: { ...purchase, elapsedMs: 9999 } },
  });
  assert.equal(sla.json.outcome, "sla_breach_refund");
  const loopRecords = await req("GET", "/v1/loop/records", { key: KEYS.reader });
  assert.equal(loopRecords.json.total, 3);

  // Revoke seller menutup refresh berikutnya, audit registry lengkap.
  await req("POST", "/v1/registry/entries/seller-1/revoke", { key: KEYS.admin, body: { reason: "test_revoke" } });
  const sellerRejected = await req("POST", "/v1/attestations/refresh", {
    key: KEYS.writer, body: { bundle: toJson(bundleAt(NOW + 60)), sellerId: "seller-1" },
  });
  assert.equal(sellerRejected.status, 422);
  assert.deepEqual(sellerRejected.json.reasons, ["seller_not_active"]);
  const audit = await req("GET", "/v1/registry/audit", { key: KEYS.admin });
  const outcomes = audit.json.audit.map((r) => r.outcome);
  for (const expected of ["created", "create_rejected_duplicate", "rotated", "expired", "revoked"]) {
    assert.ok(outcomes.includes(expected), `audit missing ${expected}`);
  }
  assert.equal((await req("GET", "/v1/registry/audit", { key: KEYS.reader })).status, 403);

  // Quorum RPC sepakat, satu mati tetap quorum, beda hasil dan
  // timeout fail closed, method tulis ditolak.
  const quorumOk = await req("POST", "/v1/rpc/quorum", { key: KEYS.writer, body: { method: "getLatestLedger", params: {} } });
  assert.equal(quorumOk.status, 200);
  assert.equal(quorumOk.json.agreeing, 3);
  rpcMode = "one-down";
  const quorumTwo = await req("GET", "/v1/rpc/health", { key: KEYS.reader });
  assert.equal(quorumTwo.status, 200);
  assert.equal(quorumTwo.json.agreeing, 2);
  rpcMode = "disagree";
  const quorumDisagree = await req("POST", "/v1/rpc/quorum", { key: KEYS.writer, body: { method: "getLatestLedger" } });
  // Dua sepakat dari tiga tetap quorum mayoritas, hasil menyimpang kalah.
  assert.equal(quorumDisagree.status, 200);
  assert.equal(quorumDisagree.json.agreeing, 2);
  rpcMode = "timeout";
  const quorumTimeout = await req("POST", "/v1/rpc/quorum", { key: KEYS.writer, body: { method: "getLatestLedger" } });
  assert.equal(quorumTimeout.status, 503);
  assert.equal(quorumTimeout.json.ok, false);
  assert.equal(quorumTimeout.json.reason, "all_endpoints_failed");
  assert.ok(quorumTimeout.json.endpoints.every((e) => e.error === "timeout"));
  rpcMode = "agree";
  assert.equal((await req("POST", "/v1/rpc/quorum", {
    key: KEYS.writer, body: { method: "sendTransaction", params: {} },
  })).status, 400);

  // Indexer memuat kegagalan, chain valid, metrics dan log bersih.
  const verify = await req("GET", "/v1/indexer/verify", { key: KEYS.reader });
  assert.equal(verify.json.ok, true);
  assert.ok(verify.json.records > 15);
  const failures = await req("GET", "/v1/indexer/records?type=attestation_refresh&outcome=rejected&limit=50", { key: KEYS.reader });
  assert.ok(failures.json.records.length >= 3);
  const authFailures = await req("GET", "/v1/indexer/records?type=auth_failure&limit=50", { key: KEYS.reader });
  assert.ok(authFailures.json.records.length >= 3);
  const metricsRes = await req("GET", "/metrics", { key: KEYS.reader });
  assert.match(metricsRes.text, /fonsara_http_requests_total/);
  assert.match(metricsRes.text, /fonsara_guard_decisions_total\{open="true"\} 1/);
  assert.match(metricsRes.text, /fonsara_indexer_records \d+/);
  const logText = JSON.stringify(logs);
  assert.ok(!logText.includes(KEYS.admin), "log tidak boleh memuat API key");
  assert.ok(logs.every((entry) => entry.requestId || entry.msg !== "http_request"));

  // Error envelope dan JSON rusak.
  const badJson = await req("POST", "/v1/guard/decisions", { key: KEYS.writer, rawBody: "{rusak" });
  assert.equal(badJson.status, 400);
  assert.equal(badJson.json.error.code, "invalid_json");
  assert.ok(badJson.json.error.requestId);
  assert.equal((await req("GET", "/tidak-ada", { key: KEYS.reader })).status, 404);
  assert.equal((await req("DELETE", "/v1/catalog", { key: KEYS.admin })).status, 405);
});

test("quorum tanpa mayoritas sepakat fail closed", async (t) => {
  const fetchImpl = async (url) => {
    const host = new URL(url).host;
    const ledger = host.startsWith("rpc1") ? 1 : host.startsWith("rpc2") ? 2 : 3;
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { latestLedger: ledger } }),
      { status: 200, headers: { "content-type": "application/json" } });
  };
  const { backend, req } = await start({}, { fetchImpl });
  t.after(() => backend.close());
  const res = await req("POST", "/v1/rpc/quorum", { key: KEYS.writer, body: { method: "getLatestLedger" } });
  assert.equal(res.status, 503);
  assert.equal(res.json.reason, "endpoint_disagreement");
  assert.equal(res.json.agreeing, 1);
});

test("rate limit 429 dan body terlalu besar 413", async (t) => {
  const { backend, req } = await start({ rateLimitMax: 3, bodyLimitBytes: 1024 });
  t.after(() => backend.close());
  for (let i = 0; i < 3; i += 1) {
    assert.equal((await req("GET", "/v1/catalog", { key: KEYS.reader })).status, 200);
  }
  const limited = await req("GET", "/v1/catalog", { key: KEYS.reader });
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get("retry-after")) >= 1);
  assert.equal((await req("GET", "/healthz")).status, 200);

  const second = await start({ bodyLimitBytes: 1024 });
  t.after(() => second.backend.close());
  const big = await second.req("POST", "/v1/guard/decisions", {
    key: KEYS.writer, body: { borrowerId: "x".repeat(3000) },
  });
  assert.equal(big.status, 413);
});

test("tanpa API key terkonfigurasi endpoint terproteksi tertutup", async (t) => {
  const { backend, req } = await start({ apiKeys: [] });
  t.after(() => backend.close());
  assert.equal((await req("GET", "/healthz")).json.status, "degraded");
  const res = await req("GET", "/v1/catalog", { key: "apa-saja" });
  assert.equal(res.status, 503);
  assert.equal(res.json.error.code, "auth_not_configured");
  assert.equal((await req("GET", "/readyz")).status, 503);
});

test("persistence file bertahan restart, chain lanjut", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fonsara-backend-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "store.json");
  const first = await start({ storeBackend: "file", storePath: path });
  assert.equal(first.backend.store.kind, "file");
  await first.req("POST", "/v1/registry/entries", {
    key: KEYS.admin, body: { id: "seller-1", kind: "seller" },
  });
  const headBefore = first.backend.indexer.head;
  await first.backend.close();

  const second = await start({ storeBackend: "file", storePath: path });
  t.after(() => second.backend.close());
  assert.equal(second.backend.indexer.head, headBefore);
  const entries = await second.req("GET", "/v1/registry/entries", { key: KEYS.reader });
  assert.equal(entries.json.entries[0].id, "seller-1");
  assert.equal((await second.req("GET", "/v1/indexer/verify", { key: KEYS.reader })).json.ok, true);
});

test("persistence SQLite bila runtime menyediakan", async (t) => {
  if (!sqliteAvailable()) {
    t.skip("node:sqlite tidak tersedia di runtime ini, fallback file yang dipakai");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "fonsara-backend-sqlite-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "store.sqlite");
  const first = await start({ storeBackend: "sqlite", storePath: path });
  assert.equal(first.backend.store.kind, "sqlite");
  await first.req("POST", "/v1/registry/entries", {
    key: KEYS.admin, body: { id: "attestor-1", kind: "attestor", publicKeyHex: attestor.publicKeyHex },
  });
  await first.backend.close();
  const second = await start({ storeBackend: "auto", storePath: path });
  t.after(() => second.backend.close());
  assert.equal(second.backend.store.kind, "sqlite");
  const entry = await second.req("GET", "/v1/registry/entries/attestor-1", { key: KEYS.reader });
  assert.equal(entry.json.publicKeyHex, attestor.publicKeyHex);
  assert.equal((await second.req("GET", "/v1/indexer/verify", { key: KEYS.reader })).json.ok, true);
});

test("bridge checkout backend rupiah dan solana simulated, unknown fail closed tercatat", async (t) => {
  const { backend, req } = await start();
  t.after(() => backend.close());

  const routes = await req("GET", "/v1/bridge/routes", { key: KEYS.reader });
  assert.equal(routes.status, 200);
  assert.equal(routes.json.routes.length, 4);
  assert.equal(routes.json.realBridgeExecuted, false);
  assert.equal(routes.json.mainnetClaimed, false);

  const idrQuote = await req("POST", "/v1/bridge/quotes", {
    key: KEYS.writer,
    body: { routeId: "idr_anchor_onramp", amountIn: "1600000", maxSlippageBps: 100, nonce: "backend-idr" },
  });
  assert.equal(idrQuote.status, 201);
  assert.equal(idrQuote.json.quote.netDest, 99.45);
  const idrDone = await req("POST", "/v1/bridge/checkouts", {
    key: KEYS.writer, body: { quoteHash: idrQuote.json.quote.quoteHash },
  });
  assert.equal(idrDone.status, 201);
  assert.equal(idrDone.json.record.status, "COMPLETED_SIMULATED_TESTNET");
  assert.equal(idrDone.json.record.bridgeSignatures, 0);

  const solQuote = await req("POST", "/v1/bridge/quotes", {
    key: KEYS.writer,
    body: { routeId: "solana_usdc_bridge", amountIn: 100, maxSlippageBps: 50, nonce: "backend-sol" },
  });
  assert.equal(solQuote.status, 201);
  const badProvenance = await req("POST", "/v1/bridge/checkouts", {
    key: KEYS.writer,
    body: {
      quoteHash: solQuote.json.quote.quoteHash,
      provenance: {
        originChain: "solana:devnet", originAsset: "USDC", bridgeId: "unknown-bridge",
        sourceTxDescriptor: "5".repeat(88), amountIn: 100,
      },
    },
  });
  assert.equal(badProvenance.status, 422);
  assert.equal(badProvenance.json.status, "BLOCKED_UNKNOWN");
  const solDone = await req("POST", "/v1/bridge/checkouts", {
    key: KEYS.writer,
    body: {
      quoteHash: solQuote.json.quote.quoteHash,
      provenance: {
        originChain: "solana:devnet", originAsset: "USDC",
        bridgeId: "fonsara-testnet-bridge-descriptor-1",
        sourceTxDescriptor: "5".repeat(88), amountIn: 100,
      },
    },
  });
  assert.equal(solDone.status, 201);
  assert.equal(solDone.json.record.provenanceStatus, "DESCRIPTOR_OK_SOURCE_FINALITY_UNKNOWN");

  const unknownAdapter = await req("POST", "/v1/bridge/quotes", {
    key: KEYS.writer,
    body: { routeId: "idr_anchor_onramp", amountIn: 1600000, adapterState: "UNKNOWN" },
  });
  assert.equal(unknownAdapter.status, 422);
  assert.equal(unknownAdapter.json.status, "BLOCKED_UNKNOWN");

  const records = await req("GET", "/v1/bridge/records", { key: KEYS.reader });
  assert.equal(records.json.total, 2);
  const one = await req("GET", `/v1/bridge/records/${solDone.json.record.recordHash}`, { key: KEYS.reader });
  assert.equal(one.status, 200);
  const chain = await req("GET", "/v1/indexer/verify", { key: KEYS.reader });
  assert.equal(chain.json.ok, true);
  const bridgeEvents = await req("GET", "/v1/indexer/records?type=bridge_checkout&limit=50", { key: KEYS.reader });
  assert.ok(bridgeEvents.json.records.some((r) => r.outcome === "confirm_blocked_unknown"));
  assert.ok(bridgeEvents.json.records.some((r) => r.outcome === "quote_blocked_unknown"));
});

test("bridge backend bnb eth wallet mock non custody dan bayar refresh api", async (t) => {
  const { backend, req } = await start();
  t.after(() => backend.close());
  const wallet = await req("POST", "/v1/bridge/wallet/connect", {
    key: KEYS.writer, body: { label: "tester" },
  });
  assert.equal(wallet.status, 201);
  assert.equal(wallet.json.secretRequested, false);
  assert.equal(wallet.json.realWalletConnected, false);

  const cases = [
    { routeId: "bnb_usdc_bridge", originChain: "bnb:testnet" },
    { routeId: "eth_usdc_bridge", originChain: "ethereum:sepolia" },
  ];
  for (const c of cases) {
    const quote = await req("POST", "/v1/bridge/quotes", {
      key: KEYS.writer,
      body: { routeId: c.routeId, amountIn: 100, maxSlippageBps: 50, nonce: c.routeId },
    });
    assert.equal(quote.status, 201, c.routeId);
    const unsigned = await req("POST", "/v1/bridge/checkouts", {
      key: KEYS.writer,
      body: {
        quoteHash: quote.json.quote.quoteHash, requireWalletIntent: true,
        provenance: {
          originChain: c.originChain, originAsset: "USDC",
          bridgeId: "fonsara-testnet-bridge-descriptor-1",
          sourceTxDescriptor: "0x" + "11".repeat(32), amountIn: 100,
        },
      },
    });
    assert.equal(unsigned.status, 422);
    assert.ok(unsigned.json.reasons.includes("wallet_intent_unsigned_UNKNOWN"));
    const signed = await req("POST", "/v1/bridge/wallet/sign-intent", {
      key: KEYS.writer,
      body: { addressDescriptor: wallet.json.addressDescriptor, quoteHash: quote.json.quote.quoteHash },
    });
    assert.equal(signed.status, 201);
    assert.equal(signed.json.intent.signatureKind, "MOCK_SIGNATURE_NOT_CRYPTOGRAPHIC");
    const done = await req("POST", "/v1/bridge/checkouts", {
      key: KEYS.writer,
      body: {
        quoteHash: quote.json.quote.quoteHash, requireWalletIntent: true,
        walletIntent: signed.json.intent,
        provenance: {
          originChain: c.originChain, originAsset: "USDC",
          bridgeId: "fonsara-testnet-bridge-descriptor-1",
          sourceTxDescriptor: "0x" + "11".repeat(32), amountIn: 100,
        },
      },
    });
    assert.equal(done.status, 201, c.routeId);
    const paid = await req("POST", `/v1/bridge/records/${done.json.record.recordHash}/pay-refresh`, {
      key: KEYS.writer, body: {},
    });
    assert.equal(paid.status, 201);
    assert.equal(paid.json.payment.priceUsdc, 0.01);
    assert.equal(paid.json.payment.checkoutRecordHash, done.json.record.recordHash);
  }
  const chain = await req("GET", "/v1/indexer/verify", { key: KEYS.reader });
  assert.equal(chain.json.ok, true);
});
