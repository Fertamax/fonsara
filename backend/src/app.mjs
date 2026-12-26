// Fonsara backend pusat data dua jenis satu loop, staging lokal.
// Jenis satu Attested Collateral Guard, jenis dua API marketplace
// attestation refresh dengan PQ receipt digest sebagai komponen.
// Backend ini pusat datanya: refresh attestation, keputusan guard,
// record loop, registry tata kelola, indexer hash chain termasuk
// kegagalan, quorum RPC testnet fail closed, auth API key hash,
// rate limit, health, metrics, log terstruktur, request id.
//
// Batas jujur: staging lokal testnet. Backend tidak menandatangani
// pembayaran, tidak memegang private key, tidak mengirim transaksi,
// tidak menyentuh mainnet. Bridge checkout di dalam Fonsara memakai
// adapter testnet deterministik, partner anchor dan operator bridge
// UNKNOWN, quote fixture tidak memindahkan dana. Outcome purchase pada loop adalah catatan
// pemanggil, bukan bukti pembayaran yang diverifikasi backend.
// Pelanggan, payer, tester, integrator, revenue, moat nol. Harga
// attestation refresh dan pilot belum valid.

import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { CombinationLoop, attestationHash, evaluateBorrow } from "../../src/combination-loop.mjs";
import { ATTESTATION_API, buyAttestationAndBorrow } from "../../src/two-type-loop.mjs";
import { API_CATALOG } from "../../src/api-marketplace-pq.mjs";
import {
  BRIDGE_ADAPTER_ID, BRIDGE_ROUTES, confirmBridgeCheckout, connectMockWallet,
  payRefreshApiFromCheckout, quoteBridgeCheckout, signCheckoutIntentMock,
} from "../../src/bridge-checkout.mjs";
import { loadConfig } from "./config.mjs";
import { createStore } from "./store.mjs";
import { IndexerService } from "./indexer.mjs";
import { RegistryService } from "./registry.mjs";
import { AttestationService } from "./attestation.mjs";
import { QuorumRpc } from "./quorum.mjs";
import { RateLimiter, extractApiKey, ipIdentity, roleAllows, verifyApiKey } from "./auth.mjs";
import { Metrics } from "./metrics.mjs";
import {
  HttpError, bundleFromJson, jsonSafe, parseDecimalBigInt,
  requireInt, requireObject, requireString,
} from "./serialize.mjs";

const OPENAPI = JSON.parse(readFileSync(new URL("../openapi.json", import.meta.url), "utf8"));

function defaultLogger(entry) {
  process.stdout.write(`${JSON.stringify(entry)}\n`);
}

export function createBackend(overrides = {}, deps = {}) {
  const config = overrides.version && overrides.network ? overrides : loadConfig(process.env, overrides);
  const logger = deps.logger ?? defaultLogger;
  const nowMs = deps.now ?? (() => Date.now());
  const nowSecs = deps.nowSecs ?? (() => Math.floor(nowMs() / 1000));
  const store = deps.store ?? createStore({
    backend: config.storeBackend, path: config.storePath,
    logger: (entry) => logger({ ts: new Date(nowMs()).toISOString(), ...entry }),
  });
  const metrics = new Metrics({ store, now: nowMs });
  const indexer = new IndexerService(store, {
    now: nowMs,
    onRecord: (record) => metrics.inc("fonsara_indexer_records_total", { type: record.type, outcome: record.outcome }),
  });
  const registry = new RegistryService(store, indexer, { nowSecs });
  const attestation = new AttestationService(store, indexer, registry, config, { nowSecs });
  const quorum = new QuorumRpc(config, indexer, { fetchImpl: deps.fetchImpl ?? fetch });
  const rateLimiter = new RateLimiter({
    max: config.rateLimitMax, windowMs: config.rateLimitWindowMs, now: nowMs, store,
  });
  const guardConfig = config.guardConfigured ? {
    assetContract: config.assetContract,
    trustRootPublicKeyHex: config.trustRootPublicKeyHex,
    allowedOrigins: config.allowedOrigins,
  } : null;

  function requireGuardConfigured() {
    if (!guardConfig) {
      throw new HttpError(503, "guard_not_configured",
        "trust root, asset contract, and allowed origins must be configured before guard or attestation endpoints open");
    }
  }

  function resolveBundle(body, recordType, actor, requestId) {
    if (body.bundle) return bundleFromJson(body.bundle);
    if (body.attestationHash) {
      const hash = requireString(body.attestationHash, "attestationHash", { maxLength: 64 });
      const stored = attestation.getByHash(hash);
      if (!stored) {
        indexer.record({ type: recordType, outcome: "bundle_not_found", actor, requestId, subject: hash, detail: {} });
        throw new HttpError(404, "attestation_not_found", `attestation ${hash} not found in pusat data`);
      }
      return bundleFromJson(stored.bundle);
    }
    throw new HttpError(400, "bundle_required", "body must carry bundle or attestationHash");
  }

  // --- Handler ---

  const handlers = {
    health() {
      return {
        status: 200,
        body: {
          status: config.guardConfigured && config.apiKeys.length ? "ok" : "degraded",
          version: config.version,
          network: config.network,
          store: store.kind,
          guardConfigured: config.guardConfigured,
          authConfigured: config.apiKeys.length > 0,
          dataPlane: config.guardConfigured && config.apiKeys.length ? "beta_testnet_open" : "closed",
          indexer: { records: indexer.count, head: indexer.head },
          customers: 0,
          payerMoat: "zero external payer, zero moat, price unvalidated",
        },
      };
    },
    ready() {
      const chain = indexer.verify();
      const reasons = [];
      if (!config.apiKeys.length) reasons.push("auth_not_configured");
      if (!config.guardConfigured) reasons.push("guard_not_configured");
      if (!chain.ok) reasons.push("indexer_chain_broken");
      return {
        status: reasons.length ? 503 : 200,
        body: { ready: reasons.length === 0, reasons, indexer: chain, store: store.kind },
      };
    },
    openapi() {
      return { status: 200, body: OPENAPI };
    },
    metrics() {
      return {
        status: 200,
        contentType: "text/plain; version=0.0.4",
        raw: metrics.render({
          fonsara_indexer_records: indexer.count,
          fonsara_registry_entries: store.list("registry").length,
          fonsara_attestations_stored: store.list("attestations").length,
        }),
      };
    },
    catalog() {
      return {
        status: 200,
        body: {
          network: config.network,
          items: [ATTESTATION_API, ...API_CATALOG],
          customers: 0,
          priceNote: "0.01 USDC testnet and 499 dollars per month pilot are unvalidated hypotheses",
        },
      };
    },

    refreshAttestation(ctx) {
      requireGuardConfigured();
      const bundle = bundleFromJson(requireObject(ctx.body.bundle, "bundle"));
      const sellerId = ctx.body.sellerId ?? null;
      if (sellerId !== null) {
        requireString(sellerId, "sellerId", { maxLength: 128 });
        const seller = registry.get(sellerId);
        if (!seller || seller.kind !== "seller" || seller.effectiveStatus !== "active") {
          const hash = attestationHash(bundle.attestation);
          indexer.record({
            type: "attestation_refresh", outcome: "rejected", actor: ctx.actor, requestId: ctx.requestId,
            subject: hash, detail: { sellerId, reasons: ["seller_not_active"] },
          });
          metrics.inc("fonsara_attestation_refresh_total", { result: "rejected" });
          return { status: 422, body: { accepted: false, attestationHash: hash, reasons: ["seller_not_active"] } };
        }
      }
      const result = attestation.refresh(bundle, { sellerId, actor: ctx.actor, requestId: ctx.requestId });
      metrics.inc("fonsara_attestation_refresh_total", { result: result.accepted ? (result.duplicate ? "duplicate" : "accepted") : "rejected" });
      if (!result.accepted) {
        return {
          status: 422,
          body: { accepted: false, attestationHash: result.attestationHash, reasons: result.reasons, checks: result.checks },
        };
      }
      const { record } = result;
      return {
        status: result.duplicate ? 200 : 201,
        body: {
          accepted: true, duplicate: result.duplicate,
          attestationHash: record.attestationHash, assetContract: record.assetContract,
          attestorId: record.attestorId, sellerId: record.sellerId,
          issuedAt: record.issuedAt, expiresAt: record.expiresAt, receivedAt: record.receivedAt,
        },
      };
    },
    latestAttestation(ctx) {
      const assetContract = ctx.query.get("assetContract") ?? config.assetContract;
      if (!assetContract) throw new HttpError(400, "asset_required", "assetContract query or configured asset is required");
      const latest = attestation.latest(assetContract);
      if (!latest) throw new HttpError(404, "attestation_not_found", `no attestation stored for ${assetContract}`);
      return { status: 200, body: latest };
    },
    getAttestation(ctx) {
      const record = attestation.getByHash(ctx.params.hash);
      if (!record) throw new HttpError(404, "attestation_not_found", `attestation ${ctx.params.hash} not found`);
      const now = nowSecs();
      return { status: 200, body: { ...record, ageSecs: now - record.issuedAt, fresh: now <= record.expiresAt } };
    },

    guardDecision(ctx) {
      requireGuardConfigured();
      const bundle = resolveBundle(ctx.body, "guard_decision", ctx.actor, ctx.requestId);
      const borrowerId = requireString(ctx.body.borrowerId, "borrowerId", { maxLength: 128 });
      const request = {
        borrowerId,
        collateralBaseUnits: parseDecimalBigInt(ctx.body.collateralBaseUnits, "collateralBaseUnits"),
        existingDebtScaled: parseDecimalBigInt(ctx.body.existingDebtScaled ?? "0", "existingDebtScaled"),
        borrowAmountScaled: parseDecimalBigInt(ctx.body.borrowAmountScaled, "borrowAmountScaled"),
      };
      let decision;
      try {
        decision = evaluateBorrow(guardConfig, bundle, request, nowSecs());
      } catch (error) {
        indexer.record({
          type: "guard_decision", outcome: "rejected_validation", actor: ctx.actor,
          requestId: ctx.requestId, subject: null, detail: { borrowerId, reason: error.message },
        });
        throw new HttpError(400, "invalid_bundle", error.message);
      }
      const attHash = attestationHash(bundle.attestation);
      const stored = {
        decisionHash: decision.decisionHash,
        borrowerId,
        attestationHash: attHash,
        open: decision.open,
        reasons: decision.reasons,
        actions: decision.actions,
        evaluatedAt: decision.evaluatedAt,
        request: {
          collateralBaseUnits: request.collateralBaseUnits.toString(),
          existingDebtScaled: request.existingDebtScaled.toString(),
          borrowAmountScaled: request.borrowAmountScaled.toString(),
        },
        decision: jsonSafe(decision),
      };
      store.put("decisions", decision.decisionHash, stored);
      indexer.record({
        type: "guard_decision", outcome: decision.open ? "open" : "closed",
        actor: ctx.actor, requestId: ctx.requestId, subject: decision.decisionHash,
        detail: { borrowerId, attestationHash: attHash, reasons: decision.reasons },
      });
      metrics.inc("fonsara_guard_decisions_total", { open: String(decision.open) });
      return { status: 201, body: stored };
    },
    getDecision(ctx) {
      const stored = store.get("decisions", ctx.params.hash);
      if (!stored) throw new HttpError(404, "decision_not_found", `decision ${ctx.params.hash} not found`);
      return { status: 200, body: stored };
    },
    listDecisions(ctx) {
      const limit = Math.min(Math.max(1, Number(ctx.query.get("limit") ?? 50) || 50), 500);
      const all = store.list("decisions").sort((a, b) => b.evaluatedAt - a.evaluatedAt);
      return { status: 200, body: { decisions: all.slice(0, limit), total: all.length } };
    },

    loopBuyAndBorrow(ctx) {
      requireGuardConfigured();
      const bundle = resolveBundle(ctx.body, "loop_record", ctx.actor, ctx.requestId);
      const borrowerId = requireString(ctx.body.borrowerId, "borrowerId", { maxLength: 128 });
      const amountScaled = parseDecimalBigInt(ctx.body.amountScaled, "amountScaled");
      const collateral = parseDecimalBigInt(ctx.body.collateralBaseUnits, "collateralBaseUnits");
      const existingDebt = parseDecimalBigInt(ctx.body.existingDebtScaled ?? "0", "existingDebtScaled");
      const purchase = requireObject(ctx.body.purchase, "purchase");
      requireString(purchase.provenanceVerdict, "purchase.provenanceVerdict", { maxLength: 32 });
      if (purchase.paymentHash !== null && purchase.paymentHash !== undefined
        && !/^[0-9a-f]{64}$/i.test(purchase.paymentHash)) {
        throw new HttpError(400, "invalid_payment_hash", "purchase.paymentHash must be 64 hex or null");
      }
      requireInt(purchase.elapsedMs, "purchase.elapsedMs");
      requireInt(purchase.nonce, "purchase.nonce");
      requireString(purchase.payer, "purchase.payer", { maxLength: 128 });
      requireString(purchase.payTo, "purchase.payTo", { maxLength: 128 });
      const loop = new CombinationLoop(guardConfig);
      if (collateral > 0n) loop.deposit(collateral);
      loop.position.debtScaled = existingDebt;
      let result;
      try {
        result = buyAttestationAndBorrow({
          loop, bundle, borrowerId, amountScaled, now: nowSecs(),
          purchase: { ...purchase, paymentHash: purchase.paymentHash ?? null },
        });
      } catch (error) {
        indexer.record({
          type: "loop_record", outcome: "rejected_validation", actor: ctx.actor,
          requestId: ctx.requestId, subject: null, detail: { borrowerId, reason: error.message },
        });
        throw new HttpError(400, "invalid_loop_request", error.message);
      }
      const stored = {
        ...jsonSafe(result),
        borrowerId,
        attestationHash: result.attestationHash ?? attestationHash(bundle.attestation),
        recordedAt: nowSecs(),
        purchaseNote: "purchase outcome is caller recorded, backend did not sign or verify payment settlement",
      };
      store.put("loop_records", result.digest, stored);
      indexer.record({
        type: "loop_record", outcome: result.outcome, actor: ctx.actor,
        requestId: ctx.requestId, subject: result.digest,
        detail: {
          borrowerId, borrowOpen: result.borrowOpen,
          paymentHash: result.paymentHash ?? null,
          attestationHash: stored.attestationHash,
          guardDecisionHash: result.guardDecisionHash ?? null,
          reasons: result.reasons ?? [],
        },
      });
      metrics.inc("fonsara_loop_records_total", { outcome: result.outcome });
      return { status: 201, body: stored };
    },
    getLoopRecord(ctx) {
      const stored = store.get("loop_records", ctx.params.digest);
      if (!stored) throw new HttpError(404, "loop_record_not_found", `loop record ${ctx.params.digest} not found`);
      return { status: 200, body: stored };
    },
    listLoopRecords(ctx) {
      const limit = Math.min(Math.max(1, Number(ctx.query.get("limit") ?? 50) || 50), 500);
      const all = store.list("loop_records").sort((a, b) => b.recordedAt - a.recordedAt);
      return { status: 200, body: { records: all.slice(0, limit), total: all.length } };
    },


    bridgeRoutes() {
      return {
        status: 200,
        body: {
          adapterId: BRIDGE_ADAPTER_ID,
          adapterMode: "deterministic_testnet_fixture",
          network: "stellar:testnet",
          routes: Object.values(BRIDGE_ROUTES),
          realBridgeExecuted: false,
          mainnetClaimed: false,
          note: "Checkout lives inside Fonsara. Anchor partner, bridge operator, live rate, and settlement are UNKNOWN. Fixture quotes move no funds.",
        },
      };
    },
    bridgeWalletConnect(ctx) {
      const wallet = connectMockWallet({ label: ctx.body.label ?? "staging-user" });
      store.put("bridge_wallets", wallet.addressDescriptor, wallet);
      indexer.record({
        type: "bridge_checkout", outcome: "wallet_connected_mock_non_custody", actor: ctx.actor,
        requestId: ctx.requestId, subject: wallet.addressDescriptor,
        detail: { noCredentialAsked: true, realWalletConnected: false },
      });
      return { status: 201, body: wallet };
    },
    bridgeWalletSign(ctx) {
      const addressDescriptor = requireString(ctx.body.addressDescriptor, "addressDescriptor", { maxLength: 128 });
      const quoteHash = requireString(ctx.body.quoteHash, "quoteHash", { maxLength: 64 });
      const wallet = store.get("bridge_wallets", addressDescriptor);
      const quote = store.get("bridge_quotes", quoteHash);
      const result = signCheckoutIntentMock({ wallet, quote, now: nowSecs() });
      indexer.record({
        type: "bridge_checkout",
        outcome: result.ok ? "wallet_intent_signed_mock" : "wallet_intent_blocked_unknown",
        actor: ctx.actor, requestId: ctx.requestId, subject: quoteHash,
        detail: result.ok
          ? { addressDescriptor, signatureKind: result.intent.signatureKind }
          : { reasons: result.reasons },
      });
      return { status: result.ok ? 201 : 422, body: result };
    },
    bridgeQuote(ctx) {
      const result = quoteBridgeCheckout({
        routeId: ctx.body.routeId,
        amountIn: typeof ctx.body.amountIn === "string" ? Number(ctx.body.amountIn) : ctx.body.amountIn,
        maxSlippageBps: ctx.body.maxSlippageBps ?? 100,
        destinationAsset: ctx.body.destinationAsset ?? "USDC",
        destinationChain: ctx.body.destinationChain ?? "stellar:testnet",
        adapterState: ctx.body.adapterState ?? "simulated_ready",
        now: nowSecs(),
        nonce: ctx.body.nonce ?? ctx.requestId,
      });
      if (!result.ok) {
        indexer.record({
          type: "bridge_checkout", outcome: "quote_blocked_unknown", actor: ctx.actor,
          requestId: ctx.requestId, subject: null,
          detail: { routeId: ctx.body.routeId ?? null, reasons: result.reasons },
        });
        metrics.inc("fonsara_bridge_checkouts_total", { result: "quote_blocked_unknown" });
        return { status: 422, body: result };
      }
      store.put("bridge_quotes", result.quote.quoteHash, result.quote);
      indexer.record({
        type: "bridge_checkout", outcome: "quoted_simulated_testnet", actor: ctx.actor,
        requestId: ctx.requestId, subject: result.quote.quoteHash,
        detail: {
          routeId: result.quote.routeId, amountIn: result.quote.amountIn,
          netDest: result.quote.netDest, expiresAt: result.quote.expiresAt,
        },
      });
      metrics.inc("fonsara_bridge_checkouts_total", { result: "quoted_simulated_testnet" });
      return { status: 201, body: result };
    },
    bridgeCheckout(ctx) {
      const quoteHash = requireString(ctx.body.quoteHash, "quoteHash", { maxLength: 64 });
      const quote = store.get("bridge_quotes", quoteHash);
      if (!quote) {
        indexer.record({
          type: "bridge_checkout", outcome: "confirm_blocked_unknown", actor: ctx.actor,
          requestId: ctx.requestId, subject: quoteHash,
          detail: { reasons: ["quote_not_found_UNKNOWN"] },
        });
        return {
          status: 422,
          body: {
            ok: false, status: "BLOCKED_UNKNOWN", reasons: ["quote_not_found_UNKNOWN"],
            realBridgeExecuted: false, mainnetClaimed: false, bridgeSignatures: 0,
          },
        };
      }
      const result = confirmBridgeCheckout({
        quote,
        provenance: ctx.body.provenance ?? null,
        adapterState: ctx.body.adapterState ?? "simulated_ready",
        walletIntent: ctx.body.walletIntent ?? null,
        requireWalletIntent: ctx.body.requireWalletIntent === true,
        now: nowSecs(),
      });
      if (!result.ok) {
        indexer.record({
          type: "bridge_checkout", outcome: "confirm_blocked_unknown", actor: ctx.actor,
          requestId: ctx.requestId, subject: quoteHash,
          detail: { routeId: quote.routeId, reasons: result.reasons },
        });
        metrics.inc("fonsara_bridge_checkouts_total", { result: "confirm_blocked_unknown" });
        return { status: 422, body: result };
      }
      store.put("bridge_records", result.record.recordHash, result.record);
      indexer.record({
        type: "bridge_checkout", outcome: "completed_simulated_testnet", actor: ctx.actor,
        requestId: ctx.requestId, subject: result.record.recordHash,
        detail: {
          routeId: result.record.routeId, quoteHash,
          provenanceHash: result.record.provenanceHash,
          provenanceStatus: result.record.provenanceStatus,
        },
      });
      metrics.inc("fonsara_bridge_checkouts_total", { result: "completed_simulated_testnet" });
      return { status: 201, body: result };
    },
    bridgePayRefresh(ctx) {
      const record = store.get("bridge_records", ctx.params.hash);
      const result = payRefreshApiFromCheckout({
        record,
        priceUsdc: typeof ctx.body.priceUsdc === "string" ? Number(ctx.body.priceUsdc) : (ctx.body.priceUsdc ?? undefined),
        now: nowSecs(),
      });
      if (!result.ok) {
        indexer.record({
          type: "bridge_checkout", outcome: "refresh_payment_blocked_unknown", actor: ctx.actor,
          requestId: ctx.requestId, subject: ctx.params.hash,
          detail: { reasons: result.reasons },
        });
        return { status: 422, body: result };
      }
      store.put("bridge_refresh_payments", result.payment.paymentHash, result.payment);
      indexer.record({
        type: "bridge_checkout", outcome: "refresh_paid_simulated_testnet", actor: ctx.actor,
        requestId: ctx.requestId, subject: result.payment.paymentHash,
        detail: {
          checkoutRecordHash: result.payment.checkoutRecordHash,
          priceUsdc: result.payment.priceUsdc,
          remainingDest: result.payment.remainingDest,
        },
      });
      metrics.inc("fonsara_bridge_checkouts_total", { result: "refresh_paid_simulated_testnet" });
      return { status: 201, body: result };
    },
    listBridgeRecords(ctx) {
      const limit = Math.min(Math.max(1, Number(ctx.query.get("limit") ?? 50) || 50), 500);
      const all = store.list("bridge_records").sort((a, b) => b.confirmedAt - a.confirmedAt);
      return { status: 200, body: { records: all.slice(0, limit), total: all.length } };
    },
    getBridgeRecord(ctx) {
      const stored = store.get("bridge_records", ctx.params.hash);
      if (!stored) throw new HttpError(404, "bridge_record_not_found", `bridge record ${ctx.params.hash} not found`);
      return { status: 200, body: stored };
    },

    listRegistry(ctx) {
      return {
        status: 200,
        body: { entries: registry.list({ kind: ctx.query.get("kind"), status: ctx.query.get("status") }) },
      };
    },
    getRegistry(ctx) {
      const entry = registry.get(ctx.params.id);
      if (!entry) throw new HttpError(404, "registry_entry_not_found", `registry entry ${ctx.params.id} not found`);
      return { status: 200, body: entry };
    },
    createRegistry(ctx) {
      return { status: 201, body: registry.create(ctx.body, ctx.actor, ctx.requestId) };
    },
    rotateRegistry(ctx) {
      return { status: 200, body: registry.rotate(ctx.params.id, ctx.body, ctx.actor, ctx.requestId) };
    },
    revokeRegistry(ctx) {
      return { status: 200, body: registry.revoke(ctx.params.id, ctx.body, ctx.actor, ctx.requestId) };
    },
    expireSweep(ctx) {
      return { status: 200, body: registry.expireSweep(ctx.actor, ctx.requestId) };
    },
    registryAudit(ctx) {
      const limit = Number(ctx.query.get("limit") ?? 100) || 100;
      return { status: 200, body: { audit: registry.audit({ limit, subject: ctx.query.get("subject") }) } };
    },

    listIndexer(ctx) {
      const records = indexer.list({
        limit: Number(ctx.query.get("limit") ?? 50) || 50,
        type: ctx.query.get("type"),
        outcome: ctx.query.get("outcome"),
        afterSeq: Number(ctx.query.get("afterSeq") ?? 0) || 0,
      });
      return { status: 200, body: { records, head: indexer.head, total: indexer.count } };
    },
    verifyIndexer() {
      const chain = indexer.verify();
      return { status: chain.ok ? 200 : 500, body: chain };
    },
    indexerHead() {
      return { status: 200, body: { head: indexer.head, records: indexer.count } };
    },

    async rpcQuorum(ctx) {
      const method = requireString(ctx.body.method, "method", { maxLength: 64 });
      const result = await quorum.call(method, ctx.body.params ?? {}, { actor: ctx.actor, requestId: ctx.requestId });
      metrics.inc("fonsara_rpc_quorum_total", { result: result.ok ? "quorum_reached" : "failed_closed" });
      return { status: result.ok ? 200 : 503, body: result };
    },
    async rpcHealth(ctx) {
      const result = await quorum.call("getHealth", {}, { actor: ctx.actor, requestId: ctx.requestId });
      metrics.inc("fonsara_rpc_quorum_total", { result: result.ok ? "quorum_reached" : "failed_closed" });
      return { status: result.ok ? 200 : 503, body: result };
    },
  };

  // [method, template, role atau null untuk publik, handler, idempoten]
  const routes = [
    ["GET", "/healthz", null, handlers.health],
    ["GET", "/readyz", null, handlers.ready],
    ["GET", "/openapi.json", null, handlers.openapi],
    ["GET", "/metrics", "reader", handlers.metrics],
    ["GET", "/v1/catalog", "reader", handlers.catalog],
    ["POST", "/v1/attestations/refresh", "writer", handlers.refreshAttestation, true],
    ["GET", "/v1/attestations/latest", "reader", handlers.latestAttestation],
    ["GET", "/v1/attestations/:hash", "reader", handlers.getAttestation],
    ["POST", "/v1/guard/decisions", "writer", handlers.guardDecision, true],
    ["GET", "/v1/guard/decisions", "reader", handlers.listDecisions],
    ["GET", "/v1/guard/decisions/:hash", "reader", handlers.getDecision],
    ["POST", "/v1/loop/buy-and-borrow", "writer", handlers.loopBuyAndBorrow, true],
    ["GET", "/v1/loop/records", "reader", handlers.listLoopRecords],
    ["GET", "/v1/loop/records/:digest", "reader", handlers.getLoopRecord],
    ["GET", "/v1/bridge/routes", "reader", handlers.bridgeRoutes],
    ["POST", "/v1/bridge/wallet/connect", "writer", handlers.bridgeWalletConnect],
    ["POST", "/v1/bridge/wallet/sign-intent", "writer", handlers.bridgeWalletSign, true],
    ["POST", "/v1/bridge/quotes", "writer", handlers.bridgeQuote, true],
    ["POST", "/v1/bridge/checkouts", "writer", handlers.bridgeCheckout, true],
    ["GET", "/v1/bridge/records", "reader", handlers.listBridgeRecords],
    ["GET", "/v1/bridge/records/:hash", "reader", handlers.getBridgeRecord],
    ["POST", "/v1/bridge/records/:hash/pay-refresh", "writer", handlers.bridgePayRefresh, true],
    ["GET", "/v1/registry/entries", "reader", handlers.listRegistry],
    ["POST", "/v1/registry/entries", "admin", handlers.createRegistry],
    ["GET", "/v1/registry/entries/:id", "reader", handlers.getRegistry],
    ["POST", "/v1/registry/entries/:id/rotate", "admin", handlers.rotateRegistry],
    ["POST", "/v1/registry/entries/:id/revoke", "admin", handlers.revokeRegistry],
    ["POST", "/v1/registry/expire-sweep", "admin", handlers.expireSweep],
    ["GET", "/v1/registry/audit", "admin", handlers.registryAudit],
    ["GET", "/v1/indexer/records", "reader", handlers.listIndexer],
    ["GET", "/v1/indexer/verify", "reader", handlers.verifyIndexer],
    ["GET", "/v1/indexer/head", "reader", handlers.indexerHead],
    ["POST", "/v1/rpc/quorum", "writer", handlers.rpcQuorum],
    ["GET", "/v1/rpc/health", "reader", handlers.rpcHealth],
  ].map(([method, template, role, handler, idempotent]) => ({
    method, template, role, handler, idempotent: Boolean(idempotent),
    regex: new RegExp(`^${template.replace(/:[a-zA-Z]+/g, "([^/]+)")}$`),
    paramNames: [...template.matchAll(/:([a-zA-Z]+)/g)].map((m) => m[1]),
  }));

  async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > config.bodyLimitBytes) {
        throw new HttpError(413, "body_too_large", `body exceeds ${config.bodyLimitBytes} bytes`);
      }
      chunks.push(chunk);
    }
    if (!chunks.length) return {};
    const contentType = req.headers["content-type"] ?? "";
    if (!contentType.includes("application/json")) {
      throw new HttpError(415, "unsupported_media_type", "content-type must be application/json");
    }
    try {
      const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      return requireObject(parsed, "body");
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(400, "invalid_json", "body is not valid JSON");
    }
  }

  function send(res, status, payload, { contentType = "application/json", requestId, extraHeaders = {} } = {}) {
    const raw = payload.raw ?? JSON.stringify(payload.body ?? payload);
    res.writeHead(status, {
      "content-type": contentType,
      "x-content-type-options": "nosniff",
      "cache-control": "no-store",
      "x-request-id": requestId,
      ...extraHeaders,
    });
    res.end(raw);
  }

  async function handle(req, res) {
    const started = nowMs();
    const incomingId = req.headers["x-request-id"];
    const requestId = typeof incomingId === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(incomingId)
      ? incomingId : randomUUID();
    const url = new URL(req.url, "http://localhost");
    let route = null;
    let params = {};
    for (const candidate of routes) {
      if (candidate.method !== req.method) continue;
      const match = url.pathname.match(candidate.regex);
      if (match) {
        route = candidate;
        params = Object.fromEntries(candidate.paramNames.map((name, i) => [name, decodeURIComponent(match[i + 1])]));
        break;
      }
    }
    const routeLabel = route ? route.template : "unmatched";
    let status = 500;
    let actor = null;
    try {
      if (!route) {
        const pathKnown = routes.some((c) => c.regex.test(url.pathname));
        throw new HttpError(pathKnown ? 405 : 404, pathKnown ? "method_not_allowed" : "not_found",
          pathKnown ? "method not allowed for this path" : "path not found");
      }
      const presentedKey = extractApiKey(req);
      const identity = presentedKey ? verifyApiKey(presentedKey, config.apiKeys) : null;
      actor = identity?.id ?? null;
      if (route.template !== "/healthz") {
        const limit = rateLimiter.check(actor ? `key:${actor}:${ipIdentity(req)}` : ipIdentity(req));
        if (!limit.allowed) {
          if (limit.firstBreach) {
            indexer.record({
              type: "rate_limited", outcome: "limit_exceeded", actor, requestId,
              subject: route.template, detail: { limit: limit.limit, windowMs: config.rateLimitWindowMs },
            });
          }
          metrics.inc("fonsara_rate_limited_total", { route: route.template });
          send(res, 429, { body: { error: { code: "rate_limited", message: "rate limit exceeded", requestId } } },
            { requestId, extraHeaders: { "retry-after": String(limit.retryAfterSecs) } });
          status = 429;
          return;
        }
      }
      if (route.role) {
        if (!config.apiKeys.length) {
          throw new HttpError(503, "auth_not_configured", "no API keys configured, protected endpoints are closed");
        }
        if (!identity) {
          indexer.record({
            type: "auth_failure", outcome: presentedKey ? "invalid_key" : "missing_key",
            actor: null, requestId, subject: route.template, detail: { method: req.method },
          });
          metrics.inc("fonsara_auth_failures_total", { reason: presentedKey ? "invalid_key" : "missing_key" });
          throw new HttpError(401, "unauthorized", "valid API key required");
        }
        if (!roleAllows(identity.role, route.role)) {
          indexer.record({
            type: "auth_failure", outcome: "insufficient_role", actor, requestId,
            subject: route.template, detail: { method: req.method, role: identity.role, required: route.role },
          });
          metrics.inc("fonsara_auth_failures_total", { reason: "insufficient_role" });
          throw new HttpError(403, "forbidden", `role ${route.role} required`);
        }
      }
      const body = req.method === "POST" ? await readBody(req) : {};
      const ctx = { req, params, query: url.searchParams, body, actor, requestId };

      const idempotencyKey = req.headers["idempotency-key"];
      if (route.idempotent && typeof idempotencyKey === "string" && idempotencyKey) {
        if (idempotencyKey.length > 256) throw new HttpError(400, "invalid_idempotency_key", "idempotency-key too long");
        const storeKey = `${actor}:${req.method}:${url.pathname}:${idempotencyKey}`;
        const canonical = (v) => Array.isArray(v) ? v.map(canonical) : (v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])])) : v);
        const requestHash = createHash("sha256").update(JSON.stringify(canonical(body))).digest("hex");
        const prior = store.get("idempotency", storeKey);
        if (prior) {
          if (prior.requestHash !== requestHash) {
            throw new HttpError(409, "idempotency_key_reused", "idempotency-key was used with a different body");
          }
          send(res, prior.status, { body: prior.body },
            { requestId, extraHeaders: { "idempotent-replay": "true" } });
          status = prior.status;
          return;
        }
        const result = await route.handler(ctx);
        store.put("idempotency", storeKey, { requestHash, status: result.status, body: result.body });
        send(res, result.status, result, { requestId, contentType: result.contentType ?? "application/json" });
        status = result.status;
        return;
      }

      const result = await route.handler(ctx);
      send(res, result.status, result, { requestId, contentType: result.contentType ?? "application/json" });
      status = result.status;
    } catch (error) {
      if (error instanceof HttpError) {
        status = error.status;
        send(res, status, {
          body: { error: { code: error.code, message: error.message, requestId, ...(error.detail ? { detail: error.detail } : {}) } },
        }, { requestId });
      } else {
        status = 500;
        logger({ ts: new Date(nowMs()).toISOString(), level: "error", msg: "unhandled_error", requestId, route: routeLabel, error: error.message });
        send(res, 500, { body: { error: { code: "internal_error", message: "internal error", requestId } } }, { requestId });
      }
    } finally {
      const durationMs = Math.max(0, nowMs() - started);
      metrics.inc("fonsara_http_requests_total", { method: req.method, route: routeLabel, status: String(status) });
      metrics.observeDuration(durationMs);
      metrics.flush();
      if (config.logLevel !== "silent") {
        logger({
          ts: new Date(nowMs()).toISOString(), level: status >= 500 ? "error" : "info",
          msg: "http_request", requestId, method: req.method, route: routeLabel,
          status, durationMs, actor,
        });
      }
    }
  }

  const server = createServer((req, res) => {
    handle(req, res).catch((error) => {
      logger({ ts: new Date(nowMs()).toISOString(), level: "error", msg: "handler_crash", error: error.message });
      if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { code: "internal_error", message: "internal error" } }));
    });
  });

  return {
    config, store, indexer, registry, attestation, quorum, metrics, server,
    listen(port = config.port, host = config.host) {
      return new Promise((resolve) => {
        server.listen(port, host, () => resolve(server.address()));
      });
    },
    close() {
      return new Promise((resolve) => {
        server.close(() => { store.close(); resolve(); });
        server.closeAllConnections?.();
      });
    },
  };
}
