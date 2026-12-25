// Fonsara payment indexer and merchant dashboard data.
//
// Every payment-relevant event the guard produces is appended to a
// hash-chained JSONL log: verdicts, settlements, anchors, idempotency
// rejections (replays), and governance rejections (daily limit). The
// chain makes silent edits detectable, the JSONL file is the durable
// record, and merchantSummary() turns the same events into the numbers
// a merchant dashboard shows: settled total per asset, blocked count,
// replays rejected, governance rejections, anchor count.
//
// Scope honesty: this is a local indexer over events Fonsara itself
// recorded. It is not a chain indexer, it does not read Horizon or RPC,
// and an "anchor" event here records an anchor reference the caller
// supplies; whether that anchor exists onchain is proven elsewhere or
// not at all, and the event carries an explicit onchain flag so the
// dashboard can never present a local hash as an onchain anchor.
// No secrets: events carrying secret-looking fields are refused.

import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { createHash } from "node:crypto";
import { canonicalJson } from "./util.mjs";
import { parseStrictAmount } from "./policy.mjs";

export const INDEXER_VERSION = "2026-12-24.1";
export const INDEXER_EVENT_TYPES = [
  "verdict",
  "settlement",
  "anchor",
  "idempotency-rejection",
  "governance-rejection",
];
const GENESIS_HASH = "0".repeat(64);
const SECRET_FIELD = /secret|private|seed|password|mnemonic/i;

function sha256Hex(text) {
  return createHash("sha256").update(text).digest("hex");
}

function assertNoSecrets(value, path = "event") {
  if (!value || typeof value !== "object") return;
  for (const [field, inner] of Object.entries(value)) {
    if (SECRET_FIELD.test(field)) {
      throw new Error(`indexer refuses secret-looking field ${path}.${field}`);
    }
    assertNoSecrets(inner, `${path}.${field}`);
  }
}

export class PaymentIndexer {
  // With filePath, events append to that JSONL file and any existing
  // events are loaded first so the hash chain continues across restarts.
  // A corrupt existing line throws instead of silently restarting the
  // chain, because a restarted chain would hide the corruption.
  constructor({ filePath = null, now = () => Date.now() } = {}) {
    this.filePath = filePath;
    this.now = now;
    this.events = [];
    if (filePath && existsSync(filePath)) {
      const loaded = PaymentIndexer.readJsonl(filePath);
      const check = PaymentIndexer.verifyChain(loaded);
      if (!check.ok) {
        throw new Error(
          `existing indexer log ${filePath} fails hash chain verification at seq ${check.atSeq}: ${check.reason}`,
        );
      }
      this.events = loaded;
    }
  }

  static readJsonl(filePath) {
    const text = readFileSync(filePath, "utf8");
    return text
      .split("\n")
      .filter((line) => line.trim().length > 0)
      .map((line, index) => {
        try {
          return JSON.parse(line);
        } catch {
          throw new Error(`indexer log ${filePath} line ${index + 1} is not valid JSON`);
        }
      });
  }

  static verifyChain(events) {
    let prevHash = GENESIS_HASH;
    for (let i = 0; i < events.length; i += 1) {
      const event = events[i];
      if (event.seq !== i + 1) {
        return { ok: false, atSeq: event.seq ?? i + 1, reason: "sequence gap" };
      }
      if (event.prevHash !== prevHash) {
        return { ok: false, atSeq: event.seq, reason: "prevHash does not match previous event hash" };
      }
      const { hash, ...unsigned } = event;
      if (sha256Hex(canonicalJson(unsigned)) !== hash) {
        return { ok: false, atSeq: event.seq, reason: "event hash mismatch, event was modified" };
      }
      prevHash = hash;
    }
    return { ok: true, events: events.length, head: prevHash };
  }

  get head() {
    return this.events.length ? this.events[this.events.length - 1].hash : GENESIS_HASH;
  }

  verify(events = this.events) {
    return PaymentIndexer.verifyChain(events);
  }

  // Record one event. Required: type (one of INDEXER_EVENT_TYPES).
  // Recognized fields: verdict, status, asset, payTo (alias payee),
  // resource, endpoint, amount (base-unit string), nonce, digest, key,
  // settlementHash, anchorHash, onchain, reasons. Unknown extra fields
  // are kept, secret-looking fields are refused.
  record(input) {
    if (!input || typeof input !== "object") throw new Error("indexer event must be an object");
    if (!INDEXER_EVENT_TYPES.includes(input.type)) {
      throw new Error(
        `unknown indexer event type ${JSON.stringify(input.type)}, expected one of ${INDEXER_EVENT_TYPES.join(", ")}`,
      );
    }
    assertNoSecrets(input);
    const { payee, ...rest } = input;
    const event = {
      ...rest,
      payTo: input.payTo ?? payee ?? null,
      seq: this.events.length + 1,
      at: input.at ?? new Date(this.now()).toISOString(),
      prevHash: this.head,
    };
    if (event.amount != null) event.amount = String(event.amount);
    event.hash = sha256Hex(canonicalJson(event));
    this.events.push(event);
    if (this.filePath) {
      mkdirSync(dirname(this.filePath), { recursive: true });
      appendFileSync(this.filePath, `${JSON.stringify(event)}\n`, "utf8");
    }
    return event;
  }

  // Filter recorded events. payee and payTo are the same filter; status
  // matches either the status field or the verdict field, so a dashboard
  // can ask for status BLOCKED or status settled in one call shape.
  query({ payee = null, payTo = null, asset = null, status = null, type = null, resource = null } = {}) {
    const wantedPayee = payTo ?? payee;
    return this.events.filter((event) => {
      if (wantedPayee != null && event.payTo !== wantedPayee) return false;
      if (asset != null && event.asset !== asset) return false;
      if (type != null && event.type !== type) return false;
      if (resource != null && event.resource !== resource) return false;
      if (status != null && event.status !== status && event.verdict !== status) return false;
      return true;
    });
  }

  // The merchant dashboard numbers, computed only from recorded events.
  // Pass a payee to scope the summary to one merchant; omit it for all.
  merchantSummary(payee = null) {
    const events = payee == null ? this.events : this.query({ payee });
    const settledByAsset = new Map();
    const settledCountByAsset = new Map();
    const verdictCounts = { ALLOWED: 0, BLOCKED: 0 };
    let settledCount = 0;
    let replayRejectedCount = 0;
    let governanceRejectedCount = 0;
    let anchorCount = 0;
    let onchainAnchorCount = 0;
    for (const event of events) {
      if (event.type === "verdict" && event.verdict in verdictCounts) {
        verdictCounts[event.verdict] += 1;
      } else if (event.type === "settlement") {
        settledCount += 1;
        const amount = parseStrictAmount(event.amount) ?? 0n;
        const asset = event.asset ?? "unknown";
        settledByAsset.set(asset, (settledByAsset.get(asset) ?? 0n) + amount);
        settledCountByAsset.set(asset, (settledCountByAsset.get(asset) ?? 0) + 1);
      } else if (event.type === "idempotency-rejection") {
        replayRejectedCount += 1;
      } else if (event.type === "governance-rejection") {
        governanceRejectedCount += 1;
      } else if (event.type === "anchor") {
        anchorCount += 1;
        if (event.onchain === true) onchainAnchorCount += 1;
      }
    }
    return {
      version: INDEXER_VERSION,
      payee: payee ?? null,
      eventCount: events.length,
      totalSettledByAsset: Object.fromEntries(
        [...settledByAsset.entries()].map(([asset, total]) => [asset, String(total)]),
      ),
      settledCountByAsset: Object.fromEntries(settledCountByAsset),
      settledCount,
      verdictCounts,
      // Blocked means the guard stopped a payment: a BLOCKED verdict, a
      // replay rejection, or a governance rejection.
      blockedCount: verdictCounts.BLOCKED + replayRejectedCount + governanceRejectedCount,
      replayRejectedCount,
      governanceRejectedCount,
      anchorCount,
      onchainAnchorCount,
      chainHead: this.head,
      chainVerify: this.verify(),
    };
  }

  // Summary plus the per-resource breakdown and most recent events a
  // dashboard page renders. All values come from the recorded log.
  merchantDashboard(payee = null, { recentLimit = 20 } = {}) {
    const events = payee == null ? this.events : this.query({ payee });
    const byResource = new Map();
    for (const event of events) {
      const resource = event.resource ?? "unknown";
      if (!byResource.has(resource)) {
        byResource.set(resource, {
          resource, events: 0, settledCount: 0, settledByAsset: {}, blockedCount: 0,
        });
      }
      const row = byResource.get(resource);
      row.events += 1;
      if (event.type === "settlement") {
        row.settledCount += 1;
        const asset = event.asset ?? "unknown";
        const total = parseStrictAmount(row.settledByAsset[asset] ?? "0") ?? 0n;
        row.settledByAsset[asset] = String(total + (parseStrictAmount(event.amount) ?? 0n));
      }
      if (
        event.type === "idempotency-rejection" ||
        event.type === "governance-rejection" ||
        (event.type === "verdict" && event.verdict === "BLOCKED")
      ) {
        row.blockedCount += 1;
      }
    }
    return {
      summary: this.merchantSummary(payee),
      byResource: [...byResource.values()].sort((a, b) => a.resource.localeCompare(b.resource)),
      recentEvents: events.slice(-recentLimit),
    };
  }
}

export function createPaymentIndexer(options) {
  return new PaymentIndexer(options);
}
