// Quorum RPC testnet dengan timeout, fail closed.
// Semua endpoint ditanya paralel dengan timeout per endpoint.
// Hasil hanya dipercaya bila minimal quorum endpoint menjawab hasil
// yang sama persis secara kanonik. Timeout, error, atau perbedaan
// hasil berarti tidak ada quorum dan pemanggil menerima kegagalan
// eksplisit, bukan hasil dari satu endpoint yang kebetulan menjawab.
// Hanya method baca yang diizinkan, backend ini tidak mengirim
// transaksi dan tidak memegang kunci penandatangan.

import { createHash } from "node:crypto";
import { canonicalJson } from "../../src/util.mjs";
import { fetchWithTimeout } from "../../src/network.mjs";
import { HttpError } from "./serialize.mjs";

export const READ_ONLY_RPC_METHODS = [
  "getHealth", "getLatestLedger", "getNetwork", "getFeeStats",
  "getLedgerEntries", "getTransaction", "getTransactions", "getEvents",
];

export class QuorumRpc {
  constructor(config, indexer, { fetchImpl = fetch } = {}) {
    this.urls = config.rpcUrls;
    this.timeoutMs = config.rpcTimeoutMs;
    this.minQuorum = config.rpcMinQuorum > 0
      ? config.rpcMinQuorum
      : Math.floor(this.urls.length / 2) + 1;
    this.indexer = indexer;
    this.fetchImpl = fetchImpl;
  }

  async callOne(url, method, params) {
    const host = new URL(url).host;
    try {
      const res = await fetchWithTimeout(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: params ?? {} }),
      }, this.timeoutMs, this.fetchImpl);
      if (!res.ok) return { host, ok: false, error: `http_${res.status}` };
      const body = await res.json();
      if (body.error) return { host, ok: false, error: `rpc_error_${body.error.code ?? "unknown"}` };
      if (!("result" in body)) return { host, ok: false, error: "rpc_no_result" };
      const resultHash = createHash("sha256").update(canonicalJson(body.result)).digest("hex");
      return { host, ok: true, result: body.result, resultHash };
    } catch (error) {
      const timedOut = /timeout/i.test(error?.message ?? "");
      return { host, ok: false, error: timedOut ? "timeout" : "unreachable" };
    }
  }

  async call(method, params, { actor = null, requestId = null } = {}) {
    if (!READ_ONLY_RPC_METHODS.includes(method)) {
      this.indexer.record({
        type: "rpc_quorum", outcome: "method_not_allowed", actor, requestId,
        subject: method, detail: { method },
      });
      throw new HttpError(400, "rpc_method_not_allowed",
        `method must be one of ${READ_ONLY_RPC_METHODS.join(", ")}`);
    }
    const answers = await Promise.all(this.urls.map((url) => this.callOne(url, method, params)));
    const groups = new Map();
    for (const answer of answers) {
      if (!answer.ok) continue;
      if (!groups.has(answer.resultHash)) groups.set(answer.resultHash, []);
      groups.get(answer.resultHash).push(answer);
    }
    let winner = null;
    for (const group of groups.values()) {
      if (!winner || group.length > winner.length) winner = group;
    }
    const summary = answers.map((a) => ({ host: a.host, ok: a.ok, error: a.error ?? null, resultHash: a.resultHash ?? null }));
    if (!winner || winner.length < this.minQuorum) {
      const anyOk = answers.some((a) => a.ok);
      const reason = !anyOk ? "all_endpoints_failed"
        : groups.size > 1 ? "endpoint_disagreement" : "quorum_not_reached";
      this.indexer.record({
        type: "rpc_quorum", outcome: "failed_closed", actor, requestId,
        subject: method,
        detail: { method, reason, quorum: this.minQuorum, endpoints: summary },
      });
      return {
        ok: false, method, reason, quorum: this.minQuorum,
        agreeing: winner ? winner.length : 0, endpoints: summary,
      };
    }
    this.indexer.record({
      type: "rpc_quorum", outcome: "quorum_reached", actor, requestId,
      subject: method,
      detail: { method, quorum: this.minQuorum, agreeing: winner.length, resultHash: winner[0].resultHash, endpoints: summary },
    });
    return {
      ok: true, method, quorum: this.minQuorum, agreeing: winner.length,
      resultHash: winner[0].resultHash, result: winner[0].result, endpoints: summary,
    };
  }
}
