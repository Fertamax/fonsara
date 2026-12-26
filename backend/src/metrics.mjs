// Observability: counter sederhana dan render format Prometheus.
// Label dibatasi nilai enum dari kode sendiri, tidak pernah nilai
// bebas dari pemanggil, supaya cardinality tidak meledak. Bila store
// diberikan counter disimpan di store itu dan di-flush akhir request,
// jadi metrics deployment worker tidak reset tiap request. Tanpa
// store perilaku lama satu proses tetap berlaku untuk test lokal.

const COLLECTION = "metrics";
const KEY = "state";

function validCount(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

export class Metrics {
  constructor({ store = null, now = () => Date.now() } = {}) {
    this.store = store;
    this.now = now;
    this.counters = new Map();
    this.durationSumMs = 0;
    this.durationCount = 0;
    this.startedAt = now();
    this.dirty = false;
    const saved = store ? store.get(COLLECTION, KEY) : null;
    if (saved && typeof saved === "object") {
      if (saved.counters && typeof saved.counters === "object") {
        for (const [key, value] of Object.entries(saved.counters)) {
          if (typeof key === "string" && key.length <= 256 && validCount(value)) {
            this.counters.set(key, value);
          }
        }
      }
      if (validCount(saved.durationSumMs)) this.durationSumMs = saved.durationSumMs;
      if (validCount(saved.durationCount)) this.durationCount = saved.durationCount;
      if (validCount(saved.startedAt) && saved.startedAt > 0) this.startedAt = saved.startedAt;
    }
  }
  inc(name, labels = {}, by = 1) {
    const key = `${name}|${Object.entries(labels).sort().map(([k, v]) => `${k}=${v}`).join(",")}`;
    this.counters.set(key, (this.counters.get(key) ?? 0) + by);
    this.dirty = true;
  }
  observeDuration(ms) {
    this.durationSumMs += ms;
    this.durationCount += 1;
    this.dirty = true;
  }
  flush() {
    if (!this.store || !this.dirty) return;
    this.store.put(COLLECTION, KEY, {
      counters: Object.fromEntries(this.counters),
      durationSumMs: this.durationSumMs,
      durationCount: this.durationCount,
      startedAt: this.startedAt,
    });
    this.dirty = false;
  }
  render(extraGauges = {}) {
    const lines = [];
    const seen = new Set();
    for (const [key, value] of [...this.counters.entries()].sort()) {
      const [name, labelText] = key.split("|");
      if (!seen.has(name)) { lines.push(`# TYPE ${name} counter`); seen.add(name); }
      const labels = labelText
        ? `{${labelText.split(",").map((pair) => {
          const [k, v] = pair.split("=");
          return `${k}="${String(v).replace(/"/g, "")}"`;
        }).join(",")}}`
        : "";
      lines.push(`${name}${labels} ${value}`);
    }
    lines.push("# TYPE fonsara_http_request_duration_ms summary");
    lines.push(`fonsara_http_request_duration_ms_sum ${this.durationSumMs.toFixed(3)}`);
    lines.push(`fonsara_http_request_duration_ms_count ${this.durationCount}`);
    lines.push("# TYPE fonsara_uptime_seconds gauge");
    lines.push(`fonsara_uptime_seconds ${Math.max(0, Math.floor((this.now() - this.startedAt) / 1000))}`);
    for (const [name, value] of Object.entries(extraGauges)) {
      lines.push(`# TYPE ${name} gauge`);
      lines.push(`${name} ${value}`);
    }
    return `${lines.join("\n")}\n`;
  }
}
