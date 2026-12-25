// Observability: counter sederhana dan render format Prometheus.
// Label dibatasi nilai enum dari kode sendiri, tidak pernah nilai
// bebas dari pemanggil, supaya cardinality tidak meledak.

export class Metrics {
  constructor() {
    this.counters = new Map();
    this.durationSumMs = 0;
    this.durationCount = 0;
    this.startedAt = Date.now();
  }
  inc(name, labels = {}, by = 1) {
    const key = `${name}|${Object.entries(labels).sort().map(([k, v]) => `${k}=${v}`).join(",")}`;
    this.counters.set(key, (this.counters.get(key) ?? 0) + by);
  }
  observeDuration(ms) {
    this.durationSumMs += ms;
    this.durationCount += 1;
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
    lines.push(`fonsara_uptime_seconds ${Math.floor((Date.now() - this.startedAt) / 1000)}`);
    for (const [name, value] of Object.entries(extraGauges)) {
      lines.push(`# TYPE ${name} gauge`);
      lines.push(`${name} ${value}`);
    }
    return `${lines.join("\n")}\n`;
  }
}
