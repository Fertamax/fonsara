// Auth API key hash dan rate limit.
// Server hanya menyimpan hash sha256 API key dari konfigurasi, key
// asli tidak pernah disimpan, dicatat di log, atau masuk indexer.
// Perbandingan hash memakai timingSafeEqual. Role berjenjang
// reader, writer, admin. Tanpa API key terkonfigurasi, endpoint
// terproteksi menjawab 503 auth_not_configured, fail closed.

import { createHash, timingSafeEqual } from "node:crypto";
import { ROLE_RANK } from "./config.mjs";

export function hashApiKey(key) {
  return createHash("sha256").update(String(key)).digest("hex");
}

export function extractApiKey(req) {
  const auth = req.headers.authorization;
  if (typeof auth === "string" && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim() || null;
  }
  const header = req.headers["x-api-key"];
  return typeof header === "string" && header.trim() ? header.trim() : null;
}

// Mengembalikan {id, role} atau null. Semua hash dibandingkan supaya
// waktu respons tidak membocorkan posisi key yang cocok.
export function verifyApiKey(presented, configuredKeys) {
  if (!presented || !configuredKeys.length) return null;
  const presentedHash = Buffer.from(hashApiKey(presented), "hex");
  let match = null;
  for (const key of configuredKeys) {
    const stored = Buffer.from(key.hashHex, "hex");
    if (stored.length === presentedHash.length && timingSafeEqual(stored, presentedHash)) {
      match = { id: key.id, role: key.role };
    }
  }
  return match;
}

export function roleAllows(role, required) {
  return (ROLE_RANK[role] ?? 0) >= (ROLE_RANK[required] ?? 99);
}

// Fixed window rate limiter per identitas. Identitas adalah id API
// key bila terauthentikasi, selain itu hash IP supaya IP mentah
// tidak masuk log atau indexer.
export class RateLimiter {
  constructor({ max, windowMs, now = () => Date.now() }) {
    this.max = max;
    this.windowMs = windowMs;
    this.now = now;
    this.buckets = new Map();
  }
  check(identity) {
    const now = this.now();
    let bucket = this.buckets.get(identity);
    if (!bucket || now - bucket.windowStart >= this.windowMs) {
      bucket = { windowStart: now, count: 0 };
      this.buckets.set(identity, bucket);
    }
    bucket.count += 1;
    const resetMs = bucket.windowStart + this.windowMs - now;
    if (bucket.count > this.max) {
      return {
        allowed: false, limit: this.max, remaining: 0, count: bucket.count,
        firstBreach: bucket.count === this.max + 1,
        retryAfterSecs: Math.max(1, Math.ceil(resetMs / 1000)),
      };
    }
    return { allowed: true, limit: this.max, remaining: this.max - bucket.count, count: bucket.count, firstBreach: false, retryAfterSecs: 0 };
  }
  prune() {
    const now = this.now();
    for (const [identity, bucket] of this.buckets) {
      if (now - bucket.windowStart >= this.windowMs) this.buckets.delete(identity);
    }
  }
}

export function ipIdentity(req) {
  const ip = req.socket?.remoteAddress ?? "unknown";
  return `ip:${createHash("sha256").update(ip).digest("hex").slice(0, 16)}`;
}
