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
// key plus hash IP bila terauthentikasi, selain itu hash IP saja,
// supaya IP mentah tidak masuk log atau indexer dan satu key beta
// bersama tidak mengunci semua pembaca. Bila store diberikan bucket
// disimpan di store itu, jadi limit tetap berlaku lintas request
// dan lintas instance worker yang membaca state yang sama, bukan
// hanya di memori satu proses. Bucket kedaluwarsa dibuang saat cek.
export class RateLimiter {
  constructor({ max, windowMs, now = () => Date.now(), store = null, collection = "rate_limits" }) {
    this.max = max;
    this.windowMs = windowMs;
    this.now = now;
    this.store = store;
    this.collection = collection;
    this.buckets = new Map();
  }
  load(identity) {
    const bucket = this.store ? this.store.get(this.collection, identity) : this.buckets.get(identity);
    if (!bucket || !Number.isSafeInteger(bucket.windowStart) || !Number.isSafeInteger(bucket.count)
      || bucket.windowStart < 0 || bucket.count < 0) return null;
    return { windowStart: bucket.windowStart, count: bucket.count };
  }
  save(identity, bucket) {
    if (this.store) this.store.put(this.collection, identity, { identity, ...bucket });
    else this.buckets.set(identity, bucket);
  }
  prune(now = this.now()) {
    if (this.store) {
      if (typeof this.store.delete !== "function") return;
      for (const bucket of this.store.list(this.collection)) {
        if (bucket && typeof bucket.identity === "string"
          && (!Number.isSafeInteger(bucket.windowStart) || now - bucket.windowStart >= this.windowMs)) {
          this.store.delete(this.collection, bucket.identity);
        }
      }
      return;
    }
    for (const [identity, bucket] of this.buckets) {
      if (now - bucket.windowStart >= this.windowMs) this.buckets.delete(identity);
    }
  }
  check(identity) {
    const now = this.now();
    this.prune(now);
    let bucket = this.load(identity);
    if (!bucket || now - bucket.windowStart >= this.windowMs) {
      bucket = { windowStart: now, count: 0 };
    }
    bucket.count += 1;
    this.save(identity, bucket);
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
}

export function ipIdentity(req) {
  const ip = req.socket?.remoteAddress ?? "unknown";
  return `ip:${createHash("sha256").update(ip).digest("hex").slice(0, 16)}`;
}
