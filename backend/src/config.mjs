// Fonsara backend pusat data, staging lokal 25 Dec 2026.
// Konfigurasi hanya dari environment atau objek eksplisit dari test.
// Secret tidak pernah ditulis di repo: API key disimpan sebagai hash
// sha256 saja, nilai aslinya hanya dipegang pemanggil. Jaringan dikunci
// stellar:testnet, URL mainnet ditolak saat startup, fail closed.

export const BACKEND_VERSION = "2026-12-26.1";
export const NETWORK = "stellar:testnet";
export const ROLES = ["reader", "writer", "admin"];
export const ROLE_RANK = { reader: 1, writer: 2, admin: 3 };

const DEFAULT_RPC_URLS = [
  "https://soroban-testnet.stellar.org",
  "https://soroban-rpc.testnet.stellar.gateway.fm",
];

function intFrom(value, fallback, name, min, max) {
  if (value === undefined || value === null || value === "") return fallback;
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`config ${name} must be an integer between ${min} and ${max}`);
  }
  return n;
}

// Format FONSARA_API_KEY_HASHES: id:role:sha256hex, dipisah koma.
// Contoh bentuk saja ada di backend/.env.example tanpa nilai asli.
export function parseApiKeyHashes(text) {
  if (!text) return [];
  return String(text).split(",").map((part) => part.trim()).filter(Boolean).map((part) => {
    const [id, role, hashHex] = part.split(":");
    if (!id || !ROLES.includes(role) || !/^[0-9a-f]{64}$/i.test(hashHex ?? "")) {
      throw new Error("config FONSARA_API_KEY_HASHES entries must be id:role:sha256hex with role reader, writer, or admin");
    }
    return { id, role, hashHex: hashHex.toLowerCase() };
  });
}

export function assertTestnetRpcUrls(urls) {
  for (const url of urls) {
    let parsed;
    try { parsed = new URL(url); } catch { throw new Error(`config RPC URL is not a valid URL: ${url}`); }
    if (parsed.protocol !== "https:" && parsed.hostname !== "127.0.0.1" && parsed.hostname !== "localhost") {
      throw new Error(`config RPC URL must be https (http only for localhost): ${parsed.host}`);
    }
    if (/mainnet/i.test(parsed.hostname) || /mainnet/i.test(parsed.pathname)) {
      throw new Error(`config RPC URL looks like mainnet and is refused in staging: ${parsed.host}`);
    }
  }
  return urls;
}

export function loadConfig(env = process.env, overrides = {}) {
  const rpcUrls = overrides.rpcUrls
    ?? (env.FONSARA_RPC_URLS ? env.FONSARA_RPC_URLS.split(",").map((s) => s.trim()).filter(Boolean) : DEFAULT_RPC_URLS);
  assertTestnetRpcUrls(rpcUrls);
  let allowedOrigins = overrides.allowedOrigins ?? null;
  if (!allowedOrigins && env.FONSARA_ALLOWED_ORIGINS_JSON) {
    try { allowedOrigins = JSON.parse(env.FONSARA_ALLOWED_ORIGINS_JSON); }
    catch { throw new Error("config FONSARA_ALLOWED_ORIGINS_JSON must be valid JSON"); }
  }
  const config = {
    version: BACKEND_VERSION,
    network: NETWORK,
    host: overrides.host ?? env.HOST ?? "127.0.0.1",
    port: intFrom(overrides.port ?? env.PORT, 8787, "PORT", 0, 65535),
    apiKeys: overrides.apiKeys ?? parseApiKeyHashes(env.FONSARA_API_KEY_HASHES),
    trustRootPublicKeyHex: overrides.trustRootPublicKeyHex ?? env.FONSARA_TRUST_ROOT_PUBLIC_KEY_HEX ?? null,
    assetContract: overrides.assetContract ?? env.FONSARA_ASSET_CONTRACT ?? null,
    allowedOrigins: allowedOrigins ?? [],
    rpcUrls,
    rpcTimeoutMs: intFrom(overrides.rpcTimeoutMs ?? env.FONSARA_RPC_TIMEOUT_MS, 4000, "FONSARA_RPC_TIMEOUT_MS", 50, 60000),
    rpcMinQuorum: intFrom(overrides.rpcMinQuorum ?? env.FONSARA_RPC_MIN_QUORUM, 0, "FONSARA_RPC_MIN_QUORUM", 0, 32),
    rateLimitMax: intFrom(overrides.rateLimitMax ?? env.FONSARA_RATE_LIMIT_MAX, 120, "FONSARA_RATE_LIMIT_MAX", 1, 100000),
    rateLimitWindowMs: intFrom(overrides.rateLimitWindowMs ?? env.FONSARA_RATE_LIMIT_WINDOW_MS, 60000, "FONSARA_RATE_LIMIT_WINDOW_MS", 100, 3600000),
    bodyLimitBytes: intFrom(overrides.bodyLimitBytes ?? env.FONSARA_BODY_LIMIT_BYTES, 262144, "FONSARA_BODY_LIMIT_BYTES", 1024, 4194304),
    storeBackend: overrides.storeBackend ?? env.FONSARA_STORE_BACKEND ?? "auto",
    storePath: overrides.storePath ?? env.FONSARA_STORE_PATH ?? "backend/data/fonsara-backend.sqlite",
    logLevel: overrides.logLevel ?? env.FONSARA_LOG_LEVEL ?? "info",
  };
  if (!["auto", "sqlite", "file", "memory"].includes(config.storeBackend)) {
    throw new Error("config FONSARA_STORE_BACKEND must be auto, sqlite, file, or memory");
  }
  if (config.trustRootPublicKeyHex && !/^[0-9a-f]{64}$/i.test(config.trustRootPublicKeyHex)) {
    throw new Error("config FONSARA_TRUST_ROOT_PUBLIC_KEY_HEX must be 32 byte hex");
  }
  const ids = new Set();
  for (const key of config.apiKeys) {
    if (ids.has(key.id)) throw new Error(`config duplicate API key id ${key.id}`);
    ids.add(key.id);
  }
  // Guard dan refresh butuh trust root, asset, dan origin allowlist.
  // Tanpa itu endpoint terkait menjawab 503, bukan menebak konfigurasi.
  config.guardConfigured = Boolean(
    config.trustRootPublicKeyHex && config.assetContract
    && Array.isArray(config.allowedOrigins) && config.allowedOrigins.length > 0,
  );
  return config;
}
