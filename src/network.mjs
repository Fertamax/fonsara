// Upstream endpoints and bounded fetching.
// Public endpoints listed in the Stellar developer docs provider pages,
// checked live 24 Dec 2026. Two independent providers per network where
// available. Every fetch has a timeout; there is no unbounded wait.

export const DEFAULT_TIMEOUT_MS = 8_000;

// Public endpoints listed in the Stellar developer docs provider pages,
// checked live 24 Dec 2026. Two independent providers per network.
export const DEFAULT_RPC_URLS = {
  "stellar:testnet": [
    "https://soroban-testnet.stellar.org",
    "https://soroban-rpc.testnet.stellar.gateway.fm",
  ],
  "stellar:mainnet": [
    "https://soroban-rpc.mainnet.stellar.gateway.fm",
    "https://mainnet.sorobanrpc.com",
  ],
};
export const DEFAULT_HORIZON_URLS = {
  "stellar:testnet": ["https://horizon-testnet.stellar.org"],
  "stellar:mainnet": ["https://horizon.stellar.org", "https://horizon.stellar.lobstr.co"],
};
export const NETWORK_PASSPHRASES = {
  "stellar:testnet": "Test SDF Network ; September 2015",
  "stellar:mainnet": "Public Global Stellar Network ; September 2015",
};

/**
 * Fetch with a hard timeout. A hanging upstream must never hang the
 * pre-signature gate; the abort rejects even if the fetch implementation
 * ignores the signal.
 * @param {string} url
 * @param {RequestInit} [options]
 * @param {number} [timeoutMs]
 * @param {typeof fetch} [fetchImpl]
 * @returns {Promise<Response>}
 */
export async function fetchWithTimeout(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS, fetchImpl = fetch) {
  const controller = new AbortController();
  const callerSignal = options.signal;
  const onAbort = () => controller.abort(callerSignal?.reason);
  if (callerSignal) {
    if (callerSignal.aborted) controller.abort(callerSignal.reason);
    else callerSignal.addEventListener("abort", onAbort, { once: true });
  }
  const timer = setTimeout(
    () => controller.abort(new Error(`timeout after ${timeoutMs}ms waiting for ${new URL(url).host}`)),
    timeoutMs,
  );
  try {
    return await Promise.race([
      fetchImpl(url, { ...options, signal: controller.signal }),
      new Promise((_, reject) => {
        controller.signal.addEventListener(
          "abort",
          () => reject(controller.signal.reason ?? new Error(`aborted: ${url}`)),
          { once: true },
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
    if (callerSignal) callerSignal.removeEventListener("abort", onAbort);
  }
}

export async function fetchJson(url, { fetchImpl = fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const res = await fetchWithTimeout(url, { headers: { accept: "application/json" } }, timeoutMs, fetchImpl);
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  return res.json();
}

export async function rpcCall(url, method, params, { fetchImpl = fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const res = await fetchWithTimeout(
    url,
    {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    },
    timeoutMs,
    fetchImpl,
  );
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  const body = await res.json();
  if (body.error) throw new Error(`RPC error from ${new URL(url).host}: ${body.error.message ?? body.error.code}`);
  if (!body.result) throw new Error(`RPC response from ${new URL(url).host} has no result`);
  return body.result;
}

// ---------- exact XDR origin parsing ----------
