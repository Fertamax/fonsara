// Fonsara asset provenance verifier for Stellar x402 payment requirements.
// Fonsara traces every asset back to its source.
// Fail closed: unknown upstream data blocks payment before any payload is created.

import { createHash } from "node:crypto";

export const OFFICIAL_TESTNET_USDC = {
  network: "stellar:testnet",
  assetCode: "USDC",
  issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
  assetContract: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
  decimals: 7,
};

export const DEFAULT_POLICY = {
  perTxLimit: 1_000_000n, // 0.1 USDC in base units
  dailyLimit: 5_000_000n, // 0.5 USDC in base units
  spentToday: 0n,
};

const HORIZON_TESTNET = "https://horizon-testnet.stellar.org";

async function fetchJson(url, fetchImpl) {
  const res = await fetchImpl(url, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  return res.json();
}

// Identify a Stellar Asset Contract by reading its instance storage through
// Soroban RPC. A SAC instance carries the asset name as CODE:ISSUER, which is
// the provenance a symbol alone cannot prove. Returns null when the contract
// is not a SAC or its origin cannot be established.
export async function identifySacOrigin(contractId, { rpcUrl, sdk }) {
  const { rpc, xdr, Address } = sdk;
  const server = new rpc.Server(rpcUrl);
  const key = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: Address.fromString(contractId).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    }),
  );
  const res = await server.getLedgerEntries(key);
  const entry = res.entries?.[0];
  if (!entry) return null;
  // Stellar SDK 17 exposes XDR unions through toXdrObject plain objects.
  const plain = entry.val.toXdrObject();
  const instance = plain.contractData?.val?.instance;
  if (!instance) return null;
  // ContractExecutable type 1 is stellarAsset, type 0 is wasm.
  const isSac = instance.executable?.type === 1;
  if (!isSac) return { isSac: false, code: null, issuer: null };
  let name = null;
  let symbol = null;
  let decimals = null;
  const walk = (node) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) return node.forEach(walk);
    // SDK XDR string fields can arrive as String objects, so coerce first.
    const sym = node.key?.sym != null ? String(node.key.sym) : null;
    if (sym === "name" && node.val?.str != null) name = String(node.val.str);
    if (sym === "symbol" && node.val?.str != null) symbol = String(node.val.str);
    if (sym === "decimal" && typeof node.val?.u32 === "number") decimals = node.val.u32;
    Object.values(node).forEach(walk);
  };
  walk(instance.storage);
  if (!name || !name.includes(":")) return { isSac: true, code: symbol, issuer: null, decimals };
  const [code, issuer] = name.split(":");
  // Close the loop: the canonical SAC address derived from code, issuer, and
  // testnet passphrase must equal the challenged contract address exactly.
  let derivedSac = null;
  try {
    derivedSac = new sdk.Asset(code, issuer).contractId(sdk.Networks.TESTNET);
  } catch {
    derivedSac = null;
  }
  return {
    isSac: true,
    code,
    issuer,
    symbol,
    decimals,
    derivedSac,
    derivedMatches: derivedSac === contractId,
  };
}

export async function verifyPaymentRequirement(req, options = {}) {
  const policy = { ...DEFAULT_POLICY, ...(options.policy ?? {}) };
  const fetchImpl = options.fetchImpl ?? fetch;
  const reasons = [];
  const evidence = {};

  if (req.network !== OFFICIAL_TESTNET_USDC.network) {
    reasons.push(`network mismatch: expected ${OFFICIAL_TESTNET_USDC.network}, got ${req.network}`);
  }
  if (req.scheme && req.scheme !== "exact") {
    reasons.push(`scheme not supported by policy: ${req.scheme}`);
  }
  const expiry = req.expiresAt ?? req.validBefore ?? req.extra?.expiresAt;
  if (expiry != null) {
    const expiryMs = typeof expiry === "number" ? expiry * (expiry < 1e12 ? 1000 : 1) : Date.parse(expiry);
    if (!Number.isFinite(expiryMs) || expiryMs <= Date.now()) {
      reasons.push(`challenge expired or expiry unreadable: ${expiry}`);
    }
  }
  if (policy.allowedPayTo && req.payTo !== policy.allowedPayTo) {
    reasons.push(`payTo mismatch: expected ${policy.allowedPayTo}, got ${req.payTo}`);
  }

  let amount;
  try {
    amount = BigInt(req.amount);
    if (amount <= 0n) reasons.push(`amount must be positive, got ${req.amount}`);
    if (amount > policy.perTxLimit) {
      reasons.push(`amount ${amount} exceeds per-transaction limit ${policy.perTxLimit}`);
    }
    if (policy.spentToday + amount > policy.dailyLimit) {
      reasons.push(
        `amount ${amount} exceeds remaining daily limit ${policy.dailyLimit - policy.spentToday}`,
      );
    }
  } catch {
    reasons.push(`amount is not an integer base-unit value: ${req.amount}`);
  }

  // Provenance check. The asset contract in the challenge is the identity.
  // Symbol is never trusted on its own.
  if (req.asset === OFFICIAL_TESTNET_USDC.assetContract) {
    evidence.origin = {
      kind: "official-sac",
      code: OFFICIAL_TESTNET_USDC.assetCode,
      issuer: OFFICIAL_TESTNET_USDC.issuer,
      assetContract: req.asset,
    };
    try {
      const issuerAccount = await fetchJson(
        `${HORIZON_TESTNET}/accounts/${OFFICIAL_TESTNET_USDC.issuer}`,
        fetchImpl,
      );
      evidence.issuerFlags = issuerAccount.flags;
    } catch (err) {
      reasons.push(`upstream unknown: official issuer not readable on Horizon (${err.message})`);
    }
  } else {
    // Not the official SAC. Try to establish what it actually is so the
    // verdict names the real origin instead of a bare mismatch.
    let origin = null;
    if (options.identifyOrigin) {
      try {
        origin = await options.identifyOrigin(req.asset);
      } catch (err) {
        evidence.originLookupError = err.message;
      }
    }
    if (origin?.isSac && origin.issuer) {
      evidence.origin = { kind: "foreign-sac", ...origin, assetContract: req.asset };
      if (origin.derivedMatches === false) {
        reasons.push(
          `asset origin mismatch: ${req.asset} claims ${origin.code} issued by ${origin.issuer} ` +
            `but is not the canonical Stellar Asset Contract for that asset`,
        );
      } else {
        reasons.push(
          `asset origin mismatch: challenge asks for ${origin.code} issued by ${origin.issuer}, ` +
            `not official USDC issued by ${OFFICIAL_TESTNET_USDC.issuer}`,
        );
      }
    } else if (origin && origin.isSac === false) {
      evidence.origin = { kind: "contract-token", assetContract: req.asset };
      reasons.push(
        `asset origin mismatch: ${req.asset} is a contract token, not the official USDC Stellar Asset Contract ${OFFICIAL_TESTNET_USDC.assetContract}`,
      );
    } else {
      evidence.origin = { kind: "unknown", assetContract: req.asset };
      reasons.push(
        `asset origin unknown: ${req.asset} is not the official USDC contract and its origin could not be established, failing closed`,
      );
    }
  }

  return {
    verdict: reasons.length === 0 ? "ALLOWED" : "BLOCKED",
    reasons,
    evidence,
    checkedAt: new Date().toISOString(),
  };
}

export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

export function makeReceipt({ challenge, decision, settlementHash = null }) {
  const body = {
    product: "Fonsara",
    tagline: "Fonsara traces every asset back to its source.",
    challenge,
    decision: {
      verdict: decision.verdict,
      reasons: decision.reasons,
      origin: decision.evidence?.origin ?? null,
      issuerFlags: decision.evidence?.issuerFlags ?? null,
      checkedAt: decision.checkedAt,
    },
    settlementHash,
  };
  const digest = createHash("sha256").update(canonicalJson(body)).digest("hex");
  return { ...body, receiptDigest: digest };
}
