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
export async function identifySacOrigin(contractId, { rpcUrl, sdk, networkPassphrase }) {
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
  // network passphrase must equal the challenged contract address exactly.
  let derivedSac = null;
  try {
    derivedSac = new sdk.Asset(code, issuer).contractId(networkPassphrase ?? sdk.Networks.TESTNET);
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
  if (options.strictChallenge && !req.scheme) {
    reasons.push("scheme missing from challenge, failing closed");
  }
  if (req.scheme && req.scheme !== "exact") {
    reasons.push(`scheme not supported by policy: ${req.scheme}`);
  }
  const expiry = req.expiresAt ?? req.validBefore ?? req.extra?.expiresAt;
  if (options.strictChallenge && expiry == null) {
    reasons.push("expiry missing from challenge, failing closed");
  }
  if (options.strictChallenge && !/^G[A-Z2-7]{55}$/.test(req.payTo ?? "")) {
    reasons.push("payTo missing or not a Stellar account address, failing closed");
  }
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
    const registryHit = OFFICIAL_TESTNET_ASSETS.find((a) => a.assetContract === req.asset);
    if (registryHit) {
      evidence.registryAsset = { code: registryHit.assetCode, issuer: registryHit.issuer, issuerName: registryHit.issuerName, settlementProven: false };
      reasons.push(
        `official ${registryHit.assetCode} issued by ${registryHit.issuerName} is in the verified registry, ` +
          `but x402 settlement is proven only for official USDC, so payment is not authorized yet`,
      );
    }
    let origin = null;
    if (!registryHit && options.identifyOrigin) {
      try {
        origin = await options.identifyOrigin(req.asset);
      } catch (err) {
        evidence.originLookupError = err.message;
      }
    }
    if (registryHit) {
      evidence.origin = { kind: "official-registry", code: registryHit.assetCode, issuer: registryHit.issuer, assetContract: req.asset };
    } else if (origin?.isSac && origin.issuer) {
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

// Official registry, Stellar testnet. Registry membership and proven
// settlement are different claims, kept separate on purpose: USDC and EURC
// are Circle issued and PYUSD is Paxos issued, all verified live in this
// registry, while the x402 settlement proven with a hash is official USDC.
// EURC and PYUSD settlement are not claimed until a settlement hash exists.
export const OFFICIAL_TESTNET_ASSETS = [
  { ...OFFICIAL_TESTNET_USDC, settlementProven: true, issuerName: "Circle" },
  {
    network: "stellar:testnet",
    assetCode: "EURC",
    issuer: "GB3Q6QDZYTHWT7E5PVS3W7FUT5GVAFC5KSZFFLPU25GO7VTC3NM2ZTVO",
    assetContract: "CCUUDM434BMZMYWYDITHFXHDMIVTGGD6T2I5UKNX5BSLXLW7HVR4MCGZ",
    decimals: 7,
    settlementProven: false,
    issuerName: "Circle",
    source: "Circle EURC contract addresses, Stellar Testnet",
  },
  {
    network: "stellar:testnet",
    assetCode: "PYUSD",
    issuer: "GBT2KJDKUZYZTQPCSR57VZT5NJHI4H7FOB5LT5FPRWSR7I5B4FS3UU7G",
    assetContract: "CACZL3MGXXP3O6ROMB4Q36ROFULRWD6QARPE3AKWPSWMYZVF2474CBXP",
    decimals: 7,
    settlementProven: false,
    issuerName: "Paxos",
    source: "PayPal developer PYUSD on Stellar, testnet issuer",
  },
];

// Official registry, Stellar mainnet, read only. Verified live 23 Dec 2026
// against issuer stellar.toml files and Horizon: Circle USDC and EURC,
// Paxos PYUSD, Tether USDT0 via LayerZero, Ondo USDY. Registry membership is not settlement proof.
// No mainnet settlement and no custody are claimed.
export const OFFICIAL_MAINNET_ASSETS = [
  { network: "stellar:mainnet", assetCode: "USDC", issuerName: "Circle",
    issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
    assetContract: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
    homeDomain: "circle.com", decimals: 7, settlementProven: false },
  { network: "stellar:mainnet", assetCode: "EURC", issuerName: "Circle",
    issuer: "GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2",
    assetContract: "CDTKPWPLOURQA2SGTKTUQOWRCBZEORB4BWBOMJ3D3ZTQQSGE5F6JBQLV",
    homeDomain: "circle.com", decimals: 7, settlementProven: false },
  { network: "stellar:mainnet", assetCode: "PYUSD", issuerName: "Paxos",
    issuer: "GDQE7IXJ4HUHV6RQHIUPRJSEZE4DRS5WY577O2FY6YQ5LVWZ7JZTU2V5",
    assetContract: "CCCRWH6Q3FNP3I2I57BDLM5AFAT7O6OF6GKQOC6SSJNDAVRZ57SPHGU2",
    homeDomain: "token-metadata.paxos.com", decimals: 7, settlementProven: false },
  { network: "stellar:mainnet", assetCode: "USDT0", issuerName: "Tether via LayerZero OFT",
    issuer: "GATISXX6BZ6NC7IKQBY37CJD4SOZL3CYZJWXEDG6JVIY4WBS6KXJHN6Q",
    assetContract: "CBSJZEIO5C7KC2SF3MKSNXXJSW5G3VTNBX4ATMKUI3B2MR4JKM4R26YF",
    oftContract: "CBOWOLFSDM5PZXNFIVDMP5NZ7U2GSIHED6H6R446QOHF266XINKUMMF6",
    homeDomain: null, decimals: 7, settlementProven: false,
    source: "Stellar developer docs USDT0 on mainnet, updated 2026-10-22, mainnet only" },
  { network: "stellar:mainnet", assetCode: "MGUSD", issuerName: "MoneyGram via Bridge",
    issuer: "GAIUGZZZSL47BKH27SUDZESZELFJDPE2UM52RACOSFJ7BIVBGKUEJSUZ",
    assetContract: "CDK2LDSYUKPEFN3HNE7K7ETUT3VIOBHSOXAK5CTO4A4RKKZQUCAIWCJA",
    homeDomain: "mgusd.moneygram.com", decimals: 7, settlementProven: false,
    assetClass: "permissioned stablecoin", source: "mgusd.moneygram.com stellar.toml read 24 Dec 2026" },
  { network: "stellar:mainnet", assetCode: "YLDS", issuerName: "Figure",
    issuer: "GAC7MOPTQLQUM3KC24AW4GHS3RLF72LPEZO54AH7EZ6TSMGRB5SOAVH3",
    assetContract: "CALI5NJUXWSDKW4FUUQEAHTRD4IY6EQ4BIA6YGPMABRNXMXH7WWCC7Q6",
    homeDomain: "www.ylds.com", decimals: 7, settlementProven: false,
    assetClass: "yield-bearing permissioned", source: "ylds.com stellar.toml read 24 Dec 2026" },
  { network: "stellar:mainnet", assetCode: "BENJI", issuerName: "Franklin Templeton",
    issuer: "GBHNGLLIE3KWGKCHIKMHJ5HVZHYIK7WTBE4QF5PLAKL4CJGSEU7HZIW5",
    assetContract: "CCDSDPD7FXB74PFB2SYCHGQRWLXQRYRTQSPCVSRJ7FAOLOUGWEYAXQ7A",
    homeDomain: "www.franklintempleton.com", decimals: 7, settlementProven: false,
    assetClass: "money market fund share, not a payment stablecoin", source: "franklintempleton.com stellar.toml read 24 Dec 2026" },
  { network: "stellar:mainnet", assetCode: "EURAU", issuerName: "AllUnity",
    issuer: null,
    assetContract: "CB44W727WSLHPXJ47A6DHF5D34RKWSOZAMEDXO3CF5TEEEQ2ZX4V3VRI",
    homeDomain: "allunity.com", decimals: 6, settlementProven: false,
    officialContract: true, assetClass: "SEP-41 contract token, no classic issuer",
    source: "allunity.com/eurau lists this Stellar SEP-41 contract, read 24 Dec 2026" },
  { network: "stellar:mainnet", assetCode: "USDY", issuerName: "Ondo",
    issuer: "GAJMPX5NBOG6TQFPQGRABJEEB2YE7RFRLUKJDZAZGAD5GFX4J7TADAZ6",
    assetContract: "CB3YA656OYIHU57657I5KGSBRHE5I3OZU4VFC22PYAOANFZHEWNYGAGP",
    homeDomain: "ondo.finance", decimals: 7, settlementProven: false },
];
export const NATIVE_XLM_MAINNET_SAC = "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA";
export const NATIVE_XLM_SAC = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

// Read-only provenance lookup for any SAC or contract address on testnet.
// Verdicts: official, foreign-sac, contract-token, native, unknown.
// Official means an exact match with the verified registry above.
// paymentAllowed is true only where settlement is proven, today USDC.
// Unknown or unreadable origin fails closed with paymentAllowed false.
export async function lookupProvenance(assetContract, options = {}) {
  const registry = options.registry ?? OFFICIAL_TESTNET_ASSETS;
  const network = options.network ?? registry[0]?.network ?? "stellar:testnet";
  const hit = registry.find((a) => a.assetContract === assetContract);
  if (hit) {
    let derivedMatches = null;
    let basis = "registry-match";
    if (options.requireLive) {
      if (!options.identifyOrigin) {
        return { verdict: "unknown", assetContract, network, settlementProven: false, paymentAllowed: false,
          note: "Live origin reader unavailable, failing closed." };
      }
      let origin = null;
      try { origin = await options.identifyOrigin(assetContract); }
      catch (err) {
        return { verdict: "unknown", assetContract, network, settlementProven: false, paymentAllowed: false, error: err.message,
          note: "Origin could not be read live, failing closed." };
      }
      derivedMatches = hit.officialContract
        ? origin?.isSac === false
        : origin?.derivedMatches === true && origin.code === hit.assetCode && origin.issuer === hit.issuer;
      if (!derivedMatches) {
        return { verdict: "unknown", assetContract, network, settlementProven: false, paymentAllowed: false,
          note: "Live origin does not match the registry entry, failing closed." };
      }
      basis = hit.officialContract ? "official-contract-registry" : "live-origin-and-registry";
    }
    return {
      verdict: hit.officialContract ? "official-contract" : "official",
      code: hit.assetCode,
      issuer: hit.issuer,
      assetContract,
      network,
      decimals: hit.decimals ?? null,
      homeDomain: hit.homeDomain ?? null,
      derivedMatches,
      basis,
      registryVerifiedAt: "2026-12-23",
      settlementProven: hit.settlementProven === true,
      paymentAllowed: hit.settlementProven === true,
      issuerName: hit.issuerName ?? null,
      note: hit.settlementProven
        ? `${hit.issuerName ?? "Official"} issued, in the official registry, x402 settlement proven on testnet.`
        : `${hit.issuerName ?? "Official"} issued, in the official registry, verified live. Settlement is not claimed yet.`,
    };
  }
  const nativeSac = network === "stellar:mainnet" ? NATIVE_XLM_MAINNET_SAC : NATIVE_XLM_SAC;
  if (assetContract === nativeSac) {
    return {
      verdict: "native",
      code: "XLM",
      issuer: null,
      assetContract,
      network,
      settlementProven: false,
      paymentAllowed: false,
      note: "Native XLM has no issuer. Recognized by lookup, not in the stablecoin payment policy.",
    };
  }
  let origin = null;
  if (options.identifyOrigin) {
    try {
      origin = await options.identifyOrigin(assetContract);
    } catch (err) {
      return { verdict: "unknown", assetContract, network, settlementProven: false, paymentAllowed: false, error: err.message,
        note: "Origin could not be read, failing closed." };
    }
  }
  if (origin?.isSac && origin.issuer) {
    return {
      verdict: "foreign-sac",
      code: origin.code,
      issuer: origin.issuer,
      derivedMatches: origin.derivedMatches,
      assetContract,
      network,
      settlementProven: false,
      paymentAllowed: false,
      note: origin.derivedMatches
        ? "Canonical Stellar Asset Contract, but the issuer is not in the official registry."
        : "Claims an asset origin but is not the canonical Stellar Asset Contract for it.",
    };
  }
  if (origin && origin.isSac === false) {
    return {
      verdict: "contract-token",
      assetContract,
      network,
      settlementProven: false,
      paymentAllowed: false,
      note: "SEP-41 contract token with no SAC origin. A symbol proves nothing.",
    };
  }
  return { verdict: "unknown", assetContract, network, settlementProven: false, paymentAllowed: false,
    note: "Origin could not be established, failing closed." };
}

// Batch provenance lookup: trace many pair contracts in one call.
// Cap 10 unique addresses, dedupe, concurrency 3, live origin required
// for official verdicts. Summary counts never upgrade a verdict.
export async function lookupBatch(assetContracts, options = {}) {
  const seen = new Set();
  const unique = [];
  for (const a of assetContracts) {
    const key = String(a ?? "").toUpperCase();
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(key);
  }
  if (unique.length > 10) {
    throw new Error(`batch lookup is capped at 10 unique addresses, got ${unique.length}`);
  }
  const network = options.network ?? (options.registry ?? OFFICIAL_TESTNET_ASSETS)[0]?.network ?? "stellar:testnet";
  const results = new Array(unique.length);
  let next = 0;
  async function worker() {
    while (next < unique.length) {
      const i = next++;
      const assetContract = unique[i];
      if (!/^C[A-Z2-7]{55}$/.test(assetContract)) {
        results[i] = { verdict: "unknown", assetContract, network, settlementProven: false, paymentAllowed: false,
          note: "Not a valid contract address, failing closed." };
      } else {
        results[i] = await lookupProvenance(assetContract, { ...options, network, requireLive: true });
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(3, unique.length) }, worker));
  const summary = {};
  for (const r of results) summary[r.verdict] = (summary[r.verdict] ?? 0) + 1;
  return { checkedAt: new Date().toISOString(), network, count: results.length, summary, results };
}

// Exportable lookup receipt: digest binds verdicts, network, source, and
// claim boundary. It proves agreement with the recorded lookup, not
// settlement, not a signature, and it is not anchored onchain.
export function makeLookupReceipt(batch) {
  const body = {
    product: "Fonsara",
    kind: "provenance-lookup-receipt",
    network: batch.network ?? "stellar:testnet",
    source: "Soroban RPC live origin read plus verified registry",
    registryVerifiedAt: "2026-12-23",
    claimBoundary: "Lookup receipt only. Settlement proven with a hash is official USDC on stellar:testnet. Digest is not a signature and is not anchored onchain.",
    checkedAt: batch.checkedAt,
    count: batch.count,
    summary: batch.summary,
    results: batch.results,
  };
  const digest = createHash("sha256").update(canonicalJson(body)).digest("hex");
  return { ...body, receiptDigest: digest };
}

export function verifyLookupReceipt(receipt) {
  if (!receipt || typeof receipt !== "object" || !receipt.receiptDigest) return false;
  const { receiptDigest, ...body } = receipt;
  return createHash("sha256").update(canonicalJson(body)).digest("hex") === receiptDigest;
}

// Classify every x402 accepts entry, never only accepts[0].
// ALLOWED only where payment is authorized today, official USDC testnet.
// REGISTRY_ONLY means official registry asset, settlement not claimed.
export async function classifyAccepts(accepts, classifyOne) {
  const list = Array.isArray(accepts) ? accepts : [accepts];
  const evaluated = [];
  for (let i = 0; i < list.length; i++) {
    const decision = await classifyOne(list[i], i);
    const cls = decision.verdict === "ALLOWED" ? "ALLOWED"
      : decision.evidence?.origin?.kind === "official-registry" ? "REGISTRY_ONLY"
      : "BLOCKED";
    evaluated.push({ index: i, class: cls, requirements: list[i], decision });
  }
  const allowed = evaluated.find((e) => e.class === "ALLOWED");
  const registryOnly = evaluated.find((e) => e.class === "REGISTRY_ONLY");
  const selected = allowed ?? registryOnly ?? evaluated[0] ?? null;
  return {
    verdict: allowed ? "ALLOWED"
      : registryOnly ? "REGISTRY_VERIFIED_SETTLEMENT_NOT_CLAIMED"
      : "BLOCKED",
    paymentAuthorized: Boolean(allowed),
    selectedIndex: selected ? selected.index : null,
    evaluated,
  };
}

// Circle CCTP on Stellar, contract addresses from Circle docs updated
// 2026-12-18, linked from Stellar docs. Domain 27 is Stellar.
export const CCTP_STELLAR = {
  "stellar:mainnet": {
    domain: 27,
    tokenMessengerMinter: "CAE2G5Z77UP7GYPYGFOWFGW7C7J6I4YP2AFGSADRKQY62SYUFLPNFTXL",
    messageTransmitter: "CACMENFFJPJMSDAJQLX4R7K3SFZIW2LJSE3R2UMLGSWHFHS353FVXAZV",
    cctpForwarder: "CBZL2IH7F6BIDAA3WBNXYKIXSATJGMSW7K5P5MJ6STX5RXN47TZJDF5T",
    usdcSac: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
  },
  "stellar:testnet": {
    domain: 27,
    tokenMessengerMinter: "CDNG7HXAPBWICI2E3AUBP3YZWZELJLYSB6F5CC7WLDTLTHVM74SLRTHP",
    messageTransmitter: "CBJ6MTCKKZG73PMDZCJMSFRD7DQEMI4FKDH7CGDSV4W6FHCRBCQAVVJY",
    cctpForwarder: "CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ",
    usdcSac: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
  },
};

// CCTP preflight before any approve signature. Pure check, never approves,
// burns, or mints. CCTP itself rejects non-canonical burn tokens; this
// stops an approve to a lookalike spender and argument mistakes first.
export function cctpPreflight({ network, spender, burnToken, destinationDomain, amount, decimals = 7 }) {
  const cfg = CCTP_STELLAR[network];
  const reasons = [];
  if (!cfg) reasons.push(`network not supported by CCTP preflight: ${network}`);
  else {
    if (spender !== cfg.tokenMessengerMinter) {
      reasons.push(`spender mismatch: approve target ${spender} is not the official TokenMessengerMinter ${cfg.tokenMessengerMinter} on ${network}`);
    }
    if (burnToken !== cfg.usdcSac) {
      reasons.push(`burn token mismatch: ${burnToken} is not the official USDC SAC ${cfg.usdcSac} on ${network}`);
    }
  }
  if (!Number.isInteger(destinationDomain) || destinationDomain < 0) {
    reasons.push(`destination domain unreadable: ${destinationDomain}`);
  } else if (destinationDomain === 27) {
    reasons.push("destination domain 27 is Stellar itself, not a cross-chain destination");
  }
  try {
    const value = BigInt(amount);
    if (value <= 0n) reasons.push(`amount must be positive, got ${amount}`);
    // CCTP amounts carry 6 decimals on the wire, Stellar USDC has 7.
    if (decimals === 7 && value % 10n !== 0n) {
      reasons.push("amount has a 7th decimal digit CCTP cannot carry at 6 decimals, it would be rounded or refunded");
    }
  } catch {
    reasons.push(`amount is not an integer base-unit value: ${amount}`);
  }
  return {
    verdict: reasons.length === 0 ? "PREFLIGHT_OK" : "BLOCKED",
    reasons,
    network,
    official: cfg ?? null,
    note: "Preflight only. No approve, burn, mint, or transfer was performed or claimed.",
    checkedAt: new Date().toISOString(),
  };
}

// Parse an MPP charge challenge from a WWW-Authenticate header value.
// Spec draft-stellar-charge-00: request is base64url JSON with amount,
// currency (SEP-41 contract), recipient, methodDetails.network.
export function parseMppChallenge(headerValue) {
  if (!headerValue || typeof headerValue !== "string") return null;
  const match = headerValue.match(/request="([^"]+)"/) ?? headerValue.match(/request=([^,\s]+)/);
  if (!match) return null;
  try {
    const json = Buffer.from(match[1], "base64url").toString("utf8");
    const request = JSON.parse(json);
    if (!request.currency || !request.recipient || request.amount == null) return null;
    const expires = headerValue.match(/expires="([^"]+)"/)?.[1] ?? null;
    return {
      amount: String(request.amount),
      currency: request.currency,
      recipient: request.recipient,
      description: request.description ?? null,
      network: request.methodDetails?.network ?? null,
      feePayer: request.methodDetails?.feePayer ?? false,
      expires,
    };
  } catch {
    return null;
  }
}

// Map an MPP charge challenge onto the same provenance verifier as x402.
// Payment is authorized only for official USDC on stellar:testnet today.
export async function verifyMppChallenge(challenge, options = {}) {
  if (!challenge) {
    return { verdict: "BLOCKED", reasons: ["MPP challenge unreadable, failing closed"], evidence: {}, checkedAt: new Date().toISOString() };
  }
  const network = challenge.network === "stellar:pubnet" ? "stellar:mainnet" : challenge.network;
  return verifyPaymentRequirement(
    {
      network,
      scheme: "exact",
      amount: challenge.amount,
      asset: challenge.currency,
      payTo: challenge.recipient,
      expiresAt: challenge.expires ?? undefined,
    },
    options,
  );
}
