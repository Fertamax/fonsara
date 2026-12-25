// Single source of truth for the Fonsara asset registry.
//
// This module is the only place registry addresses live in code. The
// verifier, lookup, and every script import from here. The website keeps
// its own copy for the browser; that duplication is a known drift risk
// outside this module and must be checked before publishing.
//
// Governance, stated plainly:
// - The registry is versioned and every verdict carries its digest.
// - The registry is NOT signed. Whoever controls the deployed code can
//   change it; the digest only makes the change visible after the fact.
// - Review cadence is 30 days. After REGISTRY_EXPIRES_AT the verifier and
//   lookup fail closed until a human re-verifies every entry against
//   issuer stellar.toml, Horizon, and RPC account entries and bumps the
//   version. A stale registry must never keep authorizing payments.
// - Adding an asset or flipping paymentAllowed requires: issuer source
//   document, live origin agreement under two-provider quorum, issuer
//   flags and home domain read live, a risk label that names how this
//   asset differs from a plain payment stablecoin, and a changelog entry
//   below. paymentAllowed additionally requires a proven settlement hash.
// - Registry membership is not settlement proof and not a safety claim.
//   BENJI is a fund share, YLDS and USDY are yield-bearing, MGUSD is
//   permissioned, USDT0 is bridged, EURAU is a SEP-41 contract token.
//   Each carries its own riskClass and riskLabel and paymentAllowed false.

import { createHash } from "node:crypto";
import { canonicalJson } from "./util.mjs";
import { isValidAccountAddress, isValidContractAddress } from "./strkey.mjs";
import { reason, REASON_CODES } from "./errors.mjs";

export const REGISTRY_VERSION = "2026-12-24.2";
export const REGISTRY_VERIFIED_AT = "2026-12-24";
/** Re-verify every entry by this date or the registry expires. */
export const REGISTRY_REVIEW_BY = "2027-01-23";
/** After this instant verdicts fail closed with REGISTRY_EXPIRED. */
export const REGISTRY_EXPIRES_AT = "2027-01-23T23:59:59.000Z";
export const REGISTRY_REVIEW_CADENCE_DAYS = 30;

export const REGISTRY_GOVERNANCE = Object.freeze({
  signed: false,
  reviewCadenceDays: REGISTRY_REVIEW_CADENCE_DAYS,
  reviewBy: REGISTRY_REVIEW_BY,
  expiresAt: REGISTRY_EXPIRES_AT,
  reviewProcess: Object.freeze([
    "Re-read each issuer stellar.toml and source document.",
    "Re-read issuer flags and home domain on Horizon and cross-check RPC account entries.",
    "Re-identify each SAC origin under two-provider quorum and confirm the derived address.",
    "Confirm riskClass and riskLabel still describe the asset, especially permissioned, yield-bearing, bridged, and fund-share assets.",
    "Bump REGISTRY_VERSION, extend the expiry, and add a REGISTRY_CHANGELOG entry in the same change.",
  ]),
  changePolicy:
    "No silent edits. Any address, flag baseline, home domain, risk label, or paymentAllowed change bumps the version and adds a changelog entry. paymentAllowed requires a proven settlement hash.",
});

export const REGISTRY_CHANGELOG = Object.freeze([
  Object.freeze({
    version: "2026-12-24.2",
    date: "2026-12-24",
    changes: Object.freeze([
      "Registry extracted to a single source module with governance metadata, 30 day review expiry, and fail-closed expiry check.",
      "Per-asset riskClass, riskLabel, assetClass, and explicit paymentAllowed. BENJI, YLDS, MGUSD, USDY, USDT0, and EURAU are labeled by their actual risk and paymentAllowed is false for every mainnet entry.",
      "No address, issuer, flag baseline, or home domain changed in this version.",
    ]),
  }),
  Object.freeze({
    version: "2026-12-24.1",
    date: "2026-12-24",
    changes: Object.freeze([
      "EURC testnet settlementProven set true after one proven x402 settlement of exactly 0.000045 EURC.",
      "Nine mainnet registry pairs verified live, read-only, settlement not claimed.",
    ]),
  }),
]);

export const OFFICIAL_TESTNET_USDC = {
  network: "stellar:testnet",
  assetCode: "USDC",
  issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
  assetContract: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
  decimals: 7,
  homeDomain: "centre.io",
  expectedIssuerFlags: {
    auth_required: false,
    auth_revocable: true,
    auth_immutable: false,
    auth_clawback_enabled: false,
  },
};

export const OFFICIAL_TESTNET_ASSETS = [
  { ...OFFICIAL_TESTNET_USDC, settlementProven: true, paymentAllowed: true, issuerName: "Circle",
    assetClass: "payment stablecoin", riskClass: "payment-stablecoin-freeze-capable",
    riskLabel: "Circle USDC testnet. Issuer can freeze trustlines (auth_revocable), clawback is off in the registry baseline. Settlement proven on testnet only." },
  {
    network: "stellar:testnet",
    assetCode: "EURC",
    issuer: "GB3Q6QDZYTHWT7E5PVS3W7FUT5GVAFC5KSZFFLPU25GO7VTC3NM2ZTVO",
    assetContract: "CCUUDM434BMZMYWYDITHFXHDMIVTGGD6T2I5UKNX5BSLXLW7HVR4MCGZ",
    decimals: 7,
    settlementProven: true, paymentAllowed: true,
    issuerName: "Circle",
    assetClass: "payment stablecoin", riskClass: "payment-stablecoin",
    riskLabel: "Circle EURC testnet. No freeze or clawback in the registry baseline. Settlement proven once at exactly 0.000045 EURC on testnet.",
    homeDomain: "circle.com",
    expectedIssuerFlags: {
      auth_required: false, auth_revocable: false,
      auth_immutable: false, auth_clawback_enabled: false,
    },
    source: "Circle EURC contract addresses, Stellar Testnet",
  },
  {
    network: "stellar:testnet",
    assetCode: "PYUSD",
    issuer: "GBT2KJDKUZYZTQPCSR57VZT5NJHI4H7FOB5LT5FPRWSR7I5B4FS3UU7G",
    assetContract: "CACZL3MGXXP3O6ROMB4Q36ROFULRWD6QARPE3AKWPSWMYZVF2474CBXP",
    decimals: 7,
    settlementProven: false, paymentAllowed: false,
    issuerName: "Paxos",
    assetClass: "payment stablecoin, settlement not proven", riskClass: "payment-stablecoin-clawback",
    riskLabel: "Paxos PYUSD testnet. Freeze and clawback capable. Registry lookup only, x402 settlement was not proven, payment is not authorized.",
    homeDomain: null,
    expectedIssuerFlags: {
      auth_required: false, auth_revocable: true,
      auth_immutable: false, auth_clawback_enabled: true,
    },
    source: "PayPal developer PYUSD on Stellar, testnet issuer",
  },
];

// Official registry, Stellar mainnet, read only. Verified live 23 and 24 Dec
// 2026 against issuer stellar.toml files, Horizon, and RPC account entries:
// Circle USDC and EURC, Paxos PYUSD, Tether USDT0 via LayerZero, MoneyGram
// MGUSD, Figure YLDS, Franklin Templeton BENJI, AllUnity EURAU, Ondo USDY.
// Registry membership is not settlement proof. No mainnet settlement and no
// custody are claimed.
const flags = (auth_required, auth_revocable, auth_clawback_enabled) => ({
  auth_required, auth_revocable, auth_immutable: false, auth_clawback_enabled,
});

export const OFFICIAL_MAINNET_ASSETS = [
  { network: "stellar:mainnet", assetCode: "USDC", issuerName: "Circle",
    assetClass: "payment stablecoin, mainnet read-only", riskClass: "payment-stablecoin-mainnet-readonly",
    riskLabel: "Circle USDC mainnet. Registry lookup only in Fonsara, no mainnet settlement is claimed or authorized.",
    issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
    assetContract: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
    homeDomain: "circle.com", decimals: 7, settlementProven: false, paymentAllowed: false,
    expectedIssuerFlags: flags(false, true, false) },
  { network: "stellar:mainnet", assetCode: "EURC", issuerName: "Circle",
    assetClass: "payment stablecoin, mainnet read-only", riskClass: "payment-stablecoin-mainnet-readonly",
    riskLabel: "Circle EURC mainnet. Registry lookup only in Fonsara, no mainnet settlement is claimed or authorized.",
    issuer: "GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2",
    assetContract: "CDTKPWPLOURQA2SGTKTUQOWRCBZEORB4BWBOMJ3D3ZTQQSGE5F6JBQLV",
    homeDomain: "circle.com", decimals: 7, settlementProven: false, paymentAllowed: false,
    expectedIssuerFlags: flags(false, true, false) },
  { network: "stellar:mainnet", assetCode: "PYUSD", issuerName: "Paxos",
    assetClass: "payment stablecoin, mainnet read-only", riskClass: "payment-stablecoin-clawback-mainnet-readonly",
    riskLabel: "Paxos PYUSD mainnet. Freeze and clawback capable. Registry lookup only, payment is not authorized.",
    issuer: "GDQE7IXJ4HUHV6RQHIUPRJSEZE4DRS5WY577O2FY6YQ5LVWZ7JZTU2V5",
    assetContract: "CCCRWH6Q3FNP3I2I57BDLM5AFAT7O6OF6GKQOC6SSJNDAVRZ57SPHGU2",
    homeDomain: "token-metadata.paxos.com", decimals: 7, settlementProven: false, paymentAllowed: false,
    expectedIssuerFlags: flags(false, true, true) },
  { network: "stellar:mainnet", assetCode: "USDT0", issuerName: "Tether via LayerZero OFT",
    assetClass: "bridged stablecoin via LayerZero OFT", riskClass: "bridged-asset-bridge-risk",
    riskLabel: "Tether USDT0 via LayerZero OFT. Bridged asset: bridge and OFT contract risk sit on top of issuer freeze and clawback. Registry lookup only, payment is not authorized.",
    issuer: "GATISXX6BZ6NC7IKQBY37CJD4SOZL3CYZJWXEDG6JVIY4WBS6KXJHN6Q",
    assetContract: "CBSJZEIO5C7KC2SF3MKSNXXJSW5G3VTNBX4ATMKUI3B2MR4JKM4R26YF",
    oftContract: "CBOWOLFSDM5PZXNFIVDMP5NZ7U2GSIHED6H6R446QOHF266XINKUMMF6",
    homeDomain: null, decimals: 7, settlementProven: false, paymentAllowed: false,
    expectedIssuerFlags: flags(false, true, true),
    source: "Stellar developer docs USDT0 on mainnet, updated 2026-10-22, mainnet only" },
  { network: "stellar:mainnet", assetCode: "MGUSD", issuerName: "MoneyGram via Bridge",
    riskClass: "permissioned-auth-required",
    riskLabel: "MoneyGram MGUSD. Permissioned stablecoin, auth_required plus freeze and clawback. A recipient without issuer authorization cannot receive it. Registry lookup only, payment is not authorized.",
    issuer: "GAIUGZZZSL47BKH27SUDZESZELFJDPE2UM52RACOSFJ7BIVBGKUEJSUZ",
    assetContract: "CDK2LDSYUKPEFN3HNE7K7ETUT3VIOBHSOXAK5CTO4A4RKKZQUCAIWCJA",
    homeDomain: "mgusd.moneygram.com", decimals: 7, settlementProven: false, paymentAllowed: false,
    expectedIssuerFlags: flags(true, true, true),
    assetClass: "permissioned stablecoin", source: "mgusd.moneygram.com stellar.toml read 24 Dec 2026" },
  { network: "stellar:mainnet", assetCode: "YLDS", issuerName: "Figure",
    assetClass: "yield-bearing permissioned asset", riskClass: "yield-bearing-permissioned",
    riskLabel: "Figure YLDS. Yield-bearing permissioned asset, not a plain payment stablecoin. Auth required, freeze and clawback capable. Registry lookup only, payment is not authorized.",
    issuer: "GAC7MOPTQLQUM3KC24AW4GHS3RLF72LPEZO54AH7EZ6TSMGRB5SOAVH3",
    assetContract: "CALI5NJUXWSDKW4FUUQEAHTRD4IY6EQ4BIA6YGPMABRNXMXH7WWCC7Q6",
    homeDomain: "www.ylds.com", decimals: 7, settlementProven: false, paymentAllowed: false,
    expectedIssuerFlags: flags(true, true, true),
    source: "ylds.com stellar.toml read 24 Dec 2026" },
  { network: "stellar:mainnet", assetCode: "BENJI", issuerName: "Franklin Templeton",
    riskClass: "money-market-fund-share",
    riskLabel: "Franklin Templeton BENJI. Money market fund share, not a payment stablecoin. Auth required, freeze and clawback capable. Registry lookup only, payment is not authorized.",
    issuer: "GBHNGLLIE3KWGKCHIKMHJ5HVZHYIK7WTBE4QF5PLAKL4CJGSEU7HZIW5",
    assetContract: "CCDSDPD7FXB74PFB2SYCHGQRWLXQRYRTQSPCVSRJ7FAOLOUGWEYAXQ7A",
    homeDomain: "www.franklintempleton.com", decimals: 7, settlementProven: false, paymentAllowed: false,
    expectedIssuerFlags: flags(true, true, true),
    assetClass: "money market fund share, not a payment stablecoin", source: "franklintempleton.com stellar.toml read 24 Dec 2026" },
  { network: "stellar:mainnet", assetCode: "EURAU", issuerName: "AllUnity",
    assetClass: "SEP-41 contract token, no classic issuer", riskClass: "sep41-contract-token",
    riskLabel: "AllUnity EURAU. SEP-41 contract token with 6 decimals and no classic Stellar issuer, so issuer flags and trustlines do not apply the same way. Registry lookup only, payment is not authorized.",
    issuer: null,
    assetContract: "CB44W727WSLHPXJ47A6DHF5D34RKWSOZAMEDXO3CF5TEEEQ2ZX4V3VRI",
    homeDomain: "allunity.com", decimals: 6, settlementProven: false, paymentAllowed: false,
    officialContract: true, 
    source: "allunity.com/eurau lists this Stellar SEP-41 contract, read 24 Dec 2026" },
  { network: "stellar:mainnet", assetCode: "USDY", issuerName: "Ondo",
    assetClass: "yield-bearing tokenized asset", riskClass: "yield-bearing-tokenized",
    riskLabel: "Ondo USDY. Yield-bearing tokenized asset, not a plain payment stablecoin. Freeze and clawback capable. Registry lookup only, payment is not authorized.",
    issuer: "GAJMPX5NBOG6TQFPQGRABJEEB2YE7RFRLUKJDZAZGAD5GFX4J7TADAZ6",
    assetContract: "CB3YA656OYIHU57657I5KGSBRHE5I3OZU4VFC22PYAOANFZHEWNYGAGP",
    homeDomain: "ondo.finance", decimals: 7, settlementProven: false, paymentAllowed: false,
    expectedIssuerFlags: flags(false, true, true) },
];
export const NATIVE_XLM_MAINNET_SAC = "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA";
export const NATIVE_XLM_SAC = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

function deepFreeze(value) {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}
deepFreeze(OFFICIAL_TESTNET_USDC);
deepFreeze(OFFICIAL_TESTNET_ASSETS);
deepFreeze(OFFICIAL_MAINNET_ASSETS);

/** All registry entries, testnet first. */
export const ALL_REGISTRY_ASSETS = Object.freeze([
  ...OFFICIAL_TESTNET_ASSETS,
  ...OFFICIAL_MAINNET_ASSETS,
]);

/**
 * Find a registry entry by contract address, optionally pinned to a network.
 * @param {string} assetContract
 * @param {string} [network]
 * @returns {object|null}
 */
export function findRegistryAsset(assetContract, network = undefined) {
  return ALL_REGISTRY_ASSETS.find(
    (a) => a.assetContract === assetContract && (network === undefined || a.network === network),
  ) ?? null;
}

function toMs(now) {
  if (now == null) return Date.now();
  if (now instanceof Date) return now.getTime();
  if (typeof now === "number") return now;
  return Date.parse(now);
}

/**
 * Registry freshness at a moment in time.
 * @param {Date|number|string} [now]
 * @returns {{version: string, verifiedAt: string, reviewBy: string,
 *   expiresAt: string, expired: boolean, msRemaining: number}}
 */
export function registryStatus(now = undefined) {
  const nowMs = toMs(now);
  const expiresMs = Date.parse(REGISTRY_EXPIRES_AT);
  return {
    version: REGISTRY_VERSION,
    verifiedAt: REGISTRY_VERIFIED_AT,
    reviewBy: REGISTRY_REVIEW_BY,
    expiresAt: REGISTRY_EXPIRES_AT,
    expired: !Number.isFinite(nowMs) || nowMs > expiresMs,
    msRemaining: Number.isFinite(nowMs) ? expiresMs - nowMs : 0,
  };
}

/**
 * Structural validation of the registry itself. Returns coded reasons;
 * an empty array means the registry is internally consistent. This does
 * not prove any address is correct, only that the data cannot contradict
 * itself (duplicates, bad checksums, paymentAllowed without settlement).
 * @returns {Array<{code: string, message: string}>}
 */
export function validateRegistry() {
  const problems = [];
  const seen = new Set();
  for (const a of ALL_REGISTRY_ASSETS) {
    const id = `${a.network}:${a.assetContract}`;
    if (seen.has(id)) problems.push(reason(REASON_CODES.REGISTRY_INVALID, `duplicate registry entry ${id}`));
    seen.add(id);
    if (!isValidContractAddress(a.assetContract ?? "")) {
      problems.push(reason(REASON_CODES.REGISTRY_INVALID, `${a.assetCode} contract fails StrKey checksum: ${a.assetContract}`));
    }
    if (a.issuer != null && !isValidAccountAddress(a.issuer)) {
      problems.push(reason(REASON_CODES.REGISTRY_INVALID, `${a.assetCode} issuer fails StrKey checksum: ${a.issuer}`));
    }
    if (!Number.isInteger(a.decimals) || a.decimals < 0 || a.decimals > 18) {
      problems.push(reason(REASON_CODES.REGISTRY_INVALID, `${a.assetCode} decimals unreadable: ${a.decimals}`));
    }
    if (!a.riskClass || !a.riskLabel || !a.assetClass) {
      problems.push(reason(REASON_CODES.REGISTRY_INVALID, `${a.assetCode} on ${a.network} has no risk label`));
    }
    if (a.paymentAllowed === true && a.settlementProven !== true) {
      problems.push(reason(REASON_CODES.REGISTRY_INVALID, `${a.assetCode} paymentAllowed without proven settlement`));
    }
    if (a.paymentAllowed === true && a.network !== "stellar:testnet") {
      problems.push(reason(REASON_CODES.REGISTRY_INVALID, `${a.assetCode} paymentAllowed outside testnet, mainnet payment is not claimed`));
    }
    if (a.issuer != null && !a.expectedIssuerFlags) {
      problems.push(reason(REASON_CODES.REGISTRY_INVALID, `${a.assetCode} has an issuer but no expected flag baseline`));
    }
  }
  if (!Number.isFinite(Date.parse(REGISTRY_EXPIRES_AT))) {
    problems.push(reason(REASON_CODES.REGISTRY_INVALID, "registry expiry is unreadable"));
  }
  return problems;
}

// The registry digest binds a verdict to the exact registry contents,
// version, governance, and changelog it used. It is not a signature:
// whoever controls the deployed code controls the registry, and the
// digest only makes that visible.
/**
 * @returns {string} SHA-256 hex digest of the full registry.
 */
export function registryDigest() {
  return createHash("sha256").update(canonicalJson({
    version: REGISTRY_VERSION,
    verifiedAt: REGISTRY_VERIFIED_AT,
    reviewBy: REGISTRY_REVIEW_BY,
    expiresAt: REGISTRY_EXPIRES_AT,
    governance: REGISTRY_GOVERNANCE,
    changelog: REGISTRY_CHANGELOG,
    testnet: OFFICIAL_TESTNET_ASSETS,
    mainnet: OFFICIAL_MAINNET_ASSETS,
    native: { testnet: NATIVE_XLM_SAC, mainnet: NATIVE_XLM_MAINNET_SAC },
  })).digest("hex");
}

/**
 * Registry identity carried in every verdict and lookup.
 * @param {Date|number|string} [now]
 * @returns {object}
 */
export function registryInfo(now = undefined) {
  const status = registryStatus(now);
  return {
    version: REGISTRY_VERSION,
    verifiedAt: REGISTRY_VERIFIED_AT,
    reviewBy: REGISTRY_REVIEW_BY,
    expiresAt: REGISTRY_EXPIRES_AT,
    expired: status.expired,
    digest: registryDigest(),
    signed: false,
    note: "Versioned registry with digest and 30 day review expiry in every verdict. Not signed; deploy control can still change it, the digest makes the change visible. Expired registry fails closed.",
  };
}
