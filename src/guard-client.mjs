// Fonsara Attested Collateral Guard client helpers.
// Pure functions, no network, no secrets. The signed attestation
// message built here must match contracts/collateral-guard/src/lib.rs
// byte for byte. One attestation binds the whole loop: reserves and
// NAV, oracle price, provenance hash, the attestor credential, and the
// cross-chain origin proof. The contract fails closed when any part
// is stale, revoked, expired, or mismatched.
//
// Honesty: a credential record here is a status registry entry, not a
// real compliance provider check. An origin record binds hashes of an
// origin and bridge descriptor, it is not a bridge proof and does not
// verify anything on another chain. No ZK or post-quantum claim.

export const ATTESTATION_DOMAIN_V2 = "fonsara:attested-collateral:v2:";
export const SCALE = 10_000_000n;
export const HEALTH_CAP_BPS = 1_000_000;

export const GUARD_REASONS = {
  0: "open",
  1: "no attestation",
  2: "stale or expired attestation",
  3: "under-reserved",
  4: "oracle deviation beyond bound",
  5: "provenance hash mismatch",
  6: "asset symbol mismatch",
  7: "invalid supply",
  8: "paused by admin",
  9: "attestor not recognized",
  10: "credential revoked, suspended, or expired",
  11: "cross-chain origin inactive, expired, or proof mismatch",
};

export const GUARD_ERRORS = {
  1: "NoAttestation",
  2: "StaleAttestation",
  3: "UnderReserved",
  4: "OracleDeviation",
  5: "FutureAttestation",
  6: "InsufficientCollateral",
  7: "InvalidAmount",
  8: "InvalidAttestationValues",
  9: "ReplayAttestation",
  10: "ProvenanceMismatch",
  11: "Paused",
  12: "UnknownAttestor",
  13: "AttestorInactive",
  14: "AttestorExpired",
  15: "AttestorVersionMismatch",
  16: "InvalidConfig",
  17: "Unauthorized",
  18: "ArithmeticOverflow",
  19: "NotLiquidatable",
  20: "LegacyAttestationDisabled",
  21: "AssetProvenanceMismatch",
  22: "InvalidSupply",
  23: "AttestorAlreadyRegistered",
  24: "NoPendingAdmin",
  25: "LastAttestor",
  26: "CredentialUnknown",
  27: "CredentialRevoked",
  28: "CredentialExpired",
  29: "CredentialSubjectMismatch",
  30: "OriginUnknown",
  31: "OriginInactive",
  32: "OriginExpired",
  33: "OriginProofMismatch",
  34: "CredentialVersionMismatch",
  35: "CredentialAlreadyRegistered",
  36: "OriginAlreadyRegistered",
};

export function guardReasonLabel(reasonCode) {
  return GUARD_REASONS[reasonCode] ?? `unknown reason ${reasonCode}`;
}

function bytes32(value, name) {
  const buffer = Buffer.from(value);
  if (buffer.length !== 32) {
    throw new Error(`${name} must be 32 bytes, got ${buffer.length}`);
  }
  return buffer;
}

function i128be(value, name) {
  const bigint = BigInt(value);
  const buffer = Buffer.alloc(16);
  let remaining = bigint < 0n ? (1n << 128n) + bigint : bigint;
  if (remaining < 0n || remaining >= 1n << 128n) {
    throw new Error(`${name} does not fit in i128`);
  }
  for (let i = 15; i >= 0; i -= 1) {
    buffer[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return buffer;
}

function u64be(value, name) {
  const bigint = BigInt(value);
  if (bigint < 0n || bigint >= 1n << 64n) {
    throw new Error(`${name} does not fit in u64`);
  }
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(bigint);
  return buffer;
}

function u32be(value, name) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < 0 || number > 0xffffffff) {
    throw new Error(`${name} does not fit in u32`);
  }
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32BE(number);
  return buffer;
}

export const ZERO_HASH = Buffer.alloc(32);

// Build the exact v2 attestation message the guard verifies.
// assetId is the 56 character contract id, attestorPublicKey the raw
// 32 byte ed25519 key. Money values are BigInt scaled by 1e7.
export function buildAttestationMessageV2({
  assetId,
  attestorPublicKey,
  reservesScaled,
  navScaled,
  oracleScaled,
  issuedAt,
  expiresAt,
  sequence,
  attestorVersion,
  provenanceHash = ZERO_HASH,
  credentialId = ZERO_HASH,
  credentialVersion = 0,
  originId = ZERO_HASH,
  originProofHash = ZERO_HASH,
}) {
  if (typeof assetId !== "string" || assetId.length !== 56) {
    throw new Error("assetId must be a 56 character contract id");
  }
  return Buffer.concat([
    Buffer.from(ATTESTATION_DOMAIN_V2, "utf8"),
    Buffer.from(assetId, "utf8"),
    bytes32(attestorPublicKey, "attestorPublicKey"),
    i128be(reservesScaled, "reservesScaled"),
    i128be(navScaled, "navScaled"),
    i128be(oracleScaled, "oracleScaled"),
    u64be(issuedAt, "issuedAt"),
    u64be(expiresAt, "expiresAt"),
    u64be(sequence, "sequence"),
    u32be(attestorVersion, "attestorVersion"),
    bytes32(provenanceHash, "provenanceHash"),
    bytes32(credentialId, "credentialId"),
    u32be(credentialVersion, "credentialVersion"),
    bytes32(originId, "originId"),
    bytes32(originProofHash, "originProofHash"),
  ]);
}

// Mirror of the contract config validation. Returns a list of
// problems, empty when the config is acceptable onchain.
export function validateGuardConfig({
  maxAgeSecs,
  maxDeviationBps,
  ltvBps,
  liquidationThresholdBps,
  closeFactorBps,
  liquidationBonusBps,
}) {
  const problems = [];
  if (!(maxAgeSecs >= 60 && maxAgeSecs <= 604_800)) {
    problems.push("maxAgeSecs must be between 60 and 604800");
  }
  if (!(maxDeviationBps >= 1 && maxDeviationBps <= 5_000)) {
    problems.push("maxDeviationBps must be between 1 and 5000");
  }
  if (!(ltvBps >= 100 && ltvBps <= 9_000)) {
    problems.push("ltvBps must be between 100 and 9000");
  }
  if (!(liquidationThresholdBps > ltvBps && liquidationThresholdBps <= 9_800)) {
    problems.push("liquidationThresholdBps must exceed ltvBps and be at most 9800");
  }
  if (!(closeFactorBps >= 100 && closeFactorBps <= 10_000)) {
    problems.push("closeFactorBps must be between 100 and 10000");
  }
  if (!(liquidationBonusBps >= 0 && liquidationBonusBps <= 2_000)) {
    problems.push("liquidationBonusBps must be between 0 and 2000");
  }
  return problems;
}

// Mirror of the contract health math at the conservative price
// min(NAV, oracle). All money values are BigInt scaled by 1e7,
// collateral is in base units.
export function positionHealth({
  collateralBaseUnits,
  debtScaled,
  navScaled,
  oracleScaled,
  ltvBps = 5_000,
  liquidationThresholdBps = 7_500,
}) {
  const price = navScaled < oracleScaled ? navScaled : oracleScaled;
  const collateralValueScaled = (collateralBaseUnits * price) / SCALE;
  const maxDebtScaled = (collateralValueScaled * BigInt(ltvBps)) / 10_000n;
  const liquidationValueScaled =
    (collateralValueScaled * BigInt(liquidationThresholdBps)) / 10_000n;
  let healthBps = HEALTH_CAP_BPS;
  if (debtScaled > 0n) {
    const raw = (liquidationValueScaled * 10_000n) / debtScaled;
    healthBps = raw > BigInt(HEALTH_CAP_BPS) ? HEALTH_CAP_BPS : Number(raw);
  }
  return {
    collateralValueScaled,
    maxDebtScaled,
    liquidationValueScaled,
    healthBps,
    liquidatable: debtScaled > liquidationValueScaled,
    valuationPriceScaled: price,
  };
}

// Deviation of oracle from NAV in bps, mirroring the contract.
export function oracleDeviationBps(navScaled, oracleScaled) {
  const diff = oracleScaled > navScaled ? oracleScaled - navScaled : navScaled - oracleScaled;
  return Number((diff * 10_000n) / navScaled);
}
