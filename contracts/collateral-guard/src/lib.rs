#![no_std]
// Fonsara Attested Collateral Guard.
// A Soroban guard that lets a tokenized asset be used as collateral only
// while a fresh attestation, signed by a recognized attestor, shows
// reserves covering the token supply at NAV and the oracle price within
// a deviation bound of NAV. When the attestation is stale, tampered,
// under-reserved, from a revoked or expired attestor, carrying the
// wrong provenance hash, or the oracle deviates too far, new borrows
// stop onchain. Repay and adding collateral always stay open. A fresh
// valid attestation (renewal) reopens borrowing.
//
// Governance: the admin maintains an attestor registry (add, remove,
// rotate, per-attestor expiry and version), validated risk config
// (freshness, oracle deviation, LTV, liquidation threshold, close
// factor, liquidation bonus), an emergency borrow pause, expected
// provenance hash and asset symbol, and two-step admin transfer. Every
// governance change emits an audit event and bumps a config version.
//
// Integrated loop, one borrow gate: the same signed attestation also
// binds an attestor or issuer credential and a cross-chain origin
// provenance record. Credential status (active, suspended, revoked),
// credential expiry and subject, origin registration (origin chain,
// bridge hash, origin asset hash), origin expiry, and the origin
// proof hash are all checked at submission and again on every guard
// evaluation, so revoking a credential or deactivating an origin
// after an attestation closes borrowing until renewal. Both are
// required by default. Honesty: a credential record is a status
// registry entry, not a real compliance provider check, and an origin
// record binds descriptor hashes, it is not a bridge proof and
// verifies nothing on another chain. No ZK or post-quantum claim is
// made anywhere in this contract.
//
// Health and liquidation guard: positions expose a health factor at
// the conservative price min(NAV, oracle). Past the liquidation
// threshold, anyone may apply the liquidation guard: repay up to the
// close factor of the debt and seize collateral ledger units plus the
// bonus. This is a ledger guard only. No debt asset is transferred,
// no collateral token moves, and no real liquidation, auction, or
// redemption exists here. Do not claim otherwise.
//
// Scope honesty: this is a testnet staging build. The asset in the
// recorded spike is a self-issued test token, not a real-world asset.
// Positions are a guard ledger, not a lending pool, and token custody
// transfer into the guard is not proven here. Attestors are testnet
// keys; who recognizes attestors in production and what reserves
// really exist offchain are outside this contract. The guard proves
// signature, freshness, integrity, provenance-hash match, and numeric
// sufficiency of the attestation, never the truth of offchain reserves.
//
// Attestation message v2 (signed bytes, all integers big-endian):
//   "fonsara:attested-collateral:v2:"
//   asset contract id, 56 ASCII chars
//   attestor ed25519 public key, 32 bytes
//   reserves_scaled i128, nav_scaled i128, oracle_scaled i128
//   issued_at u64, expires_at u64, sequence u64, attestor_version u32
//   provenance_hash 32 bytes (hash of the reserve or provenance report)
//   credential_id 32 bytes, credential_version u32
//   origin_id 32 bytes, origin_proof_hash 32 bytes
// Sequence is strictly monotonic, so an older good attestation cannot
// be replayed over a newer bad one. The v1 message from the recorded
// 24 Dec 2026 spike is kept behind an admin switch that defaults off.

use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype, Address,
    Bytes, BytesN, Env, String,
};

const DOMAIN_V1: &[u8] = b"fonsara:attested-collateral:v1:";
const DOMAIN_V2: &[u8] = b"fonsara:attested-collateral:v2:";
const SCALE: i128 = 10_000_000; // 7 decimals, Stellar convention
const BPS: i128 = 10_000;
const MAX_FUTURE_SKEW_SECS: u64 = 300;
// Sanity caps so checked math has headroom. Scaled by 1e7, so the cap
// is 1e17 whole units, far above any plausible reserve or NAV figure.
const MAX_SCALED: i128 = 1_000_000_000_000_000_000_000_000; // 1e24
const HEALTH_CAP_BPS: u32 = 1_000_000;
const INSTANCE_TTL_THRESHOLD: u32 = 50_000;
const INSTANCE_TTL_EXTEND_TO: u32 = 200_000;

#[contractclient(name = "TokenClient")]
pub trait TokenInterface {
    fn total_supply(env: Env) -> i128;
    fn decimals(env: Env) -> u32;
    fn symbol(env: Env) -> String;
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub reserves_scaled: i128,
    pub nav_scaled: i128,
    pub oracle_scaled: i128,
    pub issued_at: u64,
    pub submitted_at: u64,
    pub ledger: u32,
    pub attestor: BytesN<32>,
    pub attestor_version: u32,
    pub sequence: u64,
    pub expires_at: u64,
    pub provenance_hash: BytesN<32>,
    pub credential_id: BytesN<32>,
    pub credential_version: u32,
    pub origin_id: BytesN<32>,
    pub origin_proof_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardStatus {
    pub open: bool,
    // 0 open, 1 no attestation, 2 stale or expired, 3 under-reserved,
    // 4 oracle deviation, 5 provenance mismatch, 6 asset symbol
    // mismatch, 7 invalid supply, 8 paused, 9 attestor not recognized,
    // 10 credential invalid, 11 cross-chain origin invalid
    pub reason_code: u32,
    pub supply_base_units: i128,
    pub required_reserves_scaled: i128,
    pub reserves_scaled: i128,
    pub deviation_bps: u32,
    pub attestation_age_secs: u64,
    pub coverage_bps: u32,
    pub nav_scaled: i128,
    pub oracle_scaled: i128,
    pub sequence: u64,
    pub expires_at: u64,
    pub attestor_version: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Position {
    pub collateral_base_units: i128,
    pub debt_scaled: i128,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionHealth {
    pub collateral_base_units: i128,
    pub debt_scaled: i128,
    pub collateral_value_scaled: i128,
    pub max_debt_scaled: i128,
    pub liquidation_value_scaled: i128,
    // liquidation_value / debt in bps. Below 10000 means liquidatable.
    // Capped at 1000000, which also covers the zero-debt case.
    pub health_bps: u32,
    pub liquidatable: bool,
    pub valuation_price_scaled: i128,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestorRecord {
    pub active: bool,
    pub version: u32,
    pub added_at: u64,
    pub updated_at: u64,
    // 0 means no expiry.
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardConfig {
    pub admin: Address,
    pub pending_admin: Option<Address>,
    pub asset: Address,
    pub primary_attestor: BytesN<32>,
    pub max_age_secs: u64,
    pub max_deviation_bps: u32,
    pub ltv_bps: u32,
    pub liquidation_threshold_bps: u32,
    pub close_factor_bps: u32,
    pub liquidation_bonus_bps: u32,
    pub paused: bool,
    pub legacy_attestation_enabled: bool,
    pub config_version: u32,
    pub expected_provenance_hash: Option<BytesN<32>>,
    pub expected_asset_symbol: Option<String>,
    pub require_credential: bool,
    pub require_origin: bool,
    pub expected_origin_proof_hash: Option<BytesN<32>>,
}

// Credential status values: 0 active, 1 suspended, 2 revoked.
// Revoked is terminal for that credential id.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRecord {
    pub subject: BytesN<32>,
    pub issuer_hash: BytesN<32>,
    pub scope_hash: BytesN<32>,
    pub status: u32,
    pub version: u32,
    pub issued_at: u64,
    pub expires_at: u64,
    pub updated_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginRecord {
    pub chain_id: u32,
    pub bridge_hash: BytesN<32>,
    pub origin_asset_hash: BytesN<32>,
    pub active: bool,
    pub version: u32,
    pub expires_at: u64,
    pub updated_at: u64,
}

#[contracttype]
enum DataKey {
    Config,
    LatestAttestation,
    LastSequence,
    ActiveAttestorCount,
    Attestor(BytesN<32>),
    Credential(BytesN<32>),
    Origin(BytesN<32>),
    Position(Address),
}

// Error codes 1 to 8 are unchanged from the recorded testnet spike so
// existing evidence and integrators keep their meaning.
#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum GuardError {
    NoAttestation = 1,
    StaleAttestation = 2,
    UnderReserved = 3,
    OracleDeviation = 4,
    FutureAttestation = 5,
    InsufficientCollateral = 6,
    InvalidAmount = 7,
    InvalidAttestationValues = 8,
    ReplayAttestation = 9,
    ProvenanceMismatch = 10,
    Paused = 11,
    UnknownAttestor = 12,
    AttestorInactive = 13,
    AttestorExpired = 14,
    AttestorVersionMismatch = 15,
    InvalidConfig = 16,
    Unauthorized = 17,
    ArithmeticOverflow = 18,
    NotLiquidatable = 19,
    LegacyAttestationDisabled = 20,
    AssetProvenanceMismatch = 21,
    InvalidSupply = 22,
    AttestorAlreadyRegistered = 23,
    NoPendingAdmin = 24,
    LastAttestor = 25,
    CredentialUnknown = 26,
    CredentialRevoked = 27,
    CredentialExpired = 28,
    CredentialSubjectMismatch = 29,
    OriginUnknown = 30,
    OriginInactive = 31,
    OriginExpired = 32,
    OriginProofMismatch = 33,
    CredentialVersionMismatch = 34,
    CredentialAlreadyRegistered = 35,
    OriginAlreadyRegistered = 36,
}

#[contractevent]
pub struct AttestationSubmitted {
    #[topic]
    pub asset: Address,
    pub reserves_scaled: i128,
    pub nav_scaled: i128,
    pub oracle_scaled: i128,
    pub issued_at: u64,
    pub expires_at: u64,
    pub sequence: u64,
    pub attestor_version: u32,
}

#[contractevent]
pub struct Borrowed {
    #[topic]
    pub user: Address,
    pub amount_scaled: i128,
    pub debt_scaled: i128,
}

#[contractevent]
pub struct Repaid {
    #[topic]
    pub user: Address,
    pub amount_scaled: i128,
    pub debt_scaled: i128,
}

#[contractevent]
pub struct CollateralDeposited {
    #[topic]
    pub user: Address,
    pub amount_base_units: i128,
    pub collateral_base_units: i128,
}

#[contractevent]
pub struct CollateralWithdrawn {
    #[topic]
    pub user: Address,
    pub amount_base_units: i128,
    pub collateral_base_units: i128,
}

// Ledger-only liquidation guard. No token transfer happens.
#[contractevent]
pub struct LiquidationGuardApplied {
    #[topic]
    pub user: Address,
    #[topic]
    pub liquidator: Address,
    pub repaid_scaled: i128,
    pub seized_base_units: i128,
    pub debt_scaled: i128,
    pub collateral_base_units: i128,
}

#[contractevent]
pub struct AttestorAdded {
    pub version: u32,
    pub expires_at: u64,
    pub active_attestor_count: u32,
}

#[contractevent]
pub struct AttestorRemoved {
    pub version: u32,
    pub active_attestor_count: u32,
}

#[contractevent]
pub struct AttestorRotated {
    pub old_version: u32,
    pub new_version: u32,
    pub expires_at: u64,
    pub active_attestor_count: u32,
}

#[contractevent]
pub struct ConfigUpdated {
    pub config_version: u32,
    pub max_age_secs: u64,
    pub max_deviation_bps: u32,
    pub ltv_bps: u32,
    pub liquidation_threshold_bps: u32,
    pub close_factor_bps: u32,
    pub liquidation_bonus_bps: u32,
}

#[contractevent]
pub struct PausedChanged {
    pub paused: bool,
    pub config_version: u32,
}

#[contractevent]
pub struct ProvenanceExpectationChanged {
    pub expected_set: bool,
    pub config_version: u32,
}

#[contractevent]
pub struct AssetSymbolExpectationChanged {
    pub expected_set: bool,
    pub config_version: u32,
}

#[contractevent]
pub struct LegacyAttestationChanged {
    pub enabled: bool,
    pub config_version: u32,
}

#[contractevent]
pub struct CredentialRegistered {
    pub version: u32,
    pub expires_at: u64,
}

#[contractevent]
pub struct CredentialStatusChanged {
    pub status: u32,
    pub version: u32,
}

#[contractevent]
pub struct OriginRegistered {
    pub chain_id: u32,
    pub version: u32,
    pub expires_at: u64,
}

#[contractevent]
pub struct OriginActiveChanged {
    pub active: bool,
    pub version: u32,
}

#[contractevent]
pub struct IntegrationRequirementsChanged {
    pub require_credential: bool,
    pub require_origin: bool,
    pub config_version: u32,
}

#[contractevent]
pub struct AdminProposed {
    #[topic]
    pub pending_admin: Address,
    pub config_version: u32,
}

#[contractevent]
pub struct AdminTransferred {
    #[topic]
    pub new_admin: Address,
    pub config_version: u32,
}

fn asset_bytes(asset: &Address) -> [u8; 56] {
    let asset_id = asset.to_string();
    let mut bytes = [0u8; 56];
    asset_id.copy_into_slice(&mut bytes);
    bytes
}

fn attestation_message_v1(
    env: &Env,
    asset: &Address,
    reserves_scaled: i128,
    nav_scaled: i128,
    oracle_scaled: i128,
    issued_at: u64,
) -> Bytes {
    let mut message = Bytes::from_slice(env, DOMAIN_V1);
    message.append(&Bytes::from_slice(env, &asset_bytes(asset)));
    message.append(&Bytes::from_slice(env, &reserves_scaled.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &nav_scaled.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &oracle_scaled.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &issued_at.to_be_bytes()));
    message
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn attestation_message_v2(
    env: &Env,
    asset: &Address,
    attestor: &BytesN<32>,
    reserves_scaled: i128,
    nav_scaled: i128,
    oracle_scaled: i128,
    issued_at: u64,
    expires_at: u64,
    sequence: u64,
    attestor_version: u32,
    provenance_hash: &BytesN<32>,
    credential_id: &BytesN<32>,
    credential_version: u32,
    origin_id: &BytesN<32>,
    origin_proof_hash: &BytesN<32>,
) -> Bytes {
    let mut message = Bytes::from_slice(env, DOMAIN_V2);
    message.append(&Bytes::from_slice(env, &asset_bytes(asset)));
    message.append(&Bytes::from_slice(env, &attestor.to_array()));
    message.append(&Bytes::from_slice(env, &reserves_scaled.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &nav_scaled.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &oracle_scaled.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &issued_at.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &expires_at.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &sequence.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &attestor_version.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &provenance_hash.to_array()));
    message.append(&Bytes::from_slice(env, &credential_id.to_array()));
    message.append(&Bytes::from_slice(env, &credential_version.to_be_bytes()));
    message.append(&Bytes::from_slice(env, &origin_id.to_array()));
    message.append(&Bytes::from_slice(env, &origin_proof_hash.to_array()));
    message
}

fn mul_div(a: i128, b: i128, denominator: i128) -> Result<i128, GuardError> {
    a.checked_mul(b)
        .map(|product| product / denominator)
        .ok_or(GuardError::ArithmeticOverflow)
}

fn validate_risk_config(
    max_age_secs: u64,
    max_deviation_bps: u32,
    ltv_bps: u32,
    liquidation_threshold_bps: u32,
    close_factor_bps: u32,
    liquidation_bonus_bps: u32,
) -> Result<(), GuardError> {
    let ok = (60..=604_800).contains(&max_age_secs)
        && (1..=5_000).contains(&max_deviation_bps)
        && (100..=9_000).contains(&ltv_bps)
        && liquidation_threshold_bps > ltv_bps
        && liquidation_threshold_bps <= 9_800
        && (100..=10_000).contains(&close_factor_bps)
        && liquidation_bonus_bps <= 2_000;
    if ok {
        Ok(())
    } else {
        Err(GuardError::InvalidConfig)
    }
}

fn config_of(env: &Env) -> GuardConfig {
    env.storage().instance().get(&DataKey::Config).unwrap()
}

fn save_config(env: &Env, config: &GuardConfig) {
    env.storage().instance().set(&DataKey::Config, config);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

fn require_admin(env: &Env, admin: &Address) -> Result<GuardConfig, GuardError> {
    let config = config_of(env);
    if *admin != config.admin {
        return Err(GuardError::Unauthorized);
    }
    admin.require_auth();
    Ok(config)
}

fn attestor_record(env: &Env, key: &BytesN<32>) -> Option<AttestorRecord> {
    env.storage()
        .persistent()
        .get(&DataKey::Attestor(key.clone()))
}

fn save_attestor(env: &Env, key: &BytesN<32>, record: &AttestorRecord) {
    let storage_key = DataKey::Attestor(key.clone());
    env.storage().persistent().set(&storage_key, record);
    env.storage()
        .persistent()
        .extend_ttl(&storage_key, INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

fn active_attestor_count(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&DataKey::ActiveAttestorCount)
        .unwrap_or(0)
}

fn set_active_attestor_count(env: &Env, count: u32) {
    env.storage()
        .instance()
        .set(&DataKey::ActiveAttestorCount, &count);
}

fn check_attestor_recognized(
    env: &Env,
    key: &BytesN<32>,
    expected_version: Option<u32>,
) -> Result<AttestorRecord, GuardError> {
    let record = attestor_record(env, key).ok_or(GuardError::UnknownAttestor)?;
    if !record.active {
        return Err(GuardError::AttestorInactive);
    }
    if record.expires_at != 0 && env.ledger().timestamp() > record.expires_at {
        return Err(GuardError::AttestorExpired);
    }
    if let Some(version) = expected_version {
        if version != record.version {
            return Err(GuardError::AttestorVersionMismatch);
        }
    }
    Ok(record)
}

fn is_zero_hash(value: &BytesN<32>) -> bool {
    value.to_array() == [0u8; 32]
}

fn credential_record(env: &Env, id: &BytesN<32>) -> Option<CredentialRecord> {
    env.storage()
        .persistent()
        .get(&DataKey::Credential(id.clone()))
}

fn save_credential(env: &Env, id: &BytesN<32>, record: &CredentialRecord) {
    let key = DataKey::Credential(id.clone());
    env.storage().persistent().set(&key, record);
    env.storage()
        .persistent()
        .extend_ttl(&key, INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

fn origin_record(env: &Env, id: &BytesN<32>) -> Option<OriginRecord> {
    env.storage().persistent().get(&DataKey::Origin(id.clone()))
}

fn save_origin(env: &Env, id: &BytesN<32>, record: &OriginRecord) {
    let key = DataKey::Origin(id.clone());
    env.storage().persistent().set(&key, record);
    env.storage()
        .persistent()
        .extend_ttl(&key, INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

// A presented credential is always validated, even when the
// requirement is switched off. Zero id passes only when not required.
fn check_credential(
    env: &Env,
    config: &GuardConfig,
    attestor: &BytesN<32>,
    credential_id: &BytesN<32>,
    credential_version: u32,
) -> Result<(), GuardError> {
    if is_zero_hash(credential_id) {
        return if config.require_credential {
            Err(GuardError::CredentialUnknown)
        } else {
            Ok(())
        };
    }
    let record = credential_record(env, credential_id).ok_or(GuardError::CredentialUnknown)?;
    if record.subject != *attestor {
        return Err(GuardError::CredentialSubjectMismatch);
    }
    if credential_version != record.version {
        return Err(GuardError::CredentialVersionMismatch);
    }
    if record.status != 0 {
        return Err(GuardError::CredentialRevoked);
    }
    if env.ledger().timestamp() > record.expires_at {
        return Err(GuardError::CredentialExpired);
    }
    Ok(())
}

fn check_origin(
    env: &Env,
    config: &GuardConfig,
    origin_id: &BytesN<32>,
    origin_proof_hash: &BytesN<32>,
) -> Result<(), GuardError> {
    if is_zero_hash(origin_id) {
        return if config.require_origin {
            Err(GuardError::OriginUnknown)
        } else {
            Ok(())
        };
    }
    let record = origin_record(env, origin_id).ok_or(GuardError::OriginUnknown)?;
    if !record.active {
        return Err(GuardError::OriginInactive);
    }
    if record.expires_at != 0 && env.ledger().timestamp() > record.expires_at {
        return Err(GuardError::OriginExpired);
    }
    if config.require_origin && is_zero_hash(origin_proof_hash) {
        return Err(GuardError::OriginProofMismatch);
    }
    if let Some(expected) = &config.expected_origin_proof_hash {
        if *expected != *origin_proof_hash {
            return Err(GuardError::OriginProofMismatch);
        }
    }
    Ok(())
}

fn position_of(env: &Env, user: &Address) -> Position {
    env.storage()
        .persistent()
        .get(&DataKey::Position(user.clone()))
        .unwrap_or(Position {
            collateral_base_units: 0,
            debt_scaled: 0,
        })
}

fn save_position(env: &Env, user: &Address, position: &Position) {
    let key = DataKey::Position(user.clone());
    env.storage().persistent().set(&key, position);
    env.storage()
        .persistent()
        .extend_ttl(&key, INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

fn latest_attestation(env: &Env) -> Option<Attestation> {
    env.storage().instance().get(&DataKey::LatestAttestation)
}

fn valuation_price(att: &Attestation) -> i128 {
    att.nav_scaled.min(att.oracle_scaled)
}

fn collateral_value(position: &Position, price_scaled: i128) -> Result<i128, GuardError> {
    mul_div(position.collateral_base_units, price_scaled, SCALE)
}

fn health_of(
    config: &GuardConfig,
    position: &Position,
    price_scaled: i128,
) -> Result<PositionHealth, GuardError> {
    let value = collateral_value(position, price_scaled)?;
    let max_debt = mul_div(value, config.ltv_bps as i128, BPS)?;
    let liquidation_value = mul_div(value, config.liquidation_threshold_bps as i128, BPS)?;
    let health_bps = if position.debt_scaled <= 0 {
        HEALTH_CAP_BPS
    } else {
        let raw = mul_div(liquidation_value, BPS, position.debt_scaled)?;
        if raw > HEALTH_CAP_BPS as i128 {
            HEALTH_CAP_BPS
        } else if raw < 0 {
            0
        } else {
            raw as u32
        }
    };
    Ok(PositionHealth {
        collateral_base_units: position.collateral_base_units,
        debt_scaled: position.debt_scaled,
        collateral_value_scaled: value,
        max_debt_scaled: max_debt,
        liquidation_value_scaled: liquidation_value,
        health_bps,
        liquidatable: position.debt_scaled > liquidation_value,
        valuation_price_scaled: price_scaled,
    })
}

fn status_of(env: &Env) -> GuardStatus {
    let config = config_of(env);
    let supply = TokenClient::new(env, &config.asset).total_supply();
    let Some(att) = latest_attestation(env) else {
        return GuardStatus {
            open: false,
            reason_code: 1,
            supply_base_units: supply,
            required_reserves_scaled: 0,
            reserves_scaled: 0,
            deviation_bps: 0,
            attestation_age_secs: 0,
            coverage_bps: 0,
            nav_scaled: 0,
            oracle_scaled: 0,
            sequence: 0,
            expires_at: 0,
            attestor_version: 0,
        };
    };
    let now = env.ledger().timestamp();
    let age = now.saturating_sub(att.issued_at);
    let supply_valid = supply >= 0;
    let required = if supply_valid {
        mul_div(supply, att.nav_scaled, SCALE).unwrap_or(i128::MAX)
    } else {
        0
    };
    let deviation_bps = {
        let diff = (att.oracle_scaled - att.nav_scaled).abs();
        match mul_div(diff, BPS, att.nav_scaled) {
            Ok(value) if value <= u32::MAX as i128 => value as u32,
            _ => u32::MAX,
        }
    };
    let coverage_bps = if required > 0 {
        match mul_div(att.reserves_scaled, BPS, required) {
            Ok(value) if value <= u32::MAX as i128 => value as u32,
            _ => u32::MAX,
        }
    } else {
        HEALTH_CAP_BPS
    };
    let attestor_recognized =
        check_attestor_recognized(env, &att.attestor, Some(att.attestor_version)).is_ok();
    // Legacy v1 attestations (sequence 0) predate credential and
    // origin binding and are exempt here. They only exist when the
    // admin explicitly enabled the weaker legacy path.
    let credential_ok = att.sequence == 0
        || check_credential(
            env,
            &config,
            &att.attestor,
            &att.credential_id,
            att.credential_version,
        )
        .is_ok();
    let origin_ok = att.sequence == 0
        || check_origin(env, &config, &att.origin_id, &att.origin_proof_hash).is_ok();
    let stale = age > config.max_age_secs || now > att.expires_at;
    let provenance_ok = match &config.expected_provenance_hash {
        Some(expected) => *expected == att.provenance_hash,
        None => true,
    };
    let symbol_ok = match &config.expected_asset_symbol {
        Some(expected) => TokenClient::new(env, &config.asset).symbol() == *expected,
        None => true,
    };
    let reason_code = if !attestor_recognized {
        9
    } else if !credential_ok {
        10
    } else if !origin_ok {
        11
    } else if stale {
        2
    } else if !supply_valid {
        7
    } else if att.reserves_scaled < required {
        3
    } else if deviation_bps > config.max_deviation_bps {
        4
    } else if !provenance_ok {
        5
    } else if !symbol_ok {
        6
    } else if config.paused {
        8
    } else {
        0
    };
    GuardStatus {
        open: reason_code == 0,
        reason_code,
        supply_base_units: supply,
        required_reserves_scaled: required,
        reserves_scaled: att.reserves_scaled,
        deviation_bps,
        attestation_age_secs: age,
        coverage_bps,
        nav_scaled: att.nav_scaled,
        oracle_scaled: att.oracle_scaled,
        sequence: att.sequence,
        expires_at: att.expires_at,
        attestor_version: att.attestor_version,
    }
}

fn error_for_reason(reason_code: u32) -> GuardError {
    match reason_code {
        1 => GuardError::NoAttestation,
        2 => GuardError::StaleAttestation,
        3 => GuardError::UnderReserved,
        5 => GuardError::ProvenanceMismatch,
        6 => GuardError::AssetProvenanceMismatch,
        7 => GuardError::InvalidSupply,
        8 => GuardError::Paused,
        9 => GuardError::AttestorInactive,
        10 => GuardError::CredentialRevoked,
        11 => GuardError::OriginInactive,
        _ => GuardError::OracleDeviation,
    }
}

fn validate_attestation_values(
    env: &Env,
    reserves_scaled: i128,
    nav_scaled: i128,
    oracle_scaled: i128,
    issued_at: u64,
    expires_at: u64,
) -> Result<(), GuardError> {
    if reserves_scaled < 0
        || reserves_scaled > MAX_SCALED
        || nav_scaled <= 0
        || nav_scaled > MAX_SCALED
        || oracle_scaled <= 0
        || oracle_scaled > MAX_SCALED
        || expires_at <= issued_at
    {
        return Err(GuardError::InvalidAttestationValues);
    }
    if issued_at > env.ledger().timestamp() + MAX_FUTURE_SKEW_SECS {
        return Err(GuardError::FutureAttestation);
    }
    Ok(())
}

fn store_attestation(env: &Env, config: &GuardConfig, attestation: Attestation) -> Attestation {
    env.storage()
        .instance()
        .set(&DataKey::LatestAttestation, &attestation);
    env.storage()
        .instance()
        .set(&DataKey::LastSequence, &attestation.sequence);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    AttestationSubmitted {
        asset: config.asset.clone(),
        reserves_scaled: attestation.reserves_scaled,
        nav_scaled: attestation.nav_scaled,
        oracle_scaled: attestation.oracle_scaled,
        issued_at: attestation.issued_at,
        expires_at: attestation.expires_at,
        sequence: attestation.sequence,
        attestor_version: attestation.attestor_version,
    }
    .publish(env);
    attestation
}

#[contract]
pub struct CollateralGuard;

#[contractimpl]
impl CollateralGuard {
    /// Defaults: LTV 50 percent, liquidation threshold 75 percent,
    /// close factor 50 percent, liquidation bonus 5 percent, borrow
    /// unpaused, legacy v1 attestation disabled. The asset must expose
    /// the token interface with 7 decimals, which is checked live here
    /// as the first provenance gate.
    pub fn __constructor(
        env: Env,
        admin: Address,
        attestor_public_key: BytesN<32>,
        asset: Address,
        max_age_secs: u64,
        max_deviation_bps: u32,
    ) -> Result<(), GuardError> {
        validate_risk_config(max_age_secs, max_deviation_bps, 5_000, 7_500, 5_000, 500)?;
        if attestor_public_key.to_array() == [0u8; 32] || admin == asset {
            return Err(GuardError::InvalidConfig);
        }
        let token = TokenClient::new(&env, &asset);
        if token.decimals() != 7 || token.total_supply() < 0 {
            return Err(GuardError::AssetProvenanceMismatch);
        }
        let now = env.ledger().timestamp();
        let config = GuardConfig {
            admin,
            pending_admin: None,
            asset,
            primary_attestor: attestor_public_key.clone(),
            max_age_secs,
            max_deviation_bps,
            ltv_bps: 5_000,
            liquidation_threshold_bps: 7_500,
            close_factor_bps: 5_000,
            liquidation_bonus_bps: 500,
            paused: false,
            legacy_attestation_enabled: false,
            config_version: 1,
            expected_provenance_hash: None,
            expected_asset_symbol: None,
            require_credential: true,
            require_origin: true,
            expected_origin_proof_hash: None,
        };
        save_config(&env, &config);
        save_attestor(
            &env,
            &attestor_public_key,
            &AttestorRecord {
                active: true,
                version: 1,
                added_at: now,
                updated_at: now,
                expires_at: 0,
            },
        );
        set_active_attestor_count(&env, 1);
        env.storage().instance().set(&DataKey::LastSequence, &0u64);
        Ok(())
    }

    pub fn config(env: Env) -> GuardConfig {
        config_of(&env)
    }

    pub fn attestor(env: Env, key: BytesN<32>) -> Option<AttestorRecord> {
        attestor_record(&env, &key)
    }

    pub fn active_attestor_count(env: Env) -> u32 {
        active_attestor_count(&env)
    }

    /// Submit a v2 attestation signed by a registered attestor. Anyone
    /// may relay it. Unknown, inactive, expired, or wrong-version
    /// attestors and replayed sequences are rejected before signature
    /// verification. A tampered value or wrong key panics in ed25519
    /// verification and stores nothing. A stale, under-reserved, or
    /// deviating attestation is stored but keeps borrowing closed, so
    /// the bad state is visible onchain instead of hidden.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_attestation_v2(
        env: Env,
        submitter: Address,
        attestor: BytesN<32>,
        reserves_scaled: i128,
        nav_scaled: i128,
        oracle_scaled: i128,
        issued_at: u64,
        expires_at: u64,
        sequence: u64,
        attestor_version: u32,
        provenance_hash: BytesN<32>,
        credential_id: BytesN<32>,
        credential_version: u32,
        origin_id: BytesN<32>,
        origin_proof_hash: BytesN<32>,
        signature: BytesN<64>,
    ) -> Result<Attestation, GuardError> {
        submitter.require_auth();
        validate_attestation_values(
            &env,
            reserves_scaled,
            nav_scaled,
            oracle_scaled,
            issued_at,
            expires_at,
        )?;
        let last_sequence: u64 = env
            .storage()
            .instance()
            .get(&DataKey::LastSequence)
            .unwrap_or(0);
        if sequence <= last_sequence {
            return Err(GuardError::ReplayAttestation);
        }
        if let Some(latest) = latest_attestation(&env) {
            if issued_at < latest.issued_at {
                return Err(GuardError::ReplayAttestation);
            }
        }
        check_attestor_recognized(&env, &attestor, Some(attestor_version))?;
        let config = config_of(&env);
        check_credential(
            &env,
            &config,
            &attestor,
            &credential_id,
            credential_version,
        )?;
        check_origin(&env, &config, &origin_id, &origin_proof_hash)?;
        let message = attestation_message_v2(
            &env,
            &config.asset,
            &attestor,
            reserves_scaled,
            nav_scaled,
            oracle_scaled,
            issued_at,
            expires_at,
            sequence,
            attestor_version,
            &provenance_hash,
            &credential_id,
            credential_version,
            &origin_id,
            &origin_proof_hash,
        );
        env.crypto().ed25519_verify(&attestor, &message, &signature);
        let attestation = Attestation {
            reserves_scaled,
            nav_scaled,
            oracle_scaled,
            issued_at,
            submitted_at: env.ledger().timestamp(),
            ledger: env.ledger().sequence(),
            attestor,
            attestor_version,
            sequence,
            expires_at,
            provenance_hash,
            credential_id,
            credential_version,
            origin_id,
            origin_proof_hash,
        };
        Ok(store_attestation(&env, &config, attestation))
    }

    /// Legacy v1 submission from the recorded spike. Disabled by
    /// default because v1 has no sequence, expiry, or provenance
    /// binding. The admin may enable it only before any v2 attestation
    /// exists, so it can never roll back a v2 state.
    pub fn submit_attestation(
        env: Env,
        submitter: Address,
        reserves_scaled: i128,
        nav_scaled: i128,
        oracle_scaled: i128,
        issued_at: u64,
        signature: BytesN<64>,
    ) -> Result<Attestation, GuardError> {
        submitter.require_auth();
        let config = config_of(&env);
        if !config.legacy_attestation_enabled {
            return Err(GuardError::LegacyAttestationDisabled);
        }
        let last_sequence: u64 = env
            .storage()
            .instance()
            .get(&DataKey::LastSequence)
            .unwrap_or(0);
        if last_sequence > 0 {
            return Err(GuardError::ReplayAttestation);
        }
        let expires_at = issued_at.saturating_add(config.max_age_secs);
        validate_attestation_values(
            &env,
            reserves_scaled,
            nav_scaled,
            oracle_scaled,
            issued_at,
            expires_at,
        )?;
        let record = check_attestor_recognized(&env, &config.primary_attestor, None)?;
        let message = attestation_message_v1(
            &env,
            &config.asset,
            reserves_scaled,
            nav_scaled,
            oracle_scaled,
            issued_at,
        );
        env.crypto()
            .ed25519_verify(&config.primary_attestor, &message, &signature);
        let attestation = Attestation {
            reserves_scaled,
            nav_scaled,
            oracle_scaled,
            issued_at,
            submitted_at: env.ledger().timestamp(),
            ledger: env.ledger().sequence(),
            attestor: config.primary_attestor.clone(),
            attestor_version: record.version,
            sequence: 0,
            expires_at,
            provenance_hash: BytesN::from_array(&env, &[0u8; 32]),
            credential_id: BytesN::from_array(&env, &[0u8; 32]),
            credential_version: 0,
            origin_id: BytesN::from_array(&env, &[0u8; 32]),
            origin_proof_hash: BytesN::from_array(&env, &[0u8; 32]),
        };
        Ok(store_attestation(&env, &config, attestation))
    }

    /// Current guard evaluation, read only. Supply is read live from
    /// the registered asset token contract, so minting more supply
    /// after an attestation immediately raises required reserves.
    pub fn guard_status(env: Env) -> GuardStatus {
        status_of(&env)
    }

    pub fn attestation(env: Env) -> Option<Attestation> {
        latest_attestation(&env)
    }

    pub fn position(env: Env, user: Address) -> Position {
        position_of(&env, &user)
    }

    /// Health at the conservative price min(NAV, oracle) from the
    /// latest attestation, fresh or not. Callers must read
    /// guard_status for freshness; health alone never opens borrowing.
    pub fn health(env: Env, user: Address) -> Result<PositionHealth, GuardError> {
        let att = latest_attestation(&env).ok_or(GuardError::NoAttestation)?;
        let config = config_of(&env);
        health_of(&config, &position_of(&env, &user), valuation_price(&att))
    }

    /// Adding collateral is always allowed, guard open or closed.
    pub fn deposit_collateral(
        env: Env,
        user: Address,
        amount_base_units: i128,
    ) -> Result<Position, GuardError> {
        user.require_auth();
        if amount_base_units <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        let mut position = position_of(&env, &user);
        position.collateral_base_units = position
            .collateral_base_units
            .checked_add(amount_base_units)
            .ok_or(GuardError::ArithmeticOverflow)?;
        save_position(&env, &user, &position);
        CollateralDeposited {
            user,
            amount_base_units,
            collateral_base_units: position.collateral_base_units,
        }
        .publish(&env);
        Ok(position)
    }

    /// Withdraw collateral. With no debt this is always allowed. With
    /// debt it needs a fresh attestation for valuation and the
    /// remaining collateral must still cover the debt at the LTV bound.
    pub fn withdraw_collateral(
        env: Env,
        user: Address,
        amount_base_units: i128,
    ) -> Result<Position, GuardError> {
        user.require_auth();
        if amount_base_units <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        let mut position = position_of(&env, &user);
        if amount_base_units > position.collateral_base_units {
            return Err(GuardError::InsufficientCollateral);
        }
        if position.debt_scaled > 0 {
            let status = status_of(&env);
            if status.reason_code == 1 {
                return Err(GuardError::NoAttestation);
            }
            if status.reason_code == 2 || status.reason_code == 9 {
                return Err(error_for_reason(status.reason_code));
            }
            let att = latest_attestation(&env).unwrap();
            let config = config_of(&env);
            let remaining = Position {
                collateral_base_units: position.collateral_base_units - amount_base_units,
                debt_scaled: position.debt_scaled,
            };
            let health = health_of(&config, &remaining, valuation_price(&att))?;
            if position.debt_scaled > health.max_debt_scaled {
                return Err(GuardError::InsufficientCollateral);
            }
        }
        position.collateral_base_units -= amount_base_units;
        save_position(&env, &user, &position);
        CollateralWithdrawn {
            user,
            amount_base_units,
            collateral_base_units: position.collateral_base_units,
        }
        .publish(&env);
        Ok(position)
    }

    /// New borrow. Stops onchain unless the guard is open and the debt
    /// stays within the LTV bound of collateral value at the
    /// conservative price min(NAV, oracle).
    pub fn borrow(
        env: Env,
        user: Address,
        amount_scaled: i128,
    ) -> Result<Position, GuardError> {
        user.require_auth();
        if amount_scaled <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        let status = status_of(&env);
        if !status.open {
            return Err(error_for_reason(status.reason_code));
        }
        let att = latest_attestation(&env).unwrap();
        let config = config_of(&env);
        let mut position = position_of(&env, &user);
        let health = health_of(&config, &position, valuation_price(&att))?;
        let new_debt = position
            .debt_scaled
            .checked_add(amount_scaled)
            .ok_or(GuardError::ArithmeticOverflow)?;
        if new_debt > health.max_debt_scaled {
            return Err(GuardError::InsufficientCollateral);
        }
        position.debt_scaled = new_debt;
        save_position(&env, &user, &position);
        Borrowed {
            user,
            amount_scaled,
            debt_scaled: position.debt_scaled,
        }
        .publish(&env);
        Ok(position)
    }

    /// Repay is always allowed, guard open or closed. Overpaying
    /// floors debt at zero in this ledger.
    pub fn repay(
        env: Env,
        user: Address,
        amount_scaled: i128,
    ) -> Result<Position, GuardError> {
        user.require_auth();
        if amount_scaled <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        let mut position = position_of(&env, &user);
        position.debt_scaled = position.debt_scaled.saturating_sub(amount_scaled).max(0);
        save_position(&env, &user, &position);
        Repaid {
            user,
            amount_scaled,
            debt_scaled: position.debt_scaled,
        }
        .publish(&env);
        Ok(position)
    }

    /// Ledger-only liquidation guard. Requires a fresh attestation
    /// for valuation, but under-reserved or deviating states do not
    /// block it, since those are exactly when de-risking matters.
    /// Repays at most the close factor of the debt and moves seized
    /// collateral ledger units, plus the bonus, to the liquidator.
    /// No token or debt asset is transferred. This is not a real
    /// liquidation mechanism and must not be claimed as one.
    pub fn liquidate(
        env: Env,
        liquidator: Address,
        user: Address,
        repay_amount_scaled: i128,
    ) -> Result<Position, GuardError> {
        liquidator.require_auth();
        if repay_amount_scaled <= 0 || liquidator == user {
            return Err(GuardError::InvalidAmount);
        }
        let status = status_of(&env);
        if status.reason_code == 1 {
            return Err(GuardError::NoAttestation);
        }
        if status.reason_code == 2 || status.reason_code == 9 {
            return Err(error_for_reason(status.reason_code));
        }
        let att = latest_attestation(&env).unwrap();
        let config = config_of(&env);
        let price = valuation_price(&att);
        let mut position = position_of(&env, &user);
        let health = health_of(&config, &position, price)?;
        if !health.liquidatable {
            return Err(GuardError::NotLiquidatable);
        }
        let max_repay = mul_div(
            position.debt_scaled,
            config.close_factor_bps as i128,
            BPS,
        )?
        .max(1);
        let repaid = repay_amount_scaled.min(max_repay).min(position.debt_scaled);
        let seize_value = mul_div(
            repaid,
            BPS + config.liquidation_bonus_bps as i128,
            BPS,
        )?;
        let seized = mul_div(seize_value, SCALE, price)?
            .min(position.collateral_base_units);
        if repaid <= 0 || seized <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        position.debt_scaled -= repaid;
        position.collateral_base_units -= seized;
        save_position(&env, &user, &position);
        let mut liquidator_position = position_of(&env, &liquidator);
        liquidator_position.collateral_base_units = liquidator_position
            .collateral_base_units
            .checked_add(seized)
            .ok_or(GuardError::ArithmeticOverflow)?;
        save_position(&env, &liquidator, &liquidator_position);
        LiquidationGuardApplied {
            user,
            liquidator,
            repaid_scaled: repaid,
            seized_base_units: seized,
            debt_scaled: position.debt_scaled,
            collateral_base_units: position.collateral_base_units,
        }
        .publish(&env);
        Ok(position)
    }

    // Governance. Every function below is admin-only, validated, and
    // emits an audit event. None of them can open borrowing by
    // themselves: a fresh attestation from a recognized attestor is
    // still required after any governance change.

    pub fn add_attestor(
        env: Env,
        admin: Address,
        key: BytesN<32>,
        expires_at: u64,
    ) -> Result<AttestorRecord, GuardError> {
        require_admin(&env, &admin)?;
        if key.to_array() == [0u8; 32]
            || (expires_at != 0 && expires_at <= env.ledger().timestamp())
        {
            return Err(GuardError::InvalidConfig);
        }
        let now = env.ledger().timestamp();
        let (version, added_at) = match attestor_record(&env, &key) {
            Some(record) if record.active => {
                return Err(GuardError::AttestorAlreadyRegistered);
            }
            Some(record) => (record.version + 1, record.added_at),
            None => (1, now),
        };
        let record = AttestorRecord {
            active: true,
            version,
            added_at,
            updated_at: now,
            expires_at,
        };
        save_attestor(&env, &key, &record);
        let count = active_attestor_count(&env) + 1;
        set_active_attestor_count(&env, count);
        AttestorAdded {
            version,
            expires_at,
            active_attestor_count: count,
        }
        .publish(&env);
        Ok(record)
    }

    pub fn remove_attestor(
        env: Env,
        admin: Address,
        key: BytesN<32>,
    ) -> Result<AttestorRecord, GuardError> {
        require_admin(&env, &admin)?;
        let mut record = attestor_record(&env, &key).ok_or(GuardError::UnknownAttestor)?;
        if !record.active {
            return Err(GuardError::AttestorInactive);
        }
        if active_attestor_count(&env) <= 1 {
            return Err(GuardError::LastAttestor);
        }
        record.active = false;
        record.updated_at = env.ledger().timestamp();
        save_attestor(&env, &key, &record);
        let count = active_attestor_count(&env) - 1;
        set_active_attestor_count(&env, count);
        AttestorRemoved {
            version: record.version,
            active_attestor_count: count,
        }
        .publish(&env);
        Ok(record)
    }

    /// Atomically deactivate the old attestor and activate the new one
    /// with the next version. Attestations signed by the old key stop
    /// opening borrowing immediately, including the latest stored one.
    pub fn rotate_attestor(
        env: Env,
        admin: Address,
        old_key: BytesN<32>,
        new_key: BytesN<32>,
        expires_at: u64,
    ) -> Result<AttestorRecord, GuardError> {
        require_admin(&env, &admin)?;
        if old_key == new_key
            || new_key.to_array() == [0u8; 32]
            || (expires_at != 0 && expires_at <= env.ledger().timestamp())
        {
            return Err(GuardError::InvalidConfig);
        }
        let mut old = attestor_record(&env, &old_key).ok_or(GuardError::UnknownAttestor)?;
        if !old.active {
            return Err(GuardError::AttestorInactive);
        }
        if let Some(existing) = attestor_record(&env, &new_key) {
            if existing.active {
                return Err(GuardError::AttestorAlreadyRegistered);
            }
        }
        let now = env.ledger().timestamp();
        let old_version = old.version;
        old.active = false;
        old.updated_at = now;
        save_attestor(&env, &old_key, &old);
        let record = AttestorRecord {
            active: true,
            version: old_version + 1,
            added_at: now,
            updated_at: now,
            expires_at,
        };
        save_attestor(&env, &new_key, &record);
        AttestorRotated {
            old_version,
            new_version: record.version,
            expires_at,
            active_attestor_count: active_attestor_count(&env),
        }
        .publish(&env);
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_config(
        env: Env,
        admin: Address,
        max_age_secs: u64,
        max_deviation_bps: u32,
        ltv_bps: u32,
        liquidation_threshold_bps: u32,
        close_factor_bps: u32,
        liquidation_bonus_bps: u32,
    ) -> Result<GuardConfig, GuardError> {
        let mut config = require_admin(&env, &admin)?;
        validate_risk_config(
            max_age_secs,
            max_deviation_bps,
            ltv_bps,
            liquidation_threshold_bps,
            close_factor_bps,
            liquidation_bonus_bps,
        )?;
        config.max_age_secs = max_age_secs;
        config.max_deviation_bps = max_deviation_bps;
        config.ltv_bps = ltv_bps;
        config.liquidation_threshold_bps = liquidation_threshold_bps;
        config.close_factor_bps = close_factor_bps;
        config.liquidation_bonus_bps = liquidation_bonus_bps;
        config.config_version += 1;
        save_config(&env, &config);
        ConfigUpdated {
            config_version: config.config_version,
            max_age_secs,
            max_deviation_bps,
            ltv_bps,
            liquidation_threshold_bps,
            close_factor_bps,
            liquidation_bonus_bps,
        }
        .publish(&env);
        Ok(config)
    }

    /// Emergency pause stops new borrows only. Repay, deposit, and the
    /// liquidation guard stay open.
    pub fn set_paused(
        env: Env,
        admin: Address,
        paused: bool,
    ) -> Result<GuardConfig, GuardError> {
        let mut config = require_admin(&env, &admin)?;
        config.paused = paused;
        config.config_version += 1;
        save_config(&env, &config);
        PausedChanged {
            paused,
            config_version: config.config_version,
        }
        .publish(&env);
        Ok(config)
    }

    pub fn set_expected_provenance_hash(
        env: Env,
        admin: Address,
        expected: Option<BytesN<32>>,
    ) -> Result<GuardConfig, GuardError> {
        let mut config = require_admin(&env, &admin)?;
        let expected_set = expected.is_some();
        config.expected_provenance_hash = expected;
        config.config_version += 1;
        save_config(&env, &config);
        ProvenanceExpectationChanged {
            expected_set,
            config_version: config.config_version,
        }
        .publish(&env);
        Ok(config)
    }

    /// Pin the expected asset symbol. The live symbol and decimals are
    /// checked at pin time, so a wrong pin fails here instead of
    /// silently closing the guard later.
    pub fn set_expected_asset_symbol(
        env: Env,
        admin: Address,
        expected: Option<String>,
    ) -> Result<GuardConfig, GuardError> {
        let mut config = require_admin(&env, &admin)?;
        if let Some(symbol) = &expected {
            let token = TokenClient::new(&env, &config.asset);
            if token.symbol() != *symbol || token.decimals() != 7 {
                return Err(GuardError::AssetProvenanceMismatch);
            }
        }
        let expected_set = expected.is_some();
        config.expected_asset_symbol = expected;
        config.config_version += 1;
        save_config(&env, &config);
        AssetSymbolExpectationChanged {
            expected_set,
            config_version: config.config_version,
        }
        .publish(&env);
        Ok(config)
    }

    pub fn set_legacy_attestation_enabled(
        env: Env,
        admin: Address,
        enabled: bool,
    ) -> Result<GuardConfig, GuardError> {
        let mut config = require_admin(&env, &admin)?;
        config.legacy_attestation_enabled = enabled;
        config.config_version += 1;
        save_config(&env, &config);
        LegacyAttestationChanged {
            enabled,
            config_version: config.config_version,
        }
        .publish(&env);
        Ok(config)
    }

    pub fn credential(env: Env, id: BytesN<32>) -> Option<CredentialRecord> {
        credential_record(&env, &id)
    }

    pub fn origin(env: Env, id: BytesN<32>) -> Option<OriginRecord> {
        origin_record(&env, &id)
    }

    /// Register an attestor or issuer credential. Credentials always
    /// expire: expires_at must be in the future. The subject is the
    /// attestor key the credential vouches for.
    #[allow(clippy::too_many_arguments)]
    pub fn register_credential(
        env: Env,
        admin: Address,
        id: BytesN<32>,
        subject: BytesN<32>,
        issuer_hash: BytesN<32>,
        scope_hash: BytesN<32>,
        expires_at: u64,
    ) -> Result<CredentialRecord, GuardError> {
        require_admin(&env, &admin)?;
        if is_zero_hash(&id)
            || is_zero_hash(&subject)
            || expires_at <= env.ledger().timestamp()
        {
            return Err(GuardError::InvalidConfig);
        }
        if credential_record(&env, &id).is_some() {
            return Err(GuardError::CredentialAlreadyRegistered);
        }
        let now = env.ledger().timestamp();
        let record = CredentialRecord {
            subject,
            issuer_hash,
            scope_hash,
            status: 0,
            version: 1,
            issued_at: now,
            expires_at,
            updated_at: now,
        };
        save_credential(&env, &id, &record);
        CredentialRegistered {
            version: 1,
            expires_at,
        }
        .publish(&env);
        Ok(record)
    }

    /// Change credential status: 0 active, 1 suspended, 2 revoked.
    /// Every change bumps the version, so attestations signed against
    /// the old version stop opening borrowing until renewal. Revoked
    /// is terminal for this credential id.
    pub fn set_credential_status(
        env: Env,
        admin: Address,
        id: BytesN<32>,
        status: u32,
    ) -> Result<CredentialRecord, GuardError> {
        require_admin(&env, &admin)?;
        if status > 2 {
            return Err(GuardError::InvalidConfig);
        }
        let mut record = credential_record(&env, &id).ok_or(GuardError::CredentialUnknown)?;
        if record.status == 2 && status != 2 {
            return Err(GuardError::CredentialRevoked);
        }
        record.status = status;
        record.version += 1;
        record.updated_at = env.ledger().timestamp();
        save_credential(&env, &id, &record);
        CredentialStatusChanged {
            status,
            version: record.version,
        }
        .publish(&env);
        Ok(record)
    }

    /// Register a cross-chain origin: origin chain id, bridge
    /// descriptor hash, and origin asset descriptor hash. This binds
    /// provenance claims into the borrow gate. It does not verify a
    /// bridge or anything on the origin chain.
    #[allow(clippy::too_many_arguments)]
    pub fn register_origin(
        env: Env,
        admin: Address,
        id: BytesN<32>,
        chain_id: u32,
        bridge_hash: BytesN<32>,
        origin_asset_hash: BytesN<32>,
        expires_at: u64,
    ) -> Result<OriginRecord, GuardError> {
        require_admin(&env, &admin)?;
        if is_zero_hash(&id)
            || is_zero_hash(&bridge_hash)
            || is_zero_hash(&origin_asset_hash)
            || (expires_at != 0 && expires_at <= env.ledger().timestamp())
        {
            return Err(GuardError::InvalidConfig);
        }
        if origin_record(&env, &id).is_some() {
            return Err(GuardError::OriginAlreadyRegistered);
        }
        let record = OriginRecord {
            chain_id,
            bridge_hash,
            origin_asset_hash,
            active: true,
            version: 1,
            expires_at,
            updated_at: env.ledger().timestamp(),
        };
        save_origin(&env, &id, &record);
        OriginRegistered {
            chain_id,
            version: 1,
            expires_at,
        }
        .publish(&env);
        Ok(record)
    }

    pub fn set_origin_active(
        env: Env,
        admin: Address,
        id: BytesN<32>,
        active: bool,
    ) -> Result<OriginRecord, GuardError> {
        require_admin(&env, &admin)?;
        let mut record = origin_record(&env, &id).ok_or(GuardError::OriginUnknown)?;
        record.active = active;
        record.version += 1;
        record.updated_at = env.ledger().timestamp();
        save_origin(&env, &id, &record);
        OriginActiveChanged {
            active,
            version: record.version,
        }
        .publish(&env);
        Ok(record)
    }

    /// Both integrations are required by default. Turning a
    /// requirement off is an explicit governance decision with an
    /// audit event, never a silent fallback.
    pub fn set_integration_requirements(
        env: Env,
        admin: Address,
        require_credential: bool,
        require_origin: bool,
    ) -> Result<GuardConfig, GuardError> {
        let mut config = require_admin(&env, &admin)?;
        config.require_credential = require_credential;
        config.require_origin = require_origin;
        config.config_version += 1;
        save_config(&env, &config);
        IntegrationRequirementsChanged {
            require_credential,
            require_origin,
            config_version: config.config_version,
        }
        .publish(&env);
        Ok(config)
    }

    pub fn set_expected_origin_proof_hash(
        env: Env,
        admin: Address,
        expected: Option<BytesN<32>>,
    ) -> Result<GuardConfig, GuardError> {
        let mut config = require_admin(&env, &admin)?;
        config.expected_origin_proof_hash = expected;
        config.config_version += 1;
        save_config(&env, &config);
        IntegrationRequirementsChanged {
            require_credential: config.require_credential,
            require_origin: config.require_origin,
            config_version: config.config_version,
        }
        .publish(&env);
        Ok(config)
    }

    pub fn propose_admin(
        env: Env,
        admin: Address,
        pending_admin: Address,
    ) -> Result<GuardConfig, GuardError> {
        let mut config = require_admin(&env, &admin)?;
        if pending_admin == config.admin || pending_admin == config.asset {
            return Err(GuardError::InvalidConfig);
        }
        config.pending_admin = Some(pending_admin.clone());
        config.config_version += 1;
        save_config(&env, &config);
        AdminProposed {
            pending_admin,
            config_version: config.config_version,
        }
        .publish(&env);
        Ok(config)
    }

    pub fn accept_admin(env: Env, caller: Address) -> Result<GuardConfig, GuardError> {
        caller.require_auth();
        let mut config = config_of(&env);
        let pending = config.pending_admin.clone().ok_or(GuardError::NoPendingAdmin)?;
        if caller != pending {
            return Err(GuardError::Unauthorized);
        }
        config.admin = caller.clone();
        config.pending_admin = None;
        config.config_version += 1;
        save_config(&env, &config);
        AdminTransferred {
            new_admin: caller,
            config_version: config.config_version,
        }
        .publish(&env);
        Ok(config)
    }
}

#[cfg(test)]
mod test {
    extern crate std;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use soroban_sdk::testutils::{Address as _, Ledger as _};
    use soroban_sdk::Symbol;

    const NOW: u64 = 1_800_000_000;
    const NAV: i128 = 10_000_000; // 1.00
    const ORACLE_GOOD: i128 = 10_100_000; // 1.01, 100 bps from NAV
    const RESERVES_GOOD: i128 = 1_050_000_000; // 105 against 100 required
    const SUPPLY: i128 = 1_000_000_000; // 100 tokens, 7 decimals

    #[contract]
    pub struct MockToken;

    #[contractimpl]
    impl MockToken {
        pub fn __constructor(env: Env, supply: i128) {
            env.storage()
                .instance()
                .set(&Symbol::new(&env, "supply"), &supply);
        }
        pub fn set_supply(env: Env, supply: i128) {
            env.storage()
                .instance()
                .set(&Symbol::new(&env, "supply"), &supply);
        }
        pub fn total_supply(env: Env) -> i128 {
            env.storage()
                .instance()
                .get(&Symbol::new(&env, "supply"))
                .unwrap_or(0)
        }
        pub fn decimals(_env: Env) -> u32 {
            7
        }
        pub fn symbol(env: Env) -> String {
            String::from_str(&env, "FTEST")
        }
    }

    struct Fixture {
        env: Env,
        guard_id: Address,
        admin: Address,
        user: Address,
        liquidator: Address,
        asset: Address,
        attestor_seed: [u8; 32],
        attestor_pub: BytesN<32>,
        credential_id: BytesN<32>,
        origin_id: BytesN<32>,
        origin_proof: BytesN<32>,
        sequence: u64,
    }

    fn pub_of(env: &Env, seed: &[u8; 32]) -> BytesN<32> {
        BytesN::from_array(env, &SigningKey::from_bytes(seed).verifying_key().to_bytes())
    }

    fn fixture() -> Fixture {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(NOW);
        env.ledger().set_sequence_number(100);
        let asset = env.register(MockToken, (SUPPLY,));
        let admin = Address::generate(&env);
        let attestor_seed = [7u8; 32];
        let attestor_pub = pub_of(&env, &attestor_seed);
        let guard_id = env.register(
            CollateralGuard,
            (
                admin.clone(),
                attestor_pub.clone(),
                asset.clone(),
                3600u64,
                200u32,
            ),
        );
        let credential_id = BytesN::from_array(&env, &[21u8; 32]);
        let origin_id = BytesN::from_array(&env, &[31u8; 32]);
        let origin_proof = BytesN::from_array(&env, &[34u8; 32]);
        let guard = CollateralGuardClient::new(&env, &guard_id);
        guard.register_credential(
            &admin,
            &credential_id,
            &attestor_pub,
            &BytesN::from_array(&env, &[22u8; 32]),
            &BytesN::from_array(&env, &[23u8; 32]),
            &(NOW + 86_400),
        );
        guard.register_origin(
            &admin,
            &origin_id,
            &1u32,
            &BytesN::from_array(&env, &[32u8; 32]),
            &BytesN::from_array(&env, &[33u8; 32]),
            &0u64,
        );
        Fixture {
            user: Address::generate(&env),
            liquidator: Address::generate(&env),
            env,
            guard_id,
            admin,
            asset,
            attestor_seed,
            attestor_pub,
            credential_id,
            origin_id,
            origin_proof,
            sequence: 0,
        }
    }

    impl Fixture {
        fn guard(&self) -> CollateralGuardClient<'_> {
            CollateralGuardClient::new(&self.env, &self.guard_id)
        }

        fn token(&self) -> MockTokenClient<'_> {
            MockTokenClient::new(&self.env, &self.asset)
        }

        fn zero_hash(&self) -> BytesN<32> {
            BytesN::from_array(&self.env, &[0u8; 32])
        }

        #[allow(clippy::too_many_arguments)]
        fn sign_v2(
            &self,
            signer_seed: &[u8; 32],
            attestor_pub: &BytesN<32>,
            reserves: i128,
            nav: i128,
            oracle: i128,
            issued_at: u64,
            expires_at: u64,
            sequence: u64,
            version: u32,
            provenance: &BytesN<32>,
            credential_id: &BytesN<32>,
            credential_version: u32,
            origin_id: &BytesN<32>,
            origin_proof: &BytesN<32>,
        ) -> BytesN<64> {
            let message = attestation_message_v2(
                &self.env,
                &self.asset,
                attestor_pub,
                reserves,
                nav,
                oracle,
                issued_at,
                expires_at,
                sequence,
                version,
                provenance,
                credential_id,
                credential_version,
                origin_id,
                origin_proof,
            );
            let mut bytes = [0u8; 384];
            let len = message.len() as usize;
            message.copy_into_slice(&mut bytes[..len]);
            let signature = SigningKey::from_bytes(signer_seed).sign(&bytes[..len]);
            BytesN::from_array(&self.env, &signature.to_bytes())
        }

        #[allow(clippy::too_many_arguments)]
        fn submit(
            &mut self,
            signer_seed: [u8; 32],
            attestor_pub: BytesN<32>,
            reserves: i128,
            nav: i128,
            oracle: i128,
            issued_at: u64,
            expires_at: u64,
            version: u32,
            provenance: BytesN<32>,
        ) -> Result<Attestation, GuardError> {
            let credential_id = self.credential_id.clone();
            let origin_id = self.origin_id.clone();
            let origin_proof = self.origin_proof.clone();
            self.submit_full(
                signer_seed,
                attestor_pub,
                reserves,
                nav,
                oracle,
                issued_at,
                expires_at,
                version,
                provenance,
                credential_id,
                1,
                origin_id,
                origin_proof,
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn submit_full(
            &mut self,
            signer_seed: [u8; 32],
            attestor_pub: BytesN<32>,
            reserves: i128,
            nav: i128,
            oracle: i128,
            issued_at: u64,
            expires_at: u64,
            version: u32,
            provenance: BytesN<32>,
            credential_id: BytesN<32>,
            credential_version: u32,
            origin_id: BytesN<32>,
            origin_proof: BytesN<32>,
        ) -> Result<Attestation, GuardError> {
            self.sequence += 1;
            let sequence = self.sequence;
            let signature = self.sign_v2(
                &signer_seed,
                &attestor_pub,
                reserves,
                nav,
                oracle,
                issued_at,
                expires_at,
                sequence,
                version,
                &provenance,
                &credential_id,
                credential_version,
                &origin_id,
                &origin_proof,
            );
            match self.guard().try_submit_attestation_v2(
                &self.admin,
                &attestor_pub,
                &reserves,
                &nav,
                &oracle,
                &issued_at,
                &expires_at,
                &sequence,
                &version,
                &provenance,
                &credential_id,
                &credential_version,
                &origin_id,
                &origin_proof,
                &signature,
            ) {
                Ok(Ok(att)) => Ok(att),
                Err(Ok(err)) => Err(err),
                _ => panic!("unexpected host error on attestation"),
            }
        }

        fn attest(
            &mut self,
            reserves: i128,
            nav: i128,
            oracle: i128,
            issued_at: u64,
        ) -> Result<Attestation, GuardError> {
            let seed = self.attestor_seed;
            let pubkey = self.attestor_pub.clone();
            let provenance = self.zero_hash();
            self.submit(
                seed,
                pubkey,
                reserves,
                nav,
                oracle,
                issued_at,
                issued_at + 3600,
                1,
                provenance,
            )
        }

        fn attest_good_at(&mut self, issued_at: u64) {
            self.attest(RESERVES_GOOD, NAV, ORACLE_GOOD, issued_at)
                .unwrap();
        }

        fn deposit_and_borrow(&mut self) {
            self.guard().deposit_collateral(&self.user, &(10 * SCALE));
            self.attest_good_at(NOW);
            let position = self.guard().borrow(&self.user, &40_000_000);
            assert_eq!(position.debt_scaled, 40_000_000);
        }
    }

    fn err<T>(
        result: Result<
            Result<T, soroban_sdk::ConversionError>,
            Result<GuardError, soroban_sdk::InvokeError>,
        >,
    ) -> GuardError {
        match result {
            Err(Ok(err)) => err,
            _ => panic!("expected contract error"),
        }
    }

    #[test]
    fn constructor_rejects_invalid_config() {
        // Registration panics when the constructor returns an error,
        // so each invalid config is checked with catch_unwind.
        for (max_age, max_deviation, zero_key) in
            [(59u64, 200u32, false), (3600, 5001, false), (3600, 200, true)]
        {
            let result = std::panic::catch_unwind(|| {
                let env = Env::default();
                env.mock_all_auths();
                env.ledger().set_timestamp(NOW);
                let asset = env.register(MockToken, (SUPPLY,));
                let admin = Address::generate(&env);
                let key = if zero_key {
                    BytesN::from_array(&env, &[0u8; 32])
                } else {
                    BytesN::from_array(&env, &[9u8; 32])
                };
                env.register(
                    CollateralGuard,
                    (admin, key, asset, max_age, max_deviation),
                );
            });
            assert!(result.is_err());
        }
    }

    #[test]
    fn borrow_blocked_without_attestation_then_opens_at_ltv() {
        let mut f = fixture();
        f.guard().deposit_collateral(&f.user, &(10 * SCALE));
        assert_eq!(f.guard().guard_status().reason_code, 1);
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &10_000_000)),
            GuardError::NoAttestation
        );
        f.attest_good_at(NOW);
        let status = f.guard().guard_status();
        assert!(status.open);
        assert_eq!(status.coverage_bps, 10_500);
        assert_eq!(status.deviation_bps, 100);
        assert_eq!(status.required_reserves_scaled, 1_000_000_000);
        // 10 tokens at min(NAV, oracle) 1.00 and 50 percent LTV caps
        // debt at 5.00.
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &50_000_001)),
            GuardError::InsufficientCollateral
        );
        f.guard().borrow(&f.user, &40_000_000);
        let health = f.guard().health(&f.user);
        assert_eq!(health.max_debt_scaled, 50_000_000);
        assert_eq!(health.liquidation_value_scaled, 75_000_000);
        assert_eq!(health.health_bps, 18_750);
        assert!(!health.liquidatable);
    }

    #[test]
    fn stale_blocks_borrow_repay_and_deposit_stay_open_renewal_reopens() {
        let mut f = fixture();
        f.deposit_and_borrow();
        f.env.ledger().set_timestamp(NOW + 3601);
        let status = f.guard().guard_status();
        assert_eq!(status.reason_code, 2);
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &10_000_000)),
            GuardError::StaleAttestation
        );
        let repaid = f.guard().repay(&f.user, &10_000_000);
        assert_eq!(repaid.debt_scaled, 30_000_000);
        let topped = f.guard().deposit_collateral(&f.user, &(5 * SCALE));
        assert_eq!(topped.collateral_base_units, 15 * SCALE);
        f.attest_good_at(NOW + 3601);
        assert!(f.guard().guard_status().open);
        let borrowed = f.guard().borrow(&f.user, &10_000_000);
        assert_eq!(borrowed.debt_scaled, 40_000_000);
    }

    #[test]
    fn short_expiry_closes_guard_before_max_age() {
        let mut f = fixture();
        let seed = f.attestor_seed;
        let pubkey = f.attestor_pub.clone();
        let provenance = f.zero_hash();
        f.submit(
            seed,
            pubkey,
            RESERVES_GOOD,
            NAV,
            ORACLE_GOOD,
            NOW,
            NOW + 10,
            1,
            provenance,
        )
        .unwrap();
        assert!(f.guard().guard_status().open);
        f.env.ledger().set_timestamp(NOW + 11);
        assert_eq!(f.guard().guard_status().reason_code, 2);
    }

    #[test]
    fn under_reserved_deviation_and_supply_growth_block_borrow() {
        let mut f = fixture();
        f.guard().deposit_collateral(&f.user, &(10 * SCALE));
        f.attest(900_000_000, NAV, ORACLE_GOOD, NOW).unwrap();
        assert_eq!(f.guard().guard_status().reason_code, 3);
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &10_000_000)),
            GuardError::UnderReserved
        );
        f.attest(RESERVES_GOOD, NAV, 11_000_000, NOW).unwrap();
        assert_eq!(f.guard().guard_status().reason_code, 4);
        assert_eq!(f.guard().guard_status().deviation_bps, 1000);
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &10_000_000)),
            GuardError::OracleDeviation
        );
        f.attest_good_at(NOW);
        assert!(f.guard().guard_status().open);
        // Minting supply after the attestation raises required
        // reserves immediately on the next evaluation.
        f.token().set_supply(&(200 * SCALE));
        let status = f.guard().guard_status();
        assert_eq!(status.required_reserves_scaled, 2_000_000_000);
        assert_eq!(status.reason_code, 3);
    }

    #[test]
    fn tamper_wrong_signer_unknown_version_replay_future_and_invalid_values() {
        let mut f = fixture();
        // Tamper: sign good reserves, submit inflated reserves. The
        // host ed25519 check panics, which surfaces as a host error.
        let provenance = f.zero_hash();
        let signature = f.sign_v2(
            &f.attestor_seed.clone(),
            &f.attestor_pub.clone(),
            RESERVES_GOOD,
            NAV,
            ORACLE_GOOD,
            NOW,
            NOW + 3600,
            1,
            1,
            &provenance,
            &f.credential_id.clone(),
            1,
            &f.origin_id.clone(),
            &f.origin_proof.clone(),
        );
        assert!(f
            .guard()
            .try_submit_attestation_v2(
                &f.admin,
                &f.attestor_pub,
                &2_000_000_000i128,
                &NAV,
                &ORACLE_GOOD,
                &NOW,
                &(NOW + 3600),
                &1u64,
                &1u32,
                &provenance,
                &f.credential_id,
                &1u32,
                &f.origin_id,
                &f.origin_proof,
                &signature,
            )
            .is_err());
        assert_eq!(f.guard().guard_status().reason_code, 1);
        // Unknown attestor key.
        let unknown_pub = pub_of(&f.env, &[42u8; 32]);
        assert_eq!(
            f.submit(
                [42u8; 32],
                unknown_pub,
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW,
                NOW + 3600,
                1,
                f.zero_hash(),
            ),
            Err(GuardError::UnknownAttestor)
        );
        // Wrong version for the registered attestor.
        let seed = f.attestor_seed;
        let pubkey = f.attestor_pub.clone();
        assert_eq!(
            f.submit(
                seed,
                pubkey,
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW,
                NOW + 3600,
                2,
                f.zero_hash(),
            ),
            Err(GuardError::AttestorVersionMismatch)
        );
        // Future-dated beyond skew and invalid values.
        assert_eq!(
            f.attest(RESERVES_GOOD, NAV, ORACLE_GOOD, NOW + 10_000),
            Err(GuardError::FutureAttestation)
        );
        assert_eq!(
            f.attest(RESERVES_GOOD, 0, ORACLE_GOOD, NOW),
            Err(GuardError::InvalidAttestationValues)
        );
        // A good attestation, then an exact replay of its sequence.
        f.attest_good_at(NOW);
        let used_sequence = f.sequence;
        let provenance = f.zero_hash();
        let signature = f.sign_v2(
            &f.attestor_seed.clone(),
            &f.attestor_pub.clone(),
            RESERVES_GOOD,
            NAV,
            ORACLE_GOOD,
            NOW,
            NOW + 3600,
            used_sequence,
            1,
            &provenance,
            &f.credential_id.clone(),
            1,
            &f.origin_id.clone(),
            &f.origin_proof.clone(),
        );
        assert_eq!(
            err(f.guard().try_submit_attestation_v2(
                &f.admin,
                &f.attestor_pub,
                &RESERVES_GOOD,
                &NAV,
                &ORACLE_GOOD,
                &NOW,
                &(NOW + 3600),
                &used_sequence,
                &1u32,
                &provenance,
                &f.credential_id,
                &1u32,
                &f.origin_id,
                &f.origin_proof,
                &signature,
            )),
            GuardError::ReplayAttestation
        );
    }

    #[test]
    fn provenance_and_symbol_pins_close_guard_on_mismatch() {
        let mut f = fixture();
        f.guard().deposit_collateral(&f.user, &(10 * SCALE));
        let expected = BytesN::from_array(&f.env, &[3u8; 32]);
        f.guard()
            .set_expected_provenance_hash(&f.admin, &Some(expected.clone()));
        f.attest_good_at(NOW);
        assert_eq!(f.guard().guard_status().reason_code, 5);
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &10_000_000)),
            GuardError::ProvenanceMismatch
        );
        let seed = f.attestor_seed;
        let pubkey = f.attestor_pub.clone();
        f.submit(
            seed,
            pubkey,
            RESERVES_GOOD,
            NAV,
            ORACLE_GOOD,
            NOW,
            NOW + 3600,
            1,
            expected,
        )
        .unwrap();
        assert!(f.guard().guard_status().open);
        // Wrong symbol pin fails at pin time, correct pin passes.
        assert_eq!(
            err(f.guard().try_set_expected_asset_symbol(
                &f.admin,
                &Some(String::from_str(&f.env, "WRONG")),
            )),
            GuardError::AssetProvenanceMismatch
        );
        f.guard().set_expected_asset_symbol(
            &f.admin,
            &Some(String::from_str(&f.env, "FTEST")),
        );
        assert!(f.guard().guard_status().open);
    }

    #[test]
    fn attestor_registry_add_remove_rotate_expiry_and_last_guard() {
        let mut f = fixture();
        f.guard().deposit_collateral(&f.user, &(10 * SCALE));
        // Unauthorized governance is rejected.
        let stranger = Address::generate(&f.env);
        let second_seed = [8u8; 32];
        let second_pub = pub_of(&f.env, &second_seed);
        assert_eq!(
            err(f.guard().try_add_attestor(&stranger, &second_pub, &0u64)),
            GuardError::Unauthorized
        );
        // Add a second attestor with an expiry; it can attest.
        let record = f.guard().add_attestor(&f.admin, &second_pub, &(NOW + 100));
        assert_eq!(record.version, 1);
        assert_eq!(f.guard().active_attestor_count(), 2);
        let second_credential = BytesN::from_array(&f.env, &[24u8; 32]);
        f.guard().register_credential(
            &f.admin,
            &second_credential,
            &second_pub,
            &BytesN::from_array(&f.env, &[22u8; 32]),
            &BytesN::from_array(&f.env, &[23u8; 32]),
            &(NOW + 86_400),
        );
        f.credential_id = second_credential;
        f.submit(
            second_seed,
            second_pub.clone(),
            RESERVES_GOOD,
            NAV,
            ORACLE_GOOD,
            NOW,
            NOW + 3600,
            1,
            f.zero_hash(),
        )
        .unwrap();
        assert!(f.guard().guard_status().open);
        // After its expiry the stored attestation no longer opens the
        // guard, and new submissions from it are rejected.
        f.env.ledger().set_timestamp(NOW + 101);
        assert_eq!(f.guard().guard_status().reason_code, 9);
        assert_eq!(
            f.submit(
                second_seed,
                second_pub.clone(),
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW + 101,
                NOW + 3701,
                1,
                f.zero_hash(),
            ),
            Err(GuardError::AttestorExpired)
        );
        // Remove it, then the primary is the last attestor.
        f.guard().remove_attestor(&f.admin, &second_pub);
        assert_eq!(f.guard().active_attestor_count(), 1);
        assert_eq!(
            err(f.guard().try_remove_attestor(&f.admin, &f.attestor_pub)),
            GuardError::LastAttestor
        );
        // Rotate the primary: old key stops working at once, the new
        // key attests at version 2.
        let rotated_seed = [11u8; 32];
        let rotated_pub = pub_of(&f.env, &rotated_seed);
        let record = f
            .guard()
            .rotate_attestor(&f.admin, &f.attestor_pub.clone(), &rotated_pub, &0u64);
        assert_eq!(record.version, 2);
        let seed = f.attestor_seed;
        let pubkey = f.attestor_pub.clone();
        assert_eq!(
            f.submit(
                seed,
                pubkey,
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW + 101,
                NOW + 3701,
                1,
                f.zero_hash(),
            ),
            Err(GuardError::AttestorInactive)
        );
        let rotated_credential = BytesN::from_array(&f.env, &[25u8; 32]);
        f.guard().register_credential(
            &f.admin,
            &rotated_credential,
            &rotated_pub,
            &BytesN::from_array(&f.env, &[22u8; 32]),
            &BytesN::from_array(&f.env, &[23u8; 32]),
            &(NOW + 86_400),
        );
        f.credential_id = rotated_credential;
        f.submit(
            rotated_seed,
            rotated_pub,
            RESERVES_GOOD,
            NAV,
            ORACLE_GOOD,
            NOW + 101,
            NOW + 3701,
            2,
            f.zero_hash(),
        )
        .unwrap();
        assert!(f.guard().guard_status().open);
    }

    #[test]
    fn pause_and_config_update_are_validated_and_versioned() {
        let mut f = fixture();
        f.deposit_and_borrow();
        let version_before = f.guard().config().config_version;
        f.guard().set_paused(&f.admin, &true);
        assert_eq!(f.guard().guard_status().reason_code, 8);
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &10_000_000)),
            GuardError::Paused
        );
        f.guard().repay(&f.user, &10_000_000);
        f.guard().deposit_collateral(&f.user, &SCALE);
        f.guard().set_paused(&f.admin, &false);
        assert!(f.guard().config().config_version > version_before);
        // LTV at or above the liquidation threshold is invalid.
        assert_eq!(
            err(f.guard().try_update_config(
                &f.admin,
                &3600u64,
                &200u32,
                &7500u32,
                &7500u32,
                &5000u32,
                &500u32,
            )),
            GuardError::InvalidConfig
        );
        // Tighten LTV to 40 percent: max debt on 11 tokens is 4.40,
        // current debt is 3.00, so borrowing 2.00 more must fail.
        f.guard().update_config(
            &f.admin,
            &3600u64,
            &200u32,
            &4000u32,
            &7500u32,
            &5000u32,
            &500u32,
        );
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &20_000_000)),
            GuardError::InsufficientCollateral
        );
        f.guard().borrow(&f.user, &10_000_000);
    }

    #[test]
    fn withdraw_rules_with_and_without_debt() {
        let mut f = fixture();
        f.guard().deposit_collateral(&f.user, &(10 * SCALE));
        // No debt: withdraw is always allowed, even with no attestation.
        let position = f.guard().withdraw_collateral(&f.user, &(2 * SCALE));
        assert_eq!(position.collateral_base_units, 8 * SCALE);
        f.attest_good_at(NOW);
        f.guard().borrow(&f.user, &40_000_000);
        // Remaining 2 tokens would cap debt at 1.00, below the 4.00 owed.
        assert_eq!(
            err(f.guard().try_withdraw_collateral(&f.user, &(6 * SCALE))),
            GuardError::InsufficientCollateral
        );
        // Remaining 8 tokens is unchanged; withdrawing nothing extra
        // beyond the LTV edge: debt 4.00 needs at least 8 tokens.
        assert_eq!(
            err(f.guard().try_withdraw_collateral(&f.user, &1)),
            GuardError::InsufficientCollateral
        );
        f.guard().repay(&f.user, &20_000_000);
        let position = f.guard().withdraw_collateral(&f.user, &(4 * SCALE));
        assert_eq!(position.collateral_base_units, 4 * SCALE);
        // Stale valuation blocks withdrawal while debt remains.
        f.env.ledger().set_timestamp(NOW + 3601);
        assert_eq!(
            err(f.guard().try_withdraw_collateral(&f.user, &SCALE)),
            GuardError::StaleAttestation
        );
    }

    #[test]
    fn liquidation_guard_caps_close_factor_and_seizes_with_bonus() {
        let mut f = fixture();
        f.guard().deposit_collateral(&f.user, &(10 * SCALE));
        f.attest_good_at(NOW);
        f.guard().borrow(&f.user, &50_000_000);
        // Healthy positions cannot be liquidated.
        assert_eq!(
            err(f.guard().try_liquidate(&f.liquidator, &f.user, &10_000_000)),
            GuardError::NotLiquidatable
        );
        // NAV drops to 0.60. Required reserves fall to 60, so 65 still
        // covers supply and the guard stays open, but the position is
        // past the 75 percent liquidation threshold: collateral value
        // 6.00, liquidation value 4.50, debt 5.00.
        f.attest(650_000_000, 6_000_000, 6_000_000, NOW).unwrap();
        assert!(f.guard().guard_status().open);
        let health = f.guard().health(&f.user);
        assert!(health.liquidatable);
        assert_eq!(health.health_bps, 9000);
        // Asking to repay everything is capped at the 50 percent close
        // factor: repay 2.50, seize 2.50 * 1.05 / 0.60 = 4.375 tokens.
        let position = f.guard().liquidate(&f.liquidator, &f.user, &50_000_000);
        assert_eq!(position.debt_scaled, 25_000_000);
        assert_eq!(position.collateral_base_units, 56_250_000);
        let liquidator_position = f.guard().position(&f.liquidator);
        assert_eq!(liquidator_position.collateral_base_units, 43_750_000);
        // Stale valuation blocks the liquidation guard.
        f.env.ledger().set_timestamp(NOW + 3601);
        assert_eq!(
            err(f.guard().try_liquidate(&f.liquidator, &f.user, &10_000_000)),
            GuardError::StaleAttestation
        );
    }

    #[test]
    fn admin_transfer_is_two_step() {
        let f = fixture();
        let new_admin = Address::generate(&f.env);
        f.guard().propose_admin(&f.admin, &new_admin);
        let stranger = Address::generate(&f.env);
        assert_eq!(
            err(f.guard().try_accept_admin(&stranger)),
            GuardError::Unauthorized
        );
        f.guard().accept_admin(&new_admin);
        assert_eq!(f.guard().config().admin, new_admin);
        assert_eq!(
            err(f.guard().try_set_paused(&f.admin, &true)),
            GuardError::Unauthorized
        );
        f.guard().set_paused(&new_admin, &true);
        assert_eq!(
            err(f.guard().try_accept_admin(&new_admin)),
            GuardError::NoPendingAdmin
        );
    }

    #[test]
    fn legacy_v1_is_disabled_by_default_and_cannot_roll_back_v2() {
        let mut f = fixture();
        f.guard().deposit_collateral(&f.user, &(10 * SCALE));
        let message = attestation_message_v1(&f.env, &f.asset, RESERVES_GOOD, NAV, ORACLE_GOOD, NOW);
        let mut bytes = [0u8; 256];
        let len = message.len() as usize;
        message.copy_into_slice(&mut bytes[..len]);
        let signature = BytesN::from_array(
            &f.env,
            &SigningKey::from_bytes(&f.attestor_seed)
                .sign(&bytes[..len])
                .to_bytes(),
        );
        assert_eq!(
            err(f.guard().try_submit_attestation(
                &f.admin,
                &RESERVES_GOOD,
                &NAV,
                &ORACLE_GOOD,
                &NOW,
                &signature,
            )),
            GuardError::LegacyAttestationDisabled
        );
        f.guard().set_legacy_attestation_enabled(&f.admin, &true);
        f.guard()
            .submit_attestation(&f.admin, &RESERVES_GOOD, &NAV, &ORACLE_GOOD, &NOW, &signature);
        assert!(f.guard().guard_status().open);
        // Once a v2 attestation exists, legacy can never overwrite it.
        f.attest_good_at(NOW);
        assert_eq!(
            err(f.guard().try_submit_attestation(
                &f.admin,
                &RESERVES_GOOD,
                &NAV,
                &ORACLE_GOOD,
                &NOW,
                &signature,
            )),
            GuardError::ReplayAttestation
        );
    }

    #[test]
    fn invalid_amounts_and_overflow_are_rejected() {
        let f = fixture();
        assert_eq!(
            err(f.guard().try_deposit_collateral(&f.user, &0)),
            GuardError::InvalidAmount
        );
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &-1)),
            GuardError::InvalidAmount
        );
        assert_eq!(
            err(f.guard().try_repay(&f.user, &0)),
            GuardError::InvalidAmount
        );
        f.guard().deposit_collateral(&f.user, &i128::MAX);
        assert_eq!(
            err(f.guard().try_deposit_collateral(&f.user, &1)),
            GuardError::ArithmeticOverflow
        );
        // Overpaying floors debt at zero.
        let mut g = fixture();
        g.deposit_and_borrow();
        let position = g.guard().repay(&g.user, &999_000_000);
        assert_eq!(position.debt_scaled, 0);
    }
    #[test]
    fn credential_revocation_suspension_expiry_and_mismatch_close_guard() {
        let mut f = fixture();
        f.deposit_and_borrow();
        assert!(f.guard().guard_status().open);
        // Suspend: stored attestation stops opening borrowing.
        let record = f
            .guard()
            .set_credential_status(&f.admin, &f.credential_id.clone(), &1u32);
        assert_eq!(record.version, 2);
        assert_eq!(f.guard().guard_status().reason_code, 10);
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &10_000_000)),
            GuardError::CredentialRevoked
        );
        // Repay and deposit stay open while the credential is suspended.
        f.guard().repay(&f.user, &10_000_000);
        f.guard().deposit_collateral(&f.user, &SCALE);
        // Reinstate bumps the version again, so renewal must sign the
        // new credential version.
        f.guard()
            .set_credential_status(&f.admin, &f.credential_id.clone(), &0u32);
        assert_eq!(f.guard().guard_status().reason_code, 10);
        let seed = f.attestor_seed;
        let pubkey = f.attestor_pub.clone();
        let credential_id = f.credential_id.clone();
        let origin_id = f.origin_id.clone();
        let origin_proof = f.origin_proof.clone();
        assert_eq!(
            f.submit_full(
                seed,
                pubkey.clone(),
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW,
                NOW + 3600,
                1,
                f.zero_hash(),
                credential_id.clone(),
                1,
                origin_id.clone(),
                origin_proof.clone(),
            ),
            Err(GuardError::CredentialVersionMismatch)
        );
        f.submit_full(
            seed,
            pubkey,
            RESERVES_GOOD,
            NAV,
            ORACLE_GOOD,
            NOW,
            NOW + 3600,
            1,
            f.zero_hash(),
            credential_id,
            3,
            origin_id,
            origin_proof,
        )
        .unwrap();
        assert!(f.guard().guard_status().open);
        // Revoke is terminal for this credential id.
        f.guard()
            .set_credential_status(&f.admin, &f.credential_id.clone(), &2u32);
        assert_eq!(f.guard().guard_status().reason_code, 10);
        assert_eq!(
            err(f.guard()
                .try_set_credential_status(&f.admin, &f.credential_id, &0u32)),
            GuardError::CredentialRevoked
        );
    }

    #[test]
    fn credential_unknown_subject_mismatch_and_expiry_are_rejected() {
        let mut f = fixture();
        let seed = f.attestor_seed;
        let pubkey = f.attestor_pub.clone();
        let origin_id = f.origin_id.clone();
        let origin_proof = f.origin_proof.clone();
        // Unknown credential id.
        assert_eq!(
            f.submit_full(
                seed,
                pubkey.clone(),
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW,
                NOW + 3600,
                1,
                f.zero_hash(),
                BytesN::from_array(&f.env, &[99u8; 32]),
                1,
                origin_id.clone(),
                origin_proof.clone(),
            ),
            Err(GuardError::CredentialUnknown)
        );
        // Zero credential id while required.
        assert_eq!(
            f.submit_full(
                seed,
                pubkey.clone(),
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW,
                NOW + 3600,
                1,
                f.zero_hash(),
                f.zero_hash(),
                0,
                origin_id.clone(),
                origin_proof.clone(),
            ),
            Err(GuardError::CredentialUnknown)
        );
        // Credential registered for a different subject.
        let other_credential = BytesN::from_array(&f.env, &[26u8; 32]);
        f.guard().register_credential(
            &f.admin,
            &other_credential,
            &pub_of(&f.env, &[8u8; 32]),
            &BytesN::from_array(&f.env, &[22u8; 32]),
            &BytesN::from_array(&f.env, &[23u8; 32]),
            &(NOW + 86_400),
        );
        assert_eq!(
            f.submit_full(
                seed,
                pubkey.clone(),
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW,
                NOW + 3600,
                1,
                f.zero_hash(),
                other_credential,
                1,
                origin_id.clone(),
                origin_proof.clone(),
            ),
            Err(GuardError::CredentialSubjectMismatch)
        );
        // Duplicate registration and past expiry are invalid config.
        assert_eq!(
            err(f.guard().try_register_credential(
                &f.admin,
                &f.credential_id,
                &pubkey,
                &BytesN::from_array(&f.env, &[22u8; 32]),
                &BytesN::from_array(&f.env, &[23u8; 32]),
                &(NOW + 86_400),
            )),
            GuardError::CredentialAlreadyRegistered
        );
        // Short-lived credential expires and closes the guard.
        let short_credential = BytesN::from_array(&f.env, &[27u8; 32]);
        f.guard().register_credential(
            &f.admin,
            &short_credential,
            &pubkey,
            &BytesN::from_array(&f.env, &[22u8; 32]),
            &BytesN::from_array(&f.env, &[23u8; 32]),
            &(NOW + 100),
        );
        f.credential_id = short_credential;
        f.attest_good_at(NOW);
        assert!(f.guard().guard_status().open);
        f.env.ledger().set_timestamp(NOW + 101);
        assert_eq!(f.guard().guard_status().reason_code, 10);
        assert_eq!(
            f.attest(RESERVES_GOOD, NAV, ORACLE_GOOD, NOW + 101),
            Err(GuardError::CredentialExpired)
        );
    }

    #[test]
    fn origin_deactivation_expiry_proof_pin_and_unknown_close_guard() {
        let mut f = fixture();
        f.deposit_and_borrow();
        assert!(f.guard().guard_status().open);
        // Deactivating the origin closes borrowing until renewal after
        // reactivation. Repay stays open.
        f.guard()
            .set_origin_active(&f.admin, &f.origin_id.clone(), &false);
        assert_eq!(f.guard().guard_status().reason_code, 11);
        assert_eq!(
            err(f.guard().try_borrow(&f.user, &10_000_000)),
            GuardError::OriginInactive
        );
        f.guard().repay(&f.user, &10_000_000);
        assert_eq!(
            f.attest(RESERVES_GOOD, NAV, ORACLE_GOOD, NOW),
            Err(GuardError::OriginInactive)
        );
        f.guard()
            .set_origin_active(&f.admin, &f.origin_id.clone(), &true);
        f.attest_good_at(NOW);
        assert!(f.guard().guard_status().open);
        // Pinning a different expected proof hash closes the guard.
        f.guard().set_expected_origin_proof_hash(
            &f.admin,
            &Some(BytesN::from_array(&f.env, &[55u8; 32])),
        );
        assert_eq!(f.guard().guard_status().reason_code, 11);
        assert_eq!(
            f.attest(RESERVES_GOOD, NAV, ORACLE_GOOD, NOW),
            Err(GuardError::OriginProofMismatch)
        );
        f.guard()
            .set_expected_origin_proof_hash(&f.admin, &Some(f.origin_proof.clone()));
        f.attest_good_at(NOW);
        assert!(f.guard().guard_status().open);
        // Unknown origin and zero origin while required.
        let seed = f.attestor_seed;
        let pubkey = f.attestor_pub.clone();
        let credential_id = f.credential_id.clone();
        assert_eq!(
            f.submit_full(
                seed,
                pubkey.clone(),
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW,
                NOW + 3600,
                1,
                f.zero_hash(),
                credential_id.clone(),
                1,
                BytesN::from_array(&f.env, &[98u8; 32]),
                f.origin_proof.clone(),
            ),
            Err(GuardError::OriginUnknown)
        );
        assert_eq!(
            f.submit_full(
                seed,
                pubkey,
                RESERVES_GOOD,
                NAV,
                ORACLE_GOOD,
                NOW,
                NOW + 3600,
                1,
                f.zero_hash(),
                credential_id,
                1,
                f.zero_hash(),
                f.zero_hash(),
            ),
            Err(GuardError::OriginUnknown)
        );
    }

    #[test]
    fn origin_expiry_and_requirement_switch_are_explicit() {
        let mut f = fixture();
        // Short-lived origin.
        let short_origin = BytesN::from_array(&f.env, &[35u8; 32]);
        f.guard().register_origin(
            &f.admin,
            &short_origin,
            &2u32,
            &BytesN::from_array(&f.env, &[32u8; 32]),
            &BytesN::from_array(&f.env, &[33u8; 32]),
            &(NOW + 100),
        );
        assert_eq!(
            err(f.guard().try_register_origin(
                &f.admin,
                &short_origin,
                &2u32,
                &BytesN::from_array(&f.env, &[32u8; 32]),
                &BytesN::from_array(&f.env, &[33u8; 32]),
                &0u64,
            )),
            GuardError::OriginAlreadyRegistered
        );
        f.origin_id = short_origin;
        f.guard().deposit_collateral(&f.user, &(10 * SCALE));
        f.attest_good_at(NOW);
        assert!(f.guard().guard_status().open);
        f.env.ledger().set_timestamp(NOW + 101);
        assert_eq!(f.guard().guard_status().reason_code, 11);
        assert_eq!(
            f.attest(RESERVES_GOOD, NAV, ORACLE_GOOD, NOW + 101),
            Err(GuardError::OriginExpired)
        );
        // Turning both requirements off is explicit governance. Only
        // then may an attestation carry zero credential and origin.
        f.guard()
            .set_integration_requirements(&f.admin, &false, &false);
        let seed = f.attestor_seed;
        let pubkey = f.attestor_pub.clone();
        f.submit_full(
            seed,
            pubkey,
            RESERVES_GOOD,
            NAV,
            ORACLE_GOOD,
            NOW + 101,
            NOW + 3701,
            1,
            f.zero_hash(),
            f.zero_hash(),
            0,
            f.zero_hash(),
            f.zero_hash(),
        )
        .unwrap();
        assert!(f.guard().guard_status().open);
        let config = f.guard().config();
        assert!(!config.require_credential);
        assert!(!config.require_origin);
    }

}
