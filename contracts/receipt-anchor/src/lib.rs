#![no_std]
// Fonsara receipt anchor.
// Binds a receipt digest to the settlement transaction hash that paid for it,
// permanently and exactly once, on Soroban. Anyone can then check, read only,
// that the digest they were handed is the digest that was anchored, and that
// it points at the settlement they expect. Anchoring the same digest twice
// is rejected, so an anchored receipt can never be quietly re-pointed at a
// different settlement.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, BytesN, Env,
};

#[contractevent]
pub struct Anchored {
    #[topic]
    pub digest: BytesN<32>,
    #[topic]
    pub anchored_by: Address,
    pub settlement_hash: BytesN<32>,
    pub anchored_at: u64,
    pub ledger: u32,
}

#[contracttype]
#[derive(Clone)]
pub struct AnchorRecord {
    pub settlement_hash: BytesN<32>,
    pub anchored_by: Address,
    pub anchored_at: u64,
    pub ledger: u32,
}

#[contracttype]
enum DataKey {
    Anchor(BytesN<32>),
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AnchorError {
    AlreadyAnchored = 1,
}

// Keep the record alive well past any judging window. Persistent entries are
// extended to this many ledgers from the anchoring ledger (about 30 days at
// roughly 5 seconds per ledger). The anchor transaction itself stays in
// history regardless, so the binding can always be re-derived from it.
const TTL_EXTEND_TO: u32 = 518_400;

#[contract]
pub struct ReceiptAnchor;

#[contractimpl]
impl ReceiptAnchor {
    /// Anchor `digest` to `settlement_hash`, signed by `anchored_by`.
    /// Rejects a digest that is already anchored with AlreadyAnchored.
    pub fn anchor(
        env: Env,
        anchored_by: Address,
        digest: BytesN<32>,
        settlement_hash: BytesN<32>,
    ) -> Result<AnchorRecord, AnchorError> {
        anchored_by.require_auth();
        let key = DataKey::Anchor(digest.clone());
        if env.storage().persistent().has(&key) {
            return Err(AnchorError::AlreadyAnchored);
        }
        let record = AnchorRecord {
            settlement_hash: settlement_hash.clone(),
            anchored_by: anchored_by.clone(),
            anchored_at: env.ledger().timestamp(),
            ledger: env.ledger().sequence(),
        };
        env.storage().persistent().set(&key, &record);
        env.storage()
            .persistent()
            .extend_ttl(&key, TTL_EXTEND_TO, TTL_EXTEND_TO);
        Anchored {
            digest,
            anchored_by,
            settlement_hash,
            anchored_at: record.anchored_at,
            ledger: record.ledger,
        }
        .publish(&env);
        Ok(record)
    }

    /// The anchor record for `digest`, or None when never anchored.
    pub fn get(env: Env, digest: BytesN<32>) -> Option<AnchorRecord> {
        env.storage().persistent().get(&DataKey::Anchor(digest))
    }

    /// True only when `digest` is anchored to exactly `settlement_hash`.
    /// A tampered digest or a tampered settlement hash returns false.
    pub fn verify(env: Env, digest: BytesN<32>, settlement_hash: BytesN<32>) -> bool {
        match env
            .storage()
            .persistent()
            .get::<DataKey, AnchorRecord>(&DataKey::Anchor(digest))
        {
            Some(record) => record.settlement_hash == settlement_hash,
            None => false,
        }
    }
}
