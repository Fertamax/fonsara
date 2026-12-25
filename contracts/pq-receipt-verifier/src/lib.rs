#![no_std]
// Fonsara PQ receipt verifier, Stellar testnet staging spike 25 Dec 2026.
//
// What this proves, exactly: a Soroban contract verified an ML-DSA-44
// (FIPS 204, CAP-0087 host function verify_sig_ml_dsa_44, protocol 30)
// signature by the registered receipt signer over a message binding one
// payment transaction hash, one receipt digest, and one nonce, and stored
// that binding once. Replay of the same nonce or receipt digest is
// rejected. A tampered payment hash, receipt digest, nonce, or signature
// traps in the host function with Crypto InvalidInput.
//
// What this does NOT prove: that the payment hash is a real or successful
// payment (the contract cannot read other transactions; the caller must
// check the payment on Horizon or RPC), that any API was delivered, that
// the signer is honest or recognized by anyone, privacy of payer, payee,
// asset, or amount (the underlying payment stays public), or that Stellar
// transaction signatures are post-quantum (they remain Ed25519; CAP-0087
// is contract-level verification only). This is not a ZK proof.
//
// Signed message bytes:
//   "fonsara:pq-receipt:v1:" || payment_hash 32 || receipt_digest 32
//   || nonce u64 big-endian
// FIPS 204 context string: "fonsara-pq-receipt-v1"

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, Bytes, BytesN,
    Env,
};

const DOMAIN: &[u8] = b"fonsara:pq-receipt:v1:";
const CONTEXT: &[u8] = b"fonsara-pq-receipt-v1";
const TTL_EXTEND_TO: u32 = 518_400;

#[contractevent]
pub struct ReceiptVerified {
    #[topic]
    pub receipt_digest: BytesN<32>,
    #[topic]
    pub payment_hash: BytesN<32>,
    pub nonce: u64,
    pub recorded_by: Address,
    pub ledger: u32,
}

#[contracttype]
#[derive(Clone)]
pub struct ReceiptRecord {
    pub payment_hash: BytesN<32>,
    pub receipt_digest: BytesN<32>,
    pub nonce: u64,
    pub recorded_by: Address,
    pub recorded_at: u64,
    pub ledger: u32,
}

#[contracttype]
enum DataKey {
    SignerPkHash,
    Receipt(BytesN<32>),
    Nonce(u64),
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PqError {
    AlreadyRecorded = 1,
    NonceReplay = 2,
    WrongSignerKey = 3,
    NotInitialized = 4,
}

#[contract]
pub struct PqReceiptVerifier;

#[contractimpl]
impl PqReceiptVerifier {
    /// Register the ML-DSA-44 receipt signer by sha256 of its 1312-byte
    /// verifying key. The full key is supplied on every verify call and
    /// checked against this hash, so the contract stores 32 bytes, not
    /// 1312, and a different key cannot be substituted.
    pub fn __constructor(env: Env, signer_pk_hash: BytesN<32>) {
        env.storage()
            .instance()
            .set(&DataKey::SignerPkHash, &signer_pk_hash);
        env.storage().instance().extend_ttl(TTL_EXTEND_TO, TTL_EXTEND_TO);
    }

    pub fn signer_pk_hash(env: Env) -> Option<BytesN<32>> {
        env.storage().instance().get(&DataKey::SignerPkHash)
    }

    /// Verify the ML-DSA-44 signature and record the binding once.
    /// Traps with Crypto InvalidInput when the signature does not verify
    /// over exactly these payment_hash, receipt_digest, and nonce values.
    pub fn verify_receipt(
        env: Env,
        recorded_by: Address,
        signer_pk: BytesN<1312>,
        payment_hash: BytesN<32>,
        receipt_digest: BytesN<32>,
        nonce: u64,
        signature: BytesN<2420>,
    ) -> Result<ReceiptRecord, PqError> {
        recorded_by.require_auth();
        let registered: BytesN<32> = env
            .storage()
            .instance()
            .get(&DataKey::SignerPkHash)
            .ok_or(PqError::NotInitialized)?;
        let pk_bytes = Bytes::from_slice(&env, &signer_pk.to_array());
        if env.crypto().sha256(&pk_bytes).to_bytes() != registered {
            return Err(PqError::WrongSignerKey);
        }
        let receipt_key = DataKey::Receipt(receipt_digest.clone());
        if env.storage().persistent().has(&receipt_key) {
            return Err(PqError::AlreadyRecorded);
        }
        let nonce_key = DataKey::Nonce(nonce);
        if env.storage().persistent().has(&nonce_key) {
            return Err(PqError::NonceReplay);
        }
        let mut message = Bytes::from_slice(&env, DOMAIN);
        message.append(&Bytes::from_slice(&env, &payment_hash.to_array()));
        message.append(&Bytes::from_slice(&env, &receipt_digest.to_array()));
        message.append(&Bytes::from_slice(&env, &nonce.to_be_bytes()));
        let context = Bytes::from_slice(&env, CONTEXT);
        // CAP-0087 host function. Panics (Crypto InvalidInput) on failure.
        env.crypto()
            .ml_dsa_44_verify(&signer_pk, &message, &signature, &context);
        let record = ReceiptRecord {
            payment_hash: payment_hash.clone(),
            receipt_digest: receipt_digest.clone(),
            nonce,
            recorded_by: recorded_by.clone(),
            recorded_at: env.ledger().timestamp(),
            ledger: env.ledger().sequence(),
        };
        env.storage().persistent().set(&receipt_key, &record);
        env.storage()
            .persistent()
            .extend_ttl(&receipt_key, TTL_EXTEND_TO, TTL_EXTEND_TO);
        env.storage().persistent().set(&nonce_key, &receipt_digest);
        env.storage()
            .persistent()
            .extend_ttl(&nonce_key, TTL_EXTEND_TO, TTL_EXTEND_TO);
        env.storage().instance().extend_ttl(TTL_EXTEND_TO, TTL_EXTEND_TO);
        ReceiptVerified {
            receipt_digest,
            payment_hash,
            nonce,
            recorded_by,
            ledger: record.ledger,
        }
        .publish(&env);
        Ok(record)
    }

    pub fn get_receipt(env: Env, receipt_digest: BytesN<32>) -> Option<ReceiptRecord> {
        env.storage()
            .persistent()
            .get(&DataKey::Receipt(receipt_digest))
    }

    /// True only when this exact digest was recorded for exactly this
    /// payment hash and nonce after ML-DSA verification.
    pub fn is_verified(
        env: Env,
        receipt_digest: BytesN<32>,
        payment_hash: BytesN<32>,
        nonce: u64,
    ) -> bool {
        match env
            .storage()
            .persistent()
            .get::<DataKey, ReceiptRecord>(&DataKey::Receipt(receipt_digest))
        {
            Some(record) => record.payment_hash == payment_hash && record.nonce == nonce,
            None => false,
        }
    }
}
