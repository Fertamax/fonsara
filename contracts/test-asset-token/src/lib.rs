#![no_std]
// Fonsara test asset token. A self-issued Soroban token used only as a
// stand-in for a tokenized asset in the Attested Collateral Guard spike.
// It is a test asset on Stellar testnet. It is NOT a real-world asset,
// NOT backed by anything, and must never be described as an RWA.
//
// Issuer authority is explicit here on purpose, so the authority graph
// and the exit path can be tested against real powers instead of
// assumed ones: the admin can mint, freeze an account (blocking its
// transfers and redemption), and clawback (burn from any account).
// A holder can redeem, burning their own balance and reducing supply.
// There is no upgrade function. A strict policy that rejects mint,
// freeze, or clawback must reject this asset; that is the honest
// result, not a defect to hide.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, String, Symbol};

#[contracttype]
enum DataKey {
    Admin,
    Balance(Address),
    Frozen(Address),
    TotalSupply,
}

#[contract]
pub struct TestAssetToken;

fn admin_of(env: &Env) -> Address {
    env.storage().instance().get(&DataKey::Admin).unwrap()
}

fn balance_of(env: &Env, id: &Address) -> i128 {
    env.storage()
        .persistent()
        .get(&DataKey::Balance(id.clone()))
        .unwrap_or(0)
}

fn set_balance(env: &Env, id: &Address, amount: i128) {
    env.storage()
        .persistent()
        .set(&DataKey::Balance(id.clone()), &amount);
}

fn supply_of(env: &Env) -> i128 {
    env.storage()
        .instance()
        .get(&DataKey::TotalSupply)
        .unwrap_or(0)
}

fn set_supply(env: &Env, amount: i128) {
    env.storage().instance().set(&DataKey::TotalSupply, &amount);
}

fn frozen_of(env: &Env, id: &Address) -> bool {
    env.storage()
        .persistent()
        .get(&DataKey::Frozen(id.clone()))
        .unwrap_or(false)
}

#[contractimpl]
impl TestAssetToken {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&DataKey::TotalSupply, &0i128);
    }

    pub fn admin(env: Env) -> Address {
        admin_of(&env)
    }

    pub fn mint(env: Env, to: Address, amount: i128) {
        admin_of(&env).require_auth();
        if amount <= 0 {
            panic!("amount must be positive");
        }
        set_balance(&env, &to, balance_of(&env, &to) + amount);
        set_supply(&env, supply_of(&env) + amount);
        env.events()
            .publish((Symbol::new(&env, "mint"), to), amount);
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        balance_of(&env, &id)
    }

    pub fn total_supply(env: Env) -> i128 {
        supply_of(&env)
    }

    pub fn is_frozen(env: Env, id: Address) -> bool {
        frozen_of(&env, &id)
    }

    /// Admin freeze: a frozen account cannot send, receive, or redeem.
    /// This models issuer freeze authority so exit risk is testable.
    pub fn freeze_account(env: Env, id: Address) {
        admin_of(&env).require_auth();
        env.storage()
            .persistent()
            .set(&DataKey::Frozen(id.clone()), &true);
        env.events()
            .publish((Symbol::new(&env, "freeze"), id), true);
    }

    pub fn unfreeze_account(env: Env, id: Address) {
        admin_of(&env).require_auth();
        env.storage()
            .persistent()
            .set(&DataKey::Frozen(id.clone()), &false);
        env.events()
            .publish((Symbol::new(&env, "unfreeze"), id), false);
    }

    /// Admin clawback: burn from any account, frozen or not. This
    /// models issuer clawback authority; strict policies reject it.
    pub fn clawback(env: Env, from: Address, amount: i128) {
        admin_of(&env).require_auth();
        if amount <= 0 {
            panic!("amount must be positive");
        }
        let current = balance_of(&env, &from);
        if current < amount {
            panic!("insufficient balance");
        }
        set_balance(&env, &from, current - amount);
        set_supply(&env, supply_of(&env) - amount);
        env.events()
            .publish((Symbol::new(&env, "clawback"), from), amount);
    }

    /// Holder redemption exit: burn own balance, supply falls. Blocked
    /// while the holder is frozen, which is exactly the exit risk the
    /// authority graph must name.
    pub fn redeem(env: Env, from: Address, amount: i128) {
        from.require_auth();
        if amount <= 0 {
            panic!("amount must be positive");
        }
        if frozen_of(&env, &from) {
            panic!("account frozen");
        }
        let current = balance_of(&env, &from);
        if current < amount {
            panic!("insufficient balance");
        }
        set_balance(&env, &from, current - amount);
        set_supply(&env, supply_of(&env) - amount);
        env.events()
            .publish((Symbol::new(&env, "redeem"), from), amount);
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        if amount < 0 {
            panic!("negative amount");
        }
        if frozen_of(&env, &from) || frozen_of(&env, &to) {
            panic!("account frozen");
        }
        let from_balance = balance_of(&env, &from);
        if from_balance < amount {
            panic!("insufficient balance");
        }
        set_balance(&env, &from, from_balance - amount);
        set_balance(&env, &to, balance_of(&env, &to) + amount);
        env.events()
            .publish((Symbol::new(&env, "transfer"), from, to), amount);
    }

    pub fn decimals(_env: Env) -> u32 {
        7
    }

    pub fn name(env: Env) -> String {
        String::from_str(&env, "Fonsara Test Asset (not an RWA)")
    }

    pub fn symbol(env: Env) -> String {
        String::from_str(&env, "FTEST")
    }
}

#[cfg(test)]
mod test {
    extern crate std;
    use super::*;
    use soroban_sdk::testutils::Address as _;

    fn setup() -> (Env, TestAssetTokenClient<'static>, Address, Address) {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let holder = Address::generate(&env);
        let id = env.register(TestAssetToken, (admin.clone(),));
        let client = TestAssetTokenClient::new(&env, &id);
        (env, client, admin, holder)
    }

    #[test]
    fn mint_redeem_reduces_supply() {
        let (_env, client, _admin, holder) = setup();
        client.mint(&holder, &1_000);
        assert_eq!(client.total_supply(), 1_000);
        client.redeem(&holder, &400);
        assert_eq!(client.balance(&holder), 600);
        assert_eq!(client.total_supply(), 600);
    }

    #[test]
    fn freeze_blocks_transfer_and_redeem_until_unfreeze() {
        let (env, client, _admin, holder) = setup();
        let other = Address::generate(&env);
        client.mint(&holder, &1_000);
        client.freeze_account(&holder);
        assert!(client.is_frozen(&holder));
        assert!(client.try_transfer(&holder, &other, &100).is_err());
        assert!(client.try_redeem(&holder, &100).is_err());
        client.unfreeze_account(&holder);
        client.redeem(&holder, &100);
        assert_eq!(client.balance(&holder), 900);
    }

    #[test]
    fn clawback_burns_from_frozen_account() {
        let (_env, client, _admin, holder) = setup();
        client.mint(&holder, &1_000);
        client.freeze_account(&holder);
        client.clawback(&holder, &250);
        assert_eq!(client.balance(&holder), 750);
        assert_eq!(client.total_supply(), 750);
    }

    #[test]
    fn redeem_more_than_balance_fails() {
        let (_env, client, _admin, holder) = setup();
        client.mint(&holder, &100);
        assert!(client.try_redeem(&holder, &101).is_err());
        assert_eq!(client.total_supply(), 100);
    }
}
