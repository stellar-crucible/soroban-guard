//! Secure Vault Contract Example
//! Hardened contract adhering to all Soroban Guard security standards (0 findings).

use soroban_sdk::{contract, contracterror, contractimpl, symbol_short, Address, Env, Symbol};

const BALANCE_KEY: Symbol = symbol_short!("BAL");
const ADMIN_KEY: Symbol = symbol_short!("ADMIN");
const DAY_IN_LEDGERS: u32 = 17_280; // ~5 seconds per ledger

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum VaultError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidAmount = 3,
    InsufficientBalance = 4,
    ArithmeticOverflow = 5,
}

#[contract]
pub struct SecureVault;

#[contractimpl]
impl SecureVault {
    /// One-time initialization guarded against re-initialization (complies with SG-INIT-001)
    pub fn initialize(env: Env, admin: Address) -> Result<(), VaultError> {
        if env.storage().instance().has(&ADMIN_KEY) {
            return Err(VaultError::AlreadyInitialized);
        }
        env.storage().instance().set(&ADMIN_KEY, &admin);
        env.storage()
            .instance()
            .extend_ttl(DAY_IN_LEDGERS * 30, DAY_IN_LEDGERS * 60);
        Ok(())
    }

    /// Deposit funds into persistent storage with proper auth, typed errors, and active TTL extension
    pub fn deposit(env: Env, user: Address, amount: i128) -> Result<(), VaultError> {
        user.require_auth();
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }

        let key = (&user, BALANCE_KEY);
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let updated = current
            .checked_add(amount)
            .ok_or(VaultError::ArithmeticOverflow)?;

        env.storage().persistent().set(&key, &updated);
        // Complies with SG-TTL-001
        env.storage()
            .persistent()
            .extend_ttl(&key, DAY_IN_LEDGERS * 30, DAY_IN_LEDGERS * 60);
        Ok(())
    }

    /// Secure withdrawal requiring caller authorization, typed errors, and event emission
    pub fn withdraw(env: Env, user: Address, amount: i128) -> Result<(), VaultError> {
        user.require_auth(); // Complies with SG-AUTH-001
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }

        let key = (&user, BALANCE_KEY);
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        if current < amount {
            return Err(VaultError::InsufficientBalance);
        }

        let remaining = current
            .checked_sub(amount)
            .ok_or(VaultError::ArithmeticOverflow)?;
        env.storage().persistent().set(&key, &remaining);
        env.storage()
            .persistent()
            .extend_ttl(&key, DAY_IN_LEDGERS * 30, DAY_IN_LEDGERS * 60);
        // Complies with SG-EVENT-001
        env.events()
            .publish((symbol_short!("withdraw"), user), amount);
        Ok(())
    }

    /// Protected admin rotation verifying both current and new admin auth and emitting an event
    pub fn set_admin(env: Env, new_admin: Address) -> Result<(), VaultError> {
        let current_admin: Address = env
            .storage()
            .instance()
            .get(&ADMIN_KEY)
            .ok_or(VaultError::NotInitialized)?;
        current_admin.require_auth();
        new_admin.require_auth();

        env.storage().instance().set(&ADMIN_KEY, &new_admin);
        env.storage()
            .instance()
            .extend_ttl(DAY_IN_LEDGERS * 30, DAY_IN_LEDGERS * 60);
        // Complies with SG-EVENT-001
        env.events()
            .publish((symbol_short!("set_admin"), current_admin), new_admin);
        Ok(())
    }

    /// Protected fee calculation multiplying before dividing with checked arithmetic
    pub fn calculate_fee(_env: Env, amount: i128, fee_bps: i128) -> Result<i128, VaultError> {
        amount
            .checked_mul(fee_bps)
            .ok_or(VaultError::ArithmeticOverflow)?
            .checked_div(10_000)
            .ok_or(VaultError::ArithmeticOverflow)
    }
}
