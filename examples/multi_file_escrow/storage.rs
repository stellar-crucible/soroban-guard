//! Persistent balance storage helpers with TTL renewal and non-negative amount guards.

use crate::EscrowError;
use soroban_sdk::{symbol_short, Address, Env, Symbol};

const ADMIN_KEY: Symbol = symbol_short!("ADMIN");
const BALANCE_KEY: Symbol = symbol_short!("BAL");
const TTL_THRESHOLD: u32 = 17_280 * 30;
const TTL_EXTEND_TO: u32 = 17_280 * 60;

pub fn is_initialized(env: &Env) -> bool {
    env.storage().instance().has(&ADMIN_KEY)
}

pub fn check_nonnegative_amount(amount: i128) -> Result<(), EscrowError> {
    if amount <= 0 {
        return Err(EscrowError::InvalidAmount);
    }
    Ok(())
}

pub fn credit_balance(env: &Env, user: &Address, amount: i128) -> Result<(), EscrowError> {
    let key = (user, BALANCE_KEY);
    let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
    let updated = current.checked_add(amount).ok_or(EscrowError::Overflow)?;
    env.storage().persistent().set(&key, &updated);
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    Ok(())
}

pub fn debit_balance(env: &Env, user: &Address, amount: i128) -> Result<(), EscrowError> {
    let key = (user, BALANCE_KEY);
    let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
    let updated = current.checked_sub(amount).ok_or(EscrowError::Overflow)?;
    env.storage().persistent().set(&key, &updated);
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    Ok(())
}
