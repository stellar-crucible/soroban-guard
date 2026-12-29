//! Multi-file Soroban Escrow Example — Entrypoint Module
//! Demonstrates cross-module call-graph resolution across `lib.rs`, `admin.rs`, and `storage.rs`.

use soroban_sdk::{contract, contracterror, contractimpl, symbol_short, Address, Env};

mod admin;
mod storage;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum EscrowError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidAmount = 3,
    Overflow = 4,
}

#[contract]
pub struct MultiFileEscrow;

#[contractimpl]
impl MultiFileEscrow {
    pub fn initialize(env: Env, admin_addr: Address) -> Result<(), EscrowError> {
        if storage::is_initialized(&env) {
            return Err(EscrowError::AlreadyInitialized);
        }
        admin::set_admin_entry(&env, &admin_addr);
        Ok(())
    }

    pub fn deposit(env: Env, depositor: Address, amount: i128) -> Result<(), EscrowError> {
        admin::require_signer(&depositor);
        storage::check_nonnegative_amount(amount)?;
        storage::credit_balance(&env, &depositor, amount)?;
        Ok(())
    }

    pub fn withdraw(env: Env, depositor: Address, amount: i128) -> Result<(), EscrowError> {
        admin::require_signer(&depositor);
        storage::check_nonnegative_amount(amount)?;
        storage::debit_balance(&env, &depositor, amount)?;
        env.events()
            .publish((symbol_short!("withdraw"), depositor), amount);
        Ok(())
    }
}
