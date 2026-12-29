//! Admin and signer authorization helpers for `MultiFileEscrow`.

use soroban_sdk::{symbol_short, Address, Env, Symbol};

const ADMIN_KEY: Symbol = symbol_short!("ADMIN");
const TTL_THRESHOLD: u32 = 17_280 * 30;
const TTL_EXTEND_TO: u32 = 17_280 * 60;

pub fn require_signer(signer: &Address) {
    signer.require_auth();
}

pub fn set_admin_entry(env: &Env, admin: &Address) {
    env.storage().instance().set(&ADMIN_KEY, admin);
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
}
