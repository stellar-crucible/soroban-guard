# SG-TAINT-001: Untrusted `Address` Parameter Taint Flow

- **Severity**: High
- **Category**: Dataflow / Authorization

## Description

In Soroban smart contracts, passing an `Address` argument to a public `#[contractimpl]` entrypoint does **not** prove the caller controls that address. Any external account can pass a victim's `Address` unless the contract explicitly verifies cryptographic authorization via `require_auth()` or `require_auth_for_args(...)`.

`SG-TAINT-001` performs intra-file AST parameter taint analysis:

1. **Sources**: Every `Address` (or `&Address`) parameter on a public `#[contractimpl]` entrypoint.
2. **Propagation**: Tracks local alias bindings (`let target = caller.clone();`).
3. **Sanitizers**: Explicit `require_auth()` / `require_auth_for_args(...)` directly in the entrypoint or in any local helper reachable through the intra-file call graph (plus guarded one-time initializers).
4. **Sinks**: Storage mutations (`set`/`remove`) referencing the tainted address, cross-contract client calls forwarding the tainted address, or contract WASM upgrades (`update_current_contract_wasm`).

## Vulnerable Pattern

```rust
#[contractimpl]
impl Vault {
    pub fn update_balance(env: Env, user: Address, amount: i128) {
        let key = user.clone();
        // `user` flows via `key` into persistent storage with no authorization!
        env.storage().persistent().set(&key, &amount);
    }
}
```

## Remediation

Authenticate the acting signer before mutating storage or invoking external contracts:

```rust
#[contractimpl]
impl Vault {
    pub fn update_balance(env: Env, user: Address, amount: i128) {
        user.require_auth();
        env.storage().persistent().set(&user, &amount);
        env.storage().persistent().extend_ttl(&user, 10_000, 50_000);
    }
}
```

## `soroban-testkit` Invariant

```rust
soroban_testkit_assert::AuthMatcher::new(&env)
    .expect_address(&user)
    .assert_verified();
```
