# SG-INIT-001: Re-initializable Contract Entrypoint

- **Severity**: Critical
- **Category**: Lifecycle / Access Control

## Description

Soroban contracts frequently expose a one-time `init` or `initialize` entrypoint to persist initial administrator addresses, token pairs, or fee parameters. If this entrypoint writes to storage without first asserting that the contract has not already been initialized (`env.storage().instance().has(&DataKey::Config)`), any external caller can invoke `initialize` again after deployment and overwrite the contract's administrator or configuration.

`SG-INIT-001` analyzes public `#[contractimpl]` entrypoints named `init`, `initialize`, `setup`, `configure`, `init_*`, or `initialize_*` (including storage mutations executed through local helper functions) and flags any initializer lacking both an existence guard (`has(...)` / `get(...).is_some()`) and caller authorization (`require_auth()`).

## Vulnerable Pattern

```rust
#[contractimpl]
impl Vault {
    pub fn initialize(env: Env, admin: Address) {
        // Anyone can call initialize() again and hijack admin!
        env.storage().instance().set(&DataKey::Admin, &admin);
    }
}
```

## Remediation

Guard the initializer with an explicit storage existence check and return a typed `#[contracterror]`:

```rust
#[contractimpl]
impl Vault {
    pub fn initialize(env: Env, admin: Address) -> Result<(), VaultError> {
        if env.storage().instance().has(&DataKey::Admin) {
            return Err(VaultError::AlreadyInitialized);
        }
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().extend_ttl(10_000, 50_000);
        Ok(())
    }
}
```

## `soroban-testkit` Invariant

```rust
#[test]
fn test_initialize_cannot_be_called_twice() {
    let env = Env::default();
    let client = VaultClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.initialize(&admin);
    assert!(client.try_initialize(&admin).is_err());
}
```
