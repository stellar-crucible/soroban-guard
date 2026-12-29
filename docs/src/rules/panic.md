# SG-PANIC-001: Unchecked `unwrap()` / `expect()` in Contract Entrypoint

- **Severity**: Warning
- **Category**: Reliability / Error Handling

## Description

Calling `.unwrap()` or `.expect(...)` inside a Soroban contract entrypoint (or a helper reachable from it) causes the WebAssembly VM to trap with an opaque host abort (`Error(WasmVm, InvalidAction)`) whenever an `Option` is `None` or a `Result` is `Err`. Wallets, indexers, and downstream contracts cannot distinguish why the transaction failed, and SDK clients cannot match on structured error variants.

`SG-PANIC-001` traverses each public `#[contractimpl]` method and its intra-file call graph, flagging `.unwrap()` and `.expect(...)` sites while ignoring `#[cfg(test)]` modules and safe fallback combinators such as `.unwrap_or(...)` or `.unwrap_or_default()`.

## Vulnerable Pattern

```rust
#[contractimpl]
impl Vault {
    pub fn get_admin(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Admin).unwrap()
    }
}
```

## Remediation

Declare a `#[contracterror]` enum and propagate missing values or arithmetic failures with `.ok_or(...)?`:

```rust
#[contractimpl]
impl Vault {
    pub fn get_admin(env: Env) -> Result<Address, VaultError> {
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(VaultError::NotInitialized)
    }
}
```

## `soroban-testkit` Invariant

```rust
let res = client.try_get_admin();
soroban_testkit_assert::check_contract_error(res, VaultError::NotInitialized);
```
