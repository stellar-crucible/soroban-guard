# SG-EVENT-001: Missing Event Emission

- **Severity**: Info
- **Category**: Observability / Auditability

## Description
Off-chain indexers, wallets and security monitoring follow a Soroban contract through the events it publishes. When an admin rotation, a WASM upgrade, a transfer, a mint, a burn or a withdrawal changes contract state without publishing an event, that change is invisible to them, and incidents become much harder to detect and reconstruct.

The rule looks at public `#[contractimpl]` functions named `set_admin`, `upgrade`, `transfer`, `mint`, `burn` or `withdraw` (or starting with one of these names followed by `_`, such as `transfer_from` or `mint_tokens`). A function is flagged when it changes state (a storage write, `update_current_contract_wasm`, or a cross-contract client call) and contains no event emission. Both of these count as an emission:

- `env.events().publish(topics, data)`
- `MyEvent { .. }.publish(&env)` on a `#[contractevent]` type

## Remediation
Publish an event describing the change after the state mutation:

```rust
pub fn set_admin(env: Env, new_admin: Address) {
    let admin: Address = env.storage().instance().get(&ADMIN_KEY).unwrap();
    admin.require_auth();
    env.storage().instance().set(&ADMIN_KEY, &new_admin);
    env.events().publish((symbol_short!("set_admin"), admin), new_admin);
}
```

## soroban-testkit Invariant
Assert in your tests that the operation emits its event, using `soroban_testkit_assert::EventMatcher`:

```rust
client.set_admin(&new_admin);
soroban_testkit_assert::EventMatcher::new(&env)
    .from_contract(&contract_id)
    .with_topic("set_admin")
    .assert_emitted();
```
