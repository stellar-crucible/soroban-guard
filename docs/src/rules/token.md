# SG-TOKEN-001: Missing Non-Negative Amount Guard (SEP-41)

- **Severity**: Critical
- **Category**: Tokenomics / Input Validation

## Description

Soroban's SEP-41 token standard represents token amounts as signed `i128` integers. If a token or vault entrypoint (`transfer`, `transfer_from`, `approve`, `mint`, `burn`, `burn_from`, `deposit`, `withdraw`) fails to reject negative amounts (`amount < 0` or `amount <= 0`), an attacker can pass a negative value to invert credit/debit arithmetic, inflate their own balance, or bypass spending caps.

`SG-TOKEN-001` checks public `#[contractimpl]` asset entrypoints accepting a signed `amount: i128` (or `i64`) across both local statements and cross-module helper calls (such as `storage::check_nonnegative_amount(amount)`).

## Vulnerable Pattern

```rust
#[contractimpl]
impl Token {
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        // Negative `amount` credits `from` and debits `to`!
        let from_bal = get_balance(&env, &from) - amount;
        let to_bal = get_balance(&env, &to) + amount;
        save_balance(&env, &from, from_bal);
        save_balance(&env, &to, to_bal);
    }
}
```

## Remediation

Validate `amount >= 0` (or `amount > 0`) immediately upon entry or call a shared helper:

```rust
if amount <= 0 {
    return Err(TokenError::InvalidAmount);
}
```

## `soroban-testkit` Invariant

```rust
#[test]
fn test_transfer_rejects_negative_amount() {
    let env = Env::default();
    let client = TokenClient::new(&env, &contract_id);
    assert!(client.try_transfer(&from, &to, &-1).is_err());
}
```
