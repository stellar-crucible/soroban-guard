# SG-ARITH-002: Division Before Multiplication

- **Severity**: High
- **Category**: Arithmetic / Financial Precision

## Description

Integer division truncates fractional remainders toward zero. When a Soroban DeFi contract divides before multiplying — for example `(amount / total_supply) * reserves`, `amount.checked_div(denom)?.checked_mul(rate)`, or storing an intermediate quotient `let q = a / b; q * c` — the rounding error is amplified by the subsequent multiplier. For small positions or basis-point fee calculations, the intermediate quotient can truncate to `0`, zeroing out fees or enabling zero-cost swaps.

`SG-ARITH-002` distinguishes precision-preserving multiply-before-divide expressions (`(amount * fee_bps) / 10_000` and `amount.checked_mul(fee_bps)?.checked_div(10_000)`) from hazardous divide-before-multiply flows.

## Vulnerable Pattern

```rust
// Truncates to 0 whenever amount < 10_000!
let fee = (amount / 10_000) * fee_bps;
```

## Remediation

Multiply first using checked arithmetic, then divide at the final step:

```rust
let fee = amount
    .checked_mul(fee_bps)
    .ok_or(VaultError::Overflow)?
    .checked_div(10_000)
    .ok_or(VaultError::DivisionByZero)?;
```

## `soroban-testkit` Invariant

```rust
use soroban_testkit_generators::financial::{basis_points, stroop_amount};
// Fuzz across small and large stroop amounts to ensure fee rounding never undercharges.
```
