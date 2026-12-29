# SG-RAND-001: Predictable On-Chain Randomness

- **Severity**: High
- **Category**: Cryptography / Fairness

## Description

Deriving lottery draws, raffle winners, or game outcomes from `env.ledger().timestamp() % n`, `env.ledger().sequence() % n`, or seeding `env.prng().seed(...)` from ledger timestamps/sequences makes results predictable and vulnerable to timing manipulation.

`SG-RAND-001` tracks direct uses and local variable bindings of `env.ledger().timestamp()` and `env.ledger().sequence()` flowing into modulo (`%`) expressions or `prng().seed(...)` calls across public `#[contractimpl]` entrypoints and their called helpers.

## Vulnerable Pattern

```rust
#[contractimpl]
impl Lottery {
    pub fn draw_winner(env: Env, count: u64) -> u64 {
        let ts = env.ledger().timestamp();
        ts % count
    }
}
```

## Remediation

Use Soroban's host-seeded `env.prng()` for non-adversarial draws, or pair commit-reveal / verifiable off-chain randomness for value-bearing protocols:

```rust
let winner: u64 = env.prng().gen_range(0..count);
```

## `soroban-testkit` Invariant

```rust
// Fuzz across varied ledger timestamps with soroban-testkit-generators
let _ = soroban_testkit_generators::temporal::soroban_timepoint();
```
