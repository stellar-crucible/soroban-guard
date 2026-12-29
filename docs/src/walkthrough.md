# Real-World Audit Walkthrough (AMM Pool & Escrow Contracts)

This walkthrough demonstrates how `soroban-guard` audits real-world Soroban smart contracts — including multi-contract AMM pools and milestone escrow contracts from [`soroban-testkit/examples`](https://github.com/stellar-crucible/soroban-testkit/tree/main/examples) — and how inter-procedural call-graph resolution eliminates false positives while surfacing genuine security risks.

## 1. Auditing a Constant-Product AMM Pool

Run `soroban-guard` against a constant-product pool (`pool.rs`) with GitHub Actions or JSON output:

```bash
soroban-guard check examples/amm/src/pool.rs --format text --no-deny-warnings
```

### What `soroban-guard` Resolves Automatically

1. **Guarded One-Time Initializers (`SG-INIT-001` / `SG-AUTH-001`)**:
   `ConstantProductPool::initialize` checks `if instance.has(&PoolKey::TokenA) { return Err(AmmError::AlreadyInitialized); }` before writing configuration keys. Because the existence guard is present, `soroban-guard` does **not** raise a false-positive `SG-AUTH-001` or `SG-INIT-001` error.
2. **Multiply-Before-Divide Precision (`SG-ARITH-001` / `SG-ARITH-002`)**:
   `withdraw` computes `shares * reserve_a / total`. The AST analyzer confirms multiplication precedes division and suppresses noise while still alerting at **High** severity (`SG-ARITH-002`) if someone writes `(shares / total) * reserve_a` or `shares.checked_div(total)?.checked_mul(reserve_a)`.
3. **Inter-Procedural Helper Call Graph (`callgraph.rs`)**:
   When `swap` calls private helper `Self::put_reserves(&env, new_in, new_out)` and `Self::token_a(&env)` (which internally calls `.unwrap()`), `soroban-guard` resolves the intra-file call graph and surfaces:
   - `SG-TTL-001` (**High**) on `swap`, `deposit`, `withdraw`, and `initialize` because instance storage is updated without calling `env.storage().instance().extend_ttl(...)`.
   - `SG-PANIC-001` (**Warning**) pointing to `.unwrap()` inside `Self::token(...)` reachable from `deposit`, `swap`, and `withdraw`.

## 2. Auditing a Multi-Party Milestone Escrow Contract

Run `soroban-guard` against `examples/escrow/src/lib.rs`:

```bash
soroban-guard check examples/escrow/src/lib.rs --format github --no-deny-warnings
```

### Genuine Findings Highlighted

1. **Checks-Effects-Interactions (`SG-REENT-001`)**:
   In `deposit`, `approve_milestone`, `resolve_dispute`, and `claim_refund`, `token_client.transfer(...)` is invoked *before* persisting updated `config.deposited_amount` / `config.released_amount` back to instance storage. Reordering state persistence before external transfers hardens the contract against callback state inconsistencies.
2. **State Archival Risk (`SG-TTL-001`)**:
   Escrow contracts routinely remain active for weeks or months across milestone deadlines. Extending both instance and persistent milestone TTLs on every mutation prevents mid-escrow archival.
3. **Cross-Contract Authorization (`SG-AUTH-002`)**:
   Outflows initiated by the escrow contract (`token_client.transfer(&contract_address, ...)`) are flagged so maintainers verify sub-invocation auth with `soroban_testkit_assert::AuthSubTreeMatcher`.

## 3. Hardening Loop with `soroban-testkit`

1. Fix the surfaced findings (reorder state updates before `token_client.transfer`, add `extend_ttl`, replace `.unwrap()` with `.ok_or(Error::NotInitialized)?`).
2. Synthesize regression test invariants:
   ```bash
   soroban-guard synth-testkit contracts/ --output tests/security_invariants.rs --proptest
   ```
3. Gate pull requests in CI with zero noise using `--diff` and `soroban-guard.toml`:
   ```bash
   soroban-guard check contracts/ --format github
   ```
