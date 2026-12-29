# Soroban Guard

[![CI](https://github.com/stellar-crucible/soroban-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/stellar-crucible/soroban-guard/actions/workflows/ci.yml)
[![Security](https://github.com/stellar-crucible/soroban-guard/actions/workflows/security.yml/badge.svg)](https://github.com/stellar-crucible/soroban-guard/actions/workflows/security.yml)
[![Docs](https://img.shields.io/badge/docs-mdBook-blue.svg)](https://stellar-crucible.github.io/soroban-guard/)
[![Release](https://img.shields.io/github/v/release/stellar-crucible/soroban-guard?color=brightgreen)](https://github.com/stellar-crucible/soroban-guard/releases/latest)
[![crates.io](https://img.shields.io/crates/v/soroban-guard-cli?label=crates.io&color=brightgreen)](https://crates.io/crates/soroban-guard-cli)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.85%2B-orange.svg)](https://www.rust-lang.org)

**📖 Documentation: [stellar-crucible.github.io/soroban-guard](https://stellar-crucible.github.io/soroban-guard/)** · **Telegram: [t.me/+_tukd5_0gtM1MzA0](https://t.me/+_tukd5_0gtM1MzA0)**

Static AST security auditing and testkit invariant synthesizer for [Soroban](https://developers.stellar.org/docs/smart-contracts) smart contracts on the Stellar network.

Part of the **Stellar Crucible** smart contract engineering triad:
- [**soroban-testkit**](https://github.com/stellar-crucible/soroban-testkit) — Unit test harnesses, property test strategies, and mock environments.
- [**soroban-guard**](https://github.com/stellar-crucible/soroban-guard) — Static AST security auditing and testkit invariant synthesizer.
- [**soroban-bench**](https://github.com/stellar-crucible/soroban-bench) — Macro-benchmarking, gas regression baselines, and storage rent simulations.

---

## Why Soroban Guard?

Smart contracts on Stellar (Soroban) run as compiled WebAssembly (WASM) inside a host-metered environment. While functional unit testing is essential, relying solely on runtime tests and compiled WASM audits leaves critical security vulnerabilities undiscovered:

1. **Opaque WASM Bytecode**: Once Rust contract code is compiled to WebAssembly, rich semantic information—type definitions, variable lifetimes, struct field visibility, and high-level authorization annotations like `require_auth()`—is stripped or obscured. Disassembling WASM cannot reliably reconstruct developer intent.
2. **Runtime Test Blind Spots**: Unit and property test suites only verify execution paths that test authors deliberately design. Critical vulnerabilities—such as missing caller authentication on administrative functions, unauthenticated contract upgrades, or arithmetic precision loss in token distributions—routinely pass standard tests unnoticed.
3. **Soroban-Specific Storage Hazards**: Soroban features three distinct storage tiers (**Persistent**, **Instance**, and **Temporary**) with active TTL (Time-To-Live) lifecycles. Storing financial balances in Temporary storage (which can silently vanish without archival restoration) or writing to Persistent storage without TTL renewal will lock or destroy contract state.
4. **Sub-second Feedback Loop**: Full WASM compilation and test suites take minutes. `soroban-guard` parses raw Rust Abstract Syntax Trees (AST) directly, providing near-instantaneous feedback (sub-second) directly inside developer IDEs and GitHub pull request CI gates before WASM binaries are ever produced.

---

## How It Works

Soroban Guard operates as a multi-stage static analysis and automated verification pipeline:

```mermaid
flowchart TD
    subgraph Input["1. Input Contract Workspace"]
        RS["Single or Multi-File Soroban Crate (.rs)"]
        CFG["soroban-guard.toml + Inline Suppressions"]
    end

    subgraph Parsing["2. AST, Call-Graph & Taint Engine"]
        SYN["syn AST Parser (skips #[cfg(test)])"]
        VIS["ContractVisitor + FunctionAnalyzer"]
        CG["Cross-Module CallGraph\n(Self::helper & sibling modules)"]
        TAINT["TaintAnalyzer\n(Untrusted Address Flow)"]
        RS --> SYN --> VIS --> CG & TAINT
    end

    subgraph Rules["3. 16 Soroban Security Rules"]
        AUTH["Auth & Lifecycle\nSG-AUTH-001/002 • SG-UPG-001\nSG-INIT-001 • SG-TAINT-001"]
        STOR["Storage & Resource\nSG-STOR-001 • SG-TTL-001\nSG-DATA-001 • SG-REENT-001"]
        FIN["DeFi, Tokenomics & Reliability\nSG-ARITH-001/002 • SG-MINT-001\nSG-TOKEN-001 • SG-RAND-001\nSG-PANIC-001 • SG-EVENT-001"]
        CG & TAINT --> AUTH & STOR & FIN
    end

    subgraph Reporting["4. CI-Native Exporters"]
        REP["AuditReport + Suppressions"]
        CFG --> REP
        AUTH & STOR & FIN --> REP
        REP --> MD["GitHub Markdown"]
        REP --> SARIF["SARIF v2.1.0\n(driver.rules + helpUri)"]
        REP --> GH["JSON & GitHub Actions\n(::error / ::warning)"]
        REP --> HTML["Interactive HTML Report"]
    end

    subgraph Synthesis["5. Symbiotic Invariant Synthesis"]
        SYNTH["synth-testkit Engine"]
        REP --> SYNTH
        SYNTH --> TESTKIT["soroban-testkit Property Invariants"]
    end
```

### Detailed Execution Stages

1. **AST Extraction (`syn`)**: Rust source files are parsed into strongly typed syntax trees via `syn`, identifying contract implementations marked with `#[contractimpl]` and struct configurations marked with `#[contracttype]`.
2. **Contextual Analysis (`ContractVisitor` & `FunctionAnalyzer`)**: The engine walks through every method body, recording:
   - State-modifying operations (storage `set`, `remove`, `extend_ttl`).
   - Authorization assertions (`require_auth`, `require_auth_for_args`).
   - Cross-contract calls (`invoke_contract`, client calls).
   - Control flow, branching, loops, and arithmetic operations (checking for division before multiplication).
3. **Rule Matching & Severity Scoring**: Discovered patterns are checked against specialized security rules (`SG-*`). Findings are assigned standardized severity ratings (**Critical**, **High**, **Warning**, **Info**) with file and line annotations.
4. **Multi-Format Export**: Findings are serialized into GitHub Markdown, SARIF v2.1.0 for automatic code scanning PR annotations, and standalone responsive HTML reports.
5. **Symbiotic Invariant Synthesis (`synth-testkit`)**: When a potential vulnerability is identified, `soroban-guard` synthesizes runnable `soroban-testkit` invariant regression tests to prove and guard against the issue in runtime test suites.

---

## Security Rules Catalogue

| Rule ID | Severity | Category | Target Hazard |
|---|---|---|---|
| `SG-AUTH-001` | **Critical** | Authorization | State-modifying function omitting `require_auth()` checks |
| `SG-STOR-001` | **High** | Storage Lifecycle | Using temporary storage for account balances or allowances |
| `SG-REENT-001` | **High** | Reentrancy | State mutation following external cross-contract call |
| `SG-ARITH-001` | **Warning** | Arithmetic | Unscaled integer division precision loss |
| `SG-ARITH-002` | **High** | Arithmetic | Division before multiplication (`(a / b) * c`, `checked_div().checked_mul()`) |
| `SG-UPG-001` | **Critical** | Governance | Calling `update_current_contract_wasm` without administrator check |
| `SG-TTL-001` | **High** | State Archival | Persistent or instance storage write lacking `extend_ttl` renewal |
| `SG-MINT-001` | **Critical / High** | Tokenomics | Minting routine lacking caller auth or total supply cap |
| `SG-AUTH-002` | **High** | Invocations | Cross-contract call missing sub-invocation authorization |
| `SG-DATA-001` | **High** | Resource Limits | Iterative storage writes inside loops or unbounded collection growth |
| `SG-EVENT-001` | **Info** | Observability | Admin rotation, upgrade, transfer, mint, burn or withdrawal that publishes no contract event |
| `SG-INIT-001` | **Critical** | Lifecycle | Re-initializable `init` / `initialize` entrypoint lacking existence guard |
| `SG-PANIC-001` | **Warning** | Reliability | Unchecked `.unwrap()` / `.expect()` reachable from `#[contractimpl]` |
| `SG-TAINT-001` | **High** | Dataflow | Untrusted `Address` parameter reaching storage, transfer, or upgrade sink without auth |
| `SG-TOKEN-001` | **Critical** | Tokenomics | SEP-41 asset entrypoint accepting signed `amount: i128` without non-negative check |
| `SG-RAND-001` | **High** | Cryptography | Predictable randomness derived from `env.ledger().timestamp()` or `sequence()` |

### Cross-Module & Config Capabilities

- **Cross-Module Call-Graph Resolution (`callgraph.rs`)**: Merges helper functions across sibling `.rs` files in a contract crate (e.g. `admin.rs`, `storage.rs`, `lib.rs`) so `require_auth`, `extend_ttl`, `has(...)` guards, event emissions, non-negative checks, upgrades, and panic sites propagate accurately without false positives.
- **`#[cfg(test)]` Exclusion**: Test modules and `#[test]` functions are automatically skipped during security scans.
- **Project Configuration (`soroban-guard init` & `soroban-guard.toml`)**: Scaffold via `soroban-guard init`, auto-discovered or passed via `--config <path>` with `min_level`, `enabled_rules`, `disabled_rules`, `exclude_paths`, and `deny_warnings`.
- **Inline Suppressions**: `// soroban-guard: ignore[SG-AUTH-001, SG-TTL-001]` or `// soroban-guard: ignore-all` with transparent suppressed-count telemetry.
- **CI-Native Outputs**: `--format text | markdown | sarif | json | github | html` (`--format sarif` emits full `tool.driver.rules` descriptors & live `helpUri` links; `--format github` emits native `::error` / `::warning` PR annotations).

---

## Quickstart & CLI Usage

### Installation

Install directly from [crates.io](https://crates.io/crates/soroban-guard-cli):

```bash
cargo install soroban-guard-cli
```

Or build from source:

```bash
cargo install --path crates/soroban-guard-cli
```

### Auditing Contracts

Scan a contract repository or specific directory:

```bash
soroban-guard check contracts/
```

Generate a GitHub Code Scanning compatible SARIF v2.1.0 file:

```bash
soroban-guard check contracts/ --format sarif > results.sarif
```

Generate an interactive single-page HTML report:

```bash
soroban-guard check contracts/ --format html > report.html
```

Filter by minimum severity:

```bash
soroban-guard check contracts/ --min-level high
```

Run only specific rules, or skip some (both flags are repeatable; `soroban-guard rules` lists the IDs):

```bash
soroban-guard check contracts/ --rule SG-AUTH-001 --rule SG-TTL-001
soroban-guard check contracts/ --exclude-rule SG-ARITH-001
```

---

## Symbiosis with `soroban-testkit`

Static analysis and property testing reinforce each other. When `soroban-guard` identifies a potential security vulnerability, it can automatically synthesize runnable `soroban-testkit` invariant regression tests:

```bash
soroban-guard synth-testkit contracts/ --output tests/security_invariants.rs
```

The generated file integrates directly with `soroban-testkit` test suites:

```rust
//! Auto-generated by soroban-guard synth-testkit
#[test]
fn test_deposit_unauthorized_fails() {
    let env = Env::default();
    let client = VaultContractClient::new(&env, &contract_id);
    let attacker = Address::generate(&env);

    // Tested via soroban-testkit assertion
    let res = client.try_deposit(&attacker, &1_000);
    assert!(res.is_err());
}
```

---

## GitHub Actions CI Integration

Add `soroban-guard` to your repository workflow for automatic pull request security gating:

```yaml
name: Security Audit

on:
  pull_request:
    branches: [main]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: Run Soroban Guard
        run: |
          cargo run -p soroban-guard-cli -- check contracts/ --format markdown > audit.md
          cat audit.md
```

### Complete Crucible Triad CI Pipeline

For full quality gating combining static analysis, property tests, and gas profiling in a single CI job, see the [Crucible Triad CI Workflow Guide](docs/src/triad-tutorial.md#step-6-complete-turnkey-ci-workflow-githubworkflowscrucible-triadyml).

---

## Contributing

Contributions are warmly welcomed! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for local development instructions, test guidelines, and how to implement new rules.
