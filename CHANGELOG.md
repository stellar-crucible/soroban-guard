# Changelog

All notable changes to `soroban-guard` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.0] - 2026-12-29

### Added
- **Cross-Module Multi-File Call-Graph Resolution (`lib.rs`, `visitor.rs`)**: `SorobanAuditor::audit_path` now merges non-contract helper functions across sibling `.rs` modules in a contract directory (e.g. `lib.rs`, `admin.rs`, `storage.rs`) so auth, TTL, init guards, event emissions, and amount validations propagate seamlessly across modules (closes #40).
- **Two New Soroban Security Rules (16 Total)**:
  - `SG-TOKEN-001` (**Critical**): Detects SEP-41 asset entrypoints (`transfer`, `mint`, `burn`, `deposit`, `withdraw`, `approve`) accepting signed `amount: i128` without explicit non-negative validation (`amount >= 0` / `amount > 0`) (closes #42).
  - `SG-RAND-001` (**High**): Detects predictable randomness derived from `env.ledger().timestamp()` or `env.ledger().sequence()` via modulo (`%`) or `env.prng().seed(...)` (closes #41).
- **Full SARIF v2.1.0 Rule Metadata (`driver.rules` + `helpUri`)**: `AuditReport::render_sarif_multi` now populates every rule's `id`, `name`, `shortDescription`, `fullDescription`, and live `helpUri` link for rich GitHub Code Scanning panels (closes #44).
- **Config Scaffolding (`soroban-guard init`)**: Generates a documented starter `soroban-guard.toml` with overwrite protection (`--force`) (closes #45).
- **Multi-File Escrow Example (`examples/multi_file_escrow/`)**: Realistic 3-module Soroban escrow verifying cross-module call-graph resolution with 0 findings.

### Fixed
- Updated architecture Mermaid diagram, `triad-tutorial.md` (with real `--git` CLI installation and Protocol 23 / WASM workflow), and core crate documentation badge (linking directly to live mdBook Pages).

## [0.7.0] - 2026-12-29

### Added
- **Inter-Procedural Call-Graph Engine (`callgraph.rs`)**: Resolves intra-file helper calls (`Self::helper`, `self.helper`, free functions) with cycle-safe DFS so authentication (`require_auth`), TTL extensions (`extend_ttl`), storage writes, upgrades, and panic sites propagate accurately from private helpers to public `#[contractimpl]` entrypoints.
- **AST Parameter Taint Analysis (`taint.rs`, `SG-TAINT-001`)**: Tracks untrusted `Address` parameters through local alias bindings into storage writes, cross-contract calls, and WASM upgrades without caller authentication (closes #8).
- **Four New Precision Security Rules (14 Total)**:
  - `SG-EVENT-001` (**Info**): Detects sensitive state mutations (`set_admin`, `upgrade`, `transfer`, `mint`, `burn`, `withdraw`) that publish no contract event (`env.events().publish` or `#[contractevent]` `.publish(&env)`) (contributed in #39, closes #28).
  - `SG-INIT-001` (**Critical**): Detects re-initializable `init` / `initialize` / `setup` / `configure` entrypoints lacking an existence guard (`has(...)` / `get(...).is_some()`) or caller auth (closes #27).
  - `SG-PANIC-001` (**Warning**): Detects unchecked `.unwrap()` / `.expect(...)` calls reachable from public `#[contractimpl]` entrypoints and recommends typed `#[contracterror]` results (closes #26).
  - `SG-ARITH-002` (**High**): Detects division-before-multiplication truncation patterns (`(a / b) * c`, `checked_div().checked_mul()`, and intermediate quotient scaling) while eliminating false positives on safe multiply-before-divide formulas (closes #29).
- **Targeted Rule Selection (`--rule` / `--exclude-rule`)**: Repeatable CLI flags with unknown-ID validation (contributed in #38, closes #30).
- **Inline Suppression Annotations (`suppress.rs`)**: Supports `// soroban-guard: ignore[RULE-ID, ...]` and `// soroban-guard: ignore-all` on lines or functions with `AuditReport::suppressed_count` telemetry (closes #24).
- **Project Configuration (`config.rs`, `--config`)**: Zero-dependency auto-discovered `soroban-guard.toml` loader supporting `min_level`, `enabled_rules`, `disabled_rules`, `exclude_paths`, and `deny_warnings` (closes #25).
- **JSON Summary & GitHub Actions Annotations (`--format json`, `--format github`)**: Adds structured severity-summary JSON and native `::error` / `::warning` / `::notice` workflow commands (closes #31).
- **Real-World Audit Walkthrough (`docs/src/walkthrough.md`)**: Step-by-step audit guide verified against real `soroban-testkit` AMM pool and milestone escrow contracts (closes #32).

### Fixed
- Fixed receiver serialization bug in `visitor.rs` (`quote!(#node.receiver)` -> `quote!(#receiver)`) and added recognition for `invoke_contract`, `try_invoke_contract`, and token-client helper invocations.
- Excluded `#[cfg(test)]` modules, `#[test]` functions, and non-public helper methods from entrypoint-only rules, eliminating false positives on test suites and guarded one-time initializers.
- Upgraded `SG-MINT-001` to detect authenticated mint routines missing a total supply cap check in addition to unauthenticated minting.
- Escaped HTML entities in `AuditReport::render_html` so Rust generics (`BytesN<32>`) render safely.
- Wired `rust-version.workspace = true` in both workspace crates to eliminate Cargo unused-workspace-field warnings.

## [0.6.0] - 2026-12-06

### Added
- **Real File-Polling Watch Mode (`--watch`)**: Continuously monitors `.rs` modification timestamps with configurable `--watch-interval-ms` and `--watch-cycles`, re-running incremental AST audits automatically on save.
- **Multi-File SARIF v2.1.0 Aggregator**: Added `AuditReport::render_sarif_multi` and wired `--format sarif` to output spec-compliant SARIF v2.1.0 JSON across multi-file workspaces.
- **CLI Integration Test Suite & Rust Doc-Tests**: Added in-process CLI test coverage across all subcommands (`check`, `rules`, `synth-testkit`, `--diff`, `--watch`) and compiling library doc-tests.
- **Full Apache-2.0 License**: Added complete Apache License 2.0 text matching the Stellar Crucible ecosystem.

### Fixed
- Aligned all rule `testkit_invariant` snippets and `synth-testkit --proptest` imports with real `soroban-testkit-core`, `soroban-testkit-assert`, and `soroban-testkit-generators` APIs.
- Fixed diff-audit mode (`--diff`) when comparing against a clean 0-finding baseline.
- Populated `Finding::file` during `audit_source` and synchronized SARIF `semanticVersion` with `CARGO_PKG_VERSION`.
- Removed duplicate root-level example contract files (retaining `examples/contracts/`).

## [0.5.0] - 2026-11-24

### Added
- **Interactive Watch Mode (`--watch`)**: Continuously monitors contract source directories on file save and re-runs AST audits with sub-second feedback (closes #4).
- **Drips Wave & Community Infrastructure**: Added `.github/FUNDING.yml` pointing to Drips Stellar Wave, `.github/CODEOWNERS`, `.github/dependabot.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, and `.github/ISSUE_TEMPLATE/`.
- **Crate-Level Documentation**: Comprehensive crate-level `README.md` manifests for `soroban-guard-core` and `soroban-guard-cli` for crates.io publishing.

## [0.4.0] - 2026-11-24

### Added
- **Generative Proptest Synthesis (`--proptest`)**: Generates runnable `proptest!` macro blocks connecting synthesized invariants to `soroban_testkit_generators` strategies (`arb_address`, `arb_i128`, `arb_symbol`) (closes #5).
- Configurable proptest case iterations (`--cases 500`).

## [0.3.0] - 2026-11-24

### Added
- **Diff-Audit Mode (`--diff`)**: Supports auditing contract changes against baseline commits or files, reporting only newly introduced security findings (closes #9).
- **Example Contracts**: `examples/contracts/vulnerable_vault.rs` and hardened `examples/contracts/secure_vault.rs`.
- **End-to-End Triad Tutorial**: Published comprehensive tutorial connecting `soroban-guard`, `soroban-testkit`, and `soroban-bench`.
- Community governance policies: `SECURITY.md` and `CODE_OF_CONDUCT.md`.

## [0.2.0] - 2026-11-24

### Added
- **SG-AUTH-002**: Cross-contract invocation sub-authentication propagation audit rule.
- **SG-DATA-001**: Unbounded storage collection growth and loops performing repeated state writes.
- **Interactive HTML Report**: Single-page responsive HTML report with vulnerability severity breakdown (`render_html()`).
- High-level Mermaid architecture flowchart in `README.md`.

## [0.1.0] - 2026-11-24

### Added
- Initial release of Soroban Guard AST security analysis engine.
- Rules: `SG-AUTH-001`, `SG-STOR-001`, `SG-REENT-001`, `SG-ARITH-001`, `SG-UPG-001`, `SG-TTL-001`, `SG-MINT-001`.
- Exporters: GitHub-flavored Markdown, SARIF v2.1.0, terminal colorized diagnostics.
- `synth-testkit` invariant synthesis engine.
