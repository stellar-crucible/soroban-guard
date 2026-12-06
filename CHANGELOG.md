# Changelog

All notable changes to `soroban-guard` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
