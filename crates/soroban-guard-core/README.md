# soroban-guard-core

[![Docs](https://docs.rs/soroban-guard-core/badge.svg)](https://docs.rs/soroban-guard-core)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](../../LICENSE)

Core static analysis engine, AST visitors, and vulnerability detection rules for [Soroban](https://developers.stellar.org/docs/smart-contracts) smart contracts on the Stellar network.

Part of the **Stellar Crucible** smart contract engineering triad.

## Overview

`soroban-guard-core` provides the programmatic static analysis pipeline for Soroban contracts. It analyzes raw Rust source syntax trees via `syn` before compilation to WebAssembly, discovering authorization gaps, storage lifecycle hazards, reentrancy vulnerabilities, arithmetic precision loss, and state archival issues.

## Features

- **AST-Level Security Rules**:
  - `SG-AUTH-001`: Missing `require_auth()` on state-mutating functions.
  - `SG-AUTH-002`: Cross-contract invocation sub-authentication propagation.
  - `SG-STOR-001`: Temporary storage writes in balance or asset transfer routines.
  - `SG-REENT-001`: State mutations occurring after external cross-contract calls.
  - `SG-ARITH-001`: Division before multiplication and integer dust hazards.
  - `SG-UPG-001`: Unauthenticated contract WASM upgrades (`update_current_contract_wasm`).
  - `SG-TTL-001`: Persistent storage writes lacking `extend_ttl` renewal.
  - `SG-MINT-001`: Token minting routines lacking caller authorization or supply caps.
  - `SG-DATA-001`: Unbounded storage collection growth and loops performing state writes.
  - `SG-EVENT-001`: Sensitive state mutations (admin rotation, upgrade, transfer, mint, burn, withdraw) that publish no contract event.
- **Multi-Format Reporting**:
  - GitHub-flavored Markdown tables.
  - SARIF v2.1.0 for GitHub Code Scanning integration.
  - Interactive standalone HTML reports.
- **Symbiotic Testkit Invariant Synthesis**:
  - Generates executable `soroban-testkit` invariant regression tests directly from detected vulnerability contexts.
  - Generates `proptest!` macro fuzzing strategies compatible with `soroban-testkit-generators`.

## Usage Example

```rust
use soroban_guard_core::{AuditConfig, FindingLevel, SorobanAuditor};
use std::path::Path;

let config = AuditConfig {
    min_level: FindingLevel::Warning,
    enabled_rules: Vec::new(), // enable all
};

let auditor = SorobanAuditor::new(config);
let reports = auditor.audit_path(Path::new("contracts/vault/src/lib.rs"))?;

for report in reports {
    for finding in report.findings {
        println!("[{}] {}: {}", finding.level, finding.rule_id, finding.title);
        println!("  Advice: {}", finding.remediation.advice);
    }
}
```

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](../../LICENSE) for details.
