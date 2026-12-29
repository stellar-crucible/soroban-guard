# soroban-guard-cli

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](../../LICENSE)

Command-line interface for the **Soroban Guard** static AST security auditing and invariant synthesizer for [Soroban](https://developers.stellar.org/docs/smart-contracts) smart contracts on the Stellar network.

Part of the **Stellar Crucible** smart contract engineering triad.

## Installation

```bash
cargo install soroban-guard-cli
```

Or install from the workspace source:

```bash
cargo install --path crates/soroban-guard-cli
```

## Commands

### 1. Security Audit (`check`)

Scan a single contract file or an entire directory of contracts:

```bash
soroban-guard check contracts/
```

Generate a GitHub Code Scanning compatible SARIF v2.1.0 report:

```bash
soroban-guard check contracts/ --format sarif > results.sarif
```

Generate an interactive single-page HTML report:

```bash
soroban-guard check contracts/ --format html > report.html
```

Run only specific rules, or skip some (both flags are repeatable; unknown IDs are rejected):

```bash
soroban-guard check contracts/ --rule SG-AUTH-001 --rule SG-TTL-001
soroban-guard check contracts/ --exclude-rule SG-ARITH-001
```

Generate native GitHub Actions PR annotations or structured JSON:

```bash
soroban-guard check contracts/ --format github
soroban-guard check contracts/ --format json > report.json
```

Use a project-level `soroban-guard.toml` configuration file (auto-discovered or passed via `--config`):

```bash
soroban-guard check contracts/ --config soroban-guard.toml
```

Audit newly introduced changes against a baseline commit or file:

```bash
soroban-guard check contracts/ --diff baseline/contracts/
```

Watch mode with sub-second feedback on file saves:

```bash
soroban-guard check contracts/ --watch
```

### 2. Initialize Project Config (`init`)

Scaffold a documented starter `soroban-guard.toml` configuration file:

```bash
soroban-guard init
```

### 3. List Registered Security Rules (`rules`)

```bash
soroban-guard rules
```

### 3. Synthesize Testkit Invariants (`synth-testkit`)

Automatically synthesize property invariants for `soroban-testkit`:

```bash
soroban-guard synth-testkit contracts/ --output tests/generated_invariants.rs
```

With generative proptest strategies (`soroban-testkit-generators`):

```bash
soroban-guard synth-testkit contracts/ --output tests/generated_invariants.rs --proptest --cases 500
```

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](../../LICENSE) for details.
