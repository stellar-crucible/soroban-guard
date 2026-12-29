# Project Configuration & Inline Suppressions

## `soroban-guard.toml`

Run `soroban-guard init` to generate a documented starter `soroban-guard.toml` in your workspace root (pass `--force` to overwrite an existing file), or pass `--config <path>` explicitly. When `--config` is omitted, `soroban-guard check` automatically walks upward from the target path to discover `soroban-guard.toml`.

```toml
[audit]
min_level = "warning"
enabled_rules = []
disabled_rules = ["SG-ARITH-001"]
exclude_paths = ["target", "tests", "examples/legacy"]
deny_warnings = true
```

### Supported Options

| Key | Type | Default | Description |
|---|---|---|---|
| `min_level` | `"info"` \| `"warn"` \| `"high"` \| `"critical"` | `"info"` | Minimum severity reported |
| `enabled_rules` | `string[]` | `[]` (all) | Explicit allow-list of rule IDs |
| `disabled_rules` | `string[]` | `[]` | Rule IDs skipped during analysis |
| `exclude_paths` | `string[]` | `["target"]` | Directory/path segments ignored during recursive scans |
| `deny_warnings` | `bool` | `true` | Exit with non-zero status when findings are reported |

CLI arguments (`--min-level`, `--no-deny-warnings`) always override values loaded from `soroban-guard.toml`.

---

## Inline Suppression Annotations

When a specific line or function has been manually reviewed and verified safe, suppress individual rules (or all rules) inline without disabling the rule project-wide:

```rust
#[contractimpl]
impl BootstrapContract {
    // Suppress specific rules for the following function
    // soroban-guard: ignore[SG-AUTH-001, SG-TAINT-001]
    pub fn bootstrap(env: Env, seed: Address) {
        env.storage().instance().set(&SEED_KEY, &seed);
        env.storage().instance().extend_ttl(10_000, 50_000);
    }

    pub fn read_constant(env: Env) -> i128 {
        // soroban-guard: ignore[SG-PANIC-001]
        env.storage().instance().get(&CONST_KEY).unwrap()
    }
}
```

You can also place `// soroban-guard: ignore-all` above a line or function. Suppressed finding counts are tracked in `AuditReport::suppressed_count`, printed in terminal summaries, and included in `--format json` output for audit transparency.

---

## CI Output Formats

- `--format text`: Colorized terminal report with remediation advice.
- `--format markdown`: GitHub-flavored Markdown tables for PR comments.
- `--format sarif`: Multi-file SARIF v2.1.0 JSON for GitHub Code Scanning.
- `--format json`: Structured JSON with severity counts and suppressed-finding telemetry.
- `--format github`: Native GitHub Actions `::error`, `::warning`, and `::notice` inline PR annotations.
- `--format html`: Standalone interactive HTML audit report.
