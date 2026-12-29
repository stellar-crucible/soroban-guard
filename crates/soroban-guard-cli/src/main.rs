use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use colored::Colorize;
use soroban_guard_core::{
    AuditConfig, AuditReport, FindingLevel, ProjectConfig, RuleId, RuleRegistry, SorobanAuditor,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Parser)]
#[command(
    name = "soroban-guard",
    about = "Security static analyzer and invariant synthesizer for Soroban smart contracts",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan smart contract source files for security vulnerabilities
    Check {
        /// Target path (file or directory) to audit
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Path to a `soroban-guard.toml` configuration file (auto-discovered if omitted)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// Minimum finding severity to report (overrides `soroban-guard.toml` when provided)
        #[arg(long, value_enum)]
        min_level: Option<SeverityArg>,

        /// Only run this rule (repeatable, e.g. `--rule SG-AUTH-001 --rule SG-TTL-001`)
        #[arg(long = "rule", value_name = "RULE_ID")]
        rules: Vec<String>,

        /// Skip this rule (repeatable, e.g. `--exclude-rule SG-ARITH-001`)
        #[arg(long = "exclude-rule", value_name = "RULE_ID")]
        exclude_rules: Vec<String>,

        /// Exit with non-zero code if findings are present
        #[arg(
            long,
            num_args = 0..=1,
            default_value = "true",
            default_missing_value = "true"
        )]
        deny_warnings: bool,

        /// Do not exit with non-zero code when findings are discovered
        #[arg(long)]
        no_deny_warnings: bool,

        /// Baseline path to diff against (only newly introduced findings will trigger failures)
        #[arg(long)]
        diff: Option<PathBuf>,

        /// Interactive watch mode with incremental AST auditing on file save
        #[arg(short, long)]
        watch: bool,

        /// Polling interval in milliseconds when --watch is enabled
        #[arg(long, default_value_t = 500)]
        watch_interval_ms: u64,

        /// Maximum number of watch polling cycles before exiting (useful for CI/testing)
        #[arg(long)]
        watch_cycles: Option<usize>,
    },

    /// List all registered security rules
    Rules,

    /// Scaffold a documented starter `soroban-guard.toml` configuration file
    Init {
        /// Output destination path for the generated config file
        #[arg(short, long, default_value = "soroban-guard.toml")]
        output: PathBuf,

        /// Overwrite an existing configuration file
        #[arg(long)]
        force: bool,
    },

    /// Synthesize soroban-testkit invariant tests for detected security issues
    SynthTestkit {
        /// Target path to scan and generate test scaffolding for
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output test file destination
        #[arg(short, long, default_value = "tests/generated_invariants.rs")]
        output: PathBuf,

        /// Generate proptest fuzzing blocks with soroban-testkit-generators
        #[arg(long)]
        proptest: bool,

        /// Number of generative proptest cases
        #[arg(long, default_value_t = 500)]
        cases: u32,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum OutputFormat {
    Text,
    Markdown,
    Sarif,
    Html,
    Json,
    Github,
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum SeverityArg {
    Info,
    Warn,
    High,
    Crit,
}

impl From<SeverityArg> for FindingLevel {
    fn from(arg: SeverityArg) -> Self {
        match arg {
            SeverityArg::Info => FindingLevel::Info,
            SeverityArg::Warn => FindingLevel::Warning,
            SeverityArg::High => FindingLevel::High,
            SeverityArg::Crit => FindingLevel::Critical,
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    run_cli(cli)
}

/// Turn the `--rule` / `--exclude-rule` flags into the rule list for [`AuditConfig`].
///
/// Returns an empty list (meaning "all rules") when neither flag is given. Unknown rule IDs
/// and selections that leave no rule to run are rejected with an error listing valid IDs.
fn resolve_enabled_rules(include: &[String], exclude: &[String]) -> Result<Vec<RuleId>> {
    if include.is_empty() && exclude.is_empty() {
        return Ok(Vec::new());
    }

    let registry = RuleRegistry::default_rules();
    let known: Vec<RuleId> = registry.rules().iter().map(|r| r.id()).collect();
    let valid_list = known
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    for (flag, ids) in [("--rule", include), ("--exclude-rule", exclude)] {
        if let Some(unknown) = ids
            .iter()
            .find(|id| !known.contains(&RuleId::from(id.as_str())))
        {
            anyhow::bail!(
                "Unknown rule ID `{}` passed to {}. Valid rule IDs: {}",
                unknown,
                flag,
                valid_list
            );
        }
    }

    let enabled: Vec<RuleId> = known
        .into_iter()
        .filter(|id| include.is_empty() || include.iter().any(|i| i == &id.0))
        .filter(|id| !exclude.iter().any(|e| e == &id.0))
        .collect();

    if enabled.is_empty() {
        anyhow::bail!(
            "No rules left to run after applying --rule/--exclude-rule. Valid rule IDs: {}",
            valid_list
        );
    }

    Ok(enabled)
}

fn collect_rs_mtimes(path: &Path) -> BTreeMap<PathBuf, SystemTime> {
    let mut mtimes = BTreeMap::new();
    if path.is_file() {
        if let Ok(meta) = std::fs::metadata(path) {
            if let Ok(modified) = meta.modified() {
                mtimes.insert(path.to_path_buf(), modified);
            }
        }
        return mtimes;
    }

    fn walk_dir(dir: &Path, out: &mut BTreeMap<PathBuf, SystemTime>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() {
                if entry_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "target" || n == ".git")
                {
                    continue;
                }
                walk_dir(&entry_path, out);
            } else if entry_path.extension().is_some_and(|ext| ext == "rs") {
                if let Ok(meta) = entry.metadata() {
                    if let Ok(modified) = meta.modified() {
                        out.insert(entry_path, modified);
                    }
                }
            }
        }
    }

    walk_dir(path, &mut mtimes);
    mtimes
}

fn run_check_once(
    auditor: &SorobanAuditor,
    path: &Path,
    format: OutputFormat,
    deny_warnings: bool,
    diff: Option<&Path>,
) -> Result<()> {
    let reports = auditor.audit_path(path)?;

    let baseline_findings: Vec<soroban_guard_core::Finding> = if let Some(base_path) = diff {
        let base_reports = auditor.audit_path(base_path)?;
        base_reports.into_iter().flat_map(|r| r.findings).collect()
    } else {
        Vec::new()
    };

    let is_diff_mode = diff.is_some();
    let mut new_findings_count = 0;
    let total_findings: usize = reports.iter().map(|r| r.len()).sum();
    let total_suppressed: usize = reports.iter().map(|r| r.suppressed_count).sum();

    for report in &reports {
        for f in &report.findings {
            let is_pre_existing = baseline_findings
                .iter()
                .any(|bf| bf.rule_id == f.rule_id && bf.target == f.target);
            if !is_pre_existing {
                new_findings_count += 1;
            }
        }
    }

    match format {
        OutputFormat::Markdown => {
            for report in &reports {
                if !report.is_empty() {
                    println!("{}", report.render_markdown());
                }
            }
        }
        OutputFormat::Sarif => {
            println!("{}", AuditReport::render_sarif_multi(&reports));
        }
        OutputFormat::Html => {
            for report in &reports {
                println!("{}", report.render_html());
            }
        }
        OutputFormat::Json => {
            println!("{}", AuditReport::render_json_multi(&reports));
        }
        OutputFormat::Github => {
            let annotations = AuditReport::render_github_annotations_multi(&reports);
            if !annotations.is_empty() {
                println!("{}", annotations);
            }
        }
        OutputFormat::Text => {
            println!("{}", format!("Audited {} file(s)...", reports.len()).bold());
            if is_diff_mode {
                println!(
                    "{}",
                    format!(
                        "Running in Diff-Audit Mode against baseline: {} findings found in base.",
                        baseline_findings.len()
                    )
                    .cyan()
                    .bold()
                );
            }
            println!();

            for report in &reports {
                if report.is_empty() {
                    continue;
                }
                println!("File: {}", report.file.bold().underline());
                for f in &report.findings {
                    let is_pre_existing = baseline_findings
                        .iter()
                        .any(|bf| bf.rule_id == f.rule_id && bf.target == f.target);

                    let diff_tag = if is_diff_mode {
                        if is_pre_existing {
                            "[BASELINE] ".dimmed()
                        } else {
                            "[NEW] ".red().bold()
                        }
                    } else {
                        "".normal()
                    };

                    let badge = match f.level {
                        FindingLevel::Critical => "CRITICAL".red().bold(),
                        FindingLevel::High => "HIGH".red(),
                        FindingLevel::Warning => "WARN".yellow(),
                        FindingLevel::Info => "INFO".blue(),
                    };
                    println!(
                        "  {}[{}] {} (line {} in `{}`)",
                        diff_tag,
                        badge,
                        f.title.bold(),
                        f.line,
                        f.target
                    );
                    println!("     Rule: {}", f.rule_id.cyan());
                    println!("     Fix:  {}", f.remediation.advice);
                }
                println!();
            }

            if total_suppressed > 0 {
                println!(
                    "{}",
                    format!(
                        "ℹ Suppressed {} finding(s) via inline `// soroban-guard: ignore[...]` directives.",
                        total_suppressed
                    )
                    .dimmed()
                );
            }

            if is_diff_mode {
                println!(
                    "{}",
                    format!(
                        "Diff Summary: {} total findings ({} new, {} pre-existing)",
                        total_findings,
                        new_findings_count,
                        total_findings.saturating_sub(new_findings_count)
                    )
                    .bold()
                );
                if new_findings_count == 0 {
                    println!(
                        "{}",
                        "✔ No new security vulnerabilities introduced relative to baseline."
                            .green()
                            .bold()
                    );
                }
            } else if total_findings == 0 {
                println!(
                    "{}",
                    "✔ All audited contracts passed security checks without findings!"
                        .green()
                        .bold()
                );
            } else {
                println!(
                    "{}",
                    format!("⚠ Total security findings: {}", total_findings)
                        .red()
                        .bold()
                );
            }
        }
    }

    if deny_warnings {
        if is_diff_mode && new_findings_count > 0 {
            anyhow::bail!(
                "Diff audit failed: {} newly introduced security finding(s) detected.",
                new_findings_count
            );
        } else if !is_diff_mode && total_findings > 0 {
            anyhow::bail!(
                "Security audit failed: {} findings discovered.",
                total_findings
            );
        }
    }

    Ok(())
}

fn load_effective_config(
    path: &Path,
    explicit_config: Option<&Path>,
    cli_min_level: Option<SeverityArg>,
    cli_rules: &[String],
    cli_exclude_rules: &[String],
    cli_deny_warnings: bool,
    cli_no_deny_warnings: bool,
) -> Result<(AuditConfig, bool)> {
    let project_cfg = if let Some(cfg_path) = explicit_config {
        Some(ProjectConfig::from_file(cfg_path)?)
    } else {
        ProjectConfig::discover(path)?.map(|(_, cfg)| cfg)
    };

    let (mut audit_cfg, cfg_deny) = match project_cfg {
        Some(cfg) => (cfg.to_audit_config(), cfg.deny_warnings),
        None => (AuditConfig::default(), true),
    };

    if let Some(level) = cli_min_level {
        audit_cfg.min_level = level.into();
    }

    if !cli_rules.is_empty() || !cli_exclude_rules.is_empty() {
        audit_cfg.enabled_rules = resolve_enabled_rules(cli_rules, cli_exclude_rules)?;
    }

    let deny_warnings = if cli_no_deny_warnings {
        false
    } else {
        cli_deny_warnings && cfg_deny
    };

    Ok((audit_cfg, deny_warnings))
}

fn run_cli(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Rules => {
            println!("{}", "Registered Soroban-Guard Rules:".bold().green());
            println!();
            let registry = RuleRegistry::default_rules();
            for rule in registry.rules() {
                println!(
                    "{} [{}] {}",
                    "•".cyan(),
                    rule.id().to_string().yellow().bold(),
                    rule.name().bold()
                );
                println!("  {}\n", rule.description());
            }
        }
        Commands::Init { output, force } => {
            if output.exists() && !force {
                anyhow::bail!(
                    "Configuration file `{}` already exists. Pass `--force` to overwrite it.",
                    output.display()
                );
            }
            let template = "\
# Soroban Guard project configuration
# Docs: https://stellar-crucible.github.io/soroban-guard/configuration.html

[audit]
# Minimum finding severity to report: info | warn | high | critical
min_level = \"warning\"

# Leave empty to run all registered rules, or specify an explicit allow-list
enabled_rules = []

# Skip specific rules project-wide (prefer inline `// soroban-guard: ignore[RULE-ID]` when localized)
disabled_rules = []

# Directory/path segments excluded during recursive scans
exclude_paths = [\"target\", \"tests\"]

# Exit with non-zero status when findings are detected
deny_warnings = true
";
            if let Some(parent) = output.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&output, template)?;
            println!(
                "{}",
                format!("✔ Created `{}`", output.display()).green().bold()
            );
        }
        Commands::Check {
            path,
            config,
            format,
            min_level,
            rules,
            exclude_rules,
            deny_warnings,
            no_deny_warnings,
            diff,
            watch,
            watch_interval_ms,
            watch_cycles,
        } => {
            let (audit_config, deny_warnings) = load_effective_config(
                &path,
                config.as_deref(),
                min_level,
                &rules,
                &exclude_rules,
                deny_warnings,
                no_deny_warnings,
            )?;
            let auditor = SorobanAuditor::new(audit_config);

            if !watch {
                return run_check_once(&auditor, &path, format, deny_warnings, diff.as_deref());
            }

            println!(
                "{}",
                format!(
                    "👀 Watching `{}` for contract modifications (poll interval: {}ms)...",
                    path.display(),
                    watch_interval_ms
                )
                .cyan()
                .bold()
            );
            println!("Press Ctrl+C to exit watch mode.\n");

            let mut snapshot = collect_rs_mtimes(&path);
            if let Err(err) = run_check_once(&auditor, &path, format, false, diff.as_deref()) {
                eprintln!("{}", format!("Audit error: {}", err).red());
            }

            let poll = Duration::from_millis(watch_interval_ms.max(50));
            let mut completed_cycles = 0usize;
            loop {
                if let Some(max_cycles) = watch_cycles {
                    if completed_cycles >= max_cycles {
                        break;
                    }
                }
                std::thread::sleep(poll);
                completed_cycles += 1;

                let current = collect_rs_mtimes(&path);
                if current != snapshot {
                    snapshot = current;
                    println!(
                        "\n{}",
                        "🔄 File change detected — re-running incremental AST audit..."
                            .cyan()
                            .bold()
                    );
                    if let Err(err) =
                        run_check_once(&auditor, &path, format, false, diff.as_deref())
                    {
                        eprintln!("{}", format!("Audit error: {}", err).red());
                    }
                }
            }
        }
        Commands::SynthTestkit {
            path,
            output,
            proptest,
            cases,
        } => {
            let auditor = SorobanAuditor::default();
            let reports = auditor.audit_path(&path)?;

            let mut tests = String::new();
            tests.push_str("//! Auto-generated by `soroban-guard synth-testkit`\n");
            tests.push_str("//! Regression testkit invariant harness.\n\n");
            tests.push_str("#![cfg(test)]\n\n");

            if proptest {
                tests.push_str("use proptest::prelude::*;\n");
                tests.push_str("use soroban_sdk::Env;\n");
                tests.push_str(
                    "use soroban_testkit_generators::{sc_address, soroban_symbol, stroop_amount};\n\n",
                );
                tests.push_str(&format!(
                    "proptest! {{\n    #![proptest_config(ProptestConfig::with_cases({}))]\n\n",
                    cases
                ));
            }

            let mut count = 0;
            for report in &reports {
                for finding in &report.findings {
                    if let Some(invariant) = &finding.remediation.testkit_invariant {
                        count += 1;
                        if proptest {
                            let sanitized_target = finding.target.replace("::", "_");
                            let sanitized_rule = finding.rule_id.replace('-', "_").to_lowercase();
                            let invariant_comment = invariant.replace('\n', "\n        // ");
                            tests.push_str(&format!(
                                "    #[test]\n    fn prop_invariant_{}_{}(\n        attacker in sc_address(),\n        amount in stroop_amount(),\n        label in soroban_symbol(),\n    ) {{\n        let _env = Env::default();\n        let _ = (attacker, amount, label);\n        // Invariant for [{}]: {}\n        // {}\n    }}\n\n",
                                sanitized_rule,
                                sanitized_target,
                                finding.rule_id,
                                finding.title,
                                invariant_comment
                            ));
                        } else {
                            tests.push_str(&format!(
                                "// [{}] Target: {}\n",
                                finding.rule_id, finding.target
                            ));
                            tests.push_str(invariant);
                            tests.push_str("\n\n");
                        }
                    }
                }
            }

            if proptest {
                tests.push_str("}\n");
            }

            if count == 0 {
                println!(
                    "{}",
                    "No synthesizable invariants found for this path.".yellow()
                );
            } else {
                if let Some(parent) = output.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&output, &tests)?;
                println!(
                    "{}",
                    format!(
                        "✔ Successfully synthesized {} soroban-testkit invariant(s) to `{}`",
                        count,
                        output.display()
                    )
                    .green()
                    .bold()
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn test_cli_rules_subcommand() {
        let cli = Cli::try_parse_from(["soroban-guard", "rules"]).unwrap();
        run_cli(cli).expect("rules subcommand should succeed");
    }

    #[test]
    fn test_cli_check_secure_contract_passes() {
        let secure = workspace_root().join("examples/contracts/secure_vault.rs");
        let cli =
            Cli::try_parse_from(["soroban-guard", "check", secure.to_str().unwrap()]).unwrap();
        run_cli(cli).expect("secure contract should pass check");
    }

    #[test]
    fn test_cli_check_vulnerable_fails_by_default_and_passes_with_no_deny() {
        let vuln = workspace_root().join("examples/contracts/vulnerable_vault.rs");
        let cli_fail =
            Cli::try_parse_from(["soroban-guard", "check", vuln.to_str().unwrap()]).unwrap();
        assert!(run_cli(cli_fail).is_err());

        for fmt in ["sarif", "json", "github", "markdown", "html"] {
            let cli_ok = Cli::try_parse_from([
                "soroban-guard",
                "check",
                vuln.to_str().unwrap(),
                "--no-deny-warnings",
                "--format",
                fmt,
            ])
            .unwrap();
            run_cli(cli_ok).unwrap_or_else(|e| panic!("format {fmt} should succeed: {e}"));
        }
    }

    #[test]
    fn test_cli_config_file_loading() {
        let vuln = workspace_root().join("examples/contracts/vulnerable_vault.rs");
        let cfg_path = std::env::temp_dir().join("soroban_guard_test_config.toml");
        std::fs::write(
            &cfg_path,
            "[audit]\nmin_level = \"critical\"\ndisabled_rules = [\"SG-AUTH-001\"]\ndeny_warnings = false\n",
        )
        .unwrap();

        let cli = Cli::try_parse_from([
            "soroban-guard",
            "check",
            vuln.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .unwrap();
        run_cli(cli).expect("config with deny_warnings=false should pass cleanly");
        let _ = std::fs::remove_file(cfg_path);
    }

    #[test]
    fn test_cli_diff_against_same_file_passes() {
        let vuln = workspace_root().join("examples/contracts/vulnerable_vault.rs");
        let cli = Cli::try_parse_from([
            "soroban-guard",
            "check",
            vuln.to_str().unwrap(),
            "--diff",
            vuln.to_str().unwrap(),
        ])
        .unwrap();
        run_cli(cli).expect("diff against identical baseline should introduce 0 new findings");
    }

    #[test]
    fn test_cli_diff_against_clean_baseline_fails() {
        let vuln = workspace_root().join("examples/contracts/vulnerable_vault.rs");
        let secure = workspace_root().join("examples/contracts/secure_vault.rs");
        let cli = Cli::try_parse_from([
            "soroban-guard",
            "check",
            vuln.to_str().unwrap(),
            "--diff",
            secure.to_str().unwrap(),
        ])
        .unwrap();
        assert!(
            run_cli(cli).is_err(),
            "diff against clean baseline must fail when new findings are introduced"
        );
    }

    #[test]
    fn test_cli_watch_mode_bounded_cycles() {
        let secure = workspace_root().join("examples/contracts/secure_vault.rs");
        let cli = Cli::try_parse_from([
            "soroban-guard",
            "check",
            secure.to_str().unwrap(),
            "--watch",
            "--watch-interval-ms",
            "50",
            "--watch-cycles",
            "1",
        ])
        .unwrap();
        run_cli(cli).expect("watch mode should complete bounded poll cycle cleanly");
    }

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn audited_rule_ids(enabled_rules: Vec<RuleId>) -> Vec<String> {
        let vuln = workspace_root().join("examples/contracts/vulnerable_vault.rs");
        let auditor = SorobanAuditor::new(AuditConfig {
            min_level: FindingLevel::Info,
            enabled_rules,
            ..AuditConfig::default()
        });
        auditor
            .audit_path(vuln)
            .unwrap()
            .into_iter()
            .flat_map(|r| r.findings)
            .map(|f| f.rule_id)
            .collect()
    }

    #[test]
    fn test_resolve_enabled_rules_defaults_to_all() {
        assert!(resolve_enabled_rules(&[], &[]).unwrap().is_empty());
    }

    #[test]
    fn test_resolve_enabled_rules_include_only() {
        let enabled =
            resolve_enabled_rules(&ids(&["SG-AUTH-001", "SG-TTL-001", "SG-AUTH-001"]), &[])
                .unwrap();
        assert_eq!(
            enabled,
            vec![RuleId::from("SG-AUTH-001"), RuleId::from("SG-TTL-001")]
        );

        let found = audited_rule_ids(enabled);
        assert!(!found.is_empty());
        assert!(found
            .iter()
            .all(|id| id == "SG-AUTH-001" || id == "SG-TTL-001"));
    }

    #[test]
    fn test_resolve_enabled_rules_exclude() {
        let enabled = resolve_enabled_rules(&[], &ids(&["SG-ARITH-001"])).unwrap();
        let all = RuleRegistry::default_rules().rules().len();
        assert_eq!(enabled.len(), all - 1);
        assert!(!enabled.contains(&RuleId::from("SG-ARITH-001")));

        assert!(audited_rule_ids(Vec::new())
            .iter()
            .any(|id| id == "SG-ARITH-001"));
        assert!(!audited_rule_ids(enabled)
            .iter()
            .any(|id| id == "SG-ARITH-001"));
    }

    #[test]
    fn test_resolve_enabled_rules_include_and_exclude() {
        let enabled = resolve_enabled_rules(
            &ids(&["SG-AUTH-001", "SG-ARITH-001"]),
            &ids(&["SG-ARITH-001"]),
        )
        .unwrap();
        assert_eq!(enabled, vec![RuleId::from("SG-AUTH-001")]);
    }

    #[test]
    fn test_resolve_enabled_rules_rejects_unknown_ids() {
        let err = resolve_enabled_rules(&ids(&["SG-NOPE-001"]), &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("Unknown rule ID `SG-NOPE-001` passed to --rule"));
        assert!(err.contains("SG-AUTH-001"));
        assert!(err.contains("SG-DATA-001"));

        let err = resolve_enabled_rules(&[], &ids(&["sg-arith-001"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("passed to --exclude-rule"));
    }

    #[test]
    fn test_resolve_enabled_rules_rejects_empty_selection() {
        let err = resolve_enabled_rules(&ids(&["SG-AUTH-001"]), &ids(&["SG-AUTH-001"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("No rules left to run"));
    }

    #[test]
    fn test_cli_check_rule_flags() {
        let vuln = workspace_root().join("examples/contracts/vulnerable_vault.rs");

        let cli = Cli::try_parse_from([
            "soroban-guard",
            "check",
            vuln.to_str().unwrap(),
            "--rule",
            "SG-AUTH-001",
            "--rule",
            "SG-TTL-001",
            "--exclude-rule",
            "SG-ARITH-001",
        ])
        .unwrap();
        match &cli.command {
            Commands::Check {
                rules,
                exclude_rules,
                ..
            } => {
                assert_eq!(rules, &ids(&["SG-AUTH-001", "SG-TTL-001"]));
                assert_eq!(exclude_rules, &ids(&["SG-ARITH-001"]));
            }
            _ => panic!("expected check subcommand"),
        }

        let cli = Cli::try_parse_from([
            "soroban-guard",
            "check",
            vuln.to_str().unwrap(),
            "--no-deny-warnings",
            "--rule",
            "SG-BOGUS-999",
        ])
        .unwrap();
        let err = run_cli(cli).unwrap_err().to_string();
        assert!(err.contains("Unknown rule ID `SG-BOGUS-999`"));
    }

    #[test]
    fn test_cli_init_scaffolds_valid_config_and_refuses_overwrite() {
        let out = std::env::temp_dir().join("soroban_guard_init_test.toml");
        let _ = std::fs::remove_file(&out);

        let cli = Cli::try_parse_from(["soroban-guard", "init", "--output", out.to_str().unwrap()])
            .unwrap();
        run_cli(cli).expect("init should create soroban-guard.toml");
        let cfg = ProjectConfig::from_file(&out).expect("generated config must parse cleanly");
        assert_eq!(cfg.min_level, FindingLevel::Warning);

        let cli_dup =
            Cli::try_parse_from(["soroban-guard", "init", "--output", out.to_str().unwrap()])
                .unwrap();
        assert!(
            run_cli(cli_dup).is_err(),
            "init must refuse to overwrite without --force"
        );

        let cli_force = Cli::try_parse_from([
            "soroban-guard",
            "init",
            "--output",
            out.to_str().unwrap(),
            "--force",
        ])
        .unwrap();
        run_cli(cli_force).expect("init --force should overwrite cleanly");
        let _ = std::fs::remove_file(out);
    }

    #[test]
    fn test_cli_check_multi_file_escrow_passes() {
        let multi = workspace_root().join("examples/multi_file_escrow");
        let cli = Cli::try_parse_from(["soroban-guard", "check", multi.to_str().unwrap()]).unwrap();
        run_cli(cli).expect("multi-file escrow with cross-module helpers should pass");
    }

    #[test]
    fn test_cli_synth_testkit_proptest_output() {
        let vuln = workspace_root().join("examples/contracts/vulnerable_vault.rs");
        let out = std::env::temp_dir().join("soroban_guard_cli_test_invariants.rs");
        let cli = Cli::try_parse_from([
            "soroban-guard",
            "synth-testkit",
            vuln.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
            "--proptest",
            "--cases",
            "64",
        ])
        .unwrap();
        run_cli(cli).expect("synth-testkit should succeed");

        let generated = std::fs::read_to_string(&out).unwrap();
        assert!(generated.contains(
            "use soroban_testkit_generators::{sc_address, soroban_symbol, stroop_amount};"
        ));
        assert!(generated.contains("ProptestConfig::with_cases(64)"));
        let _ = std::fs::remove_file(out);
    }
}
