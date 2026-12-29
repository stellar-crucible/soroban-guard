//! Static analysis and security rule verification engine for Soroban smart contracts.
//!
//! # Quick Example
//!
//! ```rust
//! use soroban_guard_core::{AuditConfig, FindingLevel, SorobanAuditor};
//!
//! let source = r#"
//! use soroban_sdk::{contract, contractimpl, Address, Env};
//! #[contract]
//! pub struct Vault;
//! #[contractimpl]
//! impl Vault {
//!     pub fn deposit(env: Env, caller: Address, amount: i128) {
//!         env.storage().persistent().set(&caller, &amount);
//!     }
//! }
//! "#;
//!
//! let auditor = SorobanAuditor::new(AuditConfig {
//!     min_level: FindingLevel::Warning,
//!     ..AuditConfig::default()
//! });
//! let report = auditor.audit_source("vault.rs", source).unwrap();
//! assert!(report.findings.iter().any(|f| f.rule_id == "SG-AUTH-001"));
//! assert!(report.findings.iter().any(|f| f.rule_id == "SG-TAINT-001"));
//! assert!(report.findings.iter().any(|f| f.rule_id == "SG-TOKEN-001"));
//! ```

pub mod callgraph;
pub mod config;
pub mod report;
pub mod rules;
pub mod suppress;
pub mod taint;
pub mod visitor;

pub use callgraph::{CallGraph, EffectiveFunctionSummary};
pub use config::{ConfigError, ProjectConfig};
pub use report::{AuditReport, Finding, FindingLevel, Remediation};
pub use rules::{rule_help_uri, AuditRule, RuleContext, RuleId, RuleRegistry};
pub use suppress::{SuppressionScope, SuppressionTable};
pub use taint::{TaintAnalyzer, TaintFlow, TaintSinkKind};
pub use visitor::ContractVisitor;

use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

/// Error encountered during an audit pass.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("Failed to read file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Failed to parse Rust syntax in {0}: {1}")]
    Syntax(String, syn::Error),
}

/// Configuration options for the audit engine.
#[derive(Debug, Clone)]
pub struct AuditConfig {
    /// Minimum finding severity to report.
    pub min_level: FindingLevel,
    /// List of rule IDs to run (empty means all registered rules).
    pub enabled_rules: Vec<RuleId>,
    /// List of rule IDs explicitly excluded from execution.
    pub disabled_rules: Vec<RuleId>,
    /// Path segments or substrings to exclude during directory traversal.
    pub exclude_paths: Vec<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            min_level: FindingLevel::Info,
            enabled_rules: Vec::new(),
            disabled_rules: Vec::new(),
            exclude_paths: vec!["target".to_string()],
        }
    }
}

/// Security auditor for Soroban contract codebases.
pub struct SorobanAuditor {
    registry: RuleRegistry,
    config: AuditConfig,
}

impl Default for SorobanAuditor {
    fn default() -> Self {
        Self::new(AuditConfig::default())
    }
}

impl SorobanAuditor {
    /// Create a new auditor with the specified configuration.
    pub fn new(config: AuditConfig) -> Self {
        Self {
            registry: RuleRegistry::default_rules(),
            config,
        }
    }

    fn audit_visitor(
        &self,
        filename: &str,
        content: &str,
        visitor: &ContractVisitor,
    ) -> AuditReport {
        let suppressions = SuppressionTable::parse(content);
        let fn_lines: HashMap<&str, usize> = visitor
            .functions
            .iter()
            .map(|f| (f.name.as_str(), f.line))
            .collect();

        let mut report = AuditReport::new(filename);

        for rule in self.registry.rules() {
            let rule_id = rule.id();
            if !self.config.enabled_rules.is_empty()
                && !self.config.enabled_rules.contains(&rule_id)
            {
                continue;
            }
            if self.config.disabled_rules.contains(&rule_id) {
                continue;
            }

            let findings = rule.check(visitor);
            for mut finding in findings {
                if finding.file.is_empty() {
                    finding.file = filename.to_string();
                }
                if finding.level < self.config.min_level {
                    continue;
                }
                let fn_start = fn_lines.get(finding.target.as_str()).copied();
                if suppressions.is_suppressed(&finding.rule_id, finding.line, fn_start) {
                    report.suppressed_count += 1;
                    continue;
                }
                report.add(finding);
            }
        }

        report
    }

    /// Audit a single Rust source string representing contract code.
    pub fn audit_source(&self, filename: &str, content: &str) -> Result<AuditReport, AuditError> {
        let file = syn::parse_file(content)
            .map_err(|err| AuditError::Syntax(filename.to_string(), err))?;

        let visitor = ContractVisitor::analyze(&file);
        Ok(self.audit_visitor(filename, content, &visitor))
    }

    fn is_excluded(&self, path: &Path) -> bool {
        let normalized = path.to_string_lossy().replace('\\', "/");
        if normalized.contains("/target/") || normalized.contains("/.git/") {
            return true;
        }
        self.config.exclude_paths.iter().any(|pattern| {
            let pat = pattern.trim().replace('\\', "/");
            !pat.is_empty()
                && (normalized.contains(&format!("/{pat}/"))
                    || normalized.ends_with(&format!("/{pat}"))
                    || normalized.starts_with(&format!("{pat}/")))
        })
    }

    /// Recursively audit all Rust source files in a directory with cross-module call-graph
    /// resolution across sibling files.
    pub fn audit_path<P: AsRef<Path>>(&self, path: P) -> Result<Vec<AuditReport>, AuditError> {
        let mut reports = Vec::new();
        let path = path.as_ref();

        if path.is_file() {
            let content = std::fs::read_to_string(path)?;
            let filename = path.to_string_lossy().to_string();
            reports.push(self.audit_source(&filename, &content)?);
            return Ok(reports);
        }

        // Phase 1: Parse all non-excluded `.rs` files in the directory.
        let mut parsed_files: Vec<(String, String, ContractVisitor)> = Vec::new();
        for entry in walkdir::WalkDir::new(path)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| {
                e.path().extension().is_some_and(|ext| ext == "rs") && !self.is_excluded(e.path())
            })
        {
            let file_path = entry.path();
            let content = std::fs::read_to_string(file_path)?;
            let filename = file_path.to_string_lossy().to_string();
            let syntax = syn::parse_file(&content)
                .map_err(|err| AuditError::Syntax(filename.clone(), err))?;
            let visitor = ContractVisitor::analyze(&syntax);
            parsed_files.push((filename, content, visitor));
        }

        // Phase 2: Merge cross-module helper functions across sibling files.
        if parsed_files.len() > 1 {
            let all_helpers: Vec<Vec<crate::visitor::ContractFunction>> = parsed_files
                .iter()
                .map(|(_, _, v)| {
                    v.functions
                        .iter()
                        .filter(|f| !f.has_contractimpl)
                        .cloned()
                        .collect()
                })
                .collect();

            for (idx, (_, _, visitor)) in parsed_files.iter_mut().enumerate() {
                let mut sibling_helpers = Vec::new();
                for (other_idx, helpers) in all_helpers.iter().enumerate() {
                    if other_idx != idx {
                        sibling_helpers.extend(helpers.iter().cloned());
                    }
                }
                if !sibling_helpers.is_empty() {
                    visitor.attach_workspace_helpers(sibling_helpers);
                }
            }
        }

        // Phase 3: Evaluate rules against each file using the resolved cross-module call graph.
        for (filename, content, visitor) in &parsed_files {
            let report = self.audit_visitor(filename, content, visitor);
            if !report.is_empty() || report.suppressed_count > 0 {
                reports.push(report);
            }
        }

        Ok(reports)
    }
}
