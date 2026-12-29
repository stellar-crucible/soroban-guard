use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;

/// SG-AUTH-001: Missing require_auth on state-mutating contract functions.
pub struct MissingAuthRule;

fn is_initializer_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower == "init"
        || lower == "initialize"
        || lower == "setup"
        || lower == "configure"
        || lower.starts_with("init_")
        || lower.starts_with("initialize_")
}

impl AuditRule for MissingAuthRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-AUTH-001")
    }

    fn name(&self) -> &str {
        "Missing Authentication Verification"
    }

    fn description(&self) -> &str {
        "Detects state-modifying Soroban functions that write to contract storage (directly or via local helpers) without calling `require_auth()` or `require_auth_for_args()` on caller addresses."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            // Only inspect public contractimpl entrypoints
            if !func.has_contractimpl || !func.is_public {
                continue;
            }

            let summary = visitor.effective_summary(func);

            // Exclude read-only queries or views without writes
            if summary.storage_writes.is_empty() {
                continue;
            }

            // One-time initializers protected by an existence guard (`has(...)`) are safe from
            // post-deployment takeover and checked separately by SG-INIT-001 when unguarded.
            if is_initializer_name(&func.name) && summary.has_init_guard {
                continue;
            }

            // If storage writes exist (directly or via helper) but no auth check was recorded
            if summary.auth_checks.is_empty() {
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Missing require_auth check in `{}`", func.name),
                    level: FindingLevel::Critical,
                    description: format!(
                        "Function `{}` executes {} storage write(s) without enforcing caller authentication via `require_auth()`.",
                        func.name,
                        summary.storage_writes.len()
                    ),
                    file: String::new(),
                    line: func.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Verify that the caller or authorized signer invokes `address.require_auth()` before persisting state mutations.".to_string(),
                        code_patch: Some(format!(
                            "pub fn {}(env: Env, caller: Address, ...) {{\n    caller.require_auth();\n    // ... state mutations\n}}",
                            func.name
                        )),
                        testkit_invariant: Some(format!(
                            "#[test]\nfn test_{}_unauthorized_fails() {{\n    let env = Env::default();\n    let client = ContractClient::new(&env, &contract_id);\n    let impostor = Address::generate(&env);\n    // soroban-testkit assert auth failure\n    let res = client.try_{}(&impostor);\n    assert!(res.is_err());\n}}",
                            func.name, func.name
                        )),
                    },
                });
            }
        }

        findings
    }
}
