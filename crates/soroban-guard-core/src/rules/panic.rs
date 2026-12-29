use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;
use std::collections::HashSet;

/// SG-PANIC-001: Unchecked `.unwrap()` or `.expect()` calls inside contract entrypoints.
pub struct UncheckedPanicRule;

impl AuditRule for UncheckedPanicRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-PANIC-001")
    }

    fn name(&self) -> &str {
        "Unchecked unwrap() / expect() in Contract Entrypoint"
    }

    fn description(&self) -> &str {
        "Detects `.unwrap()` and `.expect()` calls inside public `#[contractimpl]` entrypoints (and their local helpers). Panicking aborts the Soroban host with an opaque trap instead of returning a typed `#[contracterror]` code."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            if !func.has_contractimpl || !func.is_public {
                continue;
            }

            let summary = visitor.effective_summary(func);
            let mut seen_lines = HashSet::new();

            for panic_call in &summary.panic_calls {
                if !seen_lines.insert((panic_call.line, panic_call.method.clone())) {
                    continue;
                }

                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!(
                        "Unchecked `.{}()` call reachable from `{}`",
                        panic_call.method, func.name
                    ),
                    level: FindingLevel::Warning,
                    description: format!(
                        "Public entrypoint `{}` reaches `.{}()` at line {} on `{}`. If the Option/Result is empty or Err at runtime, the Soroban VM traps without a typed contract error.",
                        func.name, panic_call.method, panic_call.line, panic_call.receiver
                    ),
                    file: String::new(),
                    line: panic_call.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Replace `.unwrap()` / `.expect(...)` with `.ok_or(ContractError::...)?` or `unwrap_or` / `unwrap_or_default` and return a `Result<T, ContractError>` annotated with `#[contracterror]`.".to_string(),
                        code_patch: Some(
                            "let value = env.storage().persistent().get(&key).ok_or(ContractError::NotFound)?;\nlet updated = value.checked_add(amount).ok_or(ContractError::Overflow)?;".to_string(),
                        ),
                        testkit_invariant: Some(
                            "// Verify typed contract error via soroban-testkit-assert\nlet res = client.try_operation(&args);\nsoroban_testkit_assert::check_contract_error(res, ContractError::NotFound);".to_string(),
                        ),
                    },
                });
            }
        }

        findings
    }
}
