use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;

const AMOUNT_ENTRYPOINTS: &[&str] = &[
    "transfer",
    "transfer_from",
    "approve",
    "mint",
    "burn",
    "burn_from",
    "deposit",
    "withdraw",
];

/// SG-TOKEN-001: Missing non-negative `amount: i128` validation on SEP-41 / asset entrypoints.
pub struct NegativeAmountGuardRule;

fn is_amount_entrypoint(name: &str) -> bool {
    let lower = name.to_lowercase();
    AMOUNT_ENTRYPOINTS.iter().any(|s| {
        lower == *s
            || lower
                .strip_prefix(s)
                .is_some_and(|rest| rest.starts_with('_'))
    })
}

impl AuditRule for NegativeAmountGuardRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-TOKEN-001")
    }

    fn name(&self) -> &str {
        "Missing Non-Negative Amount Guard (SEP-41)"
    }

    fn description(&self) -> &str {
        "Detects SEP-41 token and vault entrypoints accepting a signed `amount: i128` parameter without validating `amount >= 0` or `amount > 0`. Negative amounts can invert credit/debit math and drain balances."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            if !func.has_contractimpl || !func.is_public || !is_amount_entrypoint(&func.name) {
                continue;
            }

            let has_signed_amount = func.params.iter().any(|p| {
                let name_lower = p.name.to_lowercase();
                let ty_compact = p.ty.replace(' ', "");
                (name_lower == "amount" || name_lower.ends_with("_amount"))
                    && (ty_compact == "i128" || ty_compact == "i64")
            });

            if !has_signed_amount {
                continue;
            }

            let summary = visitor.effective_summary(func);
            if summary.storage_writes.is_empty() && summary.external_calls.is_empty() {
                continue;
            }

            if !summary.has_nonnegative_amount_check {
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Missing non-negative amount check in `{}`", func.name),
                    level: FindingLevel::Critical,
                    description: format!(
                        "Asset entrypoint `{}` accepts a signed `amount` parameter and mutates state without asserting `amount >= 0` (or `amount > 0`). Per SEP-41, passing a negative `i128` can reverse transfer or balance updates.",
                        func.name
                    ),
                    file: String::new(),
                    line: func.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Reject negative amounts immediately at the start of the entrypoint (`if amount <= 0 { return Err(ContractError::InvalidAmount); }`) or invoke a dedicated `check_nonnegative_amount(amount)` helper.".to_string(),
                        code_patch: Some(
                            "if amount <= 0 {\n    return Err(ContractError::InvalidAmount);\n}".to_string(),
                        ),
                        testkit_invariant: Some(format!(
                            "#[test]\nfn test_{}_rejects_negative_amount() {{\n    let env = Env::default();\n    let client = ContractClient::new(&env, &contract_id);\n    let user = Address::generate(&env);\n    assert!(client.try_{}(&user, &-1).is_err());\n}}",
                            func.name, func.name
                        )),
                    },
                });
            }
        }

        findings
    }
}
