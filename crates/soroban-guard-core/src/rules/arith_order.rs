use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;
use std::collections::HashSet;

/// SG-ARITH-002: Division performed before multiplication causing severe truncation loss.
pub struct DivBeforeMulRule;

impl AuditRule for DivBeforeMulRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-ARITH-002")
    }

    fn name(&self) -> &str {
        "Division Before Multiplication (Severe Precision Truncation)"
    }

    fn description(&self) -> &str {
        "Detects integer division executed prior to multiplication — including `(a / b) * c`, `a.checked_div(b)?.checked_mul(c)`, and intermediate quotient variables later multiplied. Premature truncation magnifies rounding error and can zero out fees or payouts."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            let mut reported_lines = HashSet::new();
            for op in &func.division_calls {
                if !op.is_div_before_mul || !reported_lines.insert(op.line) {
                    continue;
                }

                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Division before multiplication in `{}`", func.name),
                    level: FindingLevel::High,
                    description: format!(
                        "Function `{}` performs integer division before multiplication (`{}`) at line {}. Truncating the quotient before scaling amplifies rounding loss and can reduce small positions or fees to zero.",
                        func.name, op.op, op.line
                    ),
                    file: String::new(),
                    line: op.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Reorder the formula to multiply before dividing using checked arithmetic (`amount.checked_mul(rate)?.checked_div(denominator)`) so precision is preserved until the final step.".to_string(),
                        code_patch: Some(
                            "// Multiply first, then divide:\nlet fee = amount\n    .checked_mul(rate)\n    .ok_or(Error::Overflow)?\n    .checked_div(divisor)\n    .ok_or(Error::DivisionByZero)?;".to_string(),
                        ),
                        testkit_invariant: Some(
                            "// Property-test rounding bounds with soroban-testkit-generators\nlet _ = (soroban_testkit_generators::financial::stroop_amount(), soroban_testkit_generators::financial::basis_points());".to_string(),
                        ),
                    },
                });
            }
        }

        findings
    }
}
