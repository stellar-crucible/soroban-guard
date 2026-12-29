use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;
use std::collections::HashSet;

/// SG-ARITH-001: Unscaled integer division precision loss and dust vulnerabilities.
pub struct DivisionPrecisionRule;

impl AuditRule for DivisionPrecisionRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-ARITH-001")
    }

    fn name(&self) -> &str {
        "Unscaled Integer Division Precision Loss"
    }

    fn description(&self) -> &str {
        "Detects raw integer division operators `/` in contract code that do not multiply-before-divide or use checked fixed-point math. Integer division truncates fractions toward zero, potentially causing zeroed fees or lost dust."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            let mut reported_lines = HashSet::new();
            for div_op in &func.division_calls {
                // Skip explicit div-before-mul ops (escalated to High by SG-ARITH-002),
                // checked division calls, and safe multiply-before-divide expressions `(a * b) / denom`.
                if div_op.is_div_before_mul || div_op.is_checked || div_op.is_mul_before_div {
                    continue;
                }
                if !reported_lines.insert(div_op.line) {
                    continue;
                }

                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Integer division precision hazard in `{}`", func.name),
                    level: FindingLevel::Warning,
                    description: format!(
                        "Integer division (`/`) detected in `{}` at line {} without prior scaling multiplication. Integer division truncates towards zero; if remainders are discarded, value leakages or dust drift may arise.",
                        func.name, div_op.line
                    ),
                    file: String::new(),
                    line: div_op.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Multiply before dividing or use checked fixed-point math (e.g. basis points with 10_000 denominator) and explicitly account for remainder dust.".to_string(),
                        code_patch: Some(
                            "// Calculate: (amount * fee_bps) / 10_000\nlet fee = amount.checked_mul(fee_bps).ok_or(Error::Overflow)?.checked_div(10_000).ok_or(Error::DivisionByZero)?;".to_string(),
                        ),
                        testkit_invariant: Some(
                            "// Verify fee rounding with soroban-testkit-generators\nlet _ = (soroban_testkit_generators::financial::stroop_amount(), soroban_testkit_generators::financial::basis_points());".to_string(),
                        ),
                    },
                });
            }
        }

        findings
    }
}
