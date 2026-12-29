use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;
use std::collections::HashSet;

/// SG-RAND-001: Predictable randomness derived from ledger timestamp or sequence.
pub struct PredictableRandomnessRule;

impl AuditRule for PredictableRandomnessRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-RAND-001")
    }

    fn name(&self) -> &str {
        "Predictable Randomness from Ledger Timestamp or Sequence"
    }

    fn description(&self) -> &str {
        "Detects contract logic deriving pseudo-randomness from `env.ledger().timestamp()` or `env.ledger().sequence()` via modulo (`%`) or `env.prng().seed(...)`. Ledger timestamps and sequences are predictable and manipulable."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            if !func.has_contractimpl || !func.is_public {
                continue;
            }

            let summary = visitor.effective_summary(func);
            let mut seen = HashSet::new();

            for &line in &summary.predictable_randomness_lines {
                if !seen.insert(line) {
                    continue;
                }
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Predictable ledger randomness in `{}`", func.name),
                    level: FindingLevel::High,
                    description: format!(
                        "Function `{}` uses `env.ledger().timestamp()` or `env.ledger().sequence()` at line {} to compute a modulo outcome or PRNG seed. Submitters and validators can bias or predict the result.",
                        func.name, line
                    ),
                    file: String::new(),
                    line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Use Soroban's host-seeded `env.prng()` for non-adversarial shuffling, or combine a commit-reveal scheme / verifiable randomness beacon for value-bearing lotteries and games.".to_string(),
                        code_patch: Some(
                            "// Use host-managed PRNG (or commit-reveal for high-stakes draws):\nlet roll: u64 = env.prng().gen_range(0..max_exclusive);".to_string(),
                        ),
                        testkit_invariant: Some(
                            "// Verify outcome distribution across varied ledger timestamps via soroban-testkit-generators\nlet _ = soroban_testkit_generators::temporal::soroban_timepoint();".to_string(),
                        ),
                    },
                });
            }
        }

        findings
    }
}
