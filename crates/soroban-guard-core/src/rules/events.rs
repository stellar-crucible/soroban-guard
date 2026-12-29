use crate::callgraph::EffectiveFunctionSummary;
use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;

/// Entry points whose state changes off-chain indexers, wallets and monitors expect to see
/// as contract events. Names match exactly or as a prefix followed by `_`
/// (e.g. `transfer_from`, `mint_tokens`).
const SENSITIVE_FUNCTIONS: &[&str] = &[
    "set_admin",
    "upgrade",
    "transfer",
    "mint",
    "burn",
    "withdraw",
];

/// SG-EVENT-001: Sensitive state mutation without contract event emission.
pub struct MissingEventEmissionRule;

fn is_sensitive(name: &str) -> bool {
    SENSITIVE_FUNCTIONS.iter().any(|s| {
        name == *s
            || name
                .strip_prefix(s)
                .is_some_and(|rest| rest.starts_with('_'))
    })
}

fn mutates_state(summary: &EffectiveFunctionSummary) -> bool {
    !summary.storage_writes.is_empty()
        || summary.has_upgrade_call
        || !summary.external_calls.is_empty()
}

impl AuditRule for MissingEventEmissionRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-EVENT-001")
    }

    fn name(&self) -> &str {
        "Missing Event Emission on Sensitive State Mutation"
    }

    fn description(&self) -> &str {
        "Detects admin rotations, upgrades, transfers, mints, burns and withdrawals that change contract state without publishing a contract event, which leaves off-chain indexers, wallets and security monitoring blind to them."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            if !func.has_contractimpl || !func.is_public || !is_sensitive(&func.name) {
                continue;
            }

            let summary = visitor.effective_summary(func);
            if mutates_state(&summary) && summary.event_emissions.is_empty() {
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("No event emitted by sensitive function `{}`", func.name),
                    level: FindingLevel::Info,
                    description: format!(
                        "Function `{}` changes contract state but never publishes a contract event. Indexers, wallets and monitoring cannot observe this operation, which reduces auditability.",
                        func.name
                    ),
                    file: String::new(),
                    line: func.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Publish a contract event describing the change, e.g. `env.events().publish((symbol_short!(\"set_admin\"),), new_admin)` or a `#[contractevent]` struct's `.publish(&env)`, after the state mutation.".to_string(),
                        code_patch: Some(
                            "pub fn set_admin(env: Env, new_admin: Address) {\n    let admin: Address = env.storage().instance().get(&ADMIN_KEY).unwrap();\n    admin.require_auth();\n    env.storage().instance().set(&ADMIN_KEY, &new_admin);\n    env.events().publish((symbol_short!(\"set_admin\"), admin), new_admin);\n}".to_string(),
                        ),
                        testkit_invariant: Some(format!(
                            "soroban_testkit_assert::EventMatcher::new(&env).from_contract(&contract_id).with_topic(\"{}\").assert_emitted();",
                            func.name
                        )),
                    },
                });
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_names_match_exactly_or_by_prefix() {
        for name in [
            "set_admin",
            "upgrade",
            "transfer",
            "transfer_from",
            "mint_tokens",
            "burn",
            "withdraw_all",
        ] {
            assert!(is_sensitive(name), "{name} should be sensitive");
        }
        for name in [
            "deposit",
            "transfers",
            "minted",
            "forward_transfer",
            "get_admin",
        ] {
            assert!(!is_sensitive(name), "{name} should not be sensitive");
        }
    }
}
