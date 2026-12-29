use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;

/// SG-AUTH-002: Cross-contract invocation authorization propagation audit.
pub struct AuthPropagationRule;

impl AuditRule for AuthPropagationRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-AUTH-002")
    }

    fn name(&self) -> &str {
        "Cross-Contract Authorization Propagation Hazard"
    }

    fn description(&self) -> &str {
        "Detects public functions that forward caller actions to external contracts without explicitly verifying sub-invocation authorization (`require_auth_for_args`) or invoking `authorize_as_current_contract`."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            if !func.has_contractimpl || !func.is_public {
                continue;
            }

            let summary = visitor.effective_summary(func);

            // If function performs external contract calls without sub-invocation auth propagation
            if !summary.external_calls.is_empty() && !summary.has_auth_propagation {
                let first_call = &summary.external_calls[0];
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Missing sub-invocation auth propagation in `{}`", func.name),
                    level: FindingLevel::High,
                    description: format!(
                        "Function `{}` invokes external contract `{}.{}` at line {} without explicit sub-invocation authorization. Downstream contract calls initiated on behalf of this contract may fail authorization checks.",
                        func.name, first_call.callee, first_call.method, first_call.line
                    ),
                    file: String::new(),
                    line: first_call.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Explicitly grant contract authorization using `env.authorize_as_current_contract(...)` or verify `require_auth_for_args` for delegated signer payloads.".to_string(),
                        code_patch: Some(
                            "// Authorize downstream contract call on behalf of current contract\nenv.authorize_as_current_contract(vec![&env, ...]);\nclient.transfer(&to, &amount);".to_string(),
                        ),
                        testkit_invariant: Some(
                            "soroban_testkit_assert::AuthSubTreeMatcher::new(&env).assert_authorized();".to_string(),
                        ),
                    },
                });
            }
        }

        findings
    }
}
