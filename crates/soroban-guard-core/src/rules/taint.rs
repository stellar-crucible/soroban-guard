use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::taint::TaintAnalyzer;
use crate::visitor::ContractVisitor;

/// SG-TAINT-001: Untrusted `Address` parameter flowing to a sensitive sink without authorization.
pub struct AddressTaintRule;

impl AuditRule for AddressTaintRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-TAINT-001")
    }

    fn name(&self) -> &str {
        "Untrusted Address Parameter Taint Flow"
    }

    fn description(&self) -> &str {
        "Performs AST parameter dataflow analysis to detect untrusted `Address` parameters reaching storage mutations, cross-contract invocations, or WASM upgrades without cryptographic authorization (`require_auth` / `require_auth_for_args`)."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let flows = TaintAnalyzer::analyze(visitor);
        let mut findings = Vec::new();

        for flow in flows {
            let path_display = flow.alias_chain.join(" -> ");
            findings.push(Finding {
                rule_id: self.id().to_string(),
                title: format!(
                    "Untrusted Address `{}` reaches {} in `{}`",
                    flow.param_name,
                    flow.sink_kind.label(),
                    flow.function_name
                ),
                level: FindingLevel::High,
                description: format!(
                    "Untrusted `Address` parameter `{}` in `{}` flows via `{}` into a {} at line {} with no `require_auth()` or `require_auth_for_args()` verification along the entrypoint or its called helpers.",
                    flow.param_name,
                    flow.function_name,
                    path_display,
                    flow.sink_kind.label(),
                    flow.sink_line
                ),
                file: String::new(),
                line: flow.sink_line,
                target: flow.function_name.clone(),
                remediation: Remediation {
                    advice: format!(
                        "Authenticate the acting signer (`{}.require_auth()`) or verify a stored authorized admin's `require_auth()` before passing `{}` to a {}.",
                        flow.param_name,
                        flow.param_name,
                        flow.sink_kind.label()
                    ),
                    code_patch: Some(format!(
                        "{}.require_auth();\n// Proceed with {} after caller verification",
                        flow.param_name,
                        flow.sink_kind.label()
                    )),
                    testkit_invariant: Some(format!(
                        "soroban_testkit_assert::AuthMatcher::new(&env).expect_address(&{}).assert_verified();",
                        flow.param_name
                    )),
                },
            });
        }

        findings
    }
}
