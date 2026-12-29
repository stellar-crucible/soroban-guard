use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;

/// SG-INIT-001: Re-initializable contract entrypoint lacking an already-initialized guard.
pub struct ReinitializationRule;

fn is_initializer_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower == "init"
        || lower == "initialize"
        || lower == "setup"
        || lower == "configure"
        || lower.starts_with("init_")
        || lower.starts_with("initialize_")
}

impl AuditRule for ReinitializationRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-INIT-001")
    }

    fn name(&self) -> &str {
        "Re-initializable Contract Entrypoint"
    }

    fn description(&self) -> &str {
        "Detects public `init` / `initialize` entrypoints that persist contract configuration without first checking an already-initialized storage guard (`has(...)` / `get(...).is_some()`) or enforcing admin authorization."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            if !func.has_contractimpl || !func.is_public || !is_initializer_name(&func.name) {
                continue;
            }

            let summary = visitor.effective_summary(func);
            if summary.storage_writes.is_empty() {
                continue;
            }

            if !summary.has_init_guard && summary.auth_checks.is_empty() {
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Re-initializable entrypoint `{}` lacks guard", func.name),
                    level: FindingLevel::Critical,
                    description: format!(
                        "Initializer `{}` performs {} storage write(s) without checking whether the contract is already initialized (`has(...)`) or requiring caller authorization. Any attacker can call `{}` again to overwrite admin/config state.",
                        func.name,
                        summary.storage_writes.len(),
                        func.name
                    ),
                    file: String::new(),
                    line: func.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Reject repeated initialization by checking an initialization marker in instance storage (`if env.storage().instance().has(&DataKey::Config) { return Err(Error::AlreadyInitialized); }`) before writing state.".to_string(),
                        code_patch: Some(format!(
                            "pub fn {}(env: Env, admin: Address) -> Result<(), Error> {{\n    if env.storage().instance().has(&DataKey::Admin) {{\n        return Err(Error::AlreadyInitialized);\n    }}\n    env.storage().instance().set(&DataKey::Admin, &admin);\n    Ok(())\n}}",
                            func.name
                        )),
                        testkit_invariant: Some(format!(
                            "#[test]\nfn test_{}_cannot_be_called_twice() {{\n    let env = Env::default();\n    let client = ContractClient::new(&env, &contract_id);\n    let admin = Address::generate(&env);\n    client.{}(&admin);\n    let second = client.try_{}(&admin);\n    assert!(second.is_err());\n}}",
                            func.name, func.name, func.name
                        )),
                    },
                });
            }
        }

        findings
    }
}
