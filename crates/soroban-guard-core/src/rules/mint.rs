use crate::report::{Finding, FindingLevel, Remediation};
use crate::rules::{AuditRule, RuleId};
use crate::visitor::ContractVisitor;

/// SG-MINT-001: Unbounded minting or unchecked total supply cap.
pub struct UnboundedMintRule;

impl AuditRule for UnboundedMintRule {
    fn id(&self) -> RuleId {
        RuleId::from("SG-MINT-001")
    }

    fn name(&self) -> &str {
        "Unbounded Minting Routine Lacking Supply Cap"
    }

    fn description(&self) -> &str {
        "Detects token minting or asset creation functions that execute without caller authorization or without verifying total supply cap limits."
    }

    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &visitor.functions {
            if !func.has_contractimpl || !func.is_public {
                continue;
            }

            let name_lower = func.name.to_lowercase();
            let is_mint_function = name_lower.contains("mint") || name_lower.contains("issue");
            if !is_mint_function {
                continue;
            }

            let summary = visitor.effective_summary(func);
            if summary.storage_writes.is_empty() {
                continue;
            }

            if summary.auth_checks.is_empty() {
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Unrestricted token mint in `{}`", func.name),
                    level: FindingLevel::Critical,
                    description: format!(
                        "Function `{}` mints new assets and modifies contract storage without enforcing caller authorization (`require_auth`). Anyone can mint unlimited tokens.",
                        func.name
                    ),
                    file: String::new(),
                    line: func.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Enforce strict minter authorization and assert that the minted amount does not breach the protocol supply cap.".to_string(),
                        code_patch: Some(
                            "pub fn mint(env: Env, admin: Address, to: Address, amount: i128) -> Result<(), Error> {\n    admin.require_auth();\n    let supply = get_total_supply(&env);\n    let next = supply.checked_add(amount).ok_or(Error::Overflow)?;\n    if next > MAX_SUPPLY { return Err(Error::CapExceeded); }\n    // ... mint logic\n    Ok(())\n}".to_string(),
                        ),
                        testkit_invariant: Some(
                            "let tracker = soroban_testkit_assert::TokenConservationTracker::new(&env, &token_id);\nassert!(tracker.verify().is_ok());".to_string(),
                        ),
                    },
                });
            } else if !summary.has_supply_cap_check {
                findings.push(Finding {
                    rule_id: self.id().to_string(),
                    title: format!("Mint routine `{}` lacks total supply cap check", func.name),
                    level: FindingLevel::High,
                    description: format!(
                        "Function `{}` authenticates the caller, but writes minted state without verifying a maximum total supply cap (e.g., `next_supply <= MAX_SUPPLY`). A compromised minter key can inflate supply indefinitely.",
                        func.name
                    ),
                    file: String::new(),
                    line: func.line,
                    target: func.name.clone(),
                    remediation: Remediation {
                        advice: "Track total supply in instance storage and reject mint calls that would exceed a protocol-defined `MAX_SUPPLY` ceiling.".to_string(),
                        code_patch: Some(
                            "let next_supply = total_supply.checked_add(amount).ok_or(Error::Overflow)?;\nif next_supply > MAX_SUPPLY {\n    return Err(Error::CapExceeded);\n}".to_string(),
                        ),
                        testkit_invariant: Some(
                            "let tracker = soroban_testkit_assert::TokenConservationTracker::new(&env, &token_id);\nassert!(tracker.verify().is_ok());".to_string(),
                        ),
                    },
                });
            }
        }

        findings
    }
}
