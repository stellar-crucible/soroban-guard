use soroban_guard_core::report::FindingLevel;
use soroban_guard_core::{AuditConfig, SorobanAuditor};

const VULNERABLE_CONTRACT: &str = r#"
use soroban_sdk::{contract, contractimpl, Address, Env, BytesN};

#[contract]
pub struct VulnerableVault;

#[contractimpl]
impl VulnerableVault {
    pub fn deposit(env: Env, caller: Address, amount: i128) {
        // Missing caller.require_auth()!
        // Storage write to temporary storage for balance
        env.storage().temporary().set(&caller, &amount);
    }

    pub fn calculate_fee(amount: i128, bps: i128) -> i128 {
        // Division precision loss
        amount / bps
    }

    pub fn upgrade_contract(env: Env, new_wasm: BytesN<32>) {
        // Unprotected upgrade
        env.deployer().update_current_contract_wasm(new_wasm);
    }

    pub fn mint_tokens(env: Env, to: Address, amount: i128) {
        // Unrestricted minting without caller auth or supply cap
        // Also missing extend_ttl
        env.storage().persistent().set(&to, &amount);
    }

    pub fn batch_insert(env: Env, count: u32) {
        // Iterative storage writes inside loop (SG-DATA-001)
        for i in 0..count {
            env.storage().persistent().set(&i, &i);
        }
    }

    pub fn forward_transfer(env: Env, client: TokenClient, to: Address, amount: i128) {
        // Missing sub-invocation auth propagation (SG-AUTH-002)
        client.transfer(&to, &amount);
    }
}
"#;

const SECURE_CONTRACT: &str = r#"
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct SecureVault;

#[contractimpl]
impl SecureVault {
    pub fn deposit(env: Env, caller: Address, amount: i128) {
        caller.require_auth();
        env.storage().persistent().set(&caller, &amount);
        env.storage().persistent().extend_ttl(&caller, 10_000, 50_000);
    }
}
"#;

#[test]
fn test_auditor_detects_vulnerabilities() {
    let auditor = SorobanAuditor::new(AuditConfig::default());
    let report = auditor
        .audit_source("vulnerable.rs", VULNERABLE_CONTRACT)
        .expect("audit should succeed");

    assert!(!report.is_empty());

    // Should detect missing auth (SG-AUTH-001)
    let has_auth_finding = report.findings.iter().any(|f| f.rule_id == "SG-AUTH-001");
    assert!(has_auth_finding, "Missing auth finding expected");

    // Should detect temporary storage (SG-STOR-001)
    let has_storage_finding = report.findings.iter().any(|f| f.rule_id == "SG-STOR-001");
    assert!(has_storage_finding, "Temporary storage finding expected");

    // Should detect division precision (SG-ARITH-001)
    let has_arith_finding = report.findings.iter().any(|f| f.rule_id == "SG-ARITH-001");
    assert!(has_arith_finding, "Arithmetic finding expected");

    // Should detect unprotected upgrade (SG-UPG-001)
    let has_upgrade_finding = report.findings.iter().any(|f| f.rule_id == "SG-UPG-001");
    assert!(has_upgrade_finding, "Unprotected upgrade finding expected");

    // Should detect missing TTL extension (SG-TTL-001)
    let has_ttl_finding = report.findings.iter().any(|f| f.rule_id == "SG-TTL-001");
    assert!(has_ttl_finding, "Missing TTL finding expected");

    // Should detect unbounded mint (SG-MINT-001)
    let has_mint_finding = report.findings.iter().any(|f| f.rule_id == "SG-MINT-001");
    assert!(has_mint_finding, "Unbounded mint finding expected");

    // Should detect unbounded collection growth in loop (SG-DATA-001)
    let has_data_finding = report.findings.iter().any(|f| f.rule_id == "SG-DATA-001");
    assert!(has_data_finding, "Unbounded data finding expected");

    // Should detect missing cross-contract auth propagation (SG-AUTH-002)
    let has_auth_prop = report.findings.iter().any(|f| f.rule_id == "SG-AUTH-002");
    assert!(has_auth_prop, "Auth propagation finding expected");

    // Should flag sensitive mutations without event emission (SG-EVENT-001)
    let has_event_finding = report.findings.iter().any(|f| f.rule_id == "SG-EVENT-001");
    assert!(has_event_finding, "Missing event emission finding expected");

    // Verify markdown rendering
    let md = report.render_markdown();
    assert!(md.contains("Security Audit Report"));
    assert!(md.contains("SG-AUTH-001"));

    // Verify SARIF v2.1.0 rendering
    let sarif = report.render_sarif();
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(sarif.contains("\"ruleId\": \"SG-AUTH-001\""));

    // Verify HTML rendering
    let html = report.render_html();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("Soroban Guard Security Report"));
    assert!(html.contains("SG-DATA-001"));
}

#[test]
fn test_auditor_passes_clean_contract() {
    let auditor = SorobanAuditor::new(AuditConfig {
        min_level: FindingLevel::High,
        enabled_rules: vec![
            "SG-AUTH-001".into(),
            "SG-STOR-001".into(),
            "SG-TTL-001".into(),
            "SG-MINT-001".into(),
            "SG-AUTH-002".into(),
            "SG-DATA-001".into(),
        ],
    });
    let report = auditor
        .audit_source("secure.rs", SECURE_CONTRACT)
        .expect("audit should succeed");

    assert!(report.is_empty(), "Secure contract should have 0 findings");
}

#[test]
fn test_audit_report_diff() {
    let auditor = SorobanAuditor::default();
    let vuln_report = auditor
        .audit_source("vuln.rs", VULNERABLE_CONTRACT)
        .expect("audit should succeed");
    let clean_report = auditor
        .audit_source("secure.rs", SECURE_CONTRACT)
        .expect("audit should succeed");

    // Comparing vuln against clean baseline should detect new findings
    let diff = vuln_report.diff_against(&clean_report);
    assert!(!diff.is_empty());
    assert_eq!(diff.len(), vuln_report.len());

    // Comparing vuln against itself should detect 0 new findings
    let self_diff = vuln_report.diff_against(&vuln_report);
    assert!(self_diff.is_empty());
}

#[test]
fn test_rule_unprotected_upgrade_critical_severity() {
    let contract = r#"
    use soroban_sdk::{contract, contractimpl, BytesN, Env};
    #[contract]
    pub struct Upgradable;
    #[contractimpl]
    impl Upgradable {
        pub fn upgrade(env: Env, new_wasm: BytesN<32>) {
            env.deployer().update_current_contract_wasm(new_wasm);
        }
    }
    "#;

    let auditor = SorobanAuditor::new(AuditConfig::default());
    let report = auditor.audit_source("upgradable.rs", contract).unwrap();
    let upgrade_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SG-UPG-001")
        .collect();
    assert_eq!(upgrade_findings.len(), 1);
    assert_eq!(upgrade_findings[0].level, FindingLevel::Critical);
}

#[test]
fn test_rule_unbounded_mint_and_supply_hazard() {
    let contract = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};
    #[contract]
    pub struct Token;
    #[contractimpl]
    impl Token {
        pub fn mint(env: Env, to: Address, amount: i128) {
            env.storage().persistent().set(&to, &amount);
        }
    }
    "#;

    let auditor = SorobanAuditor::new(AuditConfig::default());
    let report = auditor.audit_source("token.rs", contract).unwrap();
    let mint_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SG-MINT-001")
        .collect();
    assert_eq!(mint_findings.len(), 1);
    assert_eq!(mint_findings[0].level, FindingLevel::Critical);
}

#[test]
fn test_severity_filtering_threshold() {
    let auditor_critical_only = SorobanAuditor::new(AuditConfig {
        min_level: FindingLevel::Critical,
        enabled_rules: Vec::new(),
    });

    let report = auditor_critical_only
        .audit_source("vulnerable.rs", VULNERABLE_CONTRACT)
        .unwrap();

    // In VULNERABLE_CONTRACT, only Critical level findings should remain
    assert!(!report.is_empty());
    for finding in &report.findings {
        assert_eq!(finding.level, FindingLevel::Critical);
    }
}

const SILENT_SENSITIVE_CONTRACT: &str = r#"
use soroban_sdk::{contract, contractimpl, Address, BytesN, Env};

#[contract]
pub struct Treasury;

#[contractimpl]
impl Treasury {
    pub fn set_admin(env: Env, admin: Address, new_admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&ADMIN, &new_admin);
    }

    pub fn upgrade(env: Env, admin: Address, hash: BytesN<32>) {
        admin.require_auth();
        env.deployer().update_current_contract_wasm(hash);
    }

    pub fn withdraw(env: Env, to: Address, amount: i128, token_client: TokenClient) {
        to.require_auth();
        token_client.transfer(&env.current_contract_address(), &to, &amount);
    }

    pub fn burn_from(env: Env, from: Address, amount: i128) {
        from.require_auth();
        env.storage().persistent().set(&from, &amount);
    }

    // Not a sensitive entry point: no finding expected
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        env.storage().persistent().set(&from, &amount);
    }

    // Sensitive name, but reads state only: no finding expected
    pub fn transfer_limit(env: Env) -> i128 {
        env.storage().instance().get(&LIMIT).unwrap_or(0)
    }
}

impl Treasury {
    // Not a contract entry point: no finding expected
    fn mint_internal(env: &Env, to: &Address, amount: i128) {
        env.storage().persistent().set(to, &amount);
    }
}
"#;

const EMITTING_CONTRACT: &str = r#"
use soroban_sdk::{contract, contractevent, contractimpl, symbol_short, Address, Env};

#[contractevent]
pub struct Minted {
    to: Address,
    amount: i128,
}

#[contract]
pub struct Treasury;

#[contractimpl]
impl Treasury {
    pub fn set_admin(env: Env, admin: Address, new_admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&ADMIN, &new_admin);
        env.events().publish((symbol_short!("set_admin"), admin), new_admin);
    }

    pub fn mint(env: Env, admin: Address, to: Address, amount: i128) {
        admin.require_auth();
        env.storage().persistent().set(&to, &amount);
        Minted { to, amount }.publish(&env);
    }
}
"#;

fn event_findings(source: &str) -> Vec<soroban_guard_core::Finding> {
    let auditor = SorobanAuditor::new(AuditConfig {
        min_level: FindingLevel::Info,
        enabled_rules: vec!["SG-EVENT-001".into()],
    });
    auditor
        .audit_source("treasury.rs", source)
        .expect("audit should succeed")
        .findings
}

#[test]
fn test_missing_event_emission_detected_on_sensitive_mutations() {
    let findings = event_findings(SILENT_SENSITIVE_CONTRACT);

    let mut targets: Vec<&str> = findings.iter().map(|f| f.target.as_str()).collect();
    targets.sort_unstable();
    assert_eq!(
        targets,
        vec!["burn_from", "set_admin", "upgrade", "withdraw"]
    );

    for f in &findings {
        assert_eq!(f.rule_id, "SG-EVENT-001");
        assert_eq!(f.level, FindingLevel::Info);
        let invariant = f.remediation.testkit_invariant.as_deref().unwrap();
        assert!(invariant.contains("soroban_testkit_assert::EventMatcher"));
        assert!(invariant.contains(&format!("with_topic(\"{}\")", f.target)));
    }
}

#[test]
fn test_missing_event_emission_passes_when_events_are_published() {
    let findings = event_findings(EMITTING_CONTRACT);
    assert!(
        findings.is_empty(),
        "events().publish(..) and #[contractevent] .publish(&env) should satisfy SG-EVENT-001"
    );
}
