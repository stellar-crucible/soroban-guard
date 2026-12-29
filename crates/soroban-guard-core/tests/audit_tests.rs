use soroban_guard_core::report::FindingLevel;
use soroban_guard_core::{AuditConfig, AuditReport, ProjectConfig, SorobanAuditor};

const VULNERABLE_CONTRACT: &str = r#"
use soroban_sdk::{contract, contractimpl, Address, Env, BytesN};

#[contract]
pub struct VulnerableVault;

#[contractimpl]
impl VulnerableVault {
    pub fn initialize(env: Env, admin: Address) {
        // Re-initializable without `has(...)` guard (SG-INIT-001)
        env.storage().instance().set(&"ADMIN", &admin);
    }

    pub fn deposit(env: Env, caller: Address, amount: i128) {
        // Missing caller.require_auth() (SG-AUTH-001 & SG-TAINT-001)
        // Storage write to temporary storage for balance (SG-STOR-001)
        env.storage().temporary().set(&caller, &amount);
    }

    pub fn calculate_fee(amount: i128, bps: i128, rate: i128) -> i128 {
        // Unscaled division (SG-ARITH-001) & division before multiplication (SG-ARITH-002)
        let base = amount / bps;
        base * rate
    }

    pub fn read_admin(env: Env) -> Address {
        // Unchecked unwrap in contractimpl (SG-PANIC-001)
        env.storage().instance().get(&"ADMIN").unwrap()
    }

    pub fn upgrade_contract(env: Env, new_wasm: BytesN<32>) {
        // Unprotected upgrade (SG-UPG-001)
        env.deployer().update_current_contract_wasm(new_wasm);
    }

    pub fn mint_tokens(env: Env, to: Address, amount: i128) {
        // Unrestricted minting without caller auth or supply cap (SG-MINT-001)
        // Also missing extend_ttl (SG-TTL-001)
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
        assert!(amount > 0);
        env.storage().persistent().set(&caller, &amount);
        env.storage().persistent().extend_ttl(&caller, 10_000, 50_000);
    }
}
"#;

#[test]
fn test_auditor_detects_all_core_and_new_vulnerabilities() {
    let auditor = SorobanAuditor::new(AuditConfig::default());
    let report = auditor
        .audit_source("vulnerable.rs", VULNERABLE_CONTRACT)
        .expect("audit should succeed");

    assert!(!report.is_empty());

    for expected_rule in [
        "SG-AUTH-001",
        "SG-STOR-001",
        "SG-ARITH-001",
        "SG-ARITH-002",
        "SG-UPG-001",
        "SG-TTL-001",
        "SG-MINT-001",
        "SG-AUTH-002",
        "SG-DATA-001",
        "SG-EVENT-001",
        "SG-INIT-001",
        "SG-PANIC-001",
        "SG-TAINT-001",
    ] {
        assert!(
            report.findings.iter().any(|f| f.rule_id == expected_rule),
            "expected finding for {expected_rule}, got: {:?}",
            report
                .findings
                .iter()
                .map(|f| (&f.rule_id, &f.target))
                .collect::<Vec<_>>()
        );
    }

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

    // Verify HTML rendering and escaping
    let html = report.render_html();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("Soroban Guard Security Report"));
    assert!(html.contains("SG-DATA-001"));

    // Verify structured JSON rendering
    let json_out = report.render_json();
    let parsed: serde_json::Value = serde_json::from_str(&json_out).expect("valid JSON");
    assert_eq!(parsed["tool"], "soroban-guard");
    assert_eq!(parsed["summary"]["files_audited"], 1);
    assert!(parsed["summary"]["critical"].as_u64().unwrap() >= 3);

    // Verify GitHub Actions annotation rendering
    let gh = report.render_github_annotations();
    assert!(gh.contains("::error file=vulnerable.rs"));
    assert!(gh.contains("[SG-AUTH-001]"));
    assert!(gh.contains("::warning file=vulnerable.rs"));
}

#[test]
fn test_auditor_passes_clean_contract() {
    let auditor = SorobanAuditor::new(AuditConfig::default());
    let report = auditor
        .audit_source("secure.rs", SECURE_CONTRACT)
        .expect("audit should succeed");

    assert!(
        report.is_empty(),
        "Secure contract should have 0 findings, got: {:?}",
        report.findings
    );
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

    let diff = vuln_report.diff_against(&clean_report);
    assert!(!diff.is_empty());
    assert_eq!(diff.len(), vuln_report.len());

    let self_diff = vuln_report.diff_against(&vuln_report);
    assert!(self_diff.is_empty());
}

#[test]
fn test_interprocedural_helper_resolves_auth_and_ttl() {
    let contract = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};

    #[contract]
    pub struct HelperVault;

    #[contractimpl]
    impl HelperVault {
        pub fn deposit(env: Env, caller: Address, amount: i128) {
            Self::require_caller(&caller);
            Self::save_balance(&env, &caller, amount);
        }
    }

    impl HelperVault {
        fn require_caller(caller: &Address) {
            caller.require_auth();
        }

        fn save_balance(env: &Env, user: &Address, amount: i128) {
            assert!(amount > 0);
            env.storage().persistent().set(user, &amount);
            env.storage().persistent().extend_ttl(user, 10_000, 50_000);
        }
    }
    "#;

    let auditor = SorobanAuditor::default();
    let report = auditor.audit_source("helper_vault.rs", contract).unwrap();
    assert!(
        report.is_empty(),
        "Auth and TTL performed in local helpers should satisfy rules cleanly; got: {:?}",
        report.findings
    );
}

#[test]
fn test_interprocedural_helper_catches_hidden_unauthenticated_upgrade() {
    let contract = r#"
    use soroban_sdk::{contract, contractimpl, BytesN, Env};

    #[contract]
    pub struct ProxyContract;

    #[contractimpl]
    impl ProxyContract {
        pub fn migrate(env: Env, wasm: BytesN<32>) {
            Self::apply_wasm(&env, wasm);
        }
    }

    impl ProxyContract {
        fn apply_wasm(env: &Env, wasm: BytesN<32>) {
            env.deployer().update_current_contract_wasm(wasm);
        }
    }
    "#;

    let auditor = SorobanAuditor::default();
    let report = auditor.audit_source("proxy.rs", contract).unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "SG-UPG-001" && f.target == "migrate"),
        "Unauthenticated upgrade inside helper must be reported on public entrypoint"
    );
}

#[test]
fn test_cfg_test_module_is_ignored() {
    let contract = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};

    #[contract]
    pub struct CleanContract;

    #[contractimpl]
    impl CleanContract {
        pub fn ping(_env: Env) -> u32 {
            42
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn test_math_and_unwrap() {
            let x = Some(100i128).unwrap();
            let _y = (x / 3) * 5;
        }
    }
    "#;

    let auditor = SorobanAuditor::default();
    let report = auditor.audit_source("clean.rs", contract).unwrap();
    assert!(
        report.is_empty(),
        "Test code inside #[cfg(test)] must never generate findings, got: {:?}",
        report.findings
    );
}

#[test]
fn test_rule_init_guarded_vs_unguarded() {
    let guarded = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};

    #[contract]
    pub struct GuardedInit;

    #[contractimpl]
    impl GuardedInit {
        pub fn initialize(env: Env, admin: Address) -> Result<(), u32> {
            if env.storage().instance().has(&"ADMIN") {
                return Err(1);
            }
            env.storage().instance().set(&"ADMIN", &admin);
            env.storage().instance().extend_ttl(10_000, 50_000);
            Ok(())
        }
    }
    "#;

    let auditor = SorobanAuditor::default();
    let guarded_report = auditor.audit_source("guarded.rs", guarded).unwrap();
    assert!(
        guarded_report.is_empty(),
        "Guarded one-time initialize should pass cleanly, got: {:?}",
        guarded_report.findings
    );

    let unguarded = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};

    #[contract]
    pub struct UnguardedInit;

    #[contractimpl]
    impl UnguardedInit {
        pub fn initialize(env: Env, admin: Address) {
            env.storage().instance().set(&"ADMIN", &admin);
            env.storage().instance().extend_ttl(10_000, 50_000);
        }
    }
    "#;

    let unguarded_report = auditor.audit_source("unguarded.rs", unguarded).unwrap();
    assert!(
        unguarded_report
            .findings
            .iter()
            .any(|f| f.rule_id == "SG-INIT-001" && f.level == FindingLevel::Critical),
        "Unguarded initialize must trigger SG-INIT-001 Critical"
    );
}

#[test]
fn test_rule_arith_precision_distinguishes_mul_before_div_vs_div_before_mul() {
    let safe_math = r#"
    use soroban_sdk::{contract, contractimpl, Env};

    #[contract]
    pub struct FeeCalc;

    #[contractimpl]
    impl FeeCalc {
        pub fn safe_fee(_env: Env, amount: i128, fee_bps: i128) -> Option<i128> {
            let a = (amount * fee_bps) / 10_000;
            let b = amount.checked_mul(fee_bps)?.checked_div(10_000)?;
            Some(a + b)
        }
    }
    "#;

    let auditor = SorobanAuditor::default();
    let safe_report = auditor.audit_source("safe_math.rs", safe_math).unwrap();
    assert!(
        !safe_report
            .findings
            .iter()
            .any(|f| f.rule_id == "SG-ARITH-001" || f.rule_id == "SG-ARITH-002"),
        "Multiply-before-divide formulas must not produce arithmetic false positives: {:?}",
        safe_report.findings
    );

    let risky_math = r#"
    use soroban_sdk::{contract, contractimpl, Env};

    #[contract]
    pub struct BadFeeCalc;

    #[contractimpl]
    impl BadFeeCalc {
        pub fn bad_checked(_env: Env, amount: i128, denom: i128, rate: i128) -> Option<i128> {
            amount.checked_div(denom)?.checked_mul(rate)
        }

        pub fn bad_parens(_env: Env, amount: i128, denom: i128, rate: i128) -> i128 {
            (amount / denom) * rate
        }
    }
    "#;

    let risky_report = auditor.audit_source("risky_math.rs", risky_math).unwrap();
    let arith2: Vec<_> = risky_report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SG-ARITH-002")
        .collect();
    assert_eq!(
        arith2.len(),
        2,
        "Both div-before-mul functions must trigger SG-ARITH-002"
    );
}

#[test]
fn test_rule_taint_tracks_alias_chain() {
    let contract = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};

    #[contract]
    pub struct TaintedVault;

    #[contractimpl]
    impl TaintedVault {
        pub fn steal_slot(env: Env, victim: Address, amount: i128) {
            let target_key = victim.clone();
            env.storage().persistent().set(&target_key, &amount);
            env.storage().persistent().extend_ttl(&target_key, 1000, 5000);
        }
    }
    "#;

    let auditor = SorobanAuditor::default();
    let report = auditor.audit_source("tainted.rs", contract).unwrap();
    let taint = report
        .findings
        .iter()
        .find(|f| f.rule_id == "SG-TAINT-001")
        .expect("SG-TAINT-001 finding expected");
    assert!(
        taint.description.contains("victim -> target_key"),
        "expected alias chain in description, got: {}",
        taint.description
    );
}

#[test]
fn test_rule_mint_supply_cap_check() {
    let auth_no_cap = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};

    #[contract]
    pub struct UncappedToken;

    #[contractimpl]
    impl UncappedToken {
        pub fn mint(env: Env, admin: Address, to: Address, amount: i128) {
            admin.require_auth();
            env.storage().persistent().set(&to, &amount);
            env.storage().persistent().extend_ttl(&to, 1000, 5000);
        }
    }
    "#;

    let auditor = SorobanAuditor::default();
    let r1 = auditor.audit_source("uncapped.rs", auth_no_cap).unwrap();
    assert!(
        r1.findings
            .iter()
            .any(|f| f.rule_id == "SG-MINT-001" && f.level == FindingLevel::High),
        "Authenticated mint lacking supply cap should trigger SG-MINT-001 High"
    );

    let auth_with_cap = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};

    const MAX_SUPPLY: i128 = 1_000_000_000;

    #[contract]
    pub struct CappedToken;

    #[contractimpl]
    impl CappedToken {
        pub fn mint(env: Env, admin: Address, to: Address, amount: i128) -> Result<(), u32> {
            admin.require_auth();
            let total_supply: i128 = env.storage().instance().get(&"SUP").unwrap_or(0);
            let next_supply = total_supply.checked_add(amount).ok_or(1u32)?;
            if next_supply > MAX_SUPPLY {
                return Err(2u32);
            }
            env.storage().persistent().set(&to, &amount);
            env.storage().persistent().extend_ttl(&to, 1000, 5000);
            Ok(())
        }
    }
    "#;

    let r2 = auditor.audit_source("capped.rs", auth_with_cap).unwrap();
    assert!(
        !r2.findings.iter().any(|f| f.rule_id == "SG-MINT-001"),
        "Capped mint with auth must not trigger SG-MINT-001, got: {:?}",
        r2.findings
    );
}

#[test]
fn test_inline_suppression_directives() {
    let contract = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};

    #[contract]
    pub struct SuppressedContract;

    #[contractimpl]
    impl SuppressedContract {
        // soroban-guard: ignore[SG-AUTH-001, SG-TAINT-001]
        pub fn admin_bootstrap(env: Env, caller: Address, amount: i128) {
            env.storage().persistent().set(&caller, &amount);
            env.storage().persistent().extend_ttl(&caller, 1000, 5000);
        }

        pub fn helper_read(env: Env) -> i128 {
            // soroban-guard: ignore[SG-PANIC-001]
            env.storage().instance().get(&"K").unwrap()
        }
    }
    "#;

    let auditor = SorobanAuditor::default();
    let report = auditor.audit_source("suppressed.rs", contract).unwrap();
    assert!(
        report.is_empty(),
        "Suppressed findings must be omitted, got: {:?}",
        report.findings
    );
    assert_eq!(report.suppressed_count, 3);
}

#[test]
fn test_project_config_toml_parsing() {
    let toml_cfg = r#"
        # Project security rules
        [audit]
        min_level = "high"
        enabled_rules = []
        disabled_rules = ["SG-ARITH-001", "SG-PANIC-001"]
        exclude_paths = ["target", "tests", "fixtures"]
        deny_warnings = false
    "#;

    let parsed = ProjectConfig::from_toml(toml_cfg).expect("valid config");
    assert_eq!(parsed.min_level, FindingLevel::High);
    assert_eq!(parsed.disabled_rules.len(), 2);
    assert_eq!(parsed.exclude_paths.len(), 3);
    assert!(!parsed.deny_warnings);

    let auditor = SorobanAuditor::new(parsed.to_audit_config());
    let report = auditor
        .audit_source("vuln.rs", VULNERABLE_CONTRACT)
        .unwrap();
    assert!(!report
        .findings
        .iter()
        .any(|f| f.rule_id == "SG-ARITH-001" || f.rule_id == "SG-PANIC-001"));
    assert!(report
        .findings
        .iter()
        .all(|f| f.level >= FindingLevel::High));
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
fn test_severity_filtering_threshold() {
    let auditor_critical_only = SorobanAuditor::new(AuditConfig {
        min_level: FindingLevel::Critical,
        ..AuditConfig::default()
    });

    let report = auditor_critical_only
        .audit_source("vulnerable.rs", VULNERABLE_CONTRACT)
        .unwrap();

    assert!(!report.is_empty());
    for finding in &report.findings {
        assert_eq!(finding.level, FindingLevel::Critical);
    }

    // Ensure multi-report JSON and GitHub annotation helpers work on slices
    let json = AuditReport::render_json_multi(std::slice::from_ref(&report));
    assert!(json.contains("\"critical\""));
    let annotations = AuditReport::render_github_annotations_multi(std::slice::from_ref(&report));
    assert!(annotations.contains("::error"));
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
        ..AuditConfig::default()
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

#[test]
fn test_rule_token_negative_amount_guard() {
    let bad = r#"
    use soroban_sdk::{contract, contractimpl, Address, Env};
    #[contract]
    pub struct NaiveToken;
    #[contractimpl]
    impl NaiveToken {
        pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
            from.require_auth();
            env.storage().persistent().set(&to, &amount);
            env.storage().persistent().extend_ttl(&to, 1000, 5000);
        }
    }
    "#;
    let auditor = SorobanAuditor::default();
    let r = auditor.audit_source("naive_token.rs", bad).unwrap();
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule_id == "SG-TOKEN-001" && f.level == FindingLevel::Critical),
        "Transfer missing amount >= 0 check must trigger SG-TOKEN-001 Critical"
    );
}

#[test]
fn test_rule_predictable_ledger_randomness() {
    let lottery = r#"
    use soroban_sdk::{contract, contractimpl, Env};
    #[contract]
    pub struct Lottery;
    #[contractimpl]
    impl Lottery {
        pub fn draw_winner(env: Env, participants: u64) -> u64 {
            let ts = env.ledger().timestamp();
            ts % participants
        }

        pub fn draw_seeded(env: Env) -> u64 {
            let seq = env.ledger().sequence();
            env.prng().seed(seq);
            env.prng().gen_range(0..100)
        }
    }
    "#;
    let auditor = SorobanAuditor::default();
    let r = auditor.audit_source("lottery.rs", lottery).unwrap();
    let rand_findings: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule_id == "SG-RAND-001")
        .collect();
    assert_eq!(
        rand_findings.len(),
        2,
        "Both timestamp modulo and sequence PRNG seed must trigger SG-RAND-001"
    );
}

#[test]
fn test_multi_file_cross_module_call_graph_analysis() {
    let multi_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples/multi_file_escrow");

    let auditor = SorobanAuditor::default();
    let reports = auditor.audit_path(&multi_dir).unwrap();
    let total_findings: usize = reports.iter().map(|r| r.len()).sum();
    assert_eq!(
        total_findings,
        0,
        "Multi-file escrow using cross-module auth, TTL, init-guard, and non-negative helpers should pass with 0 findings; got: {:?}",
        reports
    );
}

#[test]
fn test_sarif_contains_driver_rule_descriptors_and_help_uris() {
    let auditor = SorobanAuditor::default();
    let report = auditor
        .audit_source("vulnerable.rs", VULNERABLE_CONTRACT)
        .unwrap();
    let sarif: serde_json::Value =
        serde_json::from_str(&report.render_sarif()).expect("valid SARIF JSON");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("SARIF driver.rules must be present");
    assert!(
        rules.len() >= 16,
        "Expected >= 16 rule descriptors in SARIF driver.rules, got {}",
        rules.len()
    );
    assert!(rules.iter().any(|r| {
        r["id"] == "SG-TOKEN-001"
            && r["helpUri"]
                .as_str()
                .is_some_and(|u| u.ends_with("/rules/token.html"))
    }));
}
