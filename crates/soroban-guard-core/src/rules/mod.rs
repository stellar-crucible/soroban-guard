use crate::report::Finding;
use crate::visitor::ContractVisitor;
use std::fmt;

pub mod arith_order;
pub mod arithmetic;
pub mod auth;
pub mod auth_prop;
pub mod events;
pub mod init;
pub mod mint;
pub mod panic;
pub mod randomness;
pub mod reentrancy;
pub mod storage;
pub mod taint;
pub mod token;
pub mod ttl;
pub mod unbounded_data;
pub mod upgrade;

/// Unique identifier for an audit rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct RuleId(pub String);

impl From<&str> for RuleId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Context passed to audit rules during an inspection pass.
pub struct RuleContext<'a> {
    pub visitor: &'a ContractVisitor,
    pub filename: &'a str,
}

/// Common trait implemented by all security linting rules.
pub trait AuditRule: Send + Sync {
    /// Identifier code (e.g. "SG-AUTH-001").
    fn id(&self) -> RuleId;
    /// Friendly human-readable rule name.
    fn name(&self) -> &str;
    /// Description of the security hazard detected by the rule.
    fn description(&self) -> &str;
    /// Execute the audit check across the parsed AST visitor.
    fn check(&self, visitor: &ContractVisitor) -> Vec<Finding>;
}

/// Resolve the published mdBook documentation URL for a built-in rule ID.
pub fn rule_help_uri(rule_id: &str) -> String {
    let page = match rule_id {
        "SG-AUTH-001" => "rules/auth.html",
        "SG-STOR-001" => "rules/storage.html",
        "SG-REENT-001" => "rules/reentrancy.html",
        "SG-ARITH-001" => "rules/arithmetic.html",
        "SG-ARITH-002" => "rules/arith_order.html",
        "SG-UPG-001" => "rules/upgrade.html",
        "SG-TTL-001" => "rules/ttl.html",
        "SG-MINT-001" => "rules/mint.html",
        "SG-AUTH-002" => "rules/auth_prop.html",
        "SG-DATA-001" => "rules/unbounded_data.html",
        "SG-EVENT-001" => "rules/events.html",
        "SG-INIT-001" => "rules/init.html",
        "SG-PANIC-001" => "rules/panic.html",
        "SG-TAINT-001" => "rules/taint.html",
        "SG-TOKEN-001" => "rules/token.html",
        "SG-RAND-001" => "rules/randomness.html",
        _ => "",
    };
    format!("https://stellar-crucible.github.io/soroban-guard/{page}")
}

/// Registry storing all active audit rules.
pub struct RuleRegistry {
    rules: Vec<Box<dyn AuditRule>>,
}

impl Default for RuleRegistry {
    fn default() -> Self {
        Self::default_rules()
    }
}

impl RuleRegistry {
    /// Initialize an empty rule registry.
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Register a new audit rule.
    pub fn register<R: AuditRule + 'static>(&mut self, rule: R) {
        self.rules.push(Box::new(rule));
    }

    /// Return all registered rules.
    pub fn rules(&self) -> &[Box<dyn AuditRule>] {
        &self.rules
    }

    /// Standard suite of security rules for Soroban smart contracts.
    pub fn default_rules() -> Self {
        let mut registry = Self::new();
        registry.register(auth::MissingAuthRule);
        registry.register(storage::TemporaryStorageHazardRule);
        registry.register(reentrancy::StateMutationAfterCallRule);
        registry.register(arithmetic::DivisionPrecisionRule);
        registry.register(arith_order::DivBeforeMulRule);
        registry.register(upgrade::UnprotectedUpgradeRule);
        registry.register(ttl::MissingTtlExtensionRule);
        registry.register(mint::UnboundedMintRule);
        registry.register(auth_prop::AuthPropagationRule);
        registry.register(unbounded_data::UnboundedDataGrowthRule);
        registry.register(events::MissingEventEmissionRule);
        registry.register(init::ReinitializationRule);
        registry.register(panic::UncheckedPanicRule);
        registry.register(taint::AddressTaintRule);
        registry.register(token::NegativeAmountGuardRule);
        registry.register(randomness::PredictableRandomnessRule);
        registry
    }
}
