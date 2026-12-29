use crate::visitor::{
    AuthCheck, ContractFunction, EventEmission, ExternalCall, PanicCall, StorageAccess,
    TtlExtension,
};
use std::collections::{HashMap, HashSet};

/// Intra-file call graph linking `#[contractimpl]` entrypoints to local helper functions.
#[derive(Debug, Default, Clone)]
pub struct CallGraph {
    /// Adjacency list from caller function name to directly invoked local callee names.
    edges: HashMap<String, Vec<String>>,
}

/// Inter-procedural effective summary of a function including all reachable local helpers.
#[derive(Debug, Clone, Default)]
pub struct EffectiveFunctionSummary {
    pub storage_writes: Vec<StorageAccess>,
    pub auth_checks: Vec<AuthCheck>,
    pub external_calls: Vec<ExternalCall>,
    pub ttl_extensions: Vec<TtlExtension>,
    pub panic_calls: Vec<PanicCall>,
    pub event_emissions: Vec<EventEmission>,
    pub predictable_randomness_lines: Vec<usize>,
    pub has_auth_propagation: bool,
    pub has_upgrade_call: bool,
    pub has_init_guard: bool,
    pub has_supply_cap_check: bool,
    pub has_nonnegative_amount_check: bool,
    pub reachable_helpers: Vec<String>,
}

impl CallGraph {
    /// Build a call graph across all functions parsed in a single contract file.
    pub fn build(functions: &[ContractFunction]) -> Self {
        let known: HashSet<&str> = functions.iter().map(|f| f.name.as_str()).collect();
        let mut edges: HashMap<String, Vec<String>> = HashMap::new();

        for func in functions {
            let local_callees: Vec<String> = func
                .called_helpers
                .iter()
                .filter(|callee| known.contains(callee.as_str()))
                .cloned()
                .collect();
            edges
                .entry(func.name.clone())
                .or_default()
                .extend(local_callees);
        }

        Self { edges }
    }

    /// Return the directly called local helpers of `fn_name`.
    pub fn direct_callees(&self, fn_name: &str) -> &[String] {
        self.edges.get(fn_name).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Resolve transitive effects for `root` by walking all reachable local helpers (cycle-safe).
    pub fn effective_summary(
        &self,
        root: &ContractFunction,
        functions: &[ContractFunction],
    ) -> EffectiveFunctionSummary {
        let by_name: HashMap<&str, &ContractFunction> =
            functions.iter().map(|f| (f.name.as_str(), f)).collect();

        let mut summary = EffectiveFunctionSummary::default();
        let mut visited: HashSet<String> = HashSet::new();
        let mut stack: Vec<&ContractFunction> = vec![root];
        visited.insert(root.name.clone());

        while let Some(current) = stack.pop() {
            if current.name != root.name {
                summary.reachable_helpers.push(current.name.clone());
            }
            summary
                .storage_writes
                .extend(current.storage_writes.iter().cloned());
            summary
                .auth_checks
                .extend(current.auth_checks.iter().cloned());
            summary
                .external_calls
                .extend(current.external_calls.iter().cloned());
            summary
                .ttl_extensions
                .extend(current.ttl_extensions.iter().cloned());
            summary
                .panic_calls
                .extend(current.panic_calls.iter().cloned());
            summary
                .event_emissions
                .extend(current.event_emissions.iter().cloned());
            summary
                .predictable_randomness_lines
                .extend(current.predictable_randomness_lines.iter().copied());
            summary.has_auth_propagation |= current.has_auth_propagation;
            summary.has_upgrade_call |= current.has_upgrade_call;
            summary.has_init_guard |= current.has_init_guard;
            summary.has_supply_cap_check |= current.has_supply_cap_check;
            summary.has_nonnegative_amount_check |= current.has_nonnegative_amount_check;

            for callee_name in self.direct_callees(&current.name) {
                if visited.insert(callee_name.clone()) {
                    if let Some(callee) = by_name.get(callee_name.as_str()) {
                        stack.push(callee);
                    }
                }
            }
        }

        summary
    }
}
