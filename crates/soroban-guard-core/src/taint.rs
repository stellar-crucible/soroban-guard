use crate::visitor::{ContractFunction, ContractVisitor};
use std::collections::HashSet;

/// Classification of the sensitive sink reached by an untrusted `Address` parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintSinkKind {
    /// Tainted address flows into a storage mutation key or value without authentication.
    StorageWrite,
    /// Tainted address flows into a cross-contract token/client invocation without authentication.
    ExternalCall,
    /// Privileged contract upgrade executed in a function taking an unauthenticated address.
    ContractUpgrade,
}

impl TaintSinkKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::StorageWrite => "storage write",
            Self::ExternalCall => "cross-contract call",
            Self::ContractUpgrade => "contract WASM upgrade",
        }
    }
}

/// Discovered dataflow path from an untrusted `Address` parameter to a sensitive sink.
#[derive(Debug, Clone)]
pub struct TaintFlow {
    pub function_name: String,
    pub param_name: String,
    pub alias_chain: Vec<String>,
    pub sink_kind: TaintSinkKind,
    pub sink_line: usize,
}

/// AST dataflow analyzer tracking untrusted `Address` parameters into sensitive contract sinks.
pub struct TaintAnalyzer;

impl TaintAnalyzer {
    /// Analyze all public `#[contractimpl]` entrypoints in `visitor` for unauthenticated
    /// `Address` parameter flows.
    pub fn analyze(visitor: &ContractVisitor) -> Vec<TaintFlow> {
        let mut flows = Vec::new();
        for func in &visitor.functions {
            if !func.has_contractimpl || !func.is_public {
                continue;
            }
            flows.extend(Self::analyze_function(func, visitor));
        }
        flows
    }

    fn analyze_function(func: &ContractFunction, visitor: &ContractVisitor) -> Vec<TaintFlow> {
        let address_params: Vec<&str> = func
            .params
            .iter()
            .filter(|p| p.is_address)
            .map(|p| p.name.as_str())
            .collect();

        if address_params.is_empty() {
            return Vec::new();
        }

        let summary = visitor.effective_summary(func);

        // One-time guarded initializers (`if instance.has(...) { return Err(...); }`)
        // intentionally accept initial role addresses before any stored admin exists.
        let lower_name = func.name.to_lowercase();
        let is_guarded_init = summary.has_init_guard
            && (lower_name == "init"
                || lower_name == "initialize"
                || lower_name == "setup"
                || lower_name == "configure");
        if is_guarded_init {
            return Vec::new();
        }

        // Collect all identifiers that received explicit `require_auth` / `require_auth_for_args`.
        let authenticated_idents: HashSet<&str> = summary
            .auth_checks
            .iter()
            .map(|a| a.target_ident.as_str())
            .collect();

        // If at least one caller/admin address was cryptographically authenticated in the
        // entrypoint (or a helper it calls), other Address parameters such as recipient `to`
        // or `new_admin` are authorized by that signer rather than acting as unauthenticated actors.
        if !authenticated_idents.is_empty() {
            return Vec::new();
        }

        let mut flows = Vec::new();

        for param in address_params {
            // Propagate local alias bindings (`let alias = param.clone();`)
            let mut tainted_names: Vec<String> = vec![param.to_string()];
            let mut changed = true;
            while changed {
                changed = false;
                for (lhs, rhs) in &func.taint_bindings {
                    if tainted_names.contains(rhs) && !tainted_names.contains(lhs) {
                        tainted_names.push(lhs.clone());
                        changed = true;
                    }
                }
            }

            // Sink 1: Storage writes referencing the untrusted address (as key or value)
            if let Some(write) = summary
                .storage_writes
                .iter()
                .find(|w| contains_any_ident(&w.args_repr, &tainted_names))
            {
                flows.push(TaintFlow {
                    function_name: func.name.clone(),
                    param_name: param.to_string(),
                    alias_chain: tainted_names.clone(),
                    sink_kind: TaintSinkKind::StorageWrite,
                    sink_line: write.line,
                });
                continue;
            }

            // Sink 2: Cross-contract client invocations passing the untrusted address
            if let Some(ext) = summary
                .external_calls
                .iter()
                .find(|c| contains_any_ident(&c.args_repr, &tainted_names))
            {
                flows.push(TaintFlow {
                    function_name: func.name.clone(),
                    param_name: param.to_string(),
                    alias_chain: tainted_names.clone(),
                    sink_kind: TaintSinkKind::ExternalCall,
                    sink_line: ext.line,
                });
                continue;
            }

            // Sink 3: Contract upgrade reachable without authenticating the provided Address
            if summary.has_upgrade_call {
                flows.push(TaintFlow {
                    function_name: func.name.clone(),
                    param_name: param.to_string(),
                    alias_chain: tainted_names,
                    sink_kind: TaintSinkKind::ContractUpgrade,
                    sink_line: func.line,
                });
            }
        }

        flows
    }
}

fn contains_any_ident(haystack: &str, idents: &[String]) -> bool {
    let tokens: HashSet<&str> = haystack
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .collect();
    idents.iter().any(|id| tokens.contains(id.as_str()))
}
