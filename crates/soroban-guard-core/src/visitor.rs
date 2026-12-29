use crate::callgraph::{CallGraph, EffectiveFunctionSummary};
use std::collections::{HashMap, HashSet};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Expr, ExprBinary, ExprCall, ExprForLoop, ExprIf, ExprLoop, ExprMatch,
    ExprMethodCall, ExprWhile, FnArg, ItemFn, ItemImpl, ItemMod, ItemStruct, Local, Pat,
    Visibility,
};

/// Parameter extracted from a contract function signature.
#[derive(Debug, Clone)]
pub struct FnParam {
    pub name: String,
    pub ty: String,
    pub is_address: bool,
}

/// A function defined within a Soroban contract implementation or module helper.
#[derive(Debug, Clone)]
pub struct ContractFunction {
    pub name: String,
    pub line: usize,
    pub end_line: usize,
    pub has_contractimpl: bool,
    pub is_public: bool,
    pub impl_type: Option<String>,
    pub params: Vec<FnParam>,
    pub storage_writes: Vec<StorageAccess>,
    pub storage_reads: Vec<StorageAccess>,
    pub auth_checks: Vec<AuthCheck>,
    pub external_calls: Vec<ExternalCall>,
    pub division_calls: Vec<ArithmeticOp>,
    pub ttl_extensions: Vec<TtlExtension>,
    pub writes_in_loop: Vec<StorageAccess>,
    pub panic_calls: Vec<PanicCall>,
    pub event_emissions: Vec<EventEmission>,
    pub predictable_randomness_lines: Vec<usize>,
    pub called_helpers: Vec<String>,
    pub taint_bindings: Vec<(String, String)>,
    pub compared_idents: Vec<String>,
    pub has_auth_propagation: bool,
    pub has_upgrade_call: bool,
    pub has_init_guard: bool,
    pub has_supply_cap_check: bool,
    pub has_nonnegative_amount_check: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageTier {
    Instance,
    Persistent,
    Temporary,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct StorageAccess {
    pub tier: StorageTier,
    pub method: String,
    pub line: usize,
    pub args_repr: String,
}

#[derive(Debug, Clone)]
pub struct AuthCheck {
    pub target_ident: String,
    pub line: usize,
    pub is_for_args: bool,
}

#[derive(Debug, Clone)]
pub struct ExternalCall {
    pub callee: String,
    pub method: String,
    pub line: usize,
    pub args_repr: String,
}

#[derive(Debug, Clone)]
pub struct ArithmeticOp {
    pub op: String,
    pub line: usize,
    /// True when integer division feeds directly into a subsequent multiplication.
    pub is_div_before_mul: bool,
    /// True when multiplication happens before division (e.g. `(a * b) / denom`).
    pub is_mul_before_div: bool,
    /// True when executed via a checked method (`checked_div`) rather than raw `/`.
    pub is_checked: bool,
}

#[derive(Debug, Clone)]
pub struct TtlExtension {
    pub tier: StorageTier,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct PanicCall {
    pub method: String,
    pub line: usize,
    pub receiver: String,
}

/// A contract event emission: `env.events().publish(topics, data)`, or
/// `event.publish(&env)` on a `#[contractevent]` type.
#[derive(Debug, Clone)]
pub struct EventEmission {
    pub line: usize,
}

/// Visitor that analyzes a Soroban contract syntax tree and builds an intra-file call graph.
#[derive(Default)]
pub struct ContractVisitor {
    pub functions: Vec<ContractFunction>,
    pub contract_structs: Vec<String>,
    pub call_graph: CallGraph,
    /// Optional sibling-file helper functions merged during multi-file workspace analysis.
    pub workspace_helpers: Vec<ContractFunction>,
}

impl ContractVisitor {
    /// Parse and analyze a syntax tree, resolving intra-file helper call graphs.
    pub fn analyze(file: &syn::File) -> Self {
        let mut visitor = Self::default();
        visitor.visit_file(file);
        visitor.call_graph = CallGraph::build(&visitor.functions);
        visitor
    }

    /// Attach sibling-module helper functions from a multi-file workspace and rebuild
    /// the unified cross-module [`CallGraph`].
    pub fn attach_workspace_helpers(&mut self, helpers: Vec<ContractFunction>) {
        self.workspace_helpers = helpers;
        let all: Vec<ContractFunction> = self
            .functions
            .iter()
            .chain(self.workspace_helpers.iter())
            .cloned()
            .collect();
        self.call_graph = CallGraph::build(&all);
    }

    /// Resolve the inter-procedural effective summary for a function across both local
    /// and cross-module workspace helpers.
    pub fn effective_summary(&self, func: &ContractFunction) -> EffectiveFunctionSummary {
        if self.workspace_helpers.is_empty() {
            self.call_graph.effective_summary(func, &self.functions)
        } else {
            let all: Vec<ContractFunction> = self
                .functions
                .iter()
                .chain(self.workspace_helpers.iter())
                .cloned()
                .collect();
            self.call_graph.effective_summary(func, &all)
        }
    }
}

fn has_cfg_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("test") {
            return true;
        }
        if attr.path().is_ident("cfg") {
            let tokens = quote::quote!(#attr).to_string();
            return tokens.contains("test");
        }
        false
    })
}

fn extract_params(inputs: &syn::punctuated::Punctuated<FnArg, syn::token::Comma>) -> Vec<FnParam> {
    let mut params = Vec::new();
    for arg in inputs {
        if let FnArg::Typed(pat_type) = arg {
            let name = match pat_type.pat.as_ref() {
                Pat::Ident(ident) => ident.ident.to_string(),
                other => quote::quote!(#other).to_string(),
            };
            let ty_node = &pat_type.ty;
            let ty = quote::quote!(#ty_node).to_string();
            let normalized_ty = ty.replace(' ', "");
            let is_address = normalized_ty == "Address"
                || normalized_ty == "&Address"
                || normalized_ty.ends_with("::Address")
                || normalized_ty == "Option<Address>";
            params.push(FnParam {
                name,
                ty,
                is_address,
            });
        }
    }
    params
}

fn extract_root_ident(expr: &Expr) -> String {
    match expr {
        Expr::Path(path) => path
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default(),
        Expr::Reference(r) => extract_root_ident(&r.expr),
        Expr::Paren(p) => extract_root_ident(&p.expr),
        Expr::Group(g) => extract_root_ident(&g.expr),
        Expr::Field(f) => quote::quote!(#f).to_string().replace(' ', ""),
        Expr::MethodCall(mc) if mc.method == "clone" => extract_root_ident(&mc.receiver),
        other => quote::quote!(#other).to_string(),
    }
}

fn expr_contains_div(expr: &Expr) -> bool {
    match expr {
        Expr::Binary(b) => {
            matches!(b.op, BinOp::Div(_))
                || expr_contains_div(&b.left)
                || expr_contains_div(&b.right)
        }
        Expr::Paren(p) => expr_contains_div(&p.expr),
        Expr::Group(g) => expr_contains_div(&g.expr),
        Expr::Try(t) => expr_contains_div(&t.expr),
        Expr::Cast(c) => expr_contains_div(&c.expr),
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            m == "checked_div" || m == "saturating_div" || expr_contains_div(&mc.receiver)
        }
        _ => false,
    }
}

fn expr_contains_mul(expr: &Expr) -> bool {
    match expr {
        Expr::Binary(b) => {
            matches!(b.op, BinOp::Mul(_))
                || expr_contains_mul(&b.left)
                || expr_contains_mul(&b.right)
        }
        Expr::Paren(p) => expr_contains_mul(&p.expr),
        Expr::Group(g) => expr_contains_mul(&g.expr),
        Expr::Try(t) => expr_contains_mul(&t.expr),
        Expr::Cast(c) => expr_contains_mul(&c.expr),
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            m == "checked_mul"
                || m == "saturating_mul"
                || m == "wrapping_mul"
                || expr_contains_mul(&mc.receiver)
        }
        _ => false,
    }
}

fn expr_contains_storage_existence_read(expr: &Expr) -> bool {
    let text = quote::quote!(#expr).to_string().replace(' ', "");
    text.contains(".has(") || (text.contains(".get(") && text.contains(".is_some()"))
}

fn detect_storage_tier(expr_str: &str) -> StorageTier {
    if expr_str.contains("temporary") {
        StorageTier::Temporary
    } else if expr_str.contains("persistent") {
        StorageTier::Persistent
    } else if expr_str.contains("instance") {
        StorageTier::Instance
    } else {
        StorageTier::Unknown
    }
}

fn is_external_receiver(receiver: &Expr, receiver_str: &str, method_name: &str) -> bool {
    if method_name == "invoke_contract" || method_name == "try_invoke_contract" {
        return true;
    }
    if receiver_str.contains("client") || receiver_str.contains("Client") {
        return true;
    }
    if let Expr::Call(call) = receiver {
        let callee_str = quote::quote!(#call).to_string();
        if (callee_str.contains("token") || callee_str.contains("Token"))
            && matches!(
                method_name,
                "transfer" | "transfer_from" | "mint" | "burn" | "burn_from" | "approve"
            )
        {
            return true;
        }
    }
    false
}

impl<'ast> Visit<'ast> for ContractVisitor {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        let has_contract_attr = node.attrs.iter().any(|a| a.path().is_ident("contract"));
        if has_contract_attr {
            self.contract_structs.push(node.ident.to_string());
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        let mut fn_analyzer = FunctionAnalyzer::new(
            node.sig.ident.to_string(),
            node.sig.ident.span().start().line,
            node.block.brace_token.span.close().end().line,
            false,
            matches!(node.vis, Visibility::Public(_)),
            None,
            extract_params(&node.sig.inputs),
        );
        fn_analyzer.visit_item_fn(node);
        self.functions.push(fn_analyzer.into_function());
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        let has_contractimpl = node.attrs.iter().any(|a| a.path().is_ident("contractimpl"));
        let self_ty = &node.self_ty;
        let impl_type = Some(quote::quote!(#self_ty).to_string().replace(' ', ""));

        for item in &node.items {
            if let syn::ImplItem::Fn(method) = item {
                if has_cfg_test_attr(&method.attrs) {
                    continue;
                }
                let is_public =
                    node.trait_.is_some() || matches!(method.vis, Visibility::Public(_));

                let mut fn_analyzer = FunctionAnalyzer::new(
                    method.sig.ident.to_string(),
                    method.sig.ident.span().start().line,
                    method.block.brace_token.span.close().end().line,
                    has_contractimpl,
                    is_public,
                    impl_type.clone(),
                    extract_params(&method.sig.inputs),
                );
                fn_analyzer.visit_impl_item_fn(method);
                self.functions.push(fn_analyzer.into_function());
            }
        }
    }
}

struct FunctionAnalyzer {
    name: String,
    line: usize,
    end_line: usize,
    has_contractimpl: bool,
    is_public: bool,
    impl_type: Option<String>,
    params: Vec<FnParam>,
    storage_writes: Vec<StorageAccess>,
    storage_reads: Vec<StorageAccess>,
    auth_checks: Vec<AuthCheck>,
    external_calls: Vec<ExternalCall>,
    division_calls: Vec<ArithmeticOp>,
    ttl_extensions: Vec<TtlExtension>,
    writes_in_loop: Vec<StorageAccess>,
    panic_calls: Vec<PanicCall>,
    event_emissions: Vec<EventEmission>,
    predictable_randomness_lines: Vec<usize>,
    called_helpers: Vec<String>,
    taint_bindings: Vec<(String, String)>,
    compared_idents: Vec<String>,
    storage_handle_tiers: HashMap<String, StorageTier>,
    div_result_vars: HashSet<String>,
    ledger_time_vars: HashSet<String>,
    in_loop_depth: usize,
    has_auth_propagation: bool,
    has_upgrade_call: bool,
    has_init_guard: bool,
    has_supply_cap_check: bool,
    has_nonnegative_amount_check: bool,
}

impl FunctionAnalyzer {
    fn new(
        name: String,
        line: usize,
        end_line: usize,
        has_contractimpl: bool,
        is_public: bool,
        impl_type: Option<String>,
        params: Vec<FnParam>,
    ) -> Self {
        Self {
            name,
            line,
            end_line,
            has_contractimpl,
            is_public,
            impl_type,
            params,
            storage_writes: Vec::new(),
            storage_reads: Vec::new(),
            auth_checks: Vec::new(),
            external_calls: Vec::new(),
            division_calls: Vec::new(),
            ttl_extensions: Vec::new(),
            writes_in_loop: Vec::new(),
            panic_calls: Vec::new(),
            event_emissions: Vec::new(),
            predictable_randomness_lines: Vec::new(),
            called_helpers: Vec::new(),
            taint_bindings: Vec::new(),
            compared_idents: Vec::new(),
            storage_handle_tiers: HashMap::new(),
            div_result_vars: HashSet::new(),
            ledger_time_vars: HashSet::new(),
            in_loop_depth: 0,
            has_auth_propagation: false,
            has_upgrade_call: false,
            has_init_guard: false,
            has_supply_cap_check: false,
            has_nonnegative_amount_check: false,
        }
    }

    fn into_function(self) -> ContractFunction {
        ContractFunction {
            name: self.name,
            line: self.line,
            end_line: self.end_line,
            has_contractimpl: self.has_contractimpl,
            is_public: self.is_public,
            impl_type: self.impl_type,
            params: self.params,
            storage_writes: self.storage_writes,
            storage_reads: self.storage_reads,
            auth_checks: self.auth_checks,
            external_calls: self.external_calls,
            division_calls: self.division_calls,
            ttl_extensions: self.ttl_extensions,
            writes_in_loop: self.writes_in_loop,
            panic_calls: self.panic_calls,
            event_emissions: self.event_emissions,
            predictable_randomness_lines: self.predictable_randomness_lines,
            called_helpers: self.called_helpers,
            taint_bindings: self.taint_bindings,
            compared_idents: self.compared_idents,
            has_auth_propagation: self.has_auth_propagation,
            has_upgrade_call: self.has_upgrade_call,
            has_init_guard: self.has_init_guard,
            has_supply_cap_check: self.has_supply_cap_check,
            has_nonnegative_amount_check: self.has_nonnegative_amount_check,
        }
    }

    fn resolve_tier(&self, receiver: &Expr, expr_str: &str) -> StorageTier {
        let direct = detect_storage_tier(expr_str);
        if direct != StorageTier::Unknown {
            return direct;
        }
        let root = extract_root_ident(receiver);
        self.storage_handle_tiers
            .get(&root)
            .copied()
            .unwrap_or(StorageTier::Unknown)
    }

    fn record_helper_call(&mut self, name: String) {
        if !name.is_empty() && name != self.name && !self.called_helpers.contains(&name) {
            self.called_helpers.push(name);
        }
    }
}

impl<'ast> Visit<'ast> for FunctionAnalyzer {
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let tokens_lower = node.tokens.to_string().to_lowercase();
        let compact = tokens_lower.replace(' ', "");
        if compact.contains("amount<0")
            || compact.contains("amount<=0")
            || compact.contains("amount>0")
            || compact.contains("amount>=0")
            || compact.contains("0<amount")
            || compact.contains("0<=amount")
            || compact.contains("0>amount")
            || compact.contains("0>=amount")
        {
            self.has_nonnegative_amount_check = true;
        }
        if (compact.contains("<=")
            || compact.contains('<')
            || compact.contains(">=")
            || compact.contains('>'))
            && (tokens_lower.contains("cap")
                || tokens_lower.contains("max_supply")
                || tokens_lower.contains("supply_limit")
                || tokens_lower.contains("total_supply")
                || tokens_lower.contains("max_mint"))
        {
            self.has_supply_cap_check = true;
        }
        visit::visit_macro(self, node);
    }

    fn visit_local(&mut self, node: &'ast Local) {
        if let Some(init) = &node.init {
            let var_name = match &node.pat {
                Pat::Ident(pi) => Some(pi.ident.to_string()),
                Pat::Type(pt) => match pt.pat.as_ref() {
                    Pat::Ident(pi) => Some(pi.ident.to_string()),
                    _ => None,
                },
                _ => None,
            };

            if let Some(var) = var_name {
                let init_expr = init.expr.as_ref();
                let init_str = quote::quote!(#init_expr).to_string();

                if init_str.contains("storage") {
                    let tier = detect_storage_tier(&init_str);
                    if tier != StorageTier::Unknown {
                        self.storage_handle_tiers.insert(var.clone(), tier);
                    }
                }

                let source_ident = extract_root_ident(init_expr);
                if !source_ident.is_empty() && source_ident != var {
                    self.taint_bindings.push((var.clone(), source_ident));
                }

                if expr_contains_div(init_expr) && !expr_contains_mul(init_expr) {
                    self.div_result_vars.insert(var.clone());
                }

                // Track local variables seeded from ledger timestamp or sequence for SG-RAND-001
                let compact_init = init_str.replace(' ', "");
                if compact_init.contains("ledger().timestamp()")
                    || compact_init.contains("ledger().sequence()")
                {
                    self.ledger_time_vars.insert(var);
                }
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        if expr_contains_storage_existence_read(&node.cond) {
            self.has_init_guard = true;
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        let match_str = quote::quote!(#node).to_string().replace(' ', "");
        if match_str.contains(".get(") && match_str.contains("Some(") {
            self.has_init_guard = true;
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        self.in_loop_depth += 1;
        visit::visit_expr_for_loop(self, node);
        self.in_loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        self.in_loop_depth += 1;
        visit::visit_expr_while(self, node);
        self.in_loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        self.in_loop_depth += 1;
        visit::visit_expr_loop(self, node);
        self.in_loop_depth -= 1;
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = node.func.as_ref() {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if let Some(last) = segs.last() {
                if last.contains("nonnegative") || last.contains("non_negative") {
                    self.has_nonnegative_amount_check = true;
                }
                if last.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
                    self.record_helper_call(last.clone());
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method_name = node.method.to_string();
        let line = node.method.span().start().line;
        let receiver = node.receiver.as_ref();
        let receiver_str = quote::quote!(#receiver).to_string();
        let args = &node.args;
        let args_repr = quote::quote!(#args).to_string();

        if receiver_str.trim() == "self" {
            self.record_helper_call(method_name.clone());
        }

        if method_name == "require_auth" || method_name == "require_auth_for_args" {
            let target_ident = extract_root_ident(receiver);
            if method_name == "require_auth_for_args" {
                self.has_auth_propagation = true;
            }
            self.auth_checks.push(AuthCheck {
                target_ident,
                line,
                is_for_args: method_name == "require_auth_for_args",
            });
        }

        if method_name == "authorize_as_current_contract" {
            self.has_auth_propagation = true;
        }

        if method_name == "extend_ttl" || method_name == "extend_ttl_for_code" {
            let full_str = quote::quote!(#node).to_string();
            let tier = self.resolve_tier(receiver, &full_str);
            self.ttl_extensions.push(TtlExtension { tier, line });
        }

        if method_name == "unwrap" || method_name == "expect" {
            self.panic_calls.push(PanicCall {
                method: method_name.clone(),
                line,
                receiver: receiver_str.clone(),
            });
        }

        // Contract event emission: `env.events().publish(topics, data)` or `#[contractevent]` `.publish(&env)`
        if method_name == "publish" {
            let is_events_publish = receiver_str.replace(' ', "").ends_with("events()");
            if is_events_publish || node.args.len() == 1 {
                self.event_emissions.push(EventEmission { line });
            }
        }

        if method_name == "checked_mul" || method_name == "saturating_mul" {
            let recv_has_div = expr_contains_div(receiver)
                || self.div_result_vars.contains(&extract_root_ident(receiver))
                || node.args.iter().any(|a| {
                    expr_contains_div(a) || self.div_result_vars.contains(&extract_root_ident(a))
                });
            if recv_has_div {
                self.division_calls.push(ArithmeticOp {
                    op: "checked_div->checked_mul".to_string(),
                    line,
                    is_div_before_mul: true,
                    is_mul_before_div: false,
                    is_checked: true,
                });
            }
        }

        if is_external_receiver(receiver, &receiver_str, &method_name) {
            self.external_calls.push(ExternalCall {
                callee: receiver_str.clone(),
                method: method_name.clone(),
                line,
                args_repr: args_repr.clone(),
            });
        }

        if method_name == "set" || method_name == "remove" {
            let expr_str = quote::quote!(#node).to_string();
            let tier = self.resolve_tier(receiver, &expr_str);
            let is_storage = tier != StorageTier::Unknown || expr_str.contains("storage");
            if is_storage {
                let access = StorageAccess {
                    tier,
                    method: method_name.clone(),
                    line,
                    args_repr: args_repr.clone(),
                };
                self.storage_writes.push(access.clone());
                if self.in_loop_depth > 0 {
                    self.writes_in_loop.push(access);
                }
            }
        } else if method_name == "get" || method_name == "has" {
            let expr_str = quote::quote!(#node).to_string();
            let tier = self.resolve_tier(receiver, &expr_str);
            if tier != StorageTier::Unknown || expr_str.contains("storage") {
                if method_name == "has" {
                    self.has_init_guard = true;
                }
                self.storage_reads.push(StorageAccess {
                    tier,
                    method: method_name.clone(),
                    line,
                    args_repr: args_repr.clone(),
                });
            }
        }

        // Detect `env.prng().seed(...)` seeded from ledger timestamp/sequence (SG-RAND-001)
        if method_name == "seed" && receiver_str.replace(' ', "").contains("prng()") {
            let compact_args = args_repr.replace(' ', "");
            let uses_ledger_time = compact_args.contains("timestamp()")
                || compact_args.contains("sequence()")
                || node
                    .args
                    .iter()
                    .any(|a| self.ledger_time_vars.contains(&extract_root_ident(a)));
            if uses_ledger_time {
                self.predictable_randomness_lines.push(line);
            }
        }

        if method_name == "update_current_contract_wasm" {
            self.has_upgrade_call = true;
        }

        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        let line = node.span().start().line;
        match node.op {
            BinOp::Rem(_) => {
                let left_node = &node.left;
                let left_str = quote::quote!(#left_node).to_string().replace(' ', "");
                let left_var = extract_root_ident(&node.left);
                if left_str.contains("ledger().timestamp()")
                    || left_str.contains("ledger().sequence()")
                    || self.ledger_time_vars.contains(&left_var)
                {
                    self.predictable_randomness_lines.push(line);
                }
            }
            BinOp::Div(_) => {
                let is_mul_before_div = expr_contains_mul(&node.left);
                self.division_calls.push(ArithmeticOp {
                    op: "/".to_string(),
                    line,
                    is_div_before_mul: false,
                    is_mul_before_div,
                    is_checked: false,
                });
            }
            BinOp::Mul(_) => {
                let left_div = expr_contains_div(&node.left)
                    || self
                        .div_result_vars
                        .contains(&extract_root_ident(&node.left));
                let right_div = expr_contains_div(&node.right)
                    || self
                        .div_result_vars
                        .contains(&extract_root_ident(&node.right));
                if left_div || right_div {
                    self.division_calls.push(ArithmeticOp {
                        op: "(/ ) *".to_string(),
                        line,
                        is_div_before_mul: true,
                        is_mul_before_div: false,
                        is_checked: false,
                    });
                }
            }
            BinOp::Le(_) | BinOp::Lt(_) | BinOp::Ge(_) | BinOp::Gt(_) => {
                let expr_lower = quote::quote!(#node).to_string().to_lowercase();
                if expr_lower.contains("cap")
                    || expr_lower.contains("max_supply")
                    || expr_lower.contains("supply_limit")
                    || expr_lower.contains("total_supply")
                    || expr_lower.contains("max_mint")
                {
                    self.has_supply_cap_check = true;
                }
                // Detect non-negative amount guards (`amount < 0`, `amount <= 0`, `amount > 0`, `amount >= 0`)
                let compact = expr_lower.replace(' ', "");
                if compact.contains("amount<0")
                    || compact.contains("amount<=0")
                    || compact.contains("amount>0")
                    || compact.contains("amount>=0")
                    || compact.contains("0<amount")
                    || compact.contains("0<=amount")
                    || compact.contains("0>amount")
                    || compact.contains("0>=amount")
                {
                    self.has_nonnegative_amount_check = true;
                }
            }
            BinOp::Eq(_) | BinOp::Ne(_) => {
                let left_id = extract_root_ident(&node.left);
                let right_id = extract_root_ident(&node.right);
                if !left_id.is_empty() && !self.compared_idents.contains(&left_id) {
                    self.compared_idents.push(left_id);
                }
                if !right_id.is_empty() && !self.compared_idents.contains(&right_id) {
                    self.compared_idents.push(right_id);
                }
            }
            _ => {}
        }
        visit::visit_expr_binary(self, node);
    }
}
