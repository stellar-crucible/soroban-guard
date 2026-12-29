use std::collections::{HashMap, HashSet};

/// Inline suppression directive parsed from source comments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuppressionScope {
    /// Suppress every rule on the targeted line or function.
    All,
    /// Suppress only the listed rule IDs (e.g. `SG-AUTH-001`, `SG-TTL-001`).
    Rules(HashSet<String>),
}

/// Table of inline `// soroban-guard: ignore[...]` directives extracted from a source file.
#[derive(Debug, Default, Clone)]
pub struct SuppressionTable {
    /// Map from 1-indexed comment line number to the directive scope.
    by_line: HashMap<usize, SuppressionScope>,
}

impl SuppressionTable {
    /// Parse all inline suppression comments from a Rust source string.
    ///
    /// Supported forms:
    /// - `// soroban-guard: ignore[SG-AUTH-001]`
    /// - `// soroban-guard: ignore[SG-AUTH-001, SG-TTL-001]`
    /// - `// soroban-guard: ignore-all`
    pub fn parse(source: &str) -> Self {
        let mut by_line = HashMap::new();

        for (idx, line) in source.lines().enumerate() {
            let line_no = idx + 1;
            let Some(comment_pos) = line.find("//") else {
                continue;
            };
            let comment = line[comment_pos + 2..].trim();
            let Some(rest) = comment.strip_prefix("soroban-guard:") else {
                continue;
            };
            let directive = rest.trim();

            if directive.starts_with("ignore-all") {
                by_line.insert(line_no, SuppressionScope::All);
                continue;
            }

            if let Some(after_ignore) = directive.strip_prefix("ignore[") {
                if let Some(end_bracket) = after_ignore.find(']') {
                    let rules: HashSet<String> = after_ignore[..end_bracket]
                        .split(',')
                        .map(|s| s.trim().to_uppercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !rules.is_empty() {
                        by_line.insert(line_no, SuppressionScope::Rules(rules));
                    }
                }
            }
        }

        Self { by_line }
    }

    /// Return `true` if a finding for `rule_id` at `finding_line` (within a function starting at
    /// `fn_start_line`) is suppressed by an inline comment on:
    /// - `finding_line` itself,
    /// - the line immediately preceding `finding_line`, or
    /// - the line immediately preceding `fn_start_line` (function-level suppression).
    pub fn is_suppressed(
        &self,
        rule_id: &str,
        finding_line: usize,
        fn_start_line: Option<usize>,
    ) -> bool {
        let normalized = rule_id.to_uppercase();
        let mut candidate_lines = vec![finding_line];
        if finding_line > 1 {
            candidate_lines.push(finding_line - 1);
        }
        if let Some(fn_line) = fn_start_line {
            candidate_lines.push(fn_line);
            if fn_line > 1 {
                candidate_lines.push(fn_line - 1);
            }
        }

        candidate_lines.into_iter().any(|ln| {
            self.by_line.get(&ln).is_some_and(|scope| match scope {
                SuppressionScope::All => true,
                SuppressionScope::Rules(rules) => rules.contains(&normalized),
            })
        })
    }

    /// Number of suppression directives parsed from the file.
    pub fn len(&self) -> usize {
        self.by_line.len()
    }

    /// True if the source contained no suppression directives.
    pub fn is_empty(&self) -> bool {
        self.by_line.is_empty()
    }
}
