use crate::report::FindingLevel;
use crate::rules::RuleId;
use crate::AuditConfig;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Error returned while reading or parsing a `soroban-guard.toml` project config.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read config file `{0}`: {1}")]
    Io(String, std::io::Error),
    #[error("Invalid `soroban-guard.toml` syntax at line {line}: {message}")]
    Parse { line: usize, message: String },
}

/// Project-level configuration loaded from `soroban-guard.toml`.
///
/// ```toml
/// [audit]
/// min_level = "warning"
/// enabled_rules = []
/// disabled_rules = ["SG-ARITH-001"]
/// exclude_paths = ["target", "tests"]
/// deny_warnings = true
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectConfig {
    pub min_level: FindingLevel,
    pub enabled_rules: Vec<RuleId>,
    pub disabled_rules: Vec<RuleId>,
    pub exclude_paths: Vec<String>,
    pub deny_warnings: bool,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            min_level: FindingLevel::Info,
            enabled_rules: Vec::new(),
            disabled_rules: Vec::new(),
            exclude_paths: vec!["target".to_string()],
            deny_warnings: true,
        }
    }
}

impl ProjectConfig {
    /// Load and parse a `soroban-guard.toml` file from disk.
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let p = path.as_ref();
        let content =
            std::fs::read_to_string(p).map_err(|e| ConfigError::Io(p.display().to_string(), e))?;
        Self::from_toml(&content)
    }

    /// Walk upward from `start` looking for `soroban-guard.toml`.
    pub fn discover<P: AsRef<Path>>(start: P) -> Result<Option<(PathBuf, Self)>, ConfigError> {
        let mut current = if start.as_ref().is_file() {
            start.as_ref().parent().map(Path::to_path_buf)
        } else {
            Some(start.as_ref().to_path_buf())
        };

        while let Some(dir) = current {
            let candidate = dir.join("soroban-guard.toml");
            if candidate.is_file() {
                let cfg = Self::from_file(&candidate)?;
                return Ok(Some((candidate, cfg)));
            }
            current = dir.parent().map(Path::to_path_buf);
        }

        Ok(None)
    }

    /// Parse a `soroban-guard.toml` configuration string without external dependencies.
    pub fn from_toml(content: &str) -> Result<Self, ConfigError> {
        let mut config = Self::default();
        let mut section = String::new();

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let stripped = strip_inline_comment(raw_line).trim();
            if stripped.is_empty() {
                continue;
            }

            if stripped.starts_with('[') && stripped.ends_with(']') {
                section = stripped[1..stripped.len() - 1].trim().to_string();
                continue;
            }

            let Some((raw_key, raw_val)) = stripped.split_once('=') else {
                return Err(ConfigError::Parse {
                    line: line_no,
                    message: format!("expected `key = value`, got `{stripped}`"),
                });
            };

            let key = raw_key.trim();
            let val = raw_val.trim();

            if !section.is_empty() && section != "audit" {
                continue;
            }

            match key {
                "min_level" => {
                    let s = parse_toml_string(val, line_no)?;
                    config.min_level = parse_finding_level(&s, line_no)?;
                }
                "enabled_rules" => {
                    let items = parse_toml_string_array(val, line_no)?;
                    config.enabled_rules = items.into_iter().map(RuleId).collect();
                }
                "disabled_rules" => {
                    let items = parse_toml_string_array(val, line_no)?;
                    config.disabled_rules = items.into_iter().map(RuleId).collect();
                }
                "exclude_paths" => {
                    config.exclude_paths = parse_toml_string_array(val, line_no)?;
                }
                "deny_warnings" => {
                    config.deny_warnings = match val {
                        "true" => true,
                        "false" => false,
                        other => {
                            return Err(ConfigError::Parse {
                                line: line_no,
                                message: format!(
                                    "expected boolean for `deny_warnings`, got `{other}`"
                                ),
                            });
                        }
                    };
                }
                other => {
                    return Err(ConfigError::Parse {
                        line: line_no,
                        message: format!("unknown configuration key `{other}`"),
                    });
                }
            }
        }

        Ok(config)
    }

    /// Convert this project config into an [`AuditConfig`] ready for [`crate::SorobanAuditor`].
    pub fn to_audit_config(&self) -> AuditConfig {
        AuditConfig {
            min_level: self.min_level,
            enabled_rules: self.enabled_rules.clone(),
            disabled_rules: self.disabled_rules.clone(),
            exclude_paths: self.exclude_paths.clone(),
        }
    }
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..i];
        }
    }
    line
}

fn parse_toml_string(val: &str, line: usize) -> Result<String, ConfigError> {
    let double_quoted = val.len() >= 2 && val.starts_with('"') && val.ends_with('"');
    let single_quoted = val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'');
    if double_quoted || single_quoted {
        Ok(val[1..val.len() - 1].to_string())
    } else {
        Err(ConfigError::Parse {
            line,
            message: format!("expected quoted string, got `{val}`"),
        })
    }
}

fn parse_toml_string_array(val: &str, line: usize) -> Result<Vec<String>, ConfigError> {
    if !(val.starts_with('[') && val.ends_with(']')) {
        return Err(ConfigError::Parse {
            line,
            message: format!("expected string array `[...]`, got `{val}`"),
        });
    }
    let inner = val[1..val.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_toml_string(trimmed, line)?);
    }
    Ok(out)
}

fn parse_finding_level(level: &str, line: usize) -> Result<FindingLevel, ConfigError> {
    match level.to_lowercase().as_str() {
        "info" => Ok(FindingLevel::Info),
        "warn" | "warning" => Ok(FindingLevel::Warning),
        "high" => Ok(FindingLevel::High),
        "crit" | "critical" => Ok(FindingLevel::Critical),
        other => Err(ConfigError::Parse {
            line,
            message: format!(
                "invalid min_level `{other}` (expected info, warn, high, or critical)"
            ),
        }),
    }
}
