//! Source-tree scanning (Trivy + Semgrep) for the pentest `code_cloud` phase.
//!
//! Disabled by default. Callers never name an absolute path: a run supplies a
//! path relative to `<root>/<tenant_id>/`, so one tenant cannot reach another
//! tenant's sources or the rest of the host filesystem.

use std::path::PathBuf;

use serde::Deserialize;
use validator::Validate;

fn default_semgrep_config() -> String {
    "p/default".to_owned()
}

const fn default_timeout_secs() -> u64 {
    240
}

/// Code-scan settings.
#[derive(Debug, Clone, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct CodeScanConfig {
    /// Accept `code_scan` blocks on pentest runs.
    #[serde(default)]
    pub enabled: bool,

    /// Absolute directory holding one sub-directory per tenant id.
    #[serde(default)]
    pub root: Option<PathBuf>,

    /// Semgrep ruleset: a registry id (`p/default`) or a local rules path for
    /// air-gapped installs. Registry ids download rules; source code is never
    /// uploaded.
    #[serde(default = "default_semgrep_config")]
    pub semgrep_config: String,

    /// Wall-clock budget per scanner, in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for CodeScanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            root: None,
            semgrep_config: default_semgrep_config(),
            timeout_secs: default_timeout_secs(),
        }
    }
}

impl CodeScanConfig {
    pub(crate) fn check_invariants(&self) -> Result<(), crate::ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        match &self.root {
            None => return Err(crate::ConfigError::missing("code_scan.root")),
            Some(r) if !r.is_absolute() => {
                return Err(crate::ConfigError::invalid(
                    "code_scan.root",
                    "must be an absolute path",
                ));
            }
            Some(_) => {}
        }
        let rules = self.semgrep_config.trim();
        if rules.is_empty() || rules.starts_with('-') {
            return Err(crate::ConfigError::invalid(
                "code_scan.semgrep_config",
                "must name a ruleset",
            ));
        }
        if self.timeout_secs == 0 {
            return Err(crate::ConfigError::invalid(
                "code_scan.timeout_secs",
                "must be > 0",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_requires_absolute_root() {
        let mut cfg = CodeScanConfig {
            enabled: true,
            ..CodeScanConfig::default()
        };
        assert!(cfg.check_invariants().is_err());
        cfg.root = Some(PathBuf::from("relative"));
        assert!(cfg.check_invariants().is_err());
        cfg.root = Some(PathBuf::from("/srv/code"));
        assert!(cfg.check_invariants().is_ok());
    }
}
