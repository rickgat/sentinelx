//! Source-tree scanning for the pentest `code_cloud` phase.
//!
//! Runs Trivy (dependencies, IaC misconfiguration, committed secrets) and
//! Semgrep (static analysis) over a directory the operator has placed under
//! `<code_scan.root>/<tenant_id>/`. The caller only ever supplies a relative
//! path, which is resolved through symlinks and must stay inside that tenant
//! directory.
//!
//! A scanner that is missing or fails is reported as an informational
//! "incomplete" finding, so a partial scan never reads as a clean one.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use sx_config::schema::CodeScanConfig;
use sx_core::value_object::severity::Severity;
use sx_discovery::scanner::wrappers::{
    ScannerError, ScannerFinding, SemgrepScanner, Severity as ToolSeverity, TrivyScanner,
};
use sx_pentest::model::finding::{FindingOrigin, Provenance, RawFinding};
use uuid::Uuid;

/// Prefix of the asset key given to a scanned source tree.
pub(crate) const REPO_ASSET_PREFIX: &str = "repo:";

/// A validated source tree, ready to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CodeTarget {
    dir: PathBuf,
    asset: String,
}

/// Runs the source-tree scanners.
#[derive(Debug, Clone)]
pub(crate) struct CodeScanner {
    cfg: CodeScanConfig,
}

impl CodeScanner {
    pub(crate) const fn new(cfg: CodeScanConfig) -> Self {
        Self { cfg }
    }

    /// Resolve a caller-supplied relative path to a directory inside the
    /// tenant's source root. Errors are safe to return to the caller.
    pub(crate) fn resolve(&self, tenant_id: &str, rel: &str) -> Result<CodeTarget, String> {
        let root = match &self.cfg.root {
            Some(root) if self.cfg.enabled => root,
            _ => return Err("code_scan is disabled on this deployment".to_owned()),
        };
        // The tenant id becomes a path segment: accept only a real UUID.
        let tenant = Uuid::parse_str(tenant_id).map_err(|_| "invalid tenant id".to_owned())?;
        let rel = rel.trim();
        let plain = Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
        if rel.is_empty() || !plain {
            return Err("code_scan.path must be a relative path without `..`".to_owned());
        }
        let not_found = |_| "code_scan.path does not exist in the tenant source root".to_owned();
        let base = root
            .join(tenant.to_string())
            .canonicalize()
            .map_err(not_found)?;
        let dir = base.join(rel).canonicalize().map_err(not_found)?;
        if !dir.starts_with(&base) || !dir.is_dir() {
            return Err("code_scan.path must be a directory in the tenant source root".to_owned());
        }
        Ok(CodeTarget {
            dir,
            asset: format!("{REPO_ASSET_PREFIX}{}", rel.trim_end_matches('/')),
        })
    }

    /// Scan `target` with both tools concurrently.
    pub(crate) async fn scan(&self, target: &CodeTarget) -> Vec<RawFinding> {
        let budget = Duration::from_secs(self.cfg.timeout_secs);
        let trivy = async {
            match TrivyScanner::detect() {
                Some(s) => s.with_timeout(budget).scan(&target.dir).await,
                None => Err(ScannerError::Config("trivy is not installed".to_owned())),
            }
        };
        let semgrep = async {
            match SemgrepScanner::detect(&self.cfg.semgrep_config) {
                Some(s) => s.with_timeout(budget).scan(&target.dir).await,
                None => Err(ScannerError::Config("semgrep is not installed".to_owned())),
            }
        };
        let (trivy, semgrep) = tokio::join!(trivy, semgrep);
        let mut out = to_raw("trivy", &target.asset, trivy);
        out.extend(to_raw("semgrep", &target.asset, semgrep));
        out
    }
}

/// Normalize one tool's outcome.
fn to_raw(
    tool: &str,
    asset: &str,
    outcome: Result<Vec<ScannerFinding>, ScannerError>,
) -> Vec<RawFinding> {
    let provenance = Provenance::new(tool, FindingOrigin::Discovery);
    let blank = |check_id: String, title: String, description: String, severity| RawFinding {
        provenance: provenance.clone(),
        asset: asset.to_owned(),
        check_id,
        title,
        description,
        severity,
        port: None,
        path: None,
        evidence: Vec::new(),
        cve: None,
        mitre: Vec::new(),
        cvss: None,
        cwe: Vec::new(),
    };
    match outcome {
        Ok(found) => found
            .into_iter()
            .map(|f| {
                let location = f.file_path.map(|p| match f.line {
                    Some(line) => format!("{p}:{line}"),
                    None => p,
                });
                let is_cve = f.id.starts_with("CVE-");
                RawFinding {
                    path: location.clone(),
                    evidence: location.into_iter().collect(),
                    cve: is_cve.then(|| f.id.clone()),
                    ..blank(f.id, f.title, f.description, severity(f.severity))
                }
            })
            .collect(),
        Err(e) => {
            tracing::warn!(tool, asset, error = %e, "code scan incomplete");
            vec![blank(
                format!("code_scan.incomplete.{tool}"),
                format!("Code scan incomplete: {tool} did not finish"),
                format!(
                    "{tool} produced no results for this source tree ({e}). Absence of {tool} \
                     findings in this run does not mean the code is clean."
                ),
                Severity::Info,
            )]
        }
    }
}

const fn severity(s: ToolSeverity) -> Severity {
    match s {
        ToolSeverity::Critical => Severity::Critical,
        ToolSeverity::High => Severity::High,
        ToolSeverity::Medium => Severity::Medium,
        ToolSeverity::Low => Severity::Low,
        ToolSeverity::Info => Severity::Info,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A scratch root removed on drop.
    struct Root(PathBuf);

    impl Root {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("sx-code-scan-{}", Uuid::now_v7()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn scanner(&self) -> CodeScanner {
            CodeScanner::new(CodeScanConfig {
                enabled: true,
                root: Some(self.0.clone()),
                ..CodeScanConfig::default()
            })
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn resolve_confines_paths_to_the_tenant_directory() {
        let root = Root::new();
        let (mine, other) = (Uuid::now_v7().to_string(), Uuid::now_v7().to_string());
        std::fs::create_dir_all(root.0.join(&mine).join("shop/api")).unwrap();
        std::fs::create_dir_all(root.0.join(&other).join("private")).unwrap();
        let s = root.scanner();
        assert_eq!(s.resolve(&mine, "shop/api").unwrap().asset, "repo:shop/api");
        for bad in ["", "/etc", "../", "shop/../../x", "missing"] {
            assert!(s.resolve(&mine, bad).is_err(), "{bad} must be refused");
        }
        assert!(s.resolve(&mine, &format!("../{other}/private")).is_err());
        assert!(s.resolve("..", "shop").is_err());
        #[cfg(unix)]
        {
            let link = root.0.join(&mine).join("escape");
            std::os::unix::fs::symlink(root.0.join(&other), link).unwrap();
            assert!(s.resolve(&mine, "escape/private").is_err());
        }
    }

    #[test]
    fn resolve_refuses_when_disabled() {
        let s = CodeScanner::new(CodeScanConfig::default());
        assert!(s.resolve(&Uuid::now_v7().to_string(), "x").is_err());
    }

    #[test]
    fn failed_tool_is_reported_and_hits_keep_their_location() {
        let failed = to_raw("semgrep", "repo:x", Err(ScannerError::Timeout));
        assert_eq!(failed[0].check_id, "code_scan.incomplete.semgrep");
        let hit = ScannerFinding {
            id: "CVE-2024-1".into(),
            severity: ToolSeverity::High,
            title: "t".into(),
            description: String::new(),
            file_path: Some("Cargo.lock".into()),
            line: Some(3),
            rule_id: None,
        };
        let raw = to_raw("trivy", "repo:x", Ok(vec![hit]));
        assert_eq!(raw[0].cve.as_deref(), Some("CVE-2024-1"));
        assert_eq!(raw[0].path.as_deref(), Some("Cargo.lock:3"));
    }

    /// Real binaries; needs network for rules and the vulnerability DB.
    #[tokio::test]
    #[ignore = "requires trivy, semgrep and network access"]
    async fn live_scan_finds_planted_flaws() {
        let root = Root::new();
        let tenant = Uuid::now_v7().to_string();
        let app = root.0.join(&tenant).join("app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("Dockerfile"), "FROM alpine:3.19\nUSER root\n").unwrap();
        std::fs::write(
            app.join("run.py"),
            "import subprocess, sys\nsubprocess.call(\"ls \" + sys.argv[1], shell=True)\n",
        )
        .unwrap();
        let s = root.scanner();
        let found = s.scan(&s.resolve(&tenant, "app").unwrap()).await;
        for tool in ["trivy", "semgrep"] {
            assert!(
                found.iter().any(|f| f.provenance.scanner_id == tool
                    && !f.check_id.starts_with("code_scan.incomplete")),
                "{tool} found nothing: {found:?}"
            );
        }
    }
}
