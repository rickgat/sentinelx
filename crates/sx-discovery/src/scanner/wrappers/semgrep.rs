//! [Semgrep](https://semgrep.dev) CLI wrapper (static analysis of source).
//!
//! Runs `semgrep scan --json --metrics=off` against a directory. Registry
//! rulesets (`p/default`) are downloaded; source code is never uploaded.
//!
//! # Severity mapping
//!
//! `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` map verbatim; the older `ERROR`,
//! `WARNING`, `INFO` vocabulary maps to High, Medium and Info.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use tokio::process::Command;
use tokio::time::timeout;

use super::{
    check_binary, check_target, detect_in_path, stderr_excerpt, ScannerError, ScannerFinding,
    Severity, DEFAULT_TIMEOUT,
};

/// Wrapper around the `semgrep` CLI.
#[derive(Debug, Clone)]
pub struct SemgrepScanner {
    binary: PathBuf,
    config: String,
    timeout: Duration,
}

impl SemgrepScanner {
    /// Build a wrapper from a binary path and a ruleset (`p/default`, or a
    /// local rules path for air-gapped installs).
    pub fn new(binary: impl Into<PathBuf>, config: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            config: config.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Override the default wall-clock budget.
    #[must_use]
    pub const fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    /// Resolve `semgrep` from the process `PATH`.
    #[must_use]
    pub fn detect(config: &str) -> Option<Self> {
        detect_in_path("semgrep").map(|b| Self::new(b, config))
    }

    /// Scan `target` and return findings, with paths relative to it.
    ///
    /// # Errors
    /// Any non-zero exit is an error: Semgrep exits 0 when a scan completes,
    /// with or without findings, so treating a failure as "no findings"
    /// would misreport an unscanned tree as clean.
    pub async fn scan(&self, target: &Path) -> Result<Vec<ScannerFinding>, ScannerError> {
        check_binary(&self.binary)?;
        check_target(target)?;

        let mut cmd = Command::new(&self.binary);
        cmd.arg("scan")
            .arg("--json")
            .arg("--quiet")
            .arg("--metrics=off")
            .arg("--disable-version-check")
            .arg("--config")
            .arg(&self.config)
            .arg(target);
        cmd.kill_on_drop(true);

        let output = timeout(self.timeout, cmd.output())
            .await
            .map_err(|_| ScannerError::Timeout)?
            .map_err(|e| ScannerError::Spawn(e.to_string()))?;
        if !output.status.success() {
            return Err(ScannerError::ProcessFailed {
                exit_code: output.status.code(),
                stderr_excerpt: stderr_excerpt(&output.stderr, 512),
            });
        }
        parse_semgrep_json(&output.stdout, target)
    }
}

/// Parse `semgrep scan --json` output, making paths relative to `root`.
///
/// # Errors
/// [`ScannerError::Parse`] when the payload is not a Semgrep report.
pub fn parse_semgrep_json(bytes: &[u8], root: &Path) -> Result<Vec<ScannerFinding>, ScannerError> {
    let report: Value =
        serde_json::from_slice(bytes).map_err(|e| ScannerError::Parse(e.to_string()))?;
    let results = report
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| ScannerError::Parse("missing `results`".to_owned()))?;
    Ok(results.iter().filter_map(|r| parse_hit(r, root)).collect())
}

fn parse_hit(hit: &Value, root: &Path) -> Option<ScannerFinding> {
    let id = hit.get("check_id").and_then(Value::as_str)?;
    let path = Path::new(hit.get("path").and_then(Value::as_str)?);
    let extra = hit.get("extra");
    let text = |key: &str| extra.and_then(|e| e.get(key)).and_then(Value::as_str);
    // `a.b.c.sql-injection` → `sql injection`.
    let title = id.rsplit('.').next().unwrap_or(id).replace('-', " ");
    Some(ScannerFinding {
        id: id.to_owned(),
        severity: Severity::from_token(text("severity").unwrap_or_default()),
        title,
        description: text("message").unwrap_or_default().trim().to_owned(),
        file_path: Some(
            path.strip_prefix(root)
                .unwrap_or(path)
                .display()
                .to_string(),
        ),
        line: hit
            .get("start")
            .and_then(|s| s.get("line"))
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
        rule_id: Some(id.to_owned()),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn parses_hits_with_relative_paths() {
        let payload = br#"{"results":[{"check_id":"python.lang.sql-injection",
          "path":"/srv/code/t/app/db.py","start":{"line":7},
          "extra":{"severity":"ERROR","message":"Tainted SQL string"}}],"errors":[]}"#;
        let found = parse_semgrep_json(payload, Path::new("/srv/code/t")).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::High);
        assert_eq!(found[0].title, "sql injection");
        assert_eq!(found[0].file_path.as_deref(), Some("app/db.py"));
        assert_eq!(found[0].line, Some(7));
    }

    #[test]
    fn malformed_output_is_an_error_not_a_clean_scan() {
        assert!(parse_semgrep_json(b"", Path::new("/")).is_err());
        assert!(parse_semgrep_json(b"{}", Path::new("/")).is_err());
    }
}
