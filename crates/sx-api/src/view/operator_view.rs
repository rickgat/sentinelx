//! Wire DTOs for the AI test operator (`/v1/operator/missions`).
//!
//! A mission is one goal plus the outcomes the user expects. The operator
//! plans it, runs the pentest engine, and reports a verdict per expectation.
//! The same types are the stored record, so everything here round-trips.

use serde::{Deserialize, Serialize};
use validator::{Validate, ValidationError};

/// `POST /v1/operator/missions` request body.
#[derive(Debug, Clone, Deserialize, Serialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct PlanMissionRequest {
    /// Engagement that authorises the tests.
    #[validate(length(min = 1, max = 64))]
    pub engagement_id: String,
    /// What the user wants to find out, in their own words.
    #[validate(length(min = 1, max = 1000))]
    pub goal: String,
    /// Outcomes the user expects, one per entry. When empty the operator
    /// proposes some, for the user to review before starting.
    #[serde(default)]
    #[validate(length(max = 12), custom(function = "expectation_texts"))]
    pub expectations: Vec<String>,
    /// Source tree to scan, relative to the tenant's code-scan directory.
    #[serde(default)]
    #[validate(length(min = 1, max = 500))]
    pub code_path: Option<String>,
    /// Optional Postman v2.1 collection to drive API-DAST against the web
    /// targets. Stored apart from the mission (never echoed back). Prefer a
    /// test/staging API and test tokens over live production credentials.
    #[serde(default)]
    pub api_collection: Option<serde_json::Value>,
    /// Optional bearer applied to every API-DAST replay (and stripped for the
    /// auth-bypass probe). Write-only: never serialized back out. Use a test
    /// token, not a live production credential.
    #[serde(default, skip_serializing)]
    #[validate(length(min = 1, max = 4096))]
    pub api_bearer: Option<String>,
    /// Optional other-tenant resource ids the API-DAST IDOR probe may try
    /// (e.g. a second account's id). Only the first is used per request.
    #[serde(default)]
    #[validate(length(max = 16))]
    pub api_idor_ids: Option<Vec<String>>,
    /// The user's own figure for doing this by hand, to compare against.
    #[serde(default)]
    #[validate(range(min = 1, max = 100_000))]
    pub manual_estimate_minutes: Option<u32>,
}

fn expectation_texts(texts: &[String]) -> Result<(), ValidationError> {
    if texts
        .iter()
        .all(|t| (1..=300).contains(&t.trim().chars().count()))
    {
        Ok(())
    } else {
        Err(ValidationError::new("length").with_message("each must be 1 to 300 characters".into()))
    }
}

/// Where a mission is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissionStatus {
    /// Waiting for the user to review the plan and start it.
    Planned,
    /// Tests are running.
    Running,
    /// Tests are done and judged; advice on fixes is on its way.
    Concluding,
    /// Finished.
    Completed,
    /// Stopped by a user.
    Stopped,
    /// The server went away mid-run.
    Interrupted,
}

/// Overall result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissionOutcome {
    /// Every expectation was checked and holds.
    Met,
    /// At least one expectation does not hold.
    NotMet,
    /// Nothing failed, but something could not be checked.
    Incomplete,
}

/// One machine-checkable condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MissionCheck {
    /// No finding at `level` or worse, on any target.
    NoFindingsFrom {
        /// Lowest severity that fails the check.
        level: String,
    },
    /// The named security headers are sent.
    SecurityHeaders {
        /// Short header names (`hsts`, `csp`, …).
        headers: Vec<String>,
    },
    /// Cookies carry `Secure` and `HttpOnly`.
    SecureCookies,
    /// The site answers over HTTPS and is not addressed over plain HTTP.
    HttpsWorks,
    /// The TLS certificate is valid: trusted, in date, and covers the host.
    CertificateValid,
    /// Responses do not reveal server software.
    NoVersionDisclosure,
    /// No directory listing on the tested page.
    NoDirectoryListing,
    /// No tested port outside this list is open.
    OnlyPortsOpen {
        /// Ports allowed to be open.
        ports: Vec<u16>,
    },
    /// No credential committed to the source tree.
    NoSecretsInCode,
    /// No dependency with a published vulnerability.
    NoVulnerableDependencies,
    /// No parameter is vulnerable to SQL injection. Needs active testing
    /// (the `VulnScan` phase at `ActiveExploit` intensity).
    NoSqlInjection,
    /// No parameter reflects input unencoded (reflected XSS). Needs active
    /// testing (the `VulnScan` phase at `ActiveExploit` intensity).
    NoCrossSiteScripting,
    /// No API-DAST flaw (missing auth, IDOR, insecure CORS, verbose errors,
    /// missing rate limiting). Needs a Postman collection on the mission.
    ApiSecurity,
    /// The tests finish within this time.
    FinishWithin {
        /// Limit in minutes.
        minutes: u32,
    },
}

/// Result of judging one expectation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictStatus {
    /// Checked and holds.
    Met,
    /// Checked and does not hold.
    NotMet,
    /// No conclusion: not testable here, or the test did not finish.
    NotChecked,
}

/// Verdict with its grounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionVerdict {
    /// Result.
    pub status: VerdictStatus,
    /// Why, in one or more short sentences.
    pub reason: String,
    /// Findings that decided it.
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// One expected outcome and how it is checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionExpectation {
    /// The user's words, or the operator's when `suggested`.
    pub text: String,
    /// Proposed by the operator rather than written by the user.
    #[serde(default)]
    pub suggested: bool,
    /// Conditions that must all hold. Empty when nothing here can test it.
    #[serde(default)]
    pub checks: Vec<MissionCheck>,
    /// What will be checked, in plain words, for review before starting.
    pub interpretation: String,
    /// Some part of the text has no test in this engine.
    #[serde(default)]
    pub partly_untestable: bool,
    /// Set once the tests are done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<MissionVerdict>,
}

/// What a step tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    /// A website: headers, cookies, disclosure, HTTPS.
    Web,
    /// An address: open ports.
    Host,
    /// A source tree: dependencies, secrets, static analysis.
    Code,
    /// Active injection testing (SQLi / reflected XSS) against a web target.
    /// Runs only at `ActiveExploit` intensity; sends attack payloads.
    Injection,
    /// API-DAST: replays a user-supplied Postman collection against a web
    /// target (`dast_api` phase) and audits the responses.
    Api,
}

/// State of one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// Not started.
    Pending,
    /// In progress.
    Running,
    /// Finished.
    Completed,
    /// Refused by the engagement gate or the kill switch.
    Denied,
    /// The engine failed.
    Failed,
    /// Cut short by a user or a restart.
    Stopped,
}

/// One engine run inside a mission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionStep {
    /// What is tested.
    pub kind: StepKind,
    /// Target, or the source path for a code step.
    pub target: String,
    /// State.
    pub status: StepStatus,
    /// Why it was refused, failed or is incomplete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Findings reported.
    #[serde(default)]
    pub finding_count: usize,
    /// The pentest run holding the details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pentest_run_id: Option<String>,
    /// Measured duration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// A scope entry the mission leaves out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedTarget {
    /// The entry.
    pub target: String,
    /// Why.
    pub reason: String,
}

/// Measured times. Nothing here is estimated except the user's own figure.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionTiming {
    /// Planning.
    pub plan_ms: u64,
    /// All tests, start to verdicts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_ms: Option<u64>,
    /// Writing the advice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advice_ms: Option<u64>,
    /// The user's figure for doing it by hand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_estimate_minutes: Option<u32>,
}

/// A mission: plan, progress and result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionView {
    /// Mission id (UUID v7).
    pub id: String,
    /// Engagement.
    pub engagement_id: String,
    /// Engagement name at planning time.
    pub engagement_name: String,
    /// The user's goal.
    pub goal: String,
    /// State.
    pub status: MissionStatus,
    /// Overall result, once judged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<MissionOutcome>,
    /// Expected outcomes and verdicts.
    pub expectations: Vec<MissionExpectation>,
    /// Engine runs.
    pub steps: Vec<MissionStep>,
    /// Scope entries left out.
    #[serde(default)]
    pub skipped_targets: Vec<SkippedTarget>,
    /// Things the user should know before starting.
    #[serde(default)]
    pub notes: Vec<String>,
    /// Model that helped plan, or `rules` when none was usable.
    pub planned_by: String,
    /// High and critical findings that no expectation asked about.
    #[serde(default)]
    pub unexpected: Vec<String>,
    /// The result in one sentence, counted from the verdicts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conclusion: Option<String>,
    /// How to fix what was found, worded by the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advice: Option<String>,
    /// Model that wrote the advice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advised_by: Option<String>,
    /// Measured times.
    pub timing: MissionTiming,
    /// User who planned it.
    pub created_by: String,
    /// User who started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_by: Option<String>,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339; refreshed while running.
    pub updated_at: String,
}

/// `GET /v1/operator/missions` response body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissionListResponse {
    /// Newest first.
    pub missions: Vec<MissionView>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn expectations_are_bounded_one_by_one() {
        let req = |e: &[&str]| PlanMissionRequest {
            engagement_id: "e".into(),
            goal: "g".into(),
            expectations: e.iter().map(|s| (*s).to_owned()).collect(),
            code_path: None,
            api_collection: None,
            api_bearer: None,
            api_idor_ids: None,
            manual_estimate_minutes: None,
        };
        assert!(req(&["no high findings"]).validate().is_ok());
        assert!(req(&["  "]).validate().is_err());
        assert!(req(&[&"x".repeat(301)]).validate().is_err());
        assert!(req(&["x"; 13]).validate().is_err());
    }

    #[test]
    fn checks_use_a_tagged_wire_form() {
        let json = serde_json::to_value(MissionCheck::OnlyPortsOpen { ports: vec![443] }).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"kind": "only_ports_open", "ports": [443]})
        );
    }
}
