//! Domain model for the threat landscape catalog.
//!
//! The same types are (de)serialised from the embedded catalog JSON and
//! serialised onto the `/v1/threat-landscape/*` wire, so the field names
//! here are the public contract.

use serde::{Deserialize, Serialize};

/// The whole catalog: metadata plus every case.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ThreatCatalog {
    /// Catalog content version (bumped on every curation pass).
    pub version: String,
    /// ISO-8601 date of the last curation pass.
    pub as_of: String,
    /// Scope / freshness disclaimer surfaced to operators.
    pub coverage_note: String,
    /// Every curated case, ordered as curated (not by exposure).
    pub cases: Vec<ThreatCase>,
}

/// One attack case (campaign pattern) defenders face today.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ThreatCase {
    /// Stable `snake_case` id.
    pub id: String,
    /// Display title.
    pub title: String,
    /// Grouping label (`initial_access`, `identity`, `supply_chain`, ...).
    pub category: String,
    /// Inherent severity when the case lands on an organisation.
    pub severity: Severity,
    /// Direction of activity in public reporting.
    pub trend: Trend,
    /// What is happening, in two or three sentences.
    pub summary: String,
    /// How AI changes speed, scale or reach of this attack.
    pub ai_acceleration: String,
    /// What the attacker is after (data, access, money, disruption).
    pub attacker_objective: String,
    /// Typical targets (sectors, asset classes).
    pub targets: Vec<String>,
    /// Publicly reported incidents that illustrate the case.
    pub public_references: Vec<PublicReference>,
    /// Ordered attacker process.
    pub attack_chain: Vec<AttackStage>,
    /// Prioritised defenses.
    pub defenses: Vec<Defense>,
    /// How to safely reproduce / validate the case **inside** `SentinelX`
    /// (safe BAS simulation, engagement-gated pentest / DAST, read-only
    /// scans, AI-audit probes, or a tabletop drill) — never by exploiting
    /// production.
    pub reproduction: Vec<ReproductionStep>,
    /// Evidence that ties a tenant finding to this case.
    pub exposure_signals: ExposureSignals,
}

/// A safe, in-platform way to reproduce / validate the case so a security
/// team can prove the exposure (or prove a control holds) before a real
/// attacker does.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReproductionStep {
    /// The `SentinelX` capability used.
    pub method: ReproMethod,
    /// Imperative title ("Replay the exploit against a staging gateway").
    pub title: String,
    /// What this step proves.
    pub objective: String,
    /// Ordered operator actions.
    pub steps: Vec<String>,
    /// What a positive (vulnerable) result looks like.
    pub expected_result: String,
    /// Safety classification — gates how/where the step may run.
    pub safety: ReproSafety,
    /// Module name as shown in the dashboard.
    pub module: String,
    /// Dashboard route that drives it, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// API surface backing it, when relevant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
}

/// Which `SentinelX` capability reproduces the case.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ReproMethod {
    /// Read-only discovery scan (TLS, ports, HTTP fingerprint, CT, SCA, secret).
    Scan,
    /// Engagement-scoped penetration test orchestration.
    Pentest,
    /// Authenticated API DAST (auth-bypass / IDOR probing).
    Dast,
    /// Breach & attack simulation (safety-gated technique / chain).
    Bas,
    /// AI security audit probe (prompt injection / jailbreak corpus).
    AiAudit,
    /// Threat-hunting query over ingested logs.
    Hunt,
    /// Attack-graph / blast-radius reachability analysis.
    Graph,
    /// Non-technical drill / tabletop (used where safe technical repro is impossible).
    Tabletop,
}

/// Safety classification of a reproduction step.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ReproSafety {
    /// Runs read-only or in simulation; safe against any target the operator owns.
    SafeSimulation,
    /// Actively probes a target; requires written authorization / Rules of
    /// Engagement and must target staging or an authorized scope only.
    AuthorizedTest,
    /// No live exploitation — an exercise, drill or review.
    Tabletop,
}

/// Inherent severity of a case.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Material but contained impact.
    Medium,
    /// Significant breach / outage potential.
    High,
    /// Organisation-level breach, extortion or disruption.
    Critical,
}

/// Activity trend in public reporting.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Trend {
    /// Volume or impact is increasing.
    Rising,
    /// Persistently high, not obviously increasing.
    Steady,
    /// New technique, early but credible reporting.
    Emerging,
}

/// A publicly reported incident illustrating the case.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicReference {
    /// Year of public disclosure.
    pub year: u16,
    /// Short name of the incident / campaign.
    pub name: String,
    /// One-sentence description of what happened.
    pub detail: String,
}

/// One step of the attacker's process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttackStage {
    /// 1-based position in the chain.
    pub order: u8,
    /// Kill-chain / ATT&CK tactic label (e.g. `Initial Access`).
    pub phase: String,
    /// MITRE ATT&CK (`T1190`, `T1566.004`) or ATLAS (`AML.T0051`) ids.
    pub techniques: Vec<String>,
    /// What the attacker does in this stage.
    pub attacker_action: String,
    /// How AI speeds up / scales this stage, when it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_role: Option<String>,
    /// Signals a defender can observe during this stage.
    pub detection_signals: Vec<String>,
}

/// A defensive measure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Defense {
    /// Id unique within the case.
    pub id: String,
    /// Imperative title ("Enforce phishing-resistant MFA").
    pub title: String,
    /// What to do and why it breaks the chain.
    pub description: String,
    /// NIST CSF 2.0 function served.
    pub csf_function: CsfFunction,
    /// Urgency.
    pub priority: Priority,
    /// Attack-chain stage orders this defense breaks.
    pub breaks_stages: Vec<u8>,
    /// Where `SentinelX` helps.
    pub sentinelx: SentinelxMapping,
}

/// NIST CSF 2.0 function.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CsfFunction {
    /// GV — governance, policy, supplier risk.
    Govern,
    /// ID — asset, risk and exposure knowledge.
    Identify,
    /// PR — safeguards.
    Protect,
    /// DE — detection.
    Detect,
    /// RS — response.
    Respond,
    /// RC — recovery.
    Recover,
}

/// Defense priority.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    /// Do now — breaks the chain at its most common entry point.
    P0,
    /// Do this quarter — limits blast radius / dwell time.
    P1,
    /// Hardening / maturity.
    P2,
}

/// How a defense maps onto `SentinelX`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SentinelxMapping {
    /// How much of the defense `SentinelX` itself delivers.
    pub coverage: Coverage,
    /// Module name as shown in the dashboard.
    pub module: String,
    /// Dashboard route that operates the module, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// API surface backing the module, when relevant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
    /// Caveat: what `SentinelX` does *not* do here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Coverage grade of a defense by `SentinelX`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// `SentinelX` implements the control end to end.
    Native,
    /// `SentinelX` detects, validates or tracks it; enforcement lives elsewhere.
    Partial,
    /// Requires tooling or process outside `SentinelX`.
    External,
}

/// Evidence keys used to tie tenant findings to a case.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExposureSignals {
    /// CVE ids exploited in the case (exact match, strongest signal).
    #[serde(default)]
    pub cve_ids: Vec<String>,
    /// ATT&CK / ATLAS ids (matched on parent technique).
    #[serde(default)]
    pub techniques: Vec<String>,
    /// CWE ids (`CWE-<n>`).
    #[serde(default)]
    pub cwes: Vec<String>,
    /// Lower-case phrases matched against finding title + description.
    #[serde(default)]
    pub keywords: Vec<String>,
}

impl ThreatCase {
    /// Every technique id referenced by the attack chain, de-duplicated,
    /// in first-seen order.
    pub fn chain_techniques(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for stage in &self.attack_chain {
            for t in &stage.techniques {
                if !out.contains(&t.as_str()) {
                    out.push(t.as_str());
                }
            }
        }
        out
    }
}
