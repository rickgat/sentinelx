//! Per-tenant exposure assessment: correlate a tenant's open findings
//! with every catalog case.
//!
//! ## Evidence and weighting
//!
//! A finding matches a case when any of these line up (strongest first):
//!
//! | Evidence  | Match rule                                             | Strength |
//! |-----------|--------------------------------------------------------|----------|
//! | CVE       | finding `cve_id` equals a case CVE                     | 100 %    |
//! | Technique | same ATT&CK / ATLAS *parent* technique                 | 70 %     |
//! | CWE       | equal `CWE-<n>`                                        | 60 %     |
//! | Keyword   | case phrase occurs in finding title / description      | 40 %     |
//!
//! A matched finding contributes `severity weight × strongest evidence`
//! points (critical 10, high 6, medium 3, low 1, info 0.25), × 1.5 when
//! the finding is flagged as CISA KEV (`metadata.kev = true`). The case
//! score saturates as `100 · p / (p + 6)` so a single critical, KEV-listed
//! CVE match lands in `critical`, while a pile of informational keyword
//! hits never does.
//!
//! All arithmetic is integer (hundredths of a point) to keep the scorer
//! deterministic across platforms.
//!
//! Closed / resolved / false-positive findings are ignored: they are no
//! longer exposure. `accepted` findings still count — accepted risk is
//! still risk the attacker can use.

use serde::Serialize;

use crate::catalog::{is_cve_id, is_technique_id};
use crate::model::{Severity, ThreatCase, ThreatCatalog};

/// Maximum matched findings returned per case (highest points first).
pub const MAX_MATCHES_PER_CASE: usize = 25;

/// Saturation constant of the score curve, in hundredths of a point.
const SATURATION: u32 = 600;

/// Statuses that no longer represent exposure.
const INACTIVE_STATUSES: &[&str] = &["closed", "resolved", "false_positive", "fixed"];

/// A tenant finding reduced to the evidence the scorer needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingSignal {
    /// Finding id.
    pub id: String,
    /// Finding title (display).
    pub title: String,
    /// Severity (`info` .. `critical`).
    pub severity: String,
    /// Status (`open`, `triaged`, `accepted`, `closed`, ...).
    pub status: String,
    /// Linked CVE, upper-cased.
    pub cve_id: Option<String>,
    /// ATT&CK / ATLAS ids from `metadata.mitre_attack`.
    pub techniques: Vec<String>,
    /// `CWE-<n>` ids from `metadata.cwe`.
    pub cwes: Vec<String>,
    /// `metadata.kev == true`.
    pub kev: bool,
    /// Lower-cased title + description used for keyword evidence.
    pub text: String,
}

impl FindingSignal {
    /// Build from the scalar finding fields.
    pub fn new(id: &str, title: &str, description: &str, severity: &str, status: &str) -> Self {
        Self {
            id: id.to_owned(),
            title: title.to_owned(),
            severity: severity.to_ascii_lowercase(),
            status: status.to_ascii_lowercase(),
            text: format!("{title}\n{description}").to_lowercase(),
            ..Self::default()
        }
    }

    /// Attach the linked CVE (ignored when malformed).
    #[must_use]
    pub fn with_cve(mut self, cve: Option<&str>) -> Self {
        self.cve_id = cve
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| is_cve_id(c));
        self
    }

    /// Pull `cwe`, `mitre_attack` / `mitre` and `kev` out of the finding's
    /// metadata object. Accepts every shape the platform's emitters write:
    /// `["T1190"]`, `[{"technique":"T1059","subtechnique":"T1059.001"}]`,
    /// `["CWE-79"]`, `[79]`, `"CWE-79"`.
    #[must_use]
    pub fn with_metadata(mut self, metadata: Option<&serde_json::Value>) -> Self {
        let Some(meta) = metadata.and_then(serde_json::Value::as_object) else {
            return self;
        };
        for key in ["mitre_attack", "mitre"] {
            if let Some(v) = meta.get(key) {
                for t in extract_techniques(v) {
                    if !self.techniques.contains(&t) {
                        self.techniques.push(t);
                    }
                }
            }
        }
        if let Some(v) = meta.get("cwe") {
            for c in extract_cwes(v) {
                if !self.cwes.contains(&c) {
                    self.cwes.push(c);
                }
            }
        }
        self.kev = meta
            .get("kev")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        self
    }

    fn is_active(&self) -> bool {
        !INACTIVE_STATUSES.contains(&self.status.as_str())
    }

    /// Severity weight in hundredths of a point.
    fn severity_weight(&self) -> u32 {
        match self.severity.as_str() {
            "critical" => 1_000,
            "high" => 600,
            "medium" => 300,
            "low" => 100,
            _ => 25,
        }
    }
}

fn extract_techniques(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    let items: Vec<&serde_json::Value> = match v {
        serde_json::Value::Array(a) => a.iter().collect(),
        other => vec![other],
    };
    for item in items {
        match item {
            serde_json::Value::String(s) => {
                if let Some(t) = first_technique_token(s) {
                    out.push(t);
                }
            }
            serde_json::Value::Object(o) => {
                let tech = o
                    .get("technique")
                    .and_then(serde_json::Value::as_str)
                    .and_then(first_technique_token);
                let sub = o.get("subtechnique").and_then(serde_json::Value::as_str);
                // A sub-technique already implies its parent, so only the
                // most specific id is kept.
                match (tech, sub) {
                    (Some(_), Some(s)) if is_technique_id(s) => out.push(s.to_owned()),
                    (Some(t), Some(s)) if s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()) => {
                        out.push(format!("{t}.{s}"));
                    }
                    (Some(t), _) => out.push(t),
                    (None, _) => {}
                }
            }
            _ => {}
        }
    }
    out
}

fn first_technique_token(s: &str) -> Option<String> {
    s.split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == ':')
        .map(str::trim)
        .find(|tok| is_technique_id(tok))
        .map(str::to_owned)
}

fn extract_cwes(v: &serde_json::Value) -> Vec<String> {
    let items: Vec<&serde_json::Value> = match v {
        serde_json::Value::Array(a) => a.iter().collect(),
        other => vec![other],
    };
    items
        .into_iter()
        .filter_map(|item| match item {
            serde_json::Value::Number(n) => n.as_u64().map(|n| format!("CWE-{n}")),
            serde_json::Value::String(s) => {
                let s = s.trim();
                let digits = s
                    .strip_prefix("CWE-")
                    .or_else(|| s.strip_prefix("cwe-"))
                    .unwrap_or(s);
                (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| format!("CWE-{digits}"))
            }
            _ => None,
        })
        .collect()
}

/// Parent technique: `T1566.004` → `T1566`, `AML.T0051.001` → `AML.T0051`.
fn parent_technique(t: &str) -> &str {
    let (prefix_len, body) = t.strip_prefix("AML.").map_or((0, t), |rest| (4, rest));
    let base_len = body.split_once('.').map_or(body.len(), |(b, _)| b.len());
    t.get(..prefix_len + base_len).unwrap_or(t)
}

/// Kind of evidence linking a finding to a case.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Exact CVE.
    Cve,
    /// Same parent ATT&CK / ATLAS technique.
    Technique,
    /// Same CWE.
    Cwe,
    /// Keyword in title / description.
    Keyword,
}

impl EvidenceKind {
    const fn strength_pct(self) -> u32 {
        match self {
            Self::Cve => 100,
            Self::Technique => 70,
            Self::Cwe => 60,
            Self::Keyword => 40,
        }
    }
}

/// One piece of evidence.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Evidence {
    /// Evidence kind.
    pub kind: EvidenceKind,
    /// The matched value (CVE id, technique id, CWE id or keyword).
    pub value: String,
}

/// A finding that matched a case.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FindingMatch {
    /// Finding id.
    pub finding_id: String,
    /// Finding title.
    pub title: String,
    /// Finding severity.
    pub severity: String,
    /// Finding status.
    pub status: String,
    /// CISA KEV flag.
    pub kev: bool,
    /// Every piece of evidence, strongest first.
    pub evidence: Vec<Evidence>,
    /// Contribution to the case score, in hundredths of a point.
    pub points: u32,
}

/// Exposure level bucket.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ExposureLevel {
    /// No evidence held — not proof of safety.
    NotObserved,
    /// Score 1–24.
    Low,
    /// Score 25–49.
    Medium,
    /// Score 50–69.
    High,
    /// Score 70–100.
    Critical,
}

impl ExposureLevel {
    const fn from_score(score: u8) -> Self {
        match score {
            0 => Self::NotObserved,
            1..=24 => Self::Low,
            25..=49 => Self::Medium,
            50..=69 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// Exposure of the tenant to one case.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CaseExposure {
    /// Case id.
    pub case_id: String,
    /// Case title.
    pub title: String,
    /// Inherent case severity.
    pub case_severity: Severity,
    /// 0–100.
    pub score: u8,
    /// Bucket of `score`.
    pub level: ExposureLevel,
    /// Total matched findings (before the per-case cap).
    pub matched_findings_total: usize,
    /// Matched KEV-flagged findings.
    pub kev_matches: usize,
    /// Highest-contributing matches (at most [`MAX_MATCHES_PER_CASE`]).
    pub matches: Vec<FindingMatch>,
}

/// Count of cases per exposure level.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ExposureSummary {
    /// Cases at `critical`.
    pub critical: usize,
    /// Cases at `high`.
    pub high: usize,
    /// Cases at `medium`.
    pub medium: usize,
    /// Cases at `low`.
    pub low: usize,
    /// Cases with no evidence.
    pub not_observed: usize,
}

/// Full exposure report for one tenant.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ExposureReport {
    /// Catalog version the report was computed against.
    pub catalog_version: String,
    /// Active (non-closed) findings evaluated.
    pub findings_considered: usize,
    /// Active findings that matched at least one case.
    pub findings_matched: usize,
    /// Per-level counts.
    pub summary: ExposureSummary,
    /// One entry per case, highest exposure first.
    pub cases: Vec<CaseExposure>,
}

/// Assess the tenant's findings against every case in `catalog`.
pub fn assess(catalog: &ThreatCatalog, findings: &[FindingSignal]) -> ExposureReport {
    let active: Vec<&FindingSignal> = findings.iter().filter(|f| f.is_active()).collect();
    let mut matched_any = vec![false; active.len()];
    let mut summary = ExposureSummary::default();

    let mut cases: Vec<(usize, CaseExposure)> = catalog
        .cases
        .iter()
        .enumerate()
        .map(|(idx, case)| {
            let mut matches = Vec::new();
            for (f_idx, f) in active.iter().enumerate() {
                if let Some(m) = match_finding(case, f) {
                    if let Some(flag) = matched_any.get_mut(f_idx) {
                        *flag = true;
                    }
                    matches.push(m);
                }
            }
            (idx, build_case_exposure(case, matches))
        })
        .collect();

    for (_, c) in &cases {
        match c.level {
            ExposureLevel::Critical => summary.critical += 1,
            ExposureLevel::High => summary.high += 1,
            ExposureLevel::Medium => summary.medium += 1,
            ExposureLevel::Low => summary.low += 1,
            ExposureLevel::NotObserved => summary.not_observed += 1,
        }
    }

    cases.sort_by(|(ia, a), (ib, b)| {
        b.score
            .cmp(&a.score)
            .then(b.case_severity.cmp(&a.case_severity))
            .then(ia.cmp(ib))
    });

    ExposureReport {
        catalog_version: catalog.version.clone(),
        findings_considered: active.len(),
        findings_matched: matched_any.iter().filter(|m| **m).count(),
        summary,
        cases: cases.into_iter().map(|(_, c)| c).collect(),
    }
}

fn match_finding(case: &ThreatCase, f: &FindingSignal) -> Option<FindingMatch> {
    let signals = &case.exposure_signals;
    let mut evidence: Vec<Evidence> = Vec::new();

    if let Some(cve) = &f.cve_id {
        if signals.cve_ids.iter().any(|c| c.eq_ignore_ascii_case(cve)) {
            evidence.push(Evidence {
                kind: EvidenceKind::Cve,
                value: cve.clone(),
            });
        }
    }

    let case_techniques: Vec<&str> = signals
        .techniques
        .iter()
        .map(String::as_str)
        .chain(case.chain_techniques())
        .collect();
    for t in &f.techniques {
        let parent = parent_technique(t);
        if case_techniques
            .iter()
            .any(|ct| parent_technique(ct) == parent)
            && !evidence.iter().any(|e| e.value == *t)
        {
            evidence.push(Evidence {
                kind: EvidenceKind::Technique,
                value: t.clone(),
            });
        }
    }

    for c in &f.cwes {
        if signals.cwes.contains(c) {
            evidence.push(Evidence {
                kind: EvidenceKind::Cwe,
                value: c.clone(),
            });
        }
    }

    for k in &signals.keywords {
        if f.text.contains(k.as_str()) {
            evidence.push(Evidence {
                kind: EvidenceKind::Keyword,
                value: k.clone(),
            });
        }
    }

    let strongest = evidence.iter().map(|e| e.kind).min()?;
    evidence.sort_by_key(|e| e.kind);
    let base = f
        .severity_weight()
        .saturating_mul(strongest.strength_pct())
        .checked_div(100)
        .unwrap_or(0);
    let points = if f.kev {
        base.saturating_mul(150).checked_div(100).unwrap_or(base)
    } else {
        base
    };
    Some(FindingMatch {
        finding_id: f.id.clone(),
        title: f.title.clone(),
        severity: f.severity.clone(),
        status: f.status.clone(),
        kev: f.kev,
        evidence,
        points,
    })
}

fn build_case_exposure(case: &ThreatCase, mut matches: Vec<FindingMatch>) -> CaseExposure {
    let total_points: u32 = matches
        .iter()
        .fold(0u32, |acc, m| acc.saturating_add(m.points));
    let score = score_from_points(total_points);
    let kev_matches = matches.iter().filter(|m| m.kev).count();
    let matched_findings_total = matches.len();
    matches.sort_by(|a, b| {
        b.points
            .cmp(&a.points)
            .then(a.finding_id.cmp(&b.finding_id))
    });
    matches.truncate(MAX_MATCHES_PER_CASE);
    CaseExposure {
        case_id: case.id.clone(),
        title: case.title.clone(),
        case_severity: case.severity,
        score,
        level: ExposureLevel::from_score(score),
        matched_findings_total,
        kev_matches,
        matches,
    }
}

/// `100 · p / (p + SATURATION)`, rounded up so any evidence scores ≥ 1.
fn score_from_points(points: u32) -> u8 {
    if points == 0 {
        return 0;
    }
    let p = u64::from(points);
    let denom = p + u64::from(SATURATION);
    let numer = p * 100 + denom - 1;
    let score = numer.checked_div(denom).unwrap_or(0).min(100);
    u8::try_from(score).unwrap_or(100)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use crate::catalog::builtin_catalog;
    use serde_json::json;

    fn catalog() -> ThreatCatalog {
        builtin_catalog().expect("catalog loads")
    }

    fn case_of<'a>(r: &'a ExposureReport, id: &str) -> &'a CaseExposure {
        r.cases
            .iter()
            .find(|c| c.case_id == id)
            .expect("case present")
    }

    #[test]
    fn empty_findings_everything_not_observed() {
        let cat = catalog();
        let r = assess(&cat, &[]);
        assert_eq!(r.findings_considered, 0);
        assert_eq!(r.summary.not_observed, cat.cases.len());
        assert!(r
            .cases
            .iter()
            .all(|c| c.level == ExposureLevel::NotObserved));
    }

    #[test]
    fn critical_kev_cve_on_edge_device_is_critical() {
        let f = FindingSignal::new(
            "f1",
            "PAN-OS GlobalProtect command injection",
            "",
            "critical",
            "open",
        )
        .with_cve(Some("cve-2024-3400"))
        .with_metadata(Some(&json!({"kev": true})));
        let r = assess(&catalog(), &[f]);
        let c = case_of(&r, "ai_accelerated_edge_exploitation");
        assert_eq!(c.level, ExposureLevel::Critical);
        assert_eq!(c.kev_matches, 1);
        assert_eq!(c.matches[0].evidence[0].kind, EvidenceKind::Cve);
        assert_eq!(r.cases[0].case_id, "ai_accelerated_edge_exploitation");
        assert_eq!(r.findings_matched, 1);
    }

    #[test]
    fn closed_findings_are_ignored() {
        let f =
            FindingSignal::new("f1", "x", "", "critical", "closed").with_cve(Some("CVE-2024-3400"));
        let r = assess(&catalog(), &[f]);
        assert_eq!(r.findings_considered, 0);
        assert_eq!(case_of(&r, "ai_accelerated_edge_exploitation").score, 0);
    }

    #[test]
    fn accepted_findings_still_count() {
        let f =
            FindingSignal::new("f1", "x", "", "high", "accepted").with_cve(Some("CVE-2024-3400"));
        let r = assess(&catalog(), &[f]);
        assert!(case_of(&r, "ai_accelerated_edge_exploitation").score > 0);
    }

    #[test]
    fn subtechnique_matches_parent_technique() {
        let f = FindingSignal::new("f1", "Phishing simulation clicked", "", "medium", "open")
            .with_metadata(Some(&json!({
                "mitre_attack": [{"tactic": "TA0001", "technique": "T1566", "subtechnique": "002"}]
            })));
        assert_eq!(f.techniques, vec!["T1566.002".to_owned()]);
        let r = assess(&catalog(), &[f]);
        let c = case_of(&r, "ai_social_engineering_deepfake");
        assert!(c.score > 0);
        assert_eq!(c.matches[0].evidence[0].kind, EvidenceKind::Technique);
    }

    #[test]
    fn metadata_shapes_are_normalised() {
        let f = FindingSignal::new("f", "t", "", "low", "open").with_metadata(Some(&json!({
            "mitre_attack": ["T1190", "T1059.001 PowerShell", {"technique": "T1078", "subtechnique": "T1078.004"}],
            "cwe": ["CWE-79", 287, "cwe-22", "n/a"],
            "kev": true
        })));
        assert_eq!(f.techniques, vec!["T1190", "T1059.001", "T1078.004"]);
        assert_eq!(f.cwes, vec!["CWE-79", "CWE-287", "CWE-22"]);
        assert!(f.kev);
    }

    #[test]
    fn keyword_only_info_stays_low() {
        let f = FindingSignal::new(
            "f1",
            "Missing DMARC record",
            "domain has no dmarc policy",
            "info",
            "open",
        );
        let r = assess(&catalog(), &[f]);
        let c = case_of(&r, "ai_social_engineering_deepfake");
        assert_eq!(c.level, ExposureLevel::Low);
    }

    #[test]
    fn score_curve() {
        assert_eq!(score_from_points(0), 0);
        assert_eq!(score_from_points(1), 1);
        assert!(
            score_from_points(1_500) >= 70,
            "critical KEV CVE → critical"
        );
        assert!(
            (25..50).contains(&score_from_points(420)),
            "one high technique → medium"
        );
        assert!(score_from_points(u32::MAX) <= 100);
    }

    #[test]
    fn matches_are_capped_but_total_is_exact() {
        let fs: Vec<FindingSignal> = (0..40)
            .map(|i| {
                FindingSignal::new(&format!("f{i}"), "x", "", "high", "open")
                    .with_cve(Some("CVE-2024-3400"))
            })
            .collect();
        let r = assess(&catalog(), &fs);
        let c = case_of(&r, "ai_accelerated_edge_exploitation");
        assert_eq!(c.matched_findings_total, 40);
        assert_eq!(c.matches.len(), MAX_MATCHES_PER_CASE);
        assert!(c.score <= 100);
    }

    #[test]
    fn parent_technique_handles_atlas() {
        assert_eq!(parent_technique("T1566.004"), "T1566");
        assert_eq!(parent_technique("T1190"), "T1190");
        assert_eq!(parent_technique("AML.T0051.001"), "AML.T0051");
        assert_eq!(parent_technique("AML.T0051"), "AML.T0051");
    }
}
