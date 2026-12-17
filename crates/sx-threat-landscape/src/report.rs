//! CISO recap report.
//!
//! Turns one case plus this tenant's exposure into a decision-ready brief —
//! an executive summary, the attacker process, what we hold evidence of,
//! how to validate it in-platform, and a prioritised set of **directives**
//! (action + owning team + SLA) the CISO can hand straight to the team.
//!
//! Pure and deterministic: the controller supplies the already-computed
//! [`CaseExposure`] (so the finding correlation lives in one place) and a
//! timestamp; everything else is derived from the catalog.

use serde::Serialize;

use crate::exposure::CaseExposure;
use crate::model::{
    Coverage, CsfFunction, Priority, ReproductionStep, Severity, ThreatCase, Trend,
};

/// A single instruction for the security team, derived from a defense and
/// framed with an owner and a suggested SLA.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Directive {
    /// 1-based rank (P0 first, then P1/P2; KEV-driven items float up).
    pub order: u8,
    /// Urgency inherited from the defense.
    pub priority: Priority,
    /// Imperative action (the defense title).
    pub action: String,
    /// What to do and why it breaks the chain.
    pub detail: String,
    /// Suggested owning team.
    pub owner: &'static str,
    /// NIST CSF 2.0 function served.
    pub csf_function: CsfFunction,
    /// Suggested completion window.
    pub suggested_sla: &'static str,
    /// Attack-chain stages this breaks.
    pub breaks_stages: Vec<u8>,
    /// How much `SentinelX` itself delivers.
    pub coverage: Coverage,
    /// Module name as shown in the dashboard.
    pub sentinelx_module: String,
    /// Dashboard route, when one exists.
    pub sentinelx_route: Option<String>,
    /// API surface, when relevant.
    pub sentinelx_api: Option<String>,
    /// Why this matters for the tenant right now (evidence-driven note).
    pub rationale: String,
}

/// A decision-ready brief for one case and one tenant.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CaseReport {
    /// Case id.
    pub case_id: String,
    /// Case title.
    pub title: String,
    /// Grouping label.
    pub category: String,
    /// Inherent severity.
    pub severity: Severity,
    /// Activity trend.
    pub trend: Trend,
    /// Plain-language executive summary for the CISO.
    pub executive_summary: String,
    /// One-line residual-risk verdict.
    pub bottom_line: String,
    /// What is happening.
    pub summary: String,
    /// How AI accelerates it.
    pub ai_acceleration: String,
    /// What the attacker is after.
    pub attacker_objective: String,
    /// This tenant's exposure (score, level, matched findings).
    pub exposure: CaseExposure,
    /// Prioritised directives for the security team.
    pub directives: Vec<Directive>,
    /// Safe in-platform ways to validate the case.
    pub reproduction: Vec<ReproductionStep>,
}

/// Suggested owning team for a CSF function.
pub const fn owner_for(f: CsfFunction) -> &'static str {
    match f {
        CsfFunction::Govern => "CISO / GRC",
        CsfFunction::Identify => "Security Engineering",
        CsfFunction::Protect => "Platform / IT Engineering",
        CsfFunction::Detect => "SOC / Detection Engineering",
        CsfFunction::Respond => "Incident Response",
        CsfFunction::Recover => "IT Operations",
    }
}

/// Suggested SLA from priority, tightened when the tenant already holds
/// actively-exploited (KEV) evidence tied to the case.
const fn sla_for(p: Priority, has_kev: bool) -> &'static str {
    match (p, has_kev) {
        (Priority::P0, true) => "24 hours (actively exploited)",
        (Priority::P0, false) => "72 hours",
        (Priority::P1, _) => "30 days",
        (Priority::P2, _) => "90 days",
    }
}

const fn severity_word(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
    }
}

const fn trend_word(t: Trend) -> &'static str {
    match t {
        Trend::Rising => "rising",
        Trend::Steady => "persistently high",
        Trend::Emerging => "newly emerging",
    }
}

/// Build the CISO report for `case` given its pre-computed `exposure`.
pub fn build_case_report(case: &ThreatCase, exposure: &CaseExposure) -> CaseReport {
    let has_kev = exposure.kev_matches > 0;
    let matched = exposure.matched_findings_total;

    // Directives: every defense becomes an instruction, ordered P0→P2 then
    // by the number of stages it breaks (broadest first).
    let mut defenses: Vec<_> = case.defenses.iter().collect();
    defenses.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then(b.breaks_stages.len().cmp(&a.breaks_stages.len()))
    });
    let directives = defenses
        .into_iter()
        .enumerate()
        .map(|(i, d)| {
            let order = u8::try_from(i + 1).unwrap_or(u8::MAX);
            let rationale = directive_rationale(d.priority, matched, has_kev);
            Directive {
                order,
                priority: d.priority,
                action: d.title.clone(),
                detail: d.description.clone(),
                owner: owner_for(d.csf_function),
                csf_function: d.csf_function,
                suggested_sla: sla_for(d.priority, has_kev && d.priority == Priority::P0),
                breaks_stages: d.breaks_stages.clone(),
                coverage: d.sentinelx.coverage,
                sentinelx_module: d.sentinelx.module.clone(),
                sentinelx_route: d.sentinelx.route.clone(),
                sentinelx_api: d.sentinelx.api.clone(),
                rationale,
            }
        })
        .collect();

    CaseReport {
        case_id: case.id.clone(),
        title: case.title.clone(),
        category: case.category.clone(),
        severity: case.severity,
        trend: case.trend,
        executive_summary: executive_summary(case, exposure),
        bottom_line: bottom_line(case, exposure),
        summary: case.summary.clone(),
        ai_acceleration: case.ai_acceleration.clone(),
        attacker_objective: case.attacker_objective.clone(),
        exposure: exposure.clone(),
        directives,
        reproduction: case.reproduction.clone(),
    }
}

fn directive_rationale(p: Priority, matched: usize, has_kev: bool) -> String {
    match p {
        Priority::P0 if has_kev => {
            "Do now: the tenant holds findings on the CISA KEV list (actively exploited) that this \
             control breaks."
                .to_owned()
        }
        Priority::P0 if matched > 0 => {
            "Do now: correlated findings show this entry point is already reachable.".to_owned()
        }
        Priority::P0 => {
            "Do now: this is the most common entry point for the case even without a finding yet."
                .to_owned()
        }
        Priority::P1 => {
            "Limits blast radius and attacker dwell time once the first control fails.".to_owned()
        }
        Priority::P2 => "Hardening / maturity — schedule after the P0 and P1 items.".to_owned(),
    }
}

fn executive_summary(case: &ThreatCase, ex: &CaseExposure) -> String {
    let sev = severity_word(case.severity);
    let trend = trend_word(case.trend);
    let p0 = case
        .defenses
        .iter()
        .filter(|d| d.priority == Priority::P0)
        .count();
    if ex.matched_findings_total == 0 {
        return format!(
            "SentinelX holds no findings correlating this tenant to \"{title}\" (inherent severity \
             {sev}, {trend} in public reporting). That is not evidence of safety — only that \
             nothing has been observed. Validate with the in-platform steps in this report before \
             accepting the risk, and execute the {p0} P0 directive(s) regardless, since they close \
             the case's most common entry points.",
            title = case.title,
        );
    }
    let kev = if ex.kev_matches > 0 {
        format!(
            " {} of them are on the CISA KEV list and are being actively exploited in the wild, so \
             treat them as emergencies.",
            ex.kev_matches
        )
    } else {
        String::new()
    };
    format!(
        "This tenant has {level} exposure to \"{title}\" (score {score}/100). {matched} active \
         finding(s) correlate with the attacker's process for this {sev}, {trend} case.{kev} \
         Priority is to remediate those findings and execute the {p0} P0 directive(s) below; each \
         is mapped to a SentinelX module and an owning team.",
        level = level_word(ex),
        title = case.title,
        score = ex.score,
        matched = ex.matched_findings_total,
    )
}

fn bottom_line(case: &ThreatCase, ex: &CaseExposure) -> String {
    if ex.kev_matches > 0 {
        return format!(
            "EMERGENCY — {} actively-exploited finding(s) tie this tenant to the case; patch and \
             contain now.",
            ex.kev_matches
        );
    }
    if ex.score >= 50 {
        return "ACT NOW — strong evidence this tenant is exposed.".to_owned();
    }
    if ex.score > 0 {
        return "MONITOR & FIX — partial evidence; close the correlated findings.".to_owned();
    }
    format!(
        "NOT OBSERVED — no evidence held; validate before trusting it (inherent severity {}).",
        severity_word(case.severity)
    )
}

const fn level_word(ex: &CaseExposure) -> &'static str {
    use crate::exposure::ExposureLevel;
    match ex.level {
        ExposureLevel::Critical => "critical",
        ExposureLevel::High => "high",
        ExposureLevel::Medium => "medium",
        ExposureLevel::Low => "low",
        ExposureLevel::NotObserved => "no measured",
    }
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
    use crate::exposure::{assess, FindingSignal};
    use serde_json::json;

    fn report_for(case_id: &str, findings: &[FindingSignal]) -> CaseReport {
        let cat = builtin_catalog().expect("catalog");
        let rep = assess(&cat, findings);
        let ex = rep
            .cases
            .iter()
            .find(|c| c.case_id == case_id)
            .expect("case in report")
            .clone();
        let case = cat
            .cases
            .iter()
            .find(|c| c.id == case_id)
            .expect("case in catalog");
        build_case_report(case, &ex)
    }

    #[test]
    fn every_case_builds_a_report_with_directives() {
        let cat = builtin_catalog().expect("catalog");
        let rep = assess(&cat, &[]);
        for ex in &rep.cases {
            let case = cat.cases.iter().find(|c| c.id == ex.case_id).unwrap();
            let r = build_case_report(case, ex);
            assert!(!r.directives.is_empty());
            assert!(!r.reproduction.is_empty());
            assert!(!r.executive_summary.is_empty());
            // Directives are ordered P0 first.
            assert_eq!(r.directives[0].priority, Priority::P0);
            assert_eq!(r.directives[0].order, 1);
        }
    }

    #[test]
    fn kev_finding_drives_emergency_sla_and_bottom_line() {
        let f = FindingSignal::new(
            "f",
            "PAN-OS GlobalProtect command injection",
            "",
            "critical",
            "open",
        )
        .with_cve(Some("CVE-2024-3400"))
        .with_metadata(Some(&json!({"kev": true})));
        let r = report_for("ai_accelerated_edge_exploitation", &[f]);
        assert!(r.bottom_line.starts_with("EMERGENCY"));
        let p0 = r
            .directives
            .iter()
            .find(|d| d.priority == Priority::P0)
            .unwrap();
        assert!(p0.suggested_sla.contains("24 hours"));
        assert!(r.executive_summary.contains("KEV"));
    }

    #[test]
    fn not_observed_report_is_honest_about_safety() {
        let r = report_for("ransomware_data_extortion", &[]);
        assert!(r.bottom_line.starts_with("NOT OBSERVED"));
        assert!(r.executive_summary.contains("not evidence of safety"));
        // Still produces actionable P0 directives.
        assert!(r.directives.iter().any(|d| d.priority == Priority::P0));
    }

    #[test]
    fn directive_owner_maps_from_csf() {
        assert_eq!(
            owner_for(CsfFunction::Detect),
            "SOC / Detection Engineering"
        );
        assert_eq!(owner_for(CsfFunction::Respond), "Incident Response");
        assert_eq!(owner_for(CsfFunction::Govern), "CISO / GRC");
    }
}
