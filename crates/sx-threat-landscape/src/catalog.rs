//! Embedded, validated threat landscape catalog.
//!
//! One JSON document per case lives under `catalog/`. They are embedded at
//! compile time and validated on load, so a malformed curation pass fails
//! the crate's tests (and the API's first request) instead of shipping a
//! half-rendered page.

use std::collections::HashSet;

use crate::error::ThreatLandscapeError;
use crate::model::{Priority, ThreatCase, ThreatCatalog};

/// Catalog content version. Bump on every curation pass.
pub const CATALOG_VERSION: &str = "2026.12.1";

/// Date of the last curation pass.
pub const CATALOG_AS_OF: &str = "2026-12-17";

/// Freshness / scope disclaimer surfaced next to the catalog.
pub const COVERAGE_NOTE: &str = "Curated from public incident reporting (vendor advisories, \
CISA KEV, government and vendor threat-intelligence reports). Reference incidents are \
illustrative, not exhaustive, and the catalog is a periodic snapshot: pair it with the live \
CISA KEV / STIX feeds under Intel for day-zero changes. Exposure scores reflect only the \
evidence SentinelX holds for this tenant; 'not observed' is not proof of safety.";

const FILES: &[(&str, &str)] = &[
    (
        "ai_accelerated_edge_exploitation.json",
        include_str!("../catalog/ai_accelerated_edge_exploitation.json"),
    ),
    (
        "ai_discovered_zero_days.json",
        include_str!("../catalog/ai_discovered_zero_days.json"),
    ),
    (
        "agentic_ai_intrusion.json",
        include_str!("../catalog/agentic_ai_intrusion.json"),
    ),
    (
        "ai_social_engineering_deepfake.json",
        include_str!("../catalog/ai_social_engineering_deepfake.json"),
    ),
    (
        "mfa_bypass_session_hijack.json",
        include_str!("../catalog/mfa_bypass_session_hijack.json"),
    ),
    (
        "infostealer_saas_data_theft.json",
        include_str!("../catalog/infostealer_saas_data_theft.json"),
    ),
    (
        "oauth_integration_token_abuse.json",
        include_str!("../catalog/oauth_integration_token_abuse.json"),
    ),
    (
        "software_supply_chain.json",
        include_str!("../catalog/software_supply_chain.json"),
    ),
    (
        "llm_prompt_injection_agent_hijack.json",
        include_str!("../catalog/llm_prompt_injection_agent_hijack.json"),
    ),
    (
        "cloud_secret_exposure_llmjacking.json",
        include_str!("../catalog/cloud_secret_exposure_llmjacking.json"),
    ),
    (
        "ransomware_data_extortion.json",
        include_str!("../catalog/ransomware_data_extortion.json"),
    ),
    (
        "firmware_edge_device_persistence.json",
        include_str!("../catalog/firmware_edge_device_persistence.json"),
    ),
];

/// Parse and validate the embedded catalog.
pub fn builtin_catalog() -> Result<ThreatCatalog, ThreatLandscapeError> {
    let mut cases = Vec::with_capacity(FILES.len());
    let mut seen = HashSet::new();
    for (file, raw) in FILES {
        let case: ThreatCase = serde_json::from_str(raw)
            .map_err(|source| ThreatLandscapeError::Parse { file, source })?;
        validate_case(&case)?;
        if !seen.insert(case.id.clone()) {
            return Err(invalid(&case.id, "duplicate case id"));
        }
        cases.push(case);
    }
    Ok(ThreatCatalog {
        version: CATALOG_VERSION.to_owned(),
        as_of: CATALOG_AS_OF.to_owned(),
        coverage_note: COVERAGE_NOTE.to_owned(),
        cases,
    })
}

fn invalid(case: &str, reason: impl Into<String>) -> ThreatLandscapeError {
    ThreatLandscapeError::Invalid {
        case: case.to_owned(),
        reason: reason.into(),
    }
}

/// Validate one case's invariants.
pub fn validate_case(case: &ThreatCase) -> Result<(), ThreatLandscapeError> {
    let id = case.id.as_str();
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(invalid(id, "id must be non-empty snake_case"));
    }
    for (field, value) in [
        ("title", &case.title),
        ("category", &case.category),
        ("summary", &case.summary),
        ("ai_acceleration", &case.ai_acceleration),
        ("attacker_objective", &case.attacker_objective),
    ] {
        if value.trim().is_empty() {
            return Err(invalid(id, format!("{field} is empty")));
        }
    }
    if case.targets.is_empty() {
        return Err(invalid(id, "targets is empty"));
    }
    if case.public_references.is_empty() {
        return Err(invalid(id, "public_references is empty"));
    }
    for r in &case.public_references {
        if !(2015..=2030).contains(&r.year) || r.name.trim().is_empty() {
            return Err(invalid(id, format!("bad public reference '{}'", r.name)));
        }
    }
    validate_chain(case)?;
    validate_defenses(case)?;
    validate_reproduction(case)?;
    validate_signals(case)
}

fn validate_reproduction(case: &ThreatCase) -> Result<(), ThreatLandscapeError> {
    let id = case.id.as_str();
    if case.reproduction.is_empty() {
        return Err(invalid(id, "reproduction is empty"));
    }
    for r in &case.reproduction {
        if r.title.trim().is_empty()
            || r.objective.trim().is_empty()
            || r.expected_result.trim().is_empty()
            || r.module.trim().is_empty()
        {
            return Err(invalid(id, "reproduction step has an empty field"));
        }
        if r.steps.is_empty() {
            return Err(invalid(
                id,
                format!("reproduction '{}' has no steps", r.title),
            ));
        }
        if let Some(route) = &r.route {
            if !route.starts_with("/dashboard") {
                return Err(invalid(
                    id,
                    format!("repro route '{route}' is not a dashboard route"),
                ));
            }
        }
        if let Some(api) = &r.api {
            if !api.starts_with("/v1/") {
                return Err(invalid(id, format!("repro api '{api}' is not a /v1 path")));
            }
        }
    }
    Ok(())
}

fn validate_chain(case: &ThreatCase) -> Result<(), ThreatLandscapeError> {
    let id = case.id.as_str();
    if case.attack_chain.is_empty() {
        return Err(invalid(id, "attack_chain is empty"));
    }
    for (idx, stage) in case.attack_chain.iter().enumerate() {
        if usize::from(stage.order) != idx + 1 {
            return Err(invalid(id, "attack_chain orders must be 1..=n in sequence"));
        }
        if stage.techniques.is_empty() || stage.detection_signals.is_empty() {
            return Err(invalid(
                id,
                format!(
                    "stage {} needs techniques and detection signals",
                    stage.order
                ),
            ));
        }
        for t in &stage.techniques {
            if !is_technique_id(t) {
                return Err(invalid(id, format!("bad technique id '{t}'")));
            }
        }
    }
    Ok(())
}

fn validate_defenses(case: &ThreatCase) -> Result<(), ThreatLandscapeError> {
    let id = case.id.as_str();
    if case.defenses.is_empty() {
        return Err(invalid(id, "defenses is empty"));
    }
    if !case.defenses.iter().any(|d| d.priority == Priority::P0) {
        return Err(invalid(id, "at least one P0 defense is required"));
    }
    let stage_count = case.attack_chain.len();
    let mut defense_ids = HashSet::new();
    let mut broken = HashSet::new();
    for d in &case.defenses {
        if !defense_ids.insert(d.id.as_str()) {
            return Err(invalid(id, format!("duplicate defense id '{}'", d.id)));
        }
        if d.breaks_stages.is_empty() {
            return Err(invalid(id, format!("defense '{}' breaks no stage", d.id)));
        }
        for s in &d.breaks_stages {
            if *s == 0 || usize::from(*s) > stage_count {
                return Err(invalid(
                    id,
                    format!("defense '{}' references unknown stage {s}", d.id),
                ));
            }
            broken.insert(*s);
        }
        if let Some(route) = &d.sentinelx.route {
            if !route.starts_with("/dashboard") {
                return Err(invalid(
                    id,
                    format!("route '{route}' is not a dashboard route"),
                ));
            }
        }
        if let Some(api) = &d.sentinelx.api {
            if !api.starts_with("/v1/") {
                return Err(invalid(id, format!("api '{api}' is not a /v1 path")));
            }
        }
    }
    for stage in &case.attack_chain {
        if !broken.contains(&stage.order) {
            return Err(invalid(
                id,
                format!("stage {} has no defense breaking it", stage.order),
            ));
        }
    }
    Ok(())
}

fn validate_signals(case: &ThreatCase) -> Result<(), ThreatLandscapeError> {
    let id = case.id.as_str();
    let s = &case.exposure_signals;
    for c in &s.cve_ids {
        if !is_cve_id(c) {
            return Err(invalid(id, format!("bad CVE id '{c}'")));
        }
    }
    for t in &s.techniques {
        if !is_technique_id(t) {
            return Err(invalid(id, format!("bad exposure technique '{t}'")));
        }
    }
    for c in &s.cwes {
        if !is_cwe_id(c) {
            return Err(invalid(id, format!("bad CWE id '{c}'")));
        }
    }
    for k in &s.keywords {
        if k.chars().count() < 3 || k.to_lowercase() != *k {
            return Err(invalid(
                id,
                format!("keyword '{k}' must be lower-case, >= 3 chars"),
            ));
        }
    }
    if s.techniques.is_empty() && s.cwes.is_empty() && s.cve_ids.is_empty() {
        return Err(invalid(
            id,
            "exposure_signals needs at least one structured signal",
        ));
    }
    Ok(())
}

fn all_digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// `T1234`, `T1234.001`, `AML.T0051`, `AML.T0051.000`.
pub fn is_technique_id(s: &str) -> bool {
    let body = s.strip_prefix("AML.").unwrap_or(s);
    let Some(rest) = body.strip_prefix('T') else {
        return false;
    };
    match rest.split_once('.') {
        None => all_digits(rest, 4, 4),
        Some((base, sub)) => all_digits(base, 4, 4) && all_digits(sub, 3, 3),
    }
}

/// `CVE-YYYY-NNNN+`.
pub fn is_cve_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    match rest.split_once('-') {
        Some((year, num)) => all_digits(year, 4, 4) && all_digits(num, 4, 7),
        None => false,
    }
}

/// `CWE-<n>`.
pub fn is_cwe_id(s: &str) -> bool {
    s.strip_prefix("CWE-").is_some_and(|n| all_digits(n, 1, 5))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn builtin_catalog_loads_and_validates() {
        let cat = builtin_catalog().expect("catalog loads");
        assert_eq!(cat.cases.len(), FILES.len());
        assert_eq!(cat.version, CATALOG_VERSION);
    }

    #[test]
    fn file_name_matches_case_id() {
        let cat = builtin_catalog().expect("catalog loads");
        for ((file, _), case) in FILES.iter().zip(&cat.cases) {
            assert_eq!(*file, format!("{}.json", case.id), "file/id drift");
        }
    }

    #[test]
    fn id_validators() {
        assert!(is_technique_id("T1190"));
        assert!(is_technique_id("T1566.004"));
        assert!(is_technique_id("AML.T0051"));
        assert!(is_technique_id("AML.T0051.001"));
        assert!(!is_technique_id("T119"));
        assert!(!is_technique_id("TA0001"));
        assert!(!is_technique_id("T1566.4"));
        assert!(is_cve_id("CVE-2024-3400"));
        assert!(is_cve_id("CVE-2023-46805"));
        assert!(!is_cve_id("CVE-24-3400"));
        assert!(is_cwe_id("CWE-79"));
        assert!(!is_cwe_id("CWE79"));
    }

    #[test]
    fn rejects_stage_without_defense() {
        let mut case = builtin_catalog().expect("catalog loads").cases.remove(0);
        for d in &mut case.defenses {
            d.breaks_stages.retain(|s| *s != 1);
            if d.breaks_stages.is_empty() {
                d.breaks_stages.push(2);
            }
        }
        let err = validate_case(&case).expect_err("stage 1 undefended");
        assert!(err.to_string().contains("stage 1"));
    }

    #[test]
    fn rejects_missing_p0() {
        let mut case = builtin_catalog().expect("catalog loads").cases.remove(0);
        for d in &mut case.defenses {
            d.priority = Priority::P2;
        }
        assert!(validate_case(&case).is_err());
    }

    /// Every dashboard route a defense links to must exist in the Next.js
    /// app, so the "where to act in `SentinelX`" links never 404. Skipped
    /// when the web tree is absent (crate-only checkouts).
    #[test]
    fn defense_routes_exist_in_dashboard() {
        let app = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web/dashboard/src/app");
        if !app.is_dir() {
            return;
        }
        let cat = builtin_catalog().expect("catalog loads");
        for case in &cat.cases {
            for d in &case.defenses {
                if let Some(route) = &d.sentinelx.route {
                    let page = app.join(route.trim_start_matches('/')).join("page.tsx");
                    assert!(
                        page.is_file(),
                        "case '{}' defense '{}' links to missing route {route}",
                        case.id,
                        d.id
                    );
                }
            }
            for r in &case.reproduction {
                if let Some(route) = &r.route {
                    let page = app.join(route.trim_start_matches('/')).join("page.tsx");
                    assert!(
                        page.is_file(),
                        "case '{}' reproduction '{}' links to missing route {route}",
                        case.id,
                        r.title
                    );
                }
            }
        }
    }
}
