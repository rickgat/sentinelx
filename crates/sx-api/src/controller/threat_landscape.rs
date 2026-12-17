//! Threat landscape HTTP controllers — `/v1/threat-landscape/*`.
//!
//! * `GET /v1/threat-landscape/cases`      — curated catalog of current
//!   (AI-accelerated) attack cases: what happens, the attacker's process
//!   mapped to MITRE ATT&CK / ATLAS, and prioritised defenses mapped to
//!   `SentinelX` modules.
//! * `GET /v1/threat-landscape/cases/{id}` — one case.
//! * `GET /v1/threat-landscape/exposure`   — the caller tenant's exposure
//!   to every case, scored from its own findings.
//! * `GET /v1/threat-landscape/cases/{id}/report` — a CISO-ready recap for
//!   one case: executive summary, this tenant's exposure, safe in-platform
//!   reproduction steps, and prioritised directives (action + owner + SLA).
//!
//! All three require `finding:read`: the exposure report is derived from
//! tenant findings, and keeping one gate for the surface avoids a page
//! that renders the catalog but 403s the half that matters.
//!
//! The catalog is embedded and validated once per process. A catalog that
//! fails validation is a build defect: the handlers answer 500 rather
//! than serving partial content.

use std::sync::OnceLock;

use axum::extract::{Path, State};
use axum::Json;
use sx_iam::domain::Permission;
use sx_threat_landscape::{
    assess, build_case_report, builtin_catalog, FindingSignal, ThreatCatalog,
};

use crate::controller::map_engagement;
use crate::error::ApiError;
use crate::middleware::auth::AuthenticatedUser;
use crate::state::AppState;
use crate::view::envelope::ApiResponse;
use crate::view::finding_view::FindingView;
use crate::view::threat_landscape_view::{CaseReportResponse, ExposureResponse, ThreatCase};

/// Findings fetched per repository page while building the report.
const PAGE_SIZE: u32 = 500;

/// Upper bound on findings scanned per report (keeps the request bounded
/// for very large tenants; the response flags `truncated`).
pub const MAX_FINDINGS_SCANNED: usize = 10_000;

static CATALOG: OnceLock<Result<ThreatCatalog, String>> = OnceLock::new();

fn catalog() -> Result<&'static ThreatCatalog, ApiError> {
    CATALOG
        .get_or_init(|| builtin_catalog().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| {
            tracing::error!(error = %e, "threat landscape catalog failed validation");
            ApiError::Internal("threat landscape catalog unavailable".into())
        })
}

/// Wildcard-aware permission gate (local copy — each controller owns its
/// own so the authorization decision stays beside the handler it guards).
fn require_permission(user: &AuthenticatedUser, perm: &str) -> Result<(), ApiError> {
    let Ok(required) = Permission::parse(perm) else {
        return Err(ApiError::Internal("invalid permission constant".into()));
    };
    let allowed = user.claims.permissions.iter().any(|p| {
        let r = p.resource() == required.resource() || p.resource() == "*";
        let a = p.action() == required.action() || p.action() == "*";
        r && a
    });
    if allowed {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

/// `GET /v1/threat-landscape/cases`
pub async fn list_cases(
    user: AuthenticatedUser,
) -> Result<Json<ApiResponse<&'static ThreatCatalog>>, ApiError> {
    require_permission(&user, "finding:read")?;
    Ok(Json(ApiResponse::ok(catalog()?)))
}

/// `GET /v1/threat-landscape/cases/{id}`
pub async fn get_case(
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<&'static ThreatCase>>, ApiError> {
    require_permission(&user, "finding:read")?;
    let case = catalog()?
        .cases
        .iter()
        .find(|c| c.id == id)
        .ok_or(ApiError::NotFound)?;
    Ok(Json(ApiResponse::ok(case)))
}

/// `GET /v1/threat-landscape/exposure`
pub async fn exposure(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<Json<ApiResponse<ExposureResponse>>, ApiError> {
    require_permission(&user, "finding:read")?;
    let cat = catalog()?;
    let tenant_id = &user.claims.tenant_id;

    let (signals, truncated) = load_finding_signals(&state, tenant_id).await?;
    let report = assess(cat, &signals);
    tracing::info!(
        target: "audit",
        action = "threat_landscape.exposure.read",
        tenant_id = %tenant_id,
        actor = %user.claims.sub,
        findings_scanned = signals.len(),
        critical_cases = report.summary.critical,
        "threat_landscape.exposure.read",
    );

    let generated_at = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    Ok(Json(ApiResponse::ok(ExposureResponse {
        findings_scanned: signals.len(),
        truncated,
        generated_at,
        report,
    })))
}

/// `GET /v1/threat-landscape/cases/{id}/report`
pub async fn case_report(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<CaseReportResponse>>, ApiError> {
    require_permission(&user, "finding:read")?;
    let cat = catalog()?;
    let case = cat
        .cases
        .iter()
        .find(|c| c.id == id)
        .ok_or(ApiError::NotFound)?;
    let tenant_id = &user.claims.tenant_id;

    let (signals, truncated) = load_finding_signals(&state, tenant_id).await?;
    // Reuse the full assessment so the finding-correlation logic lives in one
    // place, then pick this case's exposure for the report.
    let assessed = assess(cat, &signals);
    let exposure = assessed
        .cases
        .into_iter()
        .find(|c| c.case_id == id)
        .ok_or_else(|| ApiError::Internal("case missing from exposure report".into()))?;

    let report = build_case_report(case, &exposure);
    tracing::info!(
        target: "audit",
        action = "threat_landscape.report.read",
        tenant_id = %tenant_id,
        actor = %user.claims.sub,
        case_id = %id,
        exposure_score = report.exposure.score,
        kev_matches = report.exposure.kev_matches,
        "threat_landscape.report.read",
    );

    let generated_at = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    Ok(Json(ApiResponse::ok(CaseReportResponse {
        report,
        findings_scanned: signals.len(),
        truncated,
        generated_at,
    })))
}

/// Page through every finding in the tenant and reduce each to a
/// [`FindingSignal`]. Returns the signals plus a `truncated` flag set when
/// the tenant holds more than [`MAX_FINDINGS_SCANNED`] rows.
async fn load_finding_signals(
    state: &AppState,
    tenant_id: &str,
) -> Result<(Vec<FindingSignal>, bool), ApiError> {
    let mut signals: Vec<FindingSignal> = Vec::new();
    let mut offset: u64 = 0;
    let mut truncated = false;
    loop {
        let page = state
            .findings
            .list(tenant_id, offset, PAGE_SIZE)
            .await
            .map_err(map_engagement)?;
        let page_len = page.len();
        signals.extend(page.iter().map(to_signal));
        if page_len < PAGE_SIZE as usize {
            break;
        }
        if signals.len() >= MAX_FINDINGS_SCANNED {
            // A full last page at the budget means more rows may exist.
            truncated = true;
            signals.truncate(MAX_FINDINGS_SCANNED);
            break;
        }
        offset = offset.saturating_add(u64::from(PAGE_SIZE));
    }
    Ok((signals, truncated))
}

fn to_signal(f: &FindingView) -> FindingSignal {
    FindingSignal::new(&f.id, &f.title, &f.description, &f.severity, &f.status)
        .with_cve(f.cve_id.as_deref())
        .with_metadata(f.metadata.as_ref())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_valid() {
        assert!(!catalog().expect("catalog").cases.is_empty());
    }

    #[test]
    fn to_signal_carries_cve_and_metadata() {
        let f = FindingView {
            id: "f1".into(),
            tenant_id: "t".into(),
            asset_id: "a".into(),
            severity: "HIGH".into(),
            status: "open".into(),
            title: "GlobalProtect RCE".into(),
            description: String::new(),
            cvss: None,
            cve_id: Some("CVE-2024-3400".into()),
            first_seen: String::new(),
            last_seen: String::new(),
            metadata: Some(serde_json::json!({"mitre_attack": ["T1190"], "kev": true})),
        };
        let s = to_signal(&f);
        assert_eq!(s.severity, "high");
        assert_eq!(s.cve_id.as_deref(), Some("CVE-2024-3400"));
        assert_eq!(s.techniques, vec!["T1190".to_owned()]);
        assert!(s.kev);
    }
}
