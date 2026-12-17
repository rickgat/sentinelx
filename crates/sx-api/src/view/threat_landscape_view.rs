//! Wire views for `/v1/threat-landscape/*`.
//!
//! The catalog and exposure report types are owned by
//! `sx-threat-landscape` (a pure crate with no I/O); they are re-exported
//! here so the API's view namespace stays the single place a client
//! author looks for wire shapes.

use serde::Serialize;

pub use sx_threat_landscape::exposure::{
    CaseExposure, Evidence, EvidenceKind, ExposureLevel, ExposureSummary, FindingMatch,
};
pub use sx_threat_landscape::{CaseReport, Directive, ExposureReport, ThreatCase, ThreatCatalog};

/// `GET /v1/threat-landscape/exposure` response body.
#[derive(Debug, Clone, Serialize)]
pub struct ExposureResponse {
    /// The scored report (flattened onto the top level).
    #[serde(flatten)]
    pub report: ExposureReport,
    /// Findings read from the repository (active + inactive).
    pub findings_scanned: usize,
    /// `true` when the tenant holds more findings than the scan budget;
    /// the report then covers only the first `findings_scanned` rows.
    pub truncated: bool,
    /// RFC 3339 timestamp the report was computed at.
    pub generated_at: String,
}

/// `GET /v1/threat-landscape/cases/{id}/report` response body.
#[derive(Debug, Clone, Serialize)]
pub struct CaseReportResponse {
    /// The generated CISO recap (flattened onto the top level).
    #[serde(flatten)]
    pub report: CaseReport,
    /// Findings read from the repository.
    pub findings_scanned: usize,
    /// `true` when the tenant holds more findings than the scan budget.
    pub truncated: bool,
    /// RFC 3339 timestamp the report was computed at.
    pub generated_at: String,
}
