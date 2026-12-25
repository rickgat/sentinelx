//! Engagement-resource DTOs.
//!
//! Mirrors the (still-evolving) sibling crate's `view::engagement` module
//! so the HTTP shape is stable.

use serde::{Deserialize, Serialize};
use validator::Validate;

/// Engagement scan-intensity ceiling on the wire.
///
/// Mirrors `sx_engagement::model::intensity::ScanIntensity` variant-for-variant
/// and uses the same `snake_case` wire names (`theoretical`,
/// `passive_validation`, `safe_interactive`, `active_exploit`, `red_team`).
/// `sx-api` does not depend on `sx-engagement`, so the composition root maps
/// between the two. Ordered from least to most aggressive.
///
/// An unknown value fails JSON deserialisation, which the
/// [`crate::extractor::json::ValidatedJson`] extractor surfaces as
/// `400 Bad Request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngagementIntensityView {
    /// Reasoning over existing data; no network I/O.
    Theoretical,
    /// Passive validation only (DNS / WHOIS / CT logs).
    PassiveValidation,
    /// Low-rate, non-mutating probes. Permits the Enumeration phase.
    SafeInteractive,
    /// Active exploit attempts. Subject to the dual-approval gate.
    ActiveExploit,
    /// Full red-team. Subject to the dual-approval gate.
    RedTeam,
}

/// Create-engagement request body.
#[derive(Debug, Deserialize, Validate)]
pub struct CreateEngagementView {
    /// Human-readable engagement name.
    #[validate(length(min = 1, max = 200))]
    pub name: String,
    /// Free-text description.
    #[validate(length(max = 4_000))]
    pub description: Option<String>,
    /// Allow-listed scopes (CIDR / FQDN / URL). Each entry is validated by
    /// the engagement use case downstream.
    #[validate(length(min = 1, max = 1_000))]
    pub scopes: Vec<String>,
    /// Optional scan-intensity ceiling. Absent ⇒ `safe_interactive`.
    /// `active_exploit` / `red_team` engagements can be created but cannot
    /// be activated until the dual-approval ledger is satisfied.
    #[serde(default)]
    pub max_intensity: Option<EngagementIntensityView>,
}

/// A single recorded approval on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngagementApprovalView {
    /// Approver user id (the authenticated principal's `sub`).
    pub approver: String,
    /// RFC 3339 UTC timestamp of the approval.
    pub approved_at: String,
}

/// Engagement projection on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngagementView {
    /// Engagement uuid.
    pub id: String,
    /// Owning tenant uuid.
    pub tenant_id: String,
    /// Display name.
    pub name: String,
    /// Free-text description.
    pub description: Option<String>,
    /// Authorised scopes.
    pub scopes: Vec<String>,
    /// State machine state (e.g. `draft`, `active`, `closed`).
    pub status: String,
    /// Scan-intensity ceiling. Optional on the wire for backward
    /// compatibility with clients that predate the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_intensity: Option<EngagementIntensityView>,
    /// Subject of the principal that created the engagement. Absent for
    /// legacy / seeded engagements without a recorded creator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Approvals on file (one per approver).
    #[serde(default)]
    pub approvals: Vec<EngagementApprovalView>,
    /// Unique approvals required before `activate` succeeds. Absent when
    /// the engagement's ceiling is not approval-gated (single-operator
    /// activation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals_required: Option<u32>,
    /// RFC 3339 UTC creation timestamp.
    pub created_at: String,
    /// RFC 3339 UTC last update timestamp.
    pub updated_at: String,
}

/// Patch-engagement request body.
#[derive(Debug, Deserialize, Validate)]
pub struct UpdateEngagementView {
    /// New name (optional).
    #[validate(length(min = 1, max = 200))]
    pub name: Option<String>,
    /// New description (optional).
    #[validate(length(max = 4_000))]
    pub description: Option<String>,
    /// New status (optional). Ignored — status changes go through the
    /// dedicated transition endpoints.
    pub status: Option<String>,
    /// Replacement scope list (optional; draft engagements only). Changing
    /// the scope discards every approval on file.
    #[validate(length(min = 1, max = 1_000))]
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// New scan-intensity ceiling (optional; draft engagements only).
    /// Changing the ceiling discards every approval on file.
    #[serde(default)]
    pub max_intensity: Option<EngagementIntensityView>,
}

/// Abort-engagement request body.
///
/// Carries an operator-supplied reason for aborting the engagement. The
/// reason is bounded so the audit log row has a sensible upper bound.
#[derive(Debug, Deserialize, Validate)]
pub struct EngagementAbortRequest {
    /// Human-readable abort reason. Bounded `1..=2000` chars to keep audit
    /// rows finite while still allowing operators to paste a small
    /// justification.
    #[validate(length(min = 1, max = 2_000))]
    pub reason: String,
}

/// Clone-engagement request body.
///
/// `POST /v1/engagements/{id}/clone` creates a fresh `Draft` engagement
/// that inherits its scope + window-duration from the source. The
/// operator may override the display name; otherwise the adapter mints
/// `"{source.name} (clone)"`.
///
/// `new_name` is bounded `1..=200` chars when present, matching the
/// equivalent ceiling on [`CreateEngagementView::name`] so the cloned
/// engagement never carries a wider name than a freshly-created one.
#[derive(Debug, Default, Deserialize, Validate)]
pub struct CloneEngagementRequest {
    /// Optional override for the cloned engagement's display name. When
    /// omitted the adapter defaults to `"{source.name} (clone)"`.
    #[validate(length(min = 1, max = 200))]
    pub new_name: Option<String>,
}

/// `GET /v1/engagements/{id}/domain-verification` response body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainVerificationView {
    /// Whether activation is refused while a target is unverified.
    pub required: bool,
    /// `true` when nothing blocks activation on ownership grounds.
    pub satisfied: bool,
    /// One entry per in-scope target.
    pub targets: Vec<TargetVerificationView>,
}

/// Proof-of-control status of one scope target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetVerificationView {
    /// The scope entry.
    pub target: String,
    /// `verified`, `unverified`, `not_applicable` (private address, cloud
    /// ARN, repository) or `unverifiable` (public IP).
    pub status: String,
    /// TXT record name to publish, for domain targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_name: Option<String>,
    /// TXT record value to publish, for domain targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_value: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn create_engagement_requires_at_least_one_scope() {
        let v = CreateEngagementView {
            name: "ok".into(),
            description: None,
            scopes: vec![],
            max_intensity: None,
        };
        assert!(v.validate().is_err());
    }

    #[test]
    fn create_engagement_max_intensity_is_optional() {
        let v: CreateEngagementView =
            serde_json::from_str(r#"{"name":"n","scopes":["example.com"]}"#).unwrap();
        assert!(v.max_intensity.is_none());
    }

    #[test]
    fn create_engagement_parses_every_intensity_wire_name() {
        for (wire, want) in [
            ("theoretical", EngagementIntensityView::Theoretical),
            (
                "passive_validation",
                EngagementIntensityView::PassiveValidation,
            ),
            ("safe_interactive", EngagementIntensityView::SafeInteractive),
            ("active_exploit", EngagementIntensityView::ActiveExploit),
            ("red_team", EngagementIntensityView::RedTeam),
        ] {
            let body =
                format!(r#"{{"name":"n","scopes":["example.com"],"max_intensity":"{wire}"}}"#);
            let v: CreateEngagementView = serde_json::from_str(&body).unwrap();
            assert_eq!(v.max_intensity, Some(want));
        }
    }

    #[test]
    fn create_engagement_rejects_unknown_intensity() {
        let r = serde_json::from_str::<CreateEngagementView>(
            r#"{"name":"n","scopes":["example.com"],"max_intensity":"nuke_from_orbit"}"#,
        );
        assert!(r.is_err());
    }

    #[test]
    fn engagement_view_serialises() {
        let e = EngagementView {
            id: "id".into(),
            tenant_id: "t".into(),
            name: "n".into(),
            description: None,
            scopes: vec!["10.0.0.0/24".into()],
            status: "draft".into(),
            max_intensity: Some(EngagementIntensityView::SafeInteractive),
            created_by: None,
            approvals: vec![],
            approvals_required: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        };
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["status"], "draft");
        assert_eq!(v["max_intensity"], "safe_interactive");
    }

    #[test]
    fn abort_request_rejects_empty_reason() {
        let r = EngagementAbortRequest {
            reason: String::new(),
        };
        assert!(r.validate().is_err());
    }

    #[test]
    fn abort_request_rejects_overlong_reason() {
        let r = EngagementAbortRequest {
            reason: "x".repeat(2_001),
        };
        assert!(r.validate().is_err());
    }

    #[test]
    fn abort_request_accepts_two_thousand_chars() {
        let r = EngagementAbortRequest {
            reason: "x".repeat(2_000),
        };
        assert!(r.validate().is_ok());
    }

    #[test]
    fn clone_request_default_is_none() {
        let r = CloneEngagementRequest::default();
        assert!(r.new_name.is_none());
        assert!(r.validate().is_ok());
    }

    #[test]
    fn clone_request_accepts_short_name() {
        let r = CloneEngagementRequest {
            new_name: Some("renamed".into()),
        };
        assert!(r.validate().is_ok());
    }

    #[test]
    fn clone_request_rejects_empty_name() {
        let r = CloneEngagementRequest {
            new_name: Some(String::new()),
        };
        assert!(r.validate().is_err());
    }

    #[test]
    fn clone_request_rejects_overlong_name() {
        let r = CloneEngagementRequest {
            new_name: Some("x".repeat(201)),
        };
        assert!(r.validate().is_err());
    }

    #[test]
    fn clone_request_accepts_two_hundred_chars() {
        let r = CloneEngagementRequest {
            new_name: Some("x".repeat(200)),
        };
        assert!(r.validate().is_ok());
    }
}
