//! Engagement aggregate root.
//!
//! NOTE: ultimately this will be re-exported from `sx_core::entity::engagement`.
//! While the core crate is still being scaffolded, the canonical types live
//! here so that the safety contracts can be exercised in isolation. The shape
//! mirrors the spec verbatim — `Engagement`, `EngagementStatus`,
//! `EngagementApproval` — so the eventual move is a re-export and not a
//! rewrite.
//!
//! ## Re-export migration status (Phase-3 consolidation)
//!
//! The canonical [`Engagement`] aggregate root and its [`EngagementStatus`]
//! finite-state-machine are *structurally* mirrored in
//! `sx_core::entity::engagement` — see the type-resolution path table in
//! `crates/sx-core/MIGRATION.md`. The literal `pub use sx_core::entity::
//! Engagement` swap is blocked on the cross-crate consolidation of the
//! [`crate::model::scope_target::ScopeTarget`] value object (sx-core's
//! version uses the strongly-typed `Fqdn` enum variant, while the
//! sx-engagement version uses a `String` for compatibility with the
//! existing 200+ test-site call patterns of the form
//! `ScopeTarget::Domain("example.com".into())`). Once `ScopeTarget` is
//! unified the [`Engagement`] type can collapse into a single canonical
//! re-export from sx-core; until then the local definition below remains
//! authoritative for the sx-engagement / discovery / monolith call-chain.

use std::collections::HashSet;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sx_core::value_object::ids::{EngagementId, TenantId, UserId};
use time::OffsetDateTime;

use crate::error::EngagementError;
use crate::model::intensity::ScanIntensity;
use crate::model::scope_target::ScopeTarget;
use crate::model::window::TimeWindow;

/// Finite-state-machine state for an engagement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngagementStatus {
    /// Created but not yet authorized to scan.
    Draft,
    /// Authorized; scope validator may grant scan requests.
    Active,
    /// Temporarily halted; may resume to `Active`.
    Paused,
    /// Finished cleanly.
    Completed,
    /// Aborted (manual or via kill switch).
    Aborted,
}

impl std::fmt::Display for EngagementStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
        };
        f.write_str(s)
    }
}

/// A single human approval entry.
///
/// Approvals are unique per `approver` — duplicates are ignored when counting.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EngagementApproval {
    /// Identifier of the human who approved.
    pub approver: UserId,
    /// When the approval was recorded.
    pub approved_at: OffsetDateTime,
}

impl EngagementApproval {
    /// Construct a new approval record.
    #[must_use]
    pub const fn new(approver: UserId, approved_at: OffsetDateTime) -> Self {
        Self {
            approver,
            approved_at,
        }
    }
}

/// The engagement aggregate root.
///
/// All safety-critical state lives here:
/// - `scope`: explicit allow-list of `ScopeTarget`s.
/// - `window`: when scanning is permitted.
/// - `max_intensity`: ceiling above which scans are rejected.
/// - `approvals`: dual-approval ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Engagement {
    /// Aggregate identifier.
    pub id: EngagementId,
    /// Owning tenant.
    pub tenant_id: TenantId,
    /// Human-readable name (for audit trails).
    pub name: String,
    /// Current FSM status.
    pub status: EngagementStatus,
    /// Authorized scope — non-empty for `Active`.
    pub scope: Vec<ScopeTarget>,
    /// When scanning is permitted.
    pub window: TimeWindow,
    /// Highest intensity the engagement may exercise.
    pub max_intensity: ScanIntensity,
    /// Approvals on file.
    pub approvals: Vec<EngagementApproval>,
    /// Authenticated principal subject (JWT `sub`) that created the
    /// engagement. Drives the four-eyes rule in
    /// [`Engagement::record_approval`]: the creator may never approve their
    /// own engagement.
    ///
    /// `None` for aggregates persisted before the field existed (the
    /// `#[serde(default)]` keeps old JSONB rows deserialisable) and for
    /// engagements minted by internal seeders. Such engagements are
    /// fail-closed: [`Engagement::record_approval`] refuses approvals because
    /// the four-eyes rule cannot be verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// When the engagement record was created.
    pub created_at: OffsetDateTime,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

impl Engagement {
    /// Construct a new `Draft` engagement.
    ///
    /// Validates that `scope` is non-empty and that all invariants hold.
    pub fn new_draft(
        id: EngagementId,
        tenant_id: TenantId,
        name: impl Into<String>,
        scope: Vec<ScopeTarget>,
        window: TimeWindow,
        max_intensity: ScanIntensity,
        now: OffsetDateTime,
    ) -> Result<Self, EngagementError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(EngagementError::invalid_input("engagement name is empty"));
        }
        if scope.is_empty() {
            return Err(EngagementError::invalid_input("scope must not be empty"));
        }
        Ok(Self {
            id,
            tenant_id,
            name,
            status: EngagementStatus::Draft,
            scope,
            window,
            max_intensity,
            approvals: Vec::new(),
            created_by: None,
            created_at: now,
            updated_at: now,
        })
    }

    /// Record the authenticated principal that created this engagement.
    #[must_use]
    pub fn with_created_by(mut self, subject: impl Into<String>) -> Self {
        self.created_by = Some(subject.into());
        self
    }

    /// `true` when `subject` is the recorded creator of this engagement.
    ///
    /// Subjects that parse as UUIDs are compared as UUIDs (so case /
    /// formatting differences cannot sneak a self-approval through);
    /// anything else is compared verbatim.
    #[must_use]
    pub fn is_created_by(&self, subject: &str) -> bool {
        let Some(creator) = self.created_by.as_deref() else {
            return false;
        };
        match (
            UserId::from_str(creator.trim()),
            UserId::from_str(subject.trim()),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => creator.trim() == subject.trim(),
        }
    }

    /// Record a human approval under the four-eyes rules.
    ///
    /// Refuses (with [`EngagementError::ApprovalRejected`]) when:
    /// - the engagement is not `Draft` (approvals only make sense before
    ///   activation);
    /// - the engagement has no recorded creator (four-eyes unverifiable —
    ///   fail closed);
    /// - `approver` is the engagement's creator (self-approval);
    /// - `approver` already approved (one approval per user).
    pub fn record_approval(
        &mut self,
        approver: UserId,
        now: OffsetDateTime,
    ) -> Result<(), EngagementError> {
        if self.status != EngagementStatus::Draft {
            return Err(EngagementError::ApprovalRejected(format!(
                "only draft engagements can be approved (status: {})",
                self.status
            )));
        }
        if self.created_by.is_none() {
            return Err(EngagementError::ApprovalRejected(
                "engagement has no recorded creator, so the four-eyes rule cannot be \
                 verified; clone it to create an attributable draft"
                    .into(),
            ));
        }
        if self.is_created_by(&approver.to_string()) {
            return Err(EngagementError::ApprovalRejected(
                "four-eyes rule: the engagement creator cannot approve their own engagement".into(),
            ));
        }
        if self.approvals.iter().any(|a| a.approver == approver) {
            return Err(EngagementError::ApprovalRejected(
                "you have already approved this engagement".into(),
            ));
        }
        self.approvals.push(EngagementApproval::new(approver, now));
        self.updated_at = now;
        Ok(())
    }

    /// Change the authorization-relevant fields (scope and/or intensity
    /// ceiling) of a `Draft` engagement.
    ///
    /// Approvals are bound to the scope + ceiling they were granted for:
    /// when either actually changes, the approval ledger is cleared so a
    /// re-scoped engagement cannot ride on stale approvals. Returns the
    /// number of approvals that were discarded (`0` when nothing changed or
    /// the ledger was already empty).
    ///
    /// Only `Draft` engagements may be re-scoped: changing what an
    /// already-authorized engagement may touch would bypass the activation
    /// gate entirely. Any other status yields
    /// [`EngagementError::InvalidStateTransition`].
    pub fn amend_authorization(
        &mut self,
        scope: Option<Vec<ScopeTarget>>,
        max_intensity: Option<ScanIntensity>,
        now: OffsetDateTime,
    ) -> Result<usize, EngagementError> {
        let scope_changes = scope.as_ref().is_some_and(|s| *s != self.scope);
        let intensity_changes = max_intensity.is_some_and(|i| i != self.max_intensity);
        if !scope_changes && !intensity_changes {
            return Ok(0);
        }
        if self.status != EngagementStatus::Draft {
            return Err(EngagementError::InvalidStateTransition {
                from: self.status.to_string(),
                to: "draft (re-scope)".into(),
            });
        }
        if let Some(scope) = scope {
            if scope.is_empty() {
                return Err(EngagementError::invalid_input("scope must not be empty"));
            }
            self.scope = scope;
        }
        if let Some(intensity) = max_intensity {
            self.max_intensity = intensity;
        }
        let cleared = self.approvals.len();
        self.approvals.clear();
        self.updated_at = now;
        Ok(cleared)
    }

    /// Number of *unique* approvers on file.
    #[must_use]
    pub fn unique_approver_count(&self) -> u32 {
        let mut seen = HashSet::new();
        for a in &self.approvals {
            seen.insert(a.approver);
        }
        u32::try_from(seen.len()).unwrap_or(u32::MAX)
    }

    /// Record an approval, refusing duplicates from the same `approver`.
    pub fn add_approval(&mut self, approval: EngagementApproval) -> Result<(), EngagementError> {
        if self
            .approvals
            .iter()
            .any(|a| a.approver == approval.approver)
        {
            return Err(EngagementError::invalid_input(
                "duplicate approval from approver",
            ));
        }
        self.approvals.push(approval);
        Ok(())
    }

    /// Try to transition into a new status.
    ///
    /// Allowed edges:
    /// `Draft -> Active | Aborted`
    /// `Active -> Paused | Completed | Aborted`
    /// `Paused -> Active | Aborted`
    /// `Completed` and `Aborted` are terminal.
    pub fn transition_to(
        &mut self,
        next: EngagementStatus,
        now: OffsetDateTime,
    ) -> Result<(), EngagementError> {
        let allowed = matches!(
            (self.status, next),
            (
                EngagementStatus::Draft | EngagementStatus::Paused,
                EngagementStatus::Active,
            ) | (
                EngagementStatus::Draft | EngagementStatus::Active | EngagementStatus::Paused,
                EngagementStatus::Aborted,
            ) | (
                EngagementStatus::Active,
                EngagementStatus::Paused | EngagementStatus::Completed,
            )
        );
        if !allowed {
            return Err(EngagementError::InvalidStateTransition {
                from: self.status.to_string(),
                to: next.to_string(),
            });
        }
        self.status = next;
        self.updated_at = now;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use time::Duration;

    fn epoch() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH
    }

    fn make_engagement() -> Engagement {
        let window = TimeWindow::new(epoch(), epoch() + Duration::hours(2)).unwrap();
        Engagement::new_draft(
            EngagementId::new(),
            TenantId::new(),
            "test",
            vec![ScopeTarget::Domain("example.com".into())],
            window,
            ScanIntensity::SafeInteractive,
            epoch(),
        )
        .unwrap()
    }

    #[test]
    fn new_draft_rejects_empty_scope() {
        let window = TimeWindow::new(epoch(), epoch() + Duration::hours(1)).unwrap();
        let r = Engagement::new_draft(
            EngagementId::new(),
            TenantId::new(),
            "x",
            vec![],
            window,
            ScanIntensity::Theoretical,
            epoch(),
        );
        assert!(r.is_err());
    }

    #[test]
    fn new_draft_rejects_empty_name() {
        let window = TimeWindow::new(epoch(), epoch() + Duration::hours(1)).unwrap();
        let r = Engagement::new_draft(
            EngagementId::new(),
            TenantId::new(),
            "  ",
            vec![ScopeTarget::Domain("example.com".into())],
            window,
            ScanIntensity::Theoretical,
            epoch(),
        );
        assert!(r.is_err());
    }

    #[test]
    fn transition_draft_to_active_ok() {
        let mut e = make_engagement();
        e.transition_to(EngagementStatus::Active, epoch() + Duration::seconds(1))
            .unwrap();
        assert_eq!(e.status, EngagementStatus::Active);
    }

    #[test]
    fn transition_completed_is_terminal() {
        let mut e = make_engagement();
        e.transition_to(EngagementStatus::Active, epoch()).unwrap();
        e.transition_to(EngagementStatus::Completed, epoch())
            .unwrap();
        let r = e.transition_to(EngagementStatus::Active, epoch());
        assert!(matches!(
            r,
            Err(EngagementError::InvalidStateTransition { .. })
        ));
    }

    #[test]
    fn duplicate_approvals_rejected() {
        let mut e = make_engagement();
        let u = UserId::new();
        e.add_approval(EngagementApproval::new(u, epoch())).unwrap();
        let r = e.add_approval(EngagementApproval::new(u, epoch()));
        assert!(r.is_err());
    }

    #[test]
    fn unique_approver_count_correct() {
        let mut e = make_engagement();
        let u1 = UserId::new();
        let u2 = UserId::new();
        e.add_approval(EngagementApproval::new(u1, epoch()))
            .unwrap();
        e.add_approval(EngagementApproval::new(u2, epoch()))
            .unwrap();
        assert_eq!(e.unique_approver_count(), 2);
    }

    fn attributed(creator: UserId) -> Engagement {
        make_engagement().with_created_by(creator.to_string())
    }

    #[test]
    fn record_approval_rejects_creator_self_approval() {
        let creator = UserId::new();
        let mut e = attributed(creator);
        let r = e.record_approval(creator, epoch());
        assert!(matches!(r, Err(EngagementError::ApprovalRejected(m)) if m.contains("four-eyes")));
        assert!(e.approvals.is_empty());
    }

    #[test]
    fn record_approval_self_check_is_case_insensitive_for_uuids() {
        let creator = UserId::new();
        let mut e = make_engagement().with_created_by(creator.to_string().to_uppercase());
        assert!(e.record_approval(creator, epoch()).is_err());
    }

    #[test]
    fn record_approval_rejects_duplicate_approver() {
        let mut e = attributed(UserId::new());
        let u = UserId::new();
        e.record_approval(u, epoch()).unwrap();
        let r = e.record_approval(u, epoch());
        assert!(matches!(r, Err(EngagementError::ApprovalRejected(_))));
        assert_eq!(e.unique_approver_count(), 1);
    }

    #[test]
    fn record_approval_rejects_non_draft() {
        for status in [
            EngagementStatus::Active,
            EngagementStatus::Paused,
            EngagementStatus::Completed,
            EngagementStatus::Aborted,
        ] {
            let mut e = attributed(UserId::new());
            e.status = status;
            assert!(matches!(
                e.record_approval(UserId::new(), epoch()),
                Err(EngagementError::ApprovalRejected(_))
            ));
        }
    }

    #[test]
    fn record_approval_fails_closed_without_creator() {
        let mut e = make_engagement();
        assert!(e.created_by.is_none());
        assert!(matches!(
            e.record_approval(UserId::new(), epoch()),
            Err(EngagementError::ApprovalRejected(_))
        ));
    }

    #[test]
    fn amend_authorization_clears_approvals_on_scope_change() {
        let mut e = attributed(UserId::new());
        e.record_approval(UserId::new(), epoch()).unwrap();
        let cleared = e
            .amend_authorization(
                Some(vec![ScopeTarget::Domain("other.example".into())]),
                None,
                epoch(),
            )
            .unwrap();
        assert_eq!(cleared, 1);
        assert!(e.approvals.is_empty());
    }

    #[test]
    fn amend_authorization_clears_approvals_on_intensity_change() {
        let mut e = attributed(UserId::new());
        e.record_approval(UserId::new(), epoch()).unwrap();
        let cleared = e
            .amend_authorization(None, Some(ScanIntensity::RedTeam), epoch())
            .unwrap();
        assert_eq!(cleared, 1);
        assert_eq!(e.max_intensity, ScanIntensity::RedTeam);
        assert!(e.approvals.is_empty());
    }

    #[test]
    fn amend_authorization_noop_keeps_approvals() {
        let mut e = attributed(UserId::new());
        e.record_approval(UserId::new(), epoch()).unwrap();
        let same_scope = e.scope.clone();
        let same_intensity = e.max_intensity;
        let cleared = e
            .amend_authorization(Some(same_scope), Some(same_intensity), epoch())
            .unwrap();
        assert_eq!(cleared, 0);
        assert_eq!(e.approvals.len(), 1);
    }

    #[test]
    fn amend_authorization_rejects_non_draft_and_empty_scope() {
        let mut e = attributed(UserId::new());
        assert!(e.amend_authorization(Some(vec![]), None, epoch()).is_err());
        e.status = EngagementStatus::Active;
        assert!(matches!(
            e.amend_authorization(None, Some(ScanIntensity::RedTeam), epoch()),
            Err(EngagementError::InvalidStateTransition { .. })
        ));
        assert_eq!(e.max_intensity, ScanIntensity::SafeInteractive);
    }

    #[test]
    fn legacy_json_without_created_by_deserialises() {
        let e = make_engagement();
        let mut v = serde_json::to_value(&e).unwrap();
        assert!(v.get("created_by").is_none());
        v.as_object_mut().unwrap().remove("created_by");
        let back: Engagement = serde_json::from_value(v).unwrap();
        assert_eq!(back.created_by, None);
        let attributed = e.with_created_by("abc");
        let v = serde_json::to_value(&attributed).unwrap();
        assert_eq!(v.get("created_by").and_then(|c| c.as_str()), Some("abc"));
    }
}
