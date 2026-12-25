//! [`ApprovalPort`]: the BAS two-person-rule ledger.
//!
//! The approver recorded is the authenticated caller. [`ApprovalAdapter`]
//! looks the caller up in the user store and checks that the engagement
//! belongs to their tenant; the request body has no say in either. The rows
//! live in a [`ApprovalRepository`]: the `bas_approvals` table when the
//! database is enabled, [`InMemoryApprovalStore`] otherwise. Both refuse a
//! second approval by the same person for the same `(engagement, technique)`.
//!
//! `sx_storage::DomainError` → `sx_api::port::Phase3PortError`:
//!
//! | `DomainError` variant      | `Phase3PortError` variant                            |
//! |----------------------------|------------------------------------------------------|
//! | `Conflict(_)`              | `Invalid("approver already recorded")` (idempotency) |
//! | `NotFound { .. }`          | `NotFound`                                           |
//! | `InvalidValue(_)`          | `Invalid(_)`                                         |
//! | `InvariantViolation(_)`    | `Invalid(_)`                                         |
//! | `ScopeViolation(_)`        | `Forbidden(_)`                                       |
//! | `InvalidStateTransition`   | `Invalid(_)`                                         |
//! | `Repository(_)`            | `Dependency(_)`                                      |

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use sx_api::port::{ApprovalActor, ApprovalPort, Phase3PortError};
use sx_api::view::bas_view::{ApprovalView, RecordApprovalRequest};
use sx_engagement::port::EngagementRepository;
use sx_iam::port::UserRepository;
use sx_storage::domain::error::DomainError;
use sx_storage::domain::value_object::{EngagementId, TenantId};
use sx_storage::repository::{ApprovalRepository, ApprovalRow, NewApproval};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::adapters::iam::MonolithUserRepo;

/// Canonical marker the controller looks for when translating a duplicate
/// approval into the HTTP `409 Conflict` envelope.
const DUPLICATE_APPROVER_MARKER: &str = "approver already recorded";

/// Process-local approval store for developer mode.
#[derive(Debug, Default)]
pub(crate) struct InMemoryApprovalStore {
    rows: Mutex<Vec<ApprovalRow>>,
}

impl InMemoryApprovalStore {
    fn lock(&self) -> Result<MutexGuard<'_, Vec<ApprovalRow>>, DomainError> {
        self.rows
            .lock()
            .map_err(|_| DomainError::Repository("approvals lock poisoned".to_owned()))
    }
}

#[async_trait]
impl ApprovalRepository for InMemoryApprovalStore {
    async fn record(&self, row: NewApproval) -> Result<ApprovalRow, DomainError> {
        let approver_email = row.approver_email.trim().to_ascii_lowercase();
        let mut guard = self.lock()?;
        if guard.iter().any(|r| {
            r.engagement_id == row.engagement_id
                && r.technique_id == row.technique_id
                && r.approver_email == approver_email
        }) {
            return Err(DomainError::Conflict("duplicate approval".to_owned()));
        }
        let stored = ApprovalRow {
            id: Uuid::now_v7(),
            tenant_id: row.tenant_id,
            engagement_id: row.engagement_id,
            technique_id: row.technique_id,
            approver_email,
            reason: row.reason,
            recorded_at: OffsetDateTime::now_utc(),
        };
        guard.push(stored.clone());
        Ok(stored)
    }

    async fn list(
        &self,
        tenant_id: TenantId,
        engagement_id: Option<EngagementId>,
    ) -> Result<Vec<ApprovalRow>, DomainError> {
        Ok(self
            .lock()?
            .iter()
            .filter(|r| r.tenant_id == tenant_id)
            .filter(|r| engagement_id.is_none_or(|e| r.engagement_id == e))
            .cloned()
            .collect())
    }

    async fn count_distinct_approvers(
        &self,
        tenant_id: TenantId,
        engagement_id: EngagementId,
        technique_id: &str,
    ) -> Result<u32, DomainError> {
        let guard = self.lock()?;
        let distinct: HashSet<&str> = guard
            .iter()
            .filter(|r| {
                r.tenant_id == tenant_id
                    && r.engagement_id == engagement_id
                    && r.technique_id == technique_id
            })
            .map(|r| r.approver_email.as_str())
            .collect();
        u32::try_from(distinct.len())
            .map_err(|_| DomainError::Repository("distinct approver count overflow".to_owned()))
    }
}

/// [`ApprovalPort`] over any [`ApprovalRepository`].
pub(crate) struct ApprovalAdapter {
    store: Arc<dyn ApprovalRepository>,
    users: Arc<MonolithUserRepo>,
    engagements: Arc<dyn EngagementRepository>,
}

impl std::fmt::Debug for ApprovalAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalAdapter").finish_non_exhaustive()
    }
}

impl ApprovalAdapter {
    pub(crate) fn new(
        store: Arc<dyn ApprovalRepository>,
        users: Arc<MonolithUserRepo>,
        engagements: Arc<dyn EngagementRepository>,
    ) -> Self {
        Self {
            store,
            users,
            engagements,
        }
    }

    /// The approver's email, taken from their account.
    async fn approver(
        &self,
        tenant: Uuid,
        actor: &ApprovalActor,
    ) -> Result<String, Phase3PortError> {
        let refused = || Phase3PortError::Forbidden("approver is not an active user".to_owned());
        let user_id = Uuid::parse_str(&actor.user_id).map_err(|_| refused())?;
        self.users
            .find_by_id_with_tenant(
                sx_iam::domain::TenantId::from_uuid(tenant),
                sx_iam::domain::UserId::from_uuid(user_id),
            )
            .await
            .map_err(|e| Phase3PortError::Dependency(format!("approvals: user lookup: {e}")))?
            .filter(|u| u.is_active)
            .map(|u| u.email.to_ascii_lowercase())
            .ok_or_else(refused)
    }
}

#[async_trait]
impl ApprovalPort for ApprovalAdapter {
    async fn record(
        &self,
        actor: &ApprovalActor,
        req: RecordApprovalRequest,
    ) -> Result<ApprovalView, Phase3PortError> {
        let tenant = parse_tenant_id(&actor.tenant_id)?;
        let engagement = parse_engagement_id(&req.engagement_id)?;
        let approver_email = self.approver(tenant, actor).await?;
        if let Some(claimed) = &req.approver_email {
            if !claimed.trim().eq_ignore_ascii_case(&approver_email) {
                return Err(Phase3PortError::Invalid(
                    "approver_email must be your own; approvals cannot be given for someone else"
                        .to_owned(),
                ));
            }
        }
        self.engagements
            .find_by_id(
                sx_core::value_object::ids::TenantId::from_uuid(tenant),
                sx_core::value_object::ids::EngagementId::from_uuid(engagement),
            )
            .await
            .map_err(|e| Phase3PortError::Dependency(format!("approvals: engagement: {e}")))?
            .ok_or(Phase3PortError::NotFound)?;
        self.store
            .record(NewApproval {
                tenant_id: TenantId::from_uuid(tenant),
                engagement_id: EngagementId::from_uuid(engagement),
                technique_id: req.technique_id,
                approver_email,
                reason: req.reason,
            })
            .await
            .map(|row| row_to_view(&row))
            .map_err(map_domain_for_record)
    }

    async fn list(
        &self,
        tenant_id: &str,
        engagement_id: Option<&str>,
    ) -> Result<Vec<ApprovalView>, Phase3PortError> {
        let tenant = TenantId::from_uuid(parse_tenant_id(tenant_id)?);
        let engagement = engagement_id
            .map(parse_engagement_id)
            .transpose()?
            .map(EngagementId::from_uuid);
        let rows = self
            .store
            .list(tenant, engagement)
            .await
            .map_err(map_domain)?;
        Ok(rows.iter().map(row_to_view).collect())
    }

    async fn count_distinct_approvers(
        &self,
        tenant_id: &str,
        engagement_id: &str,
        technique_id: &str,
    ) -> Result<u32, Phase3PortError> {
        self.store
            .count_distinct_approvers(
                TenantId::from_uuid(parse_tenant_id(tenant_id)?),
                EngagementId::from_uuid(parse_engagement_id(engagement_id)?),
                technique_id,
            )
            .await
            .map_err(map_domain)
    }
}

fn parse_tenant_id(raw: &str) -> Result<Uuid, Phase3PortError> {
    Uuid::parse_str(raw).map_err(|e| Phase3PortError::Invalid(format!("tenant_id: {e}")))
}

/// Parse `engagement_id`, mapping a malformed string onto
/// [`Phase3PortError::Invalid`].
fn parse_engagement_id(raw: &str) -> Result<Uuid, Phase3PortError> {
    Uuid::parse_str(raw).map_err(|e| Phase3PortError::Invalid(format!("engagement_id: {e}")))
}

/// Project a storage [`ApprovalRow`] into the wire [`ApprovalView`].
fn row_to_view(row: &ApprovalRow) -> ApprovalView {
    ApprovalView {
        engagement_id: row.engagement_id.as_uuid().to_string(),
        technique_id: row.technique_id.clone(),
        approver_email: row.approver_email.clone(),
        reason: row.reason.clone(),
        recorded_at: row.recorded_at.format(&Rfc3339).unwrap_or_default(),
    }
}

/// Map a [`DomainError`] from the storage repository onto a
/// [`Phase3PortError`] for the HTTP layer. See the module-level table.
fn map_domain(err: DomainError) -> Phase3PortError {
    match err {
        DomainError::NotFound { .. } => Phase3PortError::NotFound,
        DomainError::InvalidValue(msg) | DomainError::InvariantViolation(msg) => {
            Phase3PortError::Invalid(msg)
        }
        DomainError::ScopeViolation(msg) => Phase3PortError::Forbidden(msg),
        DomainError::InvalidStateTransition { from, to } => {
            Phase3PortError::Invalid(format!("invalid transition from {from} to {to}"))
        }
        DomainError::Conflict(msg) => Phase3PortError::Invalid(msg),
        DomainError::Repository(msg) => Phase3PortError::Dependency(msg),
    }
}

/// Variant of [`map_domain`] used by `record`: a `Conflict` from the
/// underlying repository is always the idempotency-constraint hit on
/// `(engagement_id, technique_id, approver_email)`, so we normalise the
/// message to the canonical marker the controller pattern-matches on.
fn map_domain_for_record(err: DomainError) -> Phase3PortError {
    match err {
        DomainError::Conflict(_) => Phase3PortError::Invalid(DUPLICATE_APPROVER_MARKER.to_owned()),
        other => map_domain(other),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use sx_engagement::model::{Engagement, ScanIntensity, ScopeTarget, TimeWindow};

    struct Fixture {
        port: ApprovalAdapter,
        tenant: Uuid,
        engagement: String,
    }

    fn fixture() -> Fixture {
        let tenant = Uuid::new_v4();
        let engagement = Uuid::new_v4();
        let now = OffsetDateTime::now_utc();
        let engagements = crate::adapters::engagement::InMemoryEngagementRepository::default();
        engagements.seed_one(
            Engagement::new_draft(
                sx_core::value_object::ids::EngagementId::from_uuid(engagement),
                sx_core::value_object::ids::TenantId::from_uuid(tenant),
                "BAS",
                vec![ScopeTarget::Domain("example.com".into())],
                TimeWindow::new(now, now + time::Duration::hours(2)).unwrap(),
                ScanIntensity::SafeInteractive,
                now,
            )
            .unwrap(),
        );
        Fixture {
            port: ApprovalAdapter::new(
                Arc::new(InMemoryApprovalStore::default()),
                Arc::new(MonolithUserRepo::in_memory()),
                Arc::new(engagements),
            ),
            tenant,
            engagement: engagement.to_string(),
        }
    }

    impl Fixture {
        async fn user(&self, email: &str) -> ApprovalActor {
            let now = OffsetDateTime::now_utc();
            let user = sx_iam::domain::User {
                id: sx_iam::domain::UserId::new(),
                tenant_id: sx_iam::domain::TenantId::from_uuid(self.tenant),
                email: email.into(),
                password_hash: "x".into(),
                is_active: true,
                roles: vec![],
                created_at: now,
                updated_at: now,
            };
            self.port.users.create(&user).await.unwrap();
            ApprovalActor {
                tenant_id: self.tenant.to_string(),
                user_id: user.id.to_string(),
            }
        }

        fn req(&self, claimed: Option<&str>) -> RecordApprovalRequest {
            RecordApprovalRequest {
                engagement_id: self.engagement.clone(),
                technique_id: "T1003".into(),
                approver_email: claimed.map(str::to_owned),
                reason: "approved".into(),
            }
        }

        async fn count(&self) -> u32 {
            self.port
                .count_distinct_approvers(&self.tenant.to_string(), &self.engagement, "T1003")
                .await
                .unwrap()
        }
    }

    /// The defect this module exists to prevent: one operator typing two
    /// invented addresses and clearing the two-person rule alone.
    #[tokio::test]
    async fn one_person_cannot_approve_twice_or_for_someone_else() {
        let f = fixture();
        let alice = f.user("alice@example.com").await;
        for forged in ["bob@example.com", "ghost@example.com"] {
            let err = f
                .port
                .record(&alice, f.req(Some(forged)))
                .await
                .unwrap_err();
            assert!(matches!(err, Phase3PortError::Invalid(m) if m.contains("your own")));
        }
        assert_eq!(f.count().await, 0);

        let view = f
            .port
            .record(&alice, f.req(Some("Alice@Example.com")))
            .await
            .unwrap();
        assert_eq!(view.approver_email, "alice@example.com");
        let err = f.port.record(&alice, f.req(None)).await.unwrap_err();
        assert!(matches!(err, Phase3PortError::Invalid(m) if m == DUPLICATE_APPROVER_MARKER));
        assert_eq!(f.count().await, 1);
    }

    #[tokio::test]
    async fn two_people_satisfy_the_rule_and_rows_are_tenant_scoped() {
        let f = fixture();
        for email in ["alice@example.com", "bob@example.com"] {
            let actor = f.user(email).await;
            f.port.record(&actor, f.req(None)).await.unwrap();
        }
        assert_eq!(f.count().await, 2);
        let tenant = f.tenant.to_string();
        assert_eq!(f.port.list(&tenant, None).await.unwrap().len(), 2);
        assert_eq!(
            f.port
                .list(&tenant, Some(&f.engagement))
                .await
                .unwrap()
                .len(),
            2
        );
        let other = Uuid::new_v4().to_string();
        assert!(f.port.list(&other, None).await.unwrap().is_empty());
        assert_eq!(
            f.port
                .count_distinct_approvers(&other, &f.engagement, "T1003")
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn unknown_engagement_or_approver_is_refused() {
        let f = fixture();
        let alice = f.user("alice@example.com").await;
        let mut req = f.req(None);
        req.engagement_id = Uuid::new_v4().to_string();
        assert!(matches!(
            f.port.record(&alice, req).await.unwrap_err(),
            Phase3PortError::NotFound
        ));
        let stranger = ApprovalActor {
            tenant_id: f.tenant.to_string(),
            user_id: Uuid::new_v4().to_string(),
        };
        assert!(matches!(
            f.port.record(&stranger, f.req(None)).await.unwrap_err(),
            Phase3PortError::Forbidden(_)
        ));
    }

    /// Pins the `DomainError → Phase3PortError` mapping table documented
    /// at the top of this module.
    #[test]
    fn error_mapping_table_is_stable() {
        assert!(matches!(
            map_domain(DomainError::NotFound {
                entity: "x",
                id: "1".into(),
            }),
            Phase3PortError::NotFound,
        ));
        assert!(matches!(
            map_domain(DomainError::InvalidValue("bad".into())),
            Phase3PortError::Invalid(_),
        ));
        assert!(matches!(
            map_domain(DomainError::InvariantViolation("bad".into())),
            Phase3PortError::Invalid(_),
        ));
        assert!(matches!(
            map_domain(DomainError::ScopeViolation("nope".into())),
            Phase3PortError::Forbidden(_),
        ));
        assert!(matches!(
            map_domain(DomainError::InvalidStateTransition {
                from: "a".into(),
                to: "b".into(),
            }),
            Phase3PortError::Invalid(_),
        ));
        assert!(matches!(
            map_domain(DomainError::Conflict("dup".into())),
            Phase3PortError::Invalid(_),
        ));
        assert!(matches!(
            map_domain(DomainError::Repository("io".into())),
            Phase3PortError::Dependency(_),
        ));
    }

    /// `record` MUST normalise any `Conflict` from the underlying repo
    /// into the canonical "approver already recorded" marker — the
    /// controller pattern-matches on that exact string.
    #[test]
    fn record_normalises_conflict_to_canonical_marker() {
        let mapped = map_domain_for_record(DomainError::Conflict("23505: bas_approvals_…".into()));
        assert!(matches!(
            mapped,
            Phase3PortError::Invalid(ref m) if m == DUPLICATE_APPROVER_MARKER,
        ));
        // Non-conflict variants flow through `map_domain` unchanged.
        let nf = map_domain_for_record(DomainError::NotFound {
            entity: "Engagement",
            id: "x".into(),
        });
        assert!(matches!(nf, Phase3PortError::NotFound));
    }

    /// `parse_engagement_id` rejects malformed input as `Invalid(_)`. The
    /// controller relies on this for proper 400 responses.
    #[test]
    fn parse_engagement_id_rejects_garbage() {
        let err = parse_engagement_id("not-a-uuid").unwrap_err();
        assert!(matches!(err, Phase3PortError::Invalid(_)));
        // Round-trips a valid uuid.
        let good = "11111111-2222-3333-4444-555555555555";
        let uuid = parse_engagement_id(good).unwrap();
        assert_eq!(uuid.to_string(), good);
    }

    /// `row_to_view` must project every field, formatting `recorded_at`
    /// as RFC3339. Pinned because the view shape is what the wire layer
    /// exposes verbatim.
    #[test]
    fn row_to_view_projects_every_field() {
        let now = OffsetDateTime::now_utc();
        let row = ApprovalRow {
            id: Uuid::now_v7(),
            tenant_id: TenantId::new(),
            engagement_id: EngagementId::new(),
            technique_id: "T1003".into(),
            approver_email: "alice@example.com".into(),
            reason: "ok".into(),
            recorded_at: now,
        };
        let view = row_to_view(&row);
        assert_eq!(view.engagement_id, row.engagement_id.as_uuid().to_string());
        assert_eq!(view.technique_id, "T1003");
        assert_eq!(view.approver_email, "alice@example.com");
        assert_eq!(view.reason, "ok");
        assert!(
            view.recorded_at.contains('T'),
            "recorded_at must be RFC3339, got: {}",
            view.recorded_at,
        );
    }
}
