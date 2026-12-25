//! Engagement + kill-switch adapter.
//!
//! Wires `sx-engagement`'s real use cases behind the `sx-api` ports:
//! - [`EngagementServicePort`] is fronted by [`CreateEngagementUseCase`]
//!   and an in-memory [`EngagementRepository`].
//! - [`KillSwitchPort`] wraps the real [`InMemoryKillSwitch`] so triggering
//!   the switch from the API and querying it both hit the same instance.
//!
//! ## Repository visibility
//!
//! [`EngagementBundle`] now also exposes the underlying
//! [`InMemoryEngagementRepository`] as `repo` so that sibling adapters
//! (currently: the discovery adapter) can look up engagements by id without
//! routing through the API-level service port.
//!
//! ### Why expose the in-memory repo specifically?
//!
//! The Postgres `EngagementRepository` impl is not yet wired into the
//! monolith — the in-memory store is the source of truth for Phase 1.5
//! development. Once `postgres::build` returns an
//! `Arc<dyn EngagementRepository>` of its own, the composition root will
//! swap it in and pass it everywhere the in-memory one is used today.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sx_api::port::{
    EngagementPortError, EngagementServicePort, EngagementTransitionPort, KillSwitchPort,
    KillSwitchState, KillSwitchTrigger,
};
use sx_api::view::engagement_view::{
    CreateEngagementView, DomainVerificationView, EngagementApprovalView, EngagementIntensityView,
    EngagementView, UpdateEngagementView,
};
use sx_audit::prelude::{Actor, ActorKind, AuditAction, NewAuditEvent, RecordAuditEventUseCase};
use sx_config::schema::engagement::EngagementConfig;
use sx_core::value_object::ids::{EngagementId, TenantId, UserId};
use sx_engagement::controller::create_engagement::CreateEngagementUseCase;
use sx_engagement::controller::trigger_kill_switch::TriggerKillSwitchUseCase;
use sx_engagement::model::engagement::{Engagement, EngagementStatus};
use sx_engagement::model::intensity::ScanIntensity;
use sx_engagement::model::scope_target::ScopeTarget;
use sx_engagement::port::EngagementRepository;
use sx_engagement::service::clock::SystemClock;
use sx_engagement::service::dual_approval::{ApprovalPolicy, ApprovalThresholds};
use sx_engagement::service::kill_switch::{
    InMemoryKillSwitch, KillReason, KillSwitch, KillSwitchScope,
};
use sx_engagement::view::CreateEngagementRequest;
use sx_engagement::EngagementError;
use time::OffsetDateTime;

use super::doc_store::{DocStore, Docs};
use super::domain_verification::DomainVerifier;

/// Bundle of ready-to-plug-in engagement trait objects.
pub(crate) struct EngagementBundle {
    /// `sx-api`-facing engagement service.
    pub service: Arc<dyn EngagementServicePort>,
    /// `sx-api`-facing engagement state-transition port (pause / resume /
    /// abort / complete).
    pub transitions: Arc<dyn EngagementTransitionPort>,
    /// `sx-api`-facing kill-switch port.
    pub kill_switch: Arc<dyn KillSwitchPort>,
    /// Shared handle to the in-memory engagement repository. Exposed so
    /// other adapters (e.g. discovery) can `find_by_id` engagements without
    /// going through [`EngagementServicePort`].
    pub repo: Arc<dyn EngagementRepository>,
    /// Shared handle to the kill switch driving the bundle. Re-exposed so
    /// the discovery adapter wires the *same* switch the API trips.
    pub kill_switch_concrete: Arc<dyn KillSwitch>,
}

// ----- Activation gate (approval thresholds) ------------------------------

/// Approval thresholds applied at activate-time, derived from the
/// operator's [`EngagementConfig`].
///
/// Built with [`ApprovalThresholds::from_engagement_config`] (anchored at
/// `engagement.default_intensity`) and then clamped by a hard floor:
/// whatever the configuration says, `ActiveExploit` and `RedTeam`
/// engagements (`ScanIntensity::requires_dual_approval`) never need fewer
/// than [`ActivationGate::DUAL_APPROVAL_FLOOR`] unique approvals. A
/// misconfigured `1` (e.g. `default_intensity: aggressive`, which makes
/// the derived `active_exploit` threshold 1) therefore fails closed
/// instead of silently turning the four-eyes control into a one-person
/// activation.
///
/// Tiers below the dual-approval line are gated only when the configured
/// threshold is `>= 2`; a threshold of `<= 1` means the activating
/// operator (who holds `engagements:transition`) is the single sign-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ActivationGate {
    thresholds: ApprovalThresholds,
}

impl ActivationGate {
    /// Minimum unique approvals for any dual-approval tier, regardless of
    /// configuration.
    pub(crate) const DUAL_APPROVAL_FLOOR: u32 = 2;

    /// Derive the gate from the operator's engagement configuration.
    pub(crate) fn from_config(cfg: &EngagementConfig) -> Self {
        Self::new(ApprovalThresholds::from_engagement_config(cfg))
    }

    /// Wrap explicit thresholds, enforcing the dual-approval floor.
    pub(crate) fn new(mut thresholds: ApprovalThresholds) -> Self {
        for (tier, slot) in [
            ("active_exploit", &mut thresholds.active_exploit),
            ("red_team", &mut thresholds.red_team),
        ] {
            if *slot < Self::DUAL_APPROVAL_FLOOR {
                tracing::warn!(
                    tier,
                    configured = *slot,
                    floor = Self::DUAL_APPROVAL_FLOOR,
                    "engagement approval threshold below the dual-approval floor; clamping"
                );
                *slot = Self::DUAL_APPROVAL_FLOOR;
            }
        }
        Self { thresholds }
    }

    /// Unique approvals required before an engagement with this ceiling
    /// may activate, or `None` when activation is single-operator.
    pub(crate) fn required_approvals(&self, intensity: ScanIntensity) -> Option<u32> {
        let configured = self.thresholds.for_intensity(intensity);
        if intensity.requires_dual_approval() {
            Some(configured.max(Self::DUAL_APPROVAL_FLOOR))
        } else if configured >= 2 {
            Some(configured)
        } else {
            None
        }
    }
}

impl Default for ActivationGate {
    /// Strictest built-in chain (anchored at `passive`): `ActiveExploit`
    /// needs 2, `RedTeam` 3. Used by tests and callers without config.
    fn default() -> Self {
        Self::new(ApprovalThresholds {
            theoretical: 1,
            passive_validation: 1,
            safe_interactive: 1,
            active_exploit: 2,
            red_team: 3,
        })
    }
}

// ----- Audit hook ---------------------------------------------------------

/// Audit sink for engagement approval-ledger events.
///
/// Every event is emitted as a structured `tracing` record on target
/// `audit.engagement` and, when a recorder is wired (the composition root
/// always does), appended to the shared hash-chained sx-audit trail — the
/// same sink the `/v1/audit*` query endpoints read. An append failure is
/// logged but never undoes the already-persisted ledger change.
#[derive(Clone, Default)]
pub(crate) struct EngagementAudit {
    recorder: Option<Arc<RecordAuditEventUseCase>>,
}

impl std::fmt::Debug for EngagementAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngagementAudit")
            .field("chained", &self.recorder.is_some())
            .finish()
    }
}

impl EngagementAudit {
    pub(crate) fn new(recorder: Option<Arc<RecordAuditEventUseCase>>) -> Self {
        Self { recorder }
    }

    async fn record_kill_switch(
        &self,
        tenant_id: TenantId,
        t: &KillSwitchTrigger,
        action: AuditAction,
    ) {
        tracing::info!(target: "audit.kill_switch", %tenant_id, actor = %t.actor, ?action, "kill switch");
        let Some(recorder) = self.recorder.as_ref() else {
            return;
        };
        let evt = NewAuditEvent {
            tenant_id,
            actor: Actor {
                kind: ActorKind::User,
                id: t.actor.clone(),
                ip: None,
                user_agent: None,
            },
            action,
            resource_kind: "kill_switch".to_owned(),
            resource_id: tenant_id.to_string(),
            before: None,
            after: Some(serde_json::json!({ "reason": t.reason })),
            request_id: String::new(),
            ts: None,
        };
        if let Err(err) = recorder.record(evt).await {
            tracing::warn!(target: "audit.kill_switch", error = %err, "sx-audit append failed");
        }
    }

    async fn record(
        &self,
        e: &Engagement,
        actor: &str,
        action: AuditAction,
        after: serde_json::Value,
    ) {
        tracing::info!(
            target: "audit.engagement",
            tenant_id = %e.tenant_id,
            engagement_id = %e.id,
            actor = %actor,
            action = ?action,
            detail = %after,
            "engagement audit event"
        );
        let Some(recorder) = self.recorder.as_ref() else {
            return;
        };
        let evt = NewAuditEvent {
            tenant_id: e.tenant_id,
            actor: Actor {
                kind: ActorKind::User,
                id: actor.to_owned(),
                ip: None,
                user_agent: None,
            },
            action,
            resource_kind: "engagement".to_owned(),
            resource_id: e.id.to_string(),
            before: None,
            after: Some(after),
            request_id: String::new(),
            ts: None,
        };
        if let Err(err) = recorder.record(evt).await {
            tracing::warn!(
                target: "audit.engagement",
                error = %err,
                engagement_id = %e.id,
                "sx-audit append failed for engagement event; change still applied"
            );
        }
    }
}

/// Build the engagement bundle. The repository is process-local; the kill
/// switch may be Redis-backed when `external_kill_switch` is `Some`,
/// otherwise an in-process [`InMemoryKillSwitch`] is used.
///
/// `gate` carries the operator-configured approval thresholds (see
/// [`ActivationGate`]); `audit` receives approval-ledger events; `ownership`
/// decides whether the tenant controls the targets in scope.
pub(crate) async fn build(
    external_kill_switch: Option<Arc<dyn KillSwitch>>,
    repo: Arc<dyn EngagementRepository>,
    gate: ActivationGate,
    audit: EngagementAudit,
    ownership: Arc<DomainVerifier>,
    docs: Arc<dyn DocStore>,
) -> anyhow::Result<EngagementBundle> {
    let clock = Arc::new(SystemClock);
    let create_uc = Arc::new(CreateEngagementUseCase::new(
        Arc::clone(&repo),
        Arc::clone(&clock) as Arc<dyn sx_engagement::service::clock::Clock>,
    ));
    let kill_switch: Arc<dyn KillSwitch> = external_kill_switch
        .unwrap_or_else(|| Arc::new(InMemoryKillSwitch::new()) as Arc<dyn KillSwitch>);
    let trigger_uc = Arc::new(TriggerKillSwitchUseCase::new(Arc::clone(&kill_switch)));

    let switch = KillSwitchAdapter {
        trigger: trigger_uc,
        inner: Arc::clone(&kill_switch),
        docs: Docs::new(docs, "kill_switch", 1),
        audit: audit.clone(),
        lock: tokio::sync::Mutex::new(()),
    };
    switch.restore().await?;

    let transitions: Arc<dyn EngagementTransitionPort> = Arc::new(EngagementTransitionAdapter {
        repo: Arc::clone(&repo),
        gate,
        audit: audit.clone(),
        ownership,
    });

    Ok(EngagementBundle {
        service: Arc::new(EngagementAdapter {
            create_uc,
            repo: Arc::clone(&repo),
            gate,
            audit,
        }),
        transitions,
        kill_switch: Arc::new(switch),
        repo: Arc::clone(&repo),
        kill_switch_concrete: kill_switch,
    })
}

// ----- EngagementServicePort impl ----------------------------------------

struct EngagementAdapter {
    create_uc: Arc<CreateEngagementUseCase>,
    repo: Arc<dyn EngagementRepository>,
    gate: ActivationGate,
    audit: EngagementAudit,
}

#[async_trait]
impl EngagementServicePort for EngagementAdapter {
    async fn create(
        &self,
        tenant_id: &str,
        actor: &str,
        req: CreateEngagementView,
    ) -> Result<EngagementView, EngagementPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let scope = parse_scope(&req.scopes)?;
        if scope.is_empty() {
            return Err(EngagementPortError::Invalid("scope is empty".into()));
        }
        let now = OffsetDateTime::now_utc();
        // Default window: now → +24h. The View has no window field today; the
        // request body schema in Phase 1.5 will carry explicit dates.
        let window_end = now + Duration::from_secs(60 * 60 * 24);

        // Default ceiling when the caller omits `max_intensity`:
        // `SafeInteractive` permits the Enumeration phase (low-rate,
        // non-mutating probes) so a freshly-created engagement can actually
        // produce findings. `ActiveExploit` / `RedTeam` are never defaulted —
        // they require an explicit opt-in on the request AND satisfying the
        // dual-approval gate before `activate` will succeed.
        let max_intensity = req
            .max_intensity
            .map_or(ScanIntensity::SafeInteractive, intensity_from_view);

        let request = CreateEngagementRequest {
            tenant_id: tenant,
            name: req.name,
            scope,
            window_start: now,
            window_end,
            max_intensity,
            // Four-eyes: the authenticated creator can never approve this
            // engagement (see `Engagement::record_approval`).
            created_by: Some(actor.trim().to_owned()).filter(|a| !a.is_empty()),
        };
        let resp = self.create_uc.execute(request).await.map_err(domain_err)?;
        let engagement = self
            .repo
            .find_by_id(tenant, resp.engagement_id)
            .await
            .map_err(|e| EngagementPortError::Internal(e.to_string()))?
            .ok_or_else(|| {
                EngagementPortError::Internal("engagement disappeared after create".into())
            })?;
        Ok(to_view(&engagement, req.description, &self.gate))
    }

    async fn list(
        &self,
        tenant_id: &str,
        offset: u64,
        limit: u32,
    ) -> Result<Vec<EngagementView>, EngagementPortError> {
        let tenant = parse_tenant(tenant_id)?;
        Ok(self
            .repo
            .list(tenant, offset, limit)
            .await
            .map_err(|e| EngagementPortError::Internal(e.to_string()))?
            .into_iter()
            .map(|e| to_view(&e, None, &self.gate))
            .collect())
    }

    async fn get(&self, tenant_id: &str, id: &str) -> Result<EngagementView, EngagementPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let eid = parse_engagement_id(id)?;
        let maybe = self
            .repo
            .find_by_id(tenant, eid)
            .await
            .map_err(|e| EngagementPortError::Internal(e.to_string()))?;
        maybe
            .map(|e| to_view(&e, None, &self.gate))
            .ok_or(EngagementPortError::NotFound)
    }

    /// Patch name / scope / intensity ceiling.
    ///
    /// Scope and ceiling are authorization-relevant: they may only change
    /// while the engagement is `Draft` (409 otherwise), and any actual
    /// change discards the approval ledger so a re-scoped engagement can
    /// never activate on approvals granted for a different scope or tier.
    /// `status` is ignored (transitions have dedicated endpoints) and
    /// `description` is not persisted on the aggregate.
    async fn update(
        &self,
        tenant_id: &str,
        id: &str,
        actor: &str,
        req: UpdateEngagementView,
    ) -> Result<EngagementView, EngagementPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let eid = parse_engagement_id(id)?;
        let mut engagement = self
            .repo
            .find_by_id(tenant, eid)
            .await
            .map_err(domain_err)?
            .ok_or(EngagementPortError::NotFound)?;
        let now = OffsetDateTime::now_utc();

        let mut renamed = false;
        if let Some(name) = req.name.as_deref() {
            let name = name.trim();
            if name.is_empty() {
                return Err(EngagementPortError::Invalid(
                    "engagement name is empty".into(),
                ));
            }
            if name != engagement.name {
                engagement.name = name.to_owned();
                renamed = true;
            }
        }

        let new_scope = req.scopes.as_deref().map(parse_scope).transpose()?;
        let new_intensity = req.max_intensity.map(intensity_from_view);
        let before_scope: Vec<String> = engagement.scope.iter().map(scope_to_string).collect();
        let before_intensity = engagement.max_intensity;
        let cleared = engagement
            .amend_authorization(new_scope, new_intensity, now)
            .map_err(|e| match e {
                EngagementError::InvalidStateTransition { from, .. } => {
                    EngagementPortError::Conflict(format!(
                        "scope and max_intensity can only be changed while the engagement \
                         is in draft (status: {from})"
                    ))
                }
                other => domain_err(other),
            })?;
        let rescoped = engagement.max_intensity != before_intensity || cleared > 0 || {
            let after: Vec<String> = engagement.scope.iter().map(scope_to_string).collect();
            after != before_scope
        };

        if renamed || rescoped {
            engagement.updated_at = now;
            self.repo.update(&engagement).await.map_err(domain_err)?;
        }
        if rescoped {
            self.audit
                .record(
                    &engagement,
                    actor,
                    AuditAction::ScopeMutated,
                    serde_json::json!({
                        "scopes_before": before_scope,
                        "scopes_after": engagement.scope.iter().map(scope_to_string).collect::<Vec<_>>(),
                        "max_intensity_before": before_intensity.to_string(),
                        "max_intensity_after": engagement.max_intensity.to_string(),
                        "approvals_cleared": cleared,
                    }),
                )
                .await;
        }
        Ok(to_view(&engagement, None, &self.gate))
    }
}

// ----- KillSwitchPort impl ------------------------------------------------

const KILL_SWITCH_DOC: &str = "state";

struct KillSwitchAdapter {
    trigger: Arc<TriggerKillSwitchUseCase>,
    inner: Arc<dyn KillSwitch>,
    /// Durable state per tenant; the switch itself may live in memory.
    docs: Docs<KillSwitchState>,
    audit: EngagementAudit,
    /// Orders concurrent trips and releases.
    lock: tokio::sync::Mutex<()>,
}

impl KillSwitchAdapter {
    /// Re-engage the switches that were tripped before a restart.
    async fn restore(&self) -> anyhow::Result<()> {
        for tenant in self.docs.tenants().await? {
            let saved = self.docs.get(&tenant, KILL_SWITCH_DOC).await?;
            if saved.is_some_and(|s| s.tripped) {
                let scope = KillSwitchScope::Tenant(TenantId::from_str(&tenant)?);
                self.trigger.execute(scope, KillReason::Manual).await?;
            }
        }
        Ok(())
    }

    async fn load(&self, tenant: &str) -> Result<KillSwitchState, EngagementPortError> {
        let saved = self.docs.get(tenant, KILL_SWITCH_DOC).await;
        Ok(saved.map_err(doc_err)?.unwrap_or_default())
    }

    async fn save(&self, tenant: &str, state: &KillSwitchState) -> Result<(), EngagementPortError> {
        let saved = self.docs.put(tenant, KILL_SWITCH_DOC, state).await;
        saved.map_err(doc_err)
    }
}

fn doc_err(e: impl std::fmt::Display) -> EngagementPortError {
    EngagementPortError::Dependency(e.to_string())
}

fn kill_switch_tenant(raw: &str) -> Result<TenantId, EngagementPortError> {
    TenantId::from_str(raw).map_err(|_| EngagementPortError::Invalid("tenant_id".into()))
}

#[async_trait]
impl KillSwitchPort for KillSwitchAdapter {
    async fn trip(&self, t: KillSwitchTrigger) -> Result<KillSwitchState, EngagementPortError> {
        let tenant = kill_switch_tenant(&t.tenant_id)?;
        let _guard = self.lock.lock().await;
        // Stop the scans first: a failing store must not keep them running.
        self.trigger
            .execute(KillSwitchScope::Tenant(tenant), KillReason::Manual)
            .await
            .map_err(domain_err)?;
        let state = KillSwitchState {
            tripped: true,
            reason: Some(t.reason.clone()),
            tripped_by: Some(t.actor.clone()),
            tripped_at: OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .ok(),
            release_requested_by: None,
        };
        let saved = self.save(&t.tenant_id, &state).await;
        self.audit
            .record_kill_switch(tenant, &t, AuditAction::KillSwitchTriggered)
            .await;
        saved.map(|()| state)
    }

    async fn release(&self, t: KillSwitchTrigger) -> Result<KillSwitchState, EngagementPortError> {
        let tenant = kill_switch_tenant(&t.tenant_id)?;
        let _guard = self.lock.lock().await;
        let mut state = self.load(&t.tenant_id).await?;
        if !state.tripped {
            return Err(EngagementPortError::Conflict(
                "the kill switch is not tripped".into(),
            ));
        }
        match state.release_requested_by.as_deref() {
            None => {
                state.release_requested_by = Some(t.actor.clone());
                self.save(&t.tenant_id, &state).await?;
                self.audit
                    .record_kill_switch(
                        tenant,
                        &t,
                        AuditAction::Custom {
                            code: "kill_switch_release_requested".into(),
                        },
                    )
                    .await;
                Ok(state)
            }
            Some(first) if first == t.actor => Err(EngagementPortError::Conflict(
                "a second person must confirm the release".into(),
            )),
            Some(_) => {
                // If clearing the switch fails, the trip is put back.
                let released = KillSwitchState::default();
                self.save(&t.tenant_id, &released).await?;
                if let Err(e) = self.inner.reset(KillSwitchScope::Tenant(tenant)).await {
                    self.save(&t.tenant_id, &state).await?;
                    return Err(domain_err(e));
                }
                self.audit
                    .record_kill_switch(tenant, &t, AuditAction::KillSwitchReleased)
                    .await;
                Ok(released)
            }
        }
    }

    async fn state(&self, tenant_id: &str) -> Result<KillSwitchState, EngagementPortError> {
        self.load(tenant_id).await
    }
}

// ----- EngagementTransitionPort impl --------------------------------------

/// Drives the four operator-triggered FSM transitions
/// (`pause` / `resume` / `abort` / `complete`) over the in-memory engagement
/// store.
///
/// The adapter reads the live aggregate, applies
/// [`Engagement::transition_to`], and persists the result. Illegal edges
/// surface from the domain as
/// [`EngagementError::InvalidStateTransition`] which this adapter maps onto
/// [`EngagementPortError::Forbidden`] — the HTTP layer renders that as
/// `403 Forbidden`.
struct EngagementTransitionAdapter {
    repo: Arc<dyn EngagementRepository>,
    gate: ActivationGate,
    audit: EngagementAudit,
    ownership: Arc<DomainVerifier>,
}

impl EngagementTransitionAdapter {
    /// Shared transition driver: load the engagement, attempt the FSM edge,
    /// persist, return the projection.
    async fn run_transition(
        &self,
        tenant_id: &str,
        engagement_id: &str,
        target: EngagementStatus,
    ) -> Result<EngagementView, EngagementPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let eid = parse_engagement_id(engagement_id)?;
        let mut engagement = self
            .repo
            .find_by_id(tenant, eid)
            .await
            .map_err(domain_err)?
            .ok_or(EngagementPortError::NotFound)?;
        let now = OffsetDateTime::now_utc();
        engagement
            .transition_to(target, now)
            .map_err(transition_err)?;
        if target == EngagementStatus::Active {
            // Both activate and resume pass here. DNS is slow, so re-read the
            // aggregate afterwards rather than overwrite a concurrent abort
            // or re-scope with the copy loaded above.
            self.ownership
                .ensure(tenant, &engagement.scope)
                .await
                .map_err(EngagementPortError::Conflict)?;
            let mut fresh = self
                .repo
                .find_by_id(tenant, eid)
                .await
                .map_err(domain_err)?
                .ok_or(EngagementPortError::NotFound)?;
            if fresh.scope != engagement.scope || fresh.max_intensity != engagement.max_intensity {
                return Err(EngagementPortError::Conflict(
                    "engagement changed while its targets were being verified; retry".into(),
                ));
            }
            fresh.transition_to(target, now).map_err(transition_err)?;
            engagement = fresh;
        }
        self.repo.update(&engagement).await.map_err(domain_err)?;
        Ok(to_view(&engagement, None, &self.gate))
    }
}

#[async_trait]
impl EngagementTransitionPort for EngagementTransitionAdapter {
    async fn activate(
        &self,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<EngagementView, EngagementPortError> {
        // The domain FSM allows Draft → Active (the "start" operation).
        // Unlike `resume` we do NOT require a prior Paused state; the raw
        // `transition_to` rejects any other source edge as
        // `InvalidStateTransition` → 403.
        //
        // Dual-approval gate: engagements whose ceiling is `ActiveExploit`
        // or `RedTeam` (`ScanIntensity::requires_dual_approval`) must carry
        // enough unique approvals (recorded via `POST .../approve`) before
        // they may go live. Thresholds come from the operator config via
        // `ActivationGate` (floor of 2 for those tiers). Lower tiers keep
        // single-operator activation (gated only by the
        // `engagements:transition` permission) unless the config raises
        // their threshold to 2+.
        let tenant = parse_tenant(tenant_id)?;
        let eid = parse_engagement_id(engagement_id)?;
        let current = self
            .repo
            .find_by_id(tenant, eid)
            .await
            .map_err(domain_err)?
            .ok_or(EngagementPortError::NotFound)?;
        check_activation_approvals(&current, &self.gate)?;
        self.run_transition(tenant_id, engagement_id, EngagementStatus::Active)
            .await
    }

    async fn pause(
        &self,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<EngagementView, EngagementPortError> {
        self.run_transition(tenant_id, engagement_id, EngagementStatus::Paused)
            .await
    }

    async fn resume(
        &self,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<EngagementView, EngagementPortError> {
        // The domain FSM allows both Draft → Active (the "start"
        // operation) and Paused → Active (the "resume" operation). For
        // the resume port we tighten this — only a previously-paused
        // engagement may be resumed; starting a Draft engagement is a
        // distinct operation handled by its own controller.
        let tenant = parse_tenant(tenant_id)?;
        let eid = parse_engagement_id(engagement_id)?;
        let current = self
            .repo
            .find_by_id(tenant, eid)
            .await
            .map_err(domain_err)?
            .ok_or(EngagementPortError::NotFound)?;
        if current.status != EngagementStatus::Paused {
            return Err(EngagementPortError::Forbidden);
        }
        self.run_transition(tenant_id, engagement_id, EngagementStatus::Active)
            .await
    }

    async fn abort(
        &self,
        tenant_id: &str,
        engagement_id: &str,
        reason: &str,
    ) -> Result<EngagementView, EngagementPortError> {
        // The reason is forwarded for auditing only. The HTTP surface
        // already enforced `1..=2000` chars via `EngagementAbortRequest`,
        // but we defend in depth in case a future caller bypasses the
        // controller (e.g. a sibling adapter calling this port directly).
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            return Err(EngagementPortError::Invalid(
                "abort reason must not be empty".into(),
            ));
        }
        if trimmed.len() > 2_000 {
            return Err(EngagementPortError::Invalid(
                "abort reason exceeds 2000 chars".into(),
            ));
        }
        // Phase 1.5: the in-memory engagement aggregate has no audit field
        // for the reason yet; record it on the tracing span so the operator
        // can correlate the abort with the audit pipeline once it lands.
        tracing::info!(
            tenant_id = %tenant_id,
            engagement_id = %engagement_id,
            reason_chars = trimmed.len(),
            "engagement abort requested"
        );
        self.run_transition(tenant_id, engagement_id, EngagementStatus::Aborted)
            .await
    }

    async fn complete(
        &self,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<EngagementView, EngagementPortError> {
        self.run_transition(tenant_id, engagement_id, EngagementStatus::Completed)
            .await
    }

    async fn domain_verification(
        &self,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<DomainVerificationView, EngagementPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let engagement = self
            .repo
            .find_by_id(tenant, parse_engagement_id(engagement_id)?)
            .await
            .map_err(domain_err)?
            .ok_or(EngagementPortError::NotFound)?;
        Ok(self.ownership.report(tenant, &engagement.scope).await)
    }

    async fn approve(
        &self,
        tenant_id: &str,
        engagement_id: &str,
        approver: &str,
    ) -> Result<EngagementView, EngagementPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let eid = parse_engagement_id(engagement_id)?;
        // Only human IAM principals (UUID subjects) can sign off;
        // machine-client tokens (`client:<id>`) are refused outright.
        let Ok(approver_id) = UserId::from_str(approver.trim()) else {
            tracing::warn!(
                target: "audit.engagement",
                tenant_id = %tenant_id,
                engagement_id = %engagement_id,
                "approval refused: principal is not a human user id"
            );
            return Err(EngagementPortError::Forbidden);
        };
        // Tenant-scoped lookup: another tenant's engagement is NotFound.
        let mut engagement = self
            .repo
            .find_by_id(tenant, eid)
            .await
            .map_err(domain_err)?
            .ok_or(EngagementPortError::NotFound)?;
        let now = OffsetDateTime::now_utc();
        if let Err(e) = engagement.record_approval(approver_id, now) {
            tracing::warn!(
                target: "audit.engagement",
                tenant_id = %engagement.tenant_id,
                engagement_id = %engagement.id,
                approver = %approver_id,
                reason = %e,
                "engagement approval refused"
            );
            return Err(domain_err(e));
        }
        self.repo.update(&engagement).await.map_err(domain_err)?;
        let have = engagement.unique_approver_count();
        let need = self.gate.required_approvals(engagement.max_intensity);
        self.audit
            .record(
                &engagement,
                &approver_id.to_string(),
                AuditAction::Custom {
                    code: "engagement.approved".to_owned(),
                },
                serde_json::json!({
                    "approver": approver_id.to_string(),
                    "max_intensity": engagement.max_intensity.to_string(),
                    "approvals": have,
                    "approvals_required": need,
                }),
            )
            .await;
        Ok(to_view(&engagement, None, &self.gate))
    }
}

/// Refuse activation of an approval-gated engagement whose approval
/// ledger is short. Returns a descriptive `Conflict` (HTTP 409) so the
/// dashboard can show the operator *why* the engagement did not start.
fn check_activation_approvals(
    e: &Engagement,
    gate: &ActivationGate,
) -> Result<(), EngagementPortError> {
    let Some(required_count) = gate.required_approvals(e.max_intensity) else {
        return Ok(());
    };
    let policy = ApprovalPolicy { required_count };
    if policy.met(&e.approvals) {
        return Ok(());
    }
    let have = e.unique_approver_count();
    tracing::warn!(
        tenant_id = %e.tenant_id,
        engagement_id = %e.id,
        intensity = %e.max_intensity,
        have,
        need = policy.required_count,
        "activation denied: approvals insufficient"
    );
    Err(EngagementPortError::Conflict(format!(
        "activation of a {} engagement requires {} unique approvals ({have} on file)",
        e.max_intensity, policy.required_count
    )))
}

/// Map domain errors raised during a transition.
///
/// `InvalidStateTransition` is the FSM-violation signal — surface it as
/// [`EngagementPortError::Forbidden`] so the HTTP layer renders `403`.
fn transition_err(e: EngagementError) -> EngagementPortError {
    match e {
        EngagementError::InvalidStateTransition { from, to } => {
            // The port's `Forbidden` variant does not carry a payload, so
            // we surface the detail via `Conflict` semantics in logs but
            // still map onto `Forbidden` per the spec ("State-machine
            // violations → 403 Forbidden with descriptive message"). The
            // descriptive message lives on the tracing span.
            tracing::warn!(
                from = %from,
                to = %to,
                "engagement state-machine transition rejected"
            );
            EngagementPortError::Forbidden
        }
        other => domain_err(other),
    }
}

// ----- In-memory EngagementRepository ------------------------------------

#[derive(Debug, Default)]
pub(crate) struct InMemoryEngagementRepository {
    rows: Mutex<HashMap<(TenantId, EngagementId), Engagement>>,
}

impl InMemoryEngagementRepository {
    pub(crate) fn list(&self, tenant: TenantId, offset: u64, limit: u32) -> Vec<Engagement> {
        let Ok(g) = self.rows.lock() else {
            return Vec::new();
        };
        g.iter()
            .filter(|((t, _), _)| *t == tenant)
            .map(|(_, e)| e.clone())
            .skip(offset as usize)
            .take(limit as usize)
            .collect()
    }

    /// Insert a pre-built [`Engagement`] directly into the store. Used by
    /// the demo seeder (`adapters::seed`) at startup. Silently no-ops if
    /// the mutex is poisoned — see [`crate::adapters::repository::InMemoryAssets::seed_one`]
    /// for the rationale.
    pub(crate) fn seed_one(&self, engagement: Engagement) {
        if let Ok(mut g) = self.rows.lock() {
            g.insert((engagement.tenant_id, engagement.id), engagement);
        }
    }

    /// Emptiness probe used by the demo-seed gate in
    /// [`crate::adapters::build_app_state`]. Returns `true` when the
    /// repository holds zero engagement rows across all tenants. A
    /// poisoned mutex is treated as "non-empty" so the gate fails closed
    /// — re-running the seeder against an unknown state would be worse
    /// than skipping it.
    pub(crate) fn is_empty(&self) -> bool {
        self.rows.lock().is_ok_and(|g| g.is_empty())
    }
}

#[async_trait]
impl EngagementRepository for InMemoryEngagementRepository {
    async fn create(&self, engagement: &Engagement) -> Result<(), EngagementError> {
        let mut g = self
            .rows
            .lock()
            .map_err(|_| EngagementError::internal("repo poisoned"))?;
        g.insert((engagement.tenant_id, engagement.id), engagement.clone());
        Ok(())
    }

    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: EngagementId,
    ) -> Result<Option<Engagement>, EngagementError> {
        let g = self
            .rows
            .lock()
            .map_err(|_| EngagementError::internal("repo poisoned"))?;
        Ok(g.get(&(tenant_id, id)).cloned())
    }

    async fn update(&self, engagement: &Engagement) -> Result<(), EngagementError> {
        let mut g = self
            .rows
            .lock()
            .map_err(|_| EngagementError::internal("repo poisoned"))?;
        if g.contains_key(&(engagement.tenant_id, engagement.id)) {
            g.insert((engagement.tenant_id, engagement.id), engagement.clone());
            Ok(())
        } else {
            Err(EngagementError::Repository("not found".into()))
        }
    }

    async fn list(
        &self,
        tenant_id: TenantId,
        offset: u64,
        limit: u32,
    ) -> Result<Vec<Engagement>, EngagementError> {
        // Inherent `list` (Vec) shadows the trait method here, so this is
        // not recursive.
        Ok(self.list(tenant_id, offset, limit))
    }
}

// ----- Conversion helpers -------------------------------------------------

fn parse_tenant(s: &str) -> Result<TenantId, EngagementPortError> {
    let id = uuid::Uuid::from_str(s)
        .map_err(|_| EngagementPortError::Invalid("invalid tenant id".into()))?;
    Ok(TenantId::from_uuid(id))
}

fn parse_engagement_id(s: &str) -> Result<EngagementId, EngagementPortError> {
    let id = uuid::Uuid::from_str(s)
        .map_err(|_| EngagementPortError::Invalid("invalid engagement id".into()))?;
    Ok(EngagementId::from_uuid(id))
}

fn parse_scope(scopes: &[String]) -> Result<Vec<ScopeTarget>, EngagementPortError> {
    let mut out = Vec::with_capacity(scopes.len());
    for s in scopes {
        let target = if let Ok(net) = s.parse::<ipnet::IpNet>() {
            ScopeTarget::Cidr(net)
        } else if let Ok(ip) = s.trim().parse::<std::net::IpAddr>() {
            // Kept apart from host names: an address stored as a domain
            // matches no address target and escapes CIDR denylist entries.
            match ip {
                std::net::IpAddr::V4(v4) => ScopeTarget::IpV4(v4),
                std::net::IpAddr::V6(v6) => ScopeTarget::IpV6(v6),
            }
        } else if let Ok(url) = url::Url::parse(s) {
            ScopeTarget::Url(url)
        } else {
            ScopeTarget::Domain(s.clone())
        };
        out.push(target);
    }
    Ok(out)
}

/// Domain → wire projection, including the approval ledger and the number
/// of approvals the activation gate requires for this ceiling.
pub(crate) fn to_view(
    e: &Engagement,
    description: Option<String>,
    gate: &ActivationGate,
) -> EngagementView {
    EngagementView {
        id: e.id.to_string(),
        tenant_id: e.tenant_id.to_string(),
        name: e.name.clone(),
        description,
        scopes: e.scope.iter().map(scope_to_string).collect(),
        status: status_to_string(e.status).to_owned(),
        max_intensity: Some(intensity_to_view(e.max_intensity)),
        created_by: e.created_by.clone(),
        approvals: e
            .approvals
            .iter()
            .map(|a| EngagementApprovalView {
                approver: a.approver.to_string(),
                approved_at: a
                    .approved_at
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_else(|_| a.approved_at.to_string()),
            })
            .collect(),
        approvals_required: gate.required_approvals(e.max_intensity),
        created_at: e.created_at.to_string(),
        updated_at: e.updated_at.to_string(),
    }
}

pub(crate) fn scope_to_string(t: &ScopeTarget) -> String {
    match t {
        ScopeTarget::Cidr(net) => net.to_string(),
        ScopeTarget::IpV4(ip) => ip.to_string(),
        ScopeTarget::IpV6(ip) => ip.to_string(),
        ScopeTarget::Domain(d) => d.clone(),
        ScopeTarget::Url(u) => u.to_string(),
        ScopeTarget::Arn(a) | ScopeTarget::RepoUrl(a) => a.clone(),
    }
}

/// Wire → domain intensity. Variant-for-variant; the wire enum mirrors
/// [`ScanIntensity`] including its `snake_case` names.
pub(crate) const fn intensity_from_view(v: EngagementIntensityView) -> ScanIntensity {
    match v {
        EngagementIntensityView::Theoretical => ScanIntensity::Theoretical,
        EngagementIntensityView::PassiveValidation => ScanIntensity::PassiveValidation,
        EngagementIntensityView::SafeInteractive => ScanIntensity::SafeInteractive,
        EngagementIntensityView::ActiveExploit => ScanIntensity::ActiveExploit,
        EngagementIntensityView::RedTeam => ScanIntensity::RedTeam,
    }
}

/// Domain → wire intensity.
pub(crate) const fn intensity_to_view(i: ScanIntensity) -> EngagementIntensityView {
    match i {
        ScanIntensity::Theoretical => EngagementIntensityView::Theoretical,
        ScanIntensity::PassiveValidation => EngagementIntensityView::PassiveValidation,
        ScanIntensity::SafeInteractive => EngagementIntensityView::SafeInteractive,
        ScanIntensity::ActiveExploit => EngagementIntensityView::ActiveExploit,
        ScanIntensity::RedTeam => EngagementIntensityView::RedTeam,
    }
}

pub(crate) const fn status_to_string(s: EngagementStatus) -> &'static str {
    match s {
        EngagementStatus::Draft => "draft",
        EngagementStatus::Active => "active",
        EngagementStatus::Paused => "paused",
        EngagementStatus::Completed => "completed",
        EngagementStatus::Aborted => "aborted",
    }
}

fn domain_err(e: EngagementError) -> EngagementPortError {
    match e {
        EngagementError::InvalidInput(m) => EngagementPortError::Invalid(m),
        EngagementError::Repository(m) => EngagementPortError::Dependency(m),
        EngagementError::Internal(m) => EngagementPortError::Internal(m),
        EngagementError::ApprovalRejected(m) => EngagementPortError::Conflict(m),
        other => EngagementPortError::Internal(other.to_string()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use sx_engagement::model::window::TimeWindow;

    async fn switch(docs: &Arc<dyn DocStore>) -> (KillSwitchAdapter, Arc<dyn KillSwitch>) {
        let inner: Arc<dyn KillSwitch> = Arc::new(InMemoryKillSwitch::new());
        let adapter = KillSwitchAdapter {
            trigger: Arc::new(TriggerKillSwitchUseCase::new(Arc::clone(&inner))),
            inner: Arc::clone(&inner),
            docs: Docs::new(Arc::clone(docs), "kill_switch", 1),
            audit: EngagementAudit::default(),
            lock: tokio::sync::Mutex::new(()),
        };
        adapter.restore().await.unwrap();
        (adapter, inner)
    }

    #[tokio::test]
    async fn kill_switch_is_per_tenant_durable_and_released_by_two_people() {
        let docs: Arc<dyn DocStore> = Arc::new(super::super::doc_store::MemoryDocStore::default());
        let t = |actor: &str| KillSwitchTrigger {
            tenant_id: fixed_tenant().to_string(),
            actor: actor.into(),
            reason: "incident".into(),
        };
        let mine = KillSwitchScope::Tenant(fixed_tenant());
        let (first, inner) = switch(&docs).await;
        assert!(first.release(t("alice")).await.is_err());
        first.trip(t("alice")).await.unwrap();
        assert!(inner.is_tripped(mine).await.unwrap());
        let other = KillSwitchScope::Tenant(TenantId::new());
        assert!(!inner.is_tripped(other).await.unwrap());

        // A new process starts stopped.
        let (again, inner) = switch(&docs).await;
        assert!(inner.is_tripped(mine).await.unwrap());
        let seen = again.state(&fixed_tenant().to_string()).await.unwrap();
        assert_eq!(seen.reason.as_deref(), Some("incident"));

        assert!(again.release(t("alice")).await.unwrap().tripped);
        assert!(again.release(t("alice")).await.is_err());
        assert!(inner.is_tripped(mine).await.unwrap());
        assert!(!again.release(t("bob")).await.unwrap().tripped);
        assert!(!inner.is_tripped(mine).await.unwrap());
        let (_, inner) = switch(&docs).await;
        assert!(!inner.is_tripped(mine).await.unwrap());
    }

    fn build_mem(
        repo: Arc<dyn EngagementRepository>,
        gate: ActivationGate,
        audit: EngagementAudit,
    ) -> EngagementBundle {
        let docs = Arc::new(super::super::doc_store::MemoryDocStore::default());
        let built = build(None, repo, gate, audit, no_ownership_check(), docs);
        futures::executor::block_on(built).unwrap()
    }

    fn fixed_tenant() -> TenantId {
        TenantId::from_uuid(uuid::Uuid::parse_str("01010101-0101-0101-0101-010101010101").unwrap())
    }

    fn fixed_engagement_id() -> EngagementId {
        EngagementId::from_uuid(
            uuid::Uuid::parse_str("e0000001-0000-0000-0000-000000000000").unwrap(),
        )
    }

    fn sample_engagement() -> Engagement {
        let now = OffsetDateTime::UNIX_EPOCH;
        let window = TimeWindow::new(now, now + time::Duration::hours(2)).unwrap();
        Engagement::new_draft(
            fixed_engagement_id(),
            fixed_tenant(),
            "Seeded Pentest",
            vec![ScopeTarget::Domain("example.com".into())],
            window,
            ScanIntensity::SafeInteractive,
            now,
        )
        .unwrap()
    }

    #[test]
    fn inmemory_engagement_seed_one_appears_in_list() {
        let repo = InMemoryEngagementRepository::default();
        repo.seed_one(sample_engagement());
        let items = repo.list(fixed_tenant(), 0, 100);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, fixed_engagement_id());
        assert_eq!(items[0].name, "Seeded Pentest");
    }

    /// SX-REVIEW-002 / M2 — the demo-seed gate in
    /// [`crate::adapters::build_app_state`] uses `is_empty()` to decide
    /// whether to call `seed::run`. A fresh repository must report
    /// empty so the gate proceeds; once `seed_one` lands a row it
    /// must report non-empty so a second boot is a no-op. This test
    /// pins both halves of that contract.
    #[test]
    fn is_empty_flips_after_seed_one() {
        let repo = InMemoryEngagementRepository::default();
        assert!(
            repo.is_empty(),
            "fresh InMemoryEngagementRepository must report empty so \
             the demo seed gate proceeds on first boot",
        );
        repo.seed_one(sample_engagement());
        assert!(
            !repo.is_empty(),
            "after a single seed_one the repository must report \
             non-empty so the demo seed gate short-circuits on \
             subsequent boots",
        );
    }

    // -----------------------------------------------------------------
    // EngagementTransitionAdapter — state-machine matrix
    //
    // We exercise each starting state (Draft, Active, Paused, Completed,
    // Aborted) against each operator transition (pause / resume / abort /
    // complete). Valid edges return `EngagementView`; invalid edges
    // surface as `EngagementPortError::Forbidden`.
    // -----------------------------------------------------------------

    /// Construct an [`EngagementTransitionAdapter`] backed by an in-memory
    /// repo containing a single engagement pinned to the given starting
    /// status.
    fn no_ownership_check() -> Arc<DomainVerifier> {
        use crate::adapters::domain_verification::tests::{verifier, Zone};
        Arc::new(verifier(false, &Arc::new(Zone::default())))
    }

    #[tokio::test]
    async fn activate_and_resume_require_proof_of_control() {
        use crate::adapters::domain_verification::tests::{verifier, Zone};
        for (status, resume) in [
            (EngagementStatus::Draft, false),
            (EngagementStatus::Paused, true),
        ] {
            let (mut adapter, tenant, id) = adapter_at(status);
            let zone = Arc::new(Zone::default());
            adapter.ownership = Arc::new(verifier(true, &zone));
            let go = || async {
                if resume {
                    adapter.resume(&tenant, &id).await
                } else {
                    adapter.activate(&tenant, &id).await
                }
            };
            assert!(matches!(
                go().await.unwrap_err(),
                EngagementPortError::Conflict(m) if m.contains("ownership not verified")
            ));
            let report = adapter.domain_verification(&tenant, &id).await.unwrap();
            assert!(report.required && !report.satisfied);
            for t in report.targets {
                if let (Some(name), Some(value)) = (t.record_name, t.record_value) {
                    zone.0.lock().unwrap().insert(name, value);
                }
            }
            assert_eq!(go().await.unwrap().status, "active");
        }
    }

    fn adapter_at(status: EngagementStatus) -> (EngagementTransitionAdapter, String, String) {
        let repo = Arc::new(InMemoryEngagementRepository::default());
        let mut e = sample_engagement();
        // Mutate the status field on the aggregate without going through
        // `transition_to` — we want a seeded fixture, not a domain event.
        e.status = status;
        repo.seed_one(e);
        let adapter = EngagementTransitionAdapter {
            repo: Arc::clone(&repo) as Arc<dyn EngagementRepository>,
            gate: ActivationGate::default(),
            audit: EngagementAudit::default(),
            ownership: no_ownership_check(),
        };
        (
            adapter,
            fixed_tenant().to_string(),
            fixed_engagement_id().to_string(),
        )
    }

    #[tokio::test]
    async fn pause_from_active_succeeds() {
        let (adapter, tenant, id) = adapter_at(EngagementStatus::Active);
        let view = adapter.pause(&tenant, &id).await.expect("pause active");
        assert_eq!(view.status, "paused");
    }

    #[tokio::test]
    async fn pause_from_draft_is_forbidden() {
        let (adapter, tenant, id) = adapter_at(EngagementStatus::Draft);
        let err = adapter.pause(&tenant, &id).await.unwrap_err();
        assert!(matches!(err, EngagementPortError::Forbidden));
    }

    #[tokio::test]
    async fn pause_from_paused_is_forbidden() {
        let (adapter, tenant, id) = adapter_at(EngagementStatus::Paused);
        assert!(matches!(
            adapter.pause(&tenant, &id).await.unwrap_err(),
            EngagementPortError::Forbidden
        ));
    }

    #[tokio::test]
    async fn pause_from_terminal_states_is_forbidden() {
        for s in [EngagementStatus::Completed, EngagementStatus::Aborted] {
            let (adapter, tenant, id) = adapter_at(s);
            assert!(matches!(
                adapter.pause(&tenant, &id).await.unwrap_err(),
                EngagementPortError::Forbidden
            ));
        }
    }

    #[tokio::test]
    async fn resume_from_paused_succeeds() {
        let (adapter, tenant, id) = adapter_at(EngagementStatus::Paused);
        let view = adapter.resume(&tenant, &id).await.expect("resume paused");
        assert_eq!(view.status, "active");
    }

    #[tokio::test]
    async fn resume_from_non_paused_is_forbidden() {
        for s in [
            EngagementStatus::Draft,
            EngagementStatus::Active,
            EngagementStatus::Completed,
            EngagementStatus::Aborted,
        ] {
            let (adapter, tenant, id) = adapter_at(s);
            assert!(matches!(
                adapter.resume(&tenant, &id).await.unwrap_err(),
                EngagementPortError::Forbidden
            ));
        }
    }

    #[tokio::test]
    async fn complete_from_active_succeeds() {
        let (adapter, tenant, id) = adapter_at(EngagementStatus::Active);
        let view = adapter.complete(&tenant, &id).await.expect("complete");
        assert_eq!(view.status, "completed");
    }

    #[tokio::test]
    async fn complete_from_non_active_is_forbidden() {
        for s in [
            EngagementStatus::Draft,
            EngagementStatus::Paused,
            EngagementStatus::Completed,
            EngagementStatus::Aborted,
        ] {
            let (adapter, tenant, id) = adapter_at(s);
            assert!(matches!(
                adapter.complete(&tenant, &id).await.unwrap_err(),
                EngagementPortError::Forbidden
            ));
        }
    }

    #[tokio::test]
    async fn abort_from_draft_active_paused_succeeds() {
        for s in [
            EngagementStatus::Draft,
            EngagementStatus::Active,
            EngagementStatus::Paused,
        ] {
            let (adapter, tenant, id) = adapter_at(s);
            let view = adapter
                .abort(&tenant, &id, "kill it")
                .await
                .expect("abort allowed");
            assert_eq!(view.status, "aborted");
        }
    }

    #[tokio::test]
    async fn abort_from_terminal_states_is_forbidden() {
        for s in [EngagementStatus::Completed, EngagementStatus::Aborted] {
            let (adapter, tenant, id) = adapter_at(s);
            assert!(matches!(
                adapter.abort(&tenant, &id, "x").await.unwrap_err(),
                EngagementPortError::Forbidden
            ));
        }
    }

    #[tokio::test]
    async fn abort_rejects_empty_reason() {
        let (adapter, tenant, id) = adapter_at(EngagementStatus::Active);
        let err = adapter.abort(&tenant, &id, "   ").await.unwrap_err();
        assert!(matches!(err, EngagementPortError::Invalid(_)));
    }

    #[tokio::test]
    async fn abort_rejects_overlong_reason() {
        let (adapter, tenant, id) = adapter_at(EngagementStatus::Active);
        let big = "x".repeat(2_001);
        let err = adapter.abort(&tenant, &id, &big).await.unwrap_err();
        assert!(matches!(err, EngagementPortError::Invalid(_)));
    }

    #[tokio::test]
    async fn transitions_against_missing_engagement_are_not_found() {
        let repo = Arc::new(InMemoryEngagementRepository::default());
        let adapter = EngagementTransitionAdapter {
            repo: Arc::clone(&repo) as Arc<dyn EngagementRepository>,
            gate: ActivationGate::default(),
            audit: EngagementAudit::default(),
            ownership: no_ownership_check(),
        };
        let tenant = fixed_tenant().to_string();
        let id = fixed_engagement_id().to_string();
        assert!(matches!(
            adapter.pause(&tenant, &id).await.unwrap_err(),
            EngagementPortError::NotFound
        ));
        assert!(matches!(
            adapter.resume(&tenant, &id).await.unwrap_err(),
            EngagementPortError::NotFound
        ));
        assert!(matches!(
            adapter.complete(&tenant, &id).await.unwrap_err(),
            EngagementPortError::NotFound
        ));
        assert!(matches!(
            adapter.abort(&tenant, &id, "r").await.unwrap_err(),
            EngagementPortError::NotFound
        ));
    }

    // -----------------------------------------------------------------
    // Create — `max_intensity` threading (POST /v1/engagements adapter)
    // -----------------------------------------------------------------

    fn service_with_repo() -> (
        Arc<dyn EngagementServicePort>,
        Arc<dyn EngagementRepository>,
    ) {
        let repo: Arc<dyn EngagementRepository> = Arc::new(InMemoryEngagementRepository::default());
        let bundle = build_mem(
            Arc::clone(&repo),
            ActivationGate::default(),
            EngagementAudit::default(),
        );
        (bundle.service, repo)
    }

    fn create_body(max_intensity: Option<EngagementIntensityView>) -> CreateEngagementView {
        CreateEngagementView {
            name: "Q4 pentest".into(),
            description: None,
            scopes: vec!["example.com".into()],
            max_intensity,
        }
    }

    async fn stored_ceiling(
        repo: &Arc<dyn EngagementRepository>,
        view: &EngagementView,
    ) -> ScanIntensity {
        let tenant = parse_tenant(&view.tenant_id).unwrap();
        let eid = parse_engagement_id(&view.id).unwrap();
        repo.find_by_id(tenant, eid)
            .await
            .unwrap()
            .expect("engagement persisted")
            .max_intensity
    }

    #[tokio::test]
    async fn create_without_max_intensity_defaults_to_safe_interactive() {
        let (svc, repo) = service_with_repo();
        let view = svc
            .create(&fixed_tenant().to_string(), CREATOR, create_body(None))
            .await
            .expect("create");
        assert_eq!(view.status, "draft");
        assert_eq!(
            view.max_intensity,
            Some(EngagementIntensityView::SafeInteractive)
        );
        assert_eq!(
            stored_ceiling(&repo, &view).await,
            ScanIntensity::SafeInteractive
        );
    }

    #[tokio::test]
    async fn create_with_explicit_max_intensity_is_stored() {
        for (wire, domain) in [
            (
                EngagementIntensityView::Theoretical,
                ScanIntensity::Theoretical,
            ),
            (
                EngagementIntensityView::PassiveValidation,
                ScanIntensity::PassiveValidation,
            ),
            (
                EngagementIntensityView::ActiveExploit,
                ScanIntensity::ActiveExploit,
            ),
            (EngagementIntensityView::RedTeam, ScanIntensity::RedTeam),
        ] {
            let (svc, repo) = service_with_repo();
            let view = svc
                .create(
                    &fixed_tenant().to_string(),
                    CREATOR,
                    create_body(Some(wire)),
                )
                .await
                .expect("create");
            assert_eq!(view.max_intensity, Some(wire));
            assert_eq!(stored_ceiling(&repo, &view).await, domain);
        }
    }

    #[test]
    fn intensity_mapping_round_trips() {
        for i in [
            ScanIntensity::Theoretical,
            ScanIntensity::PassiveValidation,
            ScanIntensity::SafeInteractive,
            ScanIntensity::ActiveExploit,
            ScanIntensity::RedTeam,
        ] {
            assert_eq!(intensity_from_view(intensity_to_view(i)), i);
            // Wire names must match the domain's serde names exactly.
            assert_eq!(
                serde_json::to_value(intensity_to_view(i)).unwrap(),
                serde_json::to_value(i).unwrap()
            );
        }
    }

    // -----------------------------------------------------------------
    // Activate — FSM + dual-approval gate
    // -----------------------------------------------------------------

    fn adapter_with(e: Engagement) -> (EngagementTransitionAdapter, String, String) {
        let repo = Arc::new(InMemoryEngagementRepository::default());
        let (tenant, id) = (e.tenant_id.to_string(), e.id.to_string());
        repo.seed_one(e);
        (
            EngagementTransitionAdapter {
                repo: Arc::clone(&repo) as Arc<dyn EngagementRepository>,
                gate: ActivationGate::default(),
                audit: EngagementAudit::default(),
                ownership: no_ownership_check(),
            },
            tenant,
            id,
        )
    }

    #[tokio::test]
    async fn activate_from_draft_succeeds_for_safe_interactive() {
        let (adapter, tenant, id) = adapter_at(EngagementStatus::Draft);
        let view = adapter.activate(&tenant, &id).await.expect("activate");
        assert_eq!(view.status, "active");
    }

    #[tokio::test]
    async fn activate_from_active_or_terminal_is_forbidden() {
        for s in [
            EngagementStatus::Active,
            EngagementStatus::Completed,
            EngagementStatus::Aborted,
        ] {
            let (adapter, tenant, id) = adapter_at(s);
            assert!(matches!(
                adapter.activate(&tenant, &id).await.unwrap_err(),
                EngagementPortError::Forbidden
            ));
        }
    }

    #[tokio::test]
    async fn activate_high_intensity_without_approvals_is_conflict() {
        for (intensity, need) in [
            (ScanIntensity::ActiveExploit, 2),
            (ScanIntensity::RedTeam, 3),
        ] {
            let mut e = sample_engagement();
            e.max_intensity = intensity;
            let (adapter, tenant, id) = adapter_with(e);
            let err = adapter.activate(&tenant, &id).await.unwrap_err();
            let msg = match err {
                EngagementPortError::Conflict(msg) => msg,
                other => format!("unexpected error variant: {other:?}"),
            };
            assert!(
                msg.contains(&format!("requires {need} unique approvals")),
                "expected Conflict naming {need} approvals, got: {msg}"
            );
        }
    }

    #[tokio::test]
    async fn activate_high_intensity_with_sufficient_approvals_succeeds() {
        use sx_core::value_object::ids::UserId;
        use sx_engagement::model::engagement::EngagementApproval;
        let mut e = sample_engagement();
        e.max_intensity = ScanIntensity::ActiveExploit;
        for _ in 0..2 {
            e.add_approval(EngagementApproval::new(
                UserId::new(),
                OffsetDateTime::UNIX_EPOCH,
            ))
            .unwrap();
        }
        let (adapter, tenant, id) = adapter_with(e);
        let view = adapter.activate(&tenant, &id).await.expect("activate");
        assert_eq!(view.status, "active");
        assert_eq!(
            view.max_intensity,
            Some(EngagementIntensityView::ActiveExploit)
        );
    }

    #[tokio::test]
    async fn invalid_uuid_tenant_is_invalid() {
        let (adapter, _, id) = adapter_at(EngagementStatus::Active);
        let err = adapter.pause("not-a-uuid", &id).await.unwrap_err();
        assert!(matches!(err, EngagementPortError::Invalid(_)));
    }
    // -----------------------------------------------------------------
    // Approvals — four-eyes ledger via the full bundle (create → approve
    // → activate), config thresholds + floor, re-scope clears approvals.
    // -----------------------------------------------------------------

    /// Subject of the principal that creates engagements in these tests.
    const CREATOR: &str = "0190f5c4-0000-7000-8000-00000000c0de";

    fn user() -> String {
        UserId::new().to_string()
    }

    struct Harness {
        bundle: EngagementBundle,
        sink: Arc<dyn sx_audit::service::sink::AuditSink>,
        tenant: String,
    }

    fn harness(gate: ActivationGate) -> Harness {
        let repo: Arc<dyn EngagementRepository> = Arc::new(InMemoryEngagementRepository::default());
        let sink = crate::adapters::audit_query::build(None).sink;
        let recorder = Arc::new(RecordAuditEventUseCase::new(Arc::clone(&sink)));
        let bundle = build_mem(repo, gate, EngagementAudit::new(Some(recorder)));
        Harness {
            bundle,
            sink,
            tenant: fixed_tenant().to_string(),
        }
    }

    impl Harness {
        async fn create(&self, intensity: EngagementIntensityView) -> EngagementView {
            self.bundle
                .service
                .create(&self.tenant, CREATOR, create_body(Some(intensity)))
                .await
                .expect("create")
        }

        async fn approve(
            &self,
            id: &str,
            who: &str,
        ) -> Result<EngagementView, EngagementPortError> {
            self.bundle.transitions.approve(&self.tenant, id, who).await
        }

        async fn activate(&self, id: &str) -> Result<EngagementView, EngagementPortError> {
            self.bundle.transitions.activate(&self.tenant, id).await
        }
    }

    fn conflict_msg(e: EngagementPortError) -> String {
        match e {
            EngagementPortError::Conflict(m) => m,
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn create_records_authenticated_creator() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        assert_eq!(v.created_by.as_deref(), Some(CREATOR));
        assert_eq!(v.approvals_required, Some(2));
        assert!(v.approvals.is_empty());
    }

    #[tokio::test]
    async fn creator_self_approval_is_rejected() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        let msg = conflict_msg(h.approve(&v.id, CREATOR).await.unwrap_err());
        assert!(msg.contains("four-eyes"), "{msg}");
        // Upper-case spelling of the same UUID is still the creator.
        let msg = conflict_msg(h.approve(&v.id, &CREATOR.to_uppercase()).await.unwrap_err());
        assert!(msg.contains("four-eyes"), "{msg}");
        let after = h.bundle.service.get(&h.tenant, &v.id).await.unwrap();
        assert!(after.approvals.is_empty());
    }

    #[tokio::test]
    async fn second_approval_by_same_user_is_rejected() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        let approver = user();
        let first = h.approve(&v.id, &approver).await.expect("first approval");
        assert_eq!(first.approvals.len(), 1);
        assert_eq!(first.approvals[0].approver, approver);
        let msg = conflict_msg(h.approve(&v.id, &approver).await.unwrap_err());
        assert!(msg.contains("already approved"), "{msg}");
        // A single approver twice must not unlock activation.
        assert!(matches!(
            h.activate(&v.id).await.unwrap_err(),
            EngagementPortError::Conflict(_)
        ));
    }

    #[tokio::test]
    async fn non_uuid_principal_cannot_approve() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        assert!(matches!(
            h.approve(&v.id, "client:ci-bot").await.unwrap_err(),
            EngagementPortError::Forbidden
        ));
    }

    #[tokio::test]
    async fn two_distinct_approvers_activate_active_exploit() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        h.approve(&v.id, &user()).await.expect("approval 1");
        let msg = conflict_msg(h.activate(&v.id).await.unwrap_err());
        assert!(
            msg.contains("requires 2 unique approvals (1 on file)"),
            "{msg}"
        );
        let v2 = h.approve(&v.id, &user()).await.expect("approval 2");
        assert_eq!(v2.approvals.len(), 2);
        let active = h.activate(&v.id).await.expect("activate");
        assert_eq!(active.status, "active");
        // No approvals after activation.
        let msg = conflict_msg(h.approve(&v.id, &user()).await.unwrap_err());
        assert!(msg.contains("only draft"), "{msg}");
    }

    #[tokio::test]
    async fn red_team_needs_three_approvals() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::RedTeam).await;
        assert_eq!(v.approvals_required, Some(3));
        for _ in 0..2 {
            h.approve(&v.id, &user()).await.expect("approval");
        }
        let msg = conflict_msg(h.activate(&v.id).await.unwrap_err());
        assert!(
            msg.contains("requires 3 unique approvals (2 on file)"),
            "{msg}"
        );
        h.approve(&v.id, &user()).await.expect("approval 3");
        assert_eq!(h.activate(&v.id).await.expect("activate").status, "active");
    }

    #[tokio::test]
    async fn approving_terminal_engagement_is_conflict() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        h.bundle
            .transitions
            .abort(&h.tenant, &v.id, "cancelled")
            .await
            .expect("abort");
        let msg = conflict_msg(h.approve(&v.id, &user()).await.unwrap_err());
        assert!(msg.contains("only draft"), "{msg}");
    }

    #[tokio::test]
    async fn cross_tenant_approval_is_not_found() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        let other_tenant = TenantId::new().to_string();
        assert!(matches!(
            h.bundle
                .transitions
                .approve(&other_tenant, &v.id, &user())
                .await
                .unwrap_err(),
            EngagementPortError::NotFound
        ));
        // And the real tenant's ledger is untouched.
        let after = h.bundle.service.get(&h.tenant, &v.id).await.unwrap();
        assert!(after.approvals.is_empty());
    }

    #[tokio::test]
    async fn legacy_engagement_without_creator_cannot_be_approved() {
        let repo = Arc::new(InMemoryEngagementRepository::default());
        let mut e = sample_engagement();
        e.max_intensity = ScanIntensity::ActiveExploit;
        repo.seed_one(e);
        let bundle = build_mem(
            Arc::clone(&repo) as Arc<dyn EngagementRepository>,
            ActivationGate::default(),
            EngagementAudit::default(),
        );
        let msg = conflict_msg(
            bundle
                .transitions
                .approve(
                    &fixed_tenant().to_string(),
                    &fixed_engagement_id().to_string(),
                    &user(),
                )
                .await
                .unwrap_err(),
        );
        assert!(msg.contains("no recorded creator"), "{msg}");
    }

    fn patch(
        scopes: Option<Vec<&str>>,
        max_intensity: Option<EngagementIntensityView>,
    ) -> UpdateEngagementView {
        UpdateEngagementView {
            name: None,
            description: None,
            status: None,
            scopes: scopes.map(|v| v.into_iter().map(str::to_owned).collect()),
            max_intensity,
        }
    }

    #[tokio::test]
    async fn scope_update_clears_approvals() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        h.approve(&v.id, &user()).await.unwrap();
        h.approve(&v.id, &user()).await.unwrap();
        let updated = h
            .bundle
            .service
            .update(
                &h.tenant,
                &v.id,
                CREATOR,
                patch(Some(vec!["10.0.0.0/24"]), None),
            )
            .await
            .expect("re-scope");
        assert_eq!(updated.scopes, vec!["10.0.0.0/24".to_owned()]);
        assert!(
            updated.approvals.is_empty(),
            "stale approvals must be dropped"
        );
        // Stale approvals no longer unlock activation.
        assert!(matches!(
            h.activate(&v.id).await.unwrap_err(),
            EngagementPortError::Conflict(_)
        ));
        // The re-scope is on the audit chain.
        let last = h
            .sink
            .last_entry_for_tenant(fixed_tenant())
            .await
            .unwrap()
            .expect("audit entry");
        assert_eq!(last.action, AuditAction::ScopeMutated);
        assert_eq!(last.actor.id, CREATOR);
        assert_eq!(last.after.as_ref().unwrap()["approvals_cleared"], 2);
    }

    #[tokio::test]
    async fn intensity_update_clears_approvals_and_raises_requirement() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        h.approve(&v.id, &user()).await.unwrap();
        h.approve(&v.id, &user()).await.unwrap();
        let updated = h
            .bundle
            .service
            .update(
                &h.tenant,
                &v.id,
                CREATOR,
                patch(None, Some(EngagementIntensityView::RedTeam)),
            )
            .await
            .expect("raise ceiling");
        assert_eq!(
            updated.max_intensity,
            Some(EngagementIntensityView::RedTeam)
        );
        assert_eq!(updated.approvals_required, Some(3));
        assert!(updated.approvals.is_empty());
        assert!(h.activate(&v.id).await.is_err());
    }

    #[tokio::test]
    async fn unchanged_scope_update_keeps_approvals() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        h.approve(&v.id, &user()).await.unwrap();
        let updated = h
            .bundle
            .service
            .update(
                &h.tenant,
                &v.id,
                CREATOR,
                patch(
                    Some(vec!["example.com"]),
                    Some(EngagementIntensityView::ActiveExploit),
                ),
            )
            .await
            .unwrap();
        assert_eq!(updated.approvals.len(), 1);
    }

    #[tokio::test]
    async fn rescoping_active_engagement_is_conflict() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::SafeInteractive).await;
        h.activate(&v.id).await.expect("activate");
        let msg = conflict_msg(
            h.bundle
                .service
                .update(
                    &h.tenant,
                    &v.id,
                    CREATOR,
                    patch(None, Some(EngagementIntensityView::RedTeam)),
                )
                .await
                .unwrap_err(),
        );
        assert!(
            msg.contains("only be changed while the engagement is in draft"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn approval_is_recorded_on_audit_chain() {
        let h = harness(ActivationGate::default());
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        let approver = user();
        h.approve(&v.id, &approver).await.unwrap();
        let last = h
            .sink
            .last_entry_for_tenant(fixed_tenant())
            .await
            .unwrap()
            .expect("audit entry");
        assert_eq!(
            last.action,
            AuditAction::Custom {
                code: "engagement.approved".into()
            }
        );
        assert_eq!(last.actor.id, approver);
        assert_eq!(last.resource_id, v.id);
    }

    fn cfg(default: sx_config::schema::engagement::Intensity) -> EngagementConfig {
        EngagementConfig {
            max_concurrent: 4,
            default_intensity: default,
            kill_switch_channel: "sx:kill".into(),
            killswitch_watchdog_interval: std::time::Duration::from_secs(5),
            global_denylist: Vec::new(),
            domain_verification: sx_config::schema::engagement::DomainVerificationConfig::default(),
        }
    }

    #[test]
    fn gate_from_shipped_default_config() {
        use sx_config::schema::engagement::Intensity;
        let gate = ActivationGate::from_config(&cfg(Intensity::Normal));
        assert_eq!(gate.required_approvals(ScanIntensity::Theoretical), None);
        assert_eq!(
            gate.required_approvals(ScanIntensity::SafeInteractive),
            None
        );
        assert_eq!(
            gate.required_approvals(ScanIntensity::ActiveExploit),
            Some(2)
        );
        assert_eq!(gate.required_approvals(ScanIntensity::RedTeam), Some(3));
    }

    #[test]
    fn gate_honours_config_for_lower_tiers() {
        use sx_config::schema::engagement::Intensity;
        // default_intensity=passive ⇒ safe_interactive sits above the
        // operator's default and needs 2 approvals per the config chain.
        let gate = ActivationGate::from_config(&cfg(Intensity::Passive));
        assert_eq!(
            gate.required_approvals(ScanIntensity::SafeInteractive),
            Some(2)
        );
        assert_eq!(
            gate.required_approvals(ScanIntensity::PassiveValidation),
            None
        );
    }

    #[test]
    fn gate_floor_clamps_misconfigured_dual_tiers() {
        use sx_config::schema::engagement::Intensity;
        // default_intensity=aggressive derives active_exploit = 1; the
        // floor must lift it back to 2.
        let derived = ApprovalThresholds::from_engagement_config(&cfg(Intensity::Aggressive));
        assert_eq!(derived.active_exploit, 1, "precondition: config derives 1");
        let gate = ActivationGate::from_config(&cfg(Intensity::Aggressive));
        assert_eq!(
            gate.required_approvals(ScanIntensity::ActiveExploit),
            Some(2)
        );
        // Explicit thresholds of 0 / 1 are clamped too.
        let gate = ActivationGate::new(ApprovalThresholds {
            theoretical: 0,
            passive_validation: 0,
            safe_interactive: 0,
            active_exploit: 0,
            red_team: 1,
        });
        assert_eq!(
            gate.required_approvals(ScanIntensity::ActiveExploit),
            Some(2)
        );
        assert_eq!(gate.required_approvals(ScanIntensity::RedTeam), Some(2));
        assert_eq!(
            gate.required_approvals(ScanIntensity::SafeInteractive),
            None
        );
    }

    #[tokio::test]
    async fn misconfigured_threshold_still_needs_two_approvers() {
        use sx_config::schema::engagement::Intensity;
        let h = harness(ActivationGate::from_config(&cfg(Intensity::Aggressive)));
        let v = h.create(EngagementIntensityView::ActiveExploit).await;
        assert_eq!(v.approvals_required, Some(2));
        h.approve(&v.id, &user()).await.unwrap();
        let msg = conflict_msg(h.activate(&v.id).await.unwrap_err());
        assert!(msg.contains("requires 2 unique approvals"), "{msg}");
        h.approve(&v.id, &user()).await.unwrap();
        assert_eq!(h.activate(&v.id).await.unwrap().status, "active");
    }

    #[tokio::test]
    async fn config_threshold_gates_safe_interactive_when_default_is_passive() {
        use sx_config::schema::engagement::Intensity;
        let h = harness(ActivationGate::from_config(&cfg(Intensity::Passive)));
        let v = h.create(EngagementIntensityView::SafeInteractive).await;
        assert_eq!(v.approvals_required, Some(2));
        assert!(matches!(
            h.activate(&v.id).await.unwrap_err(),
            EngagementPortError::Conflict(_)
        ));
        h.approve(&v.id, &user()).await.unwrap();
        h.approve(&v.id, &user()).await.unwrap();
        assert_eq!(h.activate(&v.id).await.unwrap().status, "active");
    }
}
