#![allow(dead_code)] // Phase-3.5: many fields are reserved for the next-turn wire-up.
//! BAS (Breach & Attack Simulation) adapter.
//!
//! Builds the composition-root bundle for `sx-bas`:
//!
//! - A [`TechniqueRegistry`] populated with the four safe-only techniques
//!   that ship today.
//! - A [`SafetyPipeline`] fronting the four-gate sequence
//!   (mode → window → approval → kill_switch).
//! - An [`EngagementKillSwitch`] over the platform's kill switch, so
//!   `POST /v1/safety/killswitch/trip` stops BAS runs like every other scan.
//!
//! [`EngagementGuard`] binds a run to an engagement of the caller's tenant.
//!
//! The sibling gates ([`ModeGate`], [`WindowGate`], [`DualApprovalGate`])
//! are stateless and constructed in place by `SafetyPipeline::new`. The
//! spec's mode ceiling of `SafeInteractive` is enforced at request time by
//! the [`ModeGate`] (every technique declares its own `max_mode`); we do
//! not need to wire the ceiling into the registry itself — the registered
//! safe-only techniques all top out at `SafeInteractive` or below.

use std::sync::{Arc, Mutex, Weak};

use async_trait::async_trait;
use sx_api::port::{BasRunHistoryPort, Phase3PortError};
use sx_api::view::bas_view::BasRunHistoryView;
use sx_bas::controller::run_simulation::RunSimulationUseCase;
use sx_bas::error::BasError;
use sx_bas::model::mode::AttackMode;
use sx_bas::service::kill_switch_gate::{KillSwitchGate, KillSwitchPort};
use sx_bas::service::registry::TechniqueRegistry;
use sx_bas::service::safety_pipeline::SafetyPipeline;
use sx_bas::technique::passive_cve_match::PassiveCveMatch;
use sx_bas::technique::safe_cred_validator::SafeCredValidator;
use sx_bas::technique::safe_ssrf_probe::SafeSsrfProbe;
use sx_bas::technique::theoretical_reachability::TheoreticalReachability;

// P1-008 expansion — 25 additional safe-mode techniques.
use sx_bas::technique::credential_access::t1003_os_credential_dumping::T1003OsCredentialDumping;
use sx_bas::technique::credential_access::t1056_input_capture::T1056InputCapture;
use sx_bas::technique::credential_access::t1110_brute_force::T1110BruteForce;
use sx_bas::technique::credential_access::t1212_exploit_for_cred_access::T1212ExploitForCredAccess;
use sx_bas::technique::credential_access::t1552_unsecured_credentials::T1552UnsecuredCredentials;
use sx_bas::technique::initial_access::t1078_valid_accounts::T1078ValidAccounts;
use sx_bas::technique::initial_access::t1133_external_remote_services::T1133ExternalRemoteServices;
use sx_bas::technique::initial_access::t1190_exploit_public_facing_app::T1190ExploitPublicFacingApp;
use sx_bas::technique::initial_access::t1199_trusted_relationship::T1199TrustedRelationship;
use sx_bas::technique::initial_access::t1566_phishing::T1566Phishing;
use sx_bas::technique::lateral_movement::t1021_remote_services::T1021RemoteServices;
use sx_bas::technique::lateral_movement::t1080_taint_shared_content::T1080TaintSharedContent;
use sx_bas::technique::lateral_movement::t1210_exploit_remote_services::T1210ExploitRemoteServices;
use sx_bas::technique::lateral_movement::t1534_internal_spearphishing::T1534InternalSpearphishing;
use sx_bas::technique::lateral_movement::t1570_lateral_tool_transfer::T1570LateralToolTransfer;
use sx_bas::technique::persistence::t1098_account_manipulation::T1098AccountManipulation;
use sx_bas::technique::persistence::t1136_create_account::T1136CreateAccount;
use sx_bas::technique::persistence::t1505_server_software_component::T1505ServerSoftwareComponent;
use sx_bas::technique::persistence::t1543_create_or_modify_system_process::T1543CreateOrModifySystemProcess;
use sx_bas::technique::persistence::t1547_boot_logon_autostart::T1547BootLogonAutostart;
use sx_bas::technique::privilege_escalation::t1068_exploit_for_privesc::T1068ExploitForPrivEsc;
use sx_bas::technique::privilege_escalation::t1078_004_cloud_accounts::T1078004CloudAccounts;
use sx_bas::technique::privilege_escalation::t1134_access_token_manipulation::T1134AccessTokenManipulation;
use sx_bas::technique::privilege_escalation::t1548_abuse_elevation_control::T1548AbuseElevationControl;
use sx_bas::technique::privilege_escalation::t1611_escape_to_host::T1611EscapeToHost;
use sx_core::value_object::ids::{EngagementId, TenantId};
use sx_engagement::model::EngagementStatus;
use sx_engagement::port::EngagementRepository;
use sx_engagement::service::kill_switch::{KillSwitch, KillSwitchScope};
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::Notify;
use tracing::info;

use super::doc_store::{DocStore, Docs};

/// Bundle returned by [`build`].
pub(crate) struct BasBundle {
    /// Public BAS entry point — runs one technique through the full safety
    /// pipeline.
    pub run_use_case: Arc<RunSimulationUseCase>,
    /// Binds runs to engagements of the caller's tenant.
    pub guard: Arc<EngagementGuard>,
}

/// Someone waiting for a trip that covers `(tenant, engagement)`.
type Waiter = (TenantId, EngagementId, Weak<Notify>);

/// [`KillSwitchPort`] backed by the platform's engagement kill switch.
#[derive(Debug)]
struct EngagementKillSwitch {
    inner: Arc<dyn KillSwitch>,
    waiters: Arc<Mutex<Vec<Waiter>>>,
}

impl EngagementKillSwitch {
    /// Must run inside a Tokio runtime: a task forwards trips to runs that
    /// are already executing.
    fn new(inner: Arc<dyn KillSwitch>) -> Self {
        let waiters: Arc<Mutex<Vec<Waiter>>> = Arc::default();
        let mut trips = inner.subscribe();
        let registered = Arc::downgrade(&waiters);
        tokio::spawn(async move {
            loop {
                let scope = match trips.recv().await {
                    Ok(event) => event.scope,
                    // Missed some: stop everything rather than guess which.
                    Err(RecvError::Lagged(_)) => KillSwitchScope::Global,
                    Err(RecvError::Closed) => return,
                };
                let Some(waiters) = registered.upgrade() else {
                    return;
                };
                let Ok(waiters) = waiters.lock() else { return };
                for (tenant, engagement, notify) in waiters.iter() {
                    if covers(scope, *tenant, *engagement) {
                        if let Some(notify) = notify.upgrade() {
                            notify.notify_waiters();
                            // Leaves a permit for a run that is not waiting yet.
                            notify.notify_one();
                        }
                    }
                }
            }
        });
        Self { inner, waiters }
    }
}

fn covers(scope: KillSwitchScope, tenant: TenantId, engagement: EngagementId) -> bool {
    match scope {
        KillSwitchScope::Global => true,
        KillSwitchScope::Tenant(t) => t == tenant,
        KillSwitchScope::Engagement(t, e) => t == tenant && e == engagement,
    }
}

#[async_trait]
impl KillSwitchPort for EngagementKillSwitch {
    async fn is_tripped(
        &self,
        tenant_id: TenantId,
        engagement_id: EngagementId,
    ) -> Result<bool, BasError> {
        self.inner
            .is_tripped(KillSwitchScope::Engagement(tenant_id, engagement_id))
            .await
            .map_err(|e| BasError::Internal(format!("kill switch: {e}")))
    }

    fn signal(&self, tenant_id: TenantId, engagement_id: EngagementId) -> Arc<Notify> {
        let notify = Arc::new(Notify::new());
        match self.waiters.lock() {
            Ok(mut waiters) => {
                waiters.retain(|(_, _, w)| w.strong_count() > 0);
                waiters.push((tenant_id, engagement_id, Arc::downgrade(&notify)));
            }
            // Cannot promise delivery: abort the run instead.
            Err(_) => notify.notify_one(),
        }
        notify
    }
}

/// Resolves the engagement a BAS run belongs to.
pub(crate) struct EngagementGuard {
    engagements: Arc<dyn EngagementRepository>,
}

impl std::fmt::Debug for EngagementGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngagementGuard").finish_non_exhaustive()
    }
}

impl EngagementGuard {
    pub(crate) fn new(engagements: Arc<dyn EngagementRepository>) -> Self {
        Self { engagements }
    }

    /// The engagement must belong to `tenant_id`. Any mode above
    /// `theoretical` also needs it to be active and inside its time window.
    pub(crate) async fn authorize(
        &self,
        tenant_id: &str,
        engagement_id: &str,
        mode: AttackMode,
    ) -> Result<(TenantId, EngagementId), Phase3PortError> {
        let tenant = tenant_id
            .parse::<TenantId>()
            .map_err(|e| Phase3PortError::Invalid(format!("tenant_id: {e}")))?;
        let id = engagement_id
            .parse::<EngagementId>()
            .map_err(|e| Phase3PortError::Invalid(format!("engagement_id: {e}")))?;
        let engagement = self
            .engagements
            .find_by_id(tenant, id)
            .await
            .map_err(|e| Phase3PortError::Dependency(format!("engagement lookup: {e}")))?
            .ok_or(Phase3PortError::NotFound)?;
        if mode != AttackMode::Theoretical {
            if engagement.status != EngagementStatus::Active {
                return Err(Phase3PortError::Invalid(
                    "the engagement must be active for this mode".to_owned(),
                ));
            }
            if !engagement.window.contains(OffsetDateTime::now_utc()) {
                return Err(Phase3PortError::Invalid(
                    "outside the engagement's time window".to_owned(),
                ));
            }
        }
        Ok((tenant, id))
    }
}

/// BAS run history for `GET /v1/bas/runs`: the newest 1000 runs per tenant.
#[derive(Debug)]
pub(crate) struct BasRunHistory(Docs<BasRunHistoryView>);

impl BasRunHistory {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        Self(Docs::new(docs, "bas_run", 1000))
    }
}

#[async_trait]
impl BasRunHistoryPort for BasRunHistory {
    async fn record(&self, entry: BasRunHistoryView) -> Result<(), Phase3PortError> {
        Ok(self
            .0
            .put(&entry.tenant_id, &entry.simulation_id, &entry)
            .await?)
    }

    async fn list(
        &self,
        tenant_id: &str,
        engagement_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<BasRunHistoryView>, Phase3PortError> {
        let mut runs = self.0.all(tenant_id).await?;
        if let Some(want) = engagement_id {
            runs.retain(|r| r.engagement_id.as_deref() == Some(want));
        }
        runs.truncate(limit);
        Ok(runs)
    }
}

/// Build the BAS bundle with the production safe-only technique set.
///
/// # Errors
///
/// Returns an error if a technique fails to register (would indicate a
/// duplicate `id` — a logic bug in this composition root).
pub(crate) fn build(
    kill_switch: Arc<dyn KillSwitch>,
    engagements: Arc<dyn EngagementRepository>,
) -> anyhow::Result<BasBundle> {
    // 1. Registry: register every safe-only technique that ships today.
    let mut registry = TechniqueRegistry::new();
    registry
        .register(Arc::new(TheoreticalReachability::new(
            Vec::new(),
            "entry".to_owned(),
            None,
        )))
        .map_err(|e| anyhow::anyhow!("register theoretical_reachability_v1: {e}"))?;
    registry
        .register(Arc::new(PassiveCveMatch::new(
            std::collections::HashMap::new(),
        )))
        .map_err(|e| anyhow::anyhow!("register passive_cve_match_v1: {e}"))?;
    registry
        .register(Arc::new(SafeSsrfProbe::new(
            "https://target.sentinelx.invalid".to_owned(),
            "https://oob.sentinelx.invalid".to_owned(),
        )))
        .map_err(|e| anyhow::anyhow!("register safe_ssrf_probe_v1: {e}"))?;
    registry
        .register(Arc::new(SafeCredValidator::new(
            "sentinelx-canary".to_owned(),
            // Hash placeholder — the technique never executes a real
            // credential validation; this slot is consumed only by tests
            // and the safety-pipeline preflight.
            "0".repeat(64),
            "https://idp.invalid".to_owned(),
        )))
        .map_err(|e| anyhow::anyhow!("register safe_cred_validator_v1: {e}"))?;

    // P1-008 expansion: 25 additional safe-only technique stubs.
    // All declare PassiveValidation or Theoretical as `max_mode`; the
    // SafetyPipeline still re-checks each one's ceiling at request time.
    register_p1_008_techniques(&mut registry)?;

    // 2. Kill switch: the platform's own, so one trip aborts every run.
    let kill_switch_gate = KillSwitchGate::new(Arc::new(EngagementKillSwitch::new(kill_switch)));

    // 3. Safety pipeline: composes ModeGate (default ceiling enforced by
    //    each technique's max_mode), WindowGate, DualApprovalGate
    //    (thresholds applied by gate internals: 1/2/3 by mode), and the
    //    kill-switch gate above.
    let pipeline = Arc::new(SafetyPipeline::new(kill_switch_gate));

    // 4. Use case.
    let run_use_case = Arc::new(RunSimulationUseCase::new(Arc::new(registry), pipeline));

    info!(
        target = "adapters.bas.built",
        techniques = 4 + 25,
        "bas bundle constructed"
    );

    Ok(BasBundle {
        run_use_case,
        guard: Arc::new(EngagementGuard::new(engagements)),
    })
}

/// Register the 25 safe-only technique stubs added in P1-008.
///
/// Each stub is constructed with an empty inventory; production code is
/// expected to swap in tenant-scoped inventories at request time via the
/// `derived-technique` pattern used elsewhere in this adapter.
fn register_p1_008_techniques(registry: &mut TechniqueRegistry) -> anyhow::Result<()> {
    // Macro-free: each `register` call returns BasError on duplicate id,
    // surfaced as anyhow context for clear failure messages at startup.
    macro_rules! reg {
        ($name:expr, $instance:expr) => {
            registry
                .register(Arc::new($instance))
                .map_err(|e| anyhow::anyhow!(concat!("register ", $name, ": {}"), e))?;
        };
    }

    // TA0001 Initial Access
    reg!(
        "t1190_exploit_public_facing_app_v1",
        T1190ExploitPublicFacingApp::new(Vec::new())
    );
    reg!(
        "t1133_external_remote_services_v1",
        T1133ExternalRemoteServices::new(Vec::new())
    );
    reg!(
        "t1078_valid_accounts_v1",
        T1078ValidAccounts::new(Vec::new())
    );
    reg!("t1566_phishing_v1", T1566Phishing::new(Vec::new()));
    reg!(
        "t1199_trusted_relationship_v1",
        T1199TrustedRelationship::new(Vec::new())
    );

    // TA0003 Persistence
    reg!(
        "t1098_account_manipulation_v1",
        T1098AccountManipulation::new(Vec::new())
    );
    reg!(
        "t1136_create_account_v1",
        T1136CreateAccount::new(Vec::new())
    );
    reg!(
        "t1505_server_software_component_v1",
        T1505ServerSoftwareComponent::new(Vec::new())
    );
    reg!(
        "t1547_boot_logon_autostart_v1",
        T1547BootLogonAutostart::new(Vec::new())
    );
    reg!(
        "t1543_create_or_modify_system_process_v1",
        T1543CreateOrModifySystemProcess::new(Vec::new())
    );

    // TA0004 Privilege Escalation
    reg!(
        "t1068_exploit_for_privesc_v1",
        T1068ExploitForPrivEsc::new(Vec::new())
    );
    reg!(
        "t1078_004_cloud_accounts_v1",
        T1078004CloudAccounts::new(Vec::new())
    );
    reg!(
        "t1611_escape_to_host_v1",
        T1611EscapeToHost::new(Vec::new())
    );
    reg!(
        "t1134_access_token_manipulation_v1",
        T1134AccessTokenManipulation::new(Vec::new())
    );
    reg!(
        "t1548_abuse_elevation_control_v1",
        T1548AbuseElevationControl::new(Vec::new())
    );

    // TA0006 Credential Access
    reg!(
        "t1003_os_credential_dumping_v1",
        T1003OsCredentialDumping::new(Vec::new())
    );
    reg!("t1110_brute_force_v1", T1110BruteForce::new(Vec::new()));
    reg!("t1056_input_capture_v1", T1056InputCapture::new(Vec::new()));
    reg!(
        "t1212_exploit_for_cred_access_v1",
        T1212ExploitForCredAccess::new(Vec::new())
    );
    reg!(
        "t1552_unsecured_credentials_v1",
        T1552UnsecuredCredentials::new(Vec::new())
    );

    // TA0008 Lateral Movement
    reg!(
        "t1021_remote_services_v1",
        T1021RemoteServices::new(Vec::new())
    );
    reg!(
        "t1210_exploit_remote_services_v1",
        T1210ExploitRemoteServices::new(Vec::new())
    );
    reg!(
        "t1534_internal_spearphishing_v1",
        T1534InternalSpearphishing::new(Vec::new())
    );
    reg!(
        "t1570_lateral_tool_transfer_v1",
        T1570LateralToolTransfer::new(Vec::new())
    );
    reg!(
        "t1080_taint_shared_content_v1",
        T1080TaintSharedContent::new(Vec::new())
    );

    Ok(())
}

/// A repository holding one active engagement: `(repo, tenant, engagement)`.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn test_engagement() -> (Arc<dyn EngagementRepository>, String, String) {
    use sx_engagement::model::intensity::ScanIntensity;
    use sx_engagement::model::scope_target::ScopeTarget;
    use sx_engagement::model::{Engagement, TimeWindow};
    let (tenant, id) = (TenantId::new(), EngagementId::new());
    let now = OffsetDateTime::now_utc();
    let hour = time::Duration::hours(1);
    let mut engagement = Engagement::new_draft(
        id,
        tenant,
        "unit-test",
        vec![ScopeTarget::domain("example.com".to_owned()).unwrap()],
        TimeWindow::new(now - hour, now + hour).unwrap(),
        ScanIntensity::SafeInteractive,
        now,
    )
    .unwrap();
    engagement
        .transition_to(EngagementStatus::Active, now)
        .unwrap();
    let repo = super::engagement::InMemoryEngagementRepository::default();
    repo.seed_one(engagement);
    (Arc::new(repo), tenant.to_string(), id.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use sx_engagement::service::kill_switch::{InMemoryKillSwitch, KillReason};

    /// The defect this guards against: BAS had a private switch nobody could
    /// trip, so the operator's kill switch did not stop it.
    #[tokio::test]
    async fn platform_kill_switch_reaches_bas() {
        let platform: Arc<dyn KillSwitch> = Arc::new(InMemoryKillSwitch::new());
        let port = EngagementKillSwitch::new(Arc::clone(&platform));
        let (tenant, engagement) = (TenantId::new(), EngagementId::new());
        let bystander = TenantId::new();
        let running = port.signal(tenant, engagement);
        let unaffected = port.signal(bystander, engagement);
        assert!(!port.is_tripped(tenant, engagement).await.unwrap());

        platform
            .trip(KillSwitchScope::Tenant(tenant), KillReason::Manual)
            .await
            .unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(5), running.notified())
            .await
            .expect("a running simulation is told to stop");
        assert!(port.is_tripped(tenant, engagement).await.unwrap());
        assert!(!port.is_tripped(bystander, engagement).await.unwrap());
        let quiet = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(quiet, unaffected.notified())
            .await
            .is_err());
    }
}
