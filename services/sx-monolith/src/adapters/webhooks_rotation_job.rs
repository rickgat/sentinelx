//! Background outbound-webhook signing-key rotator job (MED-003).
//!
//! Drives [`sx_webhooks::WebhookKeyRotator::tick`] on a configured
//! cadence over every tenant. The job owns one `tokio::task` per
//! [`spawn`] invocation. On every tick:
//!
//! 1. Lists the tenants.
//! 2. Calls `rotator.tick(tenant_id, policy)` — the rotator is
//!    responsible for "is this tenant due?" checks, minting, retiring,
//!    and audit-emission.
//! 3. Logs the outcome at `info` for an operator-friendly trail (kid +
//!    reason only — no secret bytes).
//!
//! ## Tenants
//!
//! Every tenant of the platform, read afresh on each tick, so a new tenant
//! needs no restart. `cfg.tenant_overrides` adjusts the policy per tenant.
//!
//! ## Shutdown
//!
//! The returned [`JoinHandle`] runs forever; the caller drops it on
//! process shutdown. The composition root holds these handles in a
//! `Vec<JoinHandle<()>>` so they live for the binary lifetime.

use std::sync::Arc;
use std::time::Duration;

use sx_api::port::TenantRepositoryPort;
use sx_config::schema::WebhookSigningRotationConfig;
use sx_webhooks::signing::rotator::RotationPolicy;
use sx_webhooks::WebhookKeyRotator;
use tokio::task::JoinHandle;
use tokio::time::{interval, MissedTickBehavior};
use tracing::{info, warn};

/// Tenants read per page.
const PAGE: u32 = 200;

/// Spawn the background rotator. Returns `None` when
/// `cfg.enabled` is `false` so the composition root can simply
/// `let _ = spawn(...);`.
pub(crate) fn spawn(
    cfg: &WebhookSigningRotationConfig,
    rotator: WebhookKeyRotator,
    tenants: Arc<dyn TenantRepositoryPort>,
) -> Option<JoinHandle<()>> {
    if !cfg.enabled {
        return None;
    }

    let tick_secs = cfg.tick_seconds.max(60);
    let cadence_days = cfg.cadence_days;
    let grace_days = cfg.grace_days;
    let overrides = cfg.tenant_overrides.clone();

    info!(
        target: "adapters.webhooks_rotation_job",
        tick_secs,
        cadence_days,
        grace_days,
        "spawning outbound webhook signing-key rotator"
    );

    let handle = tokio::spawn(async move {
        let mut ticker = interval(Duration::from_secs(tick_secs));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            for tenant_id in tenant_ids(tenants.as_ref()).await {
                let (cadence, grace) = overrides
                    .get(&tenant_id)
                    .map_or((cadence_days, grace_days), |o| {
                        (o.cadence_days, o.grace_days)
                    });
                let policy = RotationPolicy::from_days(cadence, grace);
                match rotator.tick(&tenant_id, policy).await {
                    Ok(Some(outcome)) => {
                        info!(
                            target: "adapters.webhooks_rotation_job",
                            tenant_id = %tenant_id,
                            new_kid = %outcome.new_kid,
                            previous_kid = outcome
                                .previous_kid
                                .as_ref()
                                .map_or("-", sx_webhooks::Kid::as_str),
                            "tick rotated tenant"
                        );
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!(
                            target: "adapters.webhooks_rotation_job",
                            tenant_id = %tenant_id,
                            error = %e,
                            "tick rotation failed"
                        );
                    }
                }
            }
        }
    });
    Some(handle)
}

async fn tenant_ids(tenants: &dyn TenantRepositoryPort) -> Vec<String> {
    let mut ids = Vec::new();
    loop {
        let offset = ids.len() as u64;
        match tenants.list_tenants(PAGE, offset).await {
            Ok(page) => {
                let last = page.len() < PAGE as usize;
                ids.extend(page.into_iter().map(|t| t.id));
                if last {
                    return ids;
                }
            }
            Err(e) => {
                warn!(target: "adapters.webhooks_rotation_job", error = %e, "tenants not listed");
                return ids;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use sx_webhooks::signing::audit::{InMemoryRotationAuditSink, RotationAuditSink};
    use sx_webhooks::signing::secret_cipher::{PlaintextCipher, SecretCipher};
    use sx_webhooks::signing::store::SigningKeyStore;
    use sx_webhooks::InMemorySigningKeyStore;

    fn rotator() -> (WebhookKeyRotator, Arc<InMemoryRotationAuditSink>) {
        let store: Arc<dyn SigningKeyStore> = Arc::new(InMemorySigningKeyStore::new());
        let cipher: Arc<dyn SecretCipher> = Arc::new(PlaintextCipher);
        let audit_inner: Arc<InMemoryRotationAuditSink> =
            Arc::new(InMemoryRotationAuditSink::new());
        let audit: Arc<dyn RotationAuditSink> = audit_inner.clone();
        (WebhookKeyRotator::new(store, cipher, audit), audit_inner)
    }

    fn tenants() -> Arc<dyn TenantRepositoryPort> {
        let store = Arc::new(crate::adapters::repository::InMemoryTenants::default());
        crate::adapters::seed::tenant_only("01010101-0101-0101-0101-010101010101", "acme", &store);
        store
    }

    #[test]
    fn spawn_returns_none_when_disabled() {
        let cfg = WebhookSigningRotationConfig {
            enabled: false,
            ..Default::default()
        };
        let (rot, _audit) = rotator();
        let h = spawn(&cfg, rot, tenants());
        assert!(h.is_none());
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn first_tick_mints_a_key_for_every_tenant() {
        let cfg = WebhookSigningRotationConfig {
            enabled: true,
            tick_seconds: 60,
            ..Default::default()
        };
        let (rot, audit) = rotator();
        let h = spawn(&cfg, rot, tenants()).expect("spawn must produce a handle when enabled");
        // Drive the first tick.
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        // Give the spawned task a moment to actually run after the
        // virtual clock advance.
        for _ in 0..16 {
            tokio::task::yield_now().await;
            if !audit.events().is_empty() {
                break;
            }
        }
        h.abort();
        let evs = audit.events();
        assert!(!evs.is_empty(), "the first tick must mint the tenant's key");
    }
}
