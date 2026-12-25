//! OCSF log-ingest adapter.
//!
//! Wraps [`sx_log_ingest::LogIngestService`] (in-memory ring buffer +
//! parser registry) behind [`sx_api::port::LogIngestPort`]. The port hands
//! out the [`crate::view::log_ingest_view::OcsfEventView`] projection so
//! the API crate keeps the wire shape decoupled from the canonical
//! `sx_log_ingest::OcsfEvent`.
//!
//! Also wraps [`sx_log_ingest::rate_limit::RateLimiter`] behind
//! [`sx_api::port::LogRateLimitPort`] (MED-001) so the `/v1/logs/ingest`
//! controller can enforce per-tenant token-bucket limits and the
//! `/v1/admin/log-ingest/tiers/{tenant_id}` admin endpoint can mutate
//! per-tenant tier assignments.
//!
//! Future iterations will plug a ClickHouse-backed implementation behind
//! the same trait without touching the controller or HTTP surface.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use sx_api::port::{
    LogIngestError, LogIngestPort, LogRateLimitDecision, LogRateLimitError, LogRateLimitPort,
    LogRateLimitTierSnapshot,
};
use sx_api::view::log_ingest_view::{ObservableView, OcsfEventView, OcsfMetadataView};
use sx_config::schema::log_ingest::LogIngestRateLimitConfig;
use sx_log_ingest::rate_limit::{RateDecision, RateLimiter, Tier, TierRates, TierRatesTable};
use sx_log_ingest::{LogIngestService, OcsfEvent};

use super::doc_store::{DocError, DocStore, Docs};

/// Bundle returned to the composition root.
pub(crate) struct LogIngestBundle {
    /// HTTP-facing ingest port.
    pub log_ingest: Arc<dyn LogIngestPort>,
    /// HTTP-facing per-tenant rate limiter.
    pub log_rate_limit: Arc<dyn LogRateLimitPort>,
    /// The stored events, for threat hunting.
    pub events: Arc<LogIngestAdapter>,
}

/// Build the log-ingest adapters. Events are kept in Postgres when a pool is
/// given, else in the ingest service's per-tenant buffer.
pub(crate) async fn build(
    cfg: &LogIngestRateLimitConfig,
    docs: Arc<dyn DocStore>,
    postgres: Option<(PgPool, u64)>,
) -> LogIngestBundle {
    let table = TierRatesTable::new(
        TierRates::new(cfg.free.per_sec_rate, cfg.free.burst),
        TierRates::new(cfg.pro.per_sec_rate, cfg.pro.burst),
        TierRates::new(cfg.enterprise.per_sec_rate, cfg.enterprise.burst),
    );
    let default_tier = Tier::parse(&cfg.default_tier).unwrap_or(Tier::Free);
    let limiter = Arc::new(RateLimiter::new(table, default_tier));
    let rate_limit = LogRateLimitAdapter {
        limiter,
        tiers: Docs::new(docs, "log_rate_tier", 1),
    };
    if let Err(e) = rate_limit.restore().await {
        tracing::error!(error = %e, "stored log-ingest tiers not applied; tenants run on the default");
    }
    let events = Arc::new(LogIngestAdapter {
        service: LogIngestService::with_builtins(),
        postgres,
        appended: AtomicU64::new(0),
    });
    LogIngestBundle {
        log_ingest: Arc::clone(&events) as Arc<dyn LogIngestPort>,
        log_rate_limit: Arc::new(rate_limit),
        events,
    }
}

/// Newest events kept per tenant in Postgres.
const RETAINED_EVENTS: i64 = 50_000;

/// Appends between two retention sweeps.
const SWEEP_EVERY: u64 = 1_000;

/// [`LogIngestPort`] over the parser registry and the event store.
#[derive(Debug)]
pub(crate) struct LogIngestAdapter {
    service: LogIngestService,
    postgres: Option<(PgPool, u64)>,
    appended: AtomicU64,
}

fn store_err(e: impl std::fmt::Display) -> LogIngestError {
    LogIngestError::Internal(format!("event store: {e}"))
}

impl LogIngestAdapter {
    /// The newest `limit` events of `tenant_id`, newest first.
    pub(crate) async fn recent(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<OcsfEvent>, LogIngestError> {
        let Some((pool, timeout)) = &self.postgres else {
            return self.service.list(tenant_id, limit).await.map_err(map_err);
        };
        let (mut tx, tenant) = begin(pool, *timeout, tenant_id).await?;
        let rows: Vec<sqlx::types::Json<OcsfEvent>> = sqlx::query_scalar(
            "SELECT event FROM log_events WHERE tenant_id = $1 ORDER BY seq DESC LIMIT $2",
        )
        .bind(tenant)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&mut *tx)
        .await
        .map_err(store_err)?;
        tx.commit().await.map_err(store_err)?;
        Ok(rows.into_iter().map(|j| j.0).collect())
    }

    async fn append(
        &self,
        (pool, timeout): &(PgPool, u64),
        tenant_id: &str,
        event: &OcsfEvent,
    ) -> Result<(), LogIngestError> {
        let (mut tx, tenant) = begin(pool, *timeout, tenant_id).await?;
        // JSONB cannot hold NUL, and a log line may contain one.
        let event = serde_json::to_string(event)
            .map_err(store_err)?
            .replace("\\u0000", "\\ufffd");
        sqlx::query("INSERT INTO log_events (tenant_id, event) VALUES ($1, $2::jsonb)")
            .bind(tenant)
            .bind(event)
            .execute(&mut *tx)
            .await
            .map_err(store_err)?;
        if self
            .appended
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(SWEEP_EVERY)
        {
            sqlx::query(
                "DELETE FROM log_events WHERE tenant_id = $1 AND seq <= ( \
                     SELECT seq FROM log_events WHERE tenant_id = $1 \
                     ORDER BY seq DESC OFFSET $2 LIMIT 1)",
            )
            .bind(tenant)
            .bind(RETAINED_EVENTS)
            .execute(&mut *tx)
            .await
            .map_err(store_err)?;
        }
        tx.commit().await.map_err(store_err)
    }

    fn project(event: OcsfEvent) -> OcsfEventView {
        OcsfEventView {
            class_uid: event.class_uid,
            category_uid: event.category_uid,
            time: event.time,
            severity_id: event.severity_id,
            raw: event.raw,
            metadata: OcsfMetadataView {
                version: event.metadata.version,
                product: event.metadata.product,
                source_type: event.metadata.source_type,
                tenant_id: event.metadata.tenant_id,
            },
            observables: event
                .observables
                .into_iter()
                .map(|o| ObservableView {
                    name: o.name,
                    kind: o.kind,
                    value: o.value,
                })
                .collect(),
        }
    }
}

#[async_trait]
impl LogIngestPort for LogIngestAdapter {
    async fn ingest_one(
        &self,
        tenant_id: &str,
        source: &str,
        payload: &str,
    ) -> Result<(), LogIngestError> {
        let Some(postgres) = &self.postgres else {
            return self
                .service
                .ingest_one(tenant_id, source, payload)
                .await
                .map_err(map_err);
        };
        let event = self
            .service
            .parse(tenant_id, source, payload)
            .map_err(map_err)?;
        self.append(postgres, tenant_id, &event).await
    }

    async fn list(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<OcsfEventView>, LogIngestError> {
        let items = self.recent(tenant_id, limit).await?;
        Ok(items.into_iter().map(Self::project).collect())
    }
}

/// Translate a [`sx_log_ingest::LogIngestError`] onto the API port surface.
fn map_err(err: sx_log_ingest::LogIngestError) -> LogIngestError {
    match err {
        sx_log_ingest::LogIngestError::UnknownSource(s) => LogIngestError::UnknownSource(s),
        sx_log_ingest::LogIngestError::Parser(p) => LogIngestError::Invalid(p.to_string()),
        sx_log_ingest::LogIngestError::Internal(m) => LogIngestError::Internal(m),
    }
}

// ---------------------------------------------------------------------------
// MED-001 — per-tenant rate-limiter adapter
// ---------------------------------------------------------------------------

async fn begin(
    pool: &PgPool,
    stmt_timeout_ms: u64,
    tenant_id: &str,
) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, uuid::Uuid), LogIngestError> {
    let tenant = uuid::Uuid::parse_str(tenant_id).map_err(store_err)?;
    let mut tx = pool.begin().await.map_err(store_err)?;
    sx_storage::tenant_context::TenantContext::apply(
        &mut tx,
        sx_storage::prelude::TenantId::from_uuid(tenant),
        stmt_timeout_ms,
    )
    .await
    .map_err(store_err)?;
    Ok((tx, tenant))
}

/// An admin-assigned tier as stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTier {
    tier: String,
    override_rate_per_sec: Option<u32>,
}

/// Rate limiter whose per-tenant tiers survive a restart.
#[derive(Debug)]
pub(crate) struct LogRateLimitAdapter {
    limiter: Arc<RateLimiter>,
    tiers: Docs<StoredTier>,
}

impl LogRateLimitAdapter {
    /// Apply every stored tier to the limiter.
    async fn restore(&self) -> Result<(), DocError> {
        for tenant in self.tiers.tenants().await? {
            if let Some(stored) = self.tiers.get(&tenant, "tier").await? {
                if let Some(tier) = Tier::parse(&stored.tier) {
                    self.limiter
                        .set_tier(&tenant, tier, stored.override_rate_per_sec);
                }
            }
        }
        Ok(())
    }

    fn project(decision: RateDecision) -> LogRateLimitDecision {
        match decision {
            RateDecision::Allowed {
                limit,
                remaining,
                reset_at_unix_secs,
            } => LogRateLimitDecision {
                allowed: true,
                limit,
                remaining,
                reset_at_unix_secs,
                retry_after_secs: 0,
            },
            RateDecision::Throttled {
                retry_after_secs,
                limit,
                remaining,
                reset_at_unix_secs,
            } => LogRateLimitDecision {
                allowed: false,
                limit,
                remaining,
                reset_at_unix_secs,
                retry_after_secs,
            },
        }
    }
}

#[async_trait]
impl LogRateLimitPort for LogRateLimitAdapter {
    fn try_acquire(&self, tenant_id: &str, endpoint: &str) -> LogRateLimitDecision {
        Self::project(self.limiter.try_acquire(tenant_id, endpoint))
    }

    async fn set_tier(
        &self,
        tenant_id: &str,
        tier: &str,
        override_rate_per_sec: Option<u32>,
    ) -> Result<LogRateLimitTierSnapshot, LogRateLimitError> {
        let parsed =
            Tier::parse(tier).ok_or_else(|| LogRateLimitError::InvalidTier(tier.into()))?;
        if let Some(rate) = override_rate_per_sec {
            if rate == 0 {
                return Err(LogRateLimitError::InvalidOverride(
                    "override_rate_per_sec must be > 0".into(),
                ));
            }
        }
        let stored = StoredTier {
            tier: parsed.as_str().to_owned(),
            override_rate_per_sec,
        };
        self.tiers
            .put(tenant_id, "tier", &stored)
            .await
            .map_err(|e| LogRateLimitError::Internal(e.to_string()))?;
        let rates = self
            .limiter
            .set_tier(tenant_id, parsed, override_rate_per_sec);
        Ok(LogRateLimitTierSnapshot {
            per_sec_rate: rates.per_sec_rate,
            burst: rates.burst,
        })
    }

    fn tier_of(&self, tenant_id: &str) -> (String, Option<u32>) {
        let tier = self.limiter.tier_of(tenant_id);
        let override_rate = self.limiter.override_rate_of(tenant_id);
        (tier.as_str().to_owned(), override_rate)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::adapters::doc_store::MemoryDocStore;

    async fn build(cfg: &LogIngestRateLimitConfig) -> LogIngestBundle {
        super::build(cfg, Arc::new(MemoryDocStore::default()), None).await
    }

    const TENANT: &str = "01010101-0101-0101-0101-010101010101";
    const CT: &str = r#"{
        "eventTime": "2026-06-12T10:30:01Z",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "RunInstances",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.5"
    }"#;

    #[tokio::test]
    async fn adapter_ingest_then_list_round_trip_projects_view() {
        let bundle = build(&LogIngestRateLimitConfig::default()).await;
        bundle
            .log_ingest
            .ingest_one(TENANT, "cloudtrail", CT)
            .await
            .unwrap();
        let items = bundle.log_ingest.list(TENANT, 10).await.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].class_uid, 6003);
        assert_eq!(items[0].metadata.tenant_id, TENANT);
        assert_eq!(items[0].metadata.source_type, "cloudtrail");
        assert!(items[0]
            .observables
            .iter()
            .any(|o| o.name == "src_ip" && o.kind == "ip" && o.value == "203.0.113.5"));
    }

    #[tokio::test]
    async fn adapter_unknown_source_maps_to_unknown_source_variant() {
        let bundle = build(&LogIngestRateLimitConfig::default()).await;
        let err = bundle
            .log_ingest
            .ingest_one(TENANT, "no-such-source", "{}")
            .await
            .unwrap_err();
        assert!(matches!(err, LogIngestError::UnknownSource(s) if s == "no-such-source"));
    }

    #[tokio::test]
    async fn adapter_malformed_payload_maps_to_invalid() {
        let bundle = build(&LogIngestRateLimitConfig::default()).await;
        let err = bundle
            .log_ingest
            .ingest_one(TENANT, "cloudtrail", "{not json")
            .await
            .unwrap_err();
        assert!(matches!(err, LogIngestError::Invalid(_)));
    }

    #[tokio::test]
    async fn adapter_list_for_empty_tenant_returns_empty() {
        let bundle = build(&LogIngestRateLimitConfig::default()).await;
        let items = bundle.log_ingest.list("nobody", 10).await.unwrap();
        assert!(items.is_empty());
    }

    #[tokio::test]
    async fn rate_limit_adapter_admits_then_throttles_when_bucket_drained() {
        // Tiny burst so we can exhaust the bucket in a unit test.
        let cfg = LogIngestRateLimitConfig {
            free: sx_config::schema::log_ingest::TierRateConfig {
                per_sec_rate: 1,
                burst: 2,
            },
            ..LogIngestRateLimitConfig::default()
        };
        let bundle = build(&cfg).await;
        // Admit twice (burst=2).
        let a = bundle.log_rate_limit.try_acquire(TENANT, "/v1/logs/ingest");
        let b = bundle.log_rate_limit.try_acquire(TENANT, "/v1/logs/ingest");
        assert!(a.allowed && b.allowed);
        // Third call within the same instant should throttle.
        let c = bundle.log_rate_limit.try_acquire(TENANT, "/v1/logs/ingest");
        assert!(!c.allowed);
        assert_eq!(c.limit, 2);
        assert_eq!(c.remaining, 0);
        assert!(c.retry_after_secs >= 1);
    }

    #[tokio::test]
    async fn rate_limit_adapter_set_tier_returns_new_rates() {
        let bundle = build(&LogIngestRateLimitConfig::default()).await;
        let snap = bundle
            .log_rate_limit
            .set_tier(TENANT, "enterprise", None)
            .await
            .expect("enterprise tier must be valid");
        assert_eq!(snap.per_sec_rate, 10_000);
        assert_eq!(snap.burst, 20_000);
        let (tier, override_rate) = bundle.log_rate_limit.tier_of(TENANT);
        assert_eq!(tier, "enterprise");
        assert!(override_rate.is_none());
    }

    #[tokio::test]
    async fn rate_limit_adapter_set_tier_with_override_scales_burst() {
        let bundle = build(&LogIngestRateLimitConfig::default()).await;
        let snap = bundle
            .log_rate_limit
            .set_tier(TENANT, "free", Some(5_000))
            .await
            .expect("override must apply");
        assert_eq!(snap.per_sec_rate, 5_000);
        // Free tier burst shape is 2x — override preserves the shape.
        assert_eq!(snap.burst, 10_000);
        let (_, override_rate) = bundle.log_rate_limit.tier_of(TENANT);
        assert_eq!(override_rate, Some(5_000));
    }

    #[tokio::test]
    async fn rate_limit_adapter_rejects_unknown_tier() {
        let bundle = build(&LogIngestRateLimitConfig::default()).await;
        let err = bundle
            .log_rate_limit
            .set_tier(TENANT, "ultra", None)
            .await
            .expect_err("unknown tier must reject");
        assert!(matches!(err, LogRateLimitError::InvalidTier(t) if t == "ultra"));
    }

    #[tokio::test]
    async fn rate_limit_adapter_rejects_zero_override() {
        let bundle = build(&LogIngestRateLimitConfig::default()).await;
        let err = bundle
            .log_rate_limit
            .set_tier(TENANT, "free", Some(0))
            .await
            .expect_err("zero override must reject");
        assert!(matches!(err, LogRateLimitError::InvalidOverride(_)));
    }

    #[tokio::test]
    async fn project_preserves_all_fields() {
        let ev = OcsfEvent::new(
            6003,
            6,
            "2026-06-12T10:30:01Z",
            sx_log_ingest::Severity::Medium,
            "raw",
            sx_log_ingest::OcsfMetadata::new("AWS CloudTrail", "cloudtrail"),
        );
        let view = LogIngestAdapter::project(ev);
        assert_eq!(view.class_uid, 6003);
        assert_eq!(view.category_uid, 6);
        assert_eq!(view.severity_id, 3);
        assert_eq!(view.metadata.source_type, "cloudtrail");
    }

    #[tokio::test]
    async fn assigned_tier_survives_a_restart() {
        let docs: Arc<dyn DocStore> = Arc::new(MemoryDocStore::default());
        let cfg = LogIngestRateLimitConfig::default();
        let first = super::build(&cfg, Arc::clone(&docs), None).await;
        first
            .log_rate_limit
            .set_tier(TENANT, "enterprise", Some(7))
            .await
            .unwrap();
        let second = super::build(&cfg, docs, None).await;
        assert_eq!(
            second.log_rate_limit.tier_of(TENANT),
            ("enterprise".to_owned(), Some(7))
        );
    }

    /// Live Postgres (`TEST_DATABASE_URL`): events outlive the process,
    /// keep their tenant, and a NUL in a log line does not lose the event.
    #[tokio::test]
    async fn pg_events_survive_a_restart() {
        #[allow(clippy::disallowed_methods)]
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.unwrap();
        let tenant = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO tenants (id, name, slug, tier) VALUES ($1, 'logs', $2, 'starter')",
        )
        .bind(tenant)
        .bind(format!("logs-{tenant}"))
        .execute(&pool)
        .await
        .unwrap();
        let cfg = LogIngestRateLimitConfig::default();
        let docs: Arc<dyn DocStore> = Arc::new(MemoryDocStore::default());
        let postgres = Some((pool.clone(), 15_000));
        let id = tenant.to_string();
        let first = super::build(&cfg, Arc::clone(&docs), postgres.clone()).await;
        let with_nul = CT.replace("RunInstances", "Run\\u0000Instances");
        first
            .log_ingest
            .ingest_one(&id, "cloudtrail", CT)
            .await
            .unwrap();
        first
            .log_ingest
            .ingest_one(&id, "cloudtrail", &with_nul)
            .await
            .unwrap();
        let second = super::build(&cfg, docs, postgres).await;
        assert_eq!(second.log_ingest.list(&id, 10).await.unwrap().len(), 2);
        let other = uuid::Uuid::new_v4().to_string();
        assert!(second.log_ingest.list(&other, 10).await.unwrap().is_empty());
        sqlx::query("DELETE FROM tenants WHERE id = $1")
            .bind(tenant)
            .execute(&pool)
            .await
            .unwrap();
    }
}
