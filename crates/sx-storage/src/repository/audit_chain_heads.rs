//! Postgres-backed [`ChainHeadSource`] reading from `audit_log`.
//!
//! The HMAC anchor publisher (see [`sx_audit::anchor`]) needs to read
//! the latest chain head for **every** tenant in a single pass so it
//! can write one tamper-evident manifest per tenant. The natural place
//! to enumerate every tenant is the storage layer; this module provides
//! the concrete adapter.
//!
//! # Row-level security
//!
//! `audit_log` only shows rows of the tenant named by the transaction, and
//! application roles must not hold `BYPASSRLS` (`docs/RDBMS.md` §12.1). So
//! the adapter lists the tenants and reads each head in that tenant's own
//! context.

use async_trait::async_trait;
use sqlx::PgPool;
use uuid::Uuid;

use sx_audit::anchor::{AnchorError, ChainHead, ChainHeadSource};
use sx_core::value_object::ids::TenantId;

use crate::domain::value_object::TenantId as ScopeTenantId;
use crate::tenant_context::TenantContext;

/// Default `statement_timeout` (ms) for the anchor read transaction.
///
/// Each tenant is one index lookup on `(tenant_id, seq DESC)`.
const DEFAULT_STMT_TIMEOUT_MS: u64 = 10_000;

/// `PgChainHeadSource` — enumerates the latest chain head per tenant.
///
/// The struct is intentionally minimal — a thin wrapper around a
/// [`PgPool`] handle that performs no I/O at construction time. It is
/// `Clone` because [`PgPool`] is `Clone` (handle clone, no new
/// connections).
#[derive(Debug, Clone)]
pub struct PgChainHeadSource {
    pool: PgPool,
    stmt_timeout_ms: u64,
}

impl PgChainHeadSource {
    /// Construct from a pre-built pool using the default statement
    /// timeout. No I/O is performed.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self {
            pool,
            stmt_timeout_ms: DEFAULT_STMT_TIMEOUT_MS,
        }
    }

    /// Construct with an explicit statement timeout (ms).
    #[must_use]
    pub const fn with_statement_timeout(pool: PgPool, stmt_timeout_ms: u64) -> Self {
        Self {
            pool,
            stmt_timeout_ms,
        }
    }
}

fn source_err(e: impl std::fmt::Display) -> AnchorError {
    AnchorError::Source(e.to_string())
}

#[async_trait]
impl ChainHeadSource for PgChainHeadSource {
    async fn list_chain_heads(&self) -> Result<Vec<ChainHead>, AnchorError> {
        let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tenants ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .map_err(source_err)?;
        let mut heads = Vec::with_capacity(tenants.len());
        for id in tenants {
            let tenant_id = TenantId::from_uuid(id);
            let mut tx = self.pool.begin().await.map_err(source_err)?;
            TenantContext::apply(&mut tx, ScopeTenantId::from_uuid(id), self.stmt_timeout_ms)
                .await
                .map_err(source_err)?;
            let head: Option<(i64, String)> = sqlx::query_as(
                "SELECT seq, encode(hash, 'hex') FROM audit_log \
                 WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1",
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(source_err)?;
            tx.commit().await.map_err(source_err)?;
            if let Some((seq, head_hash)) = head {
                heads.push(ChainHead {
                    tenant_id,
                    // Sequence numbers start at 1; the publisher skips 0.
                    head_seq: u64::try_from(seq).unwrap_or(0),
                    head_hash,
                });
            }
        }
        Ok(heads)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    //! Tests for [`PgChainHeadSource`].
    //!
    //! The live-DB tests are gated by `#[ignore]` because they need a
    //! real Postgres instance with `audit_log` and `tenants` migrated.
    //! Run them with `cargo test -p sx-storage -- --ignored` against a
    //! database whose URL is supplied via `TEST_DATABASE_URL`.
    use super::*;
    use crate::pool::{build_pool, PoolSettings};
    use secrecy::SecretString;
    use sqlx::postgres::PgPoolOptions;
    use std::time::Duration;

    /// Build a pool against `TEST_DATABASE_URL` for live integration
    /// tests. Returns `None` when the env var is unset so the test
    /// logs a skip instead of panicking — same shape every other
    /// live-DB test in this crate uses.
    async fn maybe_pool() -> Option<PgPool> {
        // Reading `TEST_DATABASE_URL` directly from the process env is
        // the project-wide test convention for live-DB fixtures and is
        // intentionally NOT routed through `sx-config`.
        #[allow(clippy::disallowed_methods)]
        let raw = std::env::var("TEST_DATABASE_URL").ok()?;
        let url = SecretString::from(raw);
        let settings = PoolSettings {
            url: &url,
            max_connections: 4,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(30),
            statement_timeout_ms: 10_000,
            application_name: "sx-storage-test",
        };
        build_pool(&settings).await.ok()
    }

    #[tokio::test]
    async fn new_does_not_perform_io() {
        // `PgPool::connect_lazy` is the only way to obtain a `PgPool`
        // without touching the network. The constructor must be `const`
        // and copy the pool handle without further work. The `const fn`
        // signature already proves no I/O at compile time; this test
        // guards against a future refactor that introduces background
        // work (e.g. spawning a probe task).
        //
        // The Tokio context is supplied so the `PgPool::Drop` path —
        // which schedules a teardown task — finds a runtime; otherwise
        // the test would panic at shutdown unrelated to the SUT.
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/none")
            .expect("connect_lazy must not perform I/O");
        let src = PgChainHeadSource::new(pool.clone());
        assert_eq!(src.stmt_timeout_ms, DEFAULT_STMT_TIMEOUT_MS);
        // Override-timeout constructor: same shape, custom budget.
        let with_to = PgChainHeadSource::with_statement_timeout(pool, 1_000);
        assert_eq!(with_to.stmt_timeout_ms, 1_000);
    }

    /// Live integration: seed two tenants, three rows total, and assert
    /// the adapter returns one row per tenant with the correct
    /// (max seq, matching hash).
    #[tokio::test]
    #[ignore = "Requires live Postgres on TEST_DATABASE_URL with audit_log seeded"]
    async fn live_list_heads_returns_one_row_per_tenant() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        // Two fresh tenant ids so the test is independent of any
        // existing rows in `audit_log`.
        let t1 = TenantId::new();
        let t2 = TenantId::new();

        // Tenants table FK must be satisfied. Insert minimal rows.
        for t in [t1, t2] {
            sqlx::query(
                "INSERT INTO tenants (id, name, slug, tier) VALUES ($1, $2, $2, 'starter') \
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(t.as_uuid())
            .bind(format!("anchor-test-{t}"))
            .execute(&pool)
            .await
            .expect("seed tenant");
        }

        // Seed 3 audit rows: t1 at seq=1,2 (head should be seq=2);
        // t2 at seq=1 only. Hashes are deterministic per-row so we can
        // assert the correct one came back.
        let hash_t1_s1 = [0x11u8; 32];
        let hash_t1_s2 = [0x22u8; 32];
        let hash_t2_s1 = [0x33u8; 32];
        for (tenant, seq, hash) in [
            (t1, 1_i64, hash_t1_s1),
            (t1, 2_i64, hash_t1_s2),
            (t2, 1_i64, hash_t2_s1),
        ] {
            let mut tx = pool.begin().await.expect("begin");
            TenantContext::apply(&mut tx, ScopeTenantId::from_uuid(*tenant.as_uuid()), 5_000)
                .await
                .expect("tenant context");
            sqlx::query(
                "INSERT INTO audit_log \
                    (tenant_id, seq, actor, action, resource_kind, resource_id, hash) \
                 VALUES ($1, $2, '{}'::jsonb, 'test.action', 'test', 'r', $3) \
                 ON CONFLICT (tenant_id, seq) DO NOTHING",
            )
            .bind(tenant.as_uuid())
            .bind(seq)
            .bind(&hash[..])
            .execute(&mut *tx)
            .await
            .expect("seed audit_log row");
            tx.commit().await.expect("commit");
        }

        let src = PgChainHeadSource::new(pool.clone());
        let heads = src.list_chain_heads().await.expect("list_chain_heads");

        // The result may include other pre-existing tenants in a shared
        // dev database, so we filter to just our seeded ones.
        let mine: Vec<&ChainHead> = heads
            .iter()
            .filter(|h| h.tenant_id == t1 || h.tenant_id == t2)
            .collect();
        assert_eq!(mine.len(), 2, "expected exactly two tenant heads");

        let h1 = mine
            .iter()
            .find(|h| h.tenant_id == t1)
            .expect("t1 head present");
        assert_eq!(h1.head_seq, 2);
        assert_eq!(h1.head_hash, hex::encode(hash_t1_s2));

        let h2 = mine
            .iter()
            .find(|h| h.tenant_id == t2)
            .expect("t2 head present");
        assert_eq!(h2.head_seq, 1);
        assert_eq!(h2.head_hash, hex::encode(hash_t2_s1));

        // Clean up so subsequent reruns are idempotent.
        for t in [t1, t2] {
            let mut tx = pool.begin().await.expect("begin");
            TenantContext::apply(&mut tx, ScopeTenantId::from_uuid(*t.as_uuid()), 5_000)
                .await
                .expect("tenant context");
            sqlx::query("DELETE FROM audit_log WHERE tenant_id = $1")
                .bind(t.as_uuid())
                .execute(&mut *tx)
                .await
                .expect("cleanup audit_log");
            tx.commit().await.expect("commit");
            sqlx::query("DELETE FROM tenants WHERE id = $1")
                .bind(t.as_uuid())
                .execute(&pool)
                .await
                .expect("cleanup tenants");
        }
    }

    /// Live integration: an empty `audit_log` (in the slice the test
    /// observes) yields an empty `Vec`. We assert no panic and the
    /// returned `Vec` does not contain our freshly minted tenant ids.
    #[tokio::test]
    #[ignore = "Requires live Postgres on TEST_DATABASE_URL with audit_log seeded"]
    async fn live_empty_audit_log_returns_no_rows_for_unseeded_tenant() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let unseen = TenantId::new();
        let src = PgChainHeadSource::new(pool);
        let heads = src.list_chain_heads().await.expect("list_chain_heads");
        assert!(
            heads.iter().all(|h| h.tenant_id != unseen),
            "freshly minted tenant must not appear",
        );
    }

    /// Error-path: pointing the source at a closed pool surfaces the
    /// transport failure as [`AnchorError::Source`] rather than a
    /// panic. This is the contract the publisher relies on.
    #[tokio::test]
    async fn closed_pool_surfaces_source_error() {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/none")
            .expect("connect_lazy must not perform I/O");
        // Close before issuing the query — guarantees the call hits
        // `PoolClosed` rather than waiting on a TCP handshake.
        pool.close().await;
        let src = PgChainHeadSource::new(pool);
        let err = src
            .list_chain_heads()
            .await
            .expect_err("closed pool must error");
        assert!(
            matches!(err, AnchorError::Source(_)),
            "expected AnchorError::Source, got {err:?}",
        );
    }
}
