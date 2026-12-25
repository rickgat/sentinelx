//! Small per-tenant JSON document store.
//!
//! Home for records that used to live in a process-local `Vec`: scan and BAS
//! history, schedules, compliance evidence, integration settings. Adapters
//! talk to [`DocStore`]; the composition root picks [`PgDocStore`] (table
//! `tenant_documents`, row-level security) when the database is enabled and
//! [`MemoryDocStore`] otherwise, so both modes run the same adapter code.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use sx_api::port::Phase3PortError;
use uuid::Uuid;

/// Storage failure. `Display` is safe to log; it never carries a document.
#[derive(Debug, thiserror::Error)]
#[error("document store: {0}")]
pub(crate) struct DocError(String);

impl From<DocError> for Phase3PortError {
    fn from(e: DocError) -> Self {
        Self::Dependency(e.to_string())
    }
}

fn err(e: impl std::fmt::Display) -> DocError {
    DocError(e.to_string())
}

/// Documents addressed by `(tenant, kind, id)`.
#[async_trait]
pub(crate) trait DocStore: Send + Sync + std::fmt::Debug {
    /// Insert or replace. Replacing keeps the original position in `list`.
    async fn put(&self, tenant: &str, kind: &str, id: &str, body: Value) -> Result<(), DocError>;
    /// Fetch one document.
    async fn get(&self, tenant: &str, kind: &str, id: &str) -> Result<Option<Value>, DocError>;
    /// Newest first.
    async fn list(&self, tenant: &str, kind: &str, limit: u32) -> Result<Vec<Value>, DocError>;
    /// Returns whether the document existed.
    async fn delete(&self, tenant: &str, kind: &str, id: &str) -> Result<bool, DocError>;
    /// Drop the oldest documents so that at most `keep` remain.
    async fn prune(&self, tenant: &str, kind: &str, keep: u32) -> Result<(), DocError>;
    /// Tenants that may own documents (for background jobs).
    async fn tenants(&self) -> Result<Vec<String>, DocError>;
}

/// One record type inside a [`DocStore`].
#[derive(Debug)]
pub(crate) struct Docs<T> {
    store: Arc<dyn DocStore>,
    kind: &'static str,
    cap: u32,
    _record: std::marker::PhantomData<fn() -> T>,
}

impl<T: Serialize + DeserializeOwned + Sync> Docs<T> {
    /// `cap` bounds both what is kept per tenant and what `all` returns.
    pub(crate) fn new(store: Arc<dyn DocStore>, kind: &'static str, cap: u32) -> Self {
        Self {
            store,
            kind,
            cap,
            _record: std::marker::PhantomData,
        }
    }

    pub(crate) async fn put(&self, tenant: &str, id: &str, record: &T) -> Result<(), DocError> {
        let body = serde_json::to_value(record).map_err(err)?;
        self.store.put(tenant, self.kind, id, body).await?;
        self.store.prune(tenant, self.kind, self.cap).await
    }

    pub(crate) async fn get(&self, tenant: &str, id: &str) -> Result<Option<T>, DocError> {
        self.store
            .get(tenant, self.kind, id)
            .await?
            .map(|v| serde_json::from_value(v).map_err(err))
            .transpose()
    }

    /// Every record, newest first.
    pub(crate) async fn all(&self, tenant: &str) -> Result<Vec<T>, DocError> {
        self.store
            .list(tenant, self.kind, self.cap)
            .await?
            .into_iter()
            .map(|v| serde_json::from_value(v).map_err(err))
            .collect()
    }

    pub(crate) async fn delete(&self, tenant: &str, id: &str) -> Result<bool, DocError> {
        self.store.delete(tenant, self.kind, id).await
    }

    pub(crate) async fn tenants(&self) -> Result<Vec<String>, DocError> {
        self.store.tenants().await
    }
}

/// `(tenant, kind)` → documents in insertion order.
type Shelves = HashMap<(String, String), Vec<(String, Value)>>;

/// Developer mode: lost on restart.
#[derive(Debug, Default)]
pub(crate) struct MemoryDocStore {
    shelves: Mutex<Shelves>,
}

impl MemoryDocStore {
    fn with<R>(&self, f: impl FnOnce(&mut Shelves) -> R) -> Result<R, DocError> {
        self.shelves
            .lock()
            .map(|mut g| f(&mut g))
            .map_err(|_| err("lock poisoned"))
    }
}

fn shelf(tenant: &str, kind: &str) -> (String, String) {
    (tenant.to_ascii_lowercase(), kind.to_owned())
}

#[async_trait]
impl DocStore for MemoryDocStore {
    async fn put(&self, tenant: &str, kind: &str, id: &str, body: Value) -> Result<(), DocError> {
        self.with(|s| {
            let docs = s.entry(shelf(tenant, kind)).or_default();
            match docs.iter_mut().find(|(k, _)| k == id) {
                Some((_, slot)) => *slot = body,
                None => docs.push((id.to_owned(), body)),
            }
        })
    }

    async fn get(&self, tenant: &str, kind: &str, id: &str) -> Result<Option<Value>, DocError> {
        self.with(|s| {
            s.get(&shelf(tenant, kind))
                .and_then(|docs| docs.iter().find(|(k, _)| k == id))
                .map(|(_, v)| v.clone())
        })
    }

    async fn list(&self, tenant: &str, kind: &str, limit: u32) -> Result<Vec<Value>, DocError> {
        self.with(|s| {
            s.get(&shelf(tenant, kind))
                .into_iter()
                .flatten()
                .rev()
                .take(limit as usize)
                .map(|(_, v)| v.clone())
                .collect()
        })
    }

    async fn delete(&self, tenant: &str, kind: &str, id: &str) -> Result<bool, DocError> {
        self.with(|s| {
            s.get_mut(&shelf(tenant, kind)).is_some_and(|docs| {
                let before = docs.len();
                docs.retain(|(k, _)| k != id);
                docs.len() != before
            })
        })
    }

    async fn prune(&self, tenant: &str, kind: &str, keep: u32) -> Result<(), DocError> {
        self.with(|s| {
            if let Some(docs) = s.get_mut(&shelf(tenant, kind)) {
                docs.drain(..docs.len().saturating_sub(keep as usize));
            }
        })
    }

    async fn tenants(&self) -> Result<Vec<String>, DocError> {
        self.with(|s| {
            let mut out: Vec<String> = s.keys().map(|(t, _)| t.clone()).collect();
            out.sort();
            out.dedup();
            out
        })
    }
}

/// Durable store over `tenant_documents`.
pub(crate) struct PgDocStore {
    pool: PgPool,
    stmt_timeout_ms: u64,
}

impl std::fmt::Debug for PgDocStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgDocStore").finish_non_exhaustive()
    }
}

impl PgDocStore {
    pub(crate) const fn new(pool: PgPool, stmt_timeout_ms: u64) -> Self {
        Self {
            pool,
            stmt_timeout_ms,
        }
    }

    async fn begin(&self, tenant: &str) -> Result<(Transaction<'_, Postgres>, Uuid), DocError> {
        let tenant = Uuid::parse_str(tenant).map_err(err)?;
        let mut tx = self.pool.begin().await.map_err(err)?;
        sx_storage::tenant_context::TenantContext::apply(
            &mut tx,
            sx_storage::prelude::TenantId::from_uuid(tenant),
            self.stmt_timeout_ms,
        )
        .await
        .map_err(err)?;
        Ok((tx, tenant))
    }
}

#[async_trait]
impl DocStore for PgDocStore {
    async fn put(&self, tenant: &str, kind: &str, id: &str, body: Value) -> Result<(), DocError> {
        let (mut tx, tenant) = self.begin(tenant).await?;
        // clock_timestamp(): two writes in one transaction still sort.
        sqlx::query(
            "INSERT INTO tenant_documents (tenant_id, kind, id, body, created_at) \
             VALUES ($1, $2, $3, $4, clock_timestamp()) \
             ON CONFLICT (tenant_id, kind, id) \
             DO UPDATE SET body = EXCLUDED.body, updated_at = now()",
        )
        .bind(tenant)
        .bind(kind)
        .bind(id)
        .bind(body)
        .execute(&mut *tx)
        .await
        .map_err(err)?;
        tx.commit().await.map_err(err)
    }

    async fn get(&self, tenant: &str, kind: &str, id: &str) -> Result<Option<Value>, DocError> {
        let (mut tx, tenant) = self.begin(tenant).await?;
        let body = sqlx::query_scalar(
            "SELECT body FROM tenant_documents WHERE tenant_id = $1 AND kind = $2 AND id = $3",
        )
        .bind(tenant)
        .bind(kind)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(err)?;
        tx.commit().await.map_err(err)?;
        Ok(body)
    }

    async fn list(&self, tenant: &str, kind: &str, limit: u32) -> Result<Vec<Value>, DocError> {
        let (mut tx, tenant) = self.begin(tenant).await?;
        let rows = sqlx::query_scalar(
            "SELECT body FROM tenant_documents WHERE tenant_id = $1 AND kind = $2 \
             ORDER BY created_at DESC, id DESC LIMIT $3",
        )
        .bind(tenant)
        .bind(kind)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(err)?;
        tx.commit().await.map_err(err)?;
        Ok(rows)
    }

    async fn delete(&self, tenant: &str, kind: &str, id: &str) -> Result<bool, DocError> {
        let (mut tx, tenant) = self.begin(tenant).await?;
        let done = sqlx::query(
            "DELETE FROM tenant_documents WHERE tenant_id = $1 AND kind = $2 AND id = $3",
        )
        .bind(tenant)
        .bind(kind)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(err)?;
        tx.commit().await.map_err(err)?;
        Ok(done.rows_affected() > 0)
    }

    async fn prune(&self, tenant: &str, kind: &str, keep: u32) -> Result<(), DocError> {
        let (mut tx, tenant) = self.begin(tenant).await?;
        sqlx::query(
            "DELETE FROM tenant_documents d USING ( \
                 SELECT id FROM tenant_documents WHERE tenant_id = $1 AND kind = $2 \
                 ORDER BY created_at DESC, id DESC OFFSET $3) old \
             WHERE d.tenant_id = $1 AND d.kind = $2 AND d.id = old.id",
        )
        .bind(tenant)
        .bind(kind)
        .bind(i64::from(keep))
        .execute(&mut *tx)
        .await
        .map_err(err)?;
        tx.commit().await.map_err(err)
    }

    async fn tenants(&self) -> Result<Vec<String>, DocError> {
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tenants ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .map_err(err)?;
        Ok(ids.iter().map(Uuid::to_string).collect())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    async fn contract(store: Arc<dyn DocStore>, a: &str, b: &str) {
        let docs: Docs<Vec<u32>> = Docs::new(Arc::clone(&store), "test", 2);
        for n in 1..=3 {
            docs.put(a, &n.to_string(), &vec![n]).await.unwrap();
        }
        // Newest first; the oldest fell off the cap.
        assert_eq!(docs.all(a).await.unwrap(), [vec![3], vec![2]]);
        assert_eq!(docs.get(a, "1").await.unwrap(), None);
        // Replacing keeps the position.
        docs.put(a, "2", &vec![20]).await.unwrap();
        assert_eq!(docs.all(a).await.unwrap(), [vec![3], vec![20]]);
        // Other tenants and kinds see nothing.
        assert!(docs.all(b).await.unwrap().is_empty());
        assert_eq!(docs.get(b, "2").await.unwrap(), None);
        assert!(!docs.delete(b, "2").await.unwrap());
        let other: Docs<Vec<u32>> = Docs::new(Arc::clone(&store), "other", 2);
        assert!(other.all(a).await.unwrap().is_empty());

        assert!(docs.delete(a, "2").await.unwrap());
        assert!(!docs.delete(a, "2").await.unwrap());
        assert!(docs.tenants().await.unwrap().contains(&a.to_owned()));
    }

    #[tokio::test]
    async fn memory_contract() {
        contract(
            Arc::new(MemoryDocStore::default()),
            &Uuid::new_v4().to_string(),
            &Uuid::new_v4().to_string(),
        )
        .await;
    }

    #[tokio::test]
    async fn pg_contract() {
        #[allow(clippy::disallowed_methods)]
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.unwrap();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        for t in [a, b] {
            sqlx::query(
                "INSERT INTO tenants (id, name, slug, tier) VALUES ($1, 'docs', $2, 'starter')",
            )
            .bind(t)
            .bind(format!("docs-{t}"))
            .execute(&pool)
            .await
            .unwrap();
        }
        let store = Arc::new(PgDocStore::new(pool.clone(), 15_000));
        contract(store, &a.to_string(), &b.to_string()).await;
        sqlx::query("DELETE FROM tenants WHERE id = ANY($1)")
            .bind(vec![a, b])
            .execute(&pool)
            .await
            .unwrap();
    }
}
