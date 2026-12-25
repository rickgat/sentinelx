//! Session revocation: which tokens must be refused before they expire.
//!
//! Every access and refresh token minted for a login carries the same `sid`,
//! which survives refresh rotation. Logout therefore revokes the `sid`: that
//! kills the access token, the refresh token, and everything derived from
//! them in one step. Revoking only the access token's `jti` (the previous
//! behaviour) left the refresh token able to mint a new session.
//!
//! Refresh tokens are single-use. A second redemption inside
//! [`REFRESH_REUSE_GRACE_SECS`] is accepted because the dashboard refreshes
//! from several parallel requests that all still hold the old cookie. A later
//! one means the token leaked, so the whole session is revoked.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use sqlx::PgPool;
use sx_iam::IamError;
use time::OffsetDateTime;

/// How long a redeemed refresh token may be presented again.
pub(crate) const REFRESH_REUSE_GRACE_SECS: i64 = 60;

/// Key under which the redemption of refresh token `jti` is recorded.
pub(crate) fn refresh_key(jti: &str) -> String {
    format!("refresh:{jti}")
}

/// Store of revoked ids and redeemed refresh tokens.
#[async_trait]
pub(crate) trait SessionRevoker: Send + Sync + std::fmt::Debug {
    /// Refuse every token carrying `id` (a `sid` or `jti`) from now on.
    async fn revoke(&self, id: &str) -> Result<(), IamError>;

    /// Whether any of `ids` has been revoked. An error means "unknown"; the
    /// caller decides whether to fail open or closed.
    async fn any_revoked(&self, ids: &[&str]) -> Result<bool, IamError>;

    /// Record the redemption of refresh token `jti` and return how many
    /// seconds ago it was first redeemed (`None` on first use). Must be
    /// atomic: of two concurrent calls exactly one sees `None`.
    async fn redeem_refresh(&self, jti: &str) -> Result<Option<i64>, IamError>;
}

/// Single-process store for developer mode. Forgets everything on restart.
#[derive(Debug, Default)]
pub(crate) struct InMemorySessionRevoker {
    ids: Mutex<HashMap<String, i64>>,
}

impl InMemorySessionRevoker {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, i64>>, IamError> {
        self.ids
            .lock()
            .map_err(|_| IamError::internal("session revoker poisoned"))
    }
}

#[async_trait]
impl SessionRevoker for InMemorySessionRevoker {
    async fn revoke(&self, id: &str) -> Result<(), IamError> {
        self.lock()?
            .entry(id.to_owned())
            .or_insert_with(|| OffsetDateTime::now_utc().unix_timestamp());
        Ok(())
    }

    async fn any_revoked(&self, ids: &[&str]) -> Result<bool, IamError> {
        let guard = self.lock()?;
        Ok(ids.iter().any(|id| guard.contains_key(*id)))
    }

    async fn redeem_refresh(&self, jti: &str) -> Result<Option<i64>, IamError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut guard = self.lock()?;
        let first = guard.get(&refresh_key(jti)).copied();
        if first.is_none() {
            guard.insert(refresh_key(jti), now);
        }
        drop(guard);
        Ok(first.map(|at| now.saturating_sub(at)))
    }
}

/// Postgres-backed store, used when the database is enabled without Redis.
#[derive(Clone)]
pub(crate) struct PgSessionRevoker {
    pool: PgPool,
    ttl_secs: i64,
}

impl std::fmt::Debug for PgSessionRevoker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgSessionRevoker")
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

impl PgSessionRevoker {
    /// `ttl_secs` must cover the refresh-token lifetime.
    pub(crate) fn new(pool: PgPool, ttl_secs: u64) -> Self {
        Self {
            pool,
            ttl_secs: i64::try_from(ttl_secs).unwrap_or(i64::MAX).max(1),
        }
    }

    /// Insert `id`; `true` when it was not there yet.
    async fn insert(&self, id: &str) -> Result<bool, IamError> {
        let expires_at = OffsetDateTime::now_utc()
            .checked_add(time::Duration::seconds(self.ttl_secs))
            .ok_or_else(|| IamError::internal("session revoker: ttl overflow"))?;
        let inserted = sqlx::query(
            "INSERT INTO revoked_sessions (id, expires_at) VALUES ($1, $2) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(id)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| IamError::internal(format!("pg revoke: {e}")))?
        .rows_affected()
            == 1;
        // Writes are rare (logins and refreshes), so purge on the way out.
        if let Err(e) = sqlx::query("DELETE FROM revoked_sessions WHERE expires_at < now()")
            .execute(&self.pool)
            .await
        {
            tracing::warn!(target: "adapters.session_revoker", error = %e, "purge failed");
        }
        Ok(inserted)
    }
}

#[async_trait]
impl SessionRevoker for PgSessionRevoker {
    async fn revoke(&self, id: &str) -> Result<(), IamError> {
        self.insert(id).await.map(|_| ())
    }

    async fn any_revoked(&self, ids: &[&str]) -> Result<bool, IamError> {
        let ids: Vec<String> = ids.iter().map(|s| (*s).to_owned()).collect();
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM revoked_sessions WHERE id = ANY($1))")
            .bind(ids)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| IamError::internal(format!("pg revocation check: {e}")))
    }

    async fn redeem_refresh(&self, jti: &str) -> Result<Option<i64>, IamError> {
        let key = refresh_key(jti);
        if self.insert(&key).await? {
            return Ok(None);
        }
        let first: OffsetDateTime =
            sqlx::query_scalar("SELECT recorded_at FROM revoked_sessions WHERE id = $1")
                .bind(&key)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| IamError::internal(format!("pg refresh redemption: {e}")))?;
        Ok(Some((OffsetDateTime::now_utc() - first).whole_seconds()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    async fn contract(r: &dyn SessionRevoker) {
        let (sid, jti) = (
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
        );
        assert!(!r.any_revoked(&[&sid, &jti]).await.unwrap());
        r.revoke(&sid).await.unwrap();
        r.revoke(&sid).await.unwrap();
        assert!(r.any_revoked(&[&jti, &sid]).await.unwrap());
        assert!(!r.any_revoked(&[&jti]).await.unwrap());

        assert_eq!(r.redeem_refresh(&jti).await.unwrap(), None);
        assert!(r.redeem_refresh(&jti).await.unwrap().unwrap() < 5);
        assert!(
            !r.any_revoked(&[&jti]).await.unwrap(),
            "redeeming a refresh token is not a revocation"
        );
    }

    #[tokio::test]
    async fn in_memory_contract() {
        contract(&InMemorySessionRevoker::default()).await;
    }

    #[tokio::test]
    async fn pg_contract_and_survives_reconnect() {
        #[allow(clippy::disallowed_methods)]
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let sid = uuid::Uuid::new_v4().to_string();
        {
            let r = PgSessionRevoker::new(PgPool::connect(&url).await.unwrap(), 60);
            contract(&r).await;
            r.revoke(&sid).await.unwrap();
        }
        let again = PgSessionRevoker::new(PgPool::connect(&url).await.unwrap(), 60);
        assert!(again.any_revoked(&[&sid]).await.unwrap());
    }
}
