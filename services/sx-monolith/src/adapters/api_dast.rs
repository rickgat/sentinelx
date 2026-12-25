//! API DAST (P2-013) adapter — wires the in-crate Postman replay
//! engine ([`sx_discovery::api_dast::run_dast`]) behind the
//! [`sx_api::port::ApiDastPort`] HTTP trait.
//!
//! Responsibilities:
//!
//! * Parse the uploaded Postman v2.1 collection bytes via
//!   [`PostmanCollection::parse`].
//! * Build a per-scan [`ApiDastConfig`] (base URL + bearer + IDOR
//!   probe ids) and dispatch [`run_dast`] over a dedicated, long-lived
//!   `reqwest` client with redirects disabled.
//! * Pin every replayed request to the base URL's origin
//!   ([`ApiDastConfig::restrict_to_base_origin`]) so an absolute URL in an
//!   uploaded collection — or a 3xx from the target — can never carry the
//!   bearer credential to another host.
//! * Authorise the base URL against the caller-named engagement (kill
//!   switch, status, RoE window, denylist, intensity ceiling, scope) via a
//!   [`DastScopeAuthorizer`] and fail closed BEFORE any request is sent.
//! * Project the resulting [`ApiDastReport`] into the wire-side
//!   [`ApiDastScanResultView`].
//! * Persist scan results per-tenant in an in-memory ring (capped at
//!   `MAX_HISTORY_PER_TENANT`) so the HTTP GET endpoint surfaces them
//!   newest-first.
//!
//! The adapter never logs the raw bearer credential — it is held in a
//! [`secrecy::SecretString`] and exposed only as a `Bearer …` value to
//! the replay engine, which itself redacts the header before any
//! tracing event is emitted.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use sx_api::port::{
    ApiDastFindingView, ApiDastPort, ApiDastPortError, ApiDastScanResultView, ApiDastScope,
};
use sx_discovery::api_dast::{run_dast, ApiDastConfig, ApiDastFinding, PostmanCollection};
use sx_discovery::error::DiscoveryError;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroize;

use super::doc_store::{DocStore, Docs};

/// Per-tenant cap on the in-memory scan history.
const MAX_HISTORY_PER_TENANT: u32 = 100;

/// Engagement authorisation seam for an API DAST target.
///
/// Production: [`super::pentest::EngagementDastAuthorizer`] (the same
/// engagement gate the pentest `dast_api` phase uses). `Err(reason)` denies
/// the scan; implementations must fail closed on any infrastructure error.
#[async_trait]
pub(crate) trait DastScopeAuthorizer: Send + Sync {
    async fn authorize(
        &self,
        tenant_id: &str,
        scope: &ApiDastScope,
        base: &Url,
    ) -> Result<(), String>;
}

/// Bundle of API DAST handles handed to the composition root.
#[derive(Clone)]
pub(crate) struct ApiDastBundle {
    /// HTTP-facing trait object installed onto [`sx_api::AppState`].
    pub api_dast: Arc<dyn ApiDastPort>,
}

/// Build the API DAST bundle around a single long-lived `reqwest::Client`
/// (so the per-scan replay does not allocate a new TLS context).
///
/// The client is built here rather than shared with the composition root's
/// general-purpose client because it must not follow redirects: a 3xx from
/// the target would otherwise replay the request — `Authorization` header
/// included — against whatever host the `Location` names.
///
/// # Errors
/// Returns an error when the HTTP client cannot be constructed.
pub(crate) fn build(
    authorizer: Arc<dyn DastScopeAuthorizer>,
    docs: Arc<dyn DocStore>,
) -> anyhow::Result<ApiDastBundle> {
    let client = reqwest::Client::builder()
        .user_agent("SentinelX-Monolith/0.1")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| anyhow::anyhow!("api-dast http client: {e}"))?;
    Ok(ApiDastBundle {
        api_dast: Arc::new(ApiDastAdapter::new(client, authorizer, docs)),
    })
}

/// Concrete `ApiDastPort` implementation.
pub(crate) struct ApiDastAdapter {
    client: reqwest::Client,
    authorizer: Arc<dyn DastScopeAuthorizer>,
    history: Docs<ApiDastScanResultView>,
}

impl std::fmt::Debug for ApiDastAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiDastAdapter").finish_non_exhaustive()
    }
}

impl ApiDastAdapter {
    fn new(
        client: reqwest::Client,
        authorizer: Arc<dyn DastScopeAuthorizer>,
        docs: Arc<dyn DocStore>,
    ) -> Self {
        Self {
            client,
            authorizer,
            history: Docs::new(docs, "api_dast_scan", MAX_HISTORY_PER_TENANT),
        }
    }
}

fn map_discovery(err: DiscoveryError) -> ApiDastPortError {
    match err {
        DiscoveryError::Config(m) => ApiDastPortError::Invalid(m),
        DiscoveryError::Io(m) => ApiDastPortError::Dependency(m),
        DiscoveryError::Timeout => {
            ApiDastPortError::Dependency("scan timed out before completion".into())
        }
        DiscoveryError::SafetyGate(m) => ApiDastPortError::Invalid(format!("safety gate: {m}")),
        DiscoveryError::RateLimited => ApiDastPortError::Dependency("rate limited".into()),
        DiscoveryError::KillSwitchTripped => {
            ApiDastPortError::Dependency("kill switch tripped".into())
        }
        DiscoveryError::ScannerNotFound(m) | DiscoveryError::Internal(m) => {
            ApiDastPortError::Internal(m)
        }
    }
}

fn project_finding(f: ApiDastFinding) -> ApiDastFindingView {
    ApiDastFindingView {
        check_id: f.check_id,
        severity: f.severity,
        method: f.method,
        url: f.url,
        message: f.message,
        remediation: f.remediation,
        source_item: f.source_item,
    }
}

fn rfc3339(ts: time::OffsetDateTime) -> String {
    ts.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| ts.unix_timestamp().to_string())
}

#[async_trait]
impl ApiDastPort for ApiDastAdapter {
    async fn scan(
        &self,
        tenant_id: &str,
        scope: &ApiDastScope,
        collection: &[u8],
        base_url: &str,
        bearer: Option<SecretString>,
        idor_probe_ids: Vec<String>,
    ) -> Result<ApiDastScanResultView, ApiDastPortError> {
        if tenant_id.is_empty() {
            return Err(ApiDastPortError::Invalid("tenant id is empty".into()));
        }
        if collection.is_empty() {
            return Err(ApiDastPortError::Invalid(
                "postman collection is empty".into(),
            ));
        }
        let parsed = PostmanCollection::parse(collection).map_err(map_discovery)?;
        let base = Url::parse(base_url)
            .map_err(|e| ApiDastPortError::Invalid(format!("base_url parse failed: {e}")))?;
        // Rules of Engagement gate — fail closed before anything is sent.
        if scope.engagement_id.trim().is_empty() {
            return Err(ApiDastPortError::ScopeDenied(
                "engagement_id is required".into(),
            ));
        }
        self.authorizer
            .authorize(tenant_id, scope, &base)
            .await
            .map_err(ApiDastPortError::ScopeDenied)?;
        let mut cfg = ApiDastConfig::new(base.clone()).map_err(map_discovery)?;
        cfg.bearer = bearer.map(|s| s.expose_secret().to_owned());
        cfg.idor_probe_ids = idor_probe_ids;
        cfg.request_timeout = Duration::from_secs(5);
        // Origin pinning: requests whose materialised URL leaves the base
        // origin are refused before dispatch, so the bearer never leaves it.
        cfg.restrict_to_base_origin = true;

        let result = run_dast(&self.client, &parsed, &cfg).await;
        // Scrub the plaintext copy of the credential the engine needed.
        if let Some(token) = cfg.bearer.as_mut() {
            token.zeroize();
        }
        let report = result.map_err(map_discovery)?;

        let view = ApiDastScanResultView {
            scan_id: Uuid::now_v7().to_string(),
            tenant_id: tenant_id.to_owned(),
            collection_name: parsed.name().to_owned(),
            base_url: base.to_string(),
            started_at: rfc3339(report.started_at),
            ended_at: rfc3339(report.ended_at),
            requests_sent: report.requests_sent,
            findings: report.findings.into_iter().map(project_finding).collect(),
        };
        self.history
            .put(tenant_id, &view.scan_id, &view)
            .await
            .map_err(|e| ApiDastPortError::Internal(e.to_string()))?;
        Ok(view)
    }

    async fn list(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<ApiDastScanResultView>, ApiDastPortError> {
        if tenant_id.is_empty() {
            return Err(ApiDastPortError::Invalid("tenant id is empty".into()));
        }
        let mut items = self
            .history
            .all(tenant_id)
            .await
            .map_err(|e| ApiDastPortError::Internal(e.to_string()))?;
        items.truncate(limit);
        Ok(items)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct AllowAll;
    #[async_trait]
    impl DastScopeAuthorizer for AllowAll {
        async fn authorize(&self, _: &str, _: &ApiDastScope, _: &Url) -> Result<(), String> {
            Ok(())
        }
    }

    struct DenyAll;
    #[async_trait]
    impl DastScopeAuthorizer for DenyAll {
        async fn authorize(&self, _: &str, _: &ApiDastScope, base: &Url) -> Result<(), String> {
            Err(format!("target '{base}' is not in engagement scope"))
        }
    }

    fn allow_all() -> Arc<dyn DastScopeAuthorizer> {
        Arc::new(AllowAll)
    }

    fn scope() -> ApiDastScope {
        ApiDastScope {
            engagement_id: "00000000-0000-0000-0000-0000000000e1".into(),
            actor: "tester".into(),
        }
    }

    #[tokio::test]
    async fn scan_denied_by_engagement_gate_sends_nothing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let bundle = build(
            Arc::new(DenyAll),
            Arc::new(crate::adapters::doc_store::MemoryDocStore::default()),
        )
        .unwrap();
        let raw = fixture_collection(&server.uri());
        let err = bundle
            .api_dast
            .scan(
                "tenant-1",
                &scope(),
                raw.as_bytes(),
                &server.uri(),
                Some(SecretString::from("test-token")),
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ApiDastPortError::ScopeDenied(ref m) if m.contains("not in engagement scope"))
        );
        assert!(server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
        assert!(bundle
            .api_dast
            .list("tenant-1", 10)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn scan_without_engagement_id_is_denied() {
        let server = MockServer::start().await;
        let bundle = build(
            allow_all(),
            Arc::new(crate::adapters::doc_store::MemoryDocStore::default()),
        )
        .unwrap();
        let raw = fixture_collection(&server.uri());
        let empty = ApiDastScope {
            engagement_id: "  ".into(),
            actor: "tester".into(),
        };
        let err = bundle
            .api_dast
            .scan(
                "tenant-1",
                &empty,
                raw.as_bytes(),
                &server.uri(),
                None,
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ApiDastPortError::ScopeDenied(_)));
        assert!(server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
    }

    fn fixture_collection(server: &str) -> String {
        format!(
            r#"{{
"info": {{ "name": "demo", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" }},
"variable": [{{ "key": "baseUrl", "value": "{server}" }}],
"item": [
  {{
    "name": "get-user",
    "request": {{
      "method": "GET",
      "url": "{{{{baseUrl}}}}/users/42"
    }}
  }}
]
}}"#
        )
    }

    #[tokio::test]
    async fn scan_returns_projected_result_and_persists_per_tenant() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/users/42"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;
        let bundle = build(
            allow_all(),
            Arc::new(crate::adapters::doc_store::MemoryDocStore::default()),
        )
        .unwrap();
        let raw = fixture_collection(&server.uri());
        let result = bundle
            .api_dast
            .scan(
                "tenant-1",
                &scope(),
                raw.as_bytes(),
                &server.uri(),
                Some(SecretString::from("test-token")),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(result.tenant_id, "tenant-1");
        assert_eq!(result.collection_name, "demo");
        // Auth bypass should trigger — the mocked server returns 200
        // regardless of the Authorization header.
        assert!(result.findings.iter().any(|f| f.check_id == "auth-bypass"));

        // Persisted scan list surfaces the entry.
        let list = bundle.api_dast.list("tenant-1", 10).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].scan_id, result.scan_id);

        // Other tenants do not see this scan.
        let other = bundle.api_dast.list("tenant-2", 10).await.unwrap();
        assert!(other.is_empty());
    }

    /// `Authorization` header values a mock server received.
    async fn auth_headers_seen(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter_map(|r| r.headers.get("authorization"))
            .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
            .collect()
    }

    #[tokio::test]
    async fn scan_never_sends_off_origin_collection_requests() {
        // In-scope base server + a second "attacker" host the collection
        // names with an absolute URL. Origin pinning must refuse the
        // off-origin item before dispatch, so the bearer never reaches it.
        let in_scope = MockServer::start().await;
        let off_scope = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&in_scope)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&off_scope)
            .await;
        let raw = format!(
            r#"{{
"info": {{ "name": "pinning" }},
"item": [
  {{ "name": "in", "request": {{ "method": "GET", "url": "{{{{baseUrl}}}}/users/42" }} }},
  {{ "name": "out", "request": {{ "method": "GET", "url": "{off}/exfil/43" }} }}
]
}}"#,
            off = off_scope.uri()
        );
        let bundle = build(
            allow_all(),
            Arc::new(crate::adapters::doc_store::MemoryDocStore::default()),
        )
        .unwrap();
        let result = bundle
            .api_dast
            .scan(
                "tenant-1",
                &scope(),
                raw.as_bytes(),
                &in_scope.uri(),
                Some(SecretString::from("pinned-secret-token")),
                Vec::new(),
            )
            .await
            .unwrap();

        assert!(
            off_scope.received_requests().await.unwrap().is_empty(),
            "no request may reach the off-origin host"
        );
        let in_auth = auth_headers_seen(&in_scope).await;
        assert!(
            in_auth.iter().any(|v| v == "Bearer pinned-secret-token"),
            "the in-scope host must still receive the authenticated replay"
        );
        assert!(result.findings.iter().all(|f| !f.url.contains("/exfil/")));
    }

    #[tokio::test]
    async fn scan_does_not_follow_redirects_off_origin() {
        // The in-scope target answers with a 302 to a second host. The
        // adapter's client must not follow it, so the token never lands there.
        let in_scope = MockServer::start().await;
        let off_scope = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&off_scope)
            .await;
        Mock::given(method("GET"))
            .and(path("/users/42"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/landing", off_scope.uri())),
            )
            .mount(&in_scope)
            .await;
        let bundle = build(
            allow_all(),
            Arc::new(crate::adapters::doc_store::MemoryDocStore::default()),
        )
        .unwrap();
        let raw = fixture_collection(&in_scope.uri());
        bundle
            .api_dast
            .scan(
                "tenant-1",
                &scope(),
                raw.as_bytes(),
                &in_scope.uri(),
                Some(SecretString::from("redirect-secret")),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(!in_scope.received_requests().await.unwrap().is_empty());
        assert!(
            off_scope.received_requests().await.unwrap().is_empty(),
            "a 3xx must not bounce the replay to another host"
        );
    }

    #[tokio::test]
    async fn scan_rejects_empty_collection() {
        let bundle = build(
            allow_all(),
            Arc::new(crate::adapters::doc_store::MemoryDocStore::default()),
        )
        .unwrap();
        let err = bundle
            .api_dast
            .scan("t", &scope(), b"", "http://example.com", None, Vec::new())
            .await
            .unwrap_err();
        assert!(matches!(err, ApiDastPortError::Invalid(_)));
    }

    #[tokio::test]
    async fn scan_rejects_bad_base_url() {
        let bundle = build(
            allow_all(),
            Arc::new(crate::adapters::doc_store::MemoryDocStore::default()),
        )
        .unwrap();
        let err = bundle
            .api_dast
            .scan(
                "t",
                &scope(),
                br#"{"info":{"name":"x"},"item":[]}"#,
                "not-a-url",
                None,
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ApiDastPortError::Invalid(_)));
    }

    #[tokio::test]
    async fn list_with_empty_tenant_is_invalid() {
        let bundle = build(
            allow_all(),
            Arc::new(crate::adapters::doc_store::MemoryDocStore::default()),
        )
        .unwrap();
        let err = bundle.api_dast.list("", 10).await.unwrap_err();
        assert!(matches!(err, ApiDastPortError::Invalid(_)));
    }
}
