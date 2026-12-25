//! Hunt adapter (P3-006): `POST /v1/hunt/query`.
//!
//! [`sx_hunt`] parses and compiles the query (which validates it and fixes
//! the tenant), then [`IngestedEvents`] answers it from the log events the
//! platform ingested for that tenant. Every query is written to the audit
//! chain.

use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use sx_api::port::{HuntPort, HuntPortError};
use sx_api::view::hunt_view::HuntQueryResponse;
use sx_hunt::ast::HuntQuery;
use sx_hunt::compile::CompiledQuery;
use sx_hunt::error::ExecError;
use sx_hunt::{
    AuditHook, HuntError, HuntExecutor, HuntResult, HuntService, NullHuntService, RowMap,
};
use sx_log_ingest::OcsfEvent;

use super::log_ingest::LogIngestAdapter;

/// Newest events one query looks at; matches what the store retains.
const MAX_SCANNED: usize = 50_000;

/// Build the hunt port over the ingested events.
pub(crate) fn build(events: Arc<LogIngestAdapter>, audit: Arc<dyn AuditHook>) -> Arc<dyn HuntPort> {
    Arc::new(HuntAdapter {
        svc: NullHuntService::new(Arc::new(IngestedEvents(events)), audit),
    })
}

struct IngestedEvents(Arc<LogIngestAdapter>);

#[async_trait]
impl HuntExecutor for IngestedEvents {
    async fn run(
        &self,
        tenant_id: &str,
        ast: &HuntQuery,
        _query: &CompiledQuery,
    ) -> Result<Vec<RowMap>, ExecError> {
        let events = self
            .0
            .recent(tenant_id, MAX_SCANNED)
            .await
            .map_err(|e| ExecError::Transport(e.to_string()))?;
        let ast = ast.clone();
        // Up to 50k rows: keep the evaluation off the async workers.
        tokio::task::spawn_blocking(move || {
            let rows = events.iter().map(to_row).collect();
            sx_hunt::local::evaluate(&ast, rows, time::OffsetDateTime::now_utc())
        })
        .await
        .map_err(|e| ExecError::Transport(e.to_string()))
    }
}

/// Project an event onto the hunt schema. Columns the source does not
/// provide are null.
fn to_row(event: &OcsfEvent) -> RowMap {
    use serde_json::{json, Value};

    let observable = |names: &[&str]| {
        let found = event
            .observables
            .iter()
            .find(|o| names.contains(&o.name.as_str()));
        found.map(|o| o.value.as_str())
    };
    let port = |names: &[&str]| observable(names).and_then(|p| p.parse::<u16>().ok());
    let columns: [(&str, Value); 18] = [
        ("tenant_id", json!(event.metadata.tenant_id)),
        ("event_time", json!(event.time)),
        (
            "event_id",
            json!(hex::encode(Sha256::digest(format!(
                "{}{}",
                event.time, event.raw
            )))),
        ),
        ("class_uid", json!(event.class_uid)),
        ("category_uid", json!(event.category_uid)),
        ("severity_id", json!(event.severity_id)),
        ("source_type", json!(event.metadata.source_type)),
        ("product", json!(event.metadata.product)),
        ("src_ip", json!(observable(&["src_ip"]))),
        ("dst_ip", json!(observable(&["dst_ip", "dest_ip"]))),
        ("src_port", json!(port(&["src_port"]))),
        ("dst_port", json!(port(&["dst_port", "dest_port"]))),
        ("user_name", json!(observable(&["user.name", "user.arn"]))),
        ("hostname", json!(observable(&["hostname"]))),
        ("raw", json!(event.raw)),
        ("bytes_in", Value::Null),
        ("bytes_out", Value::Null),
        ("duration_ms", Value::Null),
    ];
    columns
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

struct HuntAdapter {
    svc: NullHuntService,
}

#[async_trait]
impl HuntPort for HuntAdapter {
    async fn query(
        &self,
        tenant_id: &str,
        user_id: &str,
        raw_query: &str,
    ) -> Result<HuntQueryResponse, HuntPortError> {
        if tenant_id.is_empty() {
            return Err(HuntPortError::Invalid("tenant_id is empty".into()));
        }
        if user_id.is_empty() {
            return Err(HuntPortError::Invalid("user_id is empty".into()));
        }
        if raw_query.trim().is_empty() {
            return Err(HuntPortError::Invalid("query is empty".into()));
        }
        match self.svc.run(tenant_id, user_id, raw_query).await {
            Ok(result) => Ok(project(result)),
            Err(HuntError::Parse(e)) => Err(HuntPortError::Invalid(format!("parse: {e}"))),
            Err(HuntError::Compile(e)) => Err(HuntPortError::Invalid(format!("compile: {e}"))),
            Err(HuntError::Exec(e)) => Err(HuntPortError::Dependency(format!("exec: {e}"))),
        }
    }
}

/// Project an in-process [`HuntResult`] onto the wire DTO.
fn project(r: HuntResult) -> HuntQueryResponse {
    let row_count = r.rows.len();
    HuntQueryResponse {
        rows: r.rows,
        compiled_sql: r.compiled_sql,
        table: r.table,
        row_count,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::literal_string_with_formatting_args
)]
mod tests {
    use super::*;
    use sx_api::port::LogIngestPort as _;
    use sx_hunt::InMemoryAuditHook;

    struct Fixture {
        hunt: Arc<dyn HuntPort>,
        audit: Arc<InMemoryAuditHook>,
        events: Arc<LogIngestAdapter>,
    }

    async fn build() -> Fixture {
        let events = crate::adapters::log_ingest::build(
            &sx_config::schema::log_ingest::LogIngestRateLimitConfig::default(),
            Arc::new(crate::adapters::doc_store::MemoryDocStore::default()),
            None,
        )
        .await
        .events;
        let audit = Arc::new(InMemoryAuditHook::default());
        Fixture {
            hunt: super::build(
                Arc::clone(&events),
                Arc::clone(&audit) as Arc<dyn AuditHook>,
            ),
            audit,
            events,
        }
    }

    #[tokio::test]
    async fn finds_ingested_events_of_the_callers_tenant_only() {
        let f = build().await;
        for (tenant, ip) in [
            ("tenant-a", "203.0.113.5"),
            ("tenant-a", "198.51.100.7"),
            ("tenant-b", "203.0.113.5"),
        ] {
            let line = serde_json::json!({
                "eventTime": "2026-06-12T10:30:01Z",
                "eventSource": "ec2.amazonaws.com",
                "eventName": "RunInstances",
                "awsRegion": "us-east-1",
                "sourceIPAddress": ip,
            });
            f.events
                .ingest_one(tenant, "cloudtrail", &line.to_string())
                .await
                .unwrap();
        }
        let query = r#"events_raw | where src_ip == "203.0.113.5" | project src_ip, tenant_id"#;
        let resp = f.hunt.query("tenant-a", "alice", query).await.unwrap();
        assert_eq!(resp.row_count, 1);
        assert_eq!(resp.rows[0]["tenant_id"], "tenant-a");
        let query = "events_raw | summarize dcount(src_ip) by source_type";
        let resp = f.hunt.query("tenant-a", "alice", query).await.unwrap();
        assert_eq!(resp.rows[0]["dcount_src_ip"], 2);
    }

    #[tokio::test]
    async fn parse_error_surfaces_as_invalid() {
        let bundle = build().await;
        let err = bundle
            .hunt
            .query(
                "tenant-a",
                "alice",
                "events_raw | wherrre user_name == \"a\"",
            )
            .await
            .expect_err("should fail");
        assert!(matches!(err, HuntPortError::Invalid(m) if m.contains("parse")));
    }

    #[tokio::test]
    async fn empty_tenant_rejected() {
        let bundle = build().await;
        let err = bundle
            .hunt
            .query("", "alice", "events_raw")
            .await
            .expect_err("should fail");
        assert!(matches!(err, HuntPortError::Invalid(_)));
    }

    #[tokio::test]
    async fn empty_user_rejected() {
        let bundle = build().await;
        let err = bundle
            .hunt
            .query("tenant-a", "", "events_raw")
            .await
            .expect_err("should fail");
        assert!(matches!(err, HuntPortError::Invalid(_)));
    }

    #[tokio::test]
    async fn empty_query_rejected() {
        let bundle = build().await;
        let err = bundle
            .hunt
            .query("tenant-a", "alice", "   ")
            .await
            .expect_err("should fail");
        assert!(matches!(err, HuntPortError::Invalid(_)));
    }

    #[tokio::test]
    async fn injection_payload_does_not_appear_in_compiled_sql() {
        // Adversarial: classic SQL injection inside the analyst query.
        let bundle = build().await;
        let resp = bundle
            .hunt
            .query(
                "tenant-a",
                "mallory",
                r#"events_raw | where user_name == "alice'; DROP TABLE events_raw; --""#,
            )
            .await
            .expect("ok");
        assert!(!resp.compiled_sql.contains("DROP"));
        assert!(!resp.compiled_sql.contains("--"));
        // The literal value lives in the param map, not the SQL.
        assert!(resp.compiled_sql.contains("user_name = {p0:String}"));
    }

    #[tokio::test]
    async fn tenant_isolation_is_non_bypassable() {
        // Caller is `tenant-a` but the analyst writes a predicate
        // referencing `tenant-b`. The compiler MUST `AND`-inject the real
        // tenant binding so the analyst's predicate can never widen the
        // visibility scope.
        let bundle = build().await;
        let resp = bundle
            .hunt
            .query(
                "tenant-a",
                "mallory",
                r#"events_raw | where tenant_id == "tenant-b""#,
            )
            .await
            .expect("ok");
        // Both predicates appear; the synthetic one binds the real
        // tenant.
        assert!(resp.compiled_sql.contains("tenant_id = {tenant:String}"));
        assert!(resp.compiled_sql.contains("tenant_id = {p0:String}"));
    }

    #[tokio::test]
    async fn audit_records_every_query() {
        let bundle = build().await;
        let _ = bundle
            .hunt
            .query("tenant-a", "alice", "events_raw")
            .await
            .expect("ok");
        let _ = bundle
            .hunt
            .query("tenant-a", "alice", "events_raw | bogus stage here")
            .await
            .expect_err("parse should fail");
        let snap = bundle.audit.snapshot().await;
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].outcome, "ok");
        assert_eq!(snap[0].tenant_id, "tenant-a");
        assert_eq!(snap[1].outcome, "parse_error");
    }
}
