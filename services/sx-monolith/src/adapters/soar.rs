//! SOAR adapter (P3-005) — wires `sx_soar::InMemorySoarService` behind
//! the [`sx_api::port::SoarPort`] HTTP trait.
//!
//! The composition root supplies:
//!
//! * an [`sx_soar::ActionRegistry`] populated with the three MVP
//!   downstream adapters (HTTP requester, remediation play runner,
//!   webhook emitter) + a no-op stub used in tests;
//! * an optional `sx_audit::RecordAuditEventUseCase` so workflow CRUD +
//!   run events flow into the platform-wide audit log.
//!
//! The adapter validates uuid path parameters before forwarding to the
//! service so the in-crate store never sees malformed input.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::types::Json;
use sqlx::{PgPool, Row as _};
use sx_api::port::{
    EngagementPortError, FindingRepositoryPort, IrPlaybooksPort, SoarPort, SoarPortError,
};
use sx_api::view::finding_view::FindingView;
use sx_api::view::soar_view::{
    CreateWorkflowRequest, WorkflowRunView, WorkflowSummaryView, WorkflowView,
};
use sx_audit::prelude::{Actor, ActorKind, AuditAction, NewAuditEvent, RecordAuditEventUseCase};
use sx_core::reference::url_guard::resolve_scan_target;
use sx_core::value_object::ids::TenantId;
use sx_soar::{
    Action, ActionExecutor, ActionRegistry, AuditHook, DagExecutor, InMemorySoarService, Node,
    SoarError, SoarService, TriggerEvent, Workflow, WorkflowDraft, WorkflowRun,
};
use sx_webhooks::signing::rotator::RotationPolicy;
use sx_webhooks::signing::signer::{SignedPayload, SignerError, WebhookSigner};
use sx_webhooks::WebhookKeyRotator;
use tracing::warn;
use uuid::Uuid;

/// SOAR audit `resource_kind` label persisted on every CRUD/run event.
const RESOURCE_KIND: &str = "soar_workflow";

/// What the workflow actions act through.
pub(crate) struct SoarActions {
    /// Signs `emit_webhook` bodies with the tenant's webhook key.
    pub signer: WebhookKeyRotator,
    /// Opens the incidents `run_remediation_play` asks for.
    pub incidents: Arc<dyn IrPlaybooksPort>,
}

/// Bundle returned to the composition root.
#[derive(Clone)]
pub(crate) struct SoarBundle {
    /// HTTP-facing SOAR port.
    pub soar: Arc<dyn SoarPort>,
    svc: Arc<dyn SoarService>,
}

/// Build the SOAR service: workflows and runs live in Postgres when a pool
/// is given, else in memory.
pub(crate) fn build(
    actions: SoarActions,
    audit_recorder: Option<Arc<RecordAuditEventUseCase>>,
    postgres: Option<(PgPool, u64)>,
) -> SoarBundle {
    let registry = Arc::new(registry(actions, Outbound::default()));
    let audit: Option<Arc<dyn AuditHook>> =
        audit_recorder.map(|r| Arc::new(SoarAuditBridge { inner: r }) as Arc<dyn AuditHook>);
    let svc: Arc<dyn SoarService> = match postgres {
        Some((pool, stmt_timeout_ms)) => Arc::new(PgSoarService::new(
            pool,
            stmt_timeout_ms,
            Arc::clone(&registry),
            audit,
        )),
        None => Arc::new(InMemorySoarService::new(registry, audit)),
    };
    SoarBundle {
        soar: Arc::new(SoarAdapter {
            svc: Arc::clone(&svc),
        }),
        svc,
    }
}

fn registry(actions: SoarActions, http: Outbound) -> ActionRegistry {
    ActionRegistry::new()
        .register("http_request", Arc::new(HttpRequest(http)))
        .register(
            "run_remediation_play",
            Arc::new(RemediationPlay(actions.incidents)),
        )
        .register(
            "emit_webhook",
            Arc::new(WebhookEmit {
                http,
                signer: actions.signer,
            }),
        )
        .register("noop", Arc::new(Noop))
}

/// Run the tenant's matching `finding_created` workflows whenever `inner`
/// stores a finding it did not have yet.
pub(crate) fn run_on_new_findings(
    inner: Arc<dyn FindingRepositoryPort>,
    bundle: &SoarBundle,
) -> Arc<dyn FindingRepositoryPort> {
    Arc::new(TriggeringFindings {
        inner,
        svc: Arc::clone(&bundle.svc),
    })
}

struct TriggeringFindings {
    inner: Arc<dyn FindingRepositoryPort>,
    svc: Arc<dyn SoarService>,
}

async fn run_matching(svc: &dyn SoarService, tenant: Uuid, event: TriggerEvent) {
    let workflows = match svc.list_workflows(tenant).await {
        Ok(w) => w,
        Err(e) => {
            warn!(target: "adapters.soar", error = %e, "workflows not triggered");
            return;
        }
    };
    for wf in workflows.into_iter().filter(|w| w.enabled) {
        let fires = wf
            .definition
            .nodes
            .iter()
            .any(|n| matches!(n, Node::Trigger { trigger, .. } if trigger.matches(&event)));
        if !fires {
            continue;
        }
        if let Err(e) = svc.run_workflow(tenant, wf.id, event.clone()).await {
            warn!(target: "adapters.soar", workflow_id = %wf.id, error = %e, "triggered run failed");
        }
    }
}

#[async_trait]
impl FindingRepositoryPort for TriggeringFindings {
    async fn list(
        &self,
        tenant_id: &str,
        offset: u64,
        limit: u32,
    ) -> Result<Vec<FindingView>, EngagementPortError> {
        self.inner.list(tenant_id, offset, limit).await
    }

    async fn get(&self, tenant_id: &str, id: &str) -> Result<FindingView, EngagementPortError> {
        self.inner.get(tenant_id, id).await
    }

    async fn update_status(
        &self,
        tenant_id: &str,
        id: &str,
        new_status: &str,
        comment: Option<&str>,
    ) -> Result<FindingView, EngagementPortError> {
        self.inner
            .update_status(tenant_id, id, new_status, comment)
            .await
    }

    async fn insert(&self, view: FindingView) -> Result<FindingView, EngagementPortError> {
        // Emitters re-insert what they observe again; that is not a new finding.
        let is_new = matches!(
            self.inner.get(&view.tenant_id, &view.id).await,
            Err(EngagementPortError::NotFound)
        );
        let stored = self.inner.insert(view).await?;
        let severity = serde_json::from_value(serde_json::json!(stored.severity.to_lowercase()));
        if let (true, Ok(tenant), Ok(severity)) =
            (is_new, Uuid::parse_str(&stored.tenant_id), severity)
        {
            let event = TriggerEvent::FindingCreated {
                finding_id: stored.id.clone(),
                severity,
                payload: serde_json::json!({
                    "title": stored.title,
                    "asset_id": stored.asset_id,
                    "cve_id": stored.cve_id,
                }),
            };
            let svc = Arc::clone(&self.svc);
            tokio::spawn(async move { run_matching(svc.as_ref(), tenant, event).await });
        }
        Ok(stored)
    }

    async fn touch_last_seen(
        &self,
        tenant_id: &str,
        id: &str,
        at: time::OffsetDateTime,
    ) -> Result<(), EngagementPortError> {
        self.inner.touch_last_seen(tenant_id, id, at).await
    }
}

// ---------------------------------------------------------------------------
// Durable Postgres-backed SOAR service (workflows + runs survive restart)
// ---------------------------------------------------------------------------

/// Postgres-backed [`SoarService`].
///
/// The composition root bound SOAR to the in-memory service, so every saved
/// automation workflow and its run history was lost on a monolith restart and
/// invisible across instances. This persists them.
///
/// The action registry / [`DagExecutor`] is static orchestration (not
/// data-loss), so it is reused verbatim — `run_workflow` loads the workflow
/// from Postgres, runs the DAG through the same executor, and persists the
/// resulting [`WorkflowRun`]. Each [`Workflow`]/[`WorkflowRun`] aggregate is
/// stored losslessly as JSONB keyed by `(tenant_id, id)`, with scalar
/// projections (`name`/`enabled`, `workflow_id`/`started_at`) for listing.
///
/// Both ids are bound explicitly and every query carries a `tenant_id`
/// predicate, so — like the other id-keyed stores in this program — the
/// tables are not under tenant RLS.
struct PgSoarService {
    pool: PgPool,
    stmt_timeout_ms: u64,
    executor: Arc<DagExecutor>,
    audit: Option<Arc<dyn AuditHook>>,
}

impl std::fmt::Debug for PgSoarService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgSoarService").finish_non_exhaustive()
    }
}

impl PgSoarService {
    fn new(
        pool: PgPool,
        stmt_timeout_ms: u64,
        registry: Arc<ActionRegistry>,
        audit: Option<Arc<dyn AuditHook>>,
    ) -> Self {
        Self {
            pool,
            stmt_timeout_ms,
            executor: Arc::new(DagExecutor::new(registry)),
            audit,
        }
    }

    fn internal(e: impl std::fmt::Display) -> SoarError {
        SoarError::internal(format!("soar store: {e}"))
    }

    async fn begin(&self) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, SoarError> {
        let mut tx = self.pool.begin().await.map_err(Self::internal)?;
        let bounded = self.stmt_timeout_ms.clamp(1, 60_000);
        sqlx::query(&format!("SET LOCAL statement_timeout = {bounded}"))
            .execute(&mut *tx)
            .await
            .map_err(Self::internal)?;
        Ok(tx)
    }

    async fn emit_audit(&self, tenant_id: Uuid, event: &str, detail: serde_json::Value) {
        if let Some(hook) = self.audit.as_ref() {
            hook.emit(tenant_id, event, detail).await;
        }
    }
}

#[async_trait]
impl SoarService for PgSoarService {
    async fn create_workflow(
        &self,
        tenant_id: Uuid,
        draft: WorkflowDraft,
    ) -> Result<Workflow, SoarError> {
        let id = Uuid::now_v7();
        let wf = draft.into_workflow(id, tenant_id)?;
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO soar_workflows \
                 (tenant_id, workflow_id, name, enabled, aggregate, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, now(), now())",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(&wf.name)
        .bind(wf.enabled)
        .bind(Json(&wf))
        .execute(&mut *tx)
        .await
        .map_err(Self::internal)?;
        tx.commit().await.map_err(Self::internal)?;
        self.emit_audit(
            tenant_id,
            "workflow_created",
            serde_json::json!({ "workflow_id": id, "name": wf.name }),
        )
        .await;
        Ok(wf)
    }

    async fn get_workflow(
        &self,
        tenant_id: Uuid,
        workflow_id: Uuid,
    ) -> Result<Workflow, SoarError> {
        let mut tx = self.begin().await?;
        let row = sqlx::query(
            "SELECT aggregate FROM soar_workflows WHERE tenant_id = $1 AND workflow_id = $2",
        )
        .bind(tenant_id)
        .bind(workflow_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(Self::internal)?;
        tx.commit().await.map_err(Self::internal)?;
        let row = row.ok_or(SoarError::NotFound)?;
        row.try_get::<Json<Workflow>, _>("aggregate")
            .map(|j| j.0)
            .map_err(Self::internal)
    }

    async fn list_workflows(&self, tenant_id: Uuid) -> Result<Vec<Workflow>, SoarError> {
        let mut tx = self.begin().await?;
        let rows = sqlx::query("SELECT aggregate FROM soar_workflows WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(Self::internal)?;
        tx.commit().await.map_err(Self::internal)?;
        rows.iter()
            .map(|r| {
                r.try_get::<Json<Workflow>, _>("aggregate")
                    .map(|j| j.0)
                    .map_err(Self::internal)
            })
            .collect()
    }

    async fn update_workflow(
        &self,
        tenant_id: Uuid,
        workflow_id: Uuid,
        draft: WorkflowDraft,
    ) -> Result<Workflow, SoarError> {
        let wf = draft.into_workflow(workflow_id, tenant_id)?;
        let mut tx = self.begin().await?;
        let res = sqlx::query(
            "UPDATE soar_workflows \
             SET name = $3, enabled = $4, aggregate = $5, updated_at = now() \
             WHERE tenant_id = $1 AND workflow_id = $2",
        )
        .bind(tenant_id)
        .bind(workflow_id)
        .bind(&wf.name)
        .bind(wf.enabled)
        .bind(Json(&wf))
        .execute(&mut *tx)
        .await
        .map_err(Self::internal)?;
        tx.commit().await.map_err(Self::internal)?;
        if res.rows_affected() == 0 {
            return Err(SoarError::NotFound);
        }
        self.emit_audit(
            tenant_id,
            "workflow_updated",
            serde_json::json!({ "workflow_id": workflow_id }),
        )
        .await;
        Ok(wf)
    }

    async fn delete_workflow(&self, tenant_id: Uuid, workflow_id: Uuid) -> Result<(), SoarError> {
        let mut tx = self.begin().await?;
        let res =
            sqlx::query("DELETE FROM soar_workflows WHERE tenant_id = $1 AND workflow_id = $2")
                .bind(tenant_id)
                .bind(workflow_id)
                .execute(&mut *tx)
                .await
                .map_err(Self::internal)?;
        tx.commit().await.map_err(Self::internal)?;
        if res.rows_affected() == 0 {
            return Err(SoarError::NotFound);
        }
        self.emit_audit(
            tenant_id,
            "workflow_deleted",
            serde_json::json!({ "workflow_id": workflow_id }),
        )
        .await;
        Ok(())
    }

    async fn run_workflow(
        &self,
        tenant_id: Uuid,
        workflow_id: Uuid,
        event: TriggerEvent,
    ) -> Result<WorkflowRun, SoarError> {
        // Load the durable workflow, then run the DAG through the shared
        // executor — execution is stateless orchestration, only the result
        // is persisted.
        let wf = self.get_workflow(tenant_id, workflow_id).await?;
        self.emit_audit(
            tenant_id,
            "run_started",
            serde_json::json!({ "workflow_id": workflow_id }),
        )
        .await;
        let run = self.executor.execute(&wf, &event).await?;
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO soar_runs \
                 (tenant_id, run_id, workflow_id, started_at, aggregate) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant_id)
        .bind(run.id)
        .bind(workflow_id)
        .bind(&run.started_at)
        .bind(Json(&run))
        .execute(&mut *tx)
        .await
        .map_err(Self::internal)?;
        tx.commit().await.map_err(Self::internal)?;
        self.emit_audit(
            tenant_id,
            "run_completed",
            serde_json::json!({
                "workflow_id": workflow_id,
                "run_id": run.id,
                "status": run.status,
            }),
        )
        .await;
        Ok(run)
    }

    async fn get_run(&self, tenant_id: Uuid, run_id: Uuid) -> Result<WorkflowRun, SoarError> {
        let mut tx = self.begin().await?;
        let row =
            sqlx::query("SELECT aggregate FROM soar_runs WHERE tenant_id = $1 AND run_id = $2")
                .bind(tenant_id)
                .bind(run_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(Self::internal)?;
        tx.commit().await.map_err(Self::internal)?;
        let row = row.ok_or(SoarError::NotFound)?;
        row.try_get::<Json<WorkflowRun>, _>("aggregate")
            .map(|j| j.0)
            .map_err(Self::internal)
    }

    async fn list_runs(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<WorkflowRun>, SoarError> {
        let capped = i64::try_from(limit).unwrap_or(i64::MAX).clamp(0, 1000);
        let mut tx = self.begin().await?;
        // `started_at` is an RFC-3339 string, which sorts lexicographically
        // in chronological order, so a text ORDER BY gives newest-first.
        let rows = sqlx::query(
            "SELECT aggregate FROM soar_runs WHERE tenant_id = $1 \
             ORDER BY started_at DESC LIMIT $2",
        )
        .bind(tenant_id)
        .bind(capped)
        .fetch_all(&mut *tx)
        .await
        .map_err(Self::internal)?;
        tx.commit().await.map_err(Self::internal)?;
        rows.iter()
            .map(|r| {
                r.try_get::<Json<WorkflowRun>, _>("aggregate")
                    .map(|j| j.0)
                    .map_err(Self::internal)
            })
            .collect()
    }
}

/// HTTP-facing adapter — projects in-process types onto wire DTOs.
pub(crate) struct SoarAdapter {
    svc: Arc<dyn SoarService>,
}

impl std::fmt::Debug for SoarAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoarAdapter").finish_non_exhaustive()
    }
}

fn parse_uuid(label: &str, raw: &str) -> Result<Uuid, SoarPortError> {
    Uuid::parse_str(raw).map_err(|_| SoarPortError::Invalid(format!("invalid {label} uuid")))
}

fn parse_tenant(tenant_id: &str) -> Result<Uuid, SoarPortError> {
    Uuid::parse_str(tenant_id).map_err(|_| SoarPortError::Invalid("invalid tenant uuid".into()))
}

fn map_soar(err: SoarError) -> SoarPortError {
    match err {
        SoarError::NotFound => SoarPortError::NotFound,
        SoarError::InvalidDefinition(m) => SoarPortError::Invalid(m),
        SoarError::ActionFailed { node_id, reason } => {
            SoarPortError::Invalid(format!("action `{node_id}` failed: {reason}"))
        }
        SoarError::Storage(m) | SoarError::Internal(m) => SoarPortError::Internal(m),
    }
}

#[async_trait]
impl SoarPort for SoarAdapter {
    async fn create_workflow(
        &self,
        tenant_id: &str,
        req: CreateWorkflowRequest,
    ) -> Result<WorkflowView, SoarPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let draft = WorkflowDraft {
            name: req.name,
            definition: req.definition,
            enabled: req.enabled,
        };
        let wf = self
            .svc
            .create_workflow(tenant, draft)
            .await
            .map_err(map_soar)?;
        Ok(wf.into())
    }

    async fn get_workflow(
        &self,
        tenant_id: &str,
        workflow_id: &str,
    ) -> Result<WorkflowView, SoarPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let id = parse_uuid("workflow", workflow_id)?;
        let wf = self.svc.get_workflow(tenant, id).await.map_err(map_soar)?;
        Ok(wf.into())
    }

    async fn list_workflows(
        &self,
        tenant_id: &str,
        limit: u32,
    ) -> Result<Vec<WorkflowSummaryView>, SoarPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let workflows = self.svc.list_workflows(tenant).await.map_err(map_soar)?;
        // The in-crate `Workflow` does not retain a per-row creation
        // timestamp today — stamp the wall clock at fetch time so the
        // wire shape stays stable until the persisted column lands.
        let now = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
        Ok(workflows
            .iter()
            .take(limit as usize)
            .map(|w| WorkflowSummaryView::from_workflow(w, now.clone()))
            .collect())
    }

    async fn run_workflow(
        &self,
        tenant_id: &str,
        workflow_id: &str,
        event: TriggerEvent,
    ) -> Result<WorkflowRunView, SoarPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let id = parse_uuid("workflow", workflow_id)?;
        let run = self
            .svc
            .run_workflow(tenant, id, event)
            .await
            .map_err(map_soar)?;
        Ok(run.into())
    }

    async fn get_run(
        &self,
        tenant_id: &str,
        run_id: &str,
    ) -> Result<WorkflowRunView, SoarPortError> {
        let tenant = parse_tenant(tenant_id)?;
        let id = parse_uuid("run", run_id)?;
        let run = self.svc.get_run(tenant, id).await.map_err(map_soar)?;
        Ok(run.into())
    }
}

/// `AuditHook` adapter bridging the SOAR engine's audit emissions into
/// the platform-wide `RecordAuditEventUseCase`.
struct SoarAuditBridge {
    inner: Arc<RecordAuditEventUseCase>,
}

#[async_trait]
impl AuditHook for SoarAuditBridge {
    async fn emit(&self, tenant_id: Uuid, event: &str, detail: serde_json::Value) {
        let tenant_str = tenant_id.to_string();
        let Ok(parsed_tenant) = TenantId::from_str(&tenant_str) else {
            warn!(
                target: "adapters.soar.audit",
                tenant_id = %tenant_id,
                "skipping audit append: malformed tenant id (not a UUID)",
            );
            return;
        };
        let resource_id = if let Some(s) = detail.get("workflow_id").and_then(|v| v.as_str()) {
            s.to_owned()
        } else if let Some(s) = detail.get("run_id").and_then(|v| v.as_str()) {
            s.to_owned()
        } else {
            "soar_workflow".to_owned()
        };
        let evt = NewAuditEvent {
            tenant_id: parsed_tenant,
            actor: Actor {
                kind: ActorKind::Service,
                id: "sx_soar".to_owned(),
                ip: None,
                user_agent: None,
            },
            action: AuditAction::Custom {
                code: event.to_owned(),
            },
            resource_kind: RESOURCE_KIND.to_owned(),
            resource_id,
            before: None,
            after: Some(detail),
            request_id: String::new(),
            ts: None,
        };
        if let Err(err) = self.inner.record(evt).await {
            warn!(
                target: "adapters.soar.audit",
                event = %event,
                error = %err,
                "soar audit append failed; in-crate state retains the run",
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Default action executor stubs.
//
// The MVP ships safe-by-default stubs so the SOAR engine fans out
// observable events to logs + the run-log; concrete production adapters
// (real HTTP requester, real sx-webhooks bridge, real remediation play
// runner) land behind these traits in follow-up commits.
// ---------------------------------------------------------------------------

/// How long an outbound action may take.
const OUTBOUND_TIMEOUT: Duration = Duration::from_secs(10);

/// Sends the outbound requests of workflow actions. Workflow authors choose
/// the URL, so the target is checked, only the checked addresses are
/// contacted, redirects are not followed and the response body is not shown.
#[derive(Debug, Clone, Copy, Default)]
struct Outbound {
    /// Lets tests reach a local mock server.
    #[cfg(test)]
    allow_loopback: bool,
}

impl Outbound {
    async fn target(self, url: &str) -> Result<(url::Url, Vec<std::net::SocketAddr>), SoarError> {
        #[cfg(test)]
        if self.allow_loopback {
            return url::Url::parse(url)
                .map(|u| (u, Vec::new()))
                .map_err(|e| SoarError::invalid(e.to_string()));
        }
        resolve_scan_target(url)
            .await
            .map_err(|e| SoarError::invalid(e.to_string()))
    }

    async fn send(
        self,
        method: reqwest::Method,
        url: &str,
        headers: reqwest::header::HeaderMap,
        body: Option<String>,
    ) -> Result<serde_json::Value, SoarError> {
        let (url, addrs) = self.target(url).await?;
        let mut client = reqwest::Client::builder()
            .user_agent("SentinelX-SOAR/0.1")
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(OUTBOUND_TIMEOUT);
        if let (Some(host), false) = (url.host_str(), addrs.is_empty()) {
            client = client.resolve_to_addrs(host, &addrs);
        }
        let mut request = client
            .build()
            .map_err(|e| SoarError::internal(e.to_string()))?
            .request(method, url.clone())
            .headers(headers);
        if let Some(body) = body {
            request = request.body(body);
        }
        let status = request
            .send()
            .await
            .map_err(|e| SoarError::internal(format!("request failed: {}", e.without_url())))?
            .status();
        if !status.is_success() {
            return Err(SoarError::internal(format!("receiver answered {status}")));
        }
        Ok(serde_json::json!({ "url": url.as_str(), "status": status.as_u16() }))
    }
}

fn wrong_action(executor: &str, action: &Action) -> SoarError {
    SoarError::internal(format!(
        "{executor} executor got a {} action",
        action.kind()
    ))
}

/// `http_request`: calls the URL the workflow names.
struct HttpRequest(Outbound);

#[async_trait]
impl ActionExecutor for HttpRequest {
    async fn execute(
        &self,
        _tenant_id: Uuid,
        action: &Action,
        _trigger_payload: &serde_json::Value,
    ) -> Result<serde_json::Value, SoarError> {
        let Action::HttpRequest {
            method,
            url,
            headers,
            body,
        } = action
        else {
            return Err(wrong_action("http_request", action));
        };
        let invalid = |e: String| SoarError::invalid(e);
        let method = method
            .to_ascii_uppercase()
            .parse()
            .map_err(|_| invalid(format!("unknown HTTP method `{method}`")))?;
        let mut headers: reqwest::header::HeaderMap = headers
            .try_into()
            .map_err(|e: axum::http::Error| invalid(e.to_string()))?;
        if body.is_some() {
            headers.entry(reqwest::header::CONTENT_TYPE).or_insert(
                reqwest::header::HeaderValue::from_static("application/json"),
            );
        }
        self.0
            .send(method, url, headers, body.as_ref().map(ToString::to_string))
            .await
    }
}

/// `run_remediation_play`: opens an incident that follows the IR playbook.
struct RemediationPlay(Arc<dyn IrPlaybooksPort>);

#[async_trait]
impl ActionExecutor for RemediationPlay {
    async fn execute(
        &self,
        tenant_id: Uuid,
        action: &Action,
        trigger_payload: &serde_json::Value,
    ) -> Result<serde_json::Value, SoarError> {
        let Action::RunRemediationPlay { play_id, params } = action else {
            return Err(wrong_action("run_remediation_play", action));
        };
        let text = |v: &serde_json::Value, at: &str| {
            v.pointer(at)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let title = text(params, "/title")
            .or_else(|| text(trigger_payload, "/payload/title"))
            .unwrap_or_else(|| format!("SOAR: {play_id}"));
        let severity = text(params, "/severity").or_else(|| text(trigger_payload, "/severity"));
        let incident = self
            .0
            .open_incident(
                &tenant_id.to_string(),
                "sx_soar",
                play_id,
                &title,
                severity.as_deref(),
            )
            .await
            .map_err(|e| SoarError::invalid(format!("playbook `{play_id}`: {e}")))?;
        Ok(serde_json::json!({ "play_id": play_id, "incident_id": incident.id }))
    }
}

/// `emit_webhook`: POSTs a signed event to the receiver the node names.
struct WebhookEmit {
    http: Outbound,
    signer: WebhookKeyRotator,
}

#[async_trait]
impl ActionExecutor for WebhookEmit {
    async fn execute(
        &self,
        tenant_id: Uuid,
        action: &Action,
        trigger_payload: &serde_json::Value,
    ) -> Result<serde_json::Value, SoarError> {
        let Action::EmitWebhook {
            topic,
            payload,
            url,
        } = action
        else {
            return Err(wrong_action("emit_webhook", action));
        };
        let Some(url) = url else {
            return Err(SoarError::invalid(
                "emit_webhook needs a `url` to deliver to",
            ));
        };
        let body = serde_json::json!({
            "id": Uuid::now_v7(),
            "topic": topic,
            "tenant_id": tenant_id,
            "payload": payload.as_ref().unwrap_or(trigger_payload),
        })
        .to_string();
        let signed = self.sign(&tenant_id.to_string(), body.as_bytes()).await?;
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in [
            ("content-type", "application/json"),
            ("x-sentinelx-key-id", signed.kid.as_str()),
            ("x-sentinelx-signature", &signed.signature_header_value()),
        ] {
            let value = value
                .parse()
                .map_err(|_| SoarError::internal("unusable signature header"))?;
            headers.insert(name, value);
        }
        let delivery = self
            .http
            .send(reqwest::Method::POST, url, headers, Some(body))
            .await?;
        Ok(serde_json::json!({ "topic": topic, "delivery": delivery }))
    }
}

impl WebhookEmit {
    /// Sign with the tenant's active key, minting its first one if needed.
    async fn sign(&self, tenant: &str, body: &[u8]) -> Result<SignedPayload, SoarError> {
        let signer = WebhookSigner::new(Arc::clone(self.signer.store()));
        match signer.sign(tenant, body).await {
            Err(SignerError::NoActiveKey) => {
                self.signer
                    .force_rotate(
                        tenant,
                        RotationPolicy::default_med003(),
                        Some("sx_soar".to_owned()),
                    )
                    .await
                    .map_err(|e| SoarError::internal(e.to_string()))?;
                signer.sign(tenant, body).await
            }
            other => other,
        }
        .map_err(|e| SoarError::internal(e.to_string()))
    }
}

struct Noop;
#[async_trait]
impl ActionExecutor for Noop {
    async fn execute(
        &self,
        _tenant_id: Uuid,
        action: &Action,
        _trigger_payload: &serde_json::Value,
    ) -> Result<serde_json::Value, SoarError> {
        Ok(serde_json::json!({ "kind": action.kind() }))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use sx_soar::{Edge, Severity, Trigger, TriggerEvent, WorkflowGraph};

    const PLAY: &str = "ransomware";

    fn actions() -> SoarActions {
        SoarActions {
            signer: WebhookKeyRotator::new(
                Arc::new(sx_webhooks::InMemorySigningKeyStore::new()),
                Arc::new(sx_webhooks::signing::secret_cipher::PlaintextCipher),
                Arc::new(sx_webhooks::signing::audit::InMemoryRotationAuditSink::default()),
            ),
            incidents: crate::adapters::ir::build(None).port,
        }
    }

    fn build(
        audit: Option<Arc<RecordAuditEventUseCase>>,
        postgres: Option<(PgPool, u64)>,
    ) -> SoarBundle {
        super::build(actions(), audit, postgres)
    }

    /// Bundle whose actions may reach a mock server on this machine.
    fn local_bundle() -> SoarBundle {
        let http = Outbound {
            allow_loopback: true,
        };
        let svc: Arc<dyn SoarService> = Arc::new(InMemorySoarService::new(
            Arc::new(registry(actions(), http)),
            None,
        ));
        SoarBundle {
            soar: Arc::new(SoarAdapter {
                svc: Arc::clone(&svc),
            }),
            svc,
        }
    }

    fn graph() -> WorkflowGraph {
        graph_to("https://receiver.invalid")
    }

    fn graph_to(base: &str) -> WorkflowGraph {
        WorkflowGraph {
            nodes: vec![
                Node::Trigger {
                    id: "t".into(),
                    trigger: Trigger::FindingCreated {
                        min_severity: Severity::High,
                    },
                },
                Node::Action {
                    id: "http".into(),
                    action: Action::HttpRequest {
                        method: "POST".into(),
                        url: format!("{base}/incident"),
                        headers: HashMap::new(),
                        body: None,
                    },
                },
                Node::Action {
                    id: "hook".into(),
                    action: Action::EmitWebhook {
                        topic: "soar.demo".into(),
                        payload: None,
                        url: Some(format!("{base}/hook")),
                    },
                },
            ],
            edges: vec![
                Edge {
                    from: "t".into(),
                    to: "http".into(),
                },
                Edge {
                    from: "http".into(),
                    to: "hook".into(),
                },
            ],
        }
    }

    #[tokio::test]
    async fn create_round_trips_through_adapter() {
        let bundle = build(None, None);
        let tenant = Uuid::new_v4().to_string();
        let req = CreateWorkflowRequest {
            name: "demo".into(),
            definition: graph(),
            enabled: true,
        };
        let view = bundle.soar.create_workflow(&tenant, req).await.unwrap();
        assert_eq!(view.tenant_id, tenant);
        let back = bundle.soar.get_workflow(&tenant, &view.id).await.unwrap();
        assert_eq!(back.id, view.id);
        assert_eq!(back.name, "demo");
    }

    fn critical() -> TriggerEvent {
        TriggerEvent::FindingCreated {
            finding_id: "F-1".into(),
            severity: Severity::Critical,
            payload: serde_json::json!({ "title": "Exposed admin" }),
        }
    }

    async fn run(bundle: &SoarBundle, definition: WorkflowGraph) -> WorkflowRunView {
        let tenant = Uuid::new_v4().to_string();
        let req = CreateWorkflowRequest {
            name: "demo".into(),
            definition,
            enabled: true,
        };
        let view = bundle.soar.create_workflow(&tenant, req).await.unwrap();
        bundle
            .soar
            .run_workflow(&tenant, &view.id, critical())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn actions_really_call_their_receivers() {
        use wiremock::matchers::{header_exists, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/incident"))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .and(header_exists("x-sentinelx-signature"))
            .and(header_exists("x-sentinelx-key-id"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let done = run(&local_bundle(), graph_to(&server.uri())).await;
        assert_eq!(done.status, "ok");
        assert_eq!(done.node_results.len(), 3);
    }

    #[tokio::test]
    async fn refused_or_failing_receivers_fail_the_run() {
        let server = wiremock::MockServer::start().await; // answers 404
        assert_eq!(
            run(&local_bundle(), graph_to(&server.uri())).await.status,
            "failed"
        );
        // Production bundles never contact this machine or cloud metadata.
        for base in [server.uri(), "http://169.254.169.254".to_owned()] {
            assert_eq!(
                run(&build(None, None), graph_to(&base)).await.status,
                "failed"
            );
        }
        assert!(server.received_requests().await.unwrap().len() <= 1);
    }

    fn play_graph(play_id: &str) -> WorkflowGraph {
        let mut g = graph();
        g.nodes.truncate(1);
        g.nodes.push(Node::Action {
            id: "play".into(),
            action: Action::RunRemediationPlay {
                play_id: play_id.into(),
                params: serde_json::Value::Null,
            },
        });
        g.edges = vec![Edge {
            from: "t".into(),
            to: "play".into(),
        }];
        g
    }

    #[tokio::test]
    async fn remediation_play_opens_an_incident() {
        let bundle = build(None, None);
        let done = run(&bundle, play_graph(PLAY)).await;
        assert_eq!(done.status, "ok", "{done:?}");
        let done = run(&bundle, play_graph("no-such-play")).await;
        assert_eq!(done.status, "failed");
    }

    #[tokio::test]
    async fn new_finding_runs_matching_workflows_once() {
        let bundle = build(None, None);
        let tenant = Uuid::new_v4();
        let req = CreateWorkflowRequest {
            name: "auto".into(),
            definition: play_graph(PLAY),
            enabled: true,
        };
        bundle
            .soar
            .create_workflow(&tenant.to_string(), req)
            .await
            .unwrap();
        let store = Arc::new(crate::adapters::repository::InMemoryFindings::default());
        let findings = run_on_new_findings(store, &bundle);
        let finding = |id: &str, severity: &str| FindingView {
            id: id.into(),
            tenant_id: tenant.to_string(),
            asset_id: "a".into(),
            severity: severity.into(),
            status: "open".into(),
            title: "t".into(),
            description: String::new(),
            cvss: None,
            cve_id: None,
            first_seen: String::new(),
            last_seen: String::new(),
            metadata: None,
        };
        for f in [
            finding("low", "low"),
            finding("crit", "critical"),
            finding("crit", "critical"),
        ] {
            findings.insert(f).await.unwrap();
        }
        let mut runs = Vec::new();
        for _ in 0..100 {
            runs = bundle.svc.list_runs(tenant, 10).await.unwrap();
            if !runs.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(runs.len(), 1);
        assert_eq!(bundle.svc.list_runs(tenant, 10).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn malformed_tenant_uuid_rejected() {
        let bundle = build(None, None);
        let err = bundle
            .soar
            .get_workflow("not-a-uuid", &Uuid::new_v4().to_string())
            .await
            .unwrap_err();
        assert!(matches!(err, SoarPortError::Invalid(_)));
    }

    #[tokio::test]
    async fn cycle_in_definition_rejected() {
        let bundle = build(None, None);
        let tenant = Uuid::new_v4().to_string();
        let mut g = graph();
        // Introduce a back-edge.
        g.edges.push(Edge {
            from: "hook".into(),
            to: "http".into(),
        });
        let err = bundle
            .soar
            .create_workflow(
                &tenant,
                CreateWorkflowRequest {
                    name: "demo".into(),
                    definition: g,
                    enabled: true,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, SoarPortError::Invalid(_)));
    }

    /// Durability proof against a real Postgres: create a workflow → run it
    /// (DAG executed through the shared executor, run persisted) → *fresh
    /// service (restart-equivalent)* → the workflow and its run history
    /// survive → delete removes the workflow.
    ///
    /// Gated on `TEST_DATABASE_URL` (silent no-op in CI; workspace live-DB
    /// fixture convention). The SOAR tables have no tenant FK.
    #[tokio::test]
    async fn pg_soar_workflow_and_runs_survive_restart() {
        #[allow(clippy::disallowed_methods)]
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let tenant = Uuid::new_v4();
        let workflow_id;
        let run_id;
        {
            let pool = sqlx::PgPool::connect(&url).await.expect("connect");
            let svc = PgSoarService::new(
                pool,
                15_000,
                Arc::new(registry(actions(), Outbound::default())),
                None,
            );
            let wf = svc
                .create_workflow(
                    tenant,
                    WorkflowDraft {
                        name: "live".into(),
                        definition: graph(),
                        enabled: true,
                    },
                )
                .await
                .expect("create");
            workflow_id = wf.id;
            assert_eq!(svc.list_workflows(tenant).await.unwrap().len(), 1);
            let run = svc
                .run_workflow(
                    tenant,
                    workflow_id,
                    TriggerEvent::FindingCreated {
                        finding_id: "F-1".into(),
                        severity: Severity::Critical,
                        payload: serde_json::json!({}),
                    },
                )
                .await
                .expect("run");
            run_id = run.id;
        }

        // Fresh service == a fresh process. In-memory state would be gone.
        {
            let pool = sqlx::PgPool::connect(&url).await.expect("reconnect");
            let svc = PgSoarService::new(
                pool,
                15_000,
                Arc::new(registry(actions(), Outbound::default())),
                None,
            );
            let wf = svc
                .get_workflow(tenant, workflow_id)
                .await
                .expect("workflow survived restart");
            assert_eq!(wf.name, "live");
            let got_run = svc
                .get_run(tenant, run_id)
                .await
                .expect("run survived restart");
            assert_eq!(got_run.id, run_id);
            assert!(svc
                .list_runs(tenant, 10)
                .await
                .unwrap()
                .iter()
                .any(|r| r.id == run_id));
            svc.delete_workflow(tenant, workflow_id)
                .await
                .expect("delete");
            assert!(matches!(
                svc.get_workflow(tenant, workflow_id).await,
                Err(SoarError::NotFound)
            ));
        }
    }
}
