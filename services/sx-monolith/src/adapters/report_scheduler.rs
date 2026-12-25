//! Scheduled report distribution (wires the sx-report scheduler engine).
//!
//! The scheduling engine in `sx_report::scheduler` (cron evaluation, store,
//! email / S3 / webhook dispatch, retry + dead-letter + audit) is fully
//! built and tested; what was missing was the service wiring. This module:
//!
//! * implements [`SchedulerReportPort`] by delegating to the existing
//!   [`sx_api::port::ReportRenderPort`] (so the scheduler renders through
//!   the same path as `POST /v1/reports/render`);
//! * spawns a background tick loop that runs due schedules on an interval,
//!   with retry, automatic disabling after repeated failures, and an audit
//!   entry per run;
//! * keeps schedules in the tenant document store.
//!
//! Reports are delivered by e-mail. Without an SMTP relay a schedule could
//! never deliver anything, so creating one is refused.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sx_api::port::{ReportRenderPort, ReportSchedulePort, ReportSchedulePortError};
use sx_api::view::report_schedule_view::{CreateReportScheduleRequest, ReportScheduleView};
use sx_api::view::report_view::ReportRenderRequestView;
use sx_audit::prelude::{Actor, ActorKind, AuditAction, NewAuditEvent, RecordAuditEventUseCase};
use sx_report::error::ReportError;
use sx_report::port::ReportFormat;
use sx_report::scheduler::{
    CronEvaluator, DeadLetterQueue, ReportSchedule, RetryPolicy, ScheduleAuditAction,
    ScheduleAuditHook, ScheduleStore, Scheduler, SchedulerContext, SchedulerReportArtifact,
    SchedulerReportPort,
};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

use super::doc_store::{DocStore, Docs};
use super::mailer::Mailer;

/// Default tick cadence for the background scheduler loop.
const TICK_INTERVAL: Duration = Duration::from_secs(60);

/// Adapter implementing the sx-report scheduler's render port over the
/// HTTP-layer [`ReportRenderPort`] (reuses the real hydration + renderers).
struct SchedulerRenderAdapter {
    report: Arc<dyn ReportRenderPort>,
}

impl std::fmt::Debug for SchedulerRenderAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchedulerRenderAdapter")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SchedulerReportPort for SchedulerRenderAdapter {
    async fn render(
        &self,
        tenant_id: Uuid,
        engagement_id: Option<Uuid>,
        format: ReportFormat,
    ) -> Result<SchedulerReportArtifact, sx_report::error::ReportError> {
        let Some(eng) = engagement_id else {
            return Err(sx_report::error::ReportError::invalid_context(
                "scheduled reports require an engagement_id",
            ));
        };
        let req = ReportRenderRequestView {
            tenant_id: tenant_id.to_string(),
            engagement_id: eng.to_string(),
            format: format.as_str().to_owned(),
        };
        let resp = self
            .report
            .render(req)
            .await
            .map_err(|e| sx_report::error::ReportError::invalid_context(e.to_string()))?;
        Ok(SchedulerReportArtifact {
            filename: resp.filename,
            mime_type: resp.mime_type,
            inline_payload: resp.inline_payload.unwrap_or_default(),
        })
    }
}

/// Schedules in the tenant document store.
#[derive(Debug)]
struct DocScheduleStore {
    docs: Docs<ReportSchedule>,
    /// Owner of each schedule handed out by `list_due`; the scheduler
    /// reports results by schedule id alone.
    owners: Mutex<HashMap<Uuid, Uuid>>,
}

impl DocScheduleStore {
    fn new(docs: Arc<dyn DocStore>) -> Self {
        Self {
            docs: Docs::new(docs, "report_schedule", 500),
            owners: Mutex::new(HashMap::new()),
        }
    }

    async fn save(&self, s: &ReportSchedule) -> Result<(), ReportError> {
        self.docs
            .put(&s.tenant_id.to_string(), &s.id.to_string(), s)
            .await
            .map_err(store_err)
    }

    async fn owned(&self, id: Uuid) -> Result<ReportSchedule, ReportError> {
        let owner = self
            .owners
            .lock()
            .map_err(store_err)?
            .get(&id)
            .copied()
            .ok_or_else(|| ReportError::internal(format!("schedule id {id} not found")))?;
        self.get(owner, id).await
    }

    async fn delete(&self, tenant_id: Uuid, id: Uuid) -> Result<bool, ReportError> {
        self.docs
            .delete(&tenant_id.to_string(), &id.to_string())
            .await
            .map_err(store_err)
    }
}

fn store_err(e: impl std::fmt::Display) -> ReportError {
    ReportError::internal(e.to_string())
}

#[async_trait]
impl ScheduleStore for DocScheduleStore {
    async fn list_due(&self, now: OffsetDateTime) -> Result<Vec<ReportSchedule>, ReportError> {
        let mut due = Vec::new();
        for tenant in self.docs.tenants().await.map_err(store_err)? {
            let rows = self.docs.all(&tenant).await.map_err(store_err)?;
            due.extend(
                rows.into_iter()
                    .filter(|r| r.enabled && r.next_run_at <= now),
            );
        }
        *self.owners.lock().map_err(store_err)? = due.iter().map(|r| (r.id, r.tenant_id)).collect();
        Ok(due)
    }

    async fn mark_run(
        &self,
        id: Uuid,
        ran_at: OffsetDateTime,
        next_run_at: OffsetDateTime,
    ) -> Result<(), ReportError> {
        let mut row = self.owned(id).await?;
        row.last_run_at = Some(ran_at);
        row.next_run_at = next_run_at;
        row.failure_count = 0;
        self.save(&row).await
    }

    async fn set_enabled(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        enabled: bool,
    ) -> Result<(), ReportError> {
        let mut row = self.get(tenant_id, id).await?;
        row.enabled = enabled;
        self.save(&row).await
    }

    async fn request_run_now(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        now: OffsetDateTime,
    ) -> Result<(), ReportError> {
        let mut row = self.get(tenant_id, id).await?;
        row.next_run_at = now;
        row.failure_count = 0;
        self.save(&row).await
    }

    async fn get(&self, tenant_id: Uuid, id: Uuid) -> Result<ReportSchedule, ReportError> {
        self.docs
            .get(&tenant_id.to_string(), &id.to_string())
            .await
            .map_err(store_err)?
            .ok_or_else(|| ReportError::internal(format!("schedule id {id} not found")))
    }

    async fn list_for_tenant(&self, tenant_id: Uuid) -> Result<Vec<ReportSchedule>, ReportError> {
        self.docs
            .all(&tenant_id.to_string())
            .await
            .map_err(store_err)
    }

    async fn record_failure(
        &self,
        id: Uuid,
        next_run_at: OffsetDateTime,
    ) -> Result<u32, ReportError> {
        let mut row = self.owned(id).await?;
        row.failure_count = row.failure_count.saturating_add(1);
        row.next_run_at = next_run_at;
        self.save(&row).await?;
        Ok(row.failure_count)
    }
}

/// Appends scheduler outcomes to the audit chain.
struct ChainHook(RecordAuditEventUseCase);

#[async_trait]
impl ScheduleAuditHook for ChainHook {
    async fn record(
        &self,
        tenant_id: Uuid,
        schedule_id: Uuid,
        action: ScheduleAuditAction,
        at: OffsetDateTime,
    ) -> Result<(), ReportError> {
        self.0
            .record(NewAuditEvent {
                tenant_id: sx_core::value_object::ids::TenantId::from_uuid(tenant_id),
                actor: Actor {
                    kind: ActorKind::System,
                    id: "report-scheduler".to_owned(),
                    ip: None,
                    user_agent: None,
                },
                action: AuditAction::Custom {
                    code: "report.schedule".to_owned(),
                },
                resource_kind: "report_schedule".to_owned(),
                resource_id: schedule_id.to_string(),
                before: None,
                after: Some(serde_json::json!({ "event": action })),
                request_id: String::new(),
                ts: Some(at),
            })
            .await
            .map(|_| ())
            .map_err(store_err)
    }
}

/// A schedule that keeps failing is disabled by the engine; say why.
struct LogDeadLetter;

#[async_trait]
impl DeadLetterQueue for LogDeadLetter {
    async fn enqueue(
        &self,
        schedule: &ReportSchedule,
        last_error: &str,
        _at: OffsetDateTime,
    ) -> Result<(), ReportError> {
        warn!(
            target: "adapters.report_scheduler",
            schedule_id = %schedule.id,
            tenant_id = %schedule.tenant_id,
            error = last_error,
            "scheduled report disabled after repeated failures"
        );
        Ok(())
    }
}

/// Bundle: management port plus what the tick loop needs.
pub(crate) struct ReportSchedulerBundle {
    /// HTTP-facing management port.
    pub port: Arc<dyn ReportSchedulePort>,
    store: Arc<DocScheduleStore>,
    render: Arc<SchedulerRenderAdapter>,
    mailer: Option<Mailer>,
    audit: Arc<ChainHook>,
}

impl std::fmt::Debug for ReportSchedulerBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportSchedulerBundle")
            .finish_non_exhaustive()
    }
}

/// Build the bundle around the shared report renderer.
pub(crate) fn build(
    report: Arc<dyn ReportRenderPort>,
    docs: Arc<dyn DocStore>,
    mailer: Option<Mailer>,
    audit: RecordAuditEventUseCase,
) -> ReportSchedulerBundle {
    let store = Arc::new(DocScheduleStore::new(docs));
    ReportSchedulerBundle {
        port: Arc::new(ReportScheduleAdapter {
            store: Arc::clone(&store),
            can_deliver: mailer.is_some(),
        }),
        store,
        render: Arc::new(SchedulerRenderAdapter { report }),
        mailer,
        audit: Arc::new(ChainHook(audit)),
    }
}

/// Run every schedule due at `now`.
async fn tick(
    bundle: &ReportSchedulerBundle,
    mailer: &Mailer,
    now: OffsetDateTime,
) -> Result<sx_report::scheduler::TickReport, ReportError> {
    let ctx = SchedulerContext {
        store: bundle.store.as_ref(),
        renderer: bundle.render.as_ref(),
        email: mailer.dispatcher.as_ref(),
        s3: None,
        webhook: None,
        policy: RetryPolicy::default(),
        dead_letter: &LogDeadLetter,
        audit: bundle.audit.as_ref(),
    };
    Scheduler.tick_with_policy(&ctx, now).await
}

/// Spawn the tick loop; `None` when there is no way to deliver.
pub(crate) fn spawn(bundle: ReportSchedulerBundle) -> Option<JoinHandle<()>> {
    let mailer = bundle.mailer.clone()?;
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK_INTERVAL);
        loop {
            ticker.tick().await;
            match tick(&bundle, &mailer, OffsetDateTime::now_utc()).await {
                Ok(t) if t.considered > 0 => info!(
                    target: "adapters.report_scheduler",
                    dispatched = t.dispatched,
                    failed = t.failed,
                    "scheduler tick ran due reports"
                ),
                Ok(_) => {}
                Err(e) => warn!(
                    target: "adapters.report_scheduler",
                    error = %e,
                    "scheduler tick failed"
                ),
            }
        }
    }))
}

struct ReportScheduleAdapter {
    store: Arc<DocScheduleStore>,
    can_deliver: bool,
}

impl std::fmt::Debug for ReportScheduleAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportScheduleAdapter")
            .finish_non_exhaustive()
    }
}

fn to_view(s: &ReportSchedule) -> ReportScheduleView {
    let rfc3339 = |t: OffsetDateTime| t.format(&Rfc3339).unwrap_or_default();
    ReportScheduleView {
        id: s.id.to_string(),
        engagement_id: s.engagement_id.map(|e| e.to_string()),
        format: s.format.as_str().to_owned(),
        cron_expr: s.cron_expr.clone(),
        recipients: s.recipients.clone(),
        enabled: s.enabled,
        next_run_at: rfc3339(s.next_run_at),
        last_run_at: s.last_run_at.map(rfc3339),
        failure_count: s.failure_count,
    }
}

#[async_trait]
impl ReportSchedulePort for ReportScheduleAdapter {
    async fn list(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ReportScheduleView>, ReportSchedulePortError> {
        let tid = Uuid::from_str(tenant_id)
            .map_err(|e| ReportSchedulePortError::Invalid(format!("invalid tenant_id: {e}")))?;
        let rows = self
            .store
            .list_for_tenant(tid)
            .await
            .map_err(|e| ReportSchedulePortError::Internal(e.to_string()))?;
        Ok(rows.iter().map(to_view).collect())
    }

    async fn create(
        &self,
        tenant_id: &str,
        req: CreateReportScheduleRequest,
    ) -> Result<ReportScheduleView, ReportSchedulePortError> {
        if !self.can_deliver {
            return Err(ReportSchedulePortError::Invalid(
                "scheduled reports are sent by e-mail, and no SMTP relay is configured \
                 (settings section `smtp`)"
                    .to_owned(),
            ));
        }
        let tid = Uuid::from_str(tenant_id)
            .map_err(|e| ReportSchedulePortError::Invalid(format!("invalid tenant_id: {e}")))?;
        let eng = Uuid::from_str(&req.engagement_id)
            .map_err(|e| ReportSchedulePortError::Invalid(format!("invalid engagement_id: {e}")))?;
        let format = ReportFormat::from_str(&req.format)
            .map_err(|e| ReportSchedulePortError::Invalid(e.to_string()))?;
        let now = OffsetDateTime::now_utc();
        let next_run_at = CronEvaluator
            .next_after(&req.cron_expr, now)
            .map_err(|e| ReportSchedulePortError::Invalid(e.to_string()))?
            .ok_or_else(|| {
                ReportSchedulePortError::Invalid("cron expression yields no future run".to_owned())
            })?;
        let schedule = ReportSchedule::new(
            Uuid::new_v4(),
            tid,
            Some(eng),
            format,
            req.cron_expr,
            req.recipients,
            true,
            None,
            next_run_at,
        )
        .map_err(|e| ReportSchedulePortError::Invalid(e.to_string()))?;
        let view = to_view(&schedule);
        self.store
            .save(&schedule)
            .await
            .map_err(|e| ReportSchedulePortError::Internal(e.to_string()))?;
        Ok(view)
    }

    async fn delete(&self, tenant_id: &str, id: &str) -> Result<(), ReportSchedulePortError> {
        let tid = Uuid::from_str(tenant_id)
            .map_err(|e| ReportSchedulePortError::Invalid(format!("invalid tenant_id: {e}")))?;
        let sid = Uuid::from_str(id)
            .map_err(|e| ReportSchedulePortError::Invalid(format!("invalid schedule id: {e}")))?;
        match self.store.delete(tid, sid).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(ReportSchedulePortError::NotFound),
            Err(e) => Err(ReportSchedulePortError::Internal(e.to_string())),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::adapters::doc_store::MemoryDocStore;
    use sx_api::port::Phase3PortError;
    use sx_api::view::report_view::ReportRenderResponseView;
    use sx_report::scheduler::RecordingDispatcher;

    /// Renders a tiny file, or fails for the nil engagement.
    struct Renders;

    #[async_trait]
    impl ReportRenderPort for Renders {
        async fn render(
            &self,
            req: ReportRenderRequestView,
        ) -> Result<ReportRenderResponseView, Phase3PortError> {
            if req.engagement_id == Uuid::nil().to_string() {
                return Err(Phase3PortError::NotFound);
            }
            Ok(ReportRenderResponseView {
                filename: "report.csv".to_owned(),
                mime_type: "text/csv".to_owned(),
                byte_count: 3,
                inline_payload: Some("YSxi".to_owned()),
            })
        }
    }

    fn bundle(docs: &Arc<dyn DocStore>, sent: &Arc<RecordingDispatcher>) -> ReportSchedulerBundle {
        let mailer =
            Mailer::for_tests(Arc::clone(sent) as Arc<dyn sx_report::scheduler::EmailDispatcher>);
        let audit = RecordAuditEventUseCase::new(crate::adapters::audit_query::build(None).sink);
        build(Arc::new(Renders), Arc::clone(docs), Some(mailer), audit)
    }

    async fn schedule(b: &ReportSchedulerBundle, tenant: Uuid, engagement: Uuid) {
        let req = CreateReportScheduleRequest {
            engagement_id: engagement.to_string(),
            format: "csv".to_owned(),
            cron_expr: "0 0 8 * * 1".to_owned(),
            recipients: vec!["soc@example.com".to_owned()],
        };
        b.port.create(&tenant.to_string(), req).await.unwrap();
    }

    #[tokio::test]
    async fn due_report_is_mailed_once_also_after_a_restart() {
        let docs: Arc<dyn DocStore> = Arc::new(MemoryDocStore::default());
        let sent = Arc::new(RecordingDispatcher::new());
        let tenant = Uuid::new_v4();
        schedule(&bundle(&docs, &sent), tenant, Uuid::new_v4()).await;

        let restarted = bundle(&docs, &sent);
        let mailer = restarted.mailer.clone().unwrap();
        let now = OffsetDateTime::now_utc();
        assert_eq!(tick(&restarted, &mailer, now).await.unwrap().considered, 0);
        let due = now + time::Duration::days(8);
        assert_eq!(tick(&restarted, &mailer, due).await.unwrap().dispatched, 1);
        assert_eq!(tick(&restarted, &mailer, due).await.unwrap().considered, 0);
        let mails = sent.captured().unwrap();
        assert_eq!(mails.len(), 1);
        assert_eq!(mails[0].to, ["soc@example.com"]);
        assert_eq!(mails[0].attachments[0].2, b"a,b");
    }

    #[tokio::test]
    async fn failing_report_is_retried_later() {
        let docs: Arc<dyn DocStore> = Arc::new(MemoryDocStore::default());
        let sent = Arc::new(RecordingDispatcher::new());
        let b = bundle(&docs, &sent);
        let tenant = Uuid::new_v4();
        schedule(&b, tenant, Uuid::nil()).await;
        let mailer = b.mailer.clone().unwrap();
        let due = OffsetDateTime::now_utc() + time::Duration::days(8);
        assert_eq!(tick(&b, &mailer, due).await.unwrap().failed, 1);
        assert_eq!(sent.count().unwrap(), 0);
        let row = &b.store.list_for_tenant(tenant).await.unwrap()[0];
        assert_eq!(row.failure_count, 1);
        assert!(row.enabled && row.next_run_at > due);
    }
}
