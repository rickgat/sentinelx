#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicUsize, Ordering};

use sx_api::port::EngagementPortError as E;
use sx_api::view::engagement_view::{CreateEngagementView, EngagementView, UpdateEngagementView};
use sx_api::view::pentest_view::PentestRunSummaryView;
use sx_remediation::RemediationError;

use sx_api::view::operator_view::MissionOutcome;

use super::judge::tests::finding;
use super::*;
use crate::adapters::doc_store::MemoryDocStore;

const TENANT: &str = "01010101-0101-0101-0101-010101010101";

struct Engagements(&'static str);

#[async_trait]
impl EngagementServicePort for Engagements {
    async fn create(&self, _: &str, _: &str, _: CreateEngagementView) -> Result<EngagementView, E> {
        Err(E::NotFound)
    }
    async fn list(&self, _: &str, _: u64, _: u32) -> Result<Vec<EngagementView>, E> {
        Ok(Vec::new())
    }
    async fn get(&self, tenant: &str, id: &str) -> Result<EngagementView, E> {
        if id != "eng" {
            return Err(E::NotFound);
        }
        let scopes = ["a.example.com", "b.example.com", "c.example.com"];
        Ok(EngagementView {
            id: id.to_owned(),
            tenant_id: tenant.to_owned(),
            name: "Shop".to_owned(),
            description: None,
            scopes: scopes.map(str::to_owned).to_vec(),
            status: self.0.to_owned(),
            max_intensity: None,
            created_by: None,
            approvals: Vec::new(),
            approvals_required: None,
            created_at: now(),
            updated_at: now(),
        })
    }
    async fn update(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: UpdateEngagementView,
    ) -> Result<EngagementView, E> {
        Err(E::NotFound)
    }
}

/// Every run takes a second and reports one high finding on `b`.
#[derive(Default)]
struct Engine {
    now: AtomicUsize,
    peak: AtomicUsize,
}

#[async_trait]
impl PentestPort for Engine {
    async fn run(
        &self,
        tenant: &str,
        actor: &str,
        r: PentestRunRequestDto,
    ) -> Result<PentestRunView, PentestPortError> {
        let running = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(running, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        self.now.fetch_sub(1, Ordering::SeqCst);
        if r.targets[0].starts_with('c') {
            return Err(PentestPortError::Internal("db password=hunter2".to_owned()));
        }
        let findings = if r.targets[0].starts_with('b') {
            vec![finding("tls-no-https", "High")]
        } else {
            Vec::new()
        };
        Ok(PentestRunView {
            id: "run".to_owned(),
            tenant_id: tenant.to_owned(),
            engagement_id: r.engagement_id,
            name: r.name,
            actor: actor.to_owned(),
            status: "completed".to_owned(),
            started_at: now(),
            finished_at: None,
            phases: Vec::new(),
            finding_count: findings.len(),
            findings,
            narratives: Vec::new(),
            validated_count: 0,
            report: None,
        })
    }
    async fn get_run(&self, _: &str, _: &str) -> Result<PentestRunView, PentestPortError> {
        Err(PentestPortError::NotFound)
    }
    async fn list_runs(
        &self,
        _: &str,
        _: usize,
    ) -> Result<Vec<PentestRunSummaryView>, PentestPortError> {
        Ok(Vec::new())
    }
}

/// Answers every call with the same text; empty means unavailable.
#[derive(Debug)]
struct Llm(&'static str);

#[async_trait]
impl LlmClient for Llm {
    async fn complete(&self, _: &str, _: &str) -> Result<String, RemediationError> {
        if self.0.is_empty() {
            Err(RemediationError::invalid("off"))
        } else {
            Ok(self.0.to_owned())
        }
    }
    fn model_id(&self) -> &'static str {
        "test-model"
    }
}

fn operator(status: &'static str, reply: &'static str) -> (Operator, Arc<Engine>) {
    let engine = Arc::new(Engine::default());
    let sink = crate::adapters::audit_query::build(None).sink;
    let parts = OperatorParts {
        engagements: Arc::new(Engagements(status)),
        pentest: Arc::clone(&engine) as Arc<dyn PentestPort>,
        llm: Arc::new(Llm(reply)),
        copilot_audit: Arc::new(sx_ai_audit::copilot_audit::InMemoryCopilotAuditSink::new()),
        recorder: Arc::new(RecordAuditEventUseCase::new(sink)),
        docs: Arc::new(MemoryDocStore::default()),
    };
    (Operator(Arc::new(Inner::new(parts))), engine)
}

fn request(goal: &str, wanted: &[&str]) -> PlanMissionRequest {
    PlanMissionRequest {
        engagement_id: "eng".to_owned(),
        goal: goal.to_owned(),
        expectations: wanted.iter().map(|s| (*s).to_owned()).collect(),
        code_path: None,
        api_collection: None,
        api_bearer: None,
        api_idor_ids: None,
        manual_estimate_minutes: None,
    }
}

async fn finished(op: &Operator, id: &str) -> MissionView {
    loop {
        let m = op.get(TENANT, id).await.unwrap();
        if !matches!(m.status, MissionStatus::Running | MissionStatus::Concluding) {
            return m;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_mission_runs_in_parallel_and_is_judged() {
    let (op, engine) = operator("active", "");
    let wanted = ["No high findings", "No SQL injection"];
    let m = op
        .plan(TENANT, "u", request("Is the shop safe?", &wanted))
        .await
        .unwrap();
    assert_eq!((m.status, m.steps.len()), (MissionStatus::Planned, 3));
    assert_eq!(m.planned_by, RULES);
    assert_eq!(
        engine.peak.load(Ordering::SeqCst),
        0,
        "planning tests nothing"
    );

    op.start(TENANT, "u", &m.id).await.unwrap();
    assert!(matches!(
        op.start(TENANT, "u", &m.id).await,
        Err(E::Conflict(_))
    ));
    let m = finished(&op, &m.id).await;
    assert_eq!(m.status, MissionStatus::Completed);
    assert_eq!(engine.peak.load(Ordering::SeqCst), 3);
    assert_eq!(m.outcome, Some(MissionOutcome::NotMet));
    let status = |i: usize| m.expectations[i].verdict.as_ref().unwrap().status;
    assert_eq!(status(0), VerdictStatus::NotMet);
    assert_eq!(status(1), VerdictStatus::NotChecked);
    assert_eq!(
        m.conclusion.as_deref(),
        Some("0 of 2 expectations met, 1 not met, 1 not checked.")
    );
    // Engine internals stay in the log.
    assert_eq!(m.steps[2].status, StepStatus::Failed);
    assert!(!serde_json::to_string(&m).unwrap().contains("hunter2"));
}

#[tokio::test(start_paused = true)]
async fn a_failed_step_leaves_the_expectation_open() {
    let (op, _) = operator("active", "");
    let m = op
        .plan(
            TENANT,
            "u",
            request("a.example.com and c.example.com", &["No high findings"]),
        )
        .await
        .unwrap();
    assert_eq!(m.steps.len(), 2);
    op.start(TENANT, "u", &m.id).await.unwrap();
    let m = finished(&op, &m.id).await;
    assert_eq!(m.outcome, Some(MissionOutcome::Incomplete));
}

#[tokio::test(start_paused = true)]
async fn advice_with_an_invented_cve_is_dropped() {
    let (op, _) = operator("active", "Fix CVE-2099-0001 first.");
    let m = op
        .plan(TENANT, "u", request("check", &["No high findings"]))
        .await
        .unwrap();
    op.start(TENANT, "u", &m.id).await.unwrap();
    let m = finished(&op, &m.id).await;
    assert_eq!(m.advice, None);
    let (op, _) = operator("active", "Turn on HTTPS.");
    let m = op
        .plan(TENANT, "u", request("check", &["No high findings"]))
        .await
        .unwrap();
    op.start(TENANT, "u", &m.id).await.unwrap();
    let m = finished(&op, &m.id).await;
    assert_eq!(m.advice.as_deref(), Some("Turn on HTTPS."));
    assert_eq!(m.advised_by.as_deref(), Some("test-model"));
}

#[tokio::test(start_paused = true)]
async fn a_user_can_stop_a_mission() {
    let (op, _) = operator("active", "");
    let m = op
        .plan(TENANT, "u", request("check", &["No high findings"]))
        .await
        .unwrap();
    assert!(matches!(
        op.stop(TENANT, "u", &m.id).await,
        Err(E::Conflict(_))
    ));
    let running = op.0.mark_started(TENANT, "u", &m.id).await.unwrap();
    op.stop(TENANT, "u", &m.id).await.unwrap();
    op.0.run(TENANT, "u", running).await;
    let m = op.get(TENANT, &m.id).await.unwrap();
    assert_eq!(m.status, MissionStatus::Stopped);
    assert!(m.steps.iter().all(|s| s.status == StepStatus::Stopped));
    assert_eq!(m.outcome, Some(MissionOutcome::Incomplete));
}

#[tokio::test]
async fn start_needs_an_active_engagement_and_plan_refuses_credentials() {
    let (op, _) = operator("draft", "");
    let m = op.plan(TENANT, "u", request("check", &[])).await.unwrap();
    assert!(m.notes.iter().any(|n| n.contains("engagement is draft")));
    assert!(m.expectations.iter().all(|e| e.suggested));
    assert!(matches!(
        op.start(TENANT, "u", &m.id).await,
        Err(E::Conflict(_))
    ));
    let leaky = request("log in with password=Sup3rSecret99!", &[]);
    assert!(matches!(
        op.plan(TENANT, "u", leaky).await,
        Err(E::Invalid(_))
    ));
    assert!(matches!(op.get("other", &m.id).await, Err(E::NotFound)));
}

#[tokio::test]
async fn a_silent_mission_reads_as_interrupted() {
    let (op, _) = operator("active", "");
    let m = op.plan(TENANT, "u", request("check", &[])).await.unwrap();
    let mut m = op.0.mark_started(TENANT, "u", &m.id).await.unwrap();
    m.updated_at = "2020-01-01T00:00:00Z".to_owned();
    op.0.missions.put(TENANT, &m.id, &m).await.unwrap();
    let m = op.get(TENANT, &m.id).await.unwrap();
    assert_eq!(m.status, MissionStatus::Interrupted);
}
