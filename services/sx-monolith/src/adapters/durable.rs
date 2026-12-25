//! Durable implementations of domain-crate stores over [`DocStore`].
//!
//! The domain crates ship in-memory reference stores. Wired directly, they
//! lost operator-authored state (integration settings, approvals, baselines,
//! overrides) on every restart. Each type here keeps the records in the
//! tenant document store instead; where the crate's in-memory service also
//! carries the business rules, it is hydrated per call so the rules stay in
//! one place.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sx_audit::anchor_run::{AnchorRunError, AnchorRunId, AnchorRunRepository, AuditAnchorRun};
use sx_cloud::drift::baseline::{self, BaselineFormat};
use sx_cloud::drift::service::StoredBaseline;
use sx_cloud::drift::{
    BaselineDoc, CloudDriftService, DetectDriftError, DriftDetector, DriftEntry,
};
use sx_cloud::model::CloudResource;
use sx_collab::copilot_approval::{
    ApprovalRecord, ApprovalSnapshot, ApprovalToken, CopilotApprovalError, CopilotApprovalService,
    CopilotProposer, Decision, DecisionOutcome, InMemoryCopilotApprovalService, PendingApproval,
    ProposedAction, TenantScope, UserId,
};
use sx_compliance::p1_004::store::{
    EvidenceFileRow, EvidenceRunRow, EvidenceRunStatus, EvidenceStore, StoreError, TenantId,
};
use sx_compliance::p1_004::worm::{ObjectStoreError, WormStore};
use sx_core::value_object::ids::TenantId as CoreTenantId;
use sx_integrations::bugbounty::{
    BugBountyConfigStore, BugBountyConnectionConfig, BugBountyKind, ConfigError as BountyError,
};
use sx_integrations::grc::{ConfigError as GrcError, GrcConfigStore, GrcConnectionConfig, GrcKind};
use sx_remediation::error::RemediationError;
use sx_remediation::service::outcomes::{
    CloseInput, InMemoryRemediationOutcomesService, OpenInput, RegressionEvent, RemediationMetrics,
    RemediationOutcome, RemediationOutcomesService,
};
use sx_runtime::{OverrideAction, OverrideStore, RuleOverride, RuntimeError};
use sx_secrets::{SecretsError, SecretsProvider};
use sx_webhooks::signing::secret_cipher::SecretCipher;
use time::OffsetDateTime;
use uuid::Uuid;

use super::doc_store::{DocError, DocStore, Docs};

/// Settings rows per tenant; far above any real deployment.
const SETTINGS_CAP: u32 = 1_000;
/// History rows per tenant.
const HISTORY_CAP: u32 = 5_000;

// ---------------------------------------------------------------------------
// Integration settings and secrets
// ---------------------------------------------------------------------------

/// GRC connector settings.
#[derive(Debug)]
pub(crate) struct DocGrcConfigStore(Docs<GrcConnectionConfig>);

impl DocGrcConfigStore {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        Self(Docs::new(docs, "grc_config", SETTINGS_CAP))
    }
}

fn grc(e: DocError) -> GrcError {
    GrcError::Store(e.to_string())
}

#[async_trait]
impl GrcConfigStore for DocGrcConfigStore {
    async fn get(
        &self,
        tenant_id: &str,
        kind: GrcKind,
    ) -> Result<Option<GrcConnectionConfig>, GrcError> {
        self.0.get(tenant_id, kind.as_wire()).await.map_err(grc)
    }

    async fn upsert(&self, config: GrcConnectionConfig) -> Result<GrcConnectionConfig, GrcError> {
        config.validate()?;
        self.0
            .put(&config.tenant_id, config.kind.as_wire(), &config)
            .await
            .map_err(grc)?;
        Ok(config)
    }

    async fn delete(&self, tenant_id: &str, kind: GrcKind) -> Result<bool, GrcError> {
        self.0.delete(tenant_id, kind.as_wire()).await.map_err(grc)
    }

    async fn list_for_tenant(&self, tenant_id: &str) -> Result<Vec<GrcConnectionConfig>, GrcError> {
        let mut rows = self.0.all(tenant_id).await.map_err(grc)?;
        rows.sort_by_key(|r| r.kind.as_wire());
        Ok(rows)
    }
}

/// Bug-bounty connector settings.
#[derive(Debug)]
pub(crate) struct DocBugBountyConfigStore(Docs<BugBountyConnectionConfig>);

impl DocBugBountyConfigStore {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        Self(Docs::new(docs, "bugbounty_config", SETTINGS_CAP))
    }

    fn id(kind: BugBountyKind, program: &str) -> String {
        format!("{}/{program}", kind.as_wire())
    }
}

fn bounty(e: DocError) -> BountyError {
    BountyError::Store(e.to_string())
}

#[async_trait]
impl BugBountyConfigStore for DocBugBountyConfigStore {
    async fn get(
        &self,
        tenant_id: &str,
        kind: BugBountyKind,
        program_handle: &str,
    ) -> Result<Option<BugBountyConnectionConfig>, BountyError> {
        self.0
            .get(tenant_id, &Self::id(kind, program_handle))
            .await
            .map_err(bounty)
    }

    async fn upsert(
        &self,
        config: BugBountyConnectionConfig,
    ) -> Result<BugBountyConnectionConfig, BountyError> {
        config.validate()?;
        self.0
            .put(
                &config.tenant_id,
                &Self::id(config.kind, &config.program_handle),
                &config,
            )
            .await
            .map_err(bounty)?;
        Ok(config)
    }

    async fn delete(
        &self,
        tenant_id: &str,
        kind: BugBountyKind,
        program_handle: &str,
    ) -> Result<bool, BountyError> {
        self.0
            .delete(tenant_id, &Self::id(kind, program_handle))
            .await
            .map_err(bounty)
    }

    async fn list_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<BugBountyConnectionConfig>, BountyError> {
        let mut rows = self.0.all(tenant_id).await.map_err(bounty)?;
        rows.sort_by(|a, b| a.program_handle.cmp(&b.program_handle));
        Ok(rows)
    }
}

/// Integration secrets, sealed with the deployment's cipher before they
/// reach the document store. Paths look like `tenants/<uuid>/...` or
/// `runtime/falco/<uuid>/...`; the uuid selects the tenant and is bound into
/// the ciphertext.
pub(crate) struct SealedSecrets {
    docs: Docs<String>,
    cipher: Arc<dyn SecretCipher>,
}

impl std::fmt::Debug for SealedSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedSecrets").finish_non_exhaustive()
    }
}

impl SealedSecrets {
    pub(crate) fn new(docs: Arc<dyn DocStore>, cipher: Arc<dyn SecretCipher>) -> Self {
        Self {
            docs: Docs::new(docs, "secret", SETTINGS_CAP),
            cipher,
        }
    }

    fn tenant_of(path: &str) -> Result<&str, SecretsError> {
        path.strip_prefix("tenants/")
            .or_else(|| {
                path.strip_prefix(sx_runtime::tenant_key::FALCO_KEY_VAULT_PREFIX)?
                    .strip_prefix('/')
            })
            .and_then(|rest| rest.split('/').next())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| SecretsError::Format("secret path names no tenant".to_owned()))
    }
}

#[async_trait]
impl SecretsProvider for SealedSecrets {
    async fn get(&self, path: &str) -> Result<SecretString, SecretsError> {
        let tenant = Self::tenant_of(path)?;
        let sealed = self
            .docs
            .get(tenant, path)
            .await
            .map_err(|e| SecretsError::Transport(e.to_string()))?
            .ok_or_else(|| SecretsError::NotFound(path.to_owned()))?;
        self.cipher
            .open(tenant, &sealed)
            .await
            .map_err(|e| SecretsError::Format(e.to_string()))
    }

    async fn put(&self, path: &str, value: SecretString) -> Result<(), SecretsError> {
        let tenant = Self::tenant_of(path)?;
        let sealed = self
            .cipher
            .seal(tenant, &value)
            .await
            .map_err(|e| SecretsError::Format(e.to_string()))?;
        self.docs
            .put(tenant, path, &sealed)
            .await
            .map_err(|e| SecretsError::Transport(e.to_string()))
    }
}

/// Falco rule overrides.
#[derive(Debug)]
pub(crate) struct DocOverrideStore(Docs<RuleOverride>);

impl DocOverrideStore {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        Self(Docs::new(docs, "falco_override", SETTINGS_CAP))
    }

    /// Rule names are free text of any length, so the key is a digest.
    fn id(rule_name: &str, subkey: &str) -> String {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        h.update(rule_name.as_bytes());
        h.update([0]);
        h.update(subkey.as_bytes());
        hex::encode(h.finalize())
    }
}

fn runtime(e: DocError) -> RuntimeError {
    RuntimeError::Internal(e.to_string())
}

#[async_trait]
impl OverrideStore for DocOverrideStore {
    async fn list_for_tenant(&self, tenant_id: &str) -> Result<Vec<RuleOverride>, RuntimeError> {
        self.0.all(tenant_id).await.map_err(runtime)
    }

    async fn upsert(
        &self,
        tenant_id: &str,
        rule_name: &str,
        subkey: &str,
        action: OverrideAction,
        reason: &str,
        set_by: &str,
    ) -> Result<RuleOverride, RuntimeError> {
        let row = RuleOverride {
            tenant_id: tenant_id.to_owned(),
            rule_name: rule_name.to_owned(),
            subkey: subkey.to_owned(),
            action,
            reason: reason.to_owned(),
            set_by: set_by.to_owned(),
            set_at: OffsetDateTime::now_utc(),
        };
        self.0
            .put(tenant_id, &Self::id(rule_name, subkey), &row)
            .await
            .map_err(runtime)?;
        Ok(row)
    }

    async fn delete(
        &self,
        tenant_id: &str,
        rule_name: &str,
        subkey: &str,
    ) -> Result<bool, RuntimeError> {
        self.0
            .delete(tenant_id, &Self::id(rule_name, subkey))
            .await
            .map_err(runtime)
    }
}

// ---------------------------------------------------------------------------
// Copilot approvals
// ---------------------------------------------------------------------------

/// Human-in-the-loop approvals for AI-proposed actions.
#[derive(Debug)]
pub(crate) struct DocCopilotApprovals {
    docs: Docs<ApprovalRecord>,
    /// Decisions are read-check-write; two reviewers must not both win.
    turn: tokio::sync::Mutex<()>,
}

impl DocCopilotApprovals {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        Self {
            docs: Docs::new(docs, "copilot_approval", SETTINGS_CAP),
            turn: tokio::sync::Mutex::new(()),
        }
    }

    /// The crate's service, holding just `token` (or the tenant's full queue).
    async fn hydrate(
        &self,
        tenant: &TenantScope,
        token: Option<ApprovalToken>,
    ) -> Result<InMemoryCopilotApprovalService, CopilotApprovalError> {
        let svc = InMemoryCopilotApprovalService::new();
        let records = match token {
            Some(t) => self
                .docs
                .get(tenant.as_str(), &t.as_string())
                .await
                .map(|r| r.into_iter().collect()),
            None => self.docs.all(tenant.as_str()).await,
        };
        for r in records.map_err(approval)? {
            svc.import(r)?;
        }
        Ok(svc)
    }

    async fn save(
        &self,
        tenant: &TenantScope,
        svc: &InMemoryCopilotApprovalService,
        token: ApprovalToken,
    ) -> Result<(), CopilotApprovalError> {
        self.docs
            .put(tenant.as_str(), &token.as_string(), &svc.export(token)?)
            .await
            .map_err(approval)
    }
}

fn approval(e: DocError) -> CopilotApprovalError {
    CopilotApprovalError::Internal(e.to_string())
}

#[async_trait]
impl CopilotApprovalService for DocCopilotApprovals {
    async fn propose(
        &self,
        tenant_id: TenantScope,
        proposer: CopilotProposer,
        action: ProposedAction,
    ) -> Result<ApprovalToken, CopilotApprovalError> {
        let svc = InMemoryCopilotApprovalService::new();
        let token = svc.propose(tenant_id.clone(), proposer, action).await?;
        self.save(&tenant_id, &svc, token).await?;
        Ok(token)
    }

    async fn decide(
        &self,
        token: ApprovalToken,
        tenant_id: TenantScope,
        decision: Decision,
        reviewer: UserId,
        reason: Option<String>,
    ) -> Result<DecisionOutcome, CopilotApprovalError> {
        let _turn = self.turn.lock().await;
        let svc = self.hydrate(&tenant_id, Some(token)).await?;
        let outcome = svc
            .decide(token, tenant_id.clone(), decision, reviewer, reason)
            .await?;
        self.save(&tenant_id, &svc, token).await?;
        Ok(outcome)
    }

    async fn list_pending(
        &self,
        tenant_id: TenantScope,
    ) -> Result<Vec<PendingApproval>, CopilotApprovalError> {
        self.hydrate(&tenant_id, None)
            .await?
            .list_pending(tenant_id)
            .await
    }

    async fn inspect(
        &self,
        token: ApprovalToken,
        tenant_id: TenantScope,
    ) -> Result<ApprovalSnapshot, CopilotApprovalError> {
        self.hydrate(&tenant_id, Some(token))
            .await?
            .inspect(token, tenant_id)
            .await
    }
}

// ---------------------------------------------------------------------------
// Remediation outcomes
// ---------------------------------------------------------------------------

/// Closure and regression history behind the MTTR metrics.
#[derive(Debug)]
pub(crate) struct DocRemediationOutcomes {
    outcomes: Docs<RemediationOutcome>,
    regressions: Docs<RegressionEvent>,
}

impl DocRemediationOutcomes {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        Self {
            outcomes: Docs::new(Arc::clone(&docs), "remediation_outcome", HISTORY_CAP),
            regressions: Docs::new(docs, "remediation_regression", HISTORY_CAP),
        }
    }

    async fn hydrate(
        &self,
        tenant: Uuid,
    ) -> Result<InMemoryRemediationOutcomesService, RemediationError> {
        let tenant = tenant.to_string();
        let outcomes = self.outcomes.all(&tenant).await.map_err(remediation)?;
        let regressions = self.regressions.all(&tenant).await.map_err(remediation)?;
        let svc = InMemoryRemediationOutcomesService::new();
        // Stored newest first; the service expects chronological order.
        svc.import(outcomes.into_iter().rev(), regressions.into_iter().rev());
        Ok(svc)
    }
}

fn remediation(e: DocError) -> RemediationError {
    RemediationError::Internal(e.to_string())
}

#[async_trait]
impl RemediationOutcomesService for DocRemediationOutcomes {
    async fn record_close(
        &self,
        input: CloseInput,
    ) -> Result<RemediationOutcome, RemediationError> {
        let outcome = InMemoryRemediationOutcomesService::new()
            .record_close(input)
            .await?;
        self.outcomes
            .put(
                &outcome.tenant_id.to_string(),
                &outcome.id.to_string(),
                &outcome,
            )
            .await
            .map_err(remediation)?;
        Ok(outcome)
    }

    async fn detect_regression(
        &self,
        input: OpenInput,
    ) -> Result<Option<RegressionEvent>, RemediationError> {
        let event = self
            .hydrate(input.tenant_id)
            .await?
            .detect_regression(input)
            .await?;
        if let Some(e) = &event {
            self.regressions
                .put(&e.tenant_id.to_string(), &e.id.to_string(), e)
                .await
                .map_err(remediation)?;
        }
        Ok(event)
    }

    async fn metrics(
        &self,
        tenant_id: Uuid,
        window: Duration,
    ) -> Result<RemediationMetrics, RemediationError> {
        self.hydrate(tenant_id)
            .await?
            .metrics(tenant_id, window)
            .await
    }

    async fn list_regressions(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<RegressionEvent>, RemediationError> {
        self.hydrate(tenant_id)
            .await?
            .list_regressions(tenant_id, limit)
            .await
    }
}

// ---------------------------------------------------------------------------
// Audit anchor runs
// ---------------------------------------------------------------------------

/// External time-stamp anchors of the audit chain.
#[derive(Debug)]
pub(crate) struct DocAnchorRuns(Docs<AuditAnchorRun>);

impl DocAnchorRuns {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        // One row per hour per tenant: more than ten years.
        Self(Docs::new(docs, "audit_anchor_run", 100_000))
    }
}

fn anchor(e: DocError) -> AnchorRunError {
    AnchorRunError::Repository(e.to_string())
}

#[async_trait]
impl AnchorRunRepository for DocAnchorRuns {
    async fn insert(&self, run: AuditAnchorRun) -> Result<(), AnchorRunError> {
        self.0
            .put(&run.tenant_id.to_string(), &run.run_id.to_string(), &run)
            .await
            .map_err(anchor)
    }

    async fn list_for_tenant(
        &self,
        tenant_id: &CoreTenantId,
        limit: usize,
    ) -> Result<Vec<AuditAnchorRun>, AnchorRunError> {
        let mut rows = self.0.all(&tenant_id.to_string()).await.map_err(anchor)?;
        rows.sort_by(|a, b| b.anchored_at.cmp(&a.anchored_at));
        rows.truncate(limit);
        Ok(rows)
    }

    async fn get_for_tenant(
        &self,
        tenant_id: &CoreTenantId,
        run_id: &AnchorRunId,
    ) -> Result<AuditAnchorRun, AnchorRunError> {
        self.0
            .get(&tenant_id.to_string(), &run_id.to_string())
            .await
            .map_err(anchor)?
            .ok_or(AnchorRunError::NotFound)
    }
}

// ---------------------------------------------------------------------------
// Cloud drift
// ---------------------------------------------------------------------------

/// An uploaded infrastructure-as-code baseline and its latest drift.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BaselineRow {
    id: Uuid,
    name: String,
    format: BaselineFormat,
    resource_count: usize,
    payload_b64: String,
    drift: Vec<DriftEntry>,
}

/// IaC baselines and the drift found against them.
#[derive(Debug)]
pub(crate) struct DocCloudDrift(Docs<BaselineRow>);

impl DocCloudDrift {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        Self(Docs::new(docs, "cloud_baseline", SETTINGS_CAP))
    }
}

fn drift(e: impl std::fmt::Display) -> DetectDriftError {
    DetectDriftError::Internal(e.to_string())
}

#[async_trait]
impl CloudDriftService for DocCloudDrift {
    async fn store_baseline(
        &self,
        tenant_id: Uuid,
        name: String,
        format: BaselineFormat,
        payload: Vec<u8>,
        doc: BaselineDoc,
    ) -> Result<Uuid, DetectDriftError> {
        if doc.resources.is_empty() {
            return Err(DetectDriftError::EmptyBaseline);
        }
        let row = BaselineRow {
            id: Uuid::new_v4(),
            name,
            format,
            resource_count: doc.resources.len(),
            payload_b64: B64.encode(payload),
            drift: Vec::new(),
        };
        self.0
            .put(&tenant_id.to_string(), &row.id.to_string(), &row)
            .await
            .map_err(drift)?;
        Ok(row.id)
    }

    async fn list_baselines(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<StoredBaseline>, DetectDriftError> {
        // Newest first, so a scan without an explicit id uses the latest.
        Ok(self
            .0
            .all(&tenant_id.to_string())
            .await
            .map_err(drift)?
            .into_iter()
            .map(|r| StoredBaseline {
                id: r.id,
                name: r.name,
                format: r.format,
                resource_count: r.resource_count,
            })
            .collect())
    }

    async fn detect_drift(
        &self,
        tenant_id: Uuid,
        baseline_id: Uuid,
        live: Vec<CloudResource>,
    ) -> Result<Vec<DriftEntry>, DetectDriftError> {
        let tenant = tenant_id.to_string();
        let mut row = self
            .0
            .get(&tenant, &baseline_id.to_string())
            .await
            .map_err(drift)?
            .ok_or(DetectDriftError::EmptyBaseline)?;
        let payload = B64.decode(&row.payload_b64).map_err(drift)?;
        let doc = match row.format {
            BaselineFormat::TerraformJson => baseline::terraform::parse(&payload),
            BaselineFormat::CloudformationYaml => baseline::cloudformation::parse(&payload),
        }
        .map_err(drift)?;
        row.drift = DriftDetector::detect(&doc, &live);
        self.0
            .put(&tenant, &baseline_id.to_string(), &row)
            .await
            .map_err(drift)?;
        Ok(row.drift)
    }

    async fn list_drift(
        &self,
        tenant_id: Uuid,
        asset_filter: Option<&str>,
    ) -> Result<Vec<DriftEntry>, DetectDriftError> {
        let mut out: Vec<DriftEntry> = self
            .0
            .all(&tenant_id.to_string())
            .await
            .map_err(drift)?
            .into_iter()
            .flat_map(|r| r.drift)
            .filter(|e| asset_filter.is_none_or(|needle| e.resource_id.contains(needle)))
            .collect();
        out.sort_by(|a, b| {
            b.severity_hint
                .cmp(&a.severity_hint)
                .then_with(|| a.resource_id.cmp(&b.resource_id))
        });
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Compliance evidence
// ---------------------------------------------------------------------------

/// Evidence collection runs and their files.
#[derive(Debug)]
pub(crate) struct DocEvidenceStore {
    runs: Docs<EvidenceRunRow>,
    files: Docs<EvidenceFileRow>,
}

impl DocEvidenceStore {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        Self {
            runs: Docs::new(Arc::clone(&docs), "evidence_run", 100_000),
            files: Docs::new(docs, "evidence_file", 1_000_000),
        }
    }

    async fn save(&self, row: &EvidenceRunRow) -> Result<(), StoreError> {
        self.runs
            .put(row.tenant_id.as_str(), &row.id.to_string(), row)
            .await
            .map_err(evidence)
    }
}

fn evidence(e: DocError) -> StoreError {
    StoreError::Backend(e.to_string())
}

#[async_trait]
impl EvidenceStore for DocEvidenceStore {
    async fn create_run(
        &self,
        tenant_id: &TenantId,
        started_at: OffsetDateTime,
    ) -> Result<EvidenceRunRow, StoreError> {
        let row = EvidenceRunRow {
            id: Uuid::new_v4(),
            tenant_id: tenant_id.clone(),
            started_at,
            finished_at: None,
            status: EvidenceRunStatus::Running,
            bundle_key: None,
            bundle_sha256: None,
        };
        self.save(&row).await?;
        Ok(row)
    }

    async fn append_file(&self, file: EvidenceFileRow) -> Result<(), StoreError> {
        self.get_run(&file.tenant_id, file.run_id).await?;
        self.files
            .put(file.tenant_id.as_str(), &file.id.to_string(), &file)
            .await
            .map_err(evidence)
    }

    async fn finish_run(
        &self,
        tenant_id: &TenantId,
        run_id: Uuid,
        status: EvidenceRunStatus,
        finished_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut row = self.get_run(tenant_id, run_id).await?;
        if row.status != EvidenceRunStatus::Running {
            return Err(StoreError::Conflict(format!(
                "run {run_id} already in terminal status {}",
                row.status.code()
            )));
        }
        row.status = status;
        row.finished_at = Some(finished_at);
        self.save(&row).await
    }

    async fn record_bundle_export(
        &self,
        tenant_id: &TenantId,
        run_id: Uuid,
        bundle_key: &str,
        bundle_sha256: &str,
    ) -> Result<(), StoreError> {
        let mut row = self.get_run(tenant_id, run_id).await?;
        if row.bundle_key.is_some() {
            return Err(StoreError::Conflict(format!(
                "bundle for run {run_id} already exported"
            )));
        }
        row.bundle_key = Some(bundle_key.to_owned());
        row.bundle_sha256 = Some(bundle_sha256.to_owned());
        self.save(&row).await
    }

    async fn list_bundle_runs(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Vec<EvidenceRunRow>, StoreError> {
        let mut rows = self.runs.all(tenant_id.as_str()).await.map_err(evidence)?;
        rows.retain(|r| r.bundle_key.is_some());
        rows.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        Ok(rows)
    }

    async fn get_run(
        &self,
        tenant_id: &TenantId,
        run_id: Uuid,
    ) -> Result<EvidenceRunRow, StoreError> {
        self.runs
            .get(tenant_id.as_str(), &run_id.to_string())
            .await
            .map_err(evidence)?
            .ok_or(StoreError::NotFound)
    }

    async fn list_files(
        &self,
        tenant_id: &TenantId,
        run_id: Uuid,
    ) -> Result<Vec<EvidenceFileRow>, StoreError> {
        self.get_run(tenant_id, run_id).await?;
        let mut files = self.files.all(tenant_id.as_str()).await.map_err(evidence)?;
        files.retain(|f| f.run_id == run_id);
        files.reverse();
        Ok(files)
    }
}

/// Evidence objects. The application never overwrites or deletes one; a
/// database administrator still could, so this is not a substitute for
/// object-lock storage where a regulator requires it.
#[derive(Debug)]
pub(crate) struct DocWormStore(Docs<String>);

impl DocWormStore {
    pub(crate) fn new(docs: Arc<dyn DocStore>) -> Self {
        Self(Docs::new(docs, "evidence_object", u32::MAX))
    }
}

fn object(e: impl std::fmt::Display) -> ObjectStoreError {
    ObjectStoreError::Backend(e.to_string())
}

#[async_trait]
impl WormStore for DocWormStore {
    async fn put_immutable(
        &self,
        tenant_id: &TenantId,
        key: &str,
        body: &[u8],
        _retention_days: i64,
    ) -> Result<(), ObjectStoreError> {
        if self.exists(tenant_id, key).await? {
            return Err(ObjectStoreError::AlreadyExists(key.to_owned()));
        }
        self.0
            .put(tenant_id.as_str(), key, &B64.encode(body))
            .await
            .map_err(object)
    }

    async fn get(&self, tenant_id: &TenantId, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
        let body = self
            .0
            .get(tenant_id.as_str(), key)
            .await
            .map_err(object)?
            .ok_or_else(|| ObjectStoreError::NotFound(key.to_owned()))?;
        B64.decode(body).map_err(object)
    }

    async fn exists(&self, tenant_id: &TenantId, key: &str) -> Result<bool, ObjectStoreError> {
        Ok(self
            .0
            .get(tenant_id.as_str(), key)
            .await
            .map_err(object)?
            .is_some())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::adapters::doc_store::MemoryDocStore;
    use crate::adapters::secret_cipher::LocalSecretCipher;
    use secrecy::ExposeSecret as _;
    use sx_remediation::service::outcomes::RemediationMethod;

    fn docs() -> Arc<dyn DocStore> {
        Arc::new(MemoryDocStore::default())
    }

    #[tokio::test]
    async fn secrets_are_sealed_and_bound_to_their_tenant() {
        let store = docs();
        let cipher = Arc::new(LocalSecretCipher::from_signing_key(b"unit-test-key"));
        let secrets = SealedSecrets::new(Arc::clone(&store), cipher);
        let path = "tenants/t1/grc/vanta/secret";
        secrets
            .put(path, SecretString::from("hunter2".to_owned()))
            .await
            .unwrap();
        assert_eq!(secrets.get(path).await.unwrap().expose_secret(), "hunter2");

        let raw = store.get("t1", "secret", path).await.unwrap().unwrap();
        assert!(!raw.to_string().contains("hunter2"));
        // Copied into another tenant's row, the ciphertext does not open.
        let stolen = "tenants/t2/grc/vanta/secret";
        store.put("t2", "secret", stolen, raw).await.unwrap();
        assert!(secrets.get(stolen).await.is_err());
        assert!(matches!(
            secrets.get("tenants/t3/x").await.unwrap_err(),
            SecretsError::NotFound(_)
        ));
        assert!(secrets.get("no-tenant").await.is_err());
    }

    #[tokio::test]
    async fn copilot_decision_survives_a_restart_and_is_final() {
        let store = docs();
        let tenant = TenantScope("t1".into());
        let before = DocCopilotApprovals::new(Arc::clone(&store));
        let token = before
            .propose(
                tenant.clone(),
                CopilotProposer::Autonomy,
                ProposedAction::ChangeSafetyPolicy {
                    policy_diff: serde_json::json!({"a": 1}),
                },
            )
            .await
            .unwrap();

        let after = DocCopilotApprovals::new(store);
        assert_eq!(after.list_pending(tenant.clone()).await.unwrap().len(), 1);
        let decide = || {
            after.decide(
                token,
                tenant.clone(),
                Decision::Approve,
                UserId("u".into()),
                None,
            )
        };
        let (first, second) = tokio::join!(decide(), decide());
        assert!(first.is_ok() ^ second.is_ok(), "exactly one decision wins");
        assert!(after.list_pending(tenant).await.unwrap().is_empty());
        let other = after.inspect(token, TenantScope("t2".into())).await;
        assert_eq!(other.unwrap_err(), CopilotApprovalError::NotFound);
    }

    #[tokio::test]
    async fn regression_is_detected_across_a_restart() {
        let store = docs();
        let tenant_id = Uuid::new_v4();
        let now = OffsetDateTime::now_utc();
        DocRemediationOutcomes::new(Arc::clone(&store))
            .record_close(CloseInput {
                tenant_id,
                finding_id: Uuid::new_v4(),
                asset_id: "a".into(),
                check_id: "c".into(),
                severity: "high".into(),
                opened_at: now - time::Duration::hours(1),
                method: RemediationMethod::ManualPatch,
            })
            .await
            .unwrap();
        let after = DocRemediationOutcomes::new(store);
        let event = after
            .detect_regression(OpenInput {
                tenant_id,
                finding_id: Uuid::new_v4(),
                asset_id: "a".into(),
                check_id: "c".into(),
                detected_at: OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        assert!(event.is_some());
        let m = after
            .metrics(tenant_id, Duration::from_secs(86_400))
            .await
            .unwrap();
        assert_eq!((m.closure_count, m.regression_count), (1, 1));
        assert_eq!(after.list_regressions(tenant_id, 5).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn evidence_objects_are_write_once() {
        let worm = DocWormStore::new(docs());
        let t = TenantId::new("t1");
        worm.put_immutable(&t, "k", b"one", 1).await.unwrap();
        assert!(matches!(
            worm.put_immutable(&t, "k", b"two", 1).await.unwrap_err(),
            ObjectStoreError::AlreadyExists(_)
        ));
        assert_eq!(worm.get(&t, "k").await.unwrap(), b"one");
        assert!(worm.get(&TenantId::new("t2"), "k").await.is_err());
    }
}
