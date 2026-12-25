//! Audit trail of operator decisions on findings.

use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use sx_api::port::AuditWritePort;
use sx_audit::prelude::{Actor, ActorKind, AuditAction, NewAuditEvent, RecordAuditEventUseCase};
use sx_core::value_object::ids::TenantId;

/// [`AuditWritePort`] over the platform's audit chain.
pub(crate) struct AuditWriteAdapter(Arc<RecordAuditEventUseCase>);

impl AuditWriteAdapter {
    pub(crate) const fn new(recorder: Arc<RecordAuditEventUseCase>) -> Self {
        Self(recorder)
    }
}

#[async_trait]
impl AuditWritePort for AuditWriteAdapter {
    async fn finding_status_changed(
        &self,
        tenant_id: &str,
        actor: &str,
        finding_id: &str,
        status: &str,
        comment: Option<&str>,
    ) {
        let Ok(tenant_id) = TenantId::from_str(tenant_id) else {
            tracing::warn!("finding decision not audited: tenant id is not a UUID");
            return;
        };
        let event = NewAuditEvent {
            tenant_id,
            actor: Actor {
                kind: ActorKind::User,
                id: actor.to_owned(),
                ip: None,
                user_agent: None,
            },
            action: AuditAction::Custom {
                code: "finding_status_changed".to_owned(),
            },
            resource_kind: "finding".to_owned(),
            resource_id: finding_id.to_owned(),
            before: None,
            after: Some(serde_json::json!({ "status": status, "comment": comment })),
            request_id: String::new(),
            ts: None,
        };
        if let Err(e) = self.0.record(event).await {
            tracing::error!(error = %e, finding_id, "finding decision not audited");
        }
    }
}
