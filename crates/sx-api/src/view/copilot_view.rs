//! AI Copilot chat DTOs.
//!
//! Wire-shape request and response types for the single Copilot route:
//!
//! - `POST /v1/copilot/chat` — ask the AI Copilot a question, optionally with
//!   the preceding turns, and receive a reply grounded in workspace data.
//!
//! ## Validation
//!
//! - `prompt` is bounded `[1, 4000]` characters. The lower bound rejects
//!   trivially empty payloads; the upper bound is a defensive cap that
//!   sits well below the Anthropic Messages API per-message input limit
//!   and below the workspace-default `ai_copilot.max_tokens`.
//!
//! ## Security posture
//!
//! Neither the request nor the response is logged. The controller only
//! emits structured events carrying the prompt **length** and the reply
//! **length** — never the bodies themselves. See
//! [`crate::controller::copilot::chat`] for the on-wire posture.

use serde::{Deserialize, Serialize};
use validator::Validate;

/// `POST /v1/copilot/chat` request body.
///
/// The current question plus, optionally, the conversation so far.
#[derive(Debug, Clone, Deserialize, Serialize, Validate)]
pub struct CopilotChatRequest {
    /// Operator-supplied prompt. Bounded `[1, 4000]` characters to keep
    /// the upstream Messages API call within the workspace-default token
    /// budget and to reject trivially empty payloads.
    #[validate(length(min = 1, max = 4000))]
    pub prompt: String,
    /// Preceding turns, oldest first, so follow-up questions keep their
    /// subject. The adapter uses only as many recent ones as fit its budget.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[validate(length(max = 20), nested)]
    pub history: Vec<CopilotTurn>,
}

/// Who wrote a [`CopilotTurn`].
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CopilotRole {
    /// The operator.
    User,
    /// An earlier copilot reply.
    Assistant,
}

/// One earlier turn of the conversation.
#[derive(Debug, Clone, Deserialize, Serialize, Validate)]
pub struct CopilotTurn {
    /// Author of the turn.
    pub role: CopilotRole,
    /// Text of the turn.
    #[validate(length(max = 12000))]
    pub content: String,
}

/// `POST /v1/copilot/chat` response body.
///
/// Mirrors the assistant text returned by the underlying LLM client plus
/// the model identifier so the caller can attribute the answer.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CopilotChatResponse {
    /// Assistant reply text. Never logged by the API layer.
    pub reply: String,
    /// Model identifier that produced [`Self::reply`] (e.g.
    /// `claude-3-5-sonnet-latest`).
    pub model: String,
    /// Workspace records the reply cites, in order of first mention.
    #[serde(default)]
    pub sources: Vec<CopilotSource>,
    /// CVE ids in the reply that come neither from workspace data nor from
    /// the conversation. The model supplied them, so a human should check.
    #[serde(default)]
    pub unverified_cves: Vec<String>,
}

/// A workspace record cited by a copilot reply as `[F1]` or `[A1]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct CopilotSource {
    /// Reference used in the reply text, without brackets.
    pub reference: String,
    /// `finding` or `asset`.
    pub kind: String,
    /// Record id.
    pub id: String,
    /// Finding title or asset identifier.
    pub title: String,
    /// Finding severity; absent for assets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
}

/// `POST /v1/findings/{id}/ai-analysis` response body.
///
/// Model output: a starting point for triage, not a verdict.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FindingAnalysisView {
    /// Finding the analysis is about.
    pub finding_id: String,
    /// What the finding means, without jargon.
    pub plain_language: String,
    /// Why it matters to the business.
    pub business_impact: String,
    /// Highest-leverage next step.
    pub recommended_action: String,
    /// Vendor-grounded remediation, when the finding carries a CVE and the
    /// advisory lookup and model both succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<FindingRemediationView>,
    /// Model that produced the analysis.
    pub model: String,
}

/// Remediation steps grounded in vendor advisories.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FindingRemediationView {
    /// Short summary; suffixed `[uncited]` when no advisory backs it.
    pub summary: String,
    /// Ordered steps for a human to carry out.
    pub steps: Vec<String>,
    /// Vendor advisory URLs the model cited.
    pub references: Vec<String>,
    /// Confidence in `0.0..=1.0`.
    pub confidence: f32,
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn baseline() -> CopilotChatRequest {
        CopilotChatRequest {
            prompt: "Summarise the last finding.".to_string(),
            history: Vec::new(),
        }
    }

    #[test]
    fn accepts_well_formed_request() {
        assert!(baseline().validate().is_ok());
    }

    #[test]
    fn rejects_empty_prompt() {
        let req = CopilotChatRequest {
            prompt: String::new(),
            ..baseline()
        };
        assert!(req.validate().is_err());
    }

    #[test]
    fn rejects_prompt_above_four_thousand_chars() {
        let req = CopilotChatRequest {
            prompt: "a".repeat(4001),
            ..baseline()
        };
        assert!(req.validate().is_err());
    }

    #[test]
    fn accepts_prompt_at_upper_bound() {
        let req = CopilotChatRequest {
            prompt: "a".repeat(4000),
            ..baseline()
        };
        assert!(req.validate().is_ok());
    }

    #[test]
    fn history_is_optional_and_bounded() {
        let mut req: CopilotChatRequest =
            serde_json::from_str(r#"{"prompt":"hi"}"#).expect("history is optional");
        assert!(req.history.is_empty());
        let turn = CopilotTurn {
            role: CopilotRole::User,
            content: "x".into(),
        };
        req.history = vec![turn.clone(); 21];
        assert!(req.validate().is_err());
        req.history = vec![CopilotTurn {
            content: "x".repeat(12_001),
            ..turn
        }];
        assert!(req.validate().is_err());
        assert!(serde_json::from_str::<CopilotChatRequest>(
            r#"{"prompt":"hi","history":[{"role":"system","content":"x"}]}"#
        )
        .is_err());
    }

    #[test]
    fn response_round_trips_through_json() {
        let resp = CopilotChatResponse {
            reply: "ok".into(),
            model: "claude-3-5-sonnet-latest".into(),
            sources: Vec::new(),
            unverified_cves: Vec::new(),
        };
        let json = serde_json::to_string(&resp).expect("serialise");
        let back: CopilotChatResponse = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(back.reply, "ok");
        assert_eq!(back.model, "claude-3-5-sonnet-latest");
    }
}
