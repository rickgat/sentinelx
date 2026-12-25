//! Self-hosted Ollama client.
//!
//! Implements [`LlmClient`] against Ollama's `POST /api/chat`, so copilot
//! prompts (which carry finding context) stay on infrastructure the operator
//! controls. The model is used as published: `SentinelX` relies on a scoped
//! system prompt, not on altered model weights.
//!
//! Prompts and replies are never logged.

use std::fmt;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sx_config::AiCopilotConfig;
use url::Url;

use crate::error::RemediationError;
use crate::service::llm_client::LlmClient;

/// Vendor tag carried in [`RemediationError`] variants.
const VENDOR: &str = "ollama";

/// Context window requested per call. Ollama's own default is small enough
/// to silently drop the system prompt on long findings.
const CONTEXT_TOKENS: u32 = 8_192;

/// Ollama chat client.
pub struct OllamaClient {
    http: reqwest::Client,
    chat_url: Url,
    model: String,
    max_tokens: u32,
    temperature: f32,
    timeout: Duration,
}

impl fmt::Debug for OllamaClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OllamaClient")
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

impl OllamaClient {
    /// Build a client from the copilot configuration.
    ///
    /// # Errors
    /// [`RemediationError::Config`] when the base URL does not parse.
    pub fn new(http: reqwest::Client, cfg: &AiCopilotConfig) -> Result<Self, RemediationError> {
        let base = format!("{}/", cfg.ollama_base_url().trim_end_matches('/'));
        let chat_url = Url::parse(&base)
            .and_then(|u| u.join("api/chat"))
            .map_err(|e| RemediationError::config(format!("ai_copilot.base_url: {e}")))?;
        Ok(Self {
            http,
            chat_url,
            model: cfg.model.clone(),
            max_tokens: cfg.max_tokens,
            temperature: cfg.temperature,
            timeout: Duration::from_secs(cfg.request_timeout_secs),
        })
    }
}

#[derive(Debug, Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: Vec<ChatMessage<'a>>,
    stream: bool,
    /// Reasoning traces would spend the output budget before the answer.
    think: bool,
    options: ChatOptions,
}

#[derive(Debug, Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Debug, Serialize)]
struct ChatOptions {
    temperature: f32,
    num_predict: u32,
    num_ctx: u32,
}

#[derive(Debug, Deserialize)]
struct ChatResponse {
    message: ReplyMessage,
}

#[derive(Debug, Deserialize)]
struct ReplyMessage {
    #[serde(default)]
    content: String,
}

#[async_trait]
impl LlmClient for OllamaClient {
    async fn complete(
        &self,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Result<String, RemediationError> {
        let started = Instant::now();
        let mut messages = Vec::with_capacity(2);
        if !system_prompt.is_empty() {
            messages.push(ChatMessage {
                role: "system",
                content: system_prompt,
            });
        }
        messages.push(ChatMessage {
            role: "user",
            content: user_prompt,
        });
        let body = ChatRequest {
            model: &self.model,
            messages,
            stream: false,
            think: false,
            options: ChatOptions {
                temperature: self.temperature,
                num_predict: self.max_tokens,
                num_ctx: CONTEXT_TOKENS,
            },
        };

        let resp = self
            .http
            .post(self.chat_url.clone())
            .timeout(self.timeout)
            .json(&body)
            .send()
            .await
            .map_err(|e| RemediationError::transport(VENDOR, e.to_string()))?;
        let status = resp.status();
        tracing::debug!(
            target: "sx_remediation::llm",
            model = %self.model,
            status = status.as_u16(),
            duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "ollama completion",
        );
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(RemediationError::config(format!(
                "ollama has no model '{0}'; run `ollama pull {0}`",
                self.model
            )));
        }
        if !status.is_success() {
            return Err(RemediationError::transport(
                VENDOR,
                format!("unexpected status {}", status.as_u16()),
            ));
        }
        let parsed: ChatResponse = resp
            .json()
            .await
            .map_err(|e| RemediationError::transport(VENDOR, e.to_string()))?;
        let text = parsed.message.content.trim();
        if text.is_empty() {
            return Err(RemediationError::transport(VENDOR, "empty completion"));
        }
        Ok(text.to_owned())
    }

    fn model_id(&self) -> &str {
        &self.model
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use serde_json::json;
    use sx_config::AiProvider;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client(uri: &str) -> OllamaClient {
        let cfg = AiCopilotConfig {
            enabled: true,
            provider: AiProvider::Ollama,
            base_url: Some(uri.to_owned()),
            model: "qwen3.5:9b".to_owned(),
            ..AiCopilotConfig::default()
        };
        OllamaClient::new(reqwest::Client::new(), &cfg).unwrap()
    }

    async fn server(resp: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(resp)
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn sends_system_role_and_returns_reply() {
        let s = server(
            ResponseTemplate::new(200)
                .set_body_json(json!({"message": {"role": "assistant", "content": " hi "}})),
        )
        .await;
        assert_eq!(client(&s.uri()).complete("sys", "usr").await.unwrap(), "hi");
        let reqs = s.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(body["model"], "qwen3.5:9b");
        assert_eq!(body["stream"], false);
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(body["messages"][1]["content"], "usr");
    }

    #[tokio::test]
    async fn missing_model_names_the_fix() {
        let s = server(ResponseTemplate::new(404)).await;
        let err = client(&s.uri()).complete("", "u").await.unwrap_err();
        assert!(matches!(err, RemediationError::Config(m) if m.contains("ollama pull")));
    }

    #[tokio::test]
    async fn empty_reply_is_an_error() {
        let s =
            server(ResponseTemplate::new(200).set_body_json(json!({"message": {"content": ""}})))
                .await;
        assert!(client(&s.uri()).complete("", "u").await.is_err());
    }
}
