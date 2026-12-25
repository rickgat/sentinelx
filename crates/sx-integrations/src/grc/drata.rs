//! Drata connector over the public API v2 "Custom Data Records" endpoint.
//!
//! Drata takes third-party data through a *custom connection*: the customer
//! creates the connection and a resource with the fields below in Drata, and
//! gives SentinelX the resource's records URL
//! (`https://public-api.drata.com/public/v2/custom-connections/{id}/resources/{id}/records`,
//! or the EU / APAC host) with an API key allowed to create its data.
//! Records are upserted by the resource's own key, so a retry is harmless.

use async_trait::async_trait;
use reqwest::{Client, StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;

use super::connector::{
    ComplianceEvidence, ConnectorError, FindingState, GrcConnector, GrcKind, PushOutcome,
};

/// Pushes evidence and findings as records of one Drata resource.
#[derive(Clone)]
pub struct DrataConnector {
    http: Client,
    records_url: Url,
    api_key: SecretString,
}

impl std::fmt::Debug for DrataConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DrataConnector")
            .field("records_url", &self.records_url.as_str())
            .field("api_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl DrataConnector {
    /// Connector for the resource at `records_url`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::Format`] unless the URL is the records
    /// endpoint of a custom connection on a Drata host: the API key is sent
    /// there.
    pub fn new(
        http: Client,
        records_url: &str,
        api_key: SecretString,
    ) -> Result<Self, ConnectorError> {
        let url = Url::parse(records_url.trim()).map_err(ConnectorError::format)?;
        let on_drata = url.host_str().is_some_and(|h| h.ends_with(".drata.com"));
        let path = url.path().trim_end_matches('/');
        if url.scheme() != "https"
            || !on_drata
            || !path.contains("/custom-connections/")
            || !path.ends_with("/records")
        {
            return Err(ConnectorError::Format(
                "drata needs the https://…drata.com/public/v2/custom-connections/{connection}/\
                 resources/{resource}/records URL"
                    .to_owned(),
            ));
        }
        Ok(Self::with_records_url(http, url, api_key))
    }

    /// Connector for an unchecked URL, for tests against a mock server.
    #[must_use]
    pub const fn with_records_url(http: Client, records_url: Url, api_key: SecretString) -> Self {
        Self {
            http,
            records_url,
            api_key,
        }
    }

    async fn upsert(&self, record: serde_json::Value) -> Result<PushOutcome, ConnectorError> {
        let resp = self
            .http
            .post(self.records_url.clone())
            .bearer_auth(self.api_key.expose_secret())
            .json(&json!({ "data": [record] }))
            .send()
            .await?;
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(ConnectorError::Unauthorized);
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after_secs = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse().ok());
            return Err(ConnectorError::RateLimited { retry_after_secs });
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ConnectorError::Format(format!(
                "drata returned {status}: {body}"
            )));
        }
        Ok(PushOutcome::empty())
    }
}

#[async_trait]
impl GrcConnector for DrataConnector {
    fn kind(&self) -> GrcKind {
        GrcKind::Drata
    }

    async fn push_evidence(
        &self,
        evidence: &ComplianceEvidence,
    ) -> Result<PushOutcome, ConnectorError> {
        self.upsert(json!({
            "id": evidence.id,
            "record_type": "evidence",
            "framework": evidence.framework,
            "control_id": evidence.control_id,
            "finding_ref": evidence.finding_ref,
            "observation_ref": evidence.observation_ref,
            "collected_at": evidence.collected_at,
        }))
        .await
    }

    async fn push_finding(&self, finding: &FindingState) -> Result<PushOutcome, ConnectorError> {
        self.upsert(json!({
            "id": finding.id,
            "record_type": "finding",
            "severity": finding.severity,
            "status": finding.status,
            "title": finding.title,
            "description": finding.description,
            "first_seen": finding.first_seen,
            "last_seen": finding.last_seen,
        }))
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const RECORDS: &str = "/public/v2/custom-connections/7/resources/9/records";

    fn key() -> SecretString {
        SecretString::from("drata-key".to_owned())
    }

    fn finding() -> FindingState {
        FindingState {
            id: "f-1".into(),
            tenant_id: "t".into(),
            severity: "high".into(),
            status: "open".into(),
            title: "t".into(),
            description: "d".into(),
            first_seen: "x".into(),
            last_seen: "y".into(),
        }
    }

    #[tokio::test]
    async fn finding_is_posted_as_a_record() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(RECORDS))
            .and(header("authorization", "Bearer drata-key"))
            .and(body_partial_json(json!({
                "data": [{ "id": "f-1", "record_type": "finding", "severity": "high" }]
            })))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&server)
            .await;
        let url = Url::parse(&format!("{}{RECORDS}", server.uri())).unwrap();
        let c = DrataConnector::with_records_url(Client::new(), url, key());
        c.push_finding(&finding()).await.unwrap();
    }

    #[tokio::test]
    async fn refusals_are_reported() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        let url = Url::parse(&server.uri()).unwrap();
        let c = DrataConnector::with_records_url(Client::new(), url, key());
        assert!(matches!(
            c.push_finding(&finding()).await.unwrap_err(),
            ConnectorError::Unauthorized
        ));
    }

    #[test]
    fn key_is_only_sent_to_a_drata_records_url() {
        let new = |url: &str| DrataConnector::new(Client::new(), url, key());
        assert!(new(&format!("https://public-api.drata.com{RECORDS}")).is_ok());
        assert!(new(&format!("https://public-api.eu.drata.com{RECORDS}")).is_ok());
        for bad in [
            format!("http://public-api.drata.com{RECORDS}"),
            format!("https://evildrata.com{RECORDS}"),
            format!("https://drata.com.evil.test{RECORDS}"),
            "https://public-api.drata.com/public/v2/controls".to_owned(),
        ] {
            assert!(new(&bad).is_err(), "{bad}");
        }
    }
}
