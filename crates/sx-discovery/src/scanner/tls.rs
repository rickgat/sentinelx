//! TLS / certificate weakness scanner.
//!
//! Opens a raw TLS connection to an `https://` endpoint and inspects the
//! certificate the server presents. A non-verifying handshake captures the
//! chain **even when it would fail validation**, so an expired, self-signed,
//! wrong-host or otherwise untrusted certificate is reported for what it is
//! rather than as a bare "connection failed". A second, verifying handshake
//! against the public trust anchors (webpki-roots) decides whether a public
//! client would trust the chain.
//!
//! Each failing check emits an [`Observation::TlsWeakness`] with a stable
//! `check_id`, a severity tag, the `host:port` probed, the negotiated
//! protocol version (`unknown` when no handshake completed), and a short
//! message. The scanner is read-only: at most two TLS handshakes, no data is
//! sent at the application layer, one rate-limit token is consumed.
//!
//! Checks:
//! - `tls-no-https` (high) — nothing completed a TLS handshake on the port.
//! - `tls-cert-expired` (high) — the leaf certificate's validity has passed.
//! - `tls-cert-not-yet-valid` (medium) — its validity has not begun.
//! - `tls-cert-hostname-mismatch` (high) — no SAN / CN covers the host.
//! - `tls-cert-self-signed` (high) — a single self-issued certificate.
//! - `tls-cert-untrusted` (medium) — chain not anchored in a public CA, with
//!   no more specific reason above.
//! - `tls-cert-expiring-soon` (low) — valid, trusted, but within
//!   [`EXPIRY_WARN_DAYS`] of expiry.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Client;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::contracts::{ScanIntensity, ScopeTarget};
use crate::error::DiscoveryError;
use crate::model::observation::Observation;
use crate::model::scan_result::ScanResult;
use crate::service::rate_limiter::RATE_LIMIT_WAIT;
use crate::service::scanner::{ScanContext, Scanner, ScannerCapabilities, ScannerId, TargetKind};

/// Stable id used to register / look up this scanner.
pub const TLS_SCANNER_ID: ScannerId = ScannerId::new("tls_rustls_v1");

/// Sentinel protocol value used when no handshake surfaced a version.
const PROTOCOL_UNKNOWN: &str = "unknown";

/// A still-valid certificate within this many days of expiry is flagged
/// `tls-cert-expiring-soon` (low): renew before it lapses.
const EXPIRY_WARN_DAYS: i64 = 21;

/// Type alias for the wall-clock injection point used by tests.
pub type NowFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Configuration for [`TlsScanner`].
#[derive(Clone)]
pub struct TlsScannerConfig {
    /// Pre-built `reqwest` client. Kept for wiring compatibility; the
    /// certificate probe uses a raw rustls handshake rather than `reqwest`,
    /// which does not expose the peer certificate chain.
    pub http_client: Client,
    /// Total per-handshake timeout (applied to connect + handshake).
    pub probe_timeout: Duration,
    /// Wall-clock injection point. Tests pass a fixed clock so expiry checks
    /// are deterministic; production wiring passes `OffsetDateTime::now_utc`.
    pub now_provider: NowFn,
}

impl std::fmt::Debug for TlsScannerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsScannerConfig")
            .field("probe_timeout", &self.probe_timeout)
            .finish_non_exhaustive()
    }
}

impl TlsScannerConfig {
    /// Validate the configuration.
    pub fn check(&self) -> Result<(), DiscoveryError> {
        if self.probe_timeout.is_zero() {
            return Err(DiscoveryError::config(
                "tls scanner probe_timeout must be > 0",
            ));
        }
        Ok(())
    }
}

/// TLS / certificate weakness scanner.
#[derive(Debug)]
pub struct TlsScanner {
    cfg: TlsScannerConfig,
}

impl TlsScanner {
    /// Build a new scanner from a validated config.
    pub fn new(cfg: TlsScannerConfig) -> Result<Self, DiscoveryError> {
        cfg.check()?;
        Ok(Self { cfg })
    }

    /// Confirm `target` is an `https://` URL. `http://` is rejected — those
    /// go to the web-app scanner. Returns the URL for downstream use.
    fn validate_target(target: &ScopeTarget) -> Result<Url, DiscoveryError> {
        match target {
            ScopeTarget::Url(u) if u.scheme() == "https" => Ok(u.clone()),
            ScopeTarget::Url(u) if u.scheme() == "http" => Err(DiscoveryError::config(format!(
                "tls scanner requires https URL, got plaintext: {u}"
            ))),
            ScopeTarget::Url(u) => Err(DiscoveryError::config(format!(
                "tls scanner requires https URL, got scheme '{}'",
                u.scheme()
            ))),
            other => Err(DiscoveryError::config(format!(
                "tls scanner accepts only Url targets, got {other}",
            ))),
        }
    }

    /// Build the `host:port` endpoint string used in observations.
    fn endpoint(url: &Url) -> String {
        let host = url.host_str().unwrap_or("");
        let port = url.port_or_known_default().unwrap_or(443);
        format!("{host}:{port}")
    }
}

#[async_trait]
impl Scanner for TlsScanner {
    fn id(&self) -> ScannerId {
        TLS_SCANNER_ID
    }

    fn capabilities(&self) -> ScannerCapabilities {
        let mut kinds = HashSet::new();
        kinds.insert(TargetKind::Url);
        ScannerCapabilities {
            max_intensity: ScanIntensity::Light,
            target_kinds: kinds,
            max_throughput_obs_per_sec: 4,
        }
    }

    async fn scan(
        &self,
        ctx: ScanContext,
        target: ScopeTarget,
    ) -> Result<ScanResult, DiscoveryError> {
        let url = Self::validate_target(&target)?;
        let endpoint = Self::endpoint(&url);
        let host = url.host_str().unwrap_or("").to_owned();
        let port = url.port_or_known_default().unwrap_or(443);
        let now = (self.cfg.now_provider)();
        let started_at = OffsetDateTime::now_utc();

        tracing::info!(scanner_id = %self.id(), target = %target, endpoint = %endpoint, "tls scan begin");

        let _permit = ctx
            .rate_limiter
            .acquire_within(&target.canonical_key(), RATE_LIMIT_WAIT)
            .await?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());

        // Verifying handshake first: success means a public client trusts the
        // chain. It also yields the chain, so a trusted cert needs only one
        // connection.
        let timeout = self.cfg.probe_timeout;
        let trusted = match verifying_config(&provider) {
            Some(cfg) => handshake(&host, port, timeout, cfg).await.ok(),
            None => None,
        };
        let probe = match &trusted {
            Some(p) => Some(p.clone()),
            // Not trusted (or no verifying handshake): reconnect accepting any
            // certificate, so the presented chain can still be inspected.
            None => match accept_any_config(&provider) {
                Some(cfg) => handshake(&host, port, timeout, cfg).await.ok(),
                None => None,
            },
        };

        let mut observations: Vec<Observation> = Vec::new();
        match probe {
            None => push(
                &mut observations,
                "tls-no-https",
                "high",
                &endpoint,
                PROTOCOL_UNKNOWN,
                "No TLS handshake completed on this port (connection or handshake error).",
            ),
            Some(probe) => inspect_chain(
                &probe,
                &host,
                &endpoint,
                now,
                trusted.is_some(),
                &mut observations,
            ),
        }

        let ended_at = OffsetDateTime::now_utc();
        tracing::info!(scanner_id = %self.id(), target = %target, findings = observations.len(), "tls scan end");

        Ok(ScanResult {
            scanner_id: self.id(),
            target,
            observations,
            started_at,
            ended_at,
        })
    }
}

/// Outcome of one TLS handshake: the presented chain (DER) and the version.
#[derive(Clone)]
struct Probe {
    chain: Vec<Vec<u8>>,
    protocol: String,
}

/// Connect and complete a TLS handshake with `config`, returning the peer
/// chain and negotiated version. Any connect / handshake / timeout error is
/// returned as `Err(())` — the caller decides what a failure means.
async fn handshake(
    host: &str,
    port: u16,
    timeout: Duration,
    config: ClientConfig,
) -> Result<Probe, ()> {
    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| ())?;
    let connector = TlsConnector::from(Arc::new(config));

    let connect = TcpStream::connect((host, port));
    let Ok(Ok(tcp)) = tokio::time::timeout(timeout, connect).await else {
        return Err(());
    };
    let Ok(Ok(tls)) = tokio::time::timeout(timeout, connector.connect(server_name, tcp)).await
    else {
        return Err(());
    };

    let (_, conn) = tls.get_ref();
    let chain = conn
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
        .unwrap_or_default();
    let protocol = conn
        .protocol_version()
        .map_or_else(|| PROTOCOL_UNKNOWN.to_owned(), |v| format!("{v:?}"));
    Ok(Probe { chain, protocol })
}

/// A verifying client config anchored in the public (webpki) roots. `None`
/// only if the provider rejects the safe default protocol versions, which the
/// ring provider never does; the caller then treats the host as unreachable.
fn verifying_config(provider: &Arc<CryptoProvider>) -> Option<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let builder = ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_safe_default_protocol_versions()
        .ok()?;
    Some(builder.with_root_certificates(roots).with_no_client_auth())
}

/// A client config that accepts any certificate, so the chain can be read even
/// when it fails validation. `None` under the same rare condition as
/// [`verifying_config`].
fn accept_any_config(provider: &Arc<CryptoProvider>) -> Option<ClientConfig> {
    let verifier = Arc::new(AcceptAny(Arc::clone(provider)));
    let builder = ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_safe_default_protocol_versions()
        .ok()?;
    Some(
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    )
}

/// A verifier that trusts every certificate. Used only to capture the chain
/// a server presents; the real trust decision is the separate verifying
/// handshake. Signature checks still run so the handshake is well-formed.
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Inspect the presented chain and emit findings. `trusted` is the result of
/// the verifying handshake.
fn inspect_chain(
    probe: &Probe,
    host: &str,
    endpoint: &str,
    now: OffsetDateTime,
    trusted: bool,
    out: &mut Vec<Observation>,
) {
    let Some(leaf_der) = probe.chain.first() else {
        // A handshake with no peer certificate is anomalous; report it rather
        // than silently pass.
        push(
            out,
            "tls-no-https",
            "high",
            endpoint,
            &probe.protocol,
            "TLS handshake presented no certificate.",
        );
        return;
    };
    let Ok((_, leaf)) = X509Certificate::from_der(leaf_der) else {
        push(
            out,
            "tls-cert-untrusted",
            "medium",
            endpoint,
            &probe.protocol,
            "The server certificate could not be parsed.",
        );
        return;
    };

    let now_ts = now.unix_timestamp();
    let not_before = leaf.validity().not_before.timestamp();
    let not_after = leaf.validity().not_after.timestamp();

    // Validity window. Reported regardless of trust: an expired cert is the
    // most useful single fact about a broken endpoint.
    if now_ts > not_after {
        push(
            out,
            "tls-cert-expired",
            "high",
            endpoint,
            &probe.protocol,
            "The server certificate has expired.",
        );
    } else if now_ts < not_before {
        push(
            out,
            "tls-cert-not-yet-valid",
            "medium",
            endpoint,
            &probe.protocol,
            "The server certificate is not valid yet (notBefore is in the future).",
        );
    }

    // Hostname coverage.
    let names = cert_dns_names(&leaf);
    if !hostname_matches(&names, host) {
        push(
            out,
            "tls-cert-hostname-mismatch",
            "high",
            endpoint,
            &probe.protocol,
            "The server certificate does not cover this host name.",
        );
    }

    // Trust. A single self-issued certificate is called out specifically;
    // any other untrusted chain is the generic case.
    if !trusted {
        let self_signed = probe.chain.len() == 1 && leaf.subject() == leaf.issuer();
        if self_signed {
            push(
                out,
                "tls-cert-self-signed",
                "high",
                endpoint,
                &probe.protocol,
                "The server certificate is self-signed (no public authority issued it).",
            );
        } else if now_ts <= not_after && hostname_matches(&names, host) {
            // Only emit the generic reason when no specific one above fired,
            // so the finding list is not redundant.
            push(
                out,
                "tls-cert-untrusted",
                "medium",
                endpoint,
                &probe.protocol,
                "The server certificate chain is not anchored in a trusted public authority.",
            );
        }
    } else if now_ts <= not_after && not_after - now_ts <= EXPIRY_WARN_DAYS * 86_400 {
        let days = (not_after - now_ts).div_euclid(86_400);
        push(
            out,
            "tls-cert-expiring-soon",
            "low",
            endpoint,
            &probe.protocol,
            format!("The server certificate expires in {days} day(s); renew it before it lapses."),
        );
    }
}

/// DNS names a certificate covers: Subject Alternative Names plus the Common
/// Name as a fallback for certificates that predate SAN.
fn cert_dns_names(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for gn in &san.value.general_names {
            if let GeneralName::DNSName(dns) = gn {
                names.push((*dns).to_ascii_lowercase());
            }
        }
    }
    for cn in cert.subject().iter_common_name() {
        if let Ok(s) = cn.as_str() {
            names.push(s.to_ascii_lowercase());
        }
    }
    names
}

/// Whether `host` is covered by any certificate name, honouring a single
/// leftmost `*` wildcard (which matches exactly one label).
fn hostname_matches(cert_names: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    cert_names.iter().any(|name| {
        name.strip_prefix("*.").map_or_else(
            || name == &host,
            // `*.example.com` matches `a.example.com`, not `example.com` or
            // `a.b.example.com`.
            |suffix| host.split_once('.').is_some_and(|(_, rest)| rest == suffix),
        )
    })
}

fn push(
    out: &mut Vec<Observation>,
    check_id: &str,
    severity: &str,
    endpoint: &str,
    protocol: &str,
    message: impl Into<String>,
) {
    out.push(Observation::TlsWeakness {
        endpoint: endpoint.to_owned(),
        protocol: protocol.to_owned(),
        cipher: None,
        check_id: check_id.to_owned(),
        severity: severity.to_owned(),
        message: message.into(),
    });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use reqwest::Client;
    use url::Url;

    use tokio::sync::Notify;

    use super::*;
    use crate::contracts::{EngagementId, KillSwitchScope, ScopeTarget, TenantId};
    use crate::service::rate_limiter::{RateLimiter, RateLimiterConfig};
    use crate::service::scanner::ScanContext;

    fn now_fixed() -> NowFn {
        // 2024-09-06 (≈ 20_000 days after the Unix epoch).
        Arc::new(|| OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000))
    }

    fn config() -> TlsScannerConfig {
        TlsScannerConfig {
            http_client: Client::builder().build().unwrap(),
            probe_timeout: Duration::from_millis(500),
            now_provider: now_fixed(),
        }
    }

    fn rate_limiter() -> Arc<RateLimiter> {
        Arc::new(
            RateLimiter::new(RateLimiterConfig {
                max_concurrent_probes: 4,
                per_target_rps_limit: 100,
                per_target_burst: 100,
            })
            .unwrap(),
        )
    }

    #[test]
    fn hostname_matching_is_exact_or_single_wildcard() {
        let names = vec!["example.com".to_owned(), "*.example.com".to_owned()];
        assert!(hostname_matches(&names, "example.com"));
        assert!(hostname_matches(&names, "www.example.com"));
        assert!(hostname_matches(&names, "WWW.Example.com"));
        assert!(hostname_matches(&names, "example.com."));
        // Wildcard matches exactly one label.
        assert!(!hostname_matches(&names, "a.b.example.com"));
        // Wildcard does not match the bare apex.
        assert!(!hostname_matches(
            &["*.example.com".to_owned()],
            "example.com"
        ));
        assert!(!hostname_matches(&names, "example.org"));
        assert!(!hostname_matches(&[], "example.com"));
    }

    #[test]
    fn rejects_non_https_targets() {
        let http = ScopeTarget::Url(Url::parse("http://example.com/").unwrap());
        assert!(TlsScanner::validate_target(&http).is_err());
        let https = ScopeTarget::Url(Url::parse("https://example.com/").unwrap());
        assert!(TlsScanner::validate_target(&https).is_ok());
    }

    #[tokio::test]
    async fn an_unreachable_endpoint_reports_no_https() {
        let scanner = TlsScanner::new(config()).unwrap();
        // Reserved-for-documentation address; the connect times out / fails.
        let target = ScopeTarget::Url(Url::parse("https://192.0.2.1/").unwrap());
        let tenant = TenantId::new();
        let engagement = EngagementId::new();
        let ctx = ScanContext {
            tenant_id: tenant,
            engagement_id: engagement,
            intensity: ScanIntensity::Light,
            rate_limiter: rate_limiter(),
            kill_signal: Arc::new(Notify::new()),
            kill_scopes: vec![KillSwitchScope::Global],
            deadline: OffsetDateTime::now_utc() + time::Duration::seconds(30),
        };
        let result = scanner.scan(ctx, target).await.unwrap();
        assert_eq!(result.observations.len(), 1);
        match result.observations.first().unwrap() {
            Observation::TlsWeakness { check_id, .. } => assert_eq!(check_id, "tls-no-https"),
            other => panic!("unexpected observation: {other:?}"),
        }
    }
}
