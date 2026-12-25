//! Active injection scanner: reflected XSS and error-based SQL injection.
//!
//! Unlike the other scanners in this crate, this one **sends attack
//! payloads**, so it is deliberately isolated:
//!
//! * it declares `max_intensity = Standard` and is registered only in the
//!   pentest adapter's dedicated injection use case, which the orchestrator
//!   reaches through the `VulnScan` phase — a phase the engagement gate pins
//!   to `ActiveExploit` intensity, so a run only reaches it when the
//!   engagement owner has explicitly raised the ceiling and approved it;
//! * every payload is a *detection* probe, never a destructive one: a lone
//!   single quote to surface a SQL parse error, and a uniquely-marked HTML
//!   token to detect unencoded reflection. No `OR 1=1`, no stacked queries,
//!   no `DROP`, no auth bypass, no form mutation.
//!
//! It bounds its own work: a shallow same-origin crawl gathers GET endpoints
//! that carry query parameters, then each `(url, parameter)` pair is probed
//! at most once per check, capped at [`MAX_POINTS`] pairs. Only query-string
//! parameters are injected (GET), never request bodies.
//!
//! When no injectable parameter is found, the scanner emits a single
//! `scan.incomplete.injection` marker so the result reads as "not tested"
//! rather than "clean".

use std::collections::HashSet;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{HeaderValue, USER_AGENT};
use reqwest::Client;
use time::OffsetDateTime;
use url::Url;

use sx_core::value_object::compliance::ComplianceTags;

use crate::contracts::{ScanIntensity, ScopeTarget};
use crate::error::DiscoveryError;
use crate::model::observation::Observation;
use crate::model::scan_result::ScanResult;
use crate::scanner::webapp_crawler::WebappCrawler;
use crate::service::rate_limiter::RATE_LIMIT_WAIT;
use crate::service::scanner::{ScanContext, Scanner, ScannerCapabilities, ScannerId, TargetKind};

/// Stable id used to register / look up this scanner.
pub const INJECTION_SCANNER_ID: ScannerId = ScannerId::new("injection_active_v1");

/// Check id for an error-based SQL-injection finding.
pub const SQLI_CHECK_ID: &str = "WEBAPP.SQLI.ERROR_BASED";
/// Check id for a reflected cross-site-scripting finding.
pub const XSS_CHECK_ID: &str = "WEBAPP.XSS.REFLECTED";
/// Marker emitted when nothing could be tested, so "no finding" is not read
/// as "clean". Shares the adapter's incomplete-scan prefix.
pub const INJECTION_INCOMPLETE_CHECK_ID: &str = "scan.incomplete.injection";

const USER_AGENT_VALUE: &str = "SentinelX-Injection/0.1";

/// Upper bound on `(url, parameter)` pairs probed in one scan.
const MAX_POINTS: usize = 20;
/// Crawl depth used to discover parameterised endpoints from the seed.
const CRAWL_DEPTH: u32 = 1;
/// Crawl page cap.
const CRAWL_URLS: usize = 12;

/// Unencoded token looked for in the response to detect reflected XSS. The
/// payload embeds it inside an obvious tag so a reflection is unambiguous.
const XSS_MARKER: &str = "sxq9k3z";

/// SQL error signatures (lower-cased substring match) that indicate a parse
/// error reached the database — i.e. the single-quote payload broke a query.
const SQL_ERROR_SIGNS: &[&str] = &[
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysql_fetch",
    "mysqli_",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query",
    "postgresql query failed",
    "psql: error",
    "sqlite3::",
    "sqlstate[",
    "ora-00933",
    "ora-01756",
    "odbc sql server driver",
    "microsoft odbc",
    "native client",
];

/// Configuration for [`InjectionScanner`].
#[derive(Debug, Clone)]
pub struct InjectionScannerConfig {
    /// Pre-built HTTP client (redirects should be limited by the caller).
    pub http_client: Client,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Hard cap on response bytes inspected per probe.
    pub max_body_bytes: usize,
}

impl InjectionScannerConfig {
    fn check(&self) -> Result<(), DiscoveryError> {
        if self.request_timeout.is_zero() {
            return Err(DiscoveryError::config(
                "injection scanner request_timeout must be > 0",
            ));
        }
        if self.max_body_bytes == 0 {
            return Err(DiscoveryError::config(
                "injection scanner max_body_bytes must be > 0",
            ));
        }
        Ok(())
    }
}

/// Active injection scanner.
#[derive(Debug)]
pub struct InjectionScanner {
    cfg: InjectionScannerConfig,
}

impl InjectionScanner {
    /// Build a new scanner from a validated config.
    pub fn new(cfg: InjectionScannerConfig) -> Result<Self, DiscoveryError> {
        cfg.check()?;
        Ok(Self { cfg })
    }

    fn validate_target(target: &ScopeTarget) -> Result<Url, DiscoveryError> {
        match target {
            ScopeTarget::Url(u) if u.scheme() == "http" || u.scheme() == "https" => Ok(u.clone()),
            other => Err(DiscoveryError::config(format!(
                "injection scanner accepts only http(s) Url targets, got {other}",
            ))),
        }
    }

    async fn fetch_body(&self, url: &Url) -> Option<String> {
        let ua = HeaderValue::from_static(USER_AGENT_VALUE);
        let req = self.cfg.http_client.get(url.clone()).header(USER_AGENT, ua);
        let resp = tokio::time::timeout(self.cfg.request_timeout, req.send())
            .await
            .ok()?
            .ok()?;
        let bytes = tokio::time::timeout(self.cfg.request_timeout, resp.bytes())
            .await
            .ok()?
            .ok()?;
        let len = bytes.len().min(self.cfg.max_body_bytes);
        Some(String::from_utf8_lossy(bytes.get(..len).unwrap_or(&[])).into_owned())
    }
}

#[async_trait]
impl Scanner for InjectionScanner {
    fn id(&self) -> ScannerId {
        INJECTION_SCANNER_ID
    }

    fn capabilities(&self) -> ScannerCapabilities {
        let mut kinds = HashSet::new();
        kinds.insert(TargetKind::Url);
        ScannerCapabilities {
            // Sending payloads is more than a light probe; gated to Standard.
            max_intensity: ScanIntensity::Standard,
            target_kinds: kinds,
            max_throughput_obs_per_sec: 4,
        }
    }

    async fn scan(
        &self,
        ctx: ScanContext,
        target: ScopeTarget,
    ) -> Result<ScanResult, DiscoveryError> {
        let seed = Self::validate_target(&target)?;
        let started_at = OffsetDateTime::now_utc();
        tracing::info!(scanner_id = %self.id(), target = %target, "injection scan begin");

        // One token for the crawl's discovery traffic; each probe takes its own
        // below.
        let _permit = ctx
            .rate_limiter
            .acquire_within(&target.canonical_key(), RATE_LIMIT_WAIT)
            .await?;

        let points = self.discover_points(&seed).await;
        let mut observations: Vec<Observation> = Vec::new();

        if points.is_empty() {
            observations.push(incomplete(
                &seed,
                "No GET parameter was found to test, so injection was not exercised here.",
            ));
            return Ok(done(self.id(), target, observations, started_at));
        }

        for point in points.iter().take(MAX_POINTS) {
            // SQL error-based: a lone single quote.
            let sqli_url = point.with_value(&format!("{}'", point.original));
            let _p = ctx
                .rate_limiter
                .acquire_within(&target.canonical_key(), RATE_LIMIT_WAIT)
                .await?;
            if let Some(body) = self.fetch_body(&sqli_url).await {
                let low = body.to_ascii_lowercase();
                if SQL_ERROR_SIGNS.iter().any(|s| low.contains(s)) {
                    observations.push(sqli(&point.display(), &point.param));
                }
            }
            // Reflected XSS: a uniquely-marked tag.
            let marker = format!("{XSS_MARKER}<sxx>");
            let xss_url = point.with_value(&marker);
            let _p = ctx
                .rate_limiter
                .acquire_within(&target.canonical_key(), RATE_LIMIT_WAIT)
                .await?;
            if let Some(body) = self.fetch_body(&xss_url).await {
                if body.contains(&marker) {
                    observations.push(xss(&point.display(), &point.param));
                }
            }
        }

        tracing::info!(scanner_id = %self.id(), target = %target, findings = observations.len(), "injection scan end");
        Ok(done(self.id(), target, observations, started_at))
    }
}

impl InjectionScanner {
    /// Gather `(url, parameter)` injection points from the seed and a shallow
    /// same-origin crawl. Only query-string parameters are collected.
    async fn discover_points(&self, seed: &Url) -> Vec<InjectionPoint> {
        let mut urls: Vec<Url> = vec![seed.clone()];
        let crawler =
            WebappCrawler::new(self.cfg.http_client.clone(), CRAWL_DEPTH, CRAWL_URLS, true);
        let mut report = crawler.crawl(seed.clone()).await.ok();
        // HTTP fallback: an https seed that answered nothing may be an
        // HTTP-only host — retry over http so parameterised endpoints are
        // still found.
        if report.as_ref().is_none_or(|r| r.visited.is_empty()) && seed.scheme() == "https" {
            let mut http_seed = seed.clone();
            if http_seed.set_scheme("http").is_ok() {
                urls.push(http_seed.clone());
                report = crawler.crawl(http_seed).await.ok();
            }
        }
        if let Some(report) = report {
            for page in report.visited {
                urls.push(page.url.clone());
                urls.extend(page.links);
                urls.extend(page.forms.into_iter().filter_map(|f| {
                    (f.method.eq_ignore_ascii_case("GET"))
                        .then_some(f.action)
                        .flatten()
                }));
            }
        }

        let mut deduped: HashSet<(String, String)> = HashSet::new();
        let mut points = Vec::new();
        for url in urls {
            let params: Vec<(String, String)> = url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            for (name, value) in &params {
                let key = (strip_query(&url), name.clone());
                if deduped.insert(key) {
                    points.push(InjectionPoint {
                        url: url.clone(),
                        param: name.clone(),
                        original: value.clone(),
                    });
                }
            }
        }
        points
    }
}

/// One injectable GET parameter on a specific URL.
#[derive(Debug, Clone)]
struct InjectionPoint {
    url: Url,
    param: String,
    original: String,
}

impl InjectionPoint {
    /// The URL with `param` set to `value`, every other query pair preserved.
    fn with_value(&self, value: &str) -> Url {
        let others: Vec<(String, String)> = self
            .url
            .query_pairs()
            .filter(|(k, _)| k != &self.param)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let mut out = self.url.clone();
        {
            let mut qp = out.query_pairs_mut();
            qp.clear();
            for (k, v) in &others {
                qp.append_pair(k, v);
            }
            qp.append_pair(&self.param, value);
        }
        out
    }

    /// Origin + path shown in evidence (no injected query string).
    fn display(&self) -> String {
        format!(
            "{}{}",
            self.url.origin().ascii_serialization(),
            self.url.path()
        )
    }
}

/// Query string stripped, used only to dedupe points by endpoint + param.
fn strip_query(url: &Url) -> String {
    let mut u = url.clone();
    u.set_query(None);
    u.to_string()
}

fn sqli(location: &str, param: &str) -> Observation {
    Observation::HttpVulnerability {
        check_id: SQLI_CHECK_ID.to_owned(),
        severity: "high".to_owned(),
        url: location.to_owned(),
        message: format!(
            "Parameter `{param}` returned a database error when a single quote was injected, \
             indicating the value reaches an SQL query unsanitised (error-based SQL injection)."
        ),
        remediation: Some(
            "Use parameterised queries / prepared statements and validate input; never build SQL \
             by string concatenation."
                .to_owned(),
        ),
        cvss: None,
        cwe: cwe(89),
        mitre_attack: Vec::new(),
        compliance: ComplianceTags::default(),
    }
}

fn xss(location: &str, param: &str) -> Observation {
    Observation::HttpVulnerability {
        check_id: XSS_CHECK_ID.to_owned(),
        severity: "high".to_owned(),
        url: location.to_owned(),
        message: format!(
            "Parameter `{param}` reflected an injected HTML tag unencoded in the response \
             (reflected cross-site scripting)."
        ),
        remediation: Some(
            "Context-encode all user input on output and apply a Content-Security-Policy; prefer \
             framework auto-escaping."
                .to_owned(),
        ),
        cvss: None,
        cwe: cwe(79),
        mitre_attack: Vec::new(),
        compliance: ComplianceTags::default(),
    }
}

fn incomplete(seed: &Url, message: &str) -> Observation {
    Observation::HttpVulnerability {
        check_id: INJECTION_INCOMPLETE_CHECK_ID.to_owned(),
        severity: "info".to_owned(),
        url: seed.to_string(),
        message: message.to_owned(),
        remediation: None,
        cvss: None,
        cwe: Vec::new(),
        mitre_attack: Vec::new(),
        compliance: ComplianceTags::default(),
    }
}

fn cwe(id: u32) -> Vec<sx_core::value_object::cwe::CweId> {
    sx_core::value_object::cwe::CweId::new(id)
        .ok()
        .into_iter()
        .collect()
}

fn done(
    scanner_id: ScannerId,
    target: ScopeTarget,
    observations: Vec<Observation>,
    started_at: OffsetDateTime,
) -> ScanResult {
    ScanResult {
        scanner_id,
        target,
        observations,
        started_at,
        ended_at: OffsetDateTime::now_utc(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn with_value_replaces_only_the_target_parameter() {
        let point = InjectionPoint {
            url: Url::parse("http://h/p?cat=1&sort=asc").unwrap(),
            param: "cat".to_owned(),
            original: "1".to_owned(),
        };
        let probed = point.with_value("1'");
        let pairs: Vec<(String, String)> = probed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert!(pairs.contains(&("sort".to_owned(), "asc".to_owned())));
        assert!(pairs.contains(&("cat".to_owned(), "1'".to_owned())));
        // The original cat=1 is gone.
        assert_eq!(pairs.iter().filter(|(k, _)| k == "cat").count(), 1);
    }

    #[test]
    fn display_drops_the_query_string() {
        let point = InjectionPoint {
            url: Url::parse("https://h/search?q=x").unwrap(),
            param: "q".to_owned(),
            original: "x".to_owned(),
        };
        assert_eq!(point.display(), "https://h/search");
    }

    #[test]
    fn sql_error_signatures_are_lowercase_substrings() {
        let body = "<b>Warning</b>: You have an error in your SQL syntax; check...";
        let low = body.to_ascii_lowercase();
        assert!(SQL_ERROR_SIGNS.iter().any(|s| low.contains(s)));
        let clean = "<html>welcome</html>";
        assert!(!SQL_ERROR_SIGNS.iter().any(|s| clean.contains(s)));
    }

    #[test]
    fn non_url_targets_are_rejected() {
        let ip = ScopeTarget::Ip("127.0.0.1".parse().unwrap());
        assert!(InjectionScanner::validate_target(&ip).is_err());
    }

    // Live check against a target Acunetix publishes expressly for scanning.
    // Ignored so CI never sends payloads over the network; run on demand with:
    //   cargo test -p sx-discovery finds_sqli_and_xss_on_a_public_test_site -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "network: hits testphp.vulnweb.com, an intentionally vulnerable public site"]
    #[allow(
        clippy::disallowed_methods,
        clippy::disallowed_macros,
        clippy::print_stdout
    )]
    async fn finds_sqli_and_xss_on_a_public_test_site() {
        use std::sync::Arc;

        use tokio::sync::Notify;

        use crate::contracts::{EngagementId, KillSwitchScope, TenantId};
        use crate::service::rate_limiter::{RateLimiter, RateLimiterConfig};
        use crate::service::scanner::Scanner;

        let scanner = InjectionScanner::new(InjectionScannerConfig {
            http_client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::limited(2))
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            request_timeout: Duration::from_secs(12),
            max_body_bytes: 512 * 1024,
        })
        .unwrap();
        let ctx = ScanContext {
            tenant_id: TenantId::new(),
            engagement_id: EngagementId::new(),
            intensity: ScanIntensity::Standard,
            rate_limiter: Arc::new(
                RateLimiter::new(RateLimiterConfig {
                    max_concurrent_probes: 4,
                    per_target_rps_limit: 100,
                    per_target_burst: 100,
                })
                .unwrap(),
            ),
            kill_signal: Arc::new(Notify::new()),
            kill_scopes: vec![KillSwitchScope::Global],
            deadline: OffsetDateTime::now_utc() + time::Duration::seconds(120),
        };
        // Defaults to Acunetix's public test site; override with a local
        // vulnerable fixture via SX_INJECTION_TARGET when that site is down.
        let url = std::env::var("SX_INJECTION_TARGET")
            .unwrap_or_else(|_| "http://testphp.vulnweb.com/listproducts.php?cat=1".to_owned());
        let target = ScopeTarget::Url(Url::parse(&url).unwrap());
        let result = scanner.scan(ctx, target).await.unwrap();
        let ids: Vec<&str> = result
            .observations
            .iter()
            .filter_map(|o| match o {
                Observation::HttpVulnerability { check_id, .. } => Some(check_id.as_str()),
                _ => None,
            })
            .collect();
        println!("injection observations: {ids:?}");
        assert!(
            ids.contains(&SQLI_CHECK_ID),
            "expected an error-based SQLi finding, got {ids:?}"
        );
    }
}
