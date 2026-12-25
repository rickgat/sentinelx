//! Proof of control over engagement targets.
//!
//! A tenant proves it controls a domain by publishing a TXT record at
//! `_sentinelx-challenge.<domain>`. The value is
//! `HMAC-SHA256(hmac_key, tenant ‖ domain)`, so nothing needs storing and one
//! tenant's record is worthless to another. A record on a parent domain
//! covers its subdomains.
//!
//! Records are looked up live each time an engagement is activated or
//! resumed, and any lookup failure counts as unverified.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt as _;
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use sx_api::view::engagement_view::{DomainVerificationView, TargetVerificationView};
use sx_config::schema::engagement::DomainVerificationConfig;
use sx_core::value_object::ids::TenantId;
use sx_discovery::scanner::{DnsResolverScanner, DnsScannerConfig};
use sx_engagement::model::scope_target::ScopeTarget;
use url::Host;

use super::engagement::scope_to_string;

const RECORD_LABEL: &str = "_sentinelx-challenge";
const VALUE_PREFIX: &str = "sentinelx-verification=";
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
const LOOKUP_CONCURRENCY: usize = 8;
/// Most names consulted per target: the domain and its nearest parents.
const MAX_CANDIDATES: usize = 6;

/// Address blocks that are not publicly routable, so scanning them reaches
/// only networks the operator is already attached to.
const PRIVATE_BLOCKS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "fc00::/7",
    "::1/128",
];

/// TXT lookup seam (stubbed in tests).
#[async_trait]
pub(crate) trait TxtLookup: Send + Sync {
    async fn txt(&self, name: &str) -> Vec<String>;
}

struct DnsTxt(DnsResolverScanner);

#[async_trait]
impl TxtLookup for DnsTxt {
    async fn txt(&self, name: &str) -> Vec<String> {
        self.0.txt_records(name).await
    }
}

/// Answers "does this tenant control everything in scope?".
pub(crate) struct DomainVerifier {
    required: bool,
    key: SecretString,
    allow_public_ip: bool,
    dns: Arc<dyn TxtLookup>,
}

/// How one scope target is proven.
enum Proof {
    NotApplicable,
    PublicIp,
    Domain(String),
}

impl DomainVerifier {
    /// Build a verifier that queries the configured resolvers.
    ///
    /// # Errors
    /// Returns an error when the resolver cannot be constructed.
    pub(crate) fn from_config(cfg: &DomainVerificationConfig) -> anyhow::Result<Self> {
        let dns = DnsResolverScanner::new(DnsScannerConfig {
            resolvers: cfg.resolvers.clone(),
            query_timeout: LOOKUP_TIMEOUT,
        })
        .map_err(|e| anyhow::anyhow!("domain verification resolver: {e}"))?;
        Ok(Self::with_lookup(cfg, Arc::new(DnsTxt(dns))))
    }

    pub(crate) fn with_lookup(cfg: &DomainVerificationConfig, dns: Arc<dyn TxtLookup>) -> Self {
        Self {
            required: cfg.required,
            key: cfg.hmac_key.clone(),
            allow_public_ip: cfg.allow_public_ip_targets,
            dns,
        }
    }

    /// Err with a caller-safe reason when verification is required and some
    /// target is unproven.
    pub(crate) async fn ensure(
        &self,
        tenant: TenantId,
        scope: &[ScopeTarget],
    ) -> Result<(), String> {
        if !self.required {
            return Ok(());
        }
        let report = self.report(tenant, scope).await;
        if report.satisfied {
            return Ok(());
        }
        let unproven: Vec<&str> = report
            .targets
            .iter()
            .filter(|t| !self.passes(&t.status))
            .map(|t| t.target.as_str())
            .collect();
        Err(format!(
            "ownership not verified for: {}. Publish the TXT records listed by \
             GET /v1/engagements/{{id}}/domain-verification, then activate again",
            unproven.join(", ")
        ))
    }

    /// Status of every target, with the record to publish for each domain.
    pub(crate) async fn report(
        &self,
        tenant: TenantId,
        scope: &[ScopeTarget],
    ) -> DomainVerificationView {
        let proofs: Vec<(&ScopeTarget, Proof)> = scope.iter().map(|t| (t, proof_for(t))).collect();
        // Without a key there is no expected value, hence nothing to look up.
        let names: BTreeSet<String> = proofs
            .iter()
            .filter_map(|(_, p)| match p {
                Proof::Domain(d) if self.token(tenant, d).is_some() => Some(candidates(d)),
                _ => None,
            })
            .flatten()
            .collect();
        let proven: HashMap<String, bool> = futures::stream::iter(names)
            .map(|name| async move {
                let expected = self.token(tenant, &name);
                let records = self.dns.txt(&record_name(&name)).await;
                let ok = expected.is_some_and(|e| records.iter().any(|r| r.trim() == e));
                (name, ok)
            })
            .buffer_unordered(LOOKUP_CONCURRENCY)
            .collect()
            .await;

        let targets: Vec<TargetVerificationView> = proofs
            .iter()
            .map(|(target, proof)| {
                let (status, domain) = match proof {
                    Proof::NotApplicable => ("not_applicable", None),
                    Proof::PublicIp => ("unverifiable", None),
                    Proof::Domain(d) => {
                        let ok = candidates(d)
                            .iter()
                            .any(|c| proven.get(c).copied().unwrap_or(false));
                        (if ok { "verified" } else { "unverified" }, Some(d))
                    }
                };
                TargetVerificationView {
                    target: scope_to_string(target),
                    status: status.to_owned(),
                    record_name: domain.map(|d| record_name(d)),
                    record_value: domain.and_then(|d| self.token(tenant, d)),
                }
            })
            .collect();
        DomainVerificationView {
            required: self.required,
            satisfied: !self.required || targets.iter().all(|t| self.passes(&t.status)),
            targets,
        }
    }

    fn passes(&self, status: &str) -> bool {
        match status {
            "verified" | "not_applicable" => true,
            "unverifiable" => self.allow_public_ip,
            _ => false,
        }
    }

    /// Expected TXT value, or `None` when no key is configured.
    fn token(&self, tenant: TenantId, domain: &str) -> Option<String> {
        let key = self.key.expose_secret();
        if key.is_empty() {
            return None;
        }
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes()).ok()?;
        mac.update(tenant.to_string().as_bytes());
        mac.update(b"\0");
        mac.update(domain.as_bytes());
        Some(format!(
            "{VALUE_PREFIX}{}",
            hex::encode(mac.finalize().into_bytes())
        ))
    }
}

fn record_name(domain: &str) -> String {
    format!("{RECORD_LABEL}.{domain}")
}

/// The domain itself plus its parents, stopping before the bare TLD.
fn candidates(domain: &str) -> Vec<String> {
    let mut out = vec![domain.to_owned()];
    let mut rest = domain;
    while let Some((_, parent)) = rest.split_once('.') {
        if !parent.contains('.') || out.len() >= MAX_CANDIDATES {
            break;
        }
        out.push(parent.to_owned());
        rest = parent;
    }
    out
}

fn proof_for(target: &ScopeTarget) -> Proof {
    match target {
        ScopeTarget::Domain(d) => domain_proof(d),
        ScopeTarget::Url(u) => match u.host() {
            Some(Host::Domain(d)) => domain_proof(d),
            Some(Host::Ipv4(ip)) => ip_proof(&ScopeTarget::IpV4(ip)),
            Some(Host::Ipv6(ip)) => ip_proof(&ScopeTarget::IpV6(ip)),
            None => Proof::PublicIp,
        },
        ScopeTarget::Cidr(_) | ScopeTarget::IpV4(_) | ScopeTarget::IpV6(_) => ip_proof(target),
        // Reached with the operator's own cloud / SCM credentials.
        ScopeTarget::Arn(_) | ScopeTarget::RepoUrl(_) => Proof::NotApplicable,
    }
}

fn domain_proof(raw: &str) -> Proof {
    let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let d = d.strip_prefix("*.").unwrap_or(&d);
    match d.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip_proof(&ScopeTarget::IpV4(ip)),
        Ok(IpAddr::V6(ip)) => ip_proof(&ScopeTarget::IpV6(ip)),
        Err(_) => Proof::Domain(d.to_owned()),
    }
}

fn ip_proof(target: &ScopeTarget) -> Proof {
    let private = PRIVATE_BLOCKS.iter().any(|block| {
        block
            .parse()
            .is_ok_and(|net| ScopeTarget::Cidr(net).matches(target))
    });
    if private {
        Proof::NotApplicable
    } else {
        Proof::PublicIp
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// In-memory TXT zone.
    #[derive(Default)]
    pub(crate) struct Zone(pub Mutex<HashMap<String, String>>);

    #[async_trait]
    impl TxtLookup for Zone {
        async fn txt(&self, name: &str) -> Vec<String> {
            self.0
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .into_iter()
                .collect()
        }
    }

    pub(crate) fn verifier(required: bool, zone: &Arc<Zone>) -> DomainVerifier {
        let cfg = DomainVerificationConfig {
            required,
            hmac_key: SecretString::from("k".repeat(32)),
            ..DomainVerificationConfig::default()
        };
        DomainVerifier::with_lookup(&cfg, Arc::clone(zone) as Arc<dyn TxtLookup>)
    }

    fn domain(d: &str) -> ScopeTarget {
        ScopeTarget::Domain(d.to_owned())
    }

    async fn publish(v: &DomainVerifier, zone: &Zone, tenant: TenantId, d: &str) {
        let r = v.report(tenant, &[domain(d)]).await.targets.remove(0);
        zone.0
            .lock()
            .unwrap()
            .insert(r.record_name.unwrap(), r.record_value.unwrap());
    }

    #[tokio::test]
    async fn parent_record_covers_subdomains_for_that_tenant_only() {
        let zone = Arc::new(Zone::default());
        let v = verifier(true, &zone);
        let (owner, other) = (TenantId::new(), TenantId::new());
        let scope = [domain("*.example.com"), domain("api.shop.example.com")];
        assert!(v.ensure(owner, &scope).await.is_err());
        publish(&v, &zone, owner, "example.com").await;
        v.ensure(owner, &scope).await.unwrap();
        assert!(v.ensure(other, &scope).await.is_err());
        let err = v
            .ensure(owner, &[domain("example.com"), domain("victim.com")])
            .await
            .unwrap_err();
        assert!(err.contains("victim.com") && !err.contains("example.com,"));
    }

    #[tokio::test]
    async fn private_addresses_pass_and_public_ones_do_not() {
        let v = verifier(true, &Arc::new(Zone::default()));
        let t = TenantId::new();
        let ok = ["10.1.2.3/32", "192.168.0.0/16"];
        let bad = ["8.8.8.8/32", "0.0.0.0/0", "10.0.0.0/7"];
        for (nets, expect) in [(&ok[..], true), (&bad[..], false)] {
            for net in nets {
                let scope = [ScopeTarget::Cidr(net.parse().unwrap())];
                assert_eq!(v.ensure(t, &scope).await.is_ok(), expect, "{net}");
            }
        }
        let url = ScopeTarget::Url(url::Url::parse("https://8.8.8.8/").unwrap());
        assert!(v.ensure(t, &[url]).await.is_err());
    }

    #[tokio::test]
    async fn not_required_never_blocks() {
        let v = verifier(false, &Arc::new(Zone::default()));
        v.ensure(TenantId::new(), &[domain("example.com")])
            .await
            .unwrap();
    }

    #[test]
    fn candidates_stop_before_the_tld() {
        assert_eq!(candidates("a.b.co"), ["a.b.co", "b.co"]);
        assert_eq!(candidates("intranet"), ["intranet"]);
    }
}
