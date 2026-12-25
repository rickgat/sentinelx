//! Decide, from evidence, whether each expectation holds.
//!
//! Plain code, no model: the same findings always give the same verdict, and
//! a test that did not finish gives "not checked", never "met".

use sx_api::view::operator_view::{
    MissionCheck, MissionExpectation, MissionOutcome, MissionStep, MissionVerdict, StepKind,
    StepStatus, VerdictStatus,
};
use sx_api::view::pentest_view::PentestFindingView;

use super::super::pentest::INCOMPLETE_SCAN_PREFIX;
use super::plan::{describe, join, PROBED_PORTS};

/// Prefix the source-tree scan uses for a tool that did not finish.
const INCOMPLETE_CODE_PREFIX: &str = "code_scan.incomplete.";
/// Findings listed per verdict.
const MAX_EVIDENCE: usize = 8;

const PLAIN_HTTP: &str = "URL.SCHEME.PLAINTEXT_HTTP";
/// Check ids the active injection scanner emits.
const SQLI: &str = "WEBAPP.SQLI.ERROR_BASED";
const XSS: &str = "WEBAPP.XSS.REFLECTED";

/// Certificate faults the TLS scanner reports.
fn is_cert_fault(f: &PentestFindingView) -> bool {
    matches!(
        f.check_id.as_str(),
        "tls-no-https"
            | "tls-cert-expired"
            | "tls-cert-not-yet-valid"
            | "tls-cert-hostname-mismatch"
            | "tls-cert-self-signed"
            | "tls-cert-untrusted"
    )
}

/// A step with what it found.
#[derive(Debug, Clone)]
pub(super) struct StepResult {
    pub(super) step: MissionStep,
    pub(super) findings: Vec<PentestFindingView>,
}

impl StepResult {
    /// Why this step's silence proves nothing, if so.
    fn gap(&self) -> Option<String> {
        if self.step.status != StepStatus::Completed {
            let why = self.step.reason.as_deref().unwrap_or("it did not run");
            return Some(format!("{}: {why}", self.step.target));
        }
        self.findings
            .iter()
            .find(|f| is_incomplete(f))
            .map(|f| format!("{}: {}", self.step.target, f.title))
    }
}

/// A marker for a check that did not finish, not a weakness.
pub(super) fn is_incomplete(f: &PentestFindingView) -> bool {
    f.check_id.starts_with(INCOMPLETE_SCAN_PREFIX) || f.check_id.starts_with(INCOMPLETE_CODE_PREFIX)
}

/// Judge every expectation in place and return the overall result.
pub(super) fn judge(
    expectations: &mut [MissionExpectation],
    results: &[StepResult],
    test_ms: u64,
) -> MissionOutcome {
    for e in expectations.iter_mut() {
        e.verdict = Some(verdict(e, results, test_ms));
    }
    let any = |s| {
        expectations
            .iter()
            .any(|e| e.verdict.as_ref().is_some_and(|v| v.status == s))
    };
    if any(VerdictStatus::NotMet) {
        MissionOutcome::NotMet
    } else if any(VerdictStatus::NotChecked) || expectations.is_empty() {
        MissionOutcome::Incomplete
    } else {
        MissionOutcome::Met
    }
}

/// All conditions must hold; one failure decides, one gap leaves it open.
fn verdict(e: &MissionExpectation, results: &[StepResult], test_ms: u64) -> MissionVerdict {
    if e.checks.is_empty() {
        return not_checked("There is no test for this in the engine.");
    }
    let mut parts: Vec<MissionVerdict> = e
        .checks
        .iter()
        .map(|c| {
            let mut v = check(c, results, test_ms);
            if e.checks.len() > 1 {
                v.reason = format!("{}: {}", describe(c), v.reason);
            }
            v
        })
        .collect();
    if e.partly_untestable {
        parts.push(not_checked(
            "Part of this expectation has no test in the engine.",
        ));
    }
    let status = [VerdictStatus::NotMet, VerdictStatus::NotChecked]
        .into_iter()
        .find(|s| parts.iter().any(|p| p.status == *s))
        .unwrap_or(VerdictStatus::Met);
    let deciding: Vec<MissionVerdict> = parts.into_iter().filter(|p| p.status == status).collect();
    MissionVerdict {
        status,
        reason: deciding
            .iter()
            .map(|p| p.reason.as_str())
            .collect::<Vec<_>>()
            .join(" "),
        evidence: deciding.into_iter().flat_map(|p| p.evidence).collect(),
    }
}

fn not_checked(reason: &str) -> MissionVerdict {
    MissionVerdict {
        status: VerdictStatus::NotChecked,
        reason: reason.to_owned(),
        evidence: Vec::new(),
    }
}

fn met(reason: String) -> MissionVerdict {
    MissionVerdict {
        status: VerdictStatus::Met,
        reason,
        evidence: Vec::new(),
    }
}

fn check(check: &MissionCheck, results: &[StepResult], test_ms: u64) -> MissionVerdict {
    match check {
        MissionCheck::NoFindingsFrom { level } => {
            let floor = rank(level);
            look(results, None, "target", |f| rank(&f.severity) >= floor)
        }
        MissionCheck::SecurityHeaders { headers } => web(results, |f| {
            f.check_id == PLAIN_HTTP && headers.iter().any(|h| h == "hsts")
                || headers.iter().any(|h| f.check_id == header_check(h))
        }),
        MissionCheck::SecureCookies => web(results, |f| {
            f.check_id.starts_with("WEBAPP.INSECURE_COOKIE.")
        }),
        MissionCheck::HttpsWorks => look(results, None, "endpoint", |f| {
            f.check_id == PLAIN_HTTP || f.check_id == "tls-no-https"
        }),
        MissionCheck::CertificateValid => look(results, None, "HTTPS endpoint", is_cert_fault),
        MissionCheck::NoVersionDisclosure => web(results, |f| {
            matches!(
                f.check_id.as_str(),
                "WEBAPP.SERVER.BANNER" | "HDR.SERVER.FINGERPRINT" | "HDR.XPOWEREDBY.DISCLOSURE"
            )
        }),
        MissionCheck::NoDirectoryListing => {
            web(results, |f| f.check_id == "WEBAPP.DIRECTORY_LISTING")
        }
        MissionCheck::OnlyPortsOpen { ports } => only_ports(results, ports),
        MissionCheck::NoSecretsInCode => look(results, Some(StepKind::Code), "source tree", |f| {
            f.title.starts_with("Hard-coded secret:")
        }),
        MissionCheck::NoVulnerableDependencies => {
            look(results, Some(StepKind::Code), "source tree", |f| {
                f.cve.is_some() || f.check_id.starts_with("GHSA-")
            })
        }
        MissionCheck::NoSqlInjection => look(
            results,
            Some(StepKind::Injection),
            "endpoint tested for injection",
            |f| f.check_id == SQLI,
        ),
        MissionCheck::NoCrossSiteScripting => look(
            results,
            Some(StepKind::Injection),
            "endpoint tested for injection",
            |f| f.check_id == XSS,
        ),
        MissionCheck::ApiSecurity => look(
            results,
            Some(StepKind::Api),
            "API replayed from a collection",
            |f| f.check_id.starts_with("api_dast."),
        ),
        MissionCheck::FinishWithin { minutes } => {
            let took = format!("Testing took {}.", duration(test_ms));
            if results.iter().any(|r| r.step.status == StepStatus::Stopped) {
                not_checked("The tests did not all finish.")
            } else if test_ms <= u64::from(*minutes) * 60_000 {
                met(took)
            } else {
                MissionVerdict {
                    status: VerdictStatus::NotMet,
                    reason: took,
                    evidence: Vec::new(),
                }
            }
        }
    }
}

fn web(results: &[StepResult], bad: impl Fn(&PentestFindingView) -> bool) -> MissionVerdict {
    look(results, Some(StepKind::Web), "website", bad)
}

/// Search the findings of the steps that apply. A hit decides even when
/// another step has a gap; a clean result needs every step complete.
fn look(
    results: &[StepResult],
    kind: Option<StepKind>,
    what: &str,
    bad: impl Fn(&PentestFindingView) -> bool,
) -> MissionVerdict {
    let steps: Vec<&StepResult> = results
        .iter()
        .filter(|r| kind.is_none_or(|k| r.step.kind == k))
        .collect();
    if steps.is_empty() {
        return not_checked(&format!("The mission has no {what} to check this on."));
    }
    let hits: Vec<&PentestFindingView> = steps
        .iter()
        .flat_map(|r| &r.findings)
        .filter(|f| !is_incomplete(f) && bad(f))
        .collect();
    if !hits.is_empty() {
        return MissionVerdict {
            status: VerdictStatus::NotMet,
            reason: format!("{} against this.", count(hits.len(), "finding")),
            evidence: hits.into_iter().take(MAX_EVIDENCE).map(line).collect(),
        };
    }
    if let Some(gap) = steps.iter().find_map(|r| r.gap()) {
        return not_checked(&format!("A test did not finish. {gap}."));
    }
    met(format!(
        "{} checked, nothing against this.",
        count(steps.len(), what)
    ))
}

fn only_ports(results: &[StepResult], allowed: &[u16]) -> MissionVerdict {
    let hosts: Vec<&StepResult> = results
        .iter()
        .filter(|r| r.step.kind == StepKind::Host)
        .collect();
    if hosts.is_empty() {
        return not_checked(
            "Ports are probed on IP addresses only, and this mission has none. Add the server's \
             address to the scope and name it in the goal.",
        );
    }
    let is_port = |f: &&PentestFindingView| {
        f.port.is_some() && (f.check_id == "net.open_port" || f.check_id.starts_with("net.risky"))
    };
    let extra: Vec<String> = hosts
        .iter()
        .flat_map(|r| &r.findings)
        .filter(is_port)
        .filter(|f| f.port.is_some_and(|p| !allowed.contains(&p)))
        .map(line)
        .collect();
    if !extra.is_empty() {
        return MissionVerdict {
            status: VerdictStatus::NotMet,
            reason: format!("Also open: {}.", count(extra.len(), "other port")),
            evidence: extra,
        };
    }
    if let Some(gap) = hosts.iter().find_map(|r| r.gap()) {
        return not_checked(&format!("A test did not finish. {gap}."));
    }
    // Every port closed looks the same as a host that is switched off.
    if let Some(silent) = hosts
        .iter()
        .find(|r| !r.findings.iter().any(|f| is_port(&f)))
    {
        return not_checked(&format!(
            "{} answered on none of the probed ports, so it may be down.",
            silent.step.target
        ));
    }
    met(format!(
        "Only allowed ports are open among those probed ({}).",
        join(&PROBED_PORTS)
    ))
}

fn count(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

/// High and critical findings that no failed expectation covers. A mission
/// can meet everything the user asked about and still have found these.
pub(super) fn outside(expectations: &[MissionExpectation], results: &[StepResult]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in results.iter().flat_map(|r| &r.findings) {
        let text = line(f);
        let covered = expectations
            .iter()
            .filter_map(|e| e.verdict.as_ref())
            .any(|v| v.evidence.contains(&text));
        if rank(&f.severity) >= rank("high") && !covered && !out.contains(&text) {
            out.push(text);
        }
    }
    out
}

fn header_check(short: &str) -> &'static str {
    match short {
        "hsts" => "HDR.STRICT_TRANSPORT_SECURITY.MISSING",
        "csp" => "HDR.CONTENT_SECURITY_POLICY.MISSING",
        "x_frame_options" => "HDR.X_FRAME_OPTIONS.MISSING",
        "x_content_type_options" => "HDR.X_CONTENT_TYPE_OPTIONS.MISSING",
        "referrer_policy" => "HDR.REFERRER_POLICY.MISSING",
        _ => "HDR.PERMISSIONS_POLICY.MISSING",
    }
}

pub(super) fn rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// One finding on one line.
pub(super) fn line(f: &PentestFindingView) -> String {
    let place = f.path.as_deref().filter(|p| !p.starts_with("http"));
    let place = place.map_or_else(|| f.asset.clone(), |p| format!("{} {p}", f.asset));
    format!("[{}] {} ({place})", f.severity.to_lowercase(), name(f))
}

/// Readable name for the engine's terse check ids.
fn name(f: &PentestFindingView) -> &str {
    match f.check_id.as_str() {
        PLAIN_HTTP => "Site is addressed over plain HTTP",
        "tls-no-https" => "HTTPS does not work or the site cannot be reached",
        "tls-cert-expired" => "TLS certificate has expired",
        "tls-cert-not-yet-valid" => "TLS certificate is not valid yet",
        "tls-cert-hostname-mismatch" => "TLS certificate does not cover this host",
        "tls-cert-self-signed" => "TLS certificate is self-signed",
        "tls-cert-untrusted" => "TLS certificate is not trusted by a public authority",
        "tls-cert-expiring-soon" => "TLS certificate expires soon",
        "tls-hsts-missing" | "HDR.STRICT_TRANSPORT_SECURITY.MISSING" => {
            "Strict-Transport-Security header is missing"
        }
        "tls-plaintext-fallback" => "Server offers a downgrade to plain HTTP",
        "HDR.CONTENT_SECURITY_POLICY.MISSING" => "Content-Security-Policy header is missing",
        "HDR.X_FRAME_OPTIONS.MISSING" => "X-Frame-Options header is missing",
        "HDR.X_CONTENT_TYPE_OPTIONS.MISSING" => "X-Content-Type-Options header is missing",
        "HDR.REFERRER_POLICY.MISSING" => "Referrer-Policy header is missing",
        "HDR.PERMISSIONS_POLICY.MISSING" => "Permissions-Policy header is missing",
        "WEBAPP.SERVER.BANNER" | "HDR.SERVER.FINGERPRINT" => "Server software is revealed",
        "HDR.XPOWEREDBY.DISCLOSURE" => "X-Powered-By reveals the technology",
        "WEBAPP.INSECURE_COOKIE.NO_SECURE" => "Cookie without Secure",
        "WEBAPP.INSECURE_COOKIE.NO_HTTPONLY" => "Cookie without HttpOnly",
        "WEBAPP.DIRECTORY_LISTING" => "Directory listing is on",
        SQLI => "Parameter is vulnerable to SQL injection",
        XSS => "Parameter reflects input unencoded (reflected XSS)",
        "api_dast.auth-bypass" => "API endpoint accessible without authentication",
        "api_dast.idor" => "Insecure direct object reference (IDOR)",
        "api_dast.insecure-cors" => "Insecure CORS policy (wildcard origin with credentials)",
        "api_dast.verbose-error" => "Verbose error / stack-trace disclosure",
        "api_dast.rate-limit-missing" => "API rate limiting not enforced",
        _ => f.title.as_str(),
    }
}

pub(super) fn duration(ms: u64) -> String {
    let d = std::time::Duration::from_millis(ms);
    match d.as_secs() {
        0 => format!("{ms} ms"),
        1..=59 => format!("{:.1} s", d.as_secs_f64()),
        s => format!("{} min {} s", s.div_euclid(60), s % 60),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(super) mod tests {
    use super::*;

    pub(in super::super) fn finding(check_id: &str, severity: &str) -> PentestFindingView {
        PentestFindingView {
            fingerprint: check_id.to_owned(),
            asset: "https://a.example.com/".to_owned(),
            check_id: check_id.to_owned(),
            title: check_id.to_owned(),
            severity: severity.to_owned(),
            port: None,
            path: None,
            sources: Vec::new(),
            evidence: Vec::new(),
            cve: None,
            mitre: Vec::new(),
            cvss: None,
            cwe: Vec::new(),
            validated: false,
        }
    }

    fn port(p: u16) -> PentestFindingView {
        PentestFindingView {
            port: Some(p),
            ..finding("net.open_port", "Info")
        }
    }

    fn step(kind: StepKind, findings: Vec<PentestFindingView>) -> StepResult {
        StepResult {
            step: MissionStep {
                kind,
                target: "a.example.com".to_owned(),
                status: StepStatus::Completed,
                reason: None,
                finding_count: findings.len(),
                pentest_run_id: None,
                duration_ms: Some(1),
            },
            findings,
        }
    }

    fn status(c: &MissionCheck, results: &[StepResult]) -> VerdictStatus {
        check(c, results, 1).status
    }

    #[test]
    fn certificate_faults_fail_the_cert_check() {
        for bad in [
            "tls-cert-expired",
            "tls-cert-self-signed",
            "tls-cert-hostname-mismatch",
            "tls-cert-untrusted",
            "tls-no-https",
        ] {
            let r = [step(StepKind::Web, vec![finding(bad, "High")])];
            assert_eq!(
                status(&MissionCheck::CertificateValid, &r),
                VerdictStatus::NotMet,
                "{bad}"
            );
        }
        // A sound certificate (only a soon-expiry warning) passes.
        let ok = [step(
            StepKind::Web,
            vec![finding("tls-cert-expiring-soon", "Low")],
        )];
        assert_eq!(
            status(&MissionCheck::CertificateValid, &ok),
            VerdictStatus::Met
        );
    }

    #[test]
    fn injection_checks_need_an_injection_step_and_a_hit_fails() {
        let sqli = MissionCheck::NoSqlInjection;
        let xss = MissionCheck::NoCrossSiteScripting;

        // A finding on the injection step fails the matching check.
        let hit = [step(StepKind::Injection, vec![finding(SQLI, "High")])];
        assert_eq!(status(&sqli, &hit), VerdictStatus::NotMet);
        // A clean, completed injection step passes.
        assert_eq!(status(&xss, &hit), VerdictStatus::Met);

        // With no injection step at all (intensity too low to add one), the
        // check is not checked rather than silently met.
        let web_only = [step(StepKind::Web, vec![])];
        assert_eq!(status(&sqli, &web_only), VerdictStatus::NotChecked);

        // Nothing testable found: the incomplete marker keeps it "not checked".
        let untested = [step(
            StepKind::Injection,
            vec![finding("scan.incomplete.injection", "Info")],
        )];
        assert_eq!(status(&sqli, &untested), VerdictStatus::NotChecked);
    }

    #[test]
    fn api_security_reads_the_api_step_only() {
        let c = MissionCheck::ApiSecurity;
        // An api_dast finding on the Api step fails it.
        let hit = [step(
            StepKind::Api,
            vec![finding("api_dast.auth-bypass", "High")],
        )];
        assert_eq!(status(&c, &hit), VerdictStatus::NotMet);
        // A clean, completed Api step passes.
        let clean = [step(StepKind::Api, vec![])];
        assert_eq!(status(&c, &clean), VerdictStatus::Met);
        // No Api step (no collection supplied) → not checked, never a pass.
        let web = [step(StepKind::Web, vec![])];
        assert_eq!(status(&c, &web), VerdictStatus::NotChecked);
    }

    #[test]
    fn severity_floor_is_inclusive() {
        let r = [step(StepKind::Web, vec![finding("x", "High")])];
        let at = |l: &str| status(&MissionCheck::NoFindingsFrom { level: l.into() }, &r);
        assert_eq!(at("high"), VerdictStatus::NotMet);
        assert_eq!(at("medium"), VerdictStatus::NotMet);
        assert_eq!(at("critical"), VerdictStatus::Met);
    }

    #[test]
    fn an_unfinished_test_is_never_a_pass() {
        let headers = MissionCheck::SecurityHeaders {
            headers: vec!["csp".into()],
        };
        let marker = finding("scan.incomplete.webapp_dast_v1", "Info");
        let unreachable = [step(StepKind::Web, vec![marker.clone()])];
        assert_eq!(status(&headers, &unreachable), VerdictStatus::NotChecked);

        let mut denied = step(StepKind::Web, vec![]);
        denied.step.status = StepStatus::Denied;
        assert_eq!(status(&headers, &[denied]), VerdictStatus::NotChecked);

        // A real hit elsewhere still decides.
        let missing = finding("HDR.CONTENT_SECURITY_POLICY.MISSING", "Medium");
        let mixed = [
            step(StepKind::Web, vec![marker]),
            step(StepKind::Web, vec![missing]),
        ];
        assert_eq!(status(&headers, &mixed), VerdictStatus::NotMet);
        // Nothing of the right kind was tested at all.
        let host = [step(StepKind::Host, vec![])];
        assert_eq!(status(&headers, &host), VerdictStatus::NotChecked);
    }

    #[test]
    fn ports_outside_the_list_fail_and_a_silent_host_is_open() {
        let c = MissionCheck::OnlyPortsOpen { ports: vec![443] };
        let host = |f| [step(StepKind::Host, f)];
        assert_eq!(status(&c, &host(vec![port(443)])), VerdictStatus::Met);
        assert_eq!(
            status(&c, &host(vec![port(443), port(22)])),
            VerdictStatus::NotMet
        );
        assert_eq!(status(&c, &host(vec![])), VerdictStatus::NotChecked);
    }

    #[test]
    fn serious_findings_nobody_asked_about_are_named() {
        let r = [step(
            StepKind::Web,
            vec![finding("big", "Critical"), finding("small", "Low")],
        )];
        let mut e = vec![MissionExpectation {
            text: "t".into(),
            suggested: false,
            checks: vec![MissionCheck::SecureCookies],
            interpretation: String::new(),
            partly_untestable: false,
            verdict: None,
        }];
        assert_eq!(judge(&mut e, &r, 1), MissionOutcome::Met);
        let extra = outside(&e, &r);
        assert_eq!(extra.len(), 1);
        assert!(extra[0].contains("big"));
        // Once an expectation covers it, it is not repeated.
        e[0].checks = vec![MissionCheck::NoFindingsFrom {
            level: "high".into(),
        }];
        judge(&mut e, &r, 1);
        assert!(outside(&e, &r).is_empty());
    }

    #[test]
    fn overall_result_needs_every_expectation() {
        let expect = |checks, partly_untestable| MissionExpectation {
            text: "t".into(),
            suggested: false,
            checks,
            interpretation: String::new(),
            partly_untestable,
            verdict: None,
        };
        let r = [step(StepKind::Web, vec![])];
        let cookies = || vec![MissionCheck::SecureCookies];
        let mut all = vec![expect(cookies(), false)];
        assert_eq!(judge(&mut all, &r, 1), MissionOutcome::Met);
        all.push(expect(cookies(), true));
        assert_eq!(judge(&mut all, &r, 1), MissionOutcome::Incomplete);
        all.push(expect(vec![], false));
        assert_eq!(judge(&mut all, &r, 1), MissionOutcome::Incomplete);
        all.push(expect(
            vec![MissionCheck::FinishWithin { minutes: 1 }],
            false,
        ));
        assert_eq!(judge(&mut all, &r, 60_001), MissionOutcome::NotMet);
    }
}
