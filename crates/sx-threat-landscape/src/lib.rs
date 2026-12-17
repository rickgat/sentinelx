//! # `sx-threat-landscape`
//!
//! Threat landscape review for `SentinelX`: a curated, versioned catalog of
//! the attack cases defenders are facing *now* — with emphasis on campaigns
//! that attackers accelerate with AI (machine-speed reconnaissance and
//! exploitation, AI-written lures, deepfake impersonation, agentic
//! intrusion tooling, AI-assisted bug discovery in code nobody audited) —
//! and an exposure engine that correlates each case with the tenant's own
//! findings.
//!
//! Every [`ThreatCase`] answers three questions an operator asks:
//!
//! 1. **What is happening?** — summary, how AI changes the attack, and
//!    public reference incidents.
//! 2. **How does the attacker do it?** — an ordered [`AttackStage`] chain,
//!    each stage tagged with MITRE ATT&CK / ATLAS technique ids and the
//!    detection signals that betray it.
//! 3. **How do we stop it?** — prioritised [`Defense`]s mapped to the NIST
//!    CSF 2.0 function they serve and to the `SentinelX` module (dashboard
//!    route / API) that implements or supports them, with an honest
//!    [`Coverage`] grade (`native` / `partial` / `external`).
//!
//! [`exposure::assess`] then scores how strongly the tenant's open
//! findings (CVE ids, ATT&CK techniques, CWEs, keyword evidence, CISA KEV
//! flag) line up with each case. A case with no matching evidence is
//! reported as `not_observed`, which is explicitly **not** a statement of
//! safety — only that `SentinelX` holds no evidence either way.
//!
//! The crate is pure (no I/O, no async): the catalog is embedded at
//! compile time and validated by [`catalog::builtin_catalog`].

pub mod catalog;
pub mod error;
pub mod exposure;
pub mod model;
pub mod report;

pub use catalog::builtin_catalog;
pub use error::ThreatLandscapeError;
pub use exposure::{assess, ExposureReport, FindingSignal};
pub use model::{
    AttackStage, Coverage, CsfFunction, Defense, ExposureSignals, Priority, PublicReference,
    ReproMethod, ReproSafety, ReproductionStep, SentinelxMapping, Severity, ThreatCase,
    ThreatCatalog, Trend,
};
pub use report::{build_case_report, CaseReport, Directive};
