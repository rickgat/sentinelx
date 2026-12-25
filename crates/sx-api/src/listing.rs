//! Filtering shared by the list endpoints and the report adapters.
//!
//! The repositories page through a tenant's rows in a stable order; the
//! filters below apply on top of that, so both storage backends honour them
//! identically.

use std::collections::HashSet;

use crate::port::{AssetRepositoryPort, EngagementPortError, FindingRepositoryPort};
use crate::view::asset_view::AssetView;
use crate::view::finding_view::FindingView;

/// Rows fetched from a repository per round trip.
const PAGE: u32 = 500;

/// Severities a finding can carry on the wire.
const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "info"];

/// Statuses a finding can carry on the wire.
const STATUSES: &[&str] = &[
    "open",
    "triaged",
    "in_progress",
    "accepted",
    "false_positive",
    "closed",
];

/// Conditions a finding must meet. Empty means "any".
#[derive(Debug, Clone, Default)]
pub struct FindingFilter {
    severity: Vec<String>,
    status: Vec<String>,
    engagement_id: Option<String>,
}

impl FindingFilter {
    /// Parse the query-string form; `severity` and `status` accept a
    /// comma-separated list.
    ///
    /// # Errors
    ///
    /// Returns [`EngagementPortError::Invalid`] naming an unknown value.
    pub fn parse(
        severity: Option<&str>,
        status: Option<&str>,
        engagement_id: Option<&str>,
    ) -> Result<Self, EngagementPortError> {
        Ok(Self {
            severity: list("severity", severity, SEVERITIES)?,
            status: list("status", status, STATUSES)?,
            engagement_id: engagement_id.filter(|e| !e.is_empty()).map(str::to_owned),
        })
    }

    /// Every finding of one engagement.
    #[must_use]
    pub fn engagement(id: impl Into<String>) -> Self {
        Self {
            engagement_id: Some(id.into()),
            ..Self::default()
        }
    }

    const fn is_empty(&self) -> bool {
        self.severity.is_empty() && self.status.is_empty() && self.engagement_id.is_none()
    }
}

/// Conditions an asset must meet. `None` means "any".
#[derive(Debug, Clone, Default)]
pub struct AssetFilter {
    /// Asset kind, e.g. `host`.
    pub kind: Option<String>,
    /// Discovery source, e.g. `scan`.
    pub source: Option<String>,
    /// Owning engagement.
    pub engagement_id: Option<String>,
}

fn list(name: &str, raw: Option<&str>, known: &[&str]) -> Result<Vec<String>, EngagementPortError> {
    raw.unwrap_or_default()
        .split(',')
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .map(|v| {
            if known.contains(&v.as_str()) {
                Ok(v)
            } else {
                Err(EngagementPortError::Invalid(format!(
                    "unknown {name} '{v}'; expected one of {}",
                    known.join(", ")
                )))
            }
        })
        .collect()
}

fn matches(want: Option<&String>, have: &str) -> bool {
    want.is_none_or(|w| w.eq_ignore_ascii_case(have))
}

/// Assets of `tenant_id` meeting `filter`.
///
/// # Errors
///
/// Propagates the repository's error.
pub async fn find_assets(
    assets: &dyn AssetRepositoryPort,
    tenant_id: &str,
    filter: &AssetFilter,
    offset: u64,
    limit: u32,
) -> Result<Vec<AssetView>, EngagementPortError> {
    if filter.kind.is_none() && filter.source.is_none() && filter.engagement_id.is_none() {
        return assets.list(tenant_id, offset, limit).await;
    }
    let mut out = Vec::new();
    let (mut at, mut skip) = (0_u64, offset);
    loop {
        let page = assets.list(tenant_id, at, PAGE).await?;
        let read = page.len();
        for a in page {
            if !(matches(filter.kind.as_ref(), &a.kind)
                && matches(filter.source.as_ref(), &a.source)
                && matches(filter.engagement_id.as_ref(), &a.engagement_id))
            {
                continue;
            }
            if skip > 0 {
                skip -= 1;
            } else {
                out.push(a);
                if out.len() >= limit as usize {
                    return Ok(out);
                }
            }
        }
        if read < PAGE as usize {
            return Ok(out);
        }
        at += u64::from(PAGE);
    }
}

/// Findings of `tenant_id` meeting `filter`. A finding belongs to the
/// engagement recorded in its metadata, else to its asset's engagement.
///
/// # Errors
///
/// Propagates the repositories' errors.
pub async fn find_findings(
    findings: &dyn FindingRepositoryPort,
    assets: &dyn AssetRepositoryPort,
    tenant_id: &str,
    filter: &FindingFilter,
    offset: u64,
    limit: u32,
) -> Result<Vec<FindingView>, EngagementPortError> {
    if filter.is_empty() {
        return findings.list(tenant_id, offset, limit).await;
    }
    let owned: HashSet<String> = match &filter.engagement_id {
        Some(id) => {
            let of_engagement = AssetFilter {
                engagement_id: Some(id.clone()),
                ..AssetFilter::default()
            };
            find_assets(assets, tenant_id, &of_engagement, 0, u32::MAX)
                .await?
                .into_iter()
                .map(|a| a.id)
                .collect()
        }
        None => HashSet::new(),
    };
    let wanted = |f: &FindingView| {
        let one_of = |set: &[String], v: &str| {
            set.is_empty() || set.iter().any(|s| s.eq_ignore_ascii_case(v))
        };
        let engagement = f
            .metadata
            .as_ref()
            .and_then(|m| m.get("engagement_id")?.as_str());
        one_of(&filter.severity, &f.severity)
            && one_of(&filter.status, &f.status)
            && filter.engagement_id.as_ref().is_none_or(|want| {
                engagement.map_or_else(
                    || owned.contains(&f.asset_id),
                    |have| want.eq_ignore_ascii_case(have),
                )
            })
    };
    let mut out = Vec::new();
    let (mut at, mut skip) = (0_u64, offset);
    loop {
        let page = findings.list(tenant_id, at, PAGE).await?;
        let read = page.len();
        for f in page.into_iter().filter(|f| wanted(f)) {
            if skip > 0 {
                skip -= 1;
            } else {
                out.push(f);
                if out.len() >= limit as usize {
                    return Ok(out);
                }
            }
        }
        if read < PAGE as usize {
            return Ok(out);
        }
        at += u64::from(PAGE);
    }
}
