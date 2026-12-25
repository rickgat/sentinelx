//! The built-in roles and what they grant.
//!
//! One table, used by admin provisioning, OIDC just-in-time provisioning and
//! the bootstrap seeder. They used to carry separate copies whose permission
//! names no endpoint checked, so a new analyst was refused everywhere.

use crate::domain::{Permission, Role, RoleId, TenantId};

/// Names accepted by [`builtin_role`].
pub const BUILTIN_ROLES: [&str; 4] = ["admin", "analyst", "ops", "security_lead"];

/// Read access across the product, plus triage of findings and reporting.
/// Deliberately no approval, scan-launch or administration grants.
const ANALYST: &[&str] = &[
    "asset:read",
    "bas:approve_list",
    "bas:run_list",
    "compliance:read",
    "copilot:use",
    "dashboard:read",
    "engagement:read",
    "finding:read",
    "finding:write",
    "graph:read",
    "hunt:read",
    "intel:read",
    "ir:read",
    "ml:read",
    "pentest:read",
    "remediation:read",
    "report:read",
    "report:write",
    "risk:read",
    "scan:read",
    "soar:read",
    "soc:read",
    "twin:read",
    "ueba:read",
    "vuln:read",
];

const OPS: &[&str] = &[
    "admin:users",
    "asset:read",
    "autonomy:run",
    "cloud:inventory",
    "engagement:read",
    "engagement:write",
    "finding:read",
    "safety:trip",
    "scan:read",
];

/// Four-eyes approver: can authorise engagements and BAS runs, not start them.
const SECURITY_LEAD: &[&str] = &[
    "asset:read",
    "bas:approve",
    "bas:approve_list",
    "engagement:approve",
    "engagement:read",
    "finding:read",
    "report:read",
];

/// Build the built-in role `name` for `tenant`, or `None` when there is no
/// such role.
#[must_use]
pub fn builtin_role(name: &str, tenant: TenantId) -> Option<Role> {
    let grants: &[&str] = match name {
        "admin" => &["*:*"],
        "analyst" => ANALYST,
        "ops" => OPS,
        "security_lead" => SECURITY_LEAD,
        _ => return None,
    };
    Some(Role {
        id: RoleId::new(),
        tenant_id: tenant,
        name: name.to_owned(),
        permissions: grants
            .iter()
            .filter_map(|p| Permission::parse(p).ok())
            .collect(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn allows(role: &str, required: &str) -> bool {
        let required = Permission::parse(required).unwrap();
        builtin_role(role, TenantId::new())
            .unwrap()
            .permissions
            .iter()
            .any(|p| p.grants(&required))
    }

    #[test]
    fn every_listed_grant_parses() {
        for (name, grants) in [
            ("analyst", ANALYST),
            ("ops", OPS),
            ("security_lead", SECURITY_LEAD),
        ] {
            let role = builtin_role(name, TenantId::new()).unwrap();
            assert_eq!(role.permissions.len(), grants.len(), "{name}");
        }
        assert!(BUILTIN_ROLES
            .iter()
            .all(|n| builtin_role(n, TenantId::new()).is_some()));
        assert!(builtin_role("Admin", TenantId::new()).is_none());
    }

    /// The names here are the ones the controllers check.
    #[test]
    fn analyst_can_read_and_triage_but_not_authorise() {
        for p in [
            "finding:read",
            "finding:write",
            "engagement:read",
            "assets:read",
            "scans:read",
        ] {
            assert!(allows("analyst", p), "{p}");
        }
        for p in [
            "engagement:approve",
            "bas:approve",
            "scans:run",
            "admin:users",
            "pentest:run",
        ] {
            assert!(!allows("analyst", p), "{p}");
        }
    }

    #[test]
    fn approval_is_separate_from_operation() {
        assert!(allows("security_lead", "engagement:approve"));
        assert!(allows("security_lead", "bas:approve"));
        assert!(!allows("security_lead", "bas:run"));
        assert!(!allows("ops", "engagement:approve"));
        assert!(!allows("ops", "bas:approve"));
    }
}
