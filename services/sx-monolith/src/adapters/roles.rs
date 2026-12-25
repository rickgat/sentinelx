//! Roles adapter — [`sx_api::port::RolesPort`] over the live role tables.
//!
//! Two stores, chosen by the composition root:
//!
//! - [`InMemoryRolesAdapter`] for developer mode;
//! - [`PgRolesAdapter`] over `roles` / `role_permissions` / `user_roles`.
//!
//! Both change the user's *effective* roles on `assign`: the next login or
//! token refresh carries the new permissions. (An access token already issued
//! keeps its old claims until it expires.)
//!
//! Every tenant's catalogue contains the built-in roles, so an operator can
//! move a user back to `analyst` after giving them a custom role. Built-in
//! roles cannot be deleted, and no change may leave a tenant without an
//! active administrator.
//!
//! `create` reports a duplicate `(tenant, name)` as
//! [`Phase3PortError::Invalid`] carrying `"role already exists"`, which the
//! controller maps to HTTP `409 Conflict`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use sqlx::{PgPool, Postgres, Row, Transaction};
use sx_api::port::{Phase3PortError, RolesPort};
use sx_api::view::roles_view::{
    AssignRolesRequestView, AssignRolesResponseView, CreateRoleRequestView, ListRolesResponseView,
    RoleView,
};
use sx_iam::domain::{Permission, Role, RoleId, TenantId, User, UserId};
use sx_iam::port::UserRepository;
use sx_iam::service::builtin_role::{builtin_role, BUILTIN_ROLES};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::adapters::iam::{pg_upsert_role, MonolithUserRepo};

/// Must stay identical to `sx_api::controller::roles::DUPLICATE_ROLE_MARKER`.
const DUPLICATE_ROLE_MARKER: &str = "role already exists";
const LAST_ADMIN: &str = "this change would leave the tenant without an administrator";
const BUILTIN_DELETE: &str = "built-in roles cannot be deleted";

/// Bundle of trait objects ready for [`sx_api::AppState`].
pub(crate) struct RolesBundle {
    /// HTTP-facing port.
    pub roles: Arc<dyn RolesPort>,
}

/// Build the roles bundle: durable when `pg` is given, in-memory otherwise.
pub(crate) fn build(users: Arc<MonolithUserRepo>, pg: Option<(PgPool, u64)>) -> RolesBundle {
    RolesBundle {
        roles: match pg {
            Some((pool, stmt_timeout_ms)) => Arc::new(PgRolesAdapter {
                pool,
                stmt_timeout_ms,
            }),
            None => Arc::new(InMemoryRolesAdapter {
                roles: Mutex::new(HashMap::new()),
                users,
            }),
        },
    }
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339)
        .unwrap_or_else(|_| String::from("1970-01-01T00:00:00Z"))
}

fn invalid(msg: &str) -> Phase3PortError {
    Phase3PortError::Invalid(msg.to_owned())
}

fn parse_tenant(tenant_id: &str) -> Result<TenantId, Phase3PortError> {
    Uuid::parse_str(tenant_id)
        .map(TenantId::from_uuid)
        .map_err(|_| invalid("invalid tenant_id"))
}

fn parse_role_id(role_id: &str) -> Result<RoleId, Phase3PortError> {
    Uuid::parse_str(role_id)
        .map(RoleId::from_uuid)
        .map_err(|_| invalid("invalid role_id"))
}

fn parse_user_id(user_id: &str) -> Result<UserId, Phase3PortError> {
    Uuid::parse_str(user_id)
        .map(UserId::from_uuid)
        .map_err(|_| invalid("invalid user_id"))
}

/// Parse and de-duplicate role ids, keeping the caller's order.
fn parse_role_ids(raw: &[String]) -> Result<Vec<RoleId>, Phase3PortError> {
    let mut out = Vec::with_capacity(raw.len());
    for r in raw {
        let id = parse_role_id(r)?;
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Validate a create request into a role with a fresh id.
fn new_role(tenant: TenantId, req: CreateRoleRequestView) -> Result<Role, Phase3PortError> {
    if BUILTIN_ROLES.contains(&req.name.as_str()) {
        return Err(invalid(DUPLICATE_ROLE_MARKER));
    }
    let mut permissions: Vec<Permission> = Vec::with_capacity(req.permissions.len());
    for token in &req.permissions {
        let p = Permission::parse(token)
            .map_err(|_| Phase3PortError::Invalid(format!("invalid permission token: {token}")))?;
        if !permissions.contains(&p) {
            permissions.push(p);
        }
    }
    if permissions.is_empty() {
        return Err(invalid("at least one permission required"));
    }
    Ok(Role {
        id: RoleId::new(),
        tenant_id: tenant,
        name: req.name,
        permissions,
    })
}

fn is_admin(roles: &[Role]) -> bool {
    roles
        .iter()
        .flat_map(|r| &r.permissions)
        .any(|p| p.resource() == "*" && p.action() == "*")
}

fn assigned(user_id: UserId, roles: &[RoleId]) -> AssignRolesResponseView {
    AssignRolesResponseView {
        user_id: user_id.to_string(),
        role_ids: roles.iter().map(RoleId::to_string).collect(),
        assigned_at: rfc3339(OffsetDateTime::now_utc()),
    }
}

// ---------------------------------------------------------------------------
// In-memory
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct StoredRole {
    role: Role,
    created_at: String,
}

impl StoredRole {
    fn new(role: Role) -> Self {
        Self {
            role,
            created_at: rfc3339(OffsetDateTime::now_utc()),
        }
    }

    fn view(&self) -> RoleView {
        RoleView {
            id: self.role.id.to_string(),
            tenant_id: self.role.tenant_id.to_string(),
            name: self.role.name.clone(),
            permissions: self
                .role
                .permissions
                .iter()
                .map(Permission::to_string)
                .collect(),
            created_at: self.created_at.clone(),
        }
    }
}

#[derive(Debug)]
struct InMemoryRolesAdapter {
    roles: Mutex<HashMap<RoleId, StoredRole>>,
    users: Arc<MonolithUserRepo>,
}

impl InMemoryRolesAdapter {
    /// Lock the catalogue, adding `tenant`'s built-in roles on first use.
    fn catalogue(
        &self,
        tenant: TenantId,
    ) -> Result<MutexGuard<'_, HashMap<RoleId, StoredRole>>, Phase3PortError> {
        let mut guard = self
            .roles
            .lock()
            .map_err(|_| Phase3PortError::Internal("roles lock poisoned".into()))?;
        for name in BUILTIN_ROLES {
            let known = guard
                .values()
                .any(|r| r.role.tenant_id == tenant && r.role.name == name);
            if !known {
                if let Some(role) = builtin_role(name, tenant) {
                    guard.insert(role.id, StoredRole::new(role));
                }
            }
        }
        Ok(guard)
    }

    async fn tenant_users(&self, tenant: TenantId) -> Result<Vec<User>, Phase3PortError> {
        self.users
            .list_for_tenant(tenant, u32::MAX, 0)
            .await
            .map_err(|e| Phase3PortError::Dependency(e.to_string()))
    }

    /// Store `changed` unless that would remove the tenant's last admin.
    async fn save(&self, tenant: TenantId, changed: Vec<User>) -> Result<(), Phase3PortError> {
        let before = self.tenant_users(tenant).await?;
        let admin = |u: &User| u.is_active && is_admin(&u.roles);
        let kept = before
            .iter()
            .map(|u| changed.iter().find(|c| c.id == u.id).unwrap_or(u))
            .any(admin);
        if before.iter().any(admin) && !kept {
            return Err(invalid(LAST_ADMIN));
        }
        for user in &changed {
            self.users
                .update(user)
                .await
                .map_err(|e| Phase3PortError::Dependency(e.to_string()))?;
        }
        Ok(())
    }
}

#[async_trait]
impl RolesPort for InMemoryRolesAdapter {
    async fn list(&self, tenant_id: &str) -> Result<ListRolesResponseView, Phase3PortError> {
        let tenant = parse_tenant(tenant_id)?;
        let mut roles: Vec<RoleView> = self
            .catalogue(tenant)?
            .values()
            .filter(|r| r.role.tenant_id == tenant)
            .map(StoredRole::view)
            .collect();
        roles.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(ListRolesResponseView { roles })
    }

    async fn create(
        &self,
        tenant_id: &str,
        req: CreateRoleRequestView,
    ) -> Result<RoleView, Phase3PortError> {
        let tenant = parse_tenant(tenant_id)?;
        let role = new_role(tenant, req)?;
        let mut guard = self.catalogue(tenant)?;
        if guard
            .values()
            .any(|r| r.role.tenant_id == tenant && r.role.name == role.name)
        {
            return Err(invalid(DUPLICATE_ROLE_MARKER));
        }
        let stored = StoredRole::new(role);
        let view = stored.view();
        guard.insert(stored.role.id, stored);
        Ok(view)
    }

    async fn delete(&self, tenant_id: &str, role_id: &str) -> Result<(), Phase3PortError> {
        let tenant = parse_tenant(tenant_id)?;
        let id = parse_role_id(role_id)?;
        {
            let guard = self.catalogue(tenant)?;
            // Another tenant's role is reported as missing, not forbidden.
            let role = guard
                .get(&id)
                .filter(|r| r.role.tenant_id == tenant)
                .ok_or(Phase3PortError::NotFound)?;
            if BUILTIN_ROLES.contains(&role.role.name.as_str()) {
                return Err(invalid(BUILTIN_DELETE));
            }
        }
        let holders = self
            .tenant_users(tenant)
            .await?
            .into_iter()
            .filter(|u| u.roles.iter().any(|r| r.id == id))
            .map(|mut u| {
                u.roles.retain(|r| r.id != id);
                u
            })
            .collect();
        self.save(tenant, holders).await?;
        self.catalogue(tenant)?.remove(&id);
        Ok(())
    }

    async fn assign(
        &self,
        tenant_id: &str,
        user_id: &str,
        req: AssignRolesRequestView,
    ) -> Result<AssignRolesResponseView, Phase3PortError> {
        let tenant = parse_tenant(tenant_id)?;
        let user_id = parse_user_id(user_id)?;
        let ids = parse_role_ids(&req.role_ids)?;
        let roles = {
            let guard = self.catalogue(tenant)?;
            ids.iter()
                .map(|id| {
                    guard
                        .get(id)
                        .filter(|r| r.role.tenant_id == tenant)
                        .map(|r| r.role.clone())
                        .ok_or_else(|| Phase3PortError::Invalid(format!("unknown role_id: {id}")))
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut user = self
            .users
            .find_by_id_with_tenant(tenant, user_id)
            .await
            .map_err(|e| Phase3PortError::Dependency(e.to_string()))?
            .ok_or(Phase3PortError::NotFound)?;
        user.roles = roles;
        self.save(tenant, vec![user]).await?;
        Ok(assigned(user_id, &ids))
    }
}

// ---------------------------------------------------------------------------
// Postgres
// ---------------------------------------------------------------------------

struct PgRolesAdapter {
    pool: PgPool,
    stmt_timeout_ms: u64,
}

impl std::fmt::Debug for PgRolesAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgRolesAdapter").finish_non_exhaustive()
    }
}

fn dep(e: impl std::fmt::Display) -> Phase3PortError {
    Phase3PortError::Dependency(format!("roles store: {e}"))
}

impl PgRolesAdapter {
    async fn begin(&self, tenant: TenantId) -> Result<Transaction<'_, Postgres>, Phase3PortError> {
        let mut tx = self.pool.begin().await.map_err(dep)?;
        sx_storage::tenant_context::TenantContext::apply(
            &mut tx,
            sx_storage::domain::value_object::TenantId::from_uuid(*tenant.as_uuid()),
            self.stmt_timeout_ms,
        )
        .await
        .map_err(dep)?;
        Ok(tx)
    }

    async fn rows(
        tx: &mut Transaction<'_, Postgres>,
        tenant: TenantId,
    ) -> Result<Vec<RoleView>, Phase3PortError> {
        sqlx::query(
            "SELECT r.id, r.name, r.created_at, \
                    COALESCE(array_agg(p.name ORDER BY p.name) \
                             FILTER (WHERE p.name IS NOT NULL), '{}') AS permissions \
             FROM roles r \
             LEFT JOIN role_permissions rp ON rp.role_id = r.id \
             LEFT JOIN permissions p ON p.id = rp.permission_id \
             WHERE r.tenant_id = $1 GROUP BY r.id ORDER BY r.name",
        )
        .bind(tenant.as_uuid())
        .fetch_all(&mut **tx)
        .await
        .map_err(dep)?
        .iter()
        .map(|row| {
            Ok(RoleView {
                id: row.try_get::<Uuid, _>("id").map_err(dep)?.to_string(),
                tenant_id: tenant.to_string(),
                name: row.try_get("name").map_err(dep)?,
                permissions: row.try_get("permissions").map_err(dep)?,
                created_at: rfc3339(row.try_get("created_at").map_err(dep)?),
            })
        })
        .collect()
    }

    /// The tenant's roles, after adding any built-in role (or built-in grant)
    /// that is missing, e.g. on a tenant created by an older release.
    async fn catalogue(
        tx: &mut Transaction<'_, Postgres>,
        tenant: TenantId,
    ) -> Result<Vec<RoleView>, Phase3PortError> {
        let rows = Self::rows(tx, tenant).await?;
        let mut changed = false;
        for role in BUILTIN_ROLES
            .iter()
            .filter_map(|name| builtin_role(name, tenant))
        {
            let complete = rows.iter().any(|r| {
                r.name == role.name
                    && role
                        .permissions
                        .iter()
                        .all(|p| r.permissions.contains(&p.to_string()))
            });
            if !complete {
                pg_upsert_role(tx, tenant, &role).await.map_err(dep)?;
                changed = true;
            }
        }
        if changed {
            Self::rows(tx, tenant).await
        } else {
            Ok(rows)
        }
    }

    async fn has_admin(
        tx: &mut Transaction<'_, Postgres>,
        tenant: TenantId,
    ) -> Result<bool, Phase3PortError> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users u \
             JOIN user_roles ur ON ur.user_id = u.id AND ur.tenant_id = u.tenant_id \
             JOIN role_permissions rp ON rp.role_id = ur.role_id \
             JOIN permissions p ON p.id = rp.permission_id \
             WHERE u.tenant_id = $1 AND u.is_active AND p.name = '*:*')",
        )
        .bind(tenant.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(dep)
    }
}

#[async_trait]
impl RolesPort for PgRolesAdapter {
    async fn list(&self, tenant_id: &str) -> Result<ListRolesResponseView, Phase3PortError> {
        let tenant = parse_tenant(tenant_id)?;
        let mut tx = self.begin(tenant).await?;
        let roles = Self::catalogue(&mut tx, tenant).await?;
        tx.commit().await.map_err(dep)?;
        Ok(ListRolesResponseView { roles })
    }

    async fn create(
        &self,
        tenant_id: &str,
        req: CreateRoleRequestView,
    ) -> Result<RoleView, Phase3PortError> {
        let tenant = parse_tenant(tenant_id)?;
        let role = new_role(tenant, req)?;
        let mut tx = self.begin(tenant).await?;
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM roles WHERE tenant_id = $1 AND name = $2)",
        )
        .bind(tenant.as_uuid())
        .bind(&role.name)
        .fetch_one(&mut *tx)
        .await
        .map_err(dep)?;
        if taken {
            return Err(invalid(DUPLICATE_ROLE_MARKER));
        }
        pg_upsert_role(&mut tx, tenant, &role).await.map_err(dep)?;
        let view = Self::rows(&mut tx, tenant)
            .await?
            .into_iter()
            .find(|r| r.name == role.name)
            .ok_or_else(|| Phase3PortError::Internal("created role not found".into()))?;
        tx.commit().await.map_err(dep)?;
        Ok(view)
    }

    async fn delete(&self, tenant_id: &str, role_id: &str) -> Result<(), Phase3PortError> {
        let tenant = parse_tenant(tenant_id)?;
        let id = parse_role_id(role_id)?;
        let mut tx = self.begin(tenant).await?;
        let name: Option<String> =
            sqlx::query_scalar("SELECT name FROM roles WHERE tenant_id = $1 AND id = $2")
                .bind(tenant.as_uuid())
                .bind(id.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(dep)?;
        let name = name.ok_or(Phase3PortError::NotFound)?;
        if BUILTIN_ROLES.contains(&name.as_str()) {
            return Err(invalid(BUILTIN_DELETE));
        }
        let had_admin = Self::has_admin(&mut tx, tenant).await?;
        sqlx::query("DELETE FROM roles WHERE tenant_id = $1 AND id = $2")
            .bind(tenant.as_uuid())
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(dep)?;
        if had_admin && !Self::has_admin(&mut tx, tenant).await? {
            return Err(invalid(LAST_ADMIN));
        }
        tx.commit().await.map_err(dep)
    }

    async fn assign(
        &self,
        tenant_id: &str,
        user_id: &str,
        req: AssignRolesRequestView,
    ) -> Result<AssignRolesResponseView, Phase3PortError> {
        let tenant = parse_tenant(tenant_id)?;
        let user = parse_user_id(user_id)?;
        let ids = parse_role_ids(&req.role_ids)?;
        let mut tx = self.begin(tenant).await?;
        let catalogue = Self::catalogue(&mut tx, tenant).await?;
        if let Some(unknown) = ids
            .iter()
            .find(|id| !catalogue.iter().any(|r| r.id == id.to_string()))
        {
            return Err(Phase3PortError::Invalid(format!(
                "unknown role_id: {unknown}"
            )));
        }
        // Locking the user row serialises concurrent assignments.
        let known: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
                .bind(tenant.as_uuid())
                .bind(user.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(dep)?;
        known.ok_or(Phase3PortError::NotFound)?;
        let had_admin = Self::has_admin(&mut tx, tenant).await?;
        sqlx::query("DELETE FROM user_roles WHERE tenant_id = $1 AND user_id = $2")
            .bind(tenant.as_uuid())
            .bind(user.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(dep)?;
        let role_ids: Vec<Uuid> = ids.iter().map(|r| *r.as_uuid()).collect();
        sqlx::query(
            "INSERT INTO user_roles (tenant_id, user_id, role_id) \
             SELECT $1, $2, unnest($3::uuid[])",
        )
        .bind(tenant.as_uuid())
        .bind(user.as_uuid())
        .bind(role_ids)
        .execute(&mut *tx)
        .await
        .map_err(dep)?;
        if had_admin && !Self::has_admin(&mut tx, tenant).await? {
            return Err(invalid(LAST_ADMIN));
        }
        tx.commit().await.map_err(dep)?;
        Ok(assigned(user, &ids))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn role_req(name: &str, permissions: &[&str]) -> CreateRoleRequestView {
        CreateRoleRequestView {
            name: name.into(),
            permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
        }
    }

    fn ids(roles: &[&str]) -> AssignRolesRequestView {
        AssignRolesRequestView {
            role_ids: roles.iter().map(|r| (*r).to_owned()).collect(),
        }
    }

    async fn add_user(users: &MonolithUserRepo, tenant: TenantId, role: &str) -> UserId {
        let now = OffsetDateTime::now_utc();
        let user = User {
            id: UserId::new(),
            tenant_id: tenant,
            email: format!("{}@example.com", Uuid::new_v4()),
            password_hash: "x".into(),
            is_active: true,
            roles: vec![builtin_role(role, tenant).unwrap()],
            created_at: now,
            updated_at: now,
        };
        users.create(&user).await.unwrap();
        user.id
    }

    async fn permissions_of(users: &MonolithUserRepo, t: TenantId, u: UserId) -> Vec<String> {
        let user = users.find_by_id_with_tenant(t, u).await.unwrap().unwrap();
        let mut p: Vec<String> = user.permissions().iter().map(ToString::to_string).collect();
        p.sort();
        p
    }

    fn refused(err: &Phase3PortError, needle: &str) -> bool {
        matches!(err, Phase3PortError::Invalid(m) if m.contains(needle))
    }

    /// Everything both stores must do. Tenants must already exist.
    async fn contract(port: &dyn RolesPort, users: &MonolithUserRepo, a: TenantId, b: TenantId) {
        let (ta, tb) = (a.to_string(), b.to_string());
        let admin = add_user(users, a, "admin").await;
        let member = add_user(users, a, "analyst").await;

        // The catalogue starts with the built-in roles.
        let listed = port.list(&ta).await.unwrap().roles;
        assert_eq!(listed.len(), BUILTIN_ROLES.len());
        let analyst = listed.iter().find(|r| r.name == "analyst").unwrap().clone();

        // Create: duplicates dropped, names unique per tenant, scoped.
        let created = port
            .create(
                &ta,
                role_req("auditor", &["audit:read", "audit:read", "finding:read"]),
            )
            .await
            .unwrap();
        assert_eq!(created.permissions.len(), 2);
        for name in ["auditor", "admin"] {
            let err = port
                .create(&ta, role_req(name, &["audit:read"]))
                .await
                .unwrap_err();
            assert!(refused(&err, DUPLICATE_ROLE_MARKER));
        }
        port.create(&tb, role_req("auditor", &["audit:read"]))
            .await
            .unwrap();
        assert_eq!(
            port.list(&ta).await.unwrap().roles.len(),
            BUILTIN_ROLES.len() + 1
        );

        // Assigning changes what the user can actually do.
        port.assign(&ta, &member.to_string(), ids(&[&created.id]))
            .await
            .unwrap();
        assert_eq!(
            permissions_of(users, a, member).await,
            ["audit:read", "finding:read"]
        );
        port.assign(&ta, &member.to_string(), ids(&[&analyst.id, &created.id]))
            .await
            .unwrap();
        assert!(permissions_of(users, a, member)
            .await
            .contains(&"engagement:read".to_owned()));

        // Unknown role, unknown user, other tenant's role or user.
        let ghost = Uuid::new_v4().to_string();
        let err = port
            .assign(&ta, &member.to_string(), ids(&[&ghost]))
            .await
            .unwrap_err();
        assert!(refused(&err, "unknown role_id"));
        let err = port
            .assign(&ta, &ghost, ids(&[&created.id]))
            .await
            .unwrap_err();
        assert!(matches!(err, Phase3PortError::NotFound));
        let err = port
            .assign(&tb, &member.to_string(), ids(&[&created.id]))
            .await
            .unwrap_err();
        assert!(refused(&err, "unknown role_id"));
        let err = port.delete(&tb, &created.id).await.unwrap_err();
        assert!(matches!(err, Phase3PortError::NotFound));

        // Nobody can lock the tenant out or delete a built-in role.
        let err = port
            .assign(&ta, &admin.to_string(), ids(&[&analyst.id]))
            .await
            .unwrap_err();
        assert!(refused(&err, "without an administrator"));
        assert_eq!(permissions_of(users, a, admin).await, ["*:*"]);
        let err = port.delete(&ta, &analyst.id).await.unwrap_err();
        assert!(refused(&err, "built-in"));

        // Deleting a custom role takes it away from its holders.
        port.delete(&ta, &created.id).await.unwrap();
        assert!(!permissions_of(users, a, member)
            .await
            .contains(&"audit:read".to_owned()));
        let err = port.delete(&ta, &created.id).await.unwrap_err();
        assert!(matches!(err, Phase3PortError::NotFound));
    }

    #[tokio::test]
    async fn in_memory_contract() {
        let users = Arc::new(MonolithUserRepo::in_memory());
        let bundle = build(Arc::clone(&users), None);
        contract(
            bundle.roles.as_ref(),
            &users,
            TenantId::new(),
            TenantId::new(),
        )
        .await;
    }

    #[tokio::test]
    async fn pg_contract() {
        #[allow(clippy::disallowed_methods)]
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.unwrap();
        let (a, b) = (TenantId::new(), TenantId::new());
        for t in [a, b] {
            sqlx::query(
                "INSERT INTO tenants (id, name, slug, tier) VALUES ($1, 'roles', $2, 'starter')",
            )
            .bind(t.as_uuid())
            .bind(format!("roles-{t}"))
            .execute(&pool)
            .await
            .unwrap();
        }
        let users = Arc::new(MonolithUserRepo::postgres(
            crate::adapters::iam::PgIamUserRepository::new(pool.clone(), 15_000),
        ));
        let bundle = build(Arc::clone(&users), Some((pool.clone(), 15_000)));
        contract(bundle.roles.as_ref(), &users, a, b).await;
        assert_eq!(users.list_for_tenant(a, 10, 0).await.unwrap().len(), 2);
        assert_eq!(users.list_for_tenant(a, 1, 1).await.unwrap().len(), 1);
        sqlx::query("DELETE FROM tenants WHERE id = $1 OR id = $2")
            .bind(a.as_uuid())
            .bind(b.as_uuid())
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn invalid_tenant_is_rejected() {
        let bundle = build(Arc::new(MonolithUserRepo::in_memory()), None);
        let err = bundle.roles.list("not-a-uuid").await.unwrap_err();
        assert!(matches!(err, Phase3PortError::Invalid(_)));
    }
}
