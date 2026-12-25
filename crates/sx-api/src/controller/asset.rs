use axum::extract::{Path, Query, State};
use axum::Json;
use sx_iam::domain::Permission;

use crate::controller::map_engagement;
use crate::error::ApiError;
use crate::listing::{find_assets, AssetFilter};
use crate::middleware::auth::AuthenticatedUser;
use crate::state::AppState;
use crate::view::asset_view::AssetView;
use crate::view::envelope::ApiResponse;
use crate::view::pagination::{AssetListQuery, PageQuery, PageView};

/// Wildcard-aware permission gate (local copy — each controller owns its
/// own so the authorization decision stays beside the handler it guards).
/// A grant of `*` on either the resource or the action segment matches.
fn require_permission(user: &AuthenticatedUser, perm: &str) -> Result<(), ApiError> {
    let Ok(required) = Permission::parse(perm) else {
        return Err(ApiError::Internal("invalid permission constant".into()));
    };
    let allowed = user.claims.permissions.iter().any(|p| p.grants(&required));
    if allowed {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

/// `GET /v1/assets`
pub async fn list(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Query(q): Query<AssetListQuery>,
) -> Result<Json<ApiResponse<PageView<AssetView>>>, ApiError> {
    // OpenAPI documents this endpoint as requiring `asset:read`.
    require_permission(&user, "asset:read")?;
    let page = PageQuery {
        offset: q.offset,
        limit: q.limit,
    };
    let filter = AssetFilter {
        kind: q.kind,
        source: q.source,
        engagement_id: q.engagement_id,
    };
    let items = find_assets(
        state.assets.as_ref(),
        &user.claims.tenant_id,
        &filter,
        page.offset(),
        page.limit(),
    )
    .await
    .map_err(map_engagement)?;
    let page = PageView::new(items, page.offset(), page.limit());
    Ok(Json(ApiResponse::ok(page)))
}

/// `GET /v1/assets/{id}`
pub async fn get_one(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<AssetView>>, ApiError> {
    // OpenAPI documents this endpoint as requiring `asset:read`.
    require_permission(&user, "asset:read")?;
    let a = state
        .assets
        .get(&user.claims.tenant_id, &id)
        .await
        .map_err(map_engagement)?;
    Ok(Json(ApiResponse::ok(a)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn user(perms: Vec<&str>) -> AuthenticatedUser {
        use sx_iam::model::claims::{AccessClaims, TokenType};
        AuthenticatedUser {
            claims: AccessClaims {
                sub: "u".into(),
                tenant_id: "t".into(),
                iss: "i".into(),
                aud: "a".into(),
                iat: 0,
                nbf: 0,
                exp: 0,
                jti: "j".into(),
                sid: "s".into(),
                token_type: TokenType::Access,
                roles: vec![],
                permissions: perms
                    .into_iter()
                    .map(|p| Permission::parse(p).unwrap())
                    .collect(),
                cred_id: None,
            },
        }
    }

    #[test]
    fn exact_permission_is_allowed() {
        assert!(require_permission(&user(vec!["asset:read"]), "asset:read").is_ok());
    }

    #[test]
    fn wildcard_permission_is_allowed() {
        assert!(require_permission(&user(vec!["asset:*"]), "asset:read").is_ok());
        assert!(require_permission(&user(vec!["*:*"]), "asset:read").is_ok());
    }

    #[test]
    fn missing_permission_is_denied() {
        let err = require_permission(&user(vec!["finding:read"]), "asset:read").unwrap_err();
        assert!(matches!(err, ApiError::Forbidden));
    }
}
