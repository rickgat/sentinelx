//! HTTP controllers for the AI test operator (`/v1/operator/missions`).
//!
//! Planning only reads. Nothing touches a target until a user who may run
//! pentests starts the plan, and every test still passes the engagement gate.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use sx_iam::domain::Permission;

use crate::controller::map_engagement;
use crate::error::ApiError;
use crate::extractor::json::ValidatedJson;
use crate::middleware::auth::AuthenticatedUser;
use crate::state::AppState;
use crate::view::envelope::ApiResponse;
use crate::view::operator_view::{MissionListResponse, PlanMissionRequest};

/// Enforce one permission, honouring wildcard grants.
fn require_permission(user: &AuthenticatedUser, perm: &str) -> Result<(), ApiError> {
    let required = Permission::parse(perm)
        .map_err(|_| ApiError::Internal("invalid permission constant".into()))?;
    if user.claims.permissions.iter().any(|p| p.grants(&required)) {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

/// `POST /v1/operator/missions` — turn a goal into a reviewable plan.
///
/// Requires `pentest:run`, `copilot:use` and `engagement:read` (the plan
/// shows the engagement's scope).
pub async fn plan(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    ValidatedJson(req): ValidatedJson<PlanMissionRequest>,
) -> Result<impl IntoResponse, ApiError> {
    for perm in ["pentest:run", "copilot:use", "engagement:read"] {
        require_permission(&user, perm)?;
    }
    let view = state
        .operator
        .plan(&user.claims.tenant_id, &user.claims.sub, req)
        .await
        .map_err(map_engagement)?;
    Ok((StatusCode::CREATED, Json(ApiResponse::ok(view))))
}

/// `GET /v1/operator/missions` — recent missions. Requires `pentest:read`.
pub async fn list(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<impl IntoResponse, ApiError> {
    require_permission(&user, "pentest:read")?;
    let missions = state
        .operator
        .list(&user.claims.tenant_id)
        .await
        .map_err(map_engagement)?;
    Ok(Json(ApiResponse::ok(MissionListResponse { missions })))
}

/// `GET /v1/operator/missions/{id}` — plan, progress and result. Requires
/// `pentest:read`.
pub async fn get(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_permission(&user, "pentest:read")?;
    let view = state
        .operator
        .get(&user.claims.tenant_id, &id)
        .await
        .map_err(map_engagement)?;
    Ok(Json(ApiResponse::ok(view)))
}

/// `POST /v1/operator/missions/{id}/start` — run a reviewed plan in the
/// background. Requires `pentest:run`.
pub async fn start(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_permission(&user, "pentest:run")?;
    let view = state
        .operator
        .start(&user.claims.tenant_id, &user.claims.sub, &id)
        .await
        .map_err(map_engagement)?;
    Ok((StatusCode::ACCEPTED, Json(ApiResponse::ok(view))))
}

/// `POST /v1/operator/missions/{id}/stop` — stop a running mission. Requires
/// `pentest:run`.
pub async fn stop(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_permission(&user, "pentest:run")?;
    let view = state
        .operator
        .stop(&user.claims.tenant_id, &user.claims.sub, &id)
        .await
        .map_err(map_engagement)?;
    Ok((StatusCode::ACCEPTED, Json(ApiResponse::ok(view))))
}
