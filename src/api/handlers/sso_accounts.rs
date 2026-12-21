//! Directory accounts (ADR 035). Both routes need an Admin session: the list
//! holds personal data, so unlike `GET /v1/operators` no API token, mTLS client
//! or `none` mode can read it.

use crate::api::error::Json;
use axum::{
    extract::{Path, State},
    http::StatusCode,
};
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

use super::AppError;
use crate::AppState;
use crate::api::auth::{AuthPrincipal, require_admin_session};
use crate::domain::SsoAccount;
use crate::error::PrefixdError;

#[derive(Debug, Serialize, ToSchema)]
pub struct SsoAccountListResponse {
    pub accounts: Vec<SsoAccount>,
    pub count: usize,
}

/// List directory accounts, deleted ones included (Admin session only)
#[utoipa::path(
    get,
    path = "/v1/sso-accounts",
    tag = "operators",
    responses(
        (status = 200, description = "Every directory account and its audit actor", body = SsoAccountListResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Requires an Admin session; tokens, mTLS clients and auth mode none are refused")
    )
)]
pub(crate) async fn list_sso_accounts(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<SsoAccountListResponse>, AppError> {
    require_admin_session(&principal).map_err(AppError)?;
    let accounts = state.repo.list_sso_accounts().await.map_err(AppError)?;
    Ok(Json(SsoAccountListResponse {
        count: accounts.len(),
        accounts,
    }))
}

/// Delete a directory account and end its sign-ins (Admin session only)
///
/// Deletion is not a ban: a user who still has a mapped group can sign in
/// again, as the same account. Remove the directory assignment first.
#[utoipa::path(
    delete,
    path = "/v1/sso-accounts/{id}",
    tag = "operators",
    params(("id" = Uuid, Path, description = "Account ID")),
    responses(
        (status = 204, description = "Account deleted and every grant revoked"),
        (status = 400, description = "An Admin cannot delete its own account"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Requires an Admin session; tokens, mTLS clients and auth mode none are refused"),
        (status = 404, description = "Unknown or already deleted account"),
        (status = 503, description = "Controller is in standby")
    )
)]
pub(crate) async fn delete_sso_account(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let (admin, _) = require_admin_session(&principal).map_err(AppError)?;
    if admin.operator_id == id {
        return Err(AppError(PrefixdError::InvalidRequest(
            "you cannot delete your own account".into(),
        )));
    }
    if !state
        .repo
        .delete_sso_account(id, &admin.username)
        .await
        .map_err(AppError)?
    {
        return Err(AppError(PrefixdError::NotFound("SSO account".into())));
    }
    tracing::info!(target: "prefixd::api::handlers", account_id = %id, deleted_by = %admin.username, "SSO account deleted");
    Ok(StatusCode::NO_CONTENT)
}
