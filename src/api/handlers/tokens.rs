//! API token management (ADR 034 §9). Every route needs an Admin session: no
//! token, admin tokens included, can mint, list or revoke tokens.

use crate::api::error::{Json, Path};
use axum::{extract::State, http::StatusCode, response::IntoResponse};
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;

use super::AppError;
use crate::AppState;
use crate::api::auth::{AuthPrincipal, require_admin_session};
use crate::auth::token::{NewToken, RotateToken};
use crate::domain::{AccessWriter, ApiToken};

/// The created token. `token` is the only time the plaintext appears.
#[derive(Serialize, ToSchema)]
pub struct CreatedToken {
    #[serde(flatten)]
    pub record: ApiToken,
    /// The secret, shown once; store it now
    pub token: String,
}

impl std::fmt::Debug for CreatedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedToken")
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TokenListResponse {
    pub tokens: Vec<ApiToken>,
    pub count: usize,
}

/// Create an API token (Admin session only)
#[utoipa::path(
    post,
    path = "/v1/tokens",
    tag = "tokens",
    request_body = NewToken,
    responses(
        (status = 201, description = "Token created; the response is the only time the secret appears", body = CreatedToken),
        (status = 400, description = "Invalid name, scope, source, POP or expiry"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Requires an Admin session; every token is refused"),
        (status = 409, description = "Name already used; names are never reused"),
        (status = 503, description = "Controller is in standby")
    )
)]
pub async fn create_token(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(request): Json<NewToken>,
) -> impl IntoResponse {
    let (admin, session) = require_admin_session(&principal).map_err(AppError)?;
    let (record, token) = crate::auth::token::create(
        state.repo.as_ref(),
        request,
        &admin.username,
        &AccessWriter::Session(session),
        jiff::Timestamp::now(),
    )
    .await
    .map_err(AppError)?;
    Ok::<_, AppError>((StatusCode::CREATED, Json(CreatedToken { record, token })))
}

/// List API tokens, revoked ones included (Admin session only)
#[utoipa::path(
    get,
    path = "/v1/tokens",
    tag = "tokens",
    responses(
        (status = 200, description = "Every token without its secret or hash", body = TokenListResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Requires an Admin session; every token is refused")
    )
)]
pub async fn list_tokens(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> impl IntoResponse {
    require_admin_session(&principal).map_err(AppError)?;
    let tokens = state.repo.list_api_tokens(None).await.map_err(AppError)?;
    Ok::<_, AppError>(Json(TokenListResponse {
        count: tokens.len(),
        tokens,
    }))
}

/// Issue a replacement with the same scope, source and POP without revoking the original.
#[utoipa::path(
    post,
    path = "/v1/tokens/{name}/rotate",
    tag = "tokens",
    params(("name" = String, Path, description = "Original token name")),
    request_body = RotateToken,
    responses(
        (status = 201, description = "Replacement created; store the secret now", body = CreatedToken),
        (status = 400, description = "Invalid name or expiry, or original revoked"),
        (status = 401, description = "Not authenticated or session ended"),
        (status = 403, description = "Requires an Admin session; every token is refused"),
        (status = 404, description = "Original token not found"),
        (status = 409, description = "Replacement name already used; no secret returned"),
        (status = 422, description = "Expected only name and explicit expires_at"),
        (status = 503, description = "Standby or storage unavailable; check the replacement name before retrying")
    )
)]
pub async fn rotate_token(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(original): Path<String>,
    Json(raw): Json<Box<serde_json::value::RawValue>>,
) -> axum::response::Response {
    let session = match require_admin_session(&principal) {
        Ok((_, session)) => session,
        Err(error) => return AppError(error).into_response(),
    };
    // Serde also accepts positional arrays for structs. Require an object
    // and never echo unrecognized keys or values from a credential request.
    let Some(request) = serde_json::from_str::<RotateToken>(raw.get())
        .ok()
        .filter(|_| raw.get().starts_with('{'))
    else {
        return crate::api::error::error_response(
            crate::error::ApiErrorCode::InvalidBody,
            "expected an object with only name and expires_at",
        );
    };
    match crate::auth::token::rotate(state.repo.as_ref(), &original, request, session).await {
        Ok((record, token)) => {
            (StatusCode::CREATED, Json(CreatedToken { record, token })).into_response()
        }
        Err(error) => AppError(error).into_response(),
    }
}

/// Revoke an API token (Admin session only)
#[utoipa::path(
    post,
    path = "/v1/tokens/{name}/revoke",
    tag = "tokens",
    params(("name" = String, Path, description = "Token name")),
    responses(
        (status = 200, description = "Revoked; revoking a revoked token returns the same record", body = ApiToken),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Requires an Admin session; every token is refused"),
        (status = 404, description = "No token has that name"),
        (status = 503, description = "Controller is in standby")
    )
)]
pub async fn revoke_token(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let (admin, _) = require_admin_session(&principal).map_err(AppError)?;
    let token = crate::auth::token::revoke(
        state.repo.as_ref(),
        &name,
        &admin.username,
        jiff::Timestamp::now(),
    )
    .await
    .map_err(AppError)?;
    Ok::<_, AppError>(Json(token))
}
