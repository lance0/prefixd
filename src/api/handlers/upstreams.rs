use super::{AppError, MAX_STRING_LEN, MAX_USERNAME_LEN, MitigationResponse, validate_string_len};
use crate::AppState;
use crate::api::auth::{AuthPrincipal, require_role};
use crate::api::error::{Json, JsonBodyRejection, Path};
pub use crate::domain::ChangeUpstreamsRequest;
use crate::domain::{ChangeOutcome, OperatorRole};
use crate::error::PrefixdError;
use axum::{extract::State, http::StatusCode, response::IntoResponse};
use std::sync::Arc;
use uuid::Uuid;

pub(super) fn validate_actor_reason(actor: &str, reason: &str) -> crate::error::Result<()> {
    if reason.trim().is_empty() {
        return Err(PrefixdError::InvalidRequest(
            "a blackhole requires a reason".into(),
        ));
    }
    validate_string_len(reason, "reason", MAX_STRING_LEN)?;
    validate_string_len(actor, "operator_id", MAX_USERNAME_LEN)
}

#[utoipa::path(
    post,
    path = "/v1/mitigations/{id}/upstreams",
    tag = "mitigations",
    params(("id" = Uuid, Path, description = "Live leased blackhole on this POP")),
    request_body = ChangeUpstreamsRequest,
    responses(
        (status = 200, description = "Local add confirmed or no change", body = MitigationResponse),
        (status = 202, description = "Saved, add not confirmed", body = MitigationResponse),
        (status = 400, description = "Invalid request, provider or untested provider confirmation"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Admin required"),
        (status = 404, description = "Mitigation not found"),
        (status = 409, description = "Stale version, ineligible row, changed ownership or provider configuration"),
        (status = 422, description = "TTL, inventory, provider prefix or safelist refusal"),
        (status = 503, description = "Standby, storage unavailable or creation_unknown; check the row and audit before retrying")
    )
)]
pub async fn change_upstreams(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
    body: Result<Json<ChangeUpstreamsRequest>, JsonBodyRejection>,
) -> Result<axum::response::Response, StatusCode> {
    let actor = require_role(&principal, OperatorRole::Admin)?.username;
    let request = match body {
        Ok(Json(request)) => request,
        Err(error) => {
            return Ok(match error.decode_failure() {
                Some(reason) => AppError(PrefixdError::InvalidRequest(reason)).into_response(),
                None => error.into_response(),
            });
        }
    };
    if let Err(error) = validate_actor_reason(&actor, &request.reason) {
        return Ok(AppError(error).into_response());
    }
    let result = crate::api::detached(&state, move |state| async move {
        let turn = state.fence.begin_turn()?;
        let _guard = state.mitigation_lock.lock().await;
        turn.ensure()?;
        let (row, outcome) = crate::domain::change_blackhole(&state, id, request, &actor, &turn)
            .await
            .map_err(|error| match turn.refuse(error) {
                PrefixdError::Database(_)
                | PrefixdError::ReadStatementLimit(_)
                | PrefixdError::DatabaseBudgetExceeded => PrefixdError::StorageUnavailable,
                error => error,
            })?;
        let mut response = MitigationResponse::from(&row);
        response.show_upstreams(&row, &state).await;
        let status = if matches!(outcome, ChangeOutcome::Unconfirmed) {
            response.announcement_outcome = Some(super::AnnouncementOutcome::Unconfirmed);
            StatusCode::ACCEPTED
        } else {
            StatusCode::OK
        };
        if !matches!(outcome, ChangeOutcome::Unchanged) {
            let _ = state
                .ws_broadcast
                .send(crate::ws::WsMessage::MitigationUpdated {
                    mitigation: response.clone(),
                });
        }
        Ok::<_, AppError>((status, Json(response)))
    })
    .await;
    Ok(match result {
        Ok(answer) => answer.into_response(),
        Err(error) => error.into_response(),
    })
}
