//! Detector identity comes only from a source-bound grant, never the body.
use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{FromRequest, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tracing::Instrument;
use utoipa::ToSchema;

use super::{AppError, ErrorResponse};
use crate::AppState;
use crate::api::auth::{AuthPrincipal, Principal};
use crate::api::ratelimit::{RateLimitClass, rate_limited};
use crate::config::{AuthMode, present};
use crate::domain::detector::Refusal;
use crate::error::PrefixdError;
use crate::fence::Turn;
use crate::observability::metrics::HTTP_RATE_LIMITED;

#[cfg(test)]
mod tests;

/// Shorter than the store's own limit and than the two seconds after which the
/// shipped sender disconnects, so the sender gets the answer.
const LOOKUP_LIMIT: Duration = Duration::from_secs(1);

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Heartbeat {
    /// Whole seconds since counter progress. Null before first progress;
    /// omit for liveness alone. Only traffic watches accept this field.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<u64>, minimum = 0)]
    traffic_age_seconds: Option<Option<u64>>,
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Self::Unwatched => StatusCode::FORBIDDEN.into_response(),
            Self::UnexpectedTraffic => StatusCode::BAD_REQUEST.into_response(),
            Self::TooSoon => {
                HTTP_RATE_LIMITED
                    .with_label_values(&[RateLimitClass::Heartbeat.as_str()])
                    .inc();
                rate_limited(1, true)
            }
        }
    }
}

/// Check in for the source of an ingest bearer token. No session authentication.
#[utoipa::path(
    post, path = "/v1/detectors/heartbeat", tag = "detectors",
    request_body = Heartbeat,
    responses(
        (status = 204, description = "Receipt accepted in memory"),
        (status = 400, description = "Invalid heartbeat or unexpected traffic field", body = ErrorResponse),
        (status = 401, description = "Missing or invalid token", body = ErrorResponse),
        (status = 403, description = "Wrong mode, scope or unwatched source", body = ErrorResponse),
        (status = 408, description = "Request body timed out", body = ErrorResponse),
        (status = 413, description = "Body exceeds 1024 bytes", body = ErrorResponse),
        (status = 415, description = "Expected application/json", body = ErrorResponse),
        (status = 429, description = "Controller or source limit reached", body = ErrorResponse),
        (status = 503, description = "Standby or watch reset", body = ErrorResponse)
    )
)]
pub(crate) async fn heartbeat(
    State(state): State<Arc<AppState>>,
    Extension(turn): Extension<Turn>,
    request: Request,
) -> Response {
    if state.settings.http.auth.mode != AuthMode::Credentials {
        return StatusCode::FORBIDDEN.into_response();
    }
    let watches = &state.detector_watches;
    let fence = &state.fence;
    let ticket = match watches.begin(fence, &turn) {
        Ok(ticket) => ticket,
        Err(error) => return error.into_response(),
    };
    // A task, because the server drops this handler when the client
    // disconnects. A store that is too slow must still count as an outage, or
    // the lost beats would make their sources look silent.
    let lookup = {
        let (state, headers) = (state.clone(), request.headers().clone());
        async move {
            let resolve = AuthPrincipal::resolve(&state, &headers, None);
            let found = tokio::time::timeout(LOOKUP_LIMIT, resolve)
                .await
                .unwrap_or(Err(PrefixdError::CredentialStoreUnavailable));
            if matches!(found, Err(PrefixdError::CredentialStoreUnavailable)) {
                state.detector_watches.outage(&state.fence, ticket);
            }
            found
        }
    };
    let lookup = tokio::spawn(lookup.instrument(tracing::Span::current()));
    let source = match lookup
        .await
        .unwrap_or(Err(PrefixdError::CredentialStoreUnavailable))
    {
        Ok(AuthPrincipal(Some(Principal::Ingest { source, .. }))) => source,
        Ok(AuthPrincipal(None)) => return StatusCode::UNAUTHORIZED.into_response(),
        Ok(_) => return StatusCode::FORBIDDEN.into_response(),
        Err(error) => return AppError(error).into_response(),
    };
    if let Err(error) = watches.check(fence, ticket, &source) {
        return error.into_response();
    }
    let mut types = request.headers().get_all(header::CONTENT_TYPE).iter();
    let media = types
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(';').next());
    if types.next().is_some()
        || !media.is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let bytes = match Bytes::from_request(request, &()).await {
        Ok(bytes) => bytes,
        Err(error) => return error.status().into_response(),
    };
    // Serde also accepts positional arrays for structs. Require an object and
    // decode directly so duplicate keys fail and no decoder text is echoed.
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(body) = serde_json::from_slice::<Heartbeat>(&bytes) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match watches.accept(fence, ticket, &source, body.traffic_age_seconds) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error.into_response(),
    }
}
