use super::*;
use crate::api::error::{Json, Path};
use crate::{
    AppState,
    api::{
        auth::AuthPrincipal,
        detached,
        handlers::{DiversionWithdrawalError, ErrorResponse},
    },
    domain::{MAX_STRING_LEN, OperatorRole, validate_string_len},
    error::{ApiErrorCode, PrefixdError, Result, WithdrawalOutcome},
};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDiversion {
    pub profile: String,
    pub scope: crate::domain::FlowSpecNlri,
    pub ttl_seconds: u32,
    /// Nonblank explanation, at most 1,024 UTF-8 bytes without NUL
    pub reason: String,
    pub confirmation: Option<String>,
}
#[derive(Debug, Clone, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VpnDiversionRequest {
    pub scope: String,
    pub diversion: CreateDiversion,
}

impl VpnDiversionRequest {
    fn into_diversion(mut self, state: &AppState) -> Result<CreateDiversion> {
        validate_string_len(&self.scope, "scope", MAX_STRING_LEN)?;
        let scope = state
            .settings
            .bgp
            .resolve_scope(&self.scope)
            .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?
            .ok_or_else(|| {
                PrefixdError::InvalidRequest("VPN diversion requires a named VPN scope".into())
            })?;
        let profile = state
            .settings
            .scrubber
            .profiles
            .iter()
            .find(|profile| profile.id == self.diversion.profile)
            .ok_or_else(|| PrefixdError::NotFound("unknown scrubber profile".into()))?;
        if profile.scope != self.scope
            || self
                .diversion
                .scope
                .scope
                .as_ref()
                .is_some_and(|identity| identity != &scope.identity)
        {
            return Err(PrefixdError::InvalidRequest(
                "VPN diversion scope must match its configured profile".into(),
            ));
        }
        self.diversion.scope.scope = Some(scope.identity);
        Ok(self.diversion)
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ArmProfile {
    pub revision: String,
}
#[derive(Debug, Clone, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WithdrawDiversion {
    /// Recorded with the first withdrawal request; nonblank, at most 1,024
    /// UTF-8 bytes without NUL. A later request's reason is checked but not
    /// recorded.
    pub reason: String,
}
#[derive(Serialize, utoipa::ToSchema)]
pub struct ScrubberProfiles {
    pub enabled: bool,
    pub profiles: std::collections::HashMap<String, ProfileState>,
    pub configuration: Vec<ConfiguredProfile>,
}
#[derive(Serialize, utoipa::ToSchema)]
pub struct ConfiguredProfile {
    pub scope: String,
    pub id: String,
    pub revision: String,
    #[schema(value_type = Option<String>, example = "192.0.2.99")]
    pub ipv4_target: Option<std::net::IpAddr>,
    #[schema(value_type = Option<String>, example = "2001:db8::99")]
    pub ipv6_target: Option<std::net::IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_route_target: Option<String>,
    /// Absent when the profile has no return leg.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_leg: Option<ReturnLeg>,
}
pub struct DiversionWithdrawalJson<T>(pub T);

impl<T, S> axum::extract::FromRequest<S> for DiversionWithdrawalJson<T>
where
    T: serde::de::DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = DiversionWithdrawalError;

    async fn from_request(
        request: axum::extract::Request,
        state: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => {
                use axum::extract::rejection::JsonRejection;
                let status = rejection.status();
                let code = match rejection {
                    JsonRejection::JsonDataError(_) => ApiErrorCode::InvalidBody,
                    JsonRejection::JsonSyntaxError(_) => ApiErrorCode::MalformedJson,
                    JsonRejection::MissingJsonContentType(_) => ApiErrorCode::UnsupportedMediaType,
                    _ => crate::api::error::status_fallback(status).0,
                };
                Err(DiversionWithdrawalError::refused(
                    status,
                    code,
                    "Invalid diversion withdrawal request. No diversion withdrawal saved.",
                ))
            }
        }
    }
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct DiversionPreview {
    pub candidate: Diversion,
    pub confirmation: String,
    pub readiness: Option<ProfileState>,
    pub evidence: &'static str,
}

fn admin(principal: &AuthPrincipal) -> std::result::Result<String, StatusCode> {
    crate::api::auth::require_role(principal, OperatorRole::Admin).map(|user| user.username)
}
fn reader(principal: &AuthPrincipal) -> std::result::Result<(), StatusCode> {
    crate::api::require_auth(principal)
}
fn response<T: Serialize>(result: Result<T>, status: StatusCode) -> Response {
    render(result, status, ApiErrorCode::InternalError)
}

fn mutation<T: Serialize>(result: Result<T>, status: StatusCode) -> Response {
    render(result, status, ApiErrorCode::MutationOutcomeUnknown)
}

fn withdrawal<T: Serialize>(
    result: std::result::Result<T, super::controller::DiversionWithdrawalFailure>,
) -> Response {
    match result {
        Ok(value) => (StatusCode::ACCEPTED, Json(value)).into_response(),
        Err(failure) => {
            let not_saved = failure.withdrawal == WithdrawalOutcome::NotSaved;
            let original = failure.error;
            // storage_error logs a database cause, so log it only once.
            let logged = not_saved
                && matches!(
                    &original,
                    PrefixdError::Database(_) | PrefixdError::ReadStatementLimit(_)
                );
            // A pre-commit storage failure is a known refusal: map it to the
            // same 503 storage_unavailable answer as an operator mitigation
            // withdrawal, keeping stored-data decode and other causes typed.
            let error = if not_saved {
                crate::api::handlers::storage_error(original, "scrubber withdrawal")
            } else {
                original
            };
            let status = error.status_code();
            if status.is_server_error() && !logged {
                crate::api::handlers::log_server_error(&error, "scrubber operation");
            }
            let code = error.code();
            if not_saved {
                // Nothing was written, so the code keeps its typed cause and
                // the text does not call the outcome unconfirmed.
                let text = match code {
                    _ if !status.is_server_error() => error.to_string(),
                    ApiErrorCode::Standby | ApiErrorCode::FenceLost => {
                        "Controller lost ownership. This request saved no diversion withdrawal."
                            .into()
                    }
                    _ => "This request saved no diversion withdrawal and sent no delete. Check the diversion before retrying.".into(),
                };
                return DiversionWithdrawalError::refused(status, code, text).into_response();
            }
            let text = if status.is_server_error() {
                "scrubber operation could not be confirmed".into()
            } else {
                error.to_string()
            };
            let cause = match code {
                ApiErrorCode::InternalError => ApiErrorCode::MutationOutcomeUnknown,
                cause => cause,
            };
            DiversionWithdrawalError::new(status, failure.withdrawal, cause, text).into_response()
        }
    }
}

fn render<T: Serialize>(result: Result<T>, status: StatusCode, fallback: ApiErrorCode) -> Response {
    match result {
        Ok(value) => (status, Json(value)).into_response(),
        Err(error) => {
            let code = error.status_code();
            if code.is_server_error() {
                crate::api::handlers::log_server_error(&error, "scrubber operation");
            }
            let text = if code.is_server_error() {
                "scrubber operation could not be confirmed".into()
            } else {
                error.to_string()
            };
            let cause = match error.code() {
                ApiErrorCode::InternalError => fallback,
                cause => cause,
            };
            (code, Json(ErrorResponse::new(cause, text))).into_response()
        }
    }
}

#[utoipa::path(get,path="/v1/scrubbers",tag="scrubbers",responses(
    (status=200,body=ScrubberProfiles,description="Configured profile targets, readiness and arm state"),
    (status=401,description="Authentication required"),
    (status=503,description="Scrubber profile snapshot unavailable"),
))]
pub async fn profiles(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> std::result::Result<Response, StatusCode> {
    reader(&principal)?;
    let body = ScrubberProfiles {
        enabled: state.settings.scrubber.enabled,
        profiles: tokio::time::timeout(crate::bgp::GUARDED_RPC_DEADLINE, state.scrubber.profiles())
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        configuration: state
            .settings
            .scrubber
            .profiles
            .iter()
            .map(|profile| ConfiguredProfile {
                scope: profile.scope.clone(),
                id: profile.id.clone(),
                revision: profile.revision.clone(),
                ipv4_target: profile.ipv4_target,
                ipv6_target: profile.ipv6_target,
                redirect_route_target: profile.redirect_route_target.clone(),
                return_leg: profile.return_leg.clone(),
            })
            .collect(),
    };
    Ok(Json(body).into_response())
}
#[utoipa::path(post,path="/v1/scrubbers/{profile}/arm",tag="scrubbers",request_body=ArmProfile,params(("profile"=String,Path)),responses(
    (status=200,description="Explicitly re-armed after fresh readiness and completed withdrawal"),
    (status=401,description="Authentication required"),
    (status=403,description="Administrator role required"),
    (status=404,body=ErrorResponse,description="Unknown scrubber profile"),
    (status=409,body=ErrorResponse,description="Scrubbers disabled, revision changed, profile already armed, stale readiness, outstanding withdrawal or retained guarded intent"),
    (status=422,description="Malformed request body"),
    (status=503,body=ErrorResponse,description="Controller in standby"),
    (status=500,body=ErrorResponse,description="Readiness or speaker outcome could not be confirmed"),
))]
pub async fn arm(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(profile): Path<String>,
    Json(req): Json<ArmProfile>,
) -> std::result::Result<Response, StatusCode> {
    let actor = admin(&principal)?;
    Ok(mutation(
        state
            .scrubber
            .arm(&state, &profile, &req.revision, &actor)
            .await,
        StatusCode::OK,
    ))
}
#[utoipa::path(post,path="/v1/diversions/preview",tag="scrubbers",request_body=CreateDiversion,responses(
    (status=200,body=DiversionPreview,description="Controller checks only; no persistence. A VPN scope is checked locally for backend scope support"),
    (status=400,body=ErrorResponse,description="Invalid host, match, lifetime or reason, or no unambiguous inventory owner"),
    (status=401,description="Authentication required"),
    (status=403,description="Administrator role required"),
    (status=404,body=ErrorResponse,description="Unknown scrubber profile"),
    (status=409,body=ErrorResponse,description="Scrubber diversion disabled"),
    (status=422,body=ErrorResponse,description="Guardrail rejection, or a malformed body including an arbitrary target or owner"),
    (status=503,body=ErrorResponse,description="Controller in standby"),
))]
pub async fn preview(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(req): Json<CreateDiversion>,
) -> std::result::Result<Response, StatusCode> {
    let actor = admin(&principal)?;
    let result=async {
        let turn=state.fence.begin_turn()?;
        let candidate=state.scrubber.prepare(&state,&req,&actor,&turn).await?;
        let confirmation=ScrubberController::confirmation(&candidate)?;
        let readiness=state.scrubber.profiles().await.remove(&candidate.profile.id);
        Ok(DiversionPreview { candidate,confirmation,readiness,evidence:"Preview only; no rule reserved or speaker mutation sent. Withdrawal returns traffic to ordinary routing." })
    }.await;
    Ok(response(result, StatusCode::OK))
}
#[utoipa::path(post,path="/v1/diversions",tag="scrubbers",request_body=CreateDiversion,responses(
    (status=202,body=Diversion,description="Durable manual intent; local read-back is separate from router forwarding. An unconfirmed mutation returns the latched, withdrawing row."),
    (status=400,body=ErrorResponse,description="Invalid host, match, lifetime or reason, or a confirmation that does not match preview"),
    (status=401,description="Authentication required"),
    (status=403,description="Administrator role required"),
    (status=404,body=ErrorResponse,description="Unknown scrubber profile"),
    (status=409,body=ErrorResponse,description="Scrubbers disabled, profile not ready and armed, or the victim has live or pending mitigation intent"),
    (status=422,body=ErrorResponse,description="Guardrail or quota rejection, or a malformed body"),
    (status=503,body=ErrorResponse,description="Controller in standby"),
    (status=500,body=ErrorResponse,description="Durable admission could not be confirmed; every profile is latched"),
))]
pub async fn create(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(req): Json<CreateDiversion>,
) -> std::result::Result<Response, StatusCode> {
    let actor = admin(&principal)?;
    let result = detached(&state, move |state| async move {
        state.scrubber.create(&state, &req, &actor).await
    })
    .await;
    Ok(mutation(result, StatusCode::ACCEPTED))
}
#[utoipa::path(post,path="/v1/vpn/diversions/preview",tag="scrubbers",request_body=VpnDiversionRequest,responses(
    (status=200,body=DiversionPreview,description="Named VPN profile and exact scoped rule acknowledged; no speaker mutation"),
    (status=400,body=ErrorResponse,description="Global, unknown or mismatched VPN scope"),
    (status=401,description="Authentication required"),
    (status=403,description="Administrator role required"),
    (status=404,body=ErrorResponse,description="Unknown scrubber profile"),
    (status=409,body=ErrorResponse,description="Scrubber diversion disabled"),
    (status=422,description="Malformed scoped request or guardrail refusal"),
    (status=503,body=ErrorResponse,description="Capability or controller unavailable"),
))]
pub async fn preview_vpn(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(req): Json<VpnDiversionRequest>,
) -> std::result::Result<Response, StatusCode> {
    admin(&principal)?;
    let req = match req.into_diversion(&state) {
        Ok(req) => req,
        Err(error) => return Ok(response::<()>(Err(error), StatusCode::BAD_REQUEST)),
    };
    preview(State(state), principal, Json(req)).await
}

#[utoipa::path(post,path="/v1/vpn/diversions",tag="scrubbers",request_body=VpnDiversionRequest,responses(
    (status=202,body=Diversion,description="Immutable scoped guarded intent; remote installation remains unqualified"),
    (status=400,body=ErrorResponse,description="Global, unknown or mismatched VPN scope, or confirmation mismatch"),
    (status=401,description="Authentication required"),
    (status=403,description="Administrator role required"),
    (status=404,body=ErrorResponse,description="Unknown scrubber profile"),
    (status=409,body=ErrorResponse,description="Readiness, scope ownership or live intent conflict"),
    (status=422,description="Malformed scoped request or guardrail refusal"),
    (status=503,body=ErrorResponse,description="Capability or controller unavailable"),
))]
pub async fn create_vpn(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(req): Json<VpnDiversionRequest>,
) -> std::result::Result<Response, StatusCode> {
    admin(&principal)?;
    let req = match req.into_diversion(&state) {
        Ok(req) => req,
        Err(error) => return Ok(response::<()>(Err(error), StatusCode::BAD_REQUEST)),
    };
    create(State(state), principal, Json(req)).await
}

#[utoipa::path(get,path="/v1/diversions",tag="scrubbers",responses(
    (status=200,body=Vec<Diversion>,description="All outstanding local intents, including pending withdrawals"),
    (status=401,description="Authentication required"),
    (status=500,body=ErrorResponse,description="Durable intent unavailable"),
))]
pub async fn list(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> std::result::Result<Response, StatusCode> {
    reader(&principal)?;
    let mut result = state.repo.list_diversions(&state.settings.pop).await;
    if !principal.has_role(OperatorRole::Operator)
        && let Ok(rows) = &mut result
    {
        rows.iter_mut().for_each(Diversion::redact_for_viewer);
    }
    Ok(response(result, StatusCode::OK))
}
#[utoipa::path(get,path="/v1/diversions/{id}",tag="scrubbers",params(("id"=Uuid,Path)),responses(
    (status=200,body=Diversion,description="Immutable diversion snapshot and local lifecycle state"),
    (status=401,description="Authentication required"),
    (status=404,body=ErrorResponse,description="Unknown diversion in this POP"),
))]
pub async fn get(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
) -> std::result::Result<Response, StatusCode> {
    reader(&principal)?;
    let mut result = async {
        state
            .repo
            .get_diversion(id)
            .await?
            .filter(|row| row.pop == state.settings.pop)
            .ok_or_else(|| PrefixdError::NotFound("unknown diversion".into()))
    }
    .await;
    if !principal.has_role(OperatorRole::Operator)
        && let Ok(row) = &mut result
    {
        row.redact_for_viewer();
    }
    Ok(response(result, StatusCode::OK))
}
#[utoipa::path(post,path="/v1/diversions/{id}/withdraw",tag="scrubbers",params(("id"=Uuid,Path)),request_body=WithdrawDiversion,responses(
    (status=202,body=Diversion,description="Withdrawal retained until authorization expiry, final fenced delete and complete local absence"),
        (status = 400,body=DiversionWithdrawalError,description="Blank, oversized or NUL reason, empty body or malformed JSON; withdrawal not saved"),
    (status=401,body=DiversionWithdrawalError,description="Authentication required; withdrawal not saved"),
    (status=403,body=DiversionWithdrawalError,description="Administrator role required; withdrawal not saved"),
    (status=404,body=DiversionWithdrawalError,description="Unknown diversion; withdrawal not saved"),
    (status=408,body=DiversionWithdrawalError,description="Request body timed out; withdrawal not saved"),
    (status=409,body=DiversionWithdrawalError,description="Diversion belongs to another POP or its state changed; withdrawal says whether intent was saved"),
    (status=413,body=DiversionWithdrawalError,description="Request body too large; withdrawal not saved"),
    (status=415,body=DiversionWithdrawalError,description="No `Content-Type: application/json` header, such as a bare POST with no body; withdrawal not saved"),
    (status=422,body=DiversionWithdrawalError,description="Request body does not match the schema, such as a missing `reason`; withdrawal not saved"),
    (status=429,body=DiversionWithdrawalError,description="Rate limited; withdrawal not saved"),
    (status=500,body=DiversionWithdrawalError,description="Stored-data decode failure or unconfirmed durable outcome; withdrawal says whether intent was saved"),
    (status=503,body=DiversionWithdrawalError,description="Controller standby, storage unavailable, lost fence, or unconfirmed withdrawal COMMIT; withdrawal says whether intent was saved or unknown"),
))]
pub async fn withdraw(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
    DiversionWithdrawalJson(WithdrawDiversion { reason }): DiversionWithdrawalJson<
        WithdrawDiversion,
    >,
) -> std::result::Result<Response, StatusCode> {
    let actor = admin(&principal)?;
    let result = detached(&state, move |state| async move {
        state
            .scrubber
            .withdraw_with_outcome(&state, id, &actor, reason)
            .await
    })
    .await;
    Ok(withdrawal(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthMode, BgpMode, Inventory, Playbooks, Settings, parse_yaml};
    use crate::db::MockRepository;
    use crate::test_support::{CapturedLogs, capture};
    use tracing::Instrument;

    /// A scrubber mutation runs in a spawned task. Its log lines keep the
    /// request's ID without entering the span on this thread.
    #[tokio::test]
    async fn detached_work_keeps_the_request_span() {
        let logs = CapturedLogs::default();
        let _subscriber = capture(
            tracing_subscriber::fmt()
                .json()
                .with_writer(logs.clone())
                .finish(),
        );
        let mut settings: Settings =
            parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = AuthMode::None;
        let state = crate::AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            Arc::new(MockRepository::new()),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();

        let span = tracing::info_span!("request", request_id = "seed-scrubber-change");
        let result = detached(&state, |_state| async move {
            tracing::warn!("scrubber change recorded");
            Ok::<(), PrefixdError>(())
        })
        .instrument(span)
        .await;
        assert!(result.is_ok());

        let output = logs.text();
        let line = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|line| line["fields"]["message"] == "scrubber change recorded")
            .unwrap_or_else(|| panic!("no scrubber line in {output}"));
        assert_eq!(line["span"]["request_id"], "seed-scrubber-change", "{line}");
    }

    #[tokio::test]
    async fn non_database_server_error_is_logged_once_with_the_fixed_body() {
        let logs = CapturedLogs::default();
        let _subscriber = capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .finish(),
        );
        let response = response::<serde_json::Value>(
            Err(PrefixdError::Internal(
                "non-database scrubber failure".into(),
            )),
            StatusCode::OK,
        );
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(!body.contains("non-database scrubber failure"), "{body}");
        assert!(
            body.contains("scrubber operation could not be confirmed"),
            "{body}"
        );
        let text = logs.text();
        assert_eq!(
            text.matches("non-database scrubber failure").count(),
            1,
            "{text}"
        );
    }

    /// A database cause is logged once at the withdrawal boundary, whether the
    /// first save was refused, lost its COMMIT reply or committed.
    #[test]
    fn diversion_withdrawal_database_failures_are_logged_once() {
        for outcome in [
            WithdrawalOutcome::NotSaved,
            WithdrawalOutcome::Unknown,
            WithdrawalOutcome::Pending,
        ] {
            let logs = CapturedLogs::default();
            let _subscriber = capture(
                tracing_subscriber::fmt()
                    .with_writer(logs.clone())
                    .with_ansi(false)
                    .finish(),
            );
            let failure = super::super::controller::DiversionWithdrawalFailure {
                withdrawal: outcome,
                error: PrefixdError::Database(sqlx::Error::PoolTimedOut),
            };
            drop(withdrawal::<()>(Err(failure)));
            let text = logs.text();
            let logged = text.matches("database request failed").count();
            assert_eq!(logged, 1, "{outcome:?}: {text}");
        }
    }

    #[tokio::test]
    async fn scrubber_mutations_preserve_typed_causes_and_hide_internal_failures() {
        use crate::error::ConflictCause;
        for (cause, expected) in [
            (
                PrefixdError::InvalidReason("blank reason"),
                ApiErrorCode::InvalidReason,
            ),
            (
                PrefixdError::conflict(ConflictCause::WrongPop, "wrong POP"),
                ApiErrorCode::ConflictWrongPop,
            ),
            (
                PrefixdError::conflict(ConflictCause::ScrubberState, "not armed"),
                ApiErrorCode::ConflictScrubberState,
            ),
            (PrefixdError::Standby, ApiErrorCode::Standby),
            (PrefixdError::FenceLost, ApiErrorCode::FenceLost),
            (
                PrefixdError::DatabaseBudgetExceeded,
                ApiErrorCode::MutationOutcomeUnknown,
            ),
            (
                PrefixdError::Internal("speaker-canary".into()),
                ApiErrorCode::MutationOutcomeUnknown,
            ),
        ] {
            let reply = mutation::<()>(Err(cause), StatusCode::ACCEPTED);
            assert_eq!(reply.status(), expected.status());
            let bytes = axum::body::to_bytes(reply.into_body(), 4096).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["code"], serde_json::json!(expected));
            assert!(!body.to_string().contains("speaker-canary"));
        }
    }

    #[tokio::test]
    async fn standby_is_not_logged_as_a_scrubber_failure() {
        let logs = CapturedLogs::default();
        let _subscriber = capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .finish(),
        );
        let response = response::<serde_json::Value>(Err(PrefixdError::Standby), StatusCode::OK);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(logs.text().is_empty(), "{}", logs.text());
    }
}
