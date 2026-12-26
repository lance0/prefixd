//! Operator withdrawals only. Detector unban and safelist own their retry contracts.
use super::{WithdrawalPendingResponse, complete_withdrawal, storage_error, withdrawal_repo};
use crate::{
    AppState,
    domain::{Mitigation, WithdrawalRequest, persist_withdrawal_at},
    error::{ApiErrorCode, PrefixdError, WithdrawalOutcome},
    fence::Turn,
};
use axum::{
    Json,
    extract::{FromRequest, MatchedPath, Request},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Serialize, ToSchema)]
pub struct PendingWithdrawalAnswer {
    mitigation_id: Uuid,
    /// Last known mitigation state, not a fresh observation of the speaker.
    status: &'static str,
    withdrawal: WithdrawalOutcome,
    #[serde(flatten)]
    pending: WithdrawalPendingResponse,
}

impl PendingWithdrawalAnswer {
    pub(super) fn response(row: &Mitigation, pending: WithdrawalPendingResponse) -> Response {
        (
            StatusCode::ACCEPTED,
            Json(Self {
                mitigation_id: row.mitigation_id,
                status: row.status.as_str(),
                withdrawal: WithdrawalOutcome::Pending,
                pending,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WithdrawalError {
    #[serde(skip)]
    status: StatusCode,
    /// `not_saved` or `unknown`. `not_saved` applies to this attempt only.
    /// `unknown` requires a fresh read.
    withdrawal: WithdrawalOutcome,
    code: ApiErrorCode,
    error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DiversionWithdrawalError {
    #[serde(skip)]
    status: StatusCode,
    withdrawal: WithdrawalOutcome,
    code: ApiErrorCode,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u32>,
}

impl DiversionWithdrawalError {
    pub(crate) fn new(
        status: StatusCode,
        withdrawal: WithdrawalOutcome,
        code: ApiErrorCode,
        error: impl Into<String>,
    ) -> Self {
        Self {
            status,
            withdrawal,
            code,
            error: error.into(),
            retry_after_seconds: None,
        }
    }
}

impl DiversionWithdrawalError {
    /// Clients trust `not_saved` only for a code
    /// [`ApiErrorCode::confirms_diversion_withdrawal_refusal`] accepts. Any
    /// other code goes out as `unknown`, so a new refusal path never claims a
    /// refusal that clients cannot confirm.
    pub(crate) fn refused(
        status: StatusCode,
        code: ApiErrorCode,
        error: impl Into<String>,
    ) -> Self {
        debug_assert!(
            code.allows_status(status),
            "diversion withdrawal code {code:?} does not allow status {status}"
        );
        debug_assert!(
            code.confirms_diversion_withdrawal_refusal(status),
            "diversion withdrawal refusal {code:?} at {status} is not a confirmed refusal"
        );
        if !code.confirms_diversion_withdrawal_refusal(status) {
            return Self::new(
                status,
                WithdrawalOutcome::Unknown,
                code,
                DIVERSION_WITHDRAWAL_UNKNOWN,
            );
        }
        Self::new(status, WithdrawalOutcome::NotSaved, code, error)
    }
}

const DIVERSION_WITHDRAWAL_UNKNOWN: &str =
    "Diversion withdrawal outcome unknown. Check the diversion and audit before retrying.";

impl IntoResponse for DiversionWithdrawalError {
    fn into_response(self) -> Response {
        (self.status, axum::Extension(Classified), Json(self)).into_response()
    }
}

impl WithdrawalError {
    fn rejection(rejection: &axum::extract::rejection::JsonRejection) -> Self {
        use axum::extract::rejection::JsonRejection;
        let status = rejection.status();
        let code = match rejection {
            JsonRejection::JsonDataError(_) => ApiErrorCode::InvalidBody,
            JsonRejection::JsonSyntaxError(_) => ApiErrorCode::MalformedJson,
            JsonRejection::MissingJsonContentType(_) => ApiErrorCode::UnsupportedMediaType,
            _ => crate::api::error::status_fallback(status).0,
        };
        Self::refused(
            status,
            code,
            "Invalid withdrawal request. No withdrawal saved.",
        )
    }

    /// Clients trust `not_saved` only for [`ApiErrorCode::WITHDRAWAL_NOT_SAVED`].
    /// Any other code is sent as `unknown`, so a new refusal path never claims
    /// a refusal that clients cannot confirm.
    fn refused(status: StatusCode, code: ApiErrorCode, error: &'static str) -> Self {
        debug_assert!(
            code.allows_status(status),
            "withdrawal code {code:?} does not allow status {status}"
        );
        debug_assert!(
            code.confirms_withdrawal_refusal(status),
            "withdrawal refusal {code:?} at {status} is not in WITHDRAWAL_NOT_SAVED"
        );
        if !code.confirms_withdrawal_refusal(status) {
            return Self::unknown(
                status,
                code,
                "Withdrawal outcome unknown. Check the mitigation and audit before retrying.",
            );
        }
        Self {
            status,
            withdrawal: WithdrawalOutcome::NotSaved,
            code,
            error,
            retry_after_seconds: None,
        }
    }

    pub(super) fn reason() -> Self {
        Self::refused(
            StatusCode::BAD_REQUEST,
            ApiErrorCode::InvalidReason,
            "invalid request: reason must contain text and be at most 1024 UTF-8 bytes",
        )
    }

    pub(super) fn reason_nul() -> Self {
        Self::refused(
            StatusCode::BAD_REQUEST,
            ApiErrorCode::ValidationFailed,
            "invalid request: reason must not contain a NUL character",
        )
    }

    fn unknown(status: StatusCode, code: ApiErrorCode, error: &'static str) -> Self {
        debug_assert!(
            code.allows_status(status),
            "withdrawal code {code:?} does not allow status {status}"
        );
        Self {
            status,
            withdrawal: WithdrawalOutcome::Unknown,
            code,
            error,
            retry_after_seconds: None,
        }
    }
}

/// Map one withdrawal failure to the stable code of its typed cause. Routing
/// safety lives in the `withdrawal` field: only an initial COMMIT reply we
/// could not confirm is `unknown`; every other failure here saved nothing.
fn failure(error: PrefixdError) -> WithdrawalError {
    let status = error.status_code();
    match error {
        PrefixdError::WithdrawalCommitUnknown(_) => WithdrawalError::unknown(
            status,
            ApiErrorCode::WithdrawalUnknown,
            "Withdrawal commit was not confirmed. Check the mitigation's pending withdrawal and audit before retrying. Do not recreate the rule.",
        ),
        PrefixdError::Standby => WithdrawalError::refused(
            status,
            ApiErrorCode::Standby,
            "Controller lost ownership. This request saved no withdrawal.",
        ),
        PrefixdError::FenceLost => WithdrawalError::refused(
            status,
            ApiErrorCode::FenceLost,
            "Controller lost ownership. This request saved no withdrawal.",
        ),
        PrefixdError::Conflict { cause, .. } => WithdrawalError::refused(
            status,
            cause.code(),
            "Mitigation or ownership changed. This request saved no withdrawal.",
        ),
        error => WithdrawalError::refused(
            status,
            error.code(),
            "This request saved no withdrawal and sent no delete. Check the mitigation before retrying.",
        ),
    }
}

#[derive(Clone)]
struct Classified;

impl IntoResponse for WithdrawalError {
    fn into_response(self) -> Response {
        (self.status, axum::Extension(Classified), Json(self)).into_response()
    }
}

/// Typed JSON extractor for the operator withdrawal routes. A rejection keeps
/// the withdrawal error envelope and names its cause: syntax, schema and
/// missing content type are distinct codes instead of the status fallback.
pub struct WithdrawalJson<T>(pub T);

impl<T, S> FromRequest<S> for WithdrawalJson<T>
where
    T: serde::de::DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = WithdrawalError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(WithdrawalError::rejection(&rejection)),
        }
    }
}

/// Rewrite a refusal that never reached a classified handler answer. The
/// outcome comes from the status: a 5xx other than 503 may have replaced a
/// handler's answer after a mutation, so it stays `unknown`.
fn withdrawal_refusal(
    status: StatusCode,
    embedded: Option<ApiErrorCode>,
    retry_after_seconds: Option<u32>,
) -> WithdrawalError {
    if status.is_server_error() && status != StatusCode::SERVICE_UNAVAILABLE {
        let code = if status == StatusCode::INTERNAL_SERVER_ERROR {
            ApiErrorCode::MutationOutcomeUnknown
        } else {
            embedded.unwrap_or_else(|| crate::api::error::status_fallback(status).0)
        };
        return WithdrawalError::unknown(
            status,
            code,
            "Withdrawal outcome unknown. Check the mitigation and audit before retrying.",
        );
    }
    if embedded == Some(ApiErrorCode::WithdrawalUnknown) {
        return WithdrawalError::unknown(
            status,
            ApiErrorCode::WithdrawalUnknown,
            "Withdrawal outcome unknown. Check the mitigation and audit before retrying.",
        );
    }
    debug_assert_pre_write_503(status, embedded);
    let message = match status {
        StatusCode::UNAUTHORIZED => "Authentication required. No withdrawal saved.",
        StatusCode::FORBIDDEN => "Withdrawal not permitted. No withdrawal saved.",
        StatusCode::SERVICE_UNAVAILABLE => {
            "Controller unavailable (standby or service failure). This request saved no withdrawal."
        }
        StatusCode::CONFLICT => "Speaker ownership unavailable. This request saved no withdrawal.",
        StatusCode::TOO_MANY_REQUESTS => "Rate limited. No withdrawal saved.",
        _ => "Invalid withdrawal request. No withdrawal saved.",
    };
    let code = embedded.unwrap_or_else(|| crate::api::error::status_fallback(status).0);
    let mut error = WithdrawalError::refused(status, code, message);
    if status == StatusCode::TOO_MANY_REQUESTS {
        error.retry_after_seconds = retry_after_seconds;
    }
    error
}

/// Every 503 that reaches a withdrawal boundary unclassified becomes
/// `not_saved`, so it must come from a gate that runs before any withdrawal
/// write: the fence, standby, draining, binding, auth lookups or storage before
/// the handler. A code that means the withdrawal was possibly saved must never
/// be mapped to `not_saved`; classify it in the handler instead.
fn debug_assert_pre_write_503(status: StatusCode, embedded: Option<ApiErrorCode>) {
    debug_assert!(
        status != StatusCode::SERVICE_UNAVAILABLE
            || matches!(
                embedded,
                None | Some(
                    ApiErrorCode::Unavailable
                        | ApiErrorCode::Standby
                        | ApiErrorCode::FenceLost
                        | ApiErrorCode::ShuttingDown
                        | ApiErrorCode::LookupUnavailable
                        | ApiErrorCode::StorageUnavailable
                )
            ),
        "unclassified withdrawal 503 code {embedded:?} could mean possibly saved"
    );
}

/// Rewrite a diversion withdrawal failure that never reached its classified
/// controller answer. Every such failure is before any durable write, except
/// an unclassified 5xx, which must stay unknown.
fn diversion_withdrawal_refusal(
    status: StatusCode,
    embedded: Option<ApiErrorCode>,
    retry_after_seconds: Option<u32>,
) -> DiversionWithdrawalError {
    if status.is_server_error() && status != StatusCode::SERVICE_UNAVAILABLE {
        let code = if status == StatusCode::INTERNAL_SERVER_ERROR {
            ApiErrorCode::MutationOutcomeUnknown
        } else {
            embedded.unwrap_or_else(|| crate::api::error::status_fallback(status).0)
        };
        return DiversionWithdrawalError::new(
            status,
            WithdrawalOutcome::Unknown,
            code,
            DIVERSION_WITHDRAWAL_UNKNOWN,
        );
    }
    if embedded == Some(ApiErrorCode::WithdrawalUnknown) {
        return DiversionWithdrawalError::new(
            status,
            WithdrawalOutcome::Unknown,
            ApiErrorCode::WithdrawalUnknown,
            DIVERSION_WITHDRAWAL_UNKNOWN,
        );
    }
    debug_assert_pre_write_503(status, embedded);
    let message = match status {
        StatusCode::UNAUTHORIZED => "Authentication required. No diversion withdrawal saved.",
        StatusCode::FORBIDDEN => {
            "Diversion withdrawal not permitted. No diversion withdrawal saved."
        }
        StatusCode::SERVICE_UNAVAILABLE => {
            "Controller unavailable (standby or service failure). This request saved no diversion withdrawal."
        }
        StatusCode::CONFLICT => {
            "Diversion state or ownership unavailable. This request saved no diversion withdrawal."
        }
        StatusCode::TOO_MANY_REQUESTS => "Rate limited. No diversion withdrawal saved.",
        _ => "Invalid diversion withdrawal request. No diversion withdrawal saved.",
    };
    let code = embedded.unwrap_or_else(|| crate::api::error::status_fallback(status).0);
    let mut error = DiversionWithdrawalError::refused(status, code, message);
    if status == StatusCode::TOO_MANY_REQUESTS {
        error.retry_after_seconds = retry_after_seconds;
    }
    error
}

// Extractors, session middleware and the standby gate can refuse a request
// before the handler runs. This middleware sits inside the shared `/v1` error
// boundary, which leaves the JSON written here untouched. Never forward
// arbitrary rejection text or strip headers such as Retry-After, Set-Cookie
// and the CORS policy.
pub(in crate::api) async fn withdrawal_errors(request: Request, next: Next) -> Response {
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    let operator = matches!(
        path,
        Some("/v1/mitigations/{id}/withdraw" | "/v1/mitigations/withdraw")
    );
    let diversion = matches!(path, Some("/v1/diversions/{id}/withdraw"));
    let response = next.run(request).await;
    let status = response.status();
    if (!operator && !diversion)
        || status.is_success()
        || response.extensions().get::<Classified>().is_some()
    {
        return response;
    }
    let (mut parts, _) = response.into_parts();
    let embedded = parts.extensions.get::<ApiErrorCode>().copied();
    let retry_after_seconds = parts
        .extensions
        .get::<crate::api::ratelimit::RetryAfterSeconds>()
        .map(|delay| delay.0);
    let body = if operator {
        let error = withdrawal_refusal(status, embedded, retry_after_seconds);
        Json(error).into_response().into_body()
    } else {
        let error = diversion_withdrawal_refusal(status, embedded, retry_after_seconds);
        Json(error).into_response().into_body()
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    Response::from_parts(parts, body)
}

type Answer = Result<(Mitigation, Option<WithdrawalPendingResponse>), WithdrawalError>;

/// Each item has its own lock and database budget, but a bulk request never
/// acquires a new epoch after losing its original turn.
pub(super) async fn withdraw_one(
    state: &AppState,
    id: Uuid,
    actor: &str,
    reason: &str,
    turn: &Turn,
    sessions: &crate::domain::SessionRead<'_>,
) -> Answer {
    let failed = |error| {
        let error = storage_error(error, "operator withdrawal");
        let status = error.status_code();
        if status.is_server_error()
            && !matches!(error, PrefixdError::Standby | PrefixdError::FenceLost)
        {
            tracing::error!(mitigation_id = %id, %status, %error, "withdrawal failed");
        } else if status == StatusCode::CONFLICT {
            tracing::warn!(mitigation_id = %id, %status, %error, "withdrawal refused");
        }
        failure(error)
    };
    turn.ensure().map_err(failed)?;
    let _guard = state.mitigation_lock.lock().await;
    turn.ensure().map_err(failed)?;
    let repo = withdrawal_repo(state).map_err(failed)?;
    let found = repo.get_mitigation(id).await;
    turn.ensure().map_err(failed)?;
    let row = found.map_err(failed)?.ok_or_else(|| {
        WithdrawalError::refused(
            StatusCode::NOT_FOUND,
            ApiErrorCode::NotFound,
            "Mitigation not found. No withdrawal saved.",
        )
    })?;
    if row.pop != state.settings.pop {
        return Err(WithdrawalError::refused(
            StatusCode::CONFLICT,
            ApiErrorCode::ConflictWrongPop,
            "Mitigation belongs to another POP. No withdrawal saved.",
        ));
    }
    if !row.is_active() {
        return Err(WithdrawalError::refused(
            StatusCode::BAD_REQUEST,
            ApiErrorCode::MitigationNotActive,
            "Mitigation is not active. No withdrawal saved.",
        ));
    }
    let binding = state.verified_speaker_binding().map_err(failed)?;
    let request = WithdrawalRequest::new(
        &row,
        false,
        "operator",
        actor,
        format!("{actor}: {reason}"),
        !state.is_dry_run() && !row.is_dry_run_origin(),
    )
    .map_err(failed)?;
    let proposed = request.operation_id;
    let saved = persist_withdrawal_at(
        repo.as_ref(),
        request,
        None,
        binding,
        state.clock.now(),
        Some(turn.held()),
    )
    .await
    .map_err(failed)?;
    // A competing or previous request owns its original operation. A second
    // click is a status answer, never permission for another interactive RPC.
    if proposed == saved.operation_id && turn.ensure().is_ok() {
        match complete_withdrawal(state, repo.as_ref(), &saved, turn, sessions).await {
            Ok(done) => {
                tracing::info!(mitigation_id = %id, operator = %actor, "mitigation withdrawn");
                return Ok((done, None));
            }
            Err(error) => {
                tracing::warn!(mitigation_id = %id, operation_id = %saved.operation_id, status = %error.status_code(), %error, "withdrawal completion unconfirmed")
            }
        }
    }
    Ok((
        row,
        Some(WithdrawalPendingResponse {
            operation_id: saved.operation_id,
            requested_at: crate::time::rfc3339(saved.requested_at),
            actor: Some(saved.actor),
            reason: Some(saved.reason),
        }),
    ))
}

#[derive(Serialize, ToSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BulkWithdrawResult {
    Withdrawn {
        mitigation_id: Uuid,
    },
    Pending {
        mitigation_id: Uuid,
        mitigation_status: &'static str,
        #[serde(flatten)]
        pending: WithdrawalPendingResponse,
    },
    NotSaved {
        mitigation_id: Uuid,
        code: ApiErrorCode,
        error: &'static str,
    },
    Unknown {
        mitigation_id: Uuid,
        code: ApiErrorCode,
        error: &'static str,
    },
}

#[derive(Default, Serialize, ToSchema)]
pub struct BulkWithdrawResponse {
    pub(super) withdrawn: u32,
    pub(super) pending: u32,
    /// Only attempts known not to have saved a request.
    pub(super) failed: u32,
    pub(super) unknown: u32,
    pub(super) results: Vec<BulkWithdrawResult>,
}

impl BulkWithdrawResponse {
    pub(super) fn record(&mut self, mitigation_id: Uuid, result: Answer) {
        self.results.push(match result {
            Ok((_, None)) => {
                self.withdrawn += 1;
                BulkWithdrawResult::Withdrawn { mitigation_id }
            }
            Ok((row, Some(pending))) => {
                self.pending += 1;
                BulkWithdrawResult::Pending {
                    mitigation_id,
                    mitigation_status: row.status.as_str(),
                    pending,
                }
            }
            // A mitigation error is never `pending`; count one as unknown.
            Err(WithdrawalError {
                withdrawal: WithdrawalOutcome::Unknown | WithdrawalOutcome::Pending,
                code,
                error,
                ..
            }) => {
                self.unknown += 1;
                BulkWithdrawResult::Unknown {
                    mitigation_id,
                    code,
                    error,
                }
            }
            Err(WithdrawalError {
                withdrawal: WithdrawalOutcome::NotSaved,
                code,
                error,
                ..
            }) => {
                self.failed += 1;
                BulkWithdrawResult::NotSaved {
                    mitigation_id,
                    code,
                    error,
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::create_test_router;
    use crate::bgp::MockAnnouncer;
    use crate::config::{AuthMode, BgpMode, Inventory, Playbooks, Settings, parse_yaml};
    use crate::db::MockRepository;
    use crate::domain::TokenScope;
    use crate::error::ConflictCause;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request as HttpRequest, header};
    use serde_json::Value;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn assert_outcome(
        error: WithdrawalError,
        status: StatusCode,
        code: ApiErrorCode,
        withdrawal: &str,
    ) -> Value {
        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(error.status, status, "{value}");
        assert_eq!(value["code"], serde_json::to_value(code).unwrap());
        assert_eq!(value["withdrawal"], withdrawal);
        assert!(value.get("status").is_none(), "{value}");
        assert!(code.allows_status(status), "{code:?} {status}");
        value
    }

    #[test]
    fn withdrawal_failures_map_to_typed_codes_and_safety_outcomes() {
        for (error, status, code, withdrawal) in [
            (
                WithdrawalError::reason(),
                StatusCode::BAD_REQUEST,
                ApiErrorCode::InvalidReason,
                "not_saved",
            ),
            (
                failure(PrefixdError::Standby),
                StatusCode::SERVICE_UNAVAILABLE,
                ApiErrorCode::Standby,
                "not_saved",
            ),
            (
                failure(PrefixdError::FenceLost),
                StatusCode::SERVICE_UNAVAILABLE,
                ApiErrorCode::FenceLost,
                "not_saved",
            ),
            (
                failure(PrefixdError::WithdrawalCommitUnknown(
                    sqlx::Error::Protocol("withdrawal-secret".into()),
                )),
                StatusCode::SERVICE_UNAVAILABLE,
                ApiErrorCode::WithdrawalUnknown,
                "unknown",
            ),
            (
                failure(super::super::storage_error(
                    PrefixdError::DatabaseBudgetExceeded,
                    "test withdrawal",
                )),
                StatusCode::SERVICE_UNAVAILABLE,
                ApiErrorCode::StorageUnavailable,
                "not_saved",
            ),
            (
                failure(super::super::storage_error(
                    PrefixdError::Database(sqlx::Error::Decode("bad row".into())),
                    "test withdrawal",
                )),
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiErrorCode::InternalError,
                "not_saved",
            ),
            (
                failure(PrefixdError::InvalidRequest("bad".into())),
                StatusCode::BAD_REQUEST,
                ApiErrorCode::ValidationFailed,
                "not_saved",
            ),
        ] {
            let value = assert_outcome(error, status, code, withdrawal);
            assert!(!value.to_string().contains("withdrawal-secret"), "{value}");
            assert!(!value.to_string().contains("bad row"), "{value}");
        }
        for cause in [ConflictCause::WrongPop, ConflictCause::WithdrawalState] {
            let error = failure(PrefixdError::conflict(cause, "changed"));
            let value = assert_outcome(error, StatusCode::CONFLICT, cause.code(), "not_saved");
            assert!(!value["error"].as_str().unwrap().is_empty(), "{value}");
        }
    }

    #[test]
    fn withdrawal_middleware_refusals_use_codes_and_safety_fields() {
        use ApiErrorCode as Code;
        for (status, embedded, code, outcome) in [
            (
                StatusCode::UNAUTHORIZED,
                None,
                Code::AuthenticationRequired,
                "not_saved",
            ),
            (StatusCode::FORBIDDEN, None, Code::Forbidden, "not_saved"),
            (
                StatusCode::BAD_REQUEST,
                None,
                Code::ValidationFailed,
                "not_saved",
            ),
            (StatusCode::CONFLICT, None, Code::Conflict, "not_saved"),
            (
                StatusCode::CONFLICT,
                Some(Code::ConflictSpeakerTarget),
                Code::ConflictSpeakerTarget,
                "not_saved",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                Code::Unavailable,
                "not_saved",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some(Code::WithdrawalUnknown),
                Code::WithdrawalUnknown,
                "unknown",
            ),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
                Code::MutationOutcomeUnknown,
                "unknown",
            ),
        ] {
            assert_outcome(
                withdrawal_refusal(status, embedded, None),
                status,
                code,
                outcome,
            );
        }
    }

    /// The dashboard reads the same set from a checked-in file.
    #[test]
    fn withdrawal_not_saved_set_matches_the_dashboard_file() {
        for &code in ApiErrorCode::WITHDRAWAL_NOT_SAVED {
            let status = code.status();
            assert_outcome(
                WithdrawalError::refused(status, code, "x"),
                status,
                code,
                "not_saved",
            );
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/frontend/lib/withdrawal-not-saved.json"
        );
        let dashboard: std::collections::BTreeMap<String, u16> =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let server: std::collections::BTreeMap<String, u16> = ApiErrorCode::WITHDRAWAL_NOT_SAVED
            .iter()
            .map(|code| {
                let name = serde_json::to_value(code).unwrap();
                (name.as_str().unwrap().to_owned(), code.status().as_u16())
            })
            .collect();
        assert_eq!(dashboard, server);
    }

    /// A refusal outside the confirmed set is a bug in debug builds and an
    /// `unknown` outcome in release builds.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "is not in WITHDRAWAL_NOT_SAVED")]
    fn withdrawal_refused_rejects_an_unlisted_code() {
        WithdrawalError::refused(
            StatusCode::CONFLICT,
            ApiErrorCode::ConflictPendingWithdrawal,
            "x",
        );
    }

    #[test]
    #[cfg(not(debug_assertions))]
    fn withdrawal_refused_reports_an_unlisted_code_as_unknown() {
        let error = WithdrawalError::refused(
            StatusCode::CONFLICT,
            ApiErrorCode::ConflictPendingWithdrawal,
            "x",
        );
        assert_outcome(
            error,
            StatusCode::CONFLICT,
            ApiErrorCode::ConflictPendingWithdrawal,
            "unknown",
        );
    }

    /// A 503 whose code may mean the withdrawal was saved never reaches the
    /// `not_saved` fallback silently.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "could mean possibly saved")]
    fn withdrawal_refusal_rejects_unclassified_possibly_saved_503() {
        withdrawal_refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            Some(ApiErrorCode::WithdrawalIncomplete),
            None,
        );
    }

    /// The diversion middleware keeps the same 503 guard.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "could mean possibly saved")]
    fn diversion_withdrawal_refusal_rejects_unclassified_possibly_saved_503() {
        diversion_withdrawal_refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            Some(ApiErrorCode::WithdrawalIncomplete),
            None,
        );
    }

    /// A diversion refusal outside the confirmed set is a bug in debug builds
    /// and an `unknown` outcome in release builds. A scrubber-state conflict
    /// is a confirmed diversion refusal.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "is not a confirmed refusal")]
    fn diversion_withdrawal_refused_rejects_an_unlisted_code() {
        let conflict = DiversionWithdrawalError::refused(
            StatusCode::CONFLICT,
            ApiErrorCode::ConflictScrubberState,
            "x",
        );
        assert_eq!(conflict.withdrawal, WithdrawalOutcome::NotSaved);
        DiversionWithdrawalError::refused(
            StatusCode::CONFLICT,
            ApiErrorCode::ConflictPendingWithdrawal,
            "x",
        );
    }

    #[test]
    #[cfg(not(debug_assertions))]
    fn diversion_withdrawal_refused_reports_an_unlisted_code_as_unknown() {
        let error = DiversionWithdrawalError::refused(
            StatusCode::CONFLICT,
            ApiErrorCode::ConflictPendingWithdrawal,
            "x",
        );
        assert_eq!(error.withdrawal, WithdrawalOutcome::Unknown);
    }

    async fn json_body(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    #[tokio::test]
    async fn withdrawal_json_extractor_distinguishes_syntax_schema_and_content_type() {
        let app = Router::new().route(
            "/test",
            axum::routing::post(
                |WithdrawalJson(_): WithdrawalJson<super::super::WithdrawRequest>| async { "ok" },
            ),
        );
        let send = |body: &'static str, content_type: Option<&'static str>| {
            let app = app.clone();
            async move {
                let mut request = HttpRequest::builder().method("POST").uri("/test");
                if let Some(content_type) = content_type {
                    request = request.header(header::CONTENT_TYPE, content_type);
                }
                let response = app
                    .oneshot(request.body(Body::from(body)).unwrap())
                    .await
                    .unwrap();
                let status = response.status();
                (status, json_body(response).await)
            }
        };
        let (status, value) = send("{", Some("application/json")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(value["code"], "malformed_json", "{value}");
        assert_eq!(value["withdrawal"], "not_saved", "{value}");

        let (status, value) = send("{}", Some("application/json")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{value}");
        assert_eq!(value["code"], "invalid_body", "{value}");
        assert_eq!(value["withdrawal"], "not_saved", "{value}");

        let (status, value) = send(r#"{"reason":"test"}"#, None).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{value}");
        assert_eq!(value["code"], "unsupported_media_type", "{value}");
        assert_eq!(value["withdrawal"], "not_saved", "{value}");
    }

    fn test_routes(
        auth: AuthMode,
        rate: (u32, u32),
        active: bool,
    ) -> (Router, Arc<MockRepository>) {
        let mut settings: Settings =
            parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = auth;
        settings.http.rate_limit.events_per_second = rate.0;
        settings.http.rate_limit.burst = rate.1;
        let repo = Arc::new(MockRepository::new());
        let state = AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo.clone(),
            Arc::new(MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        state.fence.set(active);
        (create_test_router(state), repo)
    }

    async fn post_json(
        app: &Router,
        path: &str,
        body: &str,
        content_type: Option<&str>,
        bearer: Option<&str>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut request = HttpRequest::builder().method("POST").uri(path);
        if let Some(content_type) = content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        if let Some(token) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        (status, headers, json_body(response).await)
    }

    #[tokio::test]
    async fn withdrawal_routes_emit_middleware_codes_over_http() {
        let single = "/v1/mitigations/00000000-0000-0000-0000-000000000001/withdraw";
        let single_body = r#"{"reason":"operator review"}"#;
        let bulk_body = r#"{"mitigation_ids":[],"reason":"operator review"}"#;

        let (router, _) = test_routes(AuthMode::None, (1_000, 1_000), false);
        for (path, body) in [
            (single, single_body),
            ("/v1/mitigations/withdraw", bulk_body),
        ] {
            let (status, headers, value) =
                post_json(&router, path, body, Some("application/json"), None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}");
            assert_eq!(value["code"], "standby", "{value}");
            assert_eq!(value["withdrawal"], "not_saved", "{value}");
            assert!(
                headers[header::CONTENT_TYPE]
                    .to_str()
                    .unwrap()
                    .starts_with("application/json")
            );
        }

        let (router, repo) = test_routes(AuthMode::Credentials, (1_000, 1_000), true);
        let (status, _, value) =
            post_json(&router, single, single_body, Some("application/json"), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["code"], "authentication_required", "{value}");
        assert_eq!(value["withdrawal"], "not_saved", "{value}");

        let (status, _, value) = post_json(
            &router,
            single,
            single_body,
            Some("application/json"),
            Some("not-a-token"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["code"], "invalid_token", "{value}");
        assert_eq!(value["withdrawal"], "not_saved", "{value}");

        let ingest =
            repo.mint_token_for_test("withdraw-ingest", TokenScope::Ingest, Some("fastnetmon"));
        let (status, _, value) = post_json(
            &router,
            single,
            single_body,
            Some("application/json"),
            Some(&ingest),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["code"], "ingest_token_forbidden", "{value}");
        assert_eq!(value["withdrawal"], "not_saved", "{value}");

        let (router, _) = test_routes(AuthMode::None, (1, 1), true);
        let (status, _, _) = post_json(&router, single, "{", Some("application/json"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, value) =
            post_json(&router, single, single_body, Some("application/json"), None).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{value}");
        assert_eq!(value["code"], "rate_limited", "{value}");
        assert_eq!(value["withdrawal"], "not_saved", "{value}");
        assert!(value["retry_after_seconds"].is_u64(), "{value}");
    }
}
