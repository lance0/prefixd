//! Operator withdrawals only. Detector unban and safelist own their retry contracts.
use super::{WithdrawalPendingResponse, complete_withdrawal, storage_error, withdrawal_repo};
use crate::{
    AppState,
    domain::{Mitigation, WithdrawalRequest, persist_withdrawal_at},
    error::PrefixdError,
    fence::Turn,
};
use axum::{
    Json,
    extract::{MatchedPath, Request},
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
    withdrawal: &'static str,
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
                withdrawal: "pending",
                pending,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum Failure {
    NotSaved,
    Unknown,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WithdrawalError {
    #[serde(skip)]
    status: StatusCode,
    /// `not_saved` applies to this attempt only. `unknown` requires a fresh read.
    #[schema(inline)]
    withdrawal: Failure,
    code: &'static str,
    error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u32>,
}

impl WithdrawalError {
    fn refused(status: StatusCode, code: &'static str, error: &'static str) -> Self {
        Self {
            status,
            withdrawal: Failure::NotSaved,
            code,
            error,
            retry_after_seconds: None,
        }
    }

    pub(super) fn reason() -> Self {
        Self::refused(
            StatusCode::BAD_REQUEST,
            "invalid_reason",
            "invalid request: reason must contain text and be at most 1024 UTF-8 bytes",
        )
    }

    fn unknown(status: StatusCode, error: &'static str) -> Self {
        Self {
            status,
            withdrawal: Failure::Unknown,
            code: "withdrawal_unknown",
            error,
            retry_after_seconds: None,
        }
    }
}

#[derive(Clone)]
struct Classified;

impl IntoResponse for WithdrawalError {
    fn into_response(self) -> Response {
        (self.status, axum::Extension(Classified), Json(self)).into_response()
    }
}

// Extractors, session middleware and the standby gate can refuse a request
// before the handler runs. Never forward arbitrary rejection text or strip
// headers such as Retry-After, Set-Cookie and the CORS policy.
pub(in crate::api) async fn withdrawal_errors(request: Request, next: Next) -> Response {
    let operator = matches!(
        request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str),
        Some("/v1/mitigations/{id}/withdraw" | "/v1/mitigations/withdraw")
    );
    let mut response = next.run(request).await;
    let status = response.status();
    if !operator || status.is_success() || response.extensions().get::<Classified>().is_some() {
        return response;
    }
    let error = match status {
        StatusCode::UNAUTHORIZED => WithdrawalError::refused(
            status,
            "unauthorized",
            "Authentication required. No withdrawal saved.",
        ),
        StatusCode::FORBIDDEN => WithdrawalError::refused(
            status,
            "forbidden",
            "Withdrawal not permitted. No withdrawal saved.",
        ),
        StatusCode::SERVICE_UNAVAILABLE => WithdrawalError::refused(
            status,
            "unavailable",
            "Controller unavailable (standby or service failure). This request saved no withdrawal.",
        ),
        StatusCode::CONFLICT => WithdrawalError::refused(
            status,
            "conflict",
            "Speaker ownership unavailable. This request saved no withdrawal.",
        ),
        StatusCode::TOO_MANY_REQUESTS => WithdrawalError {
            retry_after_seconds: response
                .extensions()
                .get::<crate::api::ratelimit::RetryAfterSeconds>()
                .map(|delay| delay.0),
            ..WithdrawalError::refused(status, "rate_limited", "Rate limited. No withdrawal saved.")
        },
        // A session error can also replace the response after the handler ran.
        s if s.is_server_error() => WithdrawalError::unknown(
            status,
            "Withdrawal outcome unknown. Check the mitigation and audit before retrying.",
        ),
        _ => WithdrawalError::refused(
            status,
            "invalid_request",
            "Invalid withdrawal request. No withdrawal saved.",
        ),
    };
    response.headers_mut().remove(header::CONTENT_LENGTH);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    *response.body_mut() = Json(error).into_response().into_body();
    response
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
        match error {
            PrefixdError::WithdrawalCommitUnknown(_) => WithdrawalError::unknown(
                status,
                "Withdrawal commit was not confirmed. Check the mitigation's pending withdrawal and audit before retrying. Do not recreate the rule.",
            ),
            PrefixdError::Standby | PrefixdError::FenceLost => WithdrawalError::refused(
                status,
                "standby",
                "Controller lost ownership. This request saved no withdrawal.",
            ),
            PrefixdError::Conflict { .. } => WithdrawalError::refused(
                status,
                "conflict",
                "Mitigation or ownership changed. This request saved no withdrawal.",
            ),
            _ => WithdrawalError::refused(
                status,
                "withdrawal_not_saved",
                "This request saved no withdrawal and sent no delete. Check the mitigation before retrying.",
            ),
        }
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
            "not_found",
            "Mitigation not found. No withdrawal saved.",
        )
    })?;
    if row.pop != state.settings.pop {
        return Err(WithdrawalError::refused(
            StatusCode::CONFLICT,
            "wrong_pop",
            "Mitigation belongs to another POP. No withdrawal saved.",
        ));
    }
    if !row.is_active() {
        return Err(WithdrawalError::refused(
            StatusCode::BAD_REQUEST,
            "not_active",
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
        match complete_withdrawal(state, repo.as_ref(), &saved, turn).await {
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
            requested_at: saved.requested_at.to_rfc3339(),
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
        code: &'static str,
        error: &'static str,
    },
    Unknown {
        mitigation_id: Uuid,
        code: &'static str,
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
            Err(WithdrawalError {
                withdrawal: Failure::Unknown,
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
                withdrawal: Failure::NotSaved,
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
