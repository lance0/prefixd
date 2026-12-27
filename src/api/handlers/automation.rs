//! Pause and resume automatic mitigations at this POP (ADR 039).

use std::sync::Arc;
use std::time::Duration;

use crate::api::error::Json;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::api::auth::{AuthPrincipal, require_role};
use crate::domain::{AttackPolicy, AutomationControl, Mitigation, OperatorRole, PausedEvent};
use crate::error::{ApiErrorCode, PrefixdError};
use crate::fence::Turn;

use super::{AppError, MAX_STRING_LEN, MAX_USERNAME_LEN, validate_string_len};

/// How long a pause waits for the ban or withdrawal that holds the lifecycle
/// mutex. The pause is already committed, so a timeout costs only certainty.
const LOCAL_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const REVIEW_EVENTS: u32 = 100;
const EXPIRING_SOON_MINUTES: i64 = 15;
const RESUME_NOTICE: &str = "Resume does not create rules for the events listed here. Their event IDs stay used up, so an attack that is still running under one of them does not come back by itself. That includes an Alertmanager alert that keeps its fingerprint and startsAt. Create a manual mitigation, or have the detector start a new episode with a new event ID.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AutomationState {
    Active,
    Paused,
    /// The state could not be read. Detector bans are refused with `503`.
    Unknown,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AutomationStatus {
    pub state: AutomationState,
    /// Present on `GET /v1/automation`'s 503 when the state could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<ApiErrorCode>,
    /// Changes on every pause and every resume; absent when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_at: Option<Timestamp>,
    /// Who paused; needs the operator role and is omitted below it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_by: Option<String>,
    /// Why; needs the operator role and is omitted below it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl AutomationStatus {
    pub(super) fn unknown() -> Self {
        Self {
            state: AutomationState::Unknown,
            code: None,
            revision: None,
            paused_at: None,
            paused_by: None,
            reason: None,
        }
    }

    fn new(control: AutomationControl, principal: &AuthPrincipal) -> Self {
        let detail = principal.has_role(OperatorRole::Operator);
        Self {
            state: if control.paused {
                AutomationState::Paused
            } else {
                AutomationState::Active
            },
            code: None,
            revision: Some(control.revision),
            paused_at: control.paused_at,
            paused_by: control.paused_by.filter(|_| detail),
            reason: control.reason.filter(|_| detail),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PauseAutomationRequest {
    /// Why. Nonblank, at most 1,024 UTF-8 bytes; stored in the audit log.
    pub reason: String,
    /// Optional revision from `GET /v1/automation`. A different stored revision
    /// answers `409 conflict_automation_revision` and changes nothing.
    #[serde(default)]
    pub expected_revision: Option<i64>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResumeAutomationRequest {
    /// Optional, but nonblank when present; stored in the audit log.
    #[serde(default)]
    pub reason: Option<String>,
    /// Optional revision from `GET /v1/automation`. A different stored revision
    /// answers `409 conflict_automation_revision` and changes nothing.
    #[serde(default)]
    pub expected_revision: Option<i64>,
}

/// Whether the work this controller had already started is finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalDrain {
    /// No ban from before the pause is still running here. A rule committed
    /// before the pause can still be announced or repaired by reconciliation.
    Finished,
    /// The wait ended, the controller lost its fence, or the state changed again.
    Unknown,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AutomationChangeResponse {
    #[serde(flatten)]
    pub automation: AutomationStatus,
    /// False when the POP already was in this state; nothing was written and the
    /// first pause's time, actor and reason stay.
    pub changed: bool,
    /// Always true in a `200`: the state is committed in PostgreSQL and holds
    /// across a restart and a failover. Any other answer confirms nothing.
    pub durable: bool,
    /// Present on a pause.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_drain: Option<LocalDrain>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReviewMitigation {
    pub mitigation_id: Uuid,
    pub victim_ip: String,
    pub expires_at: Timestamp,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AutomationReview {
    #[serde(flatten)]
    pub automation: AutomationStatus,
    /// Ban events that this pause recorded instead of acting on.
    pub paused_events_total: u64,
    /// The newest 100 of them.
    pub paused_events: Vec<PausedEvent>,
    /// Mitigations still active at this POP. Detectors do not extend them
    /// during the pause.
    pub active_mitigations: usize,
    /// Active mitigations that expire within 15 minutes.
    pub expiring_soon: Vec<ReviewMitigation>,
    /// Active mitigations whose detector unban waits for the end of its hold.
    pub deferred_unbans: Vec<ReviewMitigation>,
    /// How many rules of open attacks ended during this pause.
    pub unprotected_attacks_total: u64,
    /// The 100 that ended last. A rule past its deadline counts as ended.
    pub unprotected_attacks: Vec<UnprotectedAttack>,
    /// What resume does not do.
    pub notice: String,
}

/// An open attack (ADR 045) and one rule that it lost, with what a manual
/// mitigation needs.
#[derive(Debug, Serialize, ToSchema)]
pub struct UnprotectedAttack {
    pub event_id: Uuid,
    pub source: String,
    pub victim_ip: String,
    pub vector: String,
    pub opened_at: Timestamp,
    pub mitigation_id: Uuid,
    pub rule_ended_at: Timestamp,
    #[serde(rename = "match")]
    pub match_criteria: crate::domain::MatchCriteria,
    pub action_type: crate::domain::ActionType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
}

impl From<crate::domain::LostRule> for UnprotectedAttack {
    fn from(lost: crate::domain::LostRule) -> Self {
        Self {
            event_id: lost.event_id,
            source: lost.source,
            victim_ip: lost.rule.victim_ip,
            vector: lost.vector,
            opened_at: lost.opened_at,
            mitigation_id: lost.rule.mitigation_id,
            rule_ended_at: lost.rule_ended_at,
            match_criteria: lost.rule.match_criteria,
            action_type: lost.rule.action_type,
            rate_bps: lost.rule.action_params.rate_bps,
        }
    }
}

/// This POP's state, read within `deadline`.
pub(super) async fn read(
    state: &AppState,
    deadline: tokio::time::Instant,
) -> crate::error::Result<AutomationControl> {
    let read = async {
        state
            .repo
            .clone()
            .for_bounded_reads(deadline)?
            .automation_control(&state.settings.pop)
            .await
    };
    tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded))
}

/// Health's view. A failed read is `unknown`, never `active`.
pub(super) async fn observe(
    state: &AppState,
    principal: &AuthPrincipal,
    deadline: tokio::time::Instant,
) -> AutomationStatus {
    match read(state, deadline).await {
        Ok(control) => AutomationStatus::new(control, principal),
        Err(error) => {
            tracing::warn!(%error, "automation pause state read failed");
            AutomationStatus::unknown()
        }
    }
}

/// Read the pause state
///
/// The state of this controller's POP. Readable on a standby controller.
#[utoipa::path(
    get,
    path = "/v1/automation",
    tag = "automation",
    responses(
        (status = 200, description = "Current state", body = AutomationStatus),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Viewer role required"),
        (status = 503, description = "The state could not be read; the body says `unknown` with code `automation_state_unavailable`. Before the handler runs, the answer is an `ErrorResponse`.", body = AutomationStatus)
    )
)]
pub async fn get_automation(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Response, StatusCode> {
    require_role(&principal, OperatorRole::Viewer)?;
    let mut status = observe(
        &state,
        &principal,
        tokio::time::Instant::now() + READ_TIMEOUT,
    )
    .await;
    let status_code = if status.state == AutomationState::Unknown {
        status.code = Some(ApiErrorCode::AutomationStateUnavailable);
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    Ok((status_code, Json(status)).into_response())
}

/// Pause automatic mitigations
///
/// Detector bans at this controller's POP are recorded as `paused` and create or
/// extend nothing until resume. Everything else continues: detector unbans,
/// holds, expiry, reconciliation, lease renewal and manual actions. With
/// `expected_revision`, a different stored revision answers `409` and changes
/// nothing.
#[utoipa::path(
    post,
    path = "/v1/automation/pause",
    tag = "automation",
    request_body = PauseAutomationRequest,
    responses(
        (status = 200, description = "Paused and committed, or already paused", body = AutomationChangeResponse),
        (status = 400, description = "Blank or overlong reason, or a reason with NUL"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Admin role required"),
        (status = 409, description = "The stored revision differs from `expected_revision`; nothing was written or audited (code `conflict_automation_revision`)"),
        (status = 415, description = "The body is not JSON"),
        (status = 422, description = "No reason, or an unknown field such as `pop`"),
        (status = 503, description = "Standby controller or lost fence, or the change could not be confirmed; read GET /v1/automation, then repeat")
    )
)]
pub async fn pause_automation(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(request): Json<PauseAutomationRequest>,
) -> Result<Response, StatusCode> {
    change(
        &state,
        &principal,
        true,
        Some(request.reason),
        request.expected_revision,
    )
    .await
}

/// Resume automatic mitigations
///
/// New detector events act again. Events recorded as `paused` stay used up; read
/// GET /v1/automation/review first. The body is optional. With
/// `expected_revision`, a different stored revision answers `409` and changes
/// nothing.
#[utoipa::path(
    post,
    path = "/v1/automation/resume",
    tag = "automation",
    request_body(content = ResumeAutomationRequest, description = "Optional; omit it, or send JSON with an optional reason and expected_revision"),
    responses(
        (status = 200, description = "Resumed and committed, or already active", body = AutomationChangeResponse),
        (status = 400, description = "Blank or overlong reason, a reason with NUL, or `Content-Type: application/json` with an empty or malformed body"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Admin role required"),
        (status = 409, description = "The stored revision differs from `expected_revision`; nothing was written or audited (code `conflict_automation_revision`)"),
        (status = 415, description = "A body without a JSON content type; omit the body or send JSON"),
        (status = 422, description = "An unknown field"),
        (status = 503, description = "Standby controller or lost fence, or the change could not be confirmed; read GET /v1/automation, then repeat")
    )
)]
pub async fn resume_automation(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    request: axum::extract::Request,
) -> Result<Response, StatusCode> {
    use axum::extract::FromRequest;
    // Only a request without a body and without a content type has no reason.
    // Any other body must be JSON, as on every other route.
    let (parts, body) = request.into_parts();
    let bytes = match axum::body::Bytes::from_request(
        axum::extract::Request::from_parts(parts.clone(), body),
        &(),
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    let (reason, expected_revision) =
        if bytes.is_empty() && !parts.headers.contains_key(axum::http::header::CONTENT_TYPE) {
            (None, None)
        } else {
            let request = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
            match Json::<ResumeAutomationRequest>::from_request(request, &()).await {
                Ok(Json(request)) => (request.reason, request.expected_revision),
                Err(rejection) => return Ok(rejection.into_response()),
            }
        };
    change(&state, &principal, false, reason, expected_revision).await
}

async fn change(
    state: &AppState,
    principal: &AuthPrincipal,
    paused: bool,
    reason: Option<String>,
    expected_revision: Option<i64>,
) -> Result<Response, StatusCode> {
    let actor = require_role(principal, OperatorRole::Admin)?.username;
    match set(state, paused, &actor, reason.as_deref(), expected_revision).await {
        Ok((control, changed, local_drain)) => Ok(Json(AutomationChangeResponse {
            automation: AutomationStatus::new(control, principal),
            changed,
            durable: true,
            local_drain,
        })
        .into_response()),
        Err(error) => Ok(AppError(error).into_response()),
    }
}

async fn set(
    state: &AppState,
    paused: bool,
    actor: &str,
    reason: Option<&str>,
    expected_revision: Option<i64>,
) -> crate::error::Result<(AutomationControl, bool, Option<LocalDrain>)> {
    validate_string_len(actor, "operator_id", MAX_USERNAME_LEN)?;
    if let Some(reason) = reason {
        validate_string_len(reason, "reason", MAX_STRING_LEN)?;
        if reason.trim().is_empty() {
            return Err(PrefixdError::InvalidRequest(
                "reason must contain text and be at most 1024 UTF-8 bytes".into(),
            ));
        }
    }
    let turn = state.fence.begin_turn()?;
    // The lifecycle mutex is not taken before COMMIT: a ban that waits for a
    // speaker must not delay a pause. PostgreSQL decides the order.
    let (control, changed) = state
        .repo
        .clone()
        .for_lifecycle(crate::db::DbBudget::new(None, Duration::ZERO))?
        .set_automation(
            &state.settings.pop,
            paused,
            actor,
            reason,
            expected_revision,
            Some(turn.held()),
        )
        .await
        .map_err(|error| match error {
            error @ (PrefixdError::Database(_) | PrefixdError::DatabaseBudgetExceeded) => {
                tracing::error!(paused, %error, "automation change not confirmed");
                PrefixdError::AutomationStateUnavailable(
                    "the automation change was not confirmed; read GET /v1/automation, then repeat the request",
                )
            }
            error => error,
        })?;
    if changed {
        tracing::warn!(pop = %control.pop, paused, revision = control.revision, %actor,
            "automatic mitigations {}", if paused { "paused" } else { "resumed" });
    }
    crate::scheduler::operations::automation(state, &turn, Some((&control).into()));
    if !paused {
        return Ok((control, changed, None));
    }
    let drain = drain(state, &turn, &control).await;
    Ok((control, changed, Some(drain)))
}

/// Wait for the lifecycle mutex once: whoever held it at the pause is done. Then
/// check that this controller still owns the POP and that the pause still holds.
async fn drain(state: &AppState, turn: &Turn, paused: &AutomationControl) -> LocalDrain {
    let Ok(guard) = tokio::time::timeout(LOCAL_DRAIN_TIMEOUT, state.mitigation_lock.lock()).await
    else {
        return LocalDrain::Unknown;
    };
    drop(guard);
    let current = read(state, tokio::time::Instant::now() + READ_TIMEOUT).await;
    match current {
        Ok(current) if current == *paused && turn.ensure().is_ok() => LocalDrain::Finished,
        _ => LocalDrain::Unknown,
    }
}

/// Review before resume
///
/// What this pause held back, and what is still installed.
#[utoipa::path(
    get,
    path = "/v1/automation/review",
    tag = "automation",
    responses(
        (status = 200, description = "Review of the current pause; no events when active", body = AutomationReview),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Viewer role required"),
        (status = 503, description = "The review could not be read completely")
    )
)]
pub async fn review_automation(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Response, StatusCode> {
    require_role(&principal, OperatorRole::Viewer)?;
    let deadline = tokio::time::Instant::now() + READ_TIMEOUT;
    let reads = async {
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        let pop = &state.settings.pop;
        let control = repo.automation_control(pop).await?;
        let events = if control.paused {
            repo.paused_events(pop, control.revision, REVIEW_EVENTS)
                .await?
        } else {
            Default::default()
        };
        let lost = match control.paused_at.filter(|_| control.paused) {
            Some(paused_at) => {
                let policy =
                    AttackPolicy::new(&state.settings, &*state.correlation_config.read().await);
                repo.lost_rules(pop, &policy, paused_at, state.clock.now(), REVIEW_EVENTS)
                    .await?
            }
            None => Default::default(),
        };
        let active = repo.active_mitigations_for_pop(pop).await?;
        Ok::<_, PrefixdError>((control, events, lost, active))
    };
    let result = tokio::time::timeout_at(deadline, reads)
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded));
    let (control, (total, events), (lost_total, lost), active) = match result {
        Ok(read) => read,
        Err(error) => {
            // A partial review would hide events that resume does not bring back.
            tracing::error!(%error, "automation review read failed");
            return Ok(AppError(PrefixdError::AutomationStateUnavailable(
                "the automation review could not be read; retry",
            ))
            .into_response());
        }
    };
    let soon = state.clock.now() + jiff::SignedDuration::from_mins(EXPIRING_SOON_MINUTES);
    let select = |keep: &dyn Fn(&Mitigation) -> bool| -> Vec<ReviewMitigation> {
        active
            .iter()
            .filter(|mitigation| keep(mitigation))
            .map(|mitigation| ReviewMitigation {
                mitigation_id: mitigation.mitigation_id,
                victim_ip: mitigation.victim_ip.clone(),
                expires_at: mitigation.expires_at,
            })
            .collect()
    };
    Ok(Json(AutomationReview {
        automation: AutomationStatus::new(control, &principal),
        paused_events_total: total,
        paused_events: events,
        active_mitigations: active.len(),
        expiring_soon: select(&|mitigation| mitigation.expires_at <= soon),
        deferred_unbans: select(&|mitigation| mitigation.deferred_by.is_some()),
        unprotected_attacks_total: lost_total,
        unprotected_attacks: lost.into_iter().map(Into::into).collect(),
        notice: RESUME_NOTICE.into(),
    })
    .into_response())
}
