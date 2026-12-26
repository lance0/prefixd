use crate::api::error::{Json, Path};
use axum::{extract::State, http::StatusCode, response::IntoResponse};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::api::auth::AuthPrincipal;
use crate::api::auth::{require_auth, require_role};
use crate::error::PrefixdError;

use super::{MAX_STRING_LEN, MAX_USERNAME_LEN, validate_string_len};

fn validate_cidr(prefix: &str) -> Result<ipnet::IpNet, PrefixdError> {
    crate::config::parse_safelist_prefix(prefix)
        .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))
}

#[derive(Deserialize, ToSchema)]
pub struct AddSafelistRequest {
    #[serde(default)]
    #[allow(
        dead_code,
        reason = "Caller-supplied actor is ignored; request authentication determines the actor"
    )]
    operator_id: String,
    /// IPv4 or IPv6 address or CIDR to protect, without NUL
    prefix: String,
    /// Optional explanation, at most 1,024 UTF-8 bytes without NUL
    #[serde(default)]
    reason: Option<String>,
    /// Digest returned by a protection_loss_unconfirmed refusal.
    confirm_protection_loss: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct AddSafelistResponse {
    /// Live blackholes and overlapping non-host FlowSpec rules on this POP that
    /// this request finished withdrawing with `safelisted after admission`.
    /// Completions by reconciliation or an earlier operation are not listed.
    withdrawn_mitigation_ids: Vec<Uuid>,
    /// Present when the lookup failed, recording the covered intents was not
    /// confirmed, a covered row conflicted or had a malformed destination, or
    /// a saved withdrawal did not finish. The entry is stored either way; saved
    /// requests stay pending for reconciliation.
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawal_error: Option<String>,
}

const NOT_WITHDRAWN: &str =
    "an overlapping mitigation was not confirmed withdrawn; reconciliation retries it";
const RECORDING_UNCONFIRMED: &str = "Safelist saved; withdrawal recording was not confirmed, and this request attempted no deletes. Check active mitigations and pending withdrawals, then repeat the safelist addition for remaining matches.";
const LOOKUP_FAILED: &str = "overlapping mitigation lookup failed; nothing was withdrawn";

/// Map a safelist storage failure to the handler's answer. Only a lost COMMIT
/// reply answers with a coded 500; every other failure keeps the existing
/// status-only answer.
fn storage_failure(
    error: PrefixdError,
    context: &'static str,
) -> Result<axum::response::Response, StatusCode> {
    if matches!(error, PrefixdError::Standby | PrefixdError::FenceLost) {
        return Err(error.status_code());
    }
    super::log_server_error(&error, context);
    if matches!(error, PrefixdError::SafelistCommitUnknown(_)) {
        return Ok((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(super::ErrorResponse::from_error(&error)),
        )
            .into_response());
    }
    Err(StatusCode::INTERNAL_SERVER_ERROR)
}

fn append_withdrawal_error(response: &mut AddSafelistResponse, message: &str) {
    match &mut response.withdrawal_error {
        Some(existing) if existing.contains(message) => {}
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(message);
        }
        None => response.withdrawal_error = Some(message.to_string()),
    }
}

/// Name a covered row that gets no withdrawal intent, in the log and the answer.
fn leave_out(
    response: &mut AddSafelistResponse,
    mitigation_id: Uuid,
    reason: &dyn std::fmt::Display,
) {
    tracing::warn!(target: "prefixd::api::handlers", %mitigation_id, %reason,
        "covered mitigation left out of the safelist withdrawal");
    append_withdrawal_error(response, &format!("mitigation {mitigation_id}: {reason}"));
}

/// Caller holds the lifecycle mutex and has stored the entry. Verifies the
/// binding, reads pending and active rows, and saves all covered intents in one
/// transaction. Any conflict or malformed row is named without stopping others.
async fn record_covered_mitigations(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    prefix: ipnet::IpNet,
    turn: &crate::fence::Turn,
    response: &mut AddSafelistResponse,
) -> Vec<crate::domain::WithdrawalRequest> {
    let binding = match state.verified_speaker_binding() {
        Ok(binding) => binding,
        Err(error) => {
            tracing::error!(target: "prefixd::api::handlers", %prefix, error = %error,
                "overlapping mitigation lookup failed after safelist add; nothing withdrawn");
            append_withdrawal_error(response, LOOKUP_FAILED);
            return Vec::new();
        }
    };
    let looked_up = async {
        let pending = repo.pending_withdrawals(Some(&state.settings.pop)).await?;
        let active = repo
            .active_mitigation_inventory(Some(&state.settings.pop))
            .await?;
        Ok::<_, PrefixdError>((pending, active))
    }
    .await;
    let (pending, active) = match looked_up {
        Ok(found) => found,
        Err(error) => {
            if !matches!(
                error,
                PrefixdError::DatabaseBudgetExceeded
                    | PrefixdError::Standby
                    | PrefixdError::FenceLost
            ) {
                tracing::error!(target: "prefixd::api::handlers", %prefix, error = %error,
                    "overlapping mitigation lookup failed after safelist add; nothing withdrawn");
            }
            append_withdrawal_error(response, LOOKUP_FAILED);
            return Vec::new();
        }
    };
    if turn.ensure().is_err() {
        append_withdrawal_error(response, RECORDING_UNCONFIRMED);
        return Vec::new();
    }
    let pending_ids: std::collections::HashSet<Uuid> = pending
        .iter()
        .map(|request| request.mitigation_id)
        .collect();
    let now = state.clock.now();
    let mut requests = Vec::new();
    for mitigation in &active {
        if mitigation.pop != state.settings.pop
            || !mitigation.is_active()
            || mitigation.expires_at <= now
            || pending_ids.contains(&mitigation.mitigation_id)
        {
            continue;
        }
        // Source-only FlowSpec rows carry no destination to parse or overlap.
        if mitigation.action_type != crate::domain::ActionType::Blackhole
            && mitigation.match_criteria.dst_prefix.is_empty()
        {
            continue;
        }
        let destination = match mitigation.match_criteria.dst_prefix.parse::<ipnet::IpNet>() {
            Ok(destination) => destination,
            Err(_) => {
                leave_out(
                    response,
                    mitigation.mitigation_id,
                    &"invalid stored destination prefix",
                );
                continue;
            }
        };
        let covered = (mitigation.action_type == crate::domain::ActionType::Blackhole
            || destination.prefix_len() < destination.max_prefix_len())
            && (prefix.contains(&destination) || destination.contains(&prefix));
        if !covered {
            continue;
        }
        let request = match crate::domain::safelisted_withdrawal_request(
            mitigation,
            state.is_dry_run(),
            binding,
        ) {
            Ok(request) => request,
            Err(error) => {
                leave_out(response, mitigation.mitigation_id, &error);
                continue;
            }
        };
        if let Err(error) = crate::domain::check_owner_in(&request, &active, now) {
            leave_out(response, mitigation.mitigation_id, &error);
            continue;
        }
        requests.push(request);
    }
    if requests.is_empty() {
        return Vec::new();
    }
    match repo
        .begin_safelisted_withdrawals(&requests, Some(turn.held()))
        .await
    {
        Ok(outcome) => {
            for conflict in outcome.conflicts {
                leave_out(response, conflict.mitigation_id, &conflict.message);
            }
            outcome.stored
        }
        Err(error) => {
            if !matches!(
                error,
                PrefixdError::DatabaseBudgetExceeded
                    | PrefixdError::Standby
                    | PrefixdError::FenceLost
            ) {
                tracing::error!(target: "prefixd::api::handlers", %prefix, error = %error,
                    "failed to record safelisted withdrawals");
            }
            append_withdrawal_error(response, RECORDING_UNCONFIRMED);
            Vec::new()
        }
    }
}

/// Finish each saved intent in its own lifecycle lock turn and budget. A
/// request reconciliation already completed is skipped without claiming it.
async fn finish_recorded_mitigations(
    state: &AppState,
    requests: Vec<crate::domain::WithdrawalRequest>,
    response: &mut AddSafelistResponse,
    turn: &crate::fence::Turn,
) {
    enum Completion {
        Completed(Uuid),
        Settled,
        Failed,
    }
    let sessions = crate::domain::SessionRead::new(&state.settings.blackhole);
    for request in requests {
        if turn.ensure().is_err() {
            append_withdrawal_error(response, NOT_WITHDRAWN);
            break;
        }
        let outcome = {
            let _mitigation_guard = state.mitigation_lock.lock().await;
            if turn.ensure().is_err() {
                Completion::Failed
            } else {
                match super::withdrawal_repo(state) {
                    Err(error) => {
                        tracing::error!(target: "prefixd::api::handlers",
                            mitigation_id = %request.mitigation_id, error = %error,
                            "failed to prepare safelisted withdrawal");
                        Completion::Failed
                    }
                    Ok(repo) => {
                        tracing::warn!(mitigation_id = %request.mitigation_id,
                            operation_id = %request.operation_id,
                            "mitigation destination safelisted after admission; withdrawing");
                        match super::complete_withdrawal(
                            state,
                            repo.as_ref(),
                            &request,
                            turn,
                            &sessions,
                        )
                        .await
                        {
                            Ok(mitigation) => Completion::Completed(mitigation.mitigation_id),
                            Err(PrefixdError::Conflict { message, .. })
                                if message == crate::domain::WITHDRAWAL_NO_LONGER_PENDING =>
                            {
                                // Reconciliation completed it between save and this turn.
                                Completion::Settled
                            }
                            Err(error) => {
                                if !matches!(
                                    error,
                                    PrefixdError::DatabaseBudgetExceeded
                                        | PrefixdError::Standby
                                        | PrefixdError::FenceLost
                                ) {
                                    tracing::error!(target: "prefixd::api::handlers",
                                        mitigation_id = %request.mitigation_id, error = %error,
                                        "failed to withdraw safelisted mitigation");
                                }
                                Completion::Failed
                            }
                        }
                    }
                }
            }
        };
        match outcome {
            Completion::Completed(id) => response.withdrawn_mitigation_ids.push(id),
            Completion::Settled => {}
            Completion::Failed => {
                append_withdrawal_error(response, NOT_WITHDRAWN);
                break;
            }
        }
    }
}

/// List safelisted prefixes
#[utoipa::path(
    get,
    path = "/v1/safelist",
    tag = "safelist",
    responses(
        (status = 200, description = "Safelist entries", body = Vec<crate::db::SafelistEntry>),
        (status = 401, description = "Not authenticated"),
        (status = 500, description = "Safelist could not be read")
    )
)]
pub async fn list_safelist(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let entries = state
        .repo
        .list_safelist()
        .await
        .map_err(super::internal_error)?;
    Ok(Json(entries))
}

/// Add a prefix to the safelist (admin only)
#[utoipa::path(
    post,
    path = "/v1/safelist",
    tag = "safelist",
    request_body = AddSafelistRequest,
    responses(
        (status = 201, description = "Safelist entry created; lists overlapping mitigations this request finished withdrawing and reports incomplete work in withdrawal_error", body = AddSafelistResponse),
        (status = 400, description = "Invalid prefix or a NUL in prefix or reason"),
        (status = 409, description = "Review details.impact and retry with details.digest in confirm_protection_loss. Nothing was saved", body = super::ErrorResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions"),
        (status = 500, description = "Storage error or unknown safelist commit outcome; check the safelist and active mitigations before retrying"),
        (status = 503, description = "Standby, lost controller fence or storage_unavailable when coverage cannot be read", body = super::ErrorResponse)
    )
)]
pub async fn add_safelist(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(req): Json<AddSafelistRequest>,
) -> Result<axum::response::Response, StatusCode> {
    use crate::domain::OperatorRole;
    let operator = require_role(&principal, OperatorRole::Admin)?;
    let operator_id = operator.username;
    let turn = state
        .fence
        .begin_turn()
        .map_err(|error| error.status_code())?;

    if let Err(error) = validate_string_len(&req.prefix, "prefix", MAX_STRING_LEN) {
        return Ok(super::AppError(error).into_response());
    }
    let prefix = match validate_cidr(&req.prefix) {
        Ok(prefix) => prefix,
        Err(error) => return Ok(super::AppError(error).into_response()),
    };
    // A mapped entry would never protect the IPv4 host it names.
    if let Err(message) = crate::domain::refuse_ipv4_mapped(&prefix) {
        return Ok(super::AppError(PrefixdError::InvalidRequest(message)).into_response());
    }
    if let Err(error) =
        validate_string_len(&operator_id, "operator_id", MAX_USERNAME_LEN).and_then(|()| {
            req.reason.as_deref().map_or(Ok(()), |reason| {
                validate_string_len(reason, "reason", MAX_STRING_LEN)
            })
        })
    {
        return Ok(super::AppError(error).into_response());
    }

    let (mut response, saved) = {
        let _mitigation_guard = state.mitigation_lock.lock().await;
        turn.ensure().map_err(|error| error.status_code())?;
        let repo = state
            .repo
            .clone()
            .for_lifecycle(crate::db::DbBudget::new(None, std::time::Duration::ZERO))
            .map_err(|error| {
                tracing::error!(target: "prefixd::api::handlers", error = %error,
                    "add_safelist storage unavailable");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
        match state
            .review_safelist(
                repo.as_ref(),
                &req.prefix,
                prefix,
                req.reason.as_deref(),
                req.confirm_protection_loss.as_deref(),
            )
            .await
        {
            Ok(Some(review)) => {
                turn.ensure().map_err(|error| error.status_code())?;
                return Ok(super::configuration::protection_refused(
                    &review,
                    "nothing saved; review protection loss and retry with details.digest as confirm_protection_loss",
                ));
            }
            Ok(None) => {}
            Err(error) => return Ok(super::AppError(error).into_response()),
        }
        if let Err(error) = repo
            .insert_safelist_fenced(
                &req.prefix,
                &operator_id,
                req.reason.as_deref(),
                turn.held(),
            )
            .await
        {
            return storage_failure(error, "add_safelist");
        }
        tracing::info!(target: "prefixd::api::handlers", prefix = %req.prefix, operator = %operator_id, "safelist entry added");
        let mut response = AddSafelistResponse {
            withdrawn_mitigation_ids: Vec::new(),
            withdrawal_error: None,
        };
        let saved =
            record_covered_mitigations(&state, repo.as_ref(), prefix, &turn, &mut response).await;
        (response, saved)
    };
    finish_recorded_mitigations(&state, saved, &mut response, &turn).await;
    Ok((StatusCode::CREATED, Json(response)).into_response())
}

/// Remove a prefix from the safelist (admin only)
#[utoipa::path(
    delete,
    path = "/v1/safelist/{prefix}",
    tag = "safelist",
    params(
        ("prefix" = String, Path, description = "CIDR prefix to remove")
    ),
    responses(
        (status = 204, description = "Safelist entry removed"),
        (status = 400, description = "Invalid prefix or a NUL in the path prefix"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Prefix not in safelist"),
        (status = 500, description = "Storage error or unknown safelist delete commit outcome; check the safelist before retrying"),
        (status = 503, description = "Standby controller or lost controller fence")
    )
)]
pub async fn remove_safelist(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(prefix): Path<String>,
) -> Result<axum::response::Response, StatusCode> {
    use crate::domain::OperatorRole;
    let operator = require_role(&principal, OperatorRole::Admin)?;
    let operator_id = operator.username;
    if let Err(error) = validate_string_len(&prefix, "prefix", MAX_STRING_LEN) {
        return Ok(super::AppError(error).into_response());
    }
    let turn = state
        .fence
        .begin_turn()
        .map_err(|error| error.status_code())?;

    #[cfg(test)]
    state.safelist_delete_attempted.notify_one();
    let _mitigation_guard = state.mitigation_lock.lock().await;
    #[cfg(test)]
    state.safelist_delete_acquired.notify_one();
    turn.ensure().map_err(|error| error.status_code())?;
    let repo = state
        .repo
        .clone()
        .for_lifecycle(crate::db::DbBudget::new(None, std::time::Duration::ZERO))
        .map_err(|error| {
            tracing::error!(target: "prefixd::api::handlers", error = %error,
                "remove_safelist storage unavailable");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let removed = match repo
        .remove_safelist_fenced(&prefix, &operator_id, turn.held())
        .await
    {
        Ok(removed) => removed,
        Err(error) => return storage_failure(error, "remove_safelist"),
    };
    if removed {
        tracing::info!(target: "prefixd::api::handlers", prefix = %prefix, operator = %operator_id, "safelist entry removed");
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    use crate::AppState;
    use crate::bgp::{
        BlackholeRoute, BlackholeSpeaker, FaultyBlackholes, FlowSpecReader, FlowSpecWriter,
    };
    use crate::config::{BlackholeConfig, OperationMode};
    use crate::db::{MockRepository, RepositoryTrait};
    use crate::domain::{
        ActionParams, ActionType, AttackVector, BlackholeRule, MatchCriteria, Mitigation,
        MitigationIntent, MitigationStatus, SAFELISTED_AFTER_ADMISSION,
    };

    struct Fixture {
        repo: Arc<MockRepository>,
        speaker: Arc<FaultyBlackholes>,
        state: Arc<AppState>,
    }

    fn config() -> BlackholeConfig {
        BlackholeConfig {
            enabled: true,
            next_hop_ipv4: Some("192.0.2.66".parse().unwrap()),
            communities: vec!["64512:1".into()],
            ..Default::default()
        }
    }

    fn fixture(mode: OperationMode) -> Fixture {
        fixture_with_auth(mode, crate::config::AuthMode::None)
    }

    fn fixture_with_auth(mode: OperationMode, auth: crate::config::AuthMode) -> Fixture {
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
        settings.pop = "test".into();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.http.auth.mode = auth;
        if auth == crate::config::AuthMode::Mtls {
            // Router requests stand for requests after native TLS verified the
            // client certificate; the paths are never opened.
            settings.http.tls = Some(crate::config::TlsConfig {
                cert_path: "cert.pem".into(),
                key_path: "key.pem".into(),
                ca_path: Some("ca.pem".into()),
            });
        }
        settings.mode = mode;
        settings.blackhole = config();
        let state = AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        Fixture {
            repo,
            speaker,
            state,
        }
    }

    /// Live blackhole intent at `pop`, created in `origin` mode.
    fn blackhole(ip: &str, pop: &str, origin: OperationMode) -> Mitigation {
        let prefix = ipnet::IpNet::from(ip.parse::<std::net::IpAddr>().unwrap());
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: pop.into(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.to_string(),
                    ..Default::default()
                },
                action_type: ActionType::Blackhole,
                action_params: ActionParams {
                    blackhole: Some(BlackholeRule::from_config(&config(), prefix).unwrap()),
                    ..Default::default()
                },
                ttl_seconds: 600,
                reason: "test".into(),

                unban_hold_seconds: 0,
            },
            ip.into(),
            AttackVector::Unknown,
        );
        mitigation.activate();
        mitigation.origin_mode = Some(origin);
        mitigation
    }

    fn route(mitigation: &Mitigation) -> BlackholeRoute {
        crate::domain::blackhole_rule(mitigation)
            .unwrap()
            .route()
            .unwrap()
    }

    fn flowspec(prefix: &str, pop: &str, origin: OperationMode) -> Mitigation {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: Some("prefix-owner".into()),
                service_id: None,
                pop: pop.into(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 600,
                reason: "test".into(),

                unban_hold_seconds: 0,
            },
            prefix.into(),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        mitigation.origin_mode = Some(origin);
        mitigation
    }

    impl Fixture {
        /// Persist `mitigation`; an enforced row's route is also on the speaker.
        async fn live(&self, mitigation: &Mitigation) {
            self.repo.insert_mitigation(mitigation).await.unwrap();
            if !mitigation.is_dry_run_origin() && mitigation.pop == "test" {
                if mitigation.action_type == ActionType::Blackhole {
                    self.speaker
                        .inner
                        .announce_blackhole(&route(mitigation), crate::fence::fixture::auth())
                        .await
                        .unwrap();
                } else {
                    self.speaker
                        .inner
                        .announce(
                            &crate::domain::mitigation_rule(mitigation).unwrap(),
                            crate::fence::fixture::auth(),
                        )
                        .await
                        .unwrap();
                }
            }
        }

        async fn safelist(&self, prefix: &str) -> (StatusCode, serde_json::Value) {
            let response = crate::api::create_test_router(self.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/safelist")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({"prefix": prefix, "reason": "resolver"}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
            )
        }

        async fn status(&self, mitigation: &Mitigation) -> MitigationStatus {
            self.repo
                .get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status
        }

        async fn audit(&self, mitigation: &Mitigation) -> crate::observability::AuditEntry {
            self.repo
                .list_audit(&crate::db::ListParams {
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_iter()
                .find(|entry| {
                    entry.action == "withdraw"
                        && entry.target_id.as_deref() == Some(&mitigation.mitigation_id.to_string())
                })
                .unwrap()
        }
    }

    fn ids(body: &serde_json::Value) -> Vec<String> {
        let mut ids: Vec<String> = body["withdrawn_mitigation_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id.as_str().unwrap().to_string())
            .collect();
        ids.sort();
        ids
    }

    #[tokio::test]
    async fn safelisting_a_host_withdraws_its_live_blackhole() {
        let fx = fixture(OperationMode::Enforced);
        let victim = blackhole("203.0.113.10", "test", OperationMode::Enforced);
        fx.live(&victim).await;
        let (status, body) = fx.safelist("203.0.113.10/32").await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(ids(&body), [victim.mitigation_id.to_string()]);
        assert!(body.get("withdrawal_error").is_none());
        assert_eq!(fx.status(&victim).await, MitigationStatus::Withdrawn);
        assert_eq!(fx.speaker.deletes.load(SeqCst), 1);
        assert!(fx.speaker.routes().await.is_empty());
        // Audited as a system withdrawal with its reason and operation ID.
        let entry = fx.audit(&victim).await;
        let alert = fx
            .state
            .alerting
            .read()
            .await
            .lock_notified()
            .pop()
            .unwrap();
        assert_eq!(alert.actor_type.as_deref(), Some(entry.actor_type.as_str()));
        assert_eq!(alert.actor_id, entry.actor_id);
        assert!(matches!(
            entry.actor_type,
            crate::observability::ActorType::System
        ));
        assert_eq!(entry.details["reason"], SAFELISTED_AFTER_ADMISSION);
        assert!(entry.details["operation_id"].is_string());
    }

    #[tokio::test]
    async fn safelisting_inside_a_destination_prefix_withdraws_the_whole_rule() {
        for (destination, protected, outside) in [
            ("203.0.112.0/22", "203.0.113.10/32", "203.0.116.0/22"),
            ("2001:db8::/64", "2001:db8::abcd/128", "2001:db8:0:1::/64"),
        ] {
            let fx = fixture(OperationMode::Enforced);
            let affected = flowspec(destination, "test", OperationMode::Enforced);
            let unaffected = flowspec(outside, "test", OperationMode::Enforced);
            let foreign = flowspec(destination, "other-pop", OperationMode::Enforced);
            let host = flowspec(protected, "test", OperationMode::Enforced);
            for mitigation in [&affected, &unaffected, &foreign, &host] {
                fx.live(mitigation).await;
            }
            let mut unknown = crate::domain::mitigation_rule(&affected).unwrap();
            unknown.nlri.dst_ports = vec![123];
            fx.speaker
                .inner
                .announce(&unknown, crate::fence::fixture::auth())
                .await
                .unwrap();
            let (status, body) = fx.safelist(protected).await;
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(ids(&body), [affected.mitigation_id.to_string()]);
            assert!(body.get("withdrawal_error").is_none());
            assert_eq!(fx.status(&affected).await, MitigationStatus::Withdrawn);
            for mitigation in [&unaffected, &foreign, &host] {
                assert_eq!(fx.status(mitigation).await, MitigationStatus::Active);
            }
            let retained = fx.speaker.inner.list_active().await.unwrap();
            assert_eq!(retained.len(), 3);
            assert!(
                retained
                    .iter()
                    .any(|rule| rule.nlri_hash() == unknown.nlri_hash())
            );
            assert!(retained.iter().all(|rule| {
                rule.nlri_hash()
                    != crate::domain::mitigation_rule(&affected)
                        .unwrap()
                        .nlri_hash()
            }));
            let audit = fx.audit(&affected).await;
            assert_eq!(audit.details["reason"], SAFELISTED_AFTER_ADMISSION);
            assert_eq!(fx.speaker.flowspec_adds.load(SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn destination_prefix_foreign_owner_keeps_exact_pending_withdrawal() {
        let fx = fixture(OperationMode::Enforced);
        let mut affected = flowspec("203.0.112.0/22", "test", OperationMode::Enforced);
        affected.action_params.injection_owner = "prefixd-test".into();
        affected.scope_hash = affected.match_criteria.compute_scope_hash();
        fx.repo.insert_mitigation(&affected).await.unwrap();
        let own_rule = crate::domain::mitigation_rule(&affected).unwrap();
        let mut foreign_rule = own_rule.clone();
        foreign_rule.owner = "another-controller".into();
        fx.speaker
            .inner
            .announce_leased(&foreign_rule, 90, crate::fence::fixture::auth())
            .await
            .unwrap();

        let (status, body) = fx.safelist("203.0.113.10").await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(ids(&body).is_empty());
        assert!(body["withdrawal_error"].is_string());
        let pending = fx.repo.pending_withdrawals(None).await.unwrap();
        let [request] = pending.as_slice() else {
            panic!("one pending withdrawal")
        };
        assert_eq!(
            serde_json::to_value(request.flowspec_rule().unwrap()).unwrap(),
            serde_json::to_value(&own_rule).unwrap(),
        );
        assert_eq!(request.reason, SAFELISTED_AFTER_ADMISSION);
        let retained_rules = fx.speaker.inner.list_active().await.unwrap();
        assert_eq!(retained_rules.len(), 1);
        assert_eq!(retained_rules[0].owner, foreign_rule.owner);
        assert_eq!(retained_rules[0].nlri_hash(), foreign_rule.nlri_hash());

        // Another insertion cannot replace the failed operation or split the rule.
        let (_, retried_body) = fx.safelist("203.0.113.0/24").await;
        assert!(ids(&retried_body).is_empty());
        let retained = fx.repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(retained[0].operation_id, request.operation_id);
        assert_eq!(retained[0].rule_json, request.rule_json);
        assert_eq!(retained[0].actor, "safelist-recheck");
        assert_eq!(fx.speaker.flowspec_adds.load(SeqCst), 0);

        fx.speaker
            .inner
            .withdraw(&foreign_rule, crate::fence::fixture::turn())
            .await
            .unwrap();
        fx.speaker
            .inner
            .announce_leased(&own_rule, 90, crate::fence::fixture::auth())
            .await
            .unwrap();
        crate::domain::execute_withdrawal(
            fx.repo.as_ref(),
            fx.speaker.as_ref(),
            false,
            request,
            None,
            crate::bgp::RetryPolicy::Durable,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap();
        assert_eq!(fx.status(&affected).await, MitigationStatus::Withdrawn);
        assert!(fx.speaker.inner.list_active().await.unwrap().is_empty());
        assert_eq!(
            fx.audit(&affected).await.details["operation_id"],
            request.operation_id.to_string()
        );
    }

    #[tokio::test]
    async fn covering_prefix_withdraws_every_blackhole_inside_and_nothing_outside() {
        let fx = fixture(OperationMode::Enforced);
        let first = blackhole("203.0.113.1", "test", OperationMode::Enforced);
        let second = blackhole("203.0.113.254", "test", OperationMode::Enforced);
        let outside = blackhole("198.51.100.1", "test", OperationMode::Enforced);
        for mitigation in [&first, &second, &outside] {
            fx.live(mitigation).await;
        }
        let (status, body) = fx.safelist("203.0.113.0/24").await;
        assert_eq!(status, StatusCode::CREATED);
        let mut expected = vec![
            first.mitigation_id.to_string(),
            second.mitigation_id.to_string(),
        ];
        expected.sort();
        assert_eq!(ids(&body), expected);
        assert!(fx.status(&outside).await.is_active());
        assert_eq!(fx.speaker.routes().await, [route(&outside)]);
        assert_eq!(fx.speaker.deletes.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn foreign_pop_blackhole_is_untouched() {
        let fx = fixture(OperationMode::Enforced);
        let foreign = blackhole("203.0.113.10", "other-pop", OperationMode::Enforced);
        fx.live(&foreign).await;
        let (status, body) = fx.safelist("203.0.113.0/24").await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(ids(&body).is_empty());
        assert!(fx.status(&foreign).await.is_active());
        assert!(fx.repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert_eq!(fx.speaker.deletes.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn lookup_failure_stores_the_entry_and_withdraws_nothing() {
        let fx = fixture(OperationMode::Enforced);
        let victim = blackhole("203.0.113.10", "test", OperationMode::Enforced);
        fx.live(&victim).await;
        fx.repo.fail_active_reads.store(true, SeqCst);
        let (status, body) = fx.safelist("203.0.113.10/32").await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(ids(&body).is_empty());
        assert!(
            body["withdrawal_error"]
                .as_str()
                .unwrap()
                .contains("nothing was withdrawn")
        );
        assert!(fx.repo.is_safelisted("203.0.113.10").await.unwrap());
        fx.repo.fail_active_reads.store(false, SeqCst);
        assert!(fx.status(&victim).await.is_active());
        assert!(fx.repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert_eq!(fx.speaker.deletes.load(SeqCst), 0);
        assert_eq!(fx.speaker.routes().await, [route(&victim)]);
    }

    #[tokio::test]
    async fn dry_run_blackholes_are_retired_without_an_rpc() {
        // A simulation under an enforced controller, and any row in dry-run mode.
        for mode in [OperationMode::Enforced, OperationMode::DryRun] {
            let fx = fixture(mode);
            let simulated = blackhole("203.0.113.10", "test", OperationMode::DryRun);
            fx.live(&simulated).await;
            let (status, body) = fx.safelist("203.0.113.10").await;
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(ids(&body), [simulated.mitigation_id.to_string()]);
            assert_eq!(fx.status(&simulated).await, MitigationStatus::Withdrawn);
            assert_eq!(fx.speaker.deletes.load(SeqCst), 0);
            assert_eq!(
                fx.audit(&simulated).await.details["reason"],
                SAFELISTED_AFTER_ADMISSION
            );
        }
    }

    #[tokio::test]
    async fn failed_delete_keeps_immutable_intent_and_is_never_reannounced() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let fx = fixture(OperationMode::Enforced);
        let victim = blackhole("203.0.113.10", "test", OperationMode::Enforced);
        fx.live(&victim).await;
        fx.speaker.withdraw_fault.store(1, SeqCst);
        let (status, body) = fx.safelist("203.0.113.10/32").await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(ids(&body).is_empty());
        assert!(body["withdrawal_error"].is_string());
        let [request] = fx
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(request.mitigation_id, victim.mitigation_id);
        assert_eq!(
            (request.actor_type.as_str(), request.actor.as_str()),
            ("system", "safelist-recheck")
        );
        assert_eq!(request.reason, SAFELISTED_AFTER_ADMISSION);
        let reconciler = crate::scheduler::ReconciliationLoop::new(
            fx.state.repo.clone(),
            fx.state.announcer.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(fx.state.clone());
        // While the delete keeps failing, the same intent stays pending and nothing is added.
        let _ = reconciler.reconcile().await;
        let [retained] = fx
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(retained.operation_id, request.operation_id);
        assert_eq!(retained.reason, request.reason);
        assert_eq!(fx.speaker.adds.load(SeqCst), 0);
        // The retry completes the original operation.
        fx.speaker.withdraw_fault.store(0, SeqCst);
        reconciler.reconcile().await.unwrap();
        assert_eq!(fx.status(&victim).await, MitigationStatus::Withdrawn);
        assert!(fx.speaker.routes().await.is_empty());
        assert_eq!(fx.speaker.adds.load(SeqCst), 0);
        let entry = fx.audit(&victim).await;
        assert_eq!(
            entry.details["operation_id"],
            request.operation_id.to_string()
        );
        assert_eq!(entry.details["reason"], SAFELISTED_AFTER_ADMISSION);
    }

    /// Every covered intent is recorded before the first delete. After the
    /// first failed delete no further speaker call is made, and reconciliation
    /// completes the remaining saved requests with their original operations.
    #[tokio::test]
    async fn after_one_failed_delete_the_rest_are_left_to_reconciliation() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let fx = fixture(OperationMode::Enforced);
        let victims = [
            blackhole("203.0.113.1", "test", OperationMode::Enforced),
            blackhole("203.0.113.2", "test", OperationMode::Enforced),
            blackhole("203.0.113.3", "test", OperationMode::Enforced),
        ];
        for victim in &victims {
            fx.live(victim).await;
        }
        fx.speaker.withdraw_fault.store(1, SeqCst);
        let (status, body) = fx.safelist("203.0.113.0/24").await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(ids(&body).is_empty());
        assert!(body["withdrawal_error"].is_string());
        // Without the deferral every row would cost its own failed delete.
        assert_eq!(fx.speaker.deletes.load(SeqCst), 1);
        let pending = fx.repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), victims.len(), "every intent is recorded");
        for victim in &victims {
            assert!(fx.status(victim).await.is_active());
        }

        fx.speaker.withdraw_fault.store(0, SeqCst);
        crate::scheduler::ReconciliationLoop::new(
            fx.state.repo.clone(),
            fx.state.announcer.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(fx.state.clone())
        .reconcile()
        .await
        .unwrap();
        for victim in &victims {
            assert_eq!(fx.status(victim).await, MitigationStatus::Withdrawn);
            let request = pending
                .iter()
                .find(|request| request.mitigation_id == victim.mitigation_id)
                .unwrap();
            assert_eq!(
                fx.audit(victim).await.details["operation_id"],
                request.operation_id.to_string()
            );
        }
        assert!(fx.speaker.routes().await.is_empty());
        assert_eq!(fx.speaker.adds.load(SeqCst), 0);
    }

    /// The lifecycle lock is free between saving and finishing, so
    /// reconciliation can complete a saved request first. That is neither an
    /// error nor this request's completion, and the next rows still finish.
    #[tokio::test]
    async fn a_request_reconciliation_already_completed_is_skipped_silently() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let fx = fixture(OperationMode::Enforced);
        let turn = fx.state.fence.begin_turn().unwrap();
        let mut requests = Vec::new();
        let first = blackhole("203.0.113.1", "test", OperationMode::Enforced);
        let second = blackhole("203.0.113.2", "test", OperationMode::Enforced);
        for victim in [&first, &second] {
            fx.live(victim).await;
            requests.push(
                crate::domain::request_safelisted_withdrawal(
                    fx.repo.as_ref(),
                    false,
                    victim,
                    None,
                    &turn,
                )
                .await
                .unwrap(),
            );
            if requests.len() == 1 {
                crate::scheduler::ReconciliationLoop::new(
                    fx.state.repo.clone(),
                    fx.state.announcer.clone(),
                    30,
                    false,
                    fx.state.fence.clone(),
                )
                .with_app_state(fx.state.clone())
                .reconcile()
                .await
                .unwrap();
                assert_eq!(fx.status(&first).await, MitigationStatus::Withdrawn);
            }
        }
        let mut response = super::AddSafelistResponse {
            withdrawn_mitigation_ids: Vec::new(),
            withdrawal_error: None,
        };
        super::finish_recorded_mitigations(&fx.state, requests, &mut response, &turn).await;
        assert_eq!(response.withdrawal_error, None);
        assert_eq!(response.withdrawn_mitigation_ids, [second.mitigation_id]);
        assert_eq!(fx.speaker.deletes.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn standby_refuses_safelist_add_and_withdraws_nothing() {
        let fx = fixture(OperationMode::Enforced);
        let victim = blackhole("203.0.113.10", "test", OperationMode::Enforced);
        fx.live(&victim).await;
        let fx = Fixture {
            state: fx
                .state
                .with_fence(Arc::new(crate::fence::ControllerFence::new(false)))
                .unwrap(),
            ..fx
        };
        let (status, _) = fx.safelist("203.0.113.10/32").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!fx.repo.is_safelisted("203.0.113.10").await.unwrap());
        assert!(fx.status(&victim).await.is_active());
        assert_eq!(fx.speaker.deletes.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn safelist_delete_requires_admin_and_records_the_authenticated_actor() {
        use crate::api::create_test_router;
        use crate::config::AuthMode;
        use crate::domain::TokenScope;

        async fn delete(app: axum::Router, prefix: &str, token: Option<&str>) -> StatusCode {
            let uri = format!("/v1/safelist/{}", prefix.replace('/', "%2F"));
            let mut request = Request::builder().method("DELETE").uri(uri);
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            app.oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        }

        async fn viewer_session(fx: &Fixture, app: &axum::Router) -> String {
            use argon2::{Argon2, PasswordHasher};
            let hash = Argon2::default()
                .hash_password_with_salt(b"safelist-viewer-password", b"safelist-viewer")
                .unwrap()
                .to_string();
            fx.repo
                .create_operator(
                    "safelist-viewer",
                    &hash,
                    crate::domain::OperatorRole::Viewer,
                    None,
                    &crate::domain::AccessWriter::LocalCli,
                )
                .await
                .unwrap();
            let login = app
                .clone()
                .oneshot(
                    Request::post("/v1/auth/login")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "username": "safelist-viewer",
                                "password": "safelist-viewer-password"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login.status(), StatusCode::OK);
            login.headers()["set-cookie"]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned()
        }

        async fn remove_audit(fx: &Fixture) -> crate::observability::AuditEntry {
            fx.repo
                .list_audit(&crate::db::ListParams {
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_iter()
                .find(|entry| entry.action == "safelist_remove")
                .expect("safelist_remove audit")
        }

        let fx = fixture(OperationMode::Enforced);
        fx.repo
            .insert_safelist("203.0.113.10/32", "seed", Some("seed"))
            .await
            .unwrap();
        assert_eq!(
            delete(
                create_test_router(fx.state.clone()),
                "203.0.113.10/32",
                None
            )
            .await,
            StatusCode::NO_CONTENT
        );
        let audit = remove_audit(&fx).await;
        assert_eq!(audit.actor_id.as_deref(), Some("anonymous"));
        assert_eq!(audit.target_id.as_deref(), Some("203.0.113.10/32"));
        assert_eq!(audit.details, serde_json::json!({"reason": null}));

        let fx = fixture_with_auth(OperationMode::Enforced, AuthMode::Mtls);
        fx.repo
            .insert_safelist("203.0.113.20/32", "seed", Some("seed"))
            .await
            .unwrap();
        assert_eq!(
            delete(
                create_test_router(fx.state.clone()),
                "203.0.113.20/32",
                None
            )
            .await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            remove_audit(&fx).await.actor_id.as_deref(),
            Some("mtls-client")
        );

        let fx = fixture_with_auth(OperationMode::Enforced, AuthMode::Credentials);
        fx.repo
            .insert_safelist("203.0.113.30/32", "seed", Some("seed"))
            .await
            .unwrap();
        let operator_token =
            fx.repo
                .mint_token_for_test("operator-token", TokenScope::Operator, None);
        let admin_token = fx
            .repo
            .mint_token_for_test("admin-token", TokenScope::Admin, None);
        let ingest_token =
            fx.repo
                .mint_token_for_test("ingest-token", TokenScope::Ingest, Some("detector"));
        let app = create_test_router(fx.state.clone());
        let viewer_cookie = viewer_session(&fx, &app).await;
        assert_eq!(
            delete(app.clone(), "203.0.113.30/32", None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            delete(app.clone(), "203.0.113.30/32", Some(&ingest_token)).await,
            StatusCode::FORBIDDEN
        );
        let viewer = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/v1/safelist/203.0.113.30%2F32")
                    .header("cookie", viewer_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(viewer.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            delete(app.clone(), "203.0.113.30/32", Some(&operator_token)).await,
            StatusCode::FORBIDDEN
        );
        assert!(
            fx.repo
                .list_audit(&crate::db::ListParams {
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap()
                .iter()
                .all(|entry| entry.action != "safelist_remove"),
            "a refused delete wrote an audit row"
        );
        assert!(fx.repo.is_safelisted("203.0.113.30").await.unwrap());
        assert_eq!(
            delete(app, "203.0.113.30/32", Some(&admin_token)).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            remove_audit(&fx).await.actor_id.as_deref(),
            Some("token:admin-token")
        );
        assert!(!fx.repo.is_safelisted("203.0.113.30").await.unwrap());
    }

    #[test]
    fn test_validate_cidr_accepts_valid_values() {
        assert!(super::validate_cidr("203.0.113.0/24").is_ok());
        assert!(super::validate_cidr("2001:db8::/64").is_ok());
        assert!(super::validate_cidr("203.0.113.10").is_ok());
        assert!(super::validate_cidr("203.0.113.0/08").is_ok());
        assert!(super::validate_cidr("2001:db8::/0").is_ok());
    }

    #[test]
    fn test_validate_cidr_rejects_invalid_masks() {
        assert!(super::validate_cidr("203.0.113.0/33").is_err());
        assert!(super::validate_cidr("2001:db8::/129").is_err());
        assert!(super::validate_cidr("203.0.113.0/not-a-mask").is_err());
    }

    #[test]
    fn test_validate_cidr_rejects_ipv6_length_with_leading_zero() {
        for bad in ["2001:db8::/032", "2001:db8::/03", "2001:db8::/00"] {
            assert!(super::validate_cidr(bad).is_err(), "{bad}");
        }
        assert!(super::validate_cidr("2001:db8::/32").is_ok());
    }
}
