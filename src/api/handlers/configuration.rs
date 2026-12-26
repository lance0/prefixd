use crate::api::error::Json;
use axum::{
    Extension,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

use super::observe::{SwitchReport, audit_mode_changes, read_live_rules, report_switches};
use super::{AppError, ErrorResponse};
use crate::AppState;
use crate::api::auth::AuthPrincipal;
use crate::api::auth::{require_auth, require_role};
use crate::config::{ConfigReadFailure, ConfigWriteError, ConfirmedTakeover};
use crate::error::{ApiErrorCode, PrefixdError};
use crate::fence::Turn;
use crate::state::{ConfigRevisionError, ReloadError};

/// A validation refusal: every per-error message and key path stays under
/// `details.errors`, with one `validation_failed` code and a fixed message.
pub(super) fn validation_failed(errors: Vec<String>) -> Response {
    (
        ApiErrorCode::ValidationFailed.status(),
        Json(
            ErrorResponse::new(ApiErrorCode::ValidationFailed, "validation failed")
                .with_details(serde_json::json!({ "errors": errors })),
        ),
    )
        .into_response()
}

fn revision_required() -> Response {
    validation_failed(vec!["revision is required".into()])
}

fn config_revision_refused(section: &'static str, error: ConfigRevisionError) -> Response {
    match error {
        ConfigRevisionError::Conflict(reason) => (
            ApiErrorCode::ConflictConfigRevision.status(),
            Json(
                ErrorResponse::new(ApiErrorCode::ConflictConfigRevision, reason.message())
                    .with_details(serde_json::json!({ "reason": reason.as_str() })),
            ),
        )
            .into_response(),
        ConfigRevisionError::Storage(failure) => {
            tracing::error!(target: "prefixd::api::handlers", section, failure = %failure, "configuration revision check failed");
            let message = match failure {
                ConfigReadFailure::Missing => {
                    "configuration file is missing; restore the file or reload the configuration"
                }
                _ => "configuration could not be checked; nothing was saved",
            };
            (
                ApiErrorCode::InternalError.status(),
                Json(ErrorResponse::new(ApiErrorCode::InternalError, message)),
            )
                .into_response()
        }
    }
}

fn config_save_failed(section: &'static str, error: &anyhow::Error) -> Response {
    tracing::error!(target: "prefixd::api::handlers", section, error = %error, "failed to save configuration");
    (
        ApiErrorCode::InternalError.status(),
        Json(ErrorResponse::new(
            ApiErrorCode::InternalError,
            "configuration could not be saved; the configuration was not changed",
        )),
    )
        .into_response()
}

fn config_write_refused(section: &'static str, error: ConfigWriteError) -> Response {
    match error {
        ConfigWriteError::TooLarge => validation_failed(vec![error.to_string()]),
        ConfigWriteError::Failed(error) => config_save_failed(section, &error),
    }
}

#[derive(Default, Deserialize, ToSchema)]
pub struct ReloadRequest {
    /// Digest from the last protection_loss_unconfirmed response.
    confirm_protection_loss: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ReloadResponse {
    protection: crate::config::protection::Impact,
    /// Reloaded configuration sections
    reloaded: Vec<String>,
    /// `prefixd.yaml` keys that differ from the running config but take effect only after a restart
    restart_required: Vec<String>,
    /// Playbooks that enforced before this reload and now only observe. The file
    /// is the operator's own edit, so a mode change alone does not block reload.
    observe_switches: Vec<SwitchReport>,
    /// The file switched more than one playbook or also changed others, so
    /// `observe_switches` may lack a playbook or something that takes over.
    observe_switches_incomplete: bool,
    /// Limit issues for the running limits and issues the next start would
    /// only warn about, each reported once; a next-start issue whose text the
    /// running limits already report is not repeated. Also one warning per
    /// enforced playbook that drops all traffic to an address for `unknown`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    /// Reload timestamp
    timestamp: String,
}

pub(super) fn protection_refused(
    review: &crate::ProtectionReview,
    message: &'static str,
) -> Response {
    let code = ApiErrorCode::ProtectionLossUnconfirmed;
    (
        code.status(),
        Json(ErrorResponse::new(code, message).with_details(serde_json::json!(review))),
    )
        .into_response()
}

async fn audit_reload(
    state: &AppState,
    operator: &str,
    confirmed: bool,
    result: &Result<crate::ReloadReport, ReloadError>,
) {
    use crate::config::protection::Impact;
    use crate::observability::{ActorType, AuditEntry};
    let counts = |impact: &Impact| serde_json::json!({"ipv4":impact.ipv4, "ipv6":impact.ipv6});
    let (outcome, proposed, applied) = match result {
        Ok(report) => (
            "applied",
            Some(counts(&report.protection)),
            counts(&report.protection),
        ),
        Err(ReloadError::Unconfirmed(review)) => (
            "refused",
            Some(counts(&review.impact)),
            counts(&Impact::default()),
        ),
        Err(_) => ("failed", None, counts(&Impact::default())),
    };
    let confirmed = confirmed && result.is_ok();
    let details = serde_json::json!({ "outcome":outcome, "confirmed":confirmed, "proposed":proposed, "applied":applied });
    tracing::info!(%operator, %details, "configuration reload protection changes");
    let entry = AuditEntry::new(
        ActorType::Operator,
        Some(operator.into()),
        "config.reload",
        Some("config"),
        None,
        details,
    );
    // Bound PostgreSQL lock waits too: a cancelled query must not leave
    // the pool waiting for a locked audit table. COMMIT can still be ambiguous.
    let start = tokio::time::Instant::now();
    let deadline = start + std::time::Duration::from_secs(1);
    let budget = crate::db::DbBudget::new(Some(start..deadline), std::time::Duration::ZERO);
    let write = async {
        let repo = state.repo.clone().for_lifecycle(budget)?;
        repo.insert_audit(&entry).await?;
        if let Ok(report) = result {
            audit_mode_changes(repo.as_ref(), operator, &report.mode_changes).await;
        }
        Ok::<_, PrefixdError>(())
    };
    match tokio::time::timeout_at(deadline, write).await {
        Err(_) | Ok(Err(PrefixdError::DatabaseBudgetExceeded)) => {
            tracing::warn!("configuration reload audit timed out");
        }
        Ok(Err(error)) => tracing::warn!(%error, "failed to audit configuration reload"),
        Ok(Ok(())) => {}
    }
}

/// Reload inventory, playbooks, correlation and alerting from disk, all or nothing (admin only)
#[utoipa::path(
    post,
    path = "/v1/config/reload",
    tag = "config",
    request_body = Option<ReloadRequest>,
    responses(
        (status = 200, description = "Reloaded sections and restart-required keys", body = ReloadResponse),
        (status = 400, description = "Invalid confirmation request", body = ErrorResponse),
        (status = 409, description = "Protection loss requires review. Nothing reloaded. See ProtectionReview in details", body = ErrorResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Admin role required"),
        (status = 422, description = "A required file is missing or a configuration file is unreadable or invalid; running configuration unchanged", body = ErrorResponse),
        (status = 500, description = "Reload failed; running configuration unchanged", body = ErrorResponse),
        (status = 503, description = "Standby, fence lost or coverage unknown; running configuration unchanged", body = ErrorResponse)
    )
)]
pub async fn reload_config(
    State(state): State<Arc<AppState>>,
    Extension(turn): Extension<Turn>,
    principal: AuthPrincipal,
    body: axum::body::Bytes,
) -> Result<Response, StatusCode> {
    use crate::domain::OperatorRole;
    let operator = require_role(&principal, OperatorRole::Admin)?;

    let request = if body.is_empty() {
        ReloadRequest::default()
    } else {
        // Serde also accepts positional arrays for structs. Only objects
        // may carry approval; keep legacy null and unrelated fields inert.
        match serde_json::from_slice::<Option<ReloadRequest>>(&body) {
            Ok(None) => ReloadRequest::default(),
            Ok(Some(request)) if body.trim_ascii_start().starts_with(b"{") => request,
            _ => {
                return Ok(validation_failed(vec![
                    "expected null or a JSON object with optional confirm_protection_loss".into(),
                ]));
            }
        }
    };
    let confirmation = request.confirm_protection_loss.as_deref();
    let result = state.reload_config_in(&turn, confirmation).await;
    if !matches!(
        result,
        Err(ReloadError::Internal(
            PrefixdError::Standby | PrefixdError::FenceLost
        ))
    ) {
        audit_reload(&state, &operator.username, confirmation.is_some(), &result).await;
    }
    match result {
        Ok(report) => {
            crate::observability::CONFIG_RELOADS
                .with_label_values(&["success"])
                .inc();
            let live = read_live_rules(&state, &report.observe_switches).await;
            Ok(Json(ReloadResponse {
                protection: report.protection,
                reloaded: report.reloaded,
                restart_required: report.restart_required,
                observe_switches: report_switches(report.observe_switches, &[], live.as_deref()),
                observe_switches_incomplete: report.observe_switches_incomplete,
                warnings: report.warnings,
                timestamp: crate::time::rfc3339(jiff::Timestamp::now()),
            })
            .into_response())
        }
        Err(e) => {
            let outcome = if let ReloadError::Unconfirmed(review) = &e {
                tracing::warn!(
                    reason = review.reason,
                    stale = review.stale,
                    "configuration reload requires protection review"
                );
                "refused"
            } else {
                tracing::error!(target: "prefixd::api::handlers", error = %e, "reload_config failed");
                "error"
            };
            crate::observability::CONFIG_RELOADS
                .with_label_values(&[outcome])
                .inc();
            let (status, code) = match e {
                ReloadError::Unconfirmed(review) => {
                    return Ok(protection_refused(
                        &review,
                        "nothing reloaded; review the loss and retry with details.digest as confirm_protection_loss, or restore inventory.yaml and reload to apply the other edits",
                    ));
                }
                ReloadError::Internal(
                    e @ (PrefixdError::Standby
                    | PrefixdError::FenceLost
                    | PrefixdError::StorageUnavailable
                    | PrefixdError::InvalidStoredSafelist),
                ) => {
                    return Ok(AppError(e).into_response());
                }
                ReloadError::Invalid { .. } => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ApiErrorCode::ConfigInvalid,
                ),
                ReloadError::Internal(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiErrorCode::InternalError,
                ),
            };
            Ok((status, Json(ErrorResponse::new(code, e.public_message()))).into_response())
        }
    }
}

// Config read-only endpoints

#[derive(Serialize, ToSchema)]
pub struct ConfigSettingsResponse {
    #[schema(value_type = std::collections::HashMap<String, serde_json::Value>)]
    settings: serde_json::Value,
    loaded_at: String,
}

#[utoipa::path(
    get,
    path = "/v1/config/settings",
    tag = "config",
    responses(
        (status = 200, description = "Running config (allowlist-redacted)", body = ConfigSettingsResponse)
    )
)]
pub async fn get_config_settings(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let s = &state.settings;

    // Allowlist: only expose operationally useful, non-sensitive fields.
    // New fields must be explicitly added here to avoid accidental leaks.
    let mut settings = serde_json::json!({
        "pop": s.pop,
        "mode": s.mode,
        "http": {
            "listen": s.http.listen,
            "auth": { "mode": s.http.auth.mode },
            "rate_limit": s.http.rate_limit,
            "cors_origin": s.http.cors_origin,
        },
        "bgp": {
            "mode": s.bgp.mode,
            "local_asn": s.bgp.local_asn,
            "default_scope": s.bgp.default_scope,
            "vpn_scopes": s.bgp.vpn_scopes,
            "neighbors": s.bgp.neighbors.iter().map(|n| serde_json::json!({
                "name": n.name,
                "address": n.address,
                "peer_asn": n.peer_asn,
                "afi_safi": n.afi_safi,
            })).collect::<Vec<_>>(),
        },
        "guardrails": s.guardrails,
        "amplification": {
            "min_src_port_share": s.amplification.min_src_port_share,
            "reflector_ports": s.amplification.reflector_ports.clone().unwrap_or_else(|| {
                crate::config::DEFAULT_REFLECTOR_PORTS
                    .iter()
                    .map(|&(port, name)| crate::config::ReflectorPort { port, name: name.into() })
                    .collect()
            }),
            "reflector_ports_default": s.amplification.reflector_ports.is_none(),
        },
        // What the blackhole form needs. No marker, network, router or community.
        "blackhole": {
            "enabled": s.blackhole.enabled,
            "leased": s.blackhole.leased,
            "max_ttl_seconds": s.blackhole.max_ttl_seconds,
            "upstreams": s.blackhole.upstreams.iter().map(|upstream| serde_json::json!({
                "name": upstream.name,
                "tested_ipv4": upstream.tested_ipv4,
                "tested_ipv6": upstream.tested_ipv6,
            })).collect::<Vec<_>>(),
        },
        "quotas": s.quotas,
        "timers": s.timers,
        "storage": { "connection_string": "[redacted]" },
        "observability": {
            "log_format": s.observability.log_format,
            "log_level": s.observability.log_level,
        },
        "safelist": { "count": s.safelist.prefixes.len() },
        "shutdown": s.shutdown,
    });

    if let Some(warning) = super::blackhole_scope_warning(s) {
        settings["blackhole"]["warning"] = warning.into();
    }

    // Settings are immutable after startup; compute startup wall-clock time
    let started_at = jiff::Timestamp::now() - state.start_time.elapsed();

    Ok(Json(ConfigSettingsResponse {
        settings,
        loaded_at: crate::time::rfc3339(started_at),
    }))
}

#[derive(Serialize, ToSchema)]
pub struct ConfigInventoryResponse {
    customers: Vec<crate::config::Customer>,
    total_customers: usize,
    total_services: usize,
    total_assets: usize,
    loaded_at: String,
}

#[utoipa::path(
    get,
    path = "/v1/config/inventory",
    tag = "config",
    responses(
        (status = 200, description = "Customer/service/IP inventory", body = ConfigInventoryResponse)
    )
)]
pub async fn get_config_inventory(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let inventory = state.inventory.read().await;
    let customers = inventory.customers.clone();
    let total_customers = customers.len();
    let total_services: usize = customers.iter().map(|c| c.services.len()).sum();
    let total_assets: usize = customers
        .iter()
        .flat_map(|c| &c.services)
        .map(|s| s.assets.len())
        .sum();
    drop(inventory);

    let loaded_at = crate::time::rfc3339(*state.inventory_loaded_at.read().await);

    Ok(Json(ConfigInventoryResponse {
        total_customers,
        total_services,
        total_assets,
        customers,
        loaded_at,
    }))
}

#[derive(Serialize, ToSchema)]
pub struct ConfigPlaybooksResponse {
    playbooks: Vec<crate::config::Playbook>,
    total_playbooks: usize,
    loaded_at: String,
    revision: String,
    /// Playbooks this save moves from enforce to observe, with what may answer
    /// their reports instead. Omitted from a `GET`, and when there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    observe_switches: Vec<SwitchReport>,
    /// Limit issues for the running limits and issues the next start would
    /// only warn about, each reported once; a next-start issue whose text the
    /// running limits already report is not repeated. Also holds a
    /// `prefixd.yaml` that could not be read for the next-start check, and one
    /// warning per enforced playbook that drops all traffic to an address for
    /// `unknown`. Omitted from a `GET`, and when there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

#[utoipa::path(
    get,
    path = "/v1/config/playbooks",
    tag = "config",
    responses(
        (status = 200, description = "Playbook definitions", body = ConfigPlaybooksResponse),
        (status = 401, description = "Not authenticated")
    )
)]
pub async fn get_config_playbooks(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let playbooks_guard = state.playbooks.read().await;
    let playbooks = playbooks_guard
        .value
        .clone()
        .with_explicit_modes()
        .playbooks;
    let total_playbooks = playbooks.len();
    let revision = playbooks_guard.revision.clone();
    let loaded_at = crate::time::rfc3339(*state.playbooks_loaded_at.read().await);
    drop(playbooks_guard);

    Ok(Json(ConfigPlaybooksResponse {
        total_playbooks,
        playbooks,
        loaded_at,
        revision,
        observe_switches: Vec::new(),
        warnings: Vec::new(),
    }))
}

/// Everything a playbook save checks about its content, shared with event
/// preview: the validator, the rule opt-ins and speaker capability (ADR 028) and
/// the blackhole enablement, TTL cap and lease gate (ADR 027), against both the
/// running limits and those in `prefixd.yaml` for the next start. Warnings are
/// the next-start issues that only warn, a `prefixd.yaml` that could not be read
/// and `unknown` playbooks that drop an address. No errors = valid.
pub(super) async fn check_playbooks(
    state: &AppState,
    books: &crate::config::Playbooks,
) -> (Vec<String>, Vec<String>) {
    // A NUL name is refused before any error can copy the name into a context.
    let nul_names: Vec<String> = books
        .playbooks
        .iter()
        .enumerate()
        .filter(|(_, book)| book.name.contains('\0'))
        .map(|(i, _)| format!("playbook[{i}]: name must not contain a NUL character"))
        .collect();
    if !nul_names.is_empty() {
        return (nul_names, Vec::new());
    }
    // Other errors repeat the name, once per step or later playbook, so a huge
    // one would multiply. Report it alone, without the name.
    let long_names: Vec<String> = books
        .playbooks
        .iter()
        .enumerate()
        .filter(|(_, book)| book.name.len() > 128)
        .map(|(i, _)| format!("playbook[{i}]: name exceeds 128 bytes"))
        .collect();
    if !long_names.is_empty() {
        return (long_names, Vec::new());
    }
    let mut errors = books.validate();
    let mut warnings = Vec::new();
    let next = match state.next_start_limits() {
        Ok(settings) => Some(settings),
        Err(warning) => {
            warnings.push(warning);
            None
        }
    };
    let running = state.playbooks.read().await;
    let checks = books.check_limits_for(
        &running,
        &state.settings,
        next.as_ref(),
        state.announcer.capabilities(),
    );
    errors.extend(checks.errors);
    warnings.extend(checks.warnings);
    let sources = state.correlation_config.read().await;
    let ages = books.check_attack_ages(
        &sources,
        (&running, &sources),
        &state.settings,
        next.as_ref(),
    );
    errors.extend(ages.errors);
    warnings.extend(ages.warnings);
    (errors, warnings)
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdatePlaybooksRequest {
    playbooks: Vec<crate::config::Playbook>,
    #[serde(default)]
    #[schema(required = true)]
    revision: String,
    /// Every discard and blackhole takeover in the refusal's or the check's
    /// `observe_switches`, exactly as reported.
    #[serde(default)]
    confirm_takeover: Vec<ConfirmedTakeover>,
    /// Check everything and report `observe_switches`, but save nothing. The
    /// answer then carries the running playbooks and revision.
    #[serde(default)]
    check_only: bool,
}

#[utoipa::path(
    put,
    path = "/v1/config/playbooks",
    tag = "config",
    request_body = UpdatePlaybooksRequest,
    responses(
        (status = 200, description = "Updated playbook definitions", body = ConfigPlaybooksResponse),
        (status = 400, description = "Validation failed, the serialized configuration exceeds 4 MiB, revision is missing, mode is missing while a playbook observes, or a switch to observe is mixed with other playbook changes"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions"),
        (status = 409, description = "Revision conflict; details.reason is version_changed, file_changed or restart_required. Or takeover_unconfirmed; details.observe_switches lists what may take over. Nothing was written", body = ErrorResponse),
        (status = 500, description = "The config could not be checked or saved; the configuration was not changed", body = ErrorResponse),
        (status = 503, description = "The controller is in standby or lost the fence before saving; nothing was written", body = ErrorResponse)
    )
)]
pub async fn update_playbooks(
    State(state): State<Arc<AppState>>,
    Extension(turn): Extension<Turn>,
    principal: AuthPrincipal,
    body: Result<Json<UpdatePlaybooksRequest>, crate::api::error::JsonBodyRejection>,
) -> Result<impl IntoResponse, StatusCode> {
    use crate::api::auth::require_role;
    use crate::config::Playbooks;
    use crate::domain::OperatorRole;
    use crate::observability::{ActorType, AuditEntry};

    let operator = require_role(&principal, OperatorRole::Admin)?;

    let Json(body) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            tracing::warn!(target: "prefixd::api::handlers", "invalid playbook update payload");
            return Ok(validation_failed(vec![
                rejection
                    .decode_failure()
                    .unwrap_or_else(|| "invalid playbook request body".into()),
            ]));
        }
    };
    if body.revision.is_empty() {
        return Ok(revision_required());
    }
    let UpdatePlaybooksRequest {
        playbooks,
        revision,
        confirm_takeover,
        check_only,
    } = body;
    let mut new_playbooks = Playbooks { playbooks };
    let playbooks_path = state.playbooks_path();

    // Check and report on a snapshot. Every ban's playbook read waits for the
    // write lock, so leave the live-rule lookup outside it.
    let (running, loaded_at) = {
        let guard = state.playbooks.read().await;
        if let Err(error) =
            state.check_config_revision("playbooks", &revision, &guard, &playbooks_path)
        {
            return Ok(config_revision_refused("playbooks", error));
        }
        // Under the same guard, as a save publishes them.
        let loaded_at = *state.playbooks_loaded_at.read().await;
        (guard.value.clone(), loaded_at)
    };
    let (mut errors, mut warnings) = check_playbooks(&state, &new_playbooks).await;
    errors.extend(new_playbooks.missing_mode_errors(&running));
    if running.mixes_a_switch(&new_playbooks) {
        errors.push(
            "Move one enforced playbook to observe at a time, and save policy, name or order changes separately."
                .into(),
        );
    }
    if !errors.is_empty() {
        return Ok(validation_failed(errors));
    }
    new_playbooks.normalize_modes();
    let yaml = match new_playbooks.to_checked_yaml() {
        Ok(yaml) => yaml,
        Err(error) => return Ok(config_write_refused("playbooks", error)),
    };
    let mode_changes = running.mode_changes(&new_playbooks);
    let switches = running.observe_switches(&new_playbooks, &mode_changes);
    let live = read_live_rules(&state, &switches).await;
    let observe_switches = report_switches(switches, &confirm_takeover, live.as_deref());
    if check_only {
        return Ok(Json(ConfigPlaybooksResponse {
            total_playbooks: running.playbooks.len(),
            playbooks: running.with_explicit_modes().playbooks,
            loaded_at: crate::time::rfc3339(loaded_at),
            revision,
            observe_switches,
            warnings,
        })
        .into_response());
    }
    if observe_switches
        .iter()
        .any(|report| report.needs_confirmation)
    {
        return Ok((
            ApiErrorCode::TakeoverUnconfirmed.status(),
            Json(
                ErrorResponse::new(
                    ApiErrorCode::TakeoverUnconfirmed,
                    "a discard or blackhole playbook may take over; list each takeover in confirm_takeover to save",
                )
                .with_details(serde_json::json!({ "observe_switches": observe_switches })),
            ),
        )
            .into_response());
    }

    // The same revision means the same running list as the snapshot.
    let mut playbooks_guard = state.playbooks.write().await;
    if let Err(error) =
        state.check_config_revision("playbooks", &revision, &playbooks_guard, &playbooks_path)
    {
        return Ok(config_revision_refused("playbooks", error));
    }
    if let Err(error) = turn.ensure_request() {
        return Ok(AppError(error).into_response());
    }

    // Correlation has its own revision and may have changed during review.
    // Both saves take playbooks before correlation, as reload does.
    let sources = state.correlation_config.read().await;
    let ages = new_playbooks.check_attack_ages(
        &sources,
        (&playbooks_guard, &sources),
        &state.settings,
        state.next_start_limits().ok().as_ref(),
    );
    if !ages.errors.is_empty() {
        return Ok(validation_failed(ages.errors));
    }
    for warning in ages.warnings {
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    drop(sources);
    if let Err(error) = turn.ensure_request() {
        return Ok(AppError(error).into_response());
    }

    let old_count = playbooks_guard.playbooks.len();
    if let Err(error) = crate::config::write_config_file(&playbooks_path, &yaml) {
        return Ok(config_write_refused("playbooks", error));
    }
    playbooks_guard.value = new_playbooks.clone();
    state.record_config_write(
        "playbooks",
        &mut playbooks_guard,
        yaml.as_bytes(),
        &playbooks_path,
    );
    let revision = playbooks_guard.revision.clone();
    let loaded_at = jiff::Timestamp::now();
    *state.playbooks_loaded_at.write().await = loaded_at;
    drop(playbooks_guard);
    new_playbooks.log_warnings(&state.settings, &*state.inventory.read().await);

    // Audit log
    let audit = AuditEntry::new(
        ActorType::Operator,
        Some(operator.username.clone()),
        "update_playbooks",
        Some("config"),
        None,
        serde_json::json!({
            "previous_count": old_count,
            "new_count": new_playbooks.playbooks.len(),
        }),
    );
    if let Err(e) = state.repo.insert_audit(&audit).await {
        tracing::warn!(target: "prefixd::api::handlers", error = %e, "failed to insert audit entry for playbook update");
    }
    audit_mode_changes(state.repo.as_ref(), &operator.username, &mode_changes).await;

    tracing::info!(target: "prefixd::api::handlers",
        operator = %operator.username,
        count = new_playbooks.playbooks.len(),
        "playbooks updated via API"
    );

    Ok(Json(ConfigPlaybooksResponse {
        total_playbooks: new_playbooks.playbooks.len(),
        playbooks: new_playbooks.with_explicit_modes().playbooks,
        loaded_at: crate::time::rfc3339(loaded_at),
        revision,
        observe_switches,
        warnings,
    })
    .into_response())
}

#[derive(Serialize, ToSchema)]
pub struct ConfigAlertingResponse {
    /// Destinations with secret values replaced by `***` and each entry's 0-based `saved_index`
    #[schema(value_type = Vec<crate::alerting::ApiAlertDestination>)]
    destinations: Vec<serde_json::Value>,
    events: Vec<crate::alerting::AlertEventType>,
    /// Opaque revision the next PUT must send back
    revision: String,
}

/// Get alerting configuration (redacted secrets)
#[utoipa::path(
    get,
    path = "/v1/config/alerting",
    tag = "config",
    responses(
        (status = 200, description = "Alerting configuration with redacted secrets", body = ConfigAlertingResponse),
        (status = 401, description = "Not authenticated")
    )
)]
pub async fn get_alerting_config(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let alerting = state.alerting.read().await;
    let config = alerting.value.config();
    let destinations: Vec<serde_json::Value> = config
        .destinations
        .iter()
        .enumerate()
        .map(|(index, d)| d.redacted_at(index))
        .collect();
    let events = config.events.clone();
    let revision = alerting.revision.clone();

    Ok(Json(ConfigAlertingResponse {
        destinations,
        events,
        revision,
    }))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateAlertingRequest {
    #[serde(default)]
    #[schema(required = true)]
    pub revision: String,
    #[serde(default)]
    pub destinations: Vec<crate::alerting::ApiAlertDestination>,
    #[serde(default)]
    pub events: Vec<crate::alerting::AlertEventType>,
}

/// Try the typed document first, including serde's duplicate-field checks.
/// Invalid input is only used to identify removed filters, never to save.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum AlertingUpdate {
    Valid(UpdateAlertingRequest),
    Invalid(serde_json::Value),
}

/// Update alerting configuration
#[utoipa::path(
    put,
    path = "/v1/config/alerting",
    tag = "config",
    request_body = UpdateAlertingRequest,
    responses(
        (status = 200, description = "Updated alerting configuration", body = ConfigAlertingResponse),
        (status = 400, description = "Validation error, the serialized configuration exceeds 4 MiB, or revision is missing"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions"),
        (status = 409, description = "Revision conflict; details.reason is version_changed, file_changed or restart_required; nothing was written", body = ErrorResponse),
        (status = 500, description = "The config could not be checked or saved; the configuration was not changed", body = ErrorResponse),
        (status = 503, description = "The controller is in standby or lost the fence before saving; nothing was written", body = ErrorResponse)
    )
)]
pub async fn update_alerting_config(
    State(state): State<Arc<AppState>>,
    Extension(turn): Extension<Turn>,
    principal: AuthPrincipal,
    body: Result<Json<AlertingUpdate>, crate::api::error::JsonBodyRejection>,
) -> Result<impl IntoResponse, StatusCode> {
    use crate::api::auth::require_role;
    use crate::domain::OperatorRole;
    use crate::observability::{ActorType, AuditEntry};

    let operator = require_role(&principal, OperatorRole::Admin)?;

    let invalid_payload = || {
        tracing::warn!(target: "prefixd::api::handlers", "invalid alerting config payload");
        StatusCode::BAD_REQUEST
    };
    let (revision, sources, mut new_config) = match body {
        Ok(Json(AlertingUpdate::Valid(request))) => {
            if request.revision.is_empty() {
                return Ok(revision_required());
            }
            let (sources, destinations): (Vec<_>, Vec<_>) = request
                .destinations
                .into_iter()
                .map(|entry| (entry.saved_index, entry.destination))
                .unzip();
            (
                request.revision,
                sources,
                crate::alerting::AlertingConfig {
                    destinations,
                    events: request.events,
                },
            )
        }
        Ok(Json(AlertingUpdate::Invalid(value))) => {
            let errors = crate::alerting::AlertingConfig::refused_event_errors(&value);
            if errors.is_empty() {
                return Err(invalid_payload());
            }
            let revision = value
                .get("revision")
                .and_then(|value| value.as_str())
                .unwrap_or_default();
            if revision.is_empty() {
                return Ok(revision_required());
            }
            return Ok(validation_failed(errors));
        }
        Err(_) => return Err(invalid_payload()),
    };

    // Serialize concurrent updates and merge from the current in-memory config.
    let mut alerting_guard = state.alerting.write().await;
    let alerting_path = state.alerting_path();
    if let Err(error) =
        state.check_config_revision("alerting", &revision, &alerting_guard, &alerting_path)
    {
        return Ok(config_revision_refused("alerting", error));
    }
    let current_config = alerting_guard.value.config().clone();
    let merge_errors = new_config.merge_secrets(&current_config, &sources);
    if !merge_errors.is_empty() {
        return Ok(validation_failed(merge_errors));
    }

    // Validate after secret merge
    let errors = new_config.validate();
    if !errors.is_empty() {
        return Ok(validation_failed(errors));
    }

    if let Err(error) = turn.ensure_request() {
        return Ok(AppError(error).into_response());
    }

    // Atomic save to alerting.yaml
    let bytes = match new_config.save_with_bytes(&alerting_path) {
        Ok(bytes) => bytes,
        Err(error) => return Ok(config_write_refused("alerting", error)),
    };
    // Rebuild service and hot-swap
    let old_count = current_config.destinations.len();
    alerting_guard.value = alerting_guard.value.reconfigured(new_config.clone());
    state.record_config_write("alerting", &mut alerting_guard, &bytes, &alerting_path);
    let revision = alerting_guard.revision.clone();
    let loaded_at = jiff::Timestamp::now();
    *state.alerting_loaded_at.write().await = loaded_at;
    drop(alerting_guard);

    // Audit log
    let audit = AuditEntry::new(
        ActorType::Operator,
        Some(operator.username.clone()),
        "update_alerting",
        Some("config"),
        None,
        serde_json::json!({
            "previous_destinations": old_count,
            "new_destinations": new_config.destinations.len(),
        }),
    );
    if let Err(e) = state.repo.insert_audit(&audit).await {
        tracing::warn!(target: "prefixd::api::handlers", error = %e, "failed to insert audit entry for alerting update");
    }

    // Return redacted config
    let destinations: Vec<serde_json::Value> = new_config
        .destinations
        .iter()
        .enumerate()
        .map(|(index, d)| d.redacted_at(index))
        .collect();

    Ok(Json(ConfigAlertingResponse {
        destinations,
        events: new_config.events,
        revision,
    })
    .into_response())
}

#[derive(Serialize, ToSchema)]
pub(crate) struct AlertingTestResponse {
    results: Vec<AlertingTestResult>,
}

/// Fields in serialized key order to keep the response bytes unchanged.
#[derive(Serialize, ToSchema)]
pub(crate) struct AlertingTestResult {
    destination: String,
    error: Option<String>,
    index: usize,
    status: AlertingTestStatus,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AlertingTestStatus {
    Ok,
    Error,
}

/// Send a test alert to all configured destinations
#[utoipa::path(
    post,
    path = "/v1/config/alerting/test",
    tag = "config",
    responses(
        (status = 200, description = "Per-destination alert test results", body = AlertingTestResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions")
    )
)]
pub async fn test_alerting(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    use crate::api::auth::require_role;
    use crate::domain::OperatorRole;

    require_role(&principal, OperatorRole::Admin)?;

    let alert = crate::alerting::Alert::test_alert();
    let alerting = state.alerting.read().await.clone();
    let results = alerting.dispatch(&alert).await;

    let results = results
        .into_iter()
        .map(|(index, destination, result)| AlertingTestResult {
            destination,
            status: if result.is_ok() {
                AlertingTestStatus::Ok
            } else {
                AlertingTestStatus::Error
            },
            error: result.err(),
            index,
        })
        .collect();

    Ok(Json(AlertingTestResponse { results }))
}

// ---------------------------------------------------------------------------
// Correlation configuration
// ---------------------------------------------------------------------------

#[derive(Serialize, ToSchema)]
pub struct ConfigCorrelationResponse {
    /// Correlation configuration. An HMAC adapter's `secret_env` is present only
    /// when it is a valid `PREFIXD_WEBHOOK_` variable name
    #[schema(value_type = crate::correlation::CorrelationConfig)]
    config: serde_json::Value,
    loaded_at: String,
    /// Opaque revision the next PUT must send back
    revision: String,
}

/// Get correlation configuration (allowlist-redacted, ADR 014)
#[utoipa::path(
    get,
    path = "/v1/config/correlation",
    tag = "config",
    responses(
        (status = 200, description = "Correlation configuration with redacted secrets", body = ConfigCorrelationResponse),
        (status = 401, description = "Not authenticated")
    )
)]
pub async fn get_correlation_config(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let config = state.correlation_config.read().await;
    let revision = config.revision.clone();
    let loaded_at = crate::time::rfc3339(*state.correlation_loaded_at.read().await);

    Ok(Json(ConfigCorrelationResponse {
        config: config.value.redacted(),
        loaded_at,
        revision,
    }))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateCorrelationRequest {
    pub config: crate::correlation::CorrelationConfig,
    #[serde(default)]
    #[schema(required = true)]
    pub revision: String,
}

/// Update correlation configuration (admin only)
#[utoipa::path(
    put,
    path = "/v1/config/correlation",
    tag = "config",
    request_body = UpdateCorrelationRequest,
    responses(
        (status = 200, description = "Updated correlation configuration", body = ConfigCorrelationResponse),
        (status = 400, description = "Malformed body, validation error, the serialized configuration exceeds 4 MiB, or revision is missing", body = ErrorResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions"),
        (status = 409, description = "Revision conflict; details.reason is version_changed, file_changed or restart_required; nothing was written", body = ErrorResponse),
        (status = 500, description = "The config could not be checked or saved; the configuration was not changed", body = ErrorResponse),
        (status = 503, description = "The controller is in standby or lost the fence before saving, or `reports_end` was turned on for a source and the end of its earlier attacks could not be stored; the configuration was not changed", body = ErrorResponse)
    )
)]
pub async fn update_correlation_config(
    State(state): State<Arc<AppState>>,
    Extension(turn): Extension<Turn>,
    principal: AuthPrincipal,
    body: Result<Json<UpdateCorrelationRequest>, crate::api::error::JsonBodyRejection>,
) -> Result<impl IntoResponse, StatusCode> {
    use crate::domain::OperatorRole;
    use crate::observability::{ActorType, AuditEntry};

    let operator = require_role(&principal, OperatorRole::Admin)?;

    let Json(body) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            tracing::warn!(target: "prefixd::api::handlers", "invalid correlation config payload");
            return Ok(validation_failed(vec![
                rejection
                    .decode_failure()
                    .unwrap_or_else(|| "invalid correlation request body".into()),
            ]));
        }
    };
    if body.revision.is_empty() {
        return Ok(revision_required());
    }
    let UpdateCorrelationRequest {
        config: new_config,
        revision,
    } = body;

    // Hold the write guard across save and publish, as reload does, so a
    // concurrent reload cannot publish the file this edit replaced.
    let correlation_path = state.correlation_path();
    let mut ended = None;
    let mut correlation_guard = loop {
        let books = state.playbooks.read().await;
        let guard = state.correlation_config.write().await;
        if let Err(error) =
            state.check_config_revision("correlation", &revision, &guard, &correlation_path)
        {
            return Ok(config_revision_refused("correlation", error));
        }

        // Validate against both running settings and the prefixd.yaml on disk,
        // as reload does, so a save cannot break the next restart.
        let mut errors = new_config.validate(&state.settings.ingest_authorization());
        let next = state.next_start_limits();
        if let Ok(next_settings) = &next {
            for error in new_config.ingest_errors(&next_settings.ingest_authorization()) {
                if !errors.contains(&error) {
                    errors.push(error);
                }
            }
        }
        if !errors.is_empty() {
            return Ok(validation_failed(errors));
        }

        if let Err(error) = turn.ensure_request() {
            return Ok(AppError(error).into_response());
        }
        let mut warnings = Vec::new();
        if new_config
            .sources
            .values()
            .any(|source| source.reports_end == Some(true))
        {
            let ages = books.check_attack_ages(
                &new_config,
                (&books, &guard),
                &state.settings,
                next.as_ref().ok(),
            );
            if !ages.errors.is_empty() {
                return Ok(validation_failed(ages.errors));
            }
            warnings.extend(ages.warnings);
        }
        if let Err(warning) = next {
            warnings.push(warning);
        }
        drop(books);
        if let Err(error) = turn.ensure_request() {
            return Ok(AppError(error).into_response());
        }
        let turned_on = crate::scheduler::sources_turned_on(&state, &guard.value, &new_config);
        let loaded_at = *state.correlation_loaded_at.read().await;
        // A change since then can have opened attacks, also if it was undone.
        if ended == Some(loaded_at) || turned_on.is_empty() {
            for warning in warnings {
                tracing::warn!(%warning, "correlation playbook limits");
            }
            break guard;
        }
        let off_at = state.clock.now();
        // Not under the guard: every ban reads this configuration. The checks
        // above then run again.
        drop(guard);
        if let Err(error) =
            crate::scheduler::end_attacks_of_sources(&state, &turn, &turned_on, off_at).await
        {
            tracing::warn!(target: "prefixd::api::handlers", %error, "the earlier attacks of a source to be turned on were not ended");
            return Ok(AppError(error).into_response());
        }
        ended = Some(loaded_at);
    };

    // Atomic save to correlation.yaml
    let bytes = match new_config.save_with_bytes(&correlation_path) {
        Ok(bytes) => bytes,
        Err(error) => return Ok(config_write_refused("correlation", error)),
    };

    // Hot-swap in-memory config
    let previous_enabled = correlation_guard.value.enabled;
    state.detector_watches.configure(&state.fence, &new_config);
    correlation_guard.value = new_config.clone();
    state.record_config_write(
        "correlation",
        &mut correlation_guard,
        &bytes,
        &correlation_path,
    );
    let revision = correlation_guard.revision.clone();
    let loaded_at = jiff::Timestamp::now();
    *state.correlation_loaded_at.write().await = loaded_at;
    drop(correlation_guard);

    // Audit log
    let audit = AuditEntry::new(
        ActorType::Operator,
        Some(operator.username.clone()),
        "update_correlation",
        Some("config"),
        None,
        serde_json::json!({
            "previous_enabled": previous_enabled,
            "new_enabled": new_config.enabled,
            "sources": new_config.sources.len(),
        }),
    );
    if let Err(e) = state.repo.insert_audit(&audit).await {
        tracing::warn!(target: "prefixd::api::handlers", error = %e, "failed to insert audit entry for correlation update");
    }

    // Return redacted config
    Ok(Json(ConfigCorrelationResponse {
        config: new_config.redacted(),
        loaded_at: crate::time::rfc3339(loaded_at),
        revision,
    })
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::auth::{AuthPrincipal, Credential, Principal};
    use crate::api::error::Json as ApiJson;
    use crate::bgp::MockAnnouncer;
    use crate::config::{BgpMode, Inventory, Playbooks, Settings};
    use crate::correlation::CorrelationConfig;
    use crate::db::MockRepository;
    use crate::domain::{Operator, OperatorRole};
    use axum::response::IntoResponse;
    use std::future::Future;

    fn test_settings() -> Settings {
        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings
    }

    fn admin() -> AuthPrincipal {
        AuthPrincipal(Some(Principal::Operator(
            Operator {
                operator_id: uuid::Uuid::new_v4(),
                username: "admin".into(),
                password_hash: Default::default(),
                role: OperatorRole::Admin,
                created_at: jiff::Timestamp::now(),
                created_by: None,
                last_login_at: None,
            },
            Credential::Token,
        )))
    }

    fn test_state() -> (tempfile::TempDir, Arc<AppState>) {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(
            test_settings(),
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            Arc::new(MockRepository::new()),
            Arc::new(MockAnnouncer::new()),
            dir.path().to_path_buf(),
        )
        .unwrap();
        (dir, state)
    }

    async fn finish<F, R>(future: F) -> (StatusCode, serde_json::Value)
    where
        F: Future<Output = Result<R, StatusCode>>,
        R: IntoResponse,
    {
        let response = match future.await {
            Ok(response) => response.into_response(),
            Err(status) => status.into_response(),
        };
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn correlation_editor_accepts_watch_round_trip_and_refuses_invalid_or_mtls_watches() {
        let (dir, state) = test_state();
        let mut config = CorrelationConfig::default();
        config.sources.insert(
            "fastnetmon".into(),
            crate::correlation::SourceConfig {
                heartbeat_interval_seconds: Some(90),
                heartbeat_traffic: Some(true),
                ..Default::default()
            },
        );
        let revision = state.correlation_config.read().await.revision.clone();
        let (status, body) = finish(update_correlation_config(
            State(state.clone()),
            Extension(state.fence.begin_turn().unwrap()),
            admin(),
            Ok(ApiJson(UpdateCorrelationRequest { config, revision })),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["config"]["sources"]["fastnetmon"]["heartbeat_interval_seconds"],
            90
        );
        assert_eq!(
            body["config"]["sources"]["fastnetmon"]["heartbeat_traffic"],
            true
        );
        let (status, body) = finish(get_correlation_config(State(state.clone()), admin())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["config"]["sources"]["fastnetmon"]["heartbeat_interval_seconds"],
            90
        );
        assert_eq!(
            body["config"]["sources"]["fastnetmon"]["heartbeat_traffic"],
            true
        );
        let saved = std::fs::read_to_string(dir.path().join("correlation.yaml")).unwrap();

        // Invalid watch: refused, nothing saved and the running config kept.
        let revision = state.correlation_config.read().await.revision.clone();
        let mut invalid = CorrelationConfig::default();
        invalid.sources.insert(
            "fastnetmon".into(),
            crate::correlation::SourceConfig {
                heartbeat_interval_seconds: Some(59),
                heartbeat_traffic: Some(true),
                ..Default::default()
            },
        );
        let (status, body) = finish(update_correlation_config(
            State(state.clone()),
            Extension(state.fence.begin_turn().unwrap()),
            admin(),
            Ok(ApiJson(UpdateCorrelationRequest {
                config: invalid,
                revision,
            })),
        ))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("correlation.yaml")).unwrap(),
            saved
        );

        // mTLS supplies no detector identity: the same watch is refused.
        let dir_mtls = tempfile::tempdir().unwrap();
        let mut settings = test_settings();
        settings.http.auth.mode = crate::config::AuthMode::Mtls;
        settings.http.tls = Some(crate::config::TlsConfig {
            cert_path: "server.crt".into(),
            key_path: "server.key".into(),
            ca_path: Some("ca.crt".into()),
        });
        let state_mtls = AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            Arc::new(MockRepository::new()),
            Arc::new(MockAnnouncer::new()),
            dir_mtls.path().to_path_buf(),
        )
        .unwrap();
        let mut watch = CorrelationConfig::default();
        watch.sources.insert(
            "fastnetmon".into(),
            crate::correlation::SourceConfig {
                heartbeat_interval_seconds: Some(90),
                ..Default::default()
            },
        );
        let revision = state_mtls.correlation_config.read().await.revision.clone();
        let (status, body) = finish(update_correlation_config(
            State(state_mtls.clone()),
            Extension(state_mtls.fence.begin_turn().unwrap()),
            admin(),
            Ok(ApiJson(UpdateCorrelationRequest {
                config: watch,
                revision,
            })),
        ))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["details"]["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e.as_str().unwrap().contains("http.auth.mode credentials"))
        );
        assert!(!dir_mtls.path().join("correlation.yaml").exists());
    }

    #[tokio::test]
    async fn saves_queue_on_the_section_write_guard_and_both_conflict_after_publish() {
        let (_dir, state) = test_state();
        let admin = admin();

        // Playbooks.
        {
            let old = state.playbooks.read().await.revision.clone();
            let playbooks: Playbooks =
                crate::config::parse_yaml(include_str!("../../../configs/playbooks.yaml")).unwrap();
            let mut guard = state.playbooks.write().await;
            let mut first = Box::pin(update_playbooks(
                State(state.clone()),
                Extension(state.fence.begin_turn().unwrap()),
                admin.clone(),
                Ok(ApiJson(UpdatePlaybooksRequest {
                    playbooks: playbooks.playbooks.clone(),
                    revision: old.clone(),
                    confirm_takeover: Vec::new(),
                    check_only: false,
                })),
            ));
            let mut second = Box::pin(update_playbooks(
                State(state.clone()),
                Extension(state.fence.begin_turn().unwrap()),
                admin.clone(),
                Ok(ApiJson(UpdatePlaybooksRequest {
                    playbooks: playbooks.playbooks.clone(),
                    revision: old,
                    confirm_takeover: Vec::new(),
                    check_only: false,
                })),
            ));
            assert!(futures_util::poll!(first.as_mut()).is_pending());
            assert!(futures_util::poll!(second.as_mut()).is_pending());
            guard.revision = "published-playbooks".into();
            drop(guard);
            for future in [finish(first).await, finish(second).await] {
                assert_eq!(future.0, StatusCode::CONFLICT, "{future:?}");
                assert_eq!(future.1["details"]["reason"], "version_changed");
            }
        }

        // Alerting.
        {
            let old = state.alerting.read().await.revision.clone();
            let mut guard = state.alerting.write().await;
            let request = || {
                Ok(ApiJson(AlertingUpdate::Valid(UpdateAlertingRequest {
                    revision: old.clone(),
                    destinations: vec![],
                    events: vec![],
                })))
            };
            let mut first = Box::pin(update_alerting_config(
                State(state.clone()),
                Extension(state.fence.begin_turn().unwrap()),
                admin.clone(),
                request(),
            ));
            let mut second = Box::pin(update_alerting_config(
                State(state.clone()),
                Extension(state.fence.begin_turn().unwrap()),
                admin.clone(),
                request(),
            ));
            assert!(futures_util::poll!(first.as_mut()).is_pending());
            assert!(futures_util::poll!(second.as_mut()).is_pending());
            guard.revision = "published-alerting".into();
            drop(guard);
            for future in [finish(first).await, finish(second).await] {
                assert_eq!(future.0, StatusCode::CONFLICT, "{future:?}");
                assert_eq!(future.1["details"]["reason"], "version_changed");
            }
        }

        // Correlation.
        {
            let old = state.correlation_config.read().await.revision.clone();
            let mut guard = state.correlation_config.write().await;
            let request = || {
                Ok(ApiJson(UpdateCorrelationRequest {
                    config: CorrelationConfig::default(),
                    revision: old.clone(),
                }))
            };
            let mut first = Box::pin(update_correlation_config(
                State(state.clone()),
                Extension(state.fence.begin_turn().unwrap()),
                admin.clone(),
                request(),
            ));
            let mut second = Box::pin(update_correlation_config(
                State(state.clone()),
                Extension(state.fence.begin_turn().unwrap()),
                admin.clone(),
                request(),
            ));
            assert!(futures_util::poll!(first.as_mut()).is_pending());
            assert!(futures_util::poll!(second.as_mut()).is_pending());
            guard.revision = "published-correlation".into();
            drop(guard);
            for future in [finish(first).await, finish(second).await] {
                assert_eq!(future.0, StatusCode::CONFLICT, "{future:?}");
                assert_eq!(future.1["details"]["reason"], "version_changed");
            }
        }
    }

    /// Checks run on a snapshot, so a change made since then must still win: the
    /// revision is checked again under the write lock. A check of a list too
    /// large to save fails like the save.
    #[tokio::test]
    async fn a_change_after_the_snapshot_refuses_the_save() {
        let (dir, state) = test_state();
        let mut playbooks: Playbooks =
            crate::config::parse_yaml(include_str!("../../../configs/playbooks.yaml")).unwrap();
        let revision = state.playbooks.read().await.revision.clone();
        let save = |playbooks: &Playbooks, revision: &str, check_only| {
            Box::pin(update_playbooks(
                State(state.clone()),
                Extension(state.fence.begin_turn().unwrap()),
                admin(),
                Ok(ApiJson(UpdatePlaybooksRequest {
                    playbooks: playbooks.playbooks.clone(),
                    revision: revision.into(),
                    confirm_takeover: Vec::new(),
                    check_only,
                })),
            ))
        };
        let path = dir.path().join("playbooks.yaml");
        // The save has checked its snapshot and waits to write.
        let reading = state.playbooks.read().await;
        let mut waiting = save(&playbooks, &revision, false);
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        std::fs::write(&path, "playbooks: []\n").unwrap();
        drop(reading);
        let (status, body) = finish(waiting).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(std::fs::read(&path).unwrap(), b"playbooks: []\n");

        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            finish(save(&playbooks, &revision, false)).await.0,
            StatusCode::OK
        );
        let saved = std::fs::read(&path).unwrap();
        let revision = state.playbooks.read().await.revision.clone();
        playbooks.playbooks[0].match_criteria.source = Some("a".repeat(5 << 20));
        for check_only in [true, false] {
            let (status, body) = finish(save(&playbooks, &revision, check_only)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{check_only}");
            assert_eq!(body["code"], "validation_failed", "{check_only}");
        }
        assert_eq!(std::fs::read(&path).unwrap(), saved);
    }

    /// Loses the fence, or loses and retakes it, while `request` waits for a
    /// lock, then returns the answer.
    async fn lose_fence_while_waiting<G, F, R>(
        state: &AppState,
        regain: bool,
        guard: G,
        request: F,
    ) -> (StatusCode, serde_json::Value)
    where
        F: Future<Output = Result<R, StatusCode>>,
        R: IntoResponse,
    {
        let mut request = Box::pin(request);
        assert!(futures_util::poll!(request.as_mut()).is_pending());
        state.fence.set(false);
        if regain {
            state.fence.set(true);
        }
        drop(guard);
        finish(request).await
    }

    #[tokio::test]
    async fn a_request_that_outlives_its_fence_tenure_writes_and_publishes_nothing() {
        for (regain, code) in [(false, "standby"), (true, "fence_lost")] {
            let (dir, state) = test_state();
            let example: Playbooks =
                crate::config::parse_yaml(include_str!("../../../configs/playbooks.yaml")).unwrap();
            let turn = || {
                state.fence.set(true);
                Extension(state.fence.begin_turn().unwrap())
            };
            let mut answers = Vec::new();

            let revision = state.playbooks.read().await.revision.clone();
            let request = update_playbooks(
                State(state.clone()),
                turn(),
                admin(),
                Ok(ApiJson(UpdatePlaybooksRequest {
                    playbooks: example.playbooks.clone(),
                    revision,
                    confirm_takeover: Vec::new(),
                    check_only: false,
                })),
            );
            let guard = state.playbooks.write().await;
            answers.push(lose_fence_while_waiting(&state, regain, guard, request).await);

            let revision = state.alerting.read().await.revision.clone();
            let request = update_alerting_config(
                State(state.clone()),
                turn(),
                admin(),
                Ok(ApiJson(AlertingUpdate::Valid(UpdateAlertingRequest {
                    revision,
                    destinations: vec![],
                    events: vec![],
                }))),
            );
            let guard = state.alerting.write().await;
            answers.push(lose_fence_while_waiting(&state, regain, guard, request).await);

            let revision = state.correlation_config.read().await.revision.clone();
            let request = update_correlation_config(
                State(state.clone()),
                turn(),
                admin(),
                Ok(ApiJson(UpdateCorrelationRequest {
                    config: CorrelationConfig::default(),
                    revision,
                })),
            );
            let guard = state.correlation_config.write().await;
            answers.push(lose_fence_while_waiting(&state, regain, guard, request).await);

            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "{code}");

            // Reload waits on its last publication guard, after validating files
            // that would otherwise replace the empty playbooks.
            let inventory = serde_saphyr::to_string(&*state.inventory.read().await).unwrap();
            let settings = serde_saphyr::to_string(&state.settings).unwrap();
            std::fs::write(dir.path().join("inventory.yaml"), inventory).unwrap();
            std::fs::write(dir.path().join("prefixd.yaml"), settings).unwrap();
            example.save(dir.path().join("playbooks.yaml")).unwrap();
            let guard = state.alerting_loaded_at.write().await;
            let request = reload_config(
                State(state.clone()),
                turn(),
                admin(),
                axum::body::Bytes::new(),
            );
            answers.push(lose_fence_while_waiting(&state, regain, guard, request).await);
            assert!(state.playbooks.read().await.playbooks.is_empty(), "{code}");

            for (status, body) in answers {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
                assert_eq!(body["code"], code, "{body}");
            }

            // Control: the same files publish within one tenure.
            let request = reload_config(
                State(state.clone()),
                turn(),
                admin(),
                axum::body::Bytes::new(),
            );
            assert_eq!(finish(request).await.0, StatusCode::OK);
            assert!(!state.playbooks.read().await.playbooks.is_empty());
        }
    }

    /// The alert test route reports a redirect as a failed destination,
    /// counts it in the metric and logs it, without following the Location or
    /// leaking a secret from the configured URL or the Location header.
    #[tokio::test]
    async fn test_alert_route_reports_redirects_without_following_or_leaking() {
        use crate::alerting::{ALERTS_SENT, AlertingConfig, DestinationConfig};
        use crate::test_support::{CapturedLogs, capture};
        use axum::response::IntoResponse;
        use std::collections::HashMap;
        use std::sync::Arc;

        const SECRET: &str = "seed-alert-route-secret";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let starts = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let seconds = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let server_base = base.clone();
        let server_starts = Arc::clone(&starts);
        let server_seconds = Arc::clone(&seconds);
        let task = tokio::spawn(async move {
            let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
                let base = server_base.clone();
                let starts = Arc::clone(&server_starts);
                let seconds = Arc::clone(&server_seconds);
                async move {
                    if uri.path().ends_with("/second") {
                        seconds.lock().await.push(uri.to_string());
                        return StatusCode::OK.into_response();
                    }
                    starts.lock().await.push(uri.to_string());
                    let mut response = axum::response::Response::new(axum::body::Body::empty());
                    *response.status_mut() = StatusCode::MOVED_PERMANENTLY;
                    response.headers_mut().insert(
                        axum::http::header::LOCATION,
                        format!("{base}/second?location_secret={SECRET}")
                            .parse()
                            .unwrap(),
                    );
                    response
                }
            });
            let _ = axum::serve(listener, app).await;
        });

        let start_url = format!("{base}/{SECRET}");
        let mut settings = test_settings();
        settings.alerting = AlertingConfig {
            destinations: vec![DestinationConfig::Generic {
                url: start_url.clone(),
                url_env: None,
                secret: Some(SECRET.into()),
                secret_env: None,
                headers: HashMap::new(),
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            Arc::new(MockRepository::new()),
            Arc::new(MockAnnouncer::new()),
            dir.path().to_path_buf(),
        )
        .unwrap();
        let logs = CapturedLogs::default();
        let guard = capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_max_level(tracing::Level::WARN)
                .finish(),
        );
        let before = ALERTS_SENT.with_label_values(&["generic", "error"]).get();
        let (status, body) = finish(test_alerting(State(state.clone()), admin())).await;
        drop(guard);
        let after = ALERTS_SENT.with_label_values(&["generic", "error"]).get();

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["results"][0]["status"], "error", "{body}");
        let error = body["results"][0]["error"].as_str().unwrap();
        assert_eq!(
            error,
            "webhook answered with a redirect (HTTP 301); configure the final URL for this destination"
        );
        for leaked in [SECRET, start_url.as_str(), "location_secret", "/second"] {
            assert!(!error.contains(leaked), "{leaked}: {error}");
            assert!(!body.to_string().contains(leaked), "{leaked}: {body}");
            assert!(!logs.text().contains(leaked), "{leaked}: {}", logs.text());
        }
        assert!(after > before, "the error metric did not rise");
        assert_eq!(starts.lock().await.len(), 1, "the redirect was retried");
        assert!(seconds.lock().await.is_empty(), "the redirect was followed");
        task.abort();
        let _ = task.await;
    }
}
