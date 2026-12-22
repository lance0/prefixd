use crate::api::error::Json;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

use super::ErrorResponse;
use crate::AppState;
use crate::api::auth::AuthPrincipal;
use crate::api::auth::{require_auth, require_role};
use crate::error::ApiErrorCode;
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
        ConfigRevisionError::Conflict => (
            ApiErrorCode::ConflictConfigRevision.status(),
            Json(ErrorResponse::new(
                ApiErrorCode::ConflictConfigRevision,
                "configuration changed; reload and retry",
            )),
        )
            .into_response(),
        ConfigRevisionError::Storage(failure) => {
            tracing::error!(target: "prefixd::api::handlers", section, failure = %failure, "configuration revision check failed");
            (
                ApiErrorCode::InternalError.status(),
                Json(ErrorResponse::new(
                    ApiErrorCode::InternalError,
                    "configuration could not be checked; nothing was saved",
                )),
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
            "configuration could not be saved; nothing was changed",
        )),
    )
        .into_response()
}

#[derive(Serialize, ToSchema)]
pub struct ReloadResponse {
    /// Reloaded configuration sections
    reloaded: Vec<String>,
    /// `prefixd.yaml` keys that differ from the running config but take effect only after a restart
    restart_required: Vec<String>,
    /// Reload timestamp
    timestamp: String,
}

/// Reload inventory, playbooks, correlation and alerting from disk, all or nothing (admin only)
#[utoipa::path(
    post,
    path = "/v1/config/reload",
    tag = "config",
    responses(
        (status = 200, description = "Reloaded sections and restart-required keys", body = ReloadResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Admin role required"),
        (status = 422, description = "A required file is missing or a configuration file is unreadable or invalid; running configuration unchanged", body = ErrorResponse),
        (status = 500, description = "Reload failed; running configuration unchanged", body = ErrorResponse)
    )
)]
pub async fn reload_config(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Response, StatusCode> {
    use crate::domain::OperatorRole;
    let _operator = require_role(&principal, OperatorRole::Admin)?;

    match state.reload_config().await {
        Ok(report) => {
            crate::observability::CONFIG_RELOADS
                .with_label_values(&["success"])
                .inc();
            Ok(Json(ReloadResponse {
                reloaded: report.reloaded,
                restart_required: report.restart_required,
                timestamp: chrono::Utc::now().to_rfc3339(),
            })
            .into_response())
        }
        Err(e) => {
            tracing::error!(target: "prefixd::api::handlers", error = %e, "reload_config failed");
            crate::observability::CONFIG_RELOADS
                .with_label_values(&["error"])
                .inc();
            let (status, code) = match e {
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

#[derive(Serialize)]
pub struct ConfigSettingsResponse {
    settings: serde_json::Value,
    loaded_at: String,
}

#[utoipa::path(
    get,
    path = "/v1/config/settings",
    tag = "config",
    responses(
        (status = 200, description = "Running config (allowlist-redacted)")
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
    let settings = serde_json::json!({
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

    // Settings are immutable after startup; compute startup wall-clock time
    let started_at = chrono::Utc::now()
        - chrono::Duration::from_std(state.start_time.elapsed()).unwrap_or_default();

    Ok(Json(ConfigSettingsResponse {
        settings,
        loaded_at: started_at.to_rfc3339(),
    }))
}

#[derive(Serialize)]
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
        (status = 200, description = "Customer/service/IP inventory")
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

    let loaded_at = state.inventory_loaded_at.read().await.to_rfc3339();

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
    let playbooks = playbooks_guard.playbooks.clone();
    let total_playbooks = playbooks.len();
    let revision = playbooks_guard.revision.clone();
    drop(playbooks_guard);

    let loaded_at = state.playbooks_loaded_at.read().await.to_rfc3339();

    Ok(Json(ConfigPlaybooksResponse {
        total_playbooks,
        playbooks,
        loaded_at,
        revision,
    }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdatePlaybooksRequest {
    playbooks: Vec<crate::config::Playbook>,
    #[serde(default)]
    revision: String,
}

#[utoipa::path(
    put,
    path = "/v1/config/playbooks",
    tag = "config",
    request_body = UpdatePlaybooksRequest,
    responses(
        (status = 200, description = "Updated playbook definitions", body = ConfigPlaybooksResponse),
        (status = 400, description = "Validation failed or revision is missing"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions"),
        (status = 409, description = "The running config or its file changed; nothing was written", body = ErrorResponse),
        (status = 500, description = "The config could not be checked or saved; nothing was changed", body = ErrorResponse)
    )
)]
pub async fn update_playbooks(
    State(state): State<Arc<AppState>>,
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
    } = body;
    let new_playbooks = Playbooks { playbooks };

    // Serialize concurrent updates and keep in-memory state consistent with disk updates.
    let mut playbooks_guard = state.playbooks.write().await;
    let playbooks_path = state.playbooks_path();
    if let Err(error) = state.check_config_revision(&revision, &playbooks_guard, &playbooks_path) {
        return Ok(config_revision_refused("playbooks", error));
    }

    // Validate, including the rule opt-ins and speaker capability (ADR 028) and
    // the blackhole enablement, TTL cap and lease gate (ADR 027).
    let mut errors = new_playbooks.validate();
    errors.extend(new_playbooks.check_settings(&state.settings, state.announcer.capabilities()));
    if !errors.is_empty() {
        return Ok(validation_failed(errors));
    }

    let old_count = playbooks_guard.playbooks.len();
    let bytes = match new_playbooks.save_with_bytes(&playbooks_path) {
        Ok(bytes) => bytes,
        Err(error) => return Ok(config_save_failed("playbooks", &error)),
    };
    playbooks_guard.value = new_playbooks.clone();
    state.record_config_write(&mut playbooks_guard, &bytes, &playbooks_path);
    let revision = playbooks_guard.revision.clone();
    let loaded_at = chrono::Utc::now();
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

    tracing::info!(target: "prefixd::api::handlers",
        operator = %operator.username,
        count = new_playbooks.playbooks.len(),
        "playbooks updated via API"
    );

    Ok(Json(ConfigPlaybooksResponse {
        total_playbooks: new_playbooks.playbooks.len(),
        playbooks: new_playbooks.playbooks,
        loaded_at: loaded_at.to_rfc3339(),
        revision,
    })
    .into_response())
}

/// Get alerting configuration (redacted secrets)
#[utoipa::path(
    get,
    path = "/v1/config/alerting",
    tag = "config",
    responses(
        (status = 200, description = "Alerting configuration with redacted secrets"),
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
    let destinations: Vec<serde_json::Value> =
        config.destinations.iter().map(|d| d.redacted()).collect();
    let events = config.events.clone();
    let revision = alerting.revision.clone();

    Ok(Json(serde_json::json!({
        "destinations": destinations,
        "events": events,
        "revision": revision,
    })))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateAlertingRequest {
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub destinations: Vec<crate::alerting::DestinationConfig>,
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
        (status = 200, description = "Updated alerting configuration"),
        (status = 400, description = "Validation error or revision is missing"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions"),
        (status = 409, description = "The running config or its file changed; nothing was written", body = ErrorResponse),
        (status = 500, description = "The config could not be checked or saved; nothing was changed", body = ErrorResponse)
    )
)]
pub async fn update_alerting_config(
    State(state): State<Arc<AppState>>,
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
    let (revision, mut new_config) = match body {
        Ok(Json(AlertingUpdate::Valid(request))) => {
            if request.revision.is_empty() {
                return Ok(revision_required());
            }
            (
                request.revision,
                crate::alerting::AlertingConfig {
                    destinations: request.destinations,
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
    if let Err(error) = state.check_config_revision(&revision, &alerting_guard, &alerting_path) {
        return Ok(config_revision_refused("alerting", error));
    }
    let current_config = alerting_guard.value.config().clone();
    let merge_errors = new_config.merge_secrets(&current_config);
    if !merge_errors.is_empty() {
        return Ok(validation_failed(merge_errors));
    }

    // Validate after secret merge
    let errors = new_config.validate();
    if !errors.is_empty() {
        return Ok(validation_failed(errors));
    }

    // Atomic save to alerting.yaml
    let bytes = match new_config.save_with_bytes(&alerting_path) {
        Ok(bytes) => bytes,
        Err(error) => return Ok(config_save_failed("alerting", &error)),
    };
    // Rebuild service and hot-swap
    let old_count = current_config.destinations.len();
    alerting_guard.value = alerting_guard.value.reconfigured(new_config.clone());
    state.record_config_write(&mut alerting_guard, &bytes, &alerting_path);
    let revision = alerting_guard.revision.clone();
    let loaded_at = chrono::Utc::now();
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
        .map(|d| d.redacted())
        .collect();

    Ok(Json(serde_json::json!({
        "destinations": destinations,
        "events": new_config.events,
        "revision": revision,
    }))
    .into_response())
}

/// Send a test alert to all configured destinations
#[utoipa::path(
    post,
    path = "/v1/config/alerting/test",
    tag = "config",
    responses(
        (status = 200, description = "Per-destination alert test results"),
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

    let outcomes: Vec<serde_json::Value> = results
        .into_iter()
        .map(|(index, dest, result)| {
            serde_json::json!({
                "index": index,
                "destination": dest,
                "status": if result.is_ok() { "ok" } else { "error" },
                "error": result.err(),
            })
        })
        .collect();

    Ok(Json(serde_json::json!({ "results": outcomes })))
}

// ---------------------------------------------------------------------------
// Correlation configuration
// ---------------------------------------------------------------------------

/// Get correlation configuration (allowlist-redacted, ADR 014)
#[utoipa::path(
    get,
    path = "/v1/config/correlation",
    tag = "config",
    responses(
        (status = 200, description = "Correlation configuration with redacted secrets"),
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
    let loaded_at = state.correlation_loaded_at.read().await.to_rfc3339();

    Ok(Json(serde_json::json!({
        "config": config.value.redacted(),
        "loaded_at": loaded_at,
        "revision": revision,
    })))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateCorrelationRequest {
    pub config: crate::correlation::CorrelationConfig,
    #[serde(default)]
    pub revision: String,
}

/// Update correlation configuration (admin only)
#[utoipa::path(
    put,
    path = "/v1/config/correlation",
    tag = "config",
    request_body = UpdateCorrelationRequest,
    responses(
        (status = 200, description = "Updated correlation configuration"),
        (status = 400, description = "Validation error or revision is missing"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions"),
        (status = 409, description = "The running config or its file changed; nothing was written", body = ErrorResponse),
        (status = 500, description = "The config could not be checked or saved; nothing was changed", body = ErrorResponse)
    )
)]
pub async fn update_correlation_config(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    body: Result<Json<UpdateCorrelationRequest>, crate::api::error::JsonBodyRejection>,
) -> Result<impl IntoResponse, StatusCode> {
    use crate::domain::OperatorRole;
    use crate::observability::{ActorType, AuditEntry};

    let operator = require_role(&principal, OperatorRole::Admin)?;

    let Json(body) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            tracing::warn!(target: "prefixd::api::handlers", error = %rejection, "invalid correlation config payload");
            return Err(StatusCode::BAD_REQUEST);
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
    let mut correlation_guard = state.correlation_config.write().await;
    let correlation_path = state.correlation_path();
    if let Err(error) =
        state.check_config_revision(&revision, &correlation_guard, &correlation_path)
    {
        return Ok(config_revision_refused("correlation", error));
    }

    // Validate config
    let errors = new_config.validate(&state.settings.ingest_authorization());
    if !errors.is_empty() {
        return Ok(validation_failed(errors));
    }

    // Atomic save to correlation.yaml
    let bytes = match new_config.save_with_bytes(&correlation_path) {
        Ok(bytes) => bytes,
        Err(error) => return Ok(config_save_failed("correlation", &error)),
    };

    // Hot-swap in-memory config
    let previous_enabled = correlation_guard.value.enabled;
    correlation_guard.value = new_config.clone();
    state.record_config_write(&mut correlation_guard, &bytes, &correlation_path);
    let revision = correlation_guard.revision.clone();
    let loaded_at = chrono::Utc::now();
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
    Ok(Json(serde_json::json!({
        "config": new_config.redacted(),
        "loaded_at": loaded_at.to_rfc3339(),
        "revision": revision,
    }))
    .into_response())
}
