use crate::api::error::{Json, Path, Query};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::api::auth::{
    AuthPrincipal, IngestPrincipal, SourceGrant, authorize_ingest, authorize_webhook_hmac,
    require_auth, require_ingest, require_role,
};
use crate::auth::AuthSession;
use crate::db::ListParams;
use crate::domain::{
    AttackEventInput, AttackVector, Direction, MAX_STRING_LEN, deserialize_outgoing_size,
    refuse_nul, validate_confidence, validate_raw_details, validate_source, validate_string_len,
};
use crate::error::{ApiErrorCode, PrefixdError};

use super::{
    AnnouncementOutcome, AppError, ErrorResponse, EventResponse, EventRuleOutcome, UnbanSelection,
    clamp_limit, decode_list_cursor, default_limit, encode_list_cursor, handle_unban,
    handle_unban_with_selection, parse_date_range,
};

// ── Signal Groups API ──────────────────────────────────────────────────

#[derive(Serialize, ToSchema)]
pub struct SignalGroupsListResponse {
    /// List of signal groups in this page
    groups: Vec<crate::correlation::SignalGroup>,
    /// Number of groups returned in this page
    count: usize,
    /// Cursor for the next page (null if no more pages)
    next_cursor: Option<String>,
    /// Whether there are more pages
    has_more: bool,
}

#[derive(Serialize, ToSchema)]
pub struct SignalGroupDetailResponse {
    /// Signal group metadata
    #[serde(flatten)]
    group: crate::correlation::SignalGroup,
    /// Contributing events with source, confidence, source_weight, ingested_at
    events: Vec<crate::correlation::SignalGroupEvent>,
    /// Linked mitigation ID (present when a mitigation was created from this signal group)
    mitigation_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct ListSignalGroupsQuery {
    /// Filter by status (open, resolved, expired)
    status: Option<String>,
    /// Filter by attack vector
    vector: Option<String>,
    /// Number of results per page (default 100, max 1000)
    #[serde(default = "default_limit")]
    limit: u32,
    /// Cursor for pagination (from previous response)
    cursor: Option<String>,
    /// Start of date range (ISO 8601, inclusive)
    start: Option<String>,
    /// End of date range (ISO 8601, exclusive)
    end: Option<String>,
}

/// List signal groups with optional filters and cursor pagination
#[utoipa::path(
    get,
    path = "/v1/signal-groups",
    tag = "signal-groups",
    params(
        ("status" = Option<String>, Query, description = "Exact status: open, resolved or expired; empty or unknown values are invalid"),
        ("vector" = Option<String>, Query, description = "Exact case-sensitive attack vector without NUL"),
        ("limit" = Option<u32>, Query, description = "Max results (default 100, max 1000)"),
        ("cursor" = Option<String>, Query, description = "Opaque s1 continuation from next_cursor (max 128 bytes); superseded timestamp-only cursors are rejected"),
        ("start" = Option<String>, Query, description = "Inclusive RFC3339 start; empty or malformed supplied values are invalid"),
        ("end" = Option<String>, Query, description = "Exclusive RFC3339 end; empty or malformed supplied values are invalid"),
    ),
    responses(
        (status = 200, description = "List of signal groups", body = SignalGroupsListResponse),
        (status = 400, description = "Invalid vector/date/status filter or invalid/superseded signal-group cursor", body = ErrorResponse),
        (status = 401, description = "Authentication required"),
    )
)]
pub async fn list_signal_groups(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<ListSignalGroupsQuery>,
) -> Result<axum::response::Response, StatusCode> {
    require_auth(&principal)?;
    if let Err(error) = refuse_nul("vector", query.vector.as_deref()) {
        return Ok(AppError(error).into_response());
    }

    let status_filter = match query.status.as_deref().map(str::parse).transpose() {
        Ok(status) => status,
        Err(_) => {
            return Ok(AppError(PrefixdError::InvalidRequest(
                "invalid status filter; expected open, resolved or expired".into(),
            ))
            .into_response());
        }
    };

    let limit = clamp_limit(query.limit);
    let cursor = match query.cursor.as_deref() {
        None => None,
        Some(value) => match decode_list_cursor(value, "s1.") {
            Some(cursor) => Some(cursor),
            None => return Ok(AppError(PrefixdError::InvalidRequest(
                "invalid signal-group cursor; use next_cursor from a fresh signal-group listing (s1, at most 128 bytes)".into(),
            )).into_response()),
        },
    };
    let (start, end) = match parse_date_range(query.start.as_deref(), query.end.as_deref()) {
        Ok(bounds) => bounds,
        Err(error) => return Ok(AppError(error).into_response()),
    };
    let params = ListParams {
        limit: limit + 1,
        cursor,
        start,
        end,
    };

    let filter = crate::correlation::SignalGroupFilter {
        status: status_filter,
        vector: query.vector,
        start: params.start,
        end: params.end,
    };

    let mut groups = state
        .repo
        .list_signal_groups(&filter, &params)
        .await
        .map_err(super::internal_error)?;

    let has_more = groups.len() > limit as usize;
    if has_more {
        groups.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        groups
            .last()
            .map(|g| encode_list_cursor(g.created_at, g.group_id, "s1."))
    } else {
        None
    };
    let count = groups.len();

    Ok(Json(SignalGroupsListResponse {
        groups,
        count,
        next_cursor,
        has_more,
    })
    .into_response())
}

/// Get a specific signal group by ID with contributing events
#[utoipa::path(
    get,
    path = "/v1/signal-groups/{id}",
    tag = "signal-groups",
    params(
        ("id" = Uuid, Path, description = "Signal group ID")
    ),
    responses(
        (status = 200, description = "Signal group detail with contributing events", body = SignalGroupDetailResponse),
        (status = 401, description = "Authentication required"),
        (status = 404, description = "Signal group not found"),
    )
)]
pub async fn get_signal_group(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
) -> Result<Json<SignalGroupDetailResponse>, StatusCode> {
    require_auth(&principal)?;

    let group = state
        .repo
        .get_signal_group(id)
        .await
        .map_err(super::internal_error)?
        .ok_or(StatusCode::NOT_FOUND)?;

    let events = state
        .repo
        .list_signal_group_events(id)
        .await
        .map_err(super::internal_error)?;

    let mitigation_id = state
        .repo
        .find_mitigation_id_by_signal_group(id)
        .await
        .map_err(super::internal_error)?;

    Ok(Json(SignalGroupDetailResponse {
        group,
        events,
        mitigation_id,
    }))
}

// ==========================================================================
// Alertmanager webhook adapter
// ==========================================================================

/// Alertmanager v4 or Grafana v1 webhook payload.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertmanagerWebhookPayload {
    /// Payload version ("4" for Alertmanager, "1" for Grafana webhook contact points)
    pub version: String,
    /// Group status (firing, resolved)
    #[serde(default)]
    pub status: String,
    /// List of alerts in this notification
    pub alerts: Vec<AlertmanagerAlert>,
    /// Labels shared by all alerts in the group
    #[serde(default)]
    pub group_labels: HashMap<String, String>,
    /// Labels common to all alerts in the group
    #[serde(default)]
    pub common_labels: HashMap<String, String>,
    /// Annotations common to all alerts in the group
    #[serde(default)]
    pub common_annotations: HashMap<String, String>,
    /// External Alertmanager URL
    #[serde(default)]
    pub external_url: String,
}

/// A single alert from the Alertmanager webhook.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertmanagerAlert {
    /// Alert status: "firing" or "resolved"
    pub status: String,
    /// Alert labels. A firing report requires `victim_ip` (an IP address) and
    /// `vector` (an attack vector name). A resolved report without either
    /// reads the missing value from its stored firing.
    #[serde(default)]
    pub labels: HashMap<String, String>,
    /// Alert annotations
    #[serde(default)]
    pub annotations: HashMap<String, String>,
    /// Required RFC3339 start time, shared by every notification for one firing
    #[serde(default)]
    #[schema(required = true, nullable = false)]
    pub starts_at: Option<String>,
    /// End time of the alert (present when resolved)
    #[serde(default)]
    pub ends_at: Option<String>,
    /// URL for the alert in the generator
    #[serde(default)]
    pub generator_url: Option<String>,
    /// Required nonblank fingerprint; combined with startsAt to identify one firing
    #[serde(default)]
    #[schema(required = true, nullable = false)]
    pub fingerprint: Option<String>,
}

/// Per-alert result in the Alertmanager webhook response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertmanagerAlertResult {
    /// Present only when this creation request committed intent without a successful speaker reply.
    /// Omission is not evidence of enforcement; this outcome is not persisted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announcement_outcome: Option<AnnouncementOutcome>,
    /// Index in the alerts array
    pub index: usize,
    /// Processing status: a ban's status, `duplicate`, an unban's `withdrawn`, `unban_deferred`, `rule_kept` or `no_active_mitigation`, or `error`
    pub status: String,
    /// Event ID created for this alert (if any)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<Uuid>,
    /// Mitigation ID affected (if any)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitigation_id: Option<Uuid>,
    /// Mitigations an unban left as they were; see `EventResponse`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kept_mitigation_ids: Vec<Uuid>,
    /// Error message (if processing failed)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Stable machine-readable error code when this alert failed; omitted on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<ApiErrorCode>,
    /// `renewed`: the smaller rule renewed after this event's rule was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
    /// Unmet thresholds for `awaiting_corroboration`, or for an `extended` ban
    /// that only renewed another playbook's rule while its own playbook waits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Present when a ban created or extended at least one rule and another one
    /// failed with a server error. Says how many, and what a resend does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Response for the Alertmanager webhook endpoint.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertmanagerWebhookResponse {
    /// Number of alerts successfully processed
    pub processed: u32,
    /// Number of alerts that failed processing
    pub failed: u32,
    /// Per-alert results
    pub results: Vec<AlertmanagerAlertResult>,
}

/// Map Alertmanager severity label to confidence score.
fn alertmanager_severity_to_confidence(severity: Option<&str>) -> f32 {
    match severity {
        Some("critical") => 0.9,
        Some("warning") => 0.7,
        Some("info") => 0.5,
        _ => 0.5,
    }
}

/// Parse comma-separated ports such as `"123, 11211"`. Any empty or invalid
/// entry rejects the whole list, so a malformed annotation never becomes empty.
fn parse_port_list(raw: &str) -> Option<Vec<u16>> {
    raw.split(',')
        .map(|port| port.trim().parse::<u16>().ok())
        .collect()
}

/// Parse an optional i64 from annotations.
fn parse_optional_i64(annotations: &HashMap<String, String>, key: &str) -> Option<i64> {
    annotations.get(key).and_then(|v| v.parse::<i64>().ok())
}

/// Ingest alerts from Alertmanager v4 or Grafana v1 webhook
#[utoipa::path(
    post,
    path = "/v1/signals/alertmanager",
    tag = "signals",
    request_body = AlertmanagerWebhookPayload,
    responses(
        (status = 200, description = "Alerts processed. An alert without labels.victim_ip or labels.vector, a Grafana DatasourceNoData/DatasourceError alert with labels.rulename, or a skipped Grafana outage/edit state reason is an error item with code validation_failed and creates or ends no event or rule. Items awaiting_corroboration include a reason, as does an extended item that only renewed an earned rule", body = AlertmanagerWebhookResponse),
        (status = 503, description = "At least one alert needs a resend, including ban_admission_changed, lookup_unavailable or storage_unavailable. Neither internal_error nor a successful attack_already_ended requests one. Before the handler runs, the answer is an `ErrorResponse`.", body = AlertmanagerWebhookResponse),
        (status = 400, description = "Malformed payload or unsupported version (expected '4' or '1')"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "The credential is not bound to `alertmanager`"),
    )
)]
pub async fn ingest_alertmanager(
    State(state): State<Arc<AppState>>,
    IngestPrincipal(principal): IngestPrincipal,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    ingest_alertmanager_inner(state, principal, body).await
}

async fn ingest_alertmanager_inner(
    state: Arc<AppState>,
    principal: AuthPrincipal,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<AlertmanagerWebhookResponse>), AppError> {
    let grant = authorize_ingest(&principal, "alertmanager").map_err(AppError)?;

    // Parse body as JSON — return 400 for malformed payloads
    let malformed = |reason: String| {
        AppError(PrefixdError::InvalidRequest(format!(
            "malformed Alertmanager payload: {reason}"
        )))
    };
    // A duplicate member at any depth, such as a second `status`, is refused
    // rather than letting the last one decide between firing and resolved.
    let raw = crate::api::error::unique_json(&body).map_err(malformed)?;
    let payload: AlertmanagerWebhookPayload =
        crate::api::error::decode_value(&raw).map_err(malformed)?;

    let grafana_v1 = match payload.version.as_str() {
        "4" => false,
        "1" => true,
        _ => {
            return Err(AppError(PrefixdError::InvalidRequest(
                "unsupported Alertmanager webhook version, expected '4' or '1'".into(),
            )));
        }
    };

    // Validate alerts array is not empty
    if payload.alerts.is_empty() {
        return Err(AppError(PrefixdError::InvalidRequest(
            "alerts array is empty".into(),
        )));
    }

    let mut results = Vec::with_capacity(payload.alerts.len());
    let mut processed = 0u32;
    let mut failed = 0u32;
    let mut retry = false;

    let mut wait_until = None;
    for (index, alert) in payload.alerts.into_iter().enumerate() {
        match process_alertmanager_alert(&state, &grant, &alert, index, grafana_v1, &mut wait_until)
            .await
        {
            Ok(result) => {
                processed += 1;
                results.push(result);
            }
            Err(AlertError {
                code,
                message,
                details,
            }) => {
                failed += 1;
                retry |= super::retry_ingest(code);
                results.push(AlertmanagerAlertResult {
                    announcement_outcome: None,
                    index,
                    status: "error".into(),
                    event_id: None,
                    mitigation_id: None,
                    kept_mitigation_ids: Vec::new(),
                    error: Some(message),
                    code: Some(code),
                    details,
                    reason: None,
                    warning: None,
                });
            }
        }
    }

    tracing::info!(target: "prefixd::api::handlers",
        processed = processed,
        failed = failed,
        total = results.len(),
        "alertmanager webhook processed"
    );

    Ok((
        if retry {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        },
        Json(AlertmanagerWebhookResponse {
            processed,
            failed,
            results,
        }),
    ))
}

/// One failed alert's stable code and public message.
struct AlertError {
    code: ApiErrorCode,
    message: String,
    details: Option<serde_json::Value>,
}

impl AlertError {
    fn validation(message: impl Into<String>) -> Self {
        Self {
            code: ApiErrorCode::ValidationFailed,
            message: message.into(),
            details: None,
        }
    }

    fn from_error(error: PrefixdError) -> Self {
        Self {
            code: error.code(),
            message: error.public_message(),
            details: ErrorResponse::from_error(&error).details,
        }
    }
}

/// Return the processed alert or its coded error.
async fn process_alertmanager_alert(
    state: &Arc<AppState>,
    grant: &SourceGrant,
    alert: &AlertmanagerAlert,
    index: usize,
    grafana_v1: bool,
    wait_until: &mut Option<tokio::time::Instant>,
) -> Result<AlertmanagerAlertResult, AlertError> {
    let action = if alert.status == "resolved" {
        "unban"
    } else {
        "ban"
    };

    // Grafana sends synthetic DatasourceNoData and DatasourceError alerts
    // (both directly in version "1" and through an external Alertmanager in
    // version "4") that inherit the rule's static labels and move the original
    // alert name to `rulename`. Never treat those data source health
    // notifications as attacks, and return 200 with validation_failed so
    // Grafana does not retry forever. Require `rulename` so a plain
    // Alertmanager rule with one of those names is still processed.
    if let Some(alertname @ ("DatasourceNoData" | "DatasourceError")) =
        alert.labels.get("alertname").map(String::as_str)
        && alert
            .labels
            .get("rulename")
            .is_some_and(|value| !value.is_empty())
    {
        return Err(AlertError::validation(format!(
            "ignored Grafana {alertname} alert: data source health notifications are not attack reports"
        )));
    }
    // Skip Grafana state reasons that represent a data source failure or rule
    // edit rather than an attack start or real recovery (versions "1" and "4").
    // Firings with "Error, KeepLast" or "NoData, KeepLast" stay attacks;
    // resolves with "Paused" or "RuleDeleted" still withdraw because no later
    // resolve will follow.
    if let Some(reason) = alert
        .annotations
        .get("grafana_state_reason")
        .map(String::as_str)
    {
        let skip = if action == "unban" {
            matches!(
                reason,
                "Updated" | "Error" | "NoData" | "Error, KeepLast" | "NoData, KeepLast"
            )
        } else {
            matches!(reason, "NoData" | "Error")
        };
        if skip {
            let kind = if action == "unban" {
                "resolved alert"
            } else {
                "firing alert"
            };
            let detail = if action == "unban" {
                "does not end an attack"
            } else {
                "data source health notifications are not attack reports"
            };
            return Err(AlertError::validation(format!(
                "ignored Grafana {kind} with grafana_state_reason={reason}: {detail}"
            )));
        }
    }

    // One identity for firing and resolved alerts, independent of timestamp
    // spelling.
    let fingerprint = alert
        .fingerprint
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| AlertError::validation("fingerprint is required and must not be blank"))?;
    let timestamp = alert
        .starts_at
        .as_deref()
        .and_then(|value| crate::time::parse_report(value).ok())
        .ok_or_else(|| {
            AlertError::validation("startsAt is required and must be an RFC3339 timestamp")
        })?;
    // Alertmanager keeps startsAt, and its endsAt (resolve_timeout, a second
    // Prometheus) can lie after a newer firing. Grafana can shift startsAt, or
    // it differs between instances.
    let end_at = if grafana_v1 {
        let ends_at = alert
            .ends_at
            .as_deref()
            .and_then(|value| crate::time::parse_report(value).ok());
        ends_at.map_or(timestamp, |end| end.min(state.clock.now()).max(timestamp))
    } else {
        timestamp
    };
    let external_event_id = format!("{fingerprint}:{timestamp:.9}");
    validate_string_len(&external_event_id, "event_id", MAX_STRING_LEN)
        .map_err(AlertError::from_error)?;

    // Only these two labels make an attack report. `instance` and `alertname`
    // are ordinary labels, and annotations are not attack fields.
    let mut vector_label = alert
        .labels
        .get("vector")
        .filter(|value| !value.is_empty())
        .cloned();
    let mut victim_label = alert
        .labels
        .get("victim_ip")
        .filter(|value| !value.is_empty())
        .cloned();
    let mut unban_turn = None;
    let mut unban_start = None;

    // A firing opened by an earlier release from `labels.instance` has a
    // stored firing and rule but no victim_ip or vector on its resolve.
    if action == "unban" && (victim_label.is_none() || vector_label.is_none()) {
        let start = tokio::time::Instant::now();
        let turn = state.fence.begin_turn().map_err(AlertError::from_error)?;
        // Wait for a ban in admission under the lifecycle lock, as the shared
        // episode unban does before selecting its rule.
        let ban = tokio::time::timeout_at(start + super::UNBAN_STORAGE_TIMEOUT, async {
            let _lifecycle = state.mitigation_lock.lock().await;
            state
                .repo
                .find_ban_event_by_external_id(grant.source(), &external_event_id)
                .await
        })
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded));
        turn.ensure().map_err(AlertError::from_error)?;
        let ban = ban.map_err(|error| {
            super::log_database_error(&error, "alertmanager alert");
            AlertError::from_error(PrefixdError::UnbanStorageUnavailable)
        })?;
        unban_turn = Some(turn);
        unban_start = Some(start);
        match ban {
            Some(ban) => {
                if victim_label.is_none() {
                    victim_label = Some(ban.victim_ip);
                }
                if vector_label.is_none() {
                    vector_label = Some(ban.vector);
                }
            }
            None => {
                let missing = match (victim_label.is_none(), vector_label.is_none()) {
                    (true, true) => {
                        "missing victim_ip and vector: labels.victim_ip and labels.vector are required, and no stored firing matches this fingerprint and startsAt"
                    }
                    (true, false) => {
                        "missing victim_ip: labels.victim_ip is required, and no stored firing matches this fingerprint and startsAt"
                    }
                    (false, true) => {
                        "missing vector: labels.vector is required, and no stored firing matches this fingerprint and startsAt"
                    }
                    (false, false) => unreachable!(),
                };
                return Err(AlertError::validation(missing));
            }
        }
    }

    let (vector_str, victim_ip) = match (vector_label, victim_label) {
        (Some(vector), Some(victim)) => (vector, victim),
        (None, Some(_)) => {
            return Err(AlertError::validation(
                "missing vector: labels.vector is required",
            ));
        }
        (Some(_), None) => {
            return Err(AlertError::validation(
                "missing victim_ip: labels.victim_ip is required",
            ));
        }
        (None, None) => {
            return Err(AlertError::validation(
                "missing victim_ip and vector: labels.victim_ip and labels.vector are required",
            ));
        }
    };
    let vector: AttackVector = vector_str.parse().unwrap_or(AttackVector::Unknown);
    if victim_ip.parse::<IpAddr>().is_err() {
        return Err(AlertError::validation("invalid IP address in victim_ip"));
    }

    // Extract optional fields
    let bps = parse_optional_i64(&alert.annotations, "bps");
    let pps = parse_optional_i64(&alert.annotations, "pps");
    let confidence =
        alertmanager_severity_to_confidence(alert.labels.get("severity").map(|s| s.as_str()));

    // Source ports matter only for a ban; a bad annotation never blocks an unban.
    let top_src_ports = match alert.annotations.get("top_src_ports") {
        Some(raw) if action == "ban" => Some(parse_port_list(raw).ok_or_else(|| {
            AlertError::validation(
                "invalid annotations.top_src_ports (expected comma-separated ports)",
            )
        })?),
        _ => None,
    };

    let input = AttackEventInput {
        event_id: Some(external_event_id),
        timestamp,
        source: "alertmanager".to_string(),
        victim_ip,
        vector,
        bps,
        pps,
        direction: None,
        outgoing_bps: None,
        outgoing_pps: None,
        top_dst_ports: None,
        top_src_ports,
        confidence: Some(confidence),
        action: action.to_string(),
        raw_details: None,
    };

    // Delegate to the existing event ingestion pipeline
    match input.action.as_str() {
        "unban" => {
            let unban = async {
                let (turn, start) = match (unban_turn, unban_start) {
                    (Some(turn), Some(start)) => (turn, start),
                    _ => (
                        state.fence.begin_turn().map_err(AppError)?,
                        tokio::time::Instant::now(),
                    ),
                };
                let episode = UnbanSelection::Episode(Some(
                    crate::domain::AlertFingerprintEnd::new(fingerprint, end_at),
                ));
                handle_unban_with_selection(state.clone(), grant, input, episode, turn, start).await
            };
            match unban.await {
                // `withdrawn`, `unban_deferred`, `rule_kept` or `no_active_mitigation`, as the unban answered.
                Ok((_status, Json(resp))) => Ok(AlertmanagerAlertResult {
                    announcement_outcome: resp.announcement_outcome,
                    index,
                    status: resp.status,
                    event_id: Some(resp.event_id),
                    mitigation_id: resp.mitigation_id,
                    kept_mitigation_ids: resp.kept_mitigation_ids,
                    error: None,
                    code: None,
                    details: None,
                    reason: resp.reason,
                    warning: resp.warning,
                }),
                Err(AppError(e)) => {
                    super::log_database_error(&e, "alertmanager alert");
                    Err(AlertError::from_error(e))
                }
            }
        }
        _ => match super::handle_ban_with_adapter(
            state.clone(),
            grant,
            input,
            super::BanMapping::Direct,
            wait_until,
        )
        .await
        {
            Ok((_status, Json(resp))) => Ok(AlertmanagerAlertResult {
                announcement_outcome: resp.announcement_outcome,
                index,
                status: resp.status,
                event_id: Some(resp.event_id),
                mitigation_id: resp.mitigation_id,
                kept_mitigation_ids: resp.kept_mitigation_ids,
                error: None,
                code: None,
                details: None,
                reason: resp.reason,
                warning: resp.warning,
            }),
            Err(AppError(PrefixdError::DuplicateEvent { .. })) => Ok(AlertmanagerAlertResult {
                announcement_outcome: None,
                index,
                status: "duplicate".to_string(),
                event_id: None,
                mitigation_id: None,
                kept_mitigation_ids: Vec::new(),
                error: None,
                code: None,
                details: None,
                reason: None,
                warning: None,
            }),
            Err(AppError(e)) => {
                super::log_database_error(&e, "alertmanager alert");
                Err(AlertError::from_error(e))
            }
        },
    }
}

// ==========================================================================
// FastNetMon signal adapter
// ==========================================================================

/// FastNetMon webhook payload (JSON notify format).
///
/// Accepts FastNetMon's native notify format with IP, attack details,
/// direction, and bandwidth metrics. The `action` field determines the
/// confidence mapping (ban=0.9, partial_block=0.7, alert=0.5 by default,
/// overridable in correlation config).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FastNetMonPayload {
    /// Action type: "ban", "unban", "partial_block", or "alert"; a total-hostgroup
    /// alert sends only "ban" or "unban"
    pub action: String,
    /// Victim IP address under attack; required for host alerts, absent from
    /// total-hostgroup alerts
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Scope of the alert: "host" (or absent) or "hostgroup" (FastNetMon
    /// Advanced total hostgroup)
    #[serde(default)]
    pub alert_scope: Option<String>,
    /// Total-hostgroup name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostgroup_name: Option<String>,
    /// Parent hostgroup of a total hostgroup
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_hostgroup_name: Option<String>,
    /// The total hostgroup's networks. A ban needs exactly one, which becomes
    /// the prefix event's destination; an unban does not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostgroup_networks: Option<Vec<String>>,
    /// Attack details with traffic metrics and classification
    #[serde(default)]
    pub attack_details: Option<FastNetMonAttackDetails>,
    /// Sampled packets, one object each with `protocol`, `destination_ip`,
    /// `source_port` and `packets` (FastNetMon's
    /// `serialize_simple_packet_to_json`). UDP samples to the victim select
    /// reflector source ports; entries that do not parse are ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_dump_detailed: Option<serde_json::Value>,
}

/// Attack details from FastNetMon.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FastNetMonAttackDetails {
    /// UUID of the attack (used as external_event_id for dedup)
    #[serde(default)]
    pub attack_uuid: Option<String>,
    /// Attack severity: "low", "middle", "high"
    #[serde(default)]
    pub attack_severity: Option<String>,
    /// Detection source: "automatic", "manual", etc.
    #[serde(default)]
    pub attack_detection_source: Option<String>,
    /// Detection threshold type: "bytes per second", "packets per second", etc.
    #[serde(default)]
    pub attack_detection_threshold: Option<String>,
    /// Detection direction: "incoming", "outgoing"; unclear or wrongly typed
    /// values mean undirected.
    #[serde(default, deserialize_with = "fastnetmon_direction_value")]
    pub attack_detection_threshold_direction: Option<String>,
    /// Attack start timestamp
    #[serde(default)]
    pub attack_start: Option<String>,
    /// Protocol version: "IPv4" or "IPv6"
    #[serde(default)]
    pub protocol_version: Option<String>,
    /// Host group
    #[serde(default)]
    pub host_group: Option<String>,
    /// Host network
    #[serde(default)]
    pub host_network: Option<String>,

    // Per-protocol incoming traffic metrics
    #[serde(default)]
    pub incoming_udp_pps: Option<i64>,
    #[serde(default)]
    pub incoming_udp_traffic_bits: Option<i64>,
    #[serde(default)]
    pub incoming_tcp_pps: Option<i64>,
    #[serde(default)]
    pub incoming_tcp_traffic_bits: Option<i64>,
    #[serde(default)]
    pub incoming_syn_tcp_pps: Option<i64>,
    #[serde(default)]
    pub incoming_syn_tcp_traffic_bits: Option<i64>,
    #[serde(default)]
    pub incoming_icmp_pps: Option<i64>,
    #[serde(default)]
    pub incoming_icmp_traffic_bits: Option<i64>,
    #[serde(default)]
    pub incoming_ip_fragmented_pps: Option<i64>,
    #[serde(default)]
    pub incoming_ip_fragmented_traffic_bits: Option<i64>,

    // Per-protocol outgoing traffic metrics. They only name the kind of an
    // attack that the address sent, so an unclear one is missing.
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub outgoing_udp_pps: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub outgoing_udp_traffic_bits: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub outgoing_tcp_pps: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub outgoing_tcp_traffic_bits: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub outgoing_syn_tcp_pps: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub outgoing_icmp_pps: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub outgoing_icmp_traffic_bits: Option<i64>,

    // Totals
    #[serde(default)]
    pub total_incoming_pps: Option<i64>,
    #[serde(default)]
    pub total_incoming_traffic_bits: Option<i64>,
    #[serde(default)]
    pub total_incoming_flows: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub total_outgoing_pps: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub total_outgoing_traffic_bits: Option<i64>,
    #[serde(default)]
    pub total_outgoing_flows: Option<i64>,
}

/// Classify attack vector from FastNetMon attack details.
///
/// The leading protocol of TCP, UDP and ICMP decides. An incoming attack is
/// `unknown` when a rule for that protocol would miss most of the traffic. An
/// attack that the address sent, which gets no rule, is read from the outgoing
/// counters the same way. Any other outgoing report keeps the incoming ones.
fn classify_fastnetmon_vector(details: &FastNetMonAttackDetails) -> AttackVector {
    if crate::domain::sends_attack(
        fastnetmon_direction(Some(details)),
        [
            details.total_incoming_pps,
            details.total_incoming_traffic_bits,
        ],
        [
            details.total_outgoing_pps,
            details.total_outgoing_traffic_bits,
        ],
    ) {
        return classify_fastnetmon_vector(&FastNetMonAttackDetails {
            attack_detection_threshold_direction: None,
            incoming_udp_pps: details.outgoing_udp_pps,
            incoming_udp_traffic_bits: details.outgoing_udp_traffic_bits,
            incoming_tcp_pps: details.outgoing_tcp_pps,
            incoming_tcp_traffic_bits: details.outgoing_tcp_traffic_bits,
            incoming_syn_tcp_pps: details.outgoing_syn_tcp_pps,
            incoming_icmp_pps: details.outgoing_icmp_pps,
            incoming_icmp_traffic_bits: details.outgoing_icmp_traffic_bits,
            total_incoming_pps: details.total_outgoing_pps,
            total_incoming_traffic_bits: details.total_outgoing_traffic_bits,
            ..details.clone()
        });
    }
    let vector = leading_fastnetmon_vector(details);
    if fastnetmon_direction(Some(details)) == Some(Direction::Outgoing) {
        return vector;
    }
    if misses_most_traffic(vector, details) {
        AttackVector::Unknown
    } else {
        vector
    }
}

/// Whether a rule for the leading protocol would miss most of the incoming
/// traffic. The notify script has the same rule. Missing or zero totals are not
/// compared.
///
/// FastNetMon counts GRE, ESP and every protocol but TCP, UDP and ICMP only in
/// its total. The threshold that crossed does not decide: Community does not
/// report it, and tests packets first, so a bandwidth flood often counts as
/// packets per second.
fn misses_most_traffic(vector: AttackVector, details: &FastNetMonAttackDetails) -> bool {
    let count = |value: Option<i64>| value.map(i128::from);
    let known = |total: Option<i64>| count(total).filter(|total| *total > 0);
    let Some(total_pps) = known(details.total_incoming_pps) else {
        return false;
    };
    let total_bits = known(details.total_incoming_traffic_bits);
    let udp_bits = count(details.incoming_udp_traffic_bits);
    let tcp_bits = count(details.incoming_tcp_traffic_bits);
    let icmp_bits = count(details.incoming_icmp_traffic_bits);
    let syn_pps = count(details.incoming_syn_tcp_pps).unwrap_or(0);
    let half = |pps: i128| pps * 2 >= total_pps;
    match vector {
        AttackVector::UdpFlood => {
            // Below half of the packets, or most bits outside the three
            // protocols: small UDP packets beside a GRE flood.
            !half(count(details.incoming_udp_pps).unwrap_or(0))
                || matches!((total_bits, udp_bits, tcp_bits, icmp_bits),
                    (Some(total), Some(udp), Some(tcp), Some(icmp))
                        if (total - udp - tcp - icmp) * 2 > total)
        }
        // Half of all packets is not a normal share for ICMP or SYN.
        AttackVector::IcmpFlood => !half(count(details.incoming_icmp_pps).unwrap_or(0)),
        _ if half(syn_pps) => false,
        // Other TCP: its shares of the packets and of the bits must add up to a
        // whole, or a flood of large packets hides behind small ACKs.
        _ => {
            let tcp_pps = count(details.incoming_tcp_pps).unwrap_or(0).max(syn_pps);
            !half(tcp_pps)
                || matches!((total_bits, tcp_bits), (Some(total), Some(tcp))
                    if tcp_pps * total + tcp * total_pps < total_pps * total)
        }
    }
}

fn leading_fastnetmon_vector(details: &FastNetMonAttackDetails) -> AttackVector {
    let udp_pps = details.incoming_udp_pps.unwrap_or(0);
    let tcp_pps = details.incoming_tcp_pps.unwrap_or(0);
    let syn_pps = details.incoming_syn_tcp_pps.unwrap_or(0);
    let icmp_pps = details.incoming_icmp_pps.unwrap_or(0);

    // Check for SYN flood: SYN PPS is dominant fraction of TCP
    // More than 60% exactly: cross-multiplied, so 60.1% is not truncated to 60%.
    if syn_pps > 0
        && (tcp_pps == 0 || i128::from(syn_pps) * 100 > i128::from(tcp_pps.max(1)) * 60)
        && syn_pps > udp_pps.max(icmp_pps)
    {
        return AttackVector::SynFlood;
    }

    // Pick the dominant protocol by PPS
    let max_pps = udp_pps.max(tcp_pps).max(icmp_pps);
    if max_pps == 0 {
        return AttackVector::Unknown;
    }

    if udp_pps == max_pps {
        AttackVector::UdpFlood
    } else if icmp_pps == max_pps {
        AttackVector::IcmpFlood
    } else {
        // TCP flood (non-SYN dominant)
        AttackVector::AckFlood
    }
}

/// Classify a FastNetMon payload, upgrading a UDP flood to `udp_amplification`
/// when sampled packets show reflector source ports (ADR 028).
///
/// Only a UDP-dominant attack is upgraded. Each library port whose share of
/// sampled UDP packets (weighted by `packets`) is at least `min_src_port_share`
/// is kept, ranked by share. The sample holds both directions, so an incoming
/// attack counts only packets to the victim: the answers of a flooded DNS
/// server are not reflection. With no dump, no UDP sample or no qualifying
/// port, the counter classification stands and no ports are reported.
fn classify_fastnetmon(
    payload: &FastNetMonPayload,
    amplification: &crate::config::AmplificationConfig,
) -> (AttackVector, Option<Vec<u16>>) {
    let vector = payload
        .attack_details
        .as_ref()
        .map(classify_fastnetmon_vector)
        .unwrap_or(AttackVector::Unknown);
    if vector != AttackVector::UdpFlood {
        return (vector, None);
    }
    let address = |ip: &str| ip.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    let victim = payload.ip.as_deref().and_then(address);
    let outgoing =
        fastnetmon_direction(payload.attack_details.as_ref()) == Some(Direction::Outgoing);
    let mut packets_by_port: HashMap<u16, u128> = HashMap::new();
    let mut total: u128 = 0;
    let samples = payload
        .packet_dump_detailed
        .as_ref()
        .and_then(serde_json::Value::as_array);
    for sample in samples.into_iter().flatten() {
        let field = |name| sample.get(name).and_then(serde_json::Value::as_u64);
        if sample.get("protocol").and_then(serde_json::Value::as_str) != Some("udp") {
            continue;
        }
        let destination = sample
            .get("destination_ip")
            .and_then(serde_json::Value::as_str)
            .and_then(address);
        if !outgoing && (destination.is_none() || destination != victim) {
            continue;
        }
        let (Some(port), Some(packets)) = (
            field("source_port").and_then(|port| u16::try_from(port).ok()),
            field("packets"),
        ) else {
            continue;
        };
        *packets_by_port.entry(port).or_default() += u128::from(packets);
        total += u128::from(packets);
    }
    let library = amplification.library_ports();
    let mut ports: Vec<(u16, u128)> = packets_by_port
        .into_iter()
        .filter(|(port, packets)| {
            library.contains(port)
                && *packets as f64 >= amplification.min_src_port_share * total as f64
        })
        .collect();
    if total == 0 || ports.is_empty() {
        return (vector, None);
    }
    ports.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    (
        AttackVector::UdpAmplification,
        Some(
            ports
                .into_iter()
                .take(crate::domain::MAX_TOP_SRC_PORTS)
                .map(|(port, _)| port)
                .collect(),
        ),
    )
}

/// A FastNetMon direction value. Missing, null or wrongly typed values mean no
/// direction, as does any string `fastnetmon_direction` does not recognize.
fn fastnetmon_direction_value<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(serde_json::Value::deserialize(deserializer)?
        .as_str()
        .map(str::to_owned))
}

/// Direction of a FastNetMon trigger. Missing or unrecognized values stay
/// undirected, which ingestion treats as incoming.
fn fastnetmon_direction(details: Option<&FastNetMonAttackDetails>) -> Option<Direction> {
    Direction::parse(details?.attack_detection_threshold_direction.as_deref()?)
}

/// Ingest a signal from FastNetMon
#[utoipa::path(
    post,
    path = "/v1/signals/fastnetmon",
    tag = "signals",
    request_body = FastNetMonPayload,
    responses(
        (status = 202, description = "Event processed. A ban awaiting_corroboration includes a reason, as does an extended ban that only renewed an earned rule. A total-hostgroup unban whose `attack_uuid` matches no ban from this source answers `no_active_mitigation` with the nil `event_id`; it is not persisted", body = EventResponse),
        (status = 400, description = "Malformed payload, an unsupported `alert_scope`, or a total-hostgroup ban without exactly one network or with malformed counters"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "The credential is not bound to `fastnetmon` (host alerts) or `fastnetmon-hostgroup` (any other `alert_scope`)"),
        (status = 422, description = "Guardrail refusal, including every detector prefix admission check. `details.renewed` names a smaller rule that was renewed instead of expiring"),
        (status = 500, description = "An unexpected server error, such as a stored row that cannot be decoded"),
        (status = 503, description = "The database or local blackhole inventory is unavailable (storage_unavailable), admission changed (ban_admission_changed), the controller is in standby or draining, or an unban is incomplete. Resend the same attack ID"),
    )
)]
pub async fn ingest_fastnetmon(
    State(state): State<Arc<AppState>>,
    IngestPrincipal(principal): IngestPrincipal,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    ingest_fastnetmon_inner(state, principal, body).await
}

async fn ingest_fastnetmon_inner(
    state: Arc<AppState>,
    principal: AuthPrincipal,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<EventResponse>), AppError> {
    require_ingest(&principal).map_err(AppError)?;

    // Parse body as JSON — return 400 for malformed payloads
    // Keep the payload as sent for `raw_details`: the typed parse drops every
    // field the adapter does not model. The body is the detector's JSON only,
    // under the request body cap; headers, and so credentials, are not in it.
    let malformed = |reason: String| {
        AppError(PrefixdError::InvalidRequest(format!(
            "malformed FastNetMon payload: {reason}"
        )))
    };
    // A duplicate member at any depth, such as a second `action`, is refused
    // rather than letting the last one decide between ban and unban.
    let raw = crate::api::error::unique_json(&body).map_err(malformed)?;
    let payload: FastNetMonPayload = crate::api::error::decode_value(&raw).map_err(malformed)?;
    // A host alert is `fastnetmon`; any other scope is a hostgroup alert,
    // which has its own source so prefix authority stays separate (ADR 034 §12).
    let claimed = match payload.alert_scope.as_deref() {
        None | Some("host") => "fastnetmon",
        Some(_) => "fastnetmon-hostgroup",
    };
    let grant = authorize_ingest(&principal, claimed).map_err(AppError)?;
    match payload.alert_scope.as_deref() {
        None | Some("host") => {}
        Some("hostgroup") => {
            return ingest_fastnetmon_hostgroup(state, &grant, payload, raw).await;
        }
        Some(_) => {
            return Err(AppError(PrefixdError::InvalidRequest(
                "unsupported alert_scope; prefixd maps host alerts and FastNetMon Advanced total-hostgroup alerts (\"hostgroup\")".into(),
            )));
        }
    }

    // Validate required fields
    let Some(ip) = payload.ip.clone().filter(|ip| !ip.is_empty()) else {
        return Err(AppError(PrefixdError::InvalidRequest(
            "missing required field: ip".into(),
        )));
    };

    // Validate IP address
    if ip.parse::<IpAddr>().is_err() {
        return Err(AppError(PrefixdError::InvalidRequest(
            "ip: invalid IP address".into(),
        )));
    }

    if payload.action.is_empty() {
        return Err(AppError(PrefixdError::InvalidRequest(
            "missing required field: action".into(),
        )));
    }

    // FastNetMon bans and unbans a host, not an attack: an unban's counters
    // describe the end of the attack and its dump may be gone, so classifying
    // it could name another vector than the ban's and miss its rules. An
    // unban withdraws everything the source created for the victim.
    let (vector, top_src_ports) = if payload.action == "unban" {
        (AttackVector::Unknown, None)
    } else {
        classify_fastnetmon(&payload, &state.settings.amplification)
    };

    // Compute confidence from action type via configurable mapping
    let correlation_config = state.correlation_config.read().await;
    let confidence = correlation_config.source_action_confidence(grant.source(), &payload.action);
    drop(correlation_config);

    // Extract traffic metrics from attack details. `pps` and `bps` stay the
    // incoming rates; the outgoing pair and trigger direction travel separately.
    let details = payload.attack_details.as_ref();
    let direction = fastnetmon_direction(details);
    let (bps, pps, outgoing_bps, outgoing_pps) = details
        .map(|d| {
            (
                d.total_incoming_traffic_bits,
                d.total_incoming_pps,
                d.total_outgoing_traffic_bits,
                d.total_outgoing_pps,
            )
        })
        .unwrap_or((None, None, None, None));

    // Use attack_uuid as external_event_id for dedup
    let external_event_id = payload
        .attack_details
        .as_ref()
        .and_then(|d| d.attack_uuid.clone());

    // Parse timestamp from attack_start, or use now
    let timestamp = payload
        .attack_details
        .as_ref()
        .and_then(|d| d.attack_start.as_deref())
        .and_then(|s| crate::time::parse_report(s).ok())
        .unwrap_or_else(Timestamp::now);

    // Determine action for the event pipeline
    let action = match payload.action.as_str() {
        "unban" => "unban".to_string(),
        _ => "ban".to_string(), // ban, partial_block, alert all map to ban action in the pipeline
    };

    let input = AttackEventInput {
        event_id: external_event_id,
        timestamp,
        source: grant.source().to_string(),
        victim_ip: ip,
        vector,
        bps,
        pps,
        direction,
        outgoing_bps,
        outgoing_pps,
        top_dst_ports: None,
        top_src_ports,
        confidence: Some(confidence),
        action,
        raw_details: Some(raw),
    };

    // Delegate to the existing event ingestion pipeline
    match input.action.as_str() {
        "unban" => handle_unban(state.clone(), &grant, input).await,
        _ => {
            super::handle_ban_with_adapter(
                state,
                &grant,
                input,
                super::BanMapping::FastNetMon(&payload.action),
                &mut None,
            )
            .await
        }
    }
}

/// Vector of a total-hostgroup ban. Its payload carries counters only, no
/// packet samples or ports, so it is never `udp_amplification`. The four
/// incoming pps counters the host rule reads must be present and nonnegative,
/// and SYN must not exceed TCP, since SYN packets are TCP packets; anything
/// else is refused instead of being read as zero. The host rule then applies.
fn classify_fastnetmon_hostgroup(
    details: Option<&FastNetMonAttackDetails>,
) -> Result<AttackVector, PrefixdError> {
    let malformed = |reason: String| {
        PrefixdError::InvalidRequest(format!("malformed hostgroup attack_details: {reason}"))
    };
    let details = details.ok_or_else(|| malformed("attack_details is required".into()))?;
    let mut counters = [0i64; 4];
    for (value, (name, counter)) in counters.iter_mut().zip([
        ("incoming_udp_pps", details.incoming_udp_pps),
        ("incoming_tcp_pps", details.incoming_tcp_pps),
        ("incoming_syn_tcp_pps", details.incoming_syn_tcp_pps),
        ("incoming_icmp_pps", details.incoming_icmp_pps),
    ]) {
        *value = match counter {
            Some(count) if count >= 0 => count,
            Some(_) => return Err(malformed(format!("{name} is negative"))),
            None => return Err(malformed(format!("{name} is required"))),
        };
    }
    let [_, tcp, syn, _] = counters;
    if syn > tcp {
        return Err(malformed(
            "incoming_syn_tcp_pps exceeds incoming_tcp_pps".into(),
        ));
    }
    Ok(classify_fastnetmon_vector(details))
}

/// The one network of a total-hostgroup ban. This slice maps one network to
/// one prefix event; it never picks one of several, and never turns a single
/// address into a host event.
fn fastnetmon_hostgroup_network(networks: Option<&[String]>) -> Result<String, PrefixdError> {
    let invalid = PrefixdError::InvalidRequest;
    let network = match networks.unwrap_or_default() {
        [] => {
            return Err(invalid(
                "a total-hostgroup ban needs exactly one hostgroup_networks entry; none was sent"
                    .into(),
            ));
        }
        [network] => network,
        networks => {
            return Err(invalid(format!(
                "a total-hostgroup ban needs exactly one hostgroup_networks entry; {} were sent. \
                 Use one network per hostgroup, or a shim that posts one prefix event per network",
                networks.len()
            )));
        }
    };
    match network.parse::<ipnet::IpNet>() {
        Ok(prefix) if prefix.prefix_len() < prefix.max_prefix_len() => Ok(network.clone()),
        Ok(_) => Err(invalid(
            "hostgroup_networks[0] is a single address; a total hostgroup maps only to a prefix event"
                .into(),
        )),
        Err(_) => Err(invalid("hostgroup_networks[0] is not a CIDR prefix".into())),
    }
}

/// A FastNetMon Advanced total-hostgroup alert (ADR 033 §4). A ban becomes a
/// detector prefix event for its one network, identified by `attack_uuid`,
/// and passes the ordinary prefix admission. An unban carries no network: it
/// resolves the prefix from this source's ban with the same `attack_uuid` and
/// withdraws what that ban last drove, through the shared unban lifecycle.
async fn ingest_fastnetmon_hostgroup(
    state: Arc<AppState>,
    grant: &SourceGrant,
    payload: FastNetMonPayload,
    raw: serde_json::Value,
) -> Result<(StatusCode, Json<EventResponse>), AppError> {
    let invalid = |reason: &str| AppError(PrefixdError::InvalidRequest(reason.into()));
    let details = payload.attack_details.as_ref();
    let attack_uuid = details
        .and_then(|details| details.attack_uuid.as_deref())
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| invalid("a total-hostgroup alert needs attack_details.attack_uuid"))?
        .to_string();
    let confidence = state
        .correlation_config
        .read()
        .await
        .source_action_confidence(grant.source(), &payload.action);
    let direction = fastnetmon_direction(details);
    let (bps, pps, outgoing_bps, outgoing_pps) = details
        .map(|d| {
            (
                d.total_incoming_traffic_bits,
                d.total_incoming_pps,
                d.total_outgoing_traffic_bits,
                d.total_outgoing_pps,
            )
        })
        .unwrap_or((None, None, None, None));
    let mut input = AttackEventInput {
        event_id: Some(attack_uuid),
        timestamp: Timestamp::now(),
        source: grant.source().to_string(),
        victim_ip: String::new(),
        vector: AttackVector::Unknown,
        bps,
        pps,
        direction,
        outgoing_bps,
        outgoing_pps,
        top_dst_ports: None,
        top_src_ports: None,
        confidence: Some(confidence),
        action: payload.action.clone(),
        raw_details: Some(raw),
    };
    match payload.action.as_str() {
        "ban" => {
            input.victim_ip = fastnetmon_hostgroup_network(payload.hostgroup_networks.as_deref())
                .map_err(AppError)?;
            input.vector = classify_fastnetmon_hostgroup(details).map_err(AppError)?;
            super::handle_ban_with_adapter(
                state,
                grant,
                input,
                super::BanMapping::FastNetMon(&payload.action),
                &mut None,
            )
            .await
        }
        "unban" => {
            // The ban lookup below reads the ID before the shared unban path does.
            let mut input = input.validated().map_err(AppError)?;
            let external_id = input.event_id.clone().unwrap_or_default();
            // Begun before the lookup, so a ban another controller has since
            // replaced never selects this unban's victim.
            let turn = state.fence.begin_turn().map_err(AppError)?;
            // Look the ban up in its own lifecycle lock. A ban in admission
            // holds the lock until its event is stored, so this waits for it
            // instead of missing it. The shared unban path takes the lock
            // again; a ban seen here is already committed.
            let start = tokio::time::Instant::now();
            let ban = tokio::time::timeout_at(start + super::UNBAN_STORAGE_TIMEOUT, async {
                let _lifecycle = state.mitigation_lock.lock().await;
                state
                    .repo
                    .find_ban_event_by_external_id(grant.source(), &external_id)
                    .await
            })
            .await
            .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded));
            turn.ensure().map_err(AppError)?;
            let ban = ban.map_err(|error| {
                tracing::warn!(%error, source = %grant.source(), "hostgroup unban ban lookup failed");
                AppError(PrefixdError::UnbanStorageUnavailable)
            })?;
            let Some(ban) = ban else {
                // No ban from this source, so no destination to record an
                // unban against: answer as any unban with nothing to withdraw,
                // without persisting it. The nil event ID marks that.
                return Ok((
                    StatusCode::ACCEPTED,
                    Json(EventResponse::new(
                        Uuid::nil(),
                        Some(external_id),
                        "no_active_mitigation",
                        None,
                    )),
                ));
            };
            input.victim_ip = ban.victim_ip;
            handle_unban_with_selection(
                state,
                grant,
                input,
                UnbanSelection::Episode(None),
                turn,
                start,
            )
            .await
        }
        _ => Err(invalid(
            "a total-hostgroup alert's action must be \"ban\" or \"unban\"",
        )),
    }
}

// ==========================================================================
// Generic webhook adapter
// ==========================================================================

/// Per-event result for the generic webhook endpoint.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookEventResult {
    /// Per-rule admission, including split destination matches and actual police rates.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<EventRuleOutcome>,
    /// Present only when this creation request committed intent without a successful speaker reply.
    /// Omission is not evidence of enforcement; this outcome is not persisted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announcement_outcome: Option<AnnouncementOutcome>,
    /// Position in the payload (0 for single-event adapters, 0..N for root_path).
    pub index: usize,
    /// Processing status: a ban's status, `duplicate`, an unban's `withdrawn`, `unban_deferred`, `rule_kept` or `no_active_mitigation`, or `error`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitigation_id: Option<Uuid>,
    /// Mitigations an unban left as they were; see `EventResponse`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kept_mitigation_ids: Vec<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Stable machine-readable error code when this event failed; omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<ApiErrorCode>,
    /// `renewed`: the smaller rule renewed after this event's rule was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
    /// Unmet thresholds for `awaiting_corroboration`, or for an `extended` ban
    /// that only renewed another playbook's rule while its own playbook waits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Partial destination coverage, policy omissions or unconfirmed admissions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Response for the generic webhook endpoint.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookResponse {
    pub processed: u32,
    pub failed: u32,
    pub results: Vec<WebhookEventResult>,
}

/// Do not echo submitted values or mapping expressions.
fn mapping_failure(error: &crate::correlation::MapError) -> (ApiErrorCode, String) {
    use crate::correlation::MapError;
    match error {
        MapError::InvalidIp(_) => (
            ApiErrorCode::ValidationFailed,
            "invalid IP address in victim_ip".into(),
        ),
        MapError::InvalidTimestamp(_) => (
            ApiErrorCode::ValidationFailed,
            "invalid timestamp in payload".into(),
        ),
        MapError::MissingRequired(_)
        | MapError::WrongType { .. }
        | MapError::InvalidValue { .. } => (ApiErrorCode::ValidationFailed, error.to_string()),
        MapError::InvalidPath { .. }
        | MapError::InvalidRegex { .. }
        | MapError::InvalidMultiplier { .. }
        | MapError::UnsupportedTransformField(_)
        | MapError::TransformTypeMismatch { .. } => (
            ApiErrorCode::ConfigInvalid,
            "invalid webhook mapping configuration".into(),
        ),
    }
}

/// Ingest signals from a generic configured webhook adapter
#[utoipa::path(
    post,
    path = "/v1/signals/webhook/{name}",
    tag = "signals",
    params(("name" = String, Path, description = "Adapter name as configured in correlation.yaml")),
    request_body(content = serde_json::Value, description = "Arbitrary JSON payload mapped via the adapter's JSONPath fields"),
    responses(
        (status = 200, description = "Events processed. Items awaiting_corroboration include a reason, as does an extended item that only renewed an earned rule", body = WebhookResponse),
        (status = 503, description = "At least one event needs a resend, including ban_admission_changed or storage_unavailable. Neither internal_error nor a successful attack_already_ended requests one. Stable source IDs preserve retry identity. Before the handler runs, the answer is an `ErrorResponse`.", body = WebhookResponse),
        (status = 400, description = "Malformed payload or no mappable events"),
        (status = 401, description = "HMAC/bearer verification failed"),
        (status = 403, description = "A bearer credential is not bound to the adapter name"),
        (status = 404, description = "Adapter not configured or disabled"),
    )
)]
pub async fn ingest_webhook(
    State(state): State<Arc<AppState>>,
    auth_session: AuthSession,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    ingest_webhook_inner(state, auth_session, name, headers, body).await
}

async fn ingest_webhook_inner(
    state: Arc<AppState>,
    auth_session: AuthSession,
    name: String,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<WebhookResponse>), AppError> {
    if !crate::correlation::is_valid_name(&name) {
        return Err(AppError(PrefixdError::NotFound(format!(
            "webhook adapter '{name}' not found"
        ))));
    }

    // Resolve adapter config
    let (adapter, compiled) = {
        let cfg = state.correlation_config.read().await;
        let adapter = cfg
            .webhook_adapters
            .iter()
            .find(|a| a.name == name && a.enabled)
            .cloned()
            .ok_or_else(|| {
                AppError(PrefixdError::NotFound(format!(
                    "webhook adapter '{name}' not found"
                )))
            })?;
        drop(cfg);
        let compiled = crate::correlation::CompiledAdapter::compile(&adapter).map_err(|e| {
            AppError(PrefixdError::Internal(format!(
                "adapter '{name}' has invalid JSONPath: {e}"
            )))
        })?;
        (adapter, compiled)
    };

    // Each adapter's credential grants its own name as the source (ADR 034 §4).
    let grant = match &adapter.auth {
        crate::correlation::WebhookAuth::Hmac {
            secret_env,
            header,
            algorithm,
        } => {
            if algorithm != "sha256" {
                return Err(AppError(PrefixdError::Internal(format!(
                    "adapter '{name}' uses unsupported HMAC algorithm '{algorithm}'"
                ))));
            }
            let Ok(secret) = std::env::var(secret_env) else {
                return Err(AppError(PrefixdError::Internal(format!(
                    "adapter '{name}' HMAC secret variable is not set"
                ))));
            };
            let signature = headers.get(header.as_str()).and_then(|v| v.to_str().ok());
            authorize_webhook_hmac(&adapter.name, secret.as_bytes(), &body, signature)
                .map_err(AppError)?
        }
        // An HMAC adapter ignores `Authorization`, so the principal is
        // resolved only here. `auth.type: none` is refused outside auth mode
        // `none` (ADR 034 §5), where the principal is the anonymous Admin;
        // anywhere else it gets no grant.
        crate::correlation::WebhookAuth::Bearer | crate::correlation::WebhookAuth::None => {
            let principal = AuthPrincipal::resolve(&state, &headers, Some(&auth_session))
                .await
                .map_err(AppError)?;
            authorize_ingest(&principal, &adapter.name).map_err(AppError)?
        }
    };

    // Parse body
    // A duplicate member is refused: the mapping must not pick the last one.
    let payload = crate::api::error::unique_json(&body).map_err(|reason| {
        AppError(PrefixdError::InvalidRequest(format!(
            "malformed JSON payload: {reason}"
        )))
    })?;

    let mapped = crate::correlation::map_payload(&adapter, &compiled, &payload);
    if mapped.is_empty() {
        return Err(AppError(PrefixdError::InvalidRequest(
            "no events extracted from payload".into(),
        )));
    }

    // A signed body carries no nonce: only its event ID makes a replay a
    // duplicate. An adapter on an allowlist reaches blackholes or prefix
    // rules, so a ban without an ID refuses the whole payload before
    // admission, whatever made `fields.source_id` miss (absent, null or the
    // wrong type); several matches are a per-item mapping error. An HMAC
    // adapter's unban needs one too, so a replay reuses its original targets
    // instead of withdrawing a later ban's mitigation; only that item is
    // refused.
    let allowlisted = state
        .settings
        .blackhole
        .detector_sources
        .contains(&adapter.name)
        || state
            .settings
            .guardrails
            .detector_prefix_sources
            .contains(&adapter.name);
    let signed = matches!(adapter.auth, crate::correlation::WebhookAuth::Hmac { .. });
    let unidentified = |input: &AttackEventInput| {
        input
            .event_id
            .as_deref()
            .is_none_or(|id| id.trim().is_empty())
    };
    if allowlisted
        && let Some(index) = mapped.iter().position(|event| {
            event
                .as_ref()
                .is_ok_and(|input| input.action != "unban" && unidentified(input))
        })
    {
        return Err(AppError(PrefixdError::InvalidRequest(format!(
            "event {index}: adapter '{}': the adapter is on a detector allowlist, so every ban needs fields.source_id to resolve to an ID",
            adapter.name
        ))));
    }

    let mut results = Vec::with_capacity(mapped.len());
    let mut processed = 0u32;
    let mut failed = 0u32;
    let mut retry = false;

    let mut wait_until = None;
    for (index, mapped_event) in mapped.into_iter().enumerate() {
        match mapped_event {
            Err(e) => {
                failed += 1;
                let (code, message) = mapping_failure(&e);
                retry |= super::retry_ingest(code);
                results.push(WebhookEventResult {
                    rules: Vec::new(),
                    announcement_outcome: None,
                    index,
                    status: "error".into(),
                    event_id: None,
                    mitigation_id: None,
                    kept_mitigation_ids: Vec::new(),
                    error: Some(message),
                    code: Some(code),
                    details: None,
                    reason: None,
                    warning: None,
                });
            }
            Ok(input) if signed && input.action == "unban" && unidentified(&input) => {
                failed += 1;
                results.push(WebhookEventResult {
                    rules: Vec::new(),
                    announcement_outcome: None,
                    index,
                    status: "error".into(),
                    event_id: None,
                    mitigation_id: None,
                    kept_mitigation_ids: Vec::new(),
                    error: Some(format!(
                        "adapter '{}': an unban from an HMAC adapter needs \
                         fields.source_id to resolve to an ID",
                        adapter.name
                    )),
                    code: Some(ApiErrorCode::ValidationFailed),
                    details: None,
                    reason: None,
                    warning: None,
                });
            }
            Ok(input) => match input.action.as_str() {
                "unban" => match handle_unban(state.clone(), &grant, input).await {
                    Ok((_status, Json(resp))) => {
                        processed += 1;
                        results.push(WebhookEventResult {
                            rules: resp.rules,
                            announcement_outcome: resp.announcement_outcome,
                            index,
                            status: resp.status,
                            event_id: Some(resp.event_id),
                            mitigation_id: resp.mitigation_id,
                            kept_mitigation_ids: resp.kept_mitigation_ids,
                            error: None,
                            code: None,
                            details: None,
                            reason: resp.reason,
                            warning: resp.warning,
                        });
                    }
                    Err(AppError(e)) => {
                        failed += 1;
                        let code = e.code();
                        retry |= super::retry_ingest(code);
                        super::log_database_error(&e, "webhook event");
                        results.push(WebhookEventResult {
                            rules: Vec::new(),
                            announcement_outcome: None,
                            index,
                            status: "error".into(),
                            event_id: None,
                            mitigation_id: None,
                            kept_mitigation_ids: Vec::new(),
                            error: Some(e.public_message()),
                            code: Some(code),
                            details: None,
                            reason: None,
                            warning: None,
                        });
                    }
                },
                _ => match super::handle_ban_with_adapter(
                    state.clone(),
                    &grant,
                    input,
                    super::BanMapping::Webhook(&adapter, &compiled),
                    &mut wait_until,
                )
                .await
                {
                    Ok((_status, Json(resp))) => {
                        processed += 1;
                        results.push(WebhookEventResult {
                            rules: resp.rules,
                            announcement_outcome: resp.announcement_outcome,
                            index,
                            status: resp.status,
                            event_id: Some(resp.event_id),
                            mitigation_id: resp.mitigation_id,
                            kept_mitigation_ids: resp.kept_mitigation_ids,
                            error: None,
                            code: None,
                            details: None,
                            reason: resp.reason,
                            warning: resp.warning,
                        });
                    }
                    Err(AppError(PrefixdError::DuplicateEvent { .. })) => {
                        processed += 1;
                        results.push(WebhookEventResult {
                            rules: Vec::new(),
                            announcement_outcome: None,
                            index,
                            status: "duplicate".into(),
                            event_id: None,
                            mitigation_id: None,
                            kept_mitigation_ids: Vec::new(),
                            error: None,
                            code: None,
                            details: None,
                            reason: None,
                            warning: None,
                        });
                    }
                    Err(AppError(e)) => {
                        failed += 1;
                        let code = e.code();
                        retry |= super::retry_ingest(code);
                        super::log_database_error(&e, "webhook event");
                        results.push(WebhookEventResult {
                            rules: Vec::new(),
                            announcement_outcome: None,
                            index,
                            status: "error".into(),
                            event_id: None,
                            mitigation_id: None,
                            kept_mitigation_ids: Vec::new(),
                            error: Some(e.public_message()),
                            code: Some(code),
                            details: ErrorResponse::from_error(&e).details,
                            reason: None,
                            warning: None,
                        });
                    }
                },
            },
        }
    }

    tracing::info!(target: "prefixd::api::handlers",
        adapter = %adapter.name,
        processed = processed,
        failed = failed,
        total = results.len(),
        "webhook payload processed"
    );

    Ok((
        if retry {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        },
        Json(WebhookResponse {
            processed,
            failed,
            results,
        }),
    ))
}

// ── Corroborating signals (ADR 021) ────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
pub struct CorroboratorInput {
    pub source: String,
    #[serde(default)]
    pub vector: Option<String>,
    #[serde(default)]
    pub customer_id: Option<String>,
    #[serde(default)]
    pub pop: Option<String>,
    #[serde(default)]
    pub service_id: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    /// Optional finite confidence in the inclusive range 0..=1.
    #[serde(default)]
    #[schema(minimum = 0, maximum = 1)]
    pub confidence: Option<f32>,
    #[serde(default)]
    pub raw_details: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CorroboratorResponse {
    pub signal_id: Uuid,
    /// One of "attached" (one or more groups matched) or "cached"
    /// (no matching group; held in the corroborator cache until a
    /// matching primary event arrives or TTL expires). Use this
    /// instead of the v0.16.0 `cached` boolean field, which is
    /// removed in v0.17.0.
    pub status: String,
    pub attached_group_ids: Vec<Uuid>,
}

/// Ingest a corroborating signal.
///
/// Corroborating signals come from sources configured as `mode: corroborating`
/// in `correlation.yaml`. They don't carry a `victim_ip` — they match open
/// signal groups using lighter dimensions (customer_id, pop, service_id,
/// interface) declared in the source's `match_dimensions`.
///
/// If one or more open signal groups match, the signal is attached to each
/// and strengthens their derived confidence. Otherwise the signal is cached
/// with a TTL equal to `correlation.window_seconds` and will be drained when
/// a matching primary event arrives, or expired via the cache sweep.
#[utoipa::path(
    post,
    path = "/v1/signals/corroborator",
    tag = "signals",
    request_body = CorroboratorInput,
    responses(
        (status = 200, description = "Signal ingested", body = CorroboratorResponse),
        (status = 400, description = "Invalid source mode, dimensions or confidence"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "The credential is not bound to the body `source`"),
    )
)]
pub async fn ingest_corroborator(
    State(state): State<Arc<AppState>>,
    IngestPrincipal(principal): IngestPrincipal,
    crate::api::error::UniqueJson(input): crate::api::error::UniqueJson<CorroboratorInput>,
) -> impl IntoResponse {
    require_ingest(&principal).map_err(AppError)?;
    refuse_nul("source", Some(&input.source)).map_err(AppError)?;
    if input.source.len() > super::MAX_STRING_LEN {
        return Err(AppError(PrefixdError::InvalidRequest(
            "source exceeds maximum length".into(),
        )));
    }
    let grant = authorize_ingest(&principal, &input.source).map_err(AppError)?;
    ingest_corroborator_inner(state, grant, input).await
}

async fn ingest_corroborator_inner(
    state: Arc<AppState>,
    grant: SourceGrant,
    mut input: CorroboratorInput,
) -> Result<impl IntoResponse, AppError> {
    // The signal's source, weight and mode come from the grant.
    input.source = grant.source().to_string();
    validate_source(&input.source).map_err(AppError)?;
    for (field, value) in [
        ("vector", &input.vector),
        ("customer_id", &input.customer_id),
        ("pop", &input.pop),
        ("service_id", &input.service_id),
        ("interface", &input.interface),
    ] {
        refuse_nul(field, value.as_deref()).map_err(AppError)?;
    }
    validate_raw_details(input.raw_details.as_ref()).map_err(AppError)?;
    validate_confidence(input.confidence).map_err(AppError)?;
    use crate::correlation::{CorrelationEngine, CorroboratingSignal, EventDimensions, SourceMode};

    let correlation_config = state.correlation_config.read().await.clone();

    if !correlation_config.enabled {
        return Err(AppError(PrefixdError::InvalidRequest(
            "correlation engine is disabled".to_string(),
        )));
    }

    if correlation_config.source_mode(&input.source) != SourceMode::Corroborating {
        return Err(AppError(PrefixdError::InvalidRequest(format!(
            "source '{}' is not configured as mode=corroborating; \
             post primary events to /v1/events instead.",
            input.source
        ))));
    }

    // Enforce that at least one declared match_dimension is populated on the
    // signal. This prevents a corroborating source from attaching to any
    // random open group by accident.
    let declared = correlation_config.match_dimensions(&input.source);
    let supplied_any = declared.iter().any(|dim| match dim {
        crate::correlation::MatchDimension::CustomerId => input.customer_id.is_some(),
        crate::correlation::MatchDimension::Pop => input.pop.is_some(),
        crate::correlation::MatchDimension::ServiceId => input.service_id.is_some(),
        crate::correlation::MatchDimension::Interface => input.interface.is_some(),
    });
    if !supplied_any {
        return Err(AppError(PrefixdError::InvalidRequest(format!(
            "source '{}' requires at least one of its declared match_dimensions \
             ({}) to be populated on each signal",
            input.source,
            declared
                .iter()
                .map(|d| d.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ))));
    }

    let now = Timestamp::now();
    let expires_at =
        now + jiff::SignedDuration::from_secs(correlation_config.window_seconds as i64);
    let weight = correlation_config.source_weight(&input.source);

    let mut signal = CorroboratingSignal {
        signal_id: Uuid::new_v4(),
        source: input.source.clone(),
        vector: input.vector.clone(),
        customer_id: input.customer_id.clone(),
        pop: input.pop.clone(),
        service_id: input.service_id.clone(),
        interface: input.interface.clone(),
        confidence: input.confidence,
        weight,
        ingested_at: now,
        expires_at,
        raw_details: input.raw_details.clone(),
        attached_group_ids: vec![],
    };

    crate::observability::metrics::CORROBORATOR_INGESTED_TOTAL
        .with_label_values(&[&signal.source])
        .inc();

    // Build a dimension probe representing THIS signal. We search for any
    // open signal group that has a primary event sharing at least one of
    // these dimension values.
    let mut probe = EventDimensions::default();
    if declared.contains(&crate::correlation::MatchDimension::CustomerId)
        && let Some(v) = &signal.customer_id
    {
        probe.add_customer(v);
    }
    if declared.contains(&crate::correlation::MatchDimension::Pop)
        && let Some(v) = &signal.pop
    {
        probe.add_pop(v);
    }
    if declared.contains(&crate::correlation::MatchDimension::ServiceId)
        && let Some(v) = &signal.service_id
    {
        probe.add_service(v);
    }
    if declared.contains(&crate::correlation::MatchDimension::Interface)
        && let Some(v) = &signal.interface
    {
        probe.add_interface(v);
    }

    let matching_groups = state
        .repo
        .find_open_groups_by_dimensions(&signal.vector, &probe)
        .await
        .map_err(AppError)?
        .into_iter()
        .filter(|group| {
            CorrelationEngine::corroborator_matches_declared(
                &signal,
                &group.vector,
                &group.primary_dimensions.to_event_dimensions(),
                declared,
            )
        })
        .collect::<Vec<_>>();

    let mut attached_group_ids = Vec::new();
    for group in &matching_groups {
        let attached = state
            .repo
            .add_corroborator_event_to_group(group.group_id, &signal)
            .await
            .map_err(AppError)?;
        if attached {
            attached_group_ids.push(group.group_id);
            crate::observability::metrics::CORROBORATOR_ATTACHED_TOTAL
                .with_label_values(&[&signal.source])
                .inc();
            // Recompute group aggregates to include this corroborator.
            recompute_group_aggregates(&state, group.group_id).await?;
        }
    }

    // Always cache the signal too, so late-arriving primary events within
    // the window can also attach to it. The cache table tracks attached_group_ids.
    signal.attached_group_ids = attached_group_ids.clone();
    state
        .repo
        .insert_corroborating_signal(&signal)
        .await
        .map_err(AppError)?;

    tracing::info!(target: "prefixd::api::handlers",
        signal_id = %signal.signal_id,
        source = %signal.source,
        attached_groups = attached_group_ids.len(),
        "corroborating signal ingested"
    );

    Ok((
        StatusCode::OK,
        Json(CorroboratorResponse {
            signal_id: signal.signal_id,
            status: if attached_group_ids.is_empty() {
                "cached".to_string()
            } else {
                "attached".to_string()
            },
            attached_group_ids,
        }),
    ))
}

/// Per-source activity shape returned by
/// `GET /v1/signals/corroborator/activity`. Powers the Signals dashboard
/// cards for `mode: corroborating` sources, which never appear in the
/// primary `/v1/events` stream.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CorroboratorActivityResponse {
    pub since: jiff::Timestamp,
    pub sources: Vec<CorroboratorActivityEntry>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CorroboratorActivityEntry {
    pub source: String,
    pub last_seen: Option<jiff::Timestamp>,
    pub count: u64,
}

#[derive(Debug, serde::Deserialize)]
pub struct CorroboratorActivityQuery {
    /// Optional minutes-back window; defaults to 60 minutes.
    #[serde(default)]
    pub minutes: Option<u32>,
}

/// Aggregate corroborator activity per source across the live cache and
/// attached signal-group rows. Used by the frontend to show a `last_seen`
/// / `count` for sources configured as `mode: corroborating`, since those
/// sources don't produce primary events.
#[utoipa::path(
    get,
    path = "/v1/signals/corroborator/activity",
    tag = "signals",
    params(("minutes" = Option<u32>, Query, description = "Lookback window in minutes (default 60)")),
    responses(
        (status = 200, description = "Per-source corroborator activity", body = CorroboratorActivityResponse),
        (status = 401, description = "Authentication required"),
    )
)]
pub async fn get_corroborator_activity(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<CorroboratorActivityQuery>,
) -> impl IntoResponse {
    if require_auth(&principal).is_err() {
        return Err(AppError(PrefixdError::unauthorized(
            crate::error::UnauthorizedCause::AuthenticationRequired,
            "authentication required",
        )));
    }
    let minutes = query.minutes.unwrap_or(60).clamp(1, 24 * 60);
    let since = jiff::Timestamp::now() - jiff::SignedDuration::from_mins(minutes as i64);
    let rows = state
        .repo
        .corroborator_source_activity(since)
        .await
        .map_err(AppError)?;
    Ok(Json(CorroboratorActivityResponse {
        since,
        sources: rows
            .into_iter()
            .map(|r| CorroboratorActivityEntry {
                source: r.source,
                last_seen: r.last_seen,
                count: r.count,
            })
            .collect(),
    }))
}

/// Cached-corroborators listing endpoint (PR B). Admin-only. Lists
/// signals currently in the corroborator cache that are unattached and
/// unexpired — i.e. waiting for a matching primary event to drain.
/// Useful for L1 ops to spot a source that's posting heavily but never
/// landing on a real incident.
#[derive(Debug, serde::Deserialize)]
pub struct CachedCorroboratorsQuery {
    /// Page size; clamped to [1, 1000].
    #[serde(default)]
    pub limit: Option<u32>,
    /// Filter by signal source. Optional.
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CachedCorroboratorsResponse {
    pub now: jiff::Timestamp,
    pub total: u64,
    pub by_source: Vec<CachedCorroboratorBySource>,
    pub signals: Vec<crate::correlation::CorroboratingSignal>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CachedCorroboratorBySource {
    pub source: String,
    pub count: u64,
}

#[utoipa::path(
    get,
    path = "/v1/signals/corroborator/cache",
    tag = "signals",
    params(
        ("limit"  = Option<u32>,    Query, description = "Page size, default 100, max 1000"),
        ("source" = Option<String>, Query, description = "Exact case-sensitive signal source without NUL"),
    ),
    responses(
        (status = 200, description = "Cached corroborator listing", body = CachedCorroboratorsResponse),
        (status = 400, description = "Invalid source filter", body = ErrorResponse),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin role required"),
    )
)]
pub async fn list_cached_corroborators_handler(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<CachedCorroboratorsQuery>,
) -> Result<axum::response::Response, StatusCode> {
    use crate::domain::OperatorRole;
    require_role(&principal, OperatorRole::Admin)?;
    if let Err(error) = refuse_nul("source", query.source.as_deref()) {
        return Ok(AppError(error).into_response());
    }

    let limit = query.limit.unwrap_or(100).clamp(1, 1000) as i64;
    let now = jiff::Timestamp::now();
    let signals = state
        .repo
        .list_cached_corroborators(now, limit, query.source.as_deref())
        .await
        .map_err(super::internal_error)?;
    // When ?source= is provided, scope total + by_source to that
    // source as well so the response is internally consistent
    // (otherwise clients see a `total` that doesn't match the rows
    // they were just handed).
    let by_source_rows = state
        .repo
        .count_cached_corroborators_by_source(now)
        .await
        .map_err(super::internal_error)?;
    let by_source_rows: Vec<(String, u64)> = match query.source.as_deref() {
        Some(filter) => by_source_rows
            .into_iter()
            .filter(|(s, _)| s == filter)
            .collect(),
        None => by_source_rows,
    };
    let total = by_source_rows.iter().map(|(_, n)| *n).sum();
    let by_source = by_source_rows
        .into_iter()
        .map(|(source, count)| CachedCorroboratorBySource { source, count })
        .collect();
    Ok(Json(CachedCorroboratorsResponse {
        now,
        total,
        by_source,
        signals,
    })
    .into_response())
}

/// A late signal may earn the named policy's pass. Only a primary can act on it.
async fn recompute_group_aggregates(state: &Arc<AppState>, group_id: Uuid) -> Result<(), AppError> {
    // A POP that joined the group after its read needs a gate too: read it
    // again. Twice in a row, the group stays as stored, and the next signal or
    // ban recomputes it from its events.
    for _ in 0..2 {
        match recompute_group_once(state, group_id).await {
            Err(AppError(PrefixdError::AutomationChanged)) => {}
            result => return result,
        }
    }
    tracing::info!(target: "prefixd::api::handlers", group_id = %group_id,
        "signal group POPs changed during recompute twice; keeping it as stored");
    Ok(())
}

async fn recompute_group_once(state: &Arc<AppState>, group_id: Uuid) -> Result<(), AppError> {
    use crate::correlation::CorrelationEngine;

    let group = match state
        .repo
        .get_signal_group(group_id)
        .await
        .map_err(AppError)?
    {
        Some(g) => g,
        None => return Ok(()),
    };

    let events = state
        .repo
        .list_signal_group_events(group_id)
        .await
        .map_err(AppError)?;

    let sources: Vec<String> = events.iter().filter_map(|e| e.source.clone()).collect();
    let count = CorrelationEngine::count_distinct_sources(&sources);

    let has_primary = events.iter().any(|e| !e.is_corroborating);

    // Same snapshot and lock order as primary admission.
    let (derived, earned) = {
        let playbooks = state.playbooks.read().await;
        let correlation_config = state.correlation_config.read().await;
        let resolved_playbook = group
            .playbook_name
            .as_deref()
            .and_then(|name| playbooks.enforced_named(name));
        let playbook_override_for_decay = resolved_playbook.and_then(|p| p.correlation.as_ref());
        let half_life = correlation_config.effective_decay_half_life(playbook_override_for_decay);
        let triples: Vec<crate::correlation::ConfidenceTriple> = events
            .iter()
            .map(|e| (e.confidence, e.source_weight, e.ingested_at))
            .collect();
        let derived = CorrelationEngine::compute_derived_confidence_decayed(
            &triples,
            jiff::Timestamp::now(),
            half_life,
        );

        let earned = resolved_playbook.filter(|_| {
            correlation_config.enabled
                && CorrelationEngine::check_corroboration_with_primary(
                    count,
                    derived,
                    has_primary,
                    &correlation_config,
                    playbook_override_for_decay,
                )
        });
        (
            derived,
            earned
                .map(|book| crate::correlation::pass_fingerprint(&correlation_config, Some(book))),
        )
    };
    let mut updated = group;
    updated.derived_confidence = derived;
    updated.source_count = count;
    if let Some(key) = earned
        && !updated.passed_under(&key)
    {
        // No group becomes corroborated while one of its POPs is paused
        // (ADR 039 section 3). The signals still count after resume.
        // The group's own POPs, not this controller's: a pause elsewhere holds
        // only the groups it shares. A group without POPs is this POP's.
        let mut pops = updated.primary_dimensions.pops.clone();
        if pops.is_empty() {
            pops.push(state.settings.pop.clone());
        }
        pops.sort();
        pops.dedup();
        let gates: Vec<_> = pops
            .iter()
            .map(|pop| crate::domain::AutomationGate {
                pop,
                revision: None,
            })
            .collect();
        match state
            .repo
            .corroborate_signal_group(&updated, &key, &gates, true, None)
            .await
        {
            Ok(()) => {
                tracing::info!(target: "prefixd::api::handlers",
                    group_id = %group_id,
                    derived_confidence = derived,
                    source_count = count,
                    playbook = ?updated.playbook_name,
                    "signal group reached corroboration threshold via corroborator path; awaiting next primary event to actuate mitigation"
                );
                return Ok(());
            }
            Err(PrefixdError::AutomationPaused) => {
                tracing::info!(target: "prefixd::api::handlers", group_id = %group_id,
                    "signal group is over its corroboration threshold but automatic mitigations are paused; keeping it open");
            }
            Err(error) => return Err(AppError(error)),
        }
    }
    state
        .repo
        .update_signal_group(&updated, None)
        .await
        .map_err(AppError)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        FastNetMonAttackDetails, FastNetMonPayload, classify_fastnetmon,
        classify_fastnetmon_hostgroup, classify_fastnetmon_vector, fastnetmon_direction,
        fastnetmon_hostgroup_network, parse_port_list,
    };
    use crate::config::AmplificationConfig;
    use crate::domain::{AttackVector, Direction};
    use jiff::Timestamp;
    use serde_json::json;

    /// FastNetMon native JSON in the v1.2.9 shape: `packet_dump_detailed`
    /// entries carry `serialize_simple_packet_to_json`'s fields. 123 has 9 of 20
    /// sampled UDP packets, 11211 has 6 and 53 has 1.
    const NATIVE_FIXTURE: &str =
        include_str!("../../../tests/fixtures/fastnetmon/native-ntp-memcached.json");

    fn native(edit: impl FnOnce(&mut serde_json::Value)) -> FastNetMonPayload {
        let mut payload: serde_json::Value = serde_json::from_str(NATIVE_FIXTURE).unwrap();
        edit(&mut payload);
        serde_json::from_value(payload).unwrap()
    }

    fn classify(payload: &FastNetMonPayload) -> (AttackVector, Option<Vec<u16>>) {
        classify_fastnetmon(payload, &AmplificationConfig::default())
    }

    #[test]
    fn native_dump_classifies_amplification_with_ranked_library_ports() {
        assert_eq!(
            classify(&native(|_| {})),
            (AttackVector::UdpAmplification, Some(vec![123, 11211]))
        );
    }

    #[test]
    fn native_dump_below_share_stays_udp_flood() {
        // A random-source-port flood: 53 is a library port, but at 1 of 21
        // sampled packets it is below 0.2.
        let payload = native(|p| {
            let dump = p["packet_dump_detailed"].as_array_mut().unwrap();
            dump.retain(|sample| sample["source_port"] != 123 && sample["source_port"] != 11211);
            for port in 0..16u16 {
                let mut sample = dump[0].clone();
                sample["source_port"] = json!(20000 + port);
                dump.push(sample);
            }
        });
        assert_eq!(classify(&payload), (AttackVector::UdpFlood, None));
        // A higher threshold drops 11211 (0.3) and keeps 123 (0.45).
        let amplification = AmplificationConfig {
            min_src_port_share: 0.4,
            ..Default::default()
        };
        assert_eq!(
            classify_fastnetmon(&native(|_| {}), &amplification),
            (AttackVector::UdpAmplification, Some(vec![123]))
        );
    }

    #[test]
    fn native_ports_outside_the_library_do_not_count() {
        let amplification = AmplificationConfig {
            reflector_ports: Some(vec![crate::config::ReflectorPort {
                port: 11211,
                name: "memcached".into(),
            }]),
            ..Default::default()
        };
        assert_eq!(
            classify_fastnetmon(&native(|_| {}), &amplification),
            (AttackVector::UdpAmplification, Some(vec![11211]))
        );
        let disabled = AmplificationConfig {
            reflector_ports: Some(vec![]),
            ..Default::default()
        };
        assert_eq!(
            classify_fastnetmon(&native(|_| {}), &disabled),
            (AttackVector::UdpFlood, None)
        );
    }

    #[test]
    fn native_tcp_and_icmp_are_never_amplification() {
        for (counter, expected) in [
            ("incoming_syn_tcp_pps", AttackVector::SynFlood),
            ("incoming_tcp_pps", AttackVector::AckFlood),
            ("incoming_icmp_pps", AttackVector::IcmpFlood),
        ] {
            // The dump still shows UDP reflection, but the counters say otherwise.
            let payload = native(|p| {
                p["attack_details"]["incoming_udp_pps"] = json!(1000);
                p["attack_details"][counter] = json!(9_000_000);
            });
            assert_eq!(classify(&payload), (expected, None), "{counter}");
        }
        // TCP samples from a library port are not UDP samples.
        let payload = native(|p| {
            for sample in p["packet_dump_detailed"].as_array_mut().unwrap() {
                sample["protocol"] = json!("tcp");
            }
        });
        assert_eq!(classify(&payload), (AttackVector::UdpFlood, None));
    }

    /// Host bans from FastNetMon v1.2.9's own JSON functions, compiled from its
    /// source: `gre-flood` and `dns-server-flood`, each for IPv4 and IPv6.
    const GRE_FLOOD: [&str; 2] = [
        include_str!("../../../tests/fixtures/fastnetmon/native-gre-flood.json"),
        include_str!("../../../tests/fixtures/fastnetmon/native-gre-flood-ipv6.json"),
    ];
    const DNS_SERVER_FLOOD: [&str; 2] = [
        include_str!("../../../tests/fixtures/fastnetmon/native-dns-server-flood.json"),
        include_str!("../../../tests/fixtures/fastnetmon/native-dns-server-flood-ipv6.json"),
    ];

    /// 1,000,000 pps of GRE count only in the total, beside 300 pps of TCP.
    #[test]
    fn native_flood_outside_tcp_udp_and_icmp_is_unknown() {
        for fixture in GRE_FLOOD {
            let mut payload: FastNetMonPayload = serde_json::from_str(fixture).unwrap();
            assert_eq!(classify(&payload), (AttackVector::Unknown, None));
            let details = payload.attack_details.as_mut().unwrap();
            assert_eq!(
                classify_fastnetmon_hostgroup(Some(details)).unwrap(),
                AttackVector::Unknown
            );
            details.attack_detection_threshold_direction = Some("outgoing".into());
            assert_eq!(classify(&payload), (AttackVector::AckFlood, None));
        }
    }

    /// A customer that sends 200,000 pps and receives a few replies is named by
    /// what it sends. Every other report keeps the incoming counters.
    #[test]
    fn native_sent_attack_takes_its_kind_from_the_outgoing_counters() {
        type Edit<'a> = &'a dyn Fn(&mut serde_json::Value);
        let details = |edit: Edit| -> FastNetMonAttackDetails {
            let mut details = json!({
                "attack_detection_threshold_direction": "outgoing",
                "incoming_udp_pps": 0, "incoming_tcp_pps": 300, "incoming_syn_tcp_pps": 0,
                "incoming_icmp_pps": 0,
                "total_incoming_pps": 300, "total_incoming_traffic_bits": 144_000,
                "outgoing_udp_pps": 0, "outgoing_tcp_pps": 200_000,
                "outgoing_syn_tcp_pps": 200_000, "outgoing_icmp_pps": 0,
                "outgoing_udp_traffic_bits": 0, "outgoing_tcp_traffic_bits": 96_000_000,
                "outgoing_icmp_traffic_bits": 0,
                "total_outgoing_pps": 200_000, "total_outgoing_traffic_bits": 96_000_000,
            });
            edit(&mut details);
            serde_json::from_value(details).unwrap()
        };
        let rows: [(&str, Edit, AttackVector); 8] = [
            ("SYN flood, few ACKs back", &|_| {}, AttackVector::SynFlood),
            (
                "a tenth of the packets back",
                &|d| {
                    d["incoming_tcp_pps"] = json!(20_000);
                    d["total_incoming_pps"] = json!(20_000);
                },
                AttackVector::AckFlood,
            ),
            (
                "a tenth of the bits back",
                &|d| d["total_incoming_traffic_bits"] = json!(9_600_000),
                AttackVector::AckFlood,
            ),
            (
                "incoming",
                &|d| d["attack_detection_threshold_direction"] = json!("incoming"),
                AttackVector::AckFlood,
            ),
            (
                "no direction",
                &|d| d["attack_detection_threshold_direction"] = json!(null),
                AttackVector::AckFlood,
            ),
            (
                "GRE",
                &|d| {
                    d["outgoing_tcp_pps"] = json!(300);
                    d["outgoing_syn_tcp_pps"] = json!(0);
                    d["outgoing_tcp_traffic_bits"] = json!(144_000);
                },
                AttackVector::Unknown,
            ),
            (
                "no outgoing counters",
                &|d| {
                    d.as_object_mut()
                        .unwrap()
                        .retain(|name, _| !name.starts_with("outgoing_"));
                },
                AttackVector::Unknown,
            ),
            (
                "unclear outgoing counters",
                &|d| {
                    d["outgoing_tcp_pps"] = json!("many");
                    d["outgoing_syn_tcp_pps"] = json!(-1);
                    d["outgoing_udp_pps"] = json!([]);
                },
                AttackVector::Unknown,
            ),
        ];
        for (name, edit, expected) in rows {
            let details = details(edit);
            assert_eq!(classify_fastnetmon_vector(&details), expected, "{name}");
            assert_eq!(
                classify_fastnetmon_hostgroup(Some(&details)).unwrap(),
                expected,
                "{name}, hostgroup"
            );
        }
    }

    /// The sample holds eight queries of a flood from random ports and the
    /// server's eight answers from port 53.
    #[test]
    fn native_answers_of_a_flooded_dns_server_are_not_amplification() {
        for fixture in DNS_SERVER_FLOOD {
            let ban: FastNetMonPayload = serde_json::from_str(fixture).unwrap();
            assert_eq!(classify(&ban), (AttackVector::UdpFlood, None));

            // Real reflection toward the same server. Its answers count neither
            // as port 53 nor in the total: 123 has 3 of 8 packets, not 3 of 16.
            // The victim's address is compared, not its text.
            let mut reflection = ban.clone();
            let ip: std::net::IpAddr = ban.ip.as_deref().unwrap().parse().unwrap();
            reflection.ip = Some(ip.to_string());
            let dump = reflection.packet_dump_detailed.as_mut().unwrap();
            for index in [0, 2, 4] {
                dump[index]["source_port"] = json!(123);
            }
            assert_eq!(
                classify(&reflection),
                (AttackVector::UdpAmplification, Some(vec![123]))
            );

            // An outgoing attack still counts every sample.
            let mut outgoing = ban;
            outgoing
                .attack_details
                .as_mut()
                .unwrap()
                .attack_detection_threshold_direction = Some("outgoing".into());
            assert_eq!(
                classify(&outgoing),
                (AttackVector::UdpAmplification, Some(vec![53]))
            );
        }
    }

    /// The same rows as `vector_needs_its_share_of_the_traffic` for the notify
    /// script: each flow is a protocol, its packets per second and its packet
    /// size in bytes.
    #[test]
    fn native_vector_needs_its_share_of_the_traffic() {
        type Flows = &'static [(&'static str, i64, i64)];
        let rows: &[(&str, Flows, &str)] = &[
            (
                "half of the packets",
                &[("udp", 50_000, 500), ("gre", 50_000, 500)],
                "udp_flood",
            ),
            (
                "less than half",
                &[("udp", 49_000, 500), ("gre", 51_000, 500)],
                "unknown",
            ),
            (
                "less than half, ICMP",
                &[("icmp", 49_000, 84), ("gre", 51_000, 84)],
                "unknown",
            ),
            (
                "SYN beside QUIC",
                &[("syn", 80_000, 60), ("udp", 30_000, 1250)],
                "syn_flood",
            ),
            (
                "larger SYN beside QUIC",
                &[("syn", 200_000, 60), ("udp", 60_000, 1200)],
                "syn_flood",
            ),
            (
                "UDP beside a TCP download",
                &[("udp", 80_000, 64), ("ack", 30_000, 1300)],
                "udp_flood",
            ),
            (
                "ICMP beside a TCP download",
                &[("icmp", 60_000, 84), ("ack", 30_000, 1300)],
                "icmp_flood",
            ),
            (
                "GRE beside a little TCP",
                &[("gre", 1_000_000, 512), ("ack", 300, 60)],
                "unknown",
            ),
            (
                "ESP beside ACKs",
                &[("esp", 100_000, 1400), ("ack", 110_000, 60)],
                "unknown",
            ),
            (
                "GRE beside small UDP",
                &[("gre", 100_000, 1400), ("udp", 110_000, 80)],
                "unknown",
            ),
            (
                "large UDP beside ACKs",
                &[("udp", 45_000, 1400), ("ack", 60_000, 60)],
                "unknown",
            ),
            // SYN has 27% of all packets: its counter decides, not the vector name.
            (
                "large UDP beside ACKs and SYN",
                &[
                    ("syn", 40_000, 60),
                    ("ack", 60_000, 60),
                    ("udp", 45_000, 1400),
                ],
                "unknown",
            ),
            (
                "ACK beside a little UDP",
                &[("ack", 100_000, 60), ("udp", 10_000, 1250)],
                "ack_flood",
            ),
            // Unclear: an ACK flood, or the ACKs beside a UDP flood.
            (
                "ACK beside large UDP",
                &[("ack", 100_000, 60), ("udp", 60_000, 1250)],
                "unknown",
            ),
        ];
        for (name, flows, expected) in rows {
            let rates = |count: &[&str]| {
                let flows = flows.iter().filter(|flow| count.contains(&flow.0));
                flows.fold((0, 0), |(pps, bits), flow| {
                    (pps + flow.1, bits + flow.1 * flow.2 * 8)
                })
            };
            let (tcp, udp, icmp) = (rates(&["syn", "ack"]), rates(&["udp"]), rates(&["icmp"]));
            let total = rates(&["syn", "ack", "udp", "icmp", "gre", "esp"]);
            let classify = |edit: fn(&mut FastNetMonAttackDetails)| {
                let mut details = serde_json::from_value(json!({
                    "incoming_tcp_pps": tcp.0, "incoming_tcp_traffic_bits": tcp.1,
                    "incoming_syn_tcp_pps": rates(&["syn"]).0,
                    "incoming_udp_pps": udp.0, "incoming_udp_traffic_bits": udp.1,
                    "incoming_icmp_pps": icmp.0, "incoming_icmp_traffic_bits": icmp.1,
                    "total_incoming_pps": total.0, "total_incoming_traffic_bits": total.1,
                }))
                .unwrap();
                edit(&mut details);
                classify_fastnetmon_vector(&details)
            };
            assert_eq!(classify(|_| {}).as_str(), *expected, "{name}");

            // Missing or zero totals are not compared.
            for edit in [
                (|details| details.total_incoming_pps = None) as fn(&mut FastNetMonAttackDetails),
                |details| details.total_incoming_pps = Some(0),
            ] {
                assert_ne!(classify(edit), AttackVector::Unknown, "{name}, no total");
            }
            let max = tcp.0.max(udp.0).max(icmp.0);
            for edit in [
                (|details| details.total_incoming_traffic_bits = None)
                    as fn(&mut FastNetMonAttackDetails),
                |details| details.total_incoming_traffic_bits = Some(0),
            ] {
                assert_eq!(
                    classify(edit) == AttackVector::Unknown,
                    max * 2 < total.0,
                    "{name}, no bit total"
                );
            }
        }
    }

    #[test]
    fn native_malformed_or_empty_dump_falls_back() {
        for dump in [
            json!(null),
            json!([]),
            json!("not an array"),
            json!({"protocol": "udp", "source_port": 123, "packets": 1}),
            json!([
                {"protocol": "udp", "source_port": 70000, "packets": 5},
                {"protocol": "udp", "source_port": "123", "packets": 5},
                {"protocol": "udp", "source_port": 123, "packets": -1},
                {"protocol": "udp", "source_port": 123},
                {"protocol": "icmp", "packets": 9},
                "garbage"
            ]),
            json!([{"protocol": "udp", "source_port": 123, "packets": 0}]),
        ] {
            let payload = native(|p| p["packet_dump_detailed"] = dump.clone());
            assert_eq!(classify(&payload), (AttackVector::UdpFlood, None), "{dump}");
        }
        let payload = native(|p| {
            p.as_object_mut().unwrap().remove("packet_dump_detailed");
        });
        assert_eq!(classify(&payload), (AttackVector::UdpFlood, None));
        let payload = native(|p| {
            p.as_object_mut().unwrap().remove("attack_details");
        });
        assert_eq!(classify(&payload), (AttackVector::Unknown, None));
    }

    #[test]
    fn unclear_direction_and_outgoing_totals_are_missing() {
        for direction in [json!(7), json!(["outgoing"]), json!(null)] {
            let payload = native(|p| {
                p["attack_details"]["attack_detection_threshold_direction"] = direction.clone();
                p["attack_details"]["total_outgoing_pps"] = json!("many");
                p["attack_details"]["total_outgoing_traffic_bits"] = json!(-1);
            });
            let details = payload.attack_details.as_ref().unwrap();
            assert_eq!(fastnetmon_direction(Some(details)), None, "{direction}");
            assert_eq!(details.total_outgoing_pps, None, "{direction}");
            assert_eq!(details.total_outgoing_traffic_bits, None, "{direction}");
        }
        for (direction, expected) in [
            (json!("incoming"), Some(Direction::Incoming)),
            (json!("Incoming"), Some(Direction::Incoming)),
            (json!("OUTGOING"), Some(Direction::Outgoing)),
            (json!("inbound"), None),
        ] {
            let payload = native(|p| {
                p["attack_details"]["attack_detection_threshold_direction"] = direction.clone();
            });
            assert_eq!(
                fastnetmon_direction(payload.attack_details.as_ref()),
                expected,
                "{direction}"
            );
        }
        let payload = native(|p| {
            p["attack_details"]["total_outgoing_pps"] = json!("7");
            p["attack_details"]["total_outgoing_traffic_bits"] = json!(-5);
        });
        let details = payload.attack_details.as_ref().unwrap();
        assert_eq!(details.total_outgoing_pps, None);
        assert_eq!(details.total_outgoing_traffic_bits, None);
    }

    /// FastNetMon's published total-hostgroup examples (see
    /// tests/integration_fastnetmon_hostgroup.rs for the source).
    #[test]
    fn published_total_hostgroup_payloads_map_or_refuse() {
        let ban: FastNetMonPayload = serde_json::from_str(include_str!(
            "../../../tests/fixtures/fastnetmon/total-hostgroup-ban.json"
        ))
        .unwrap();
        assert!(ban.ip.is_none());
        // UDP 5948 pps leads TCP 5075, whose SYN share is 30%.
        assert_eq!(
            classify_fastnetmon_hostgroup(ban.attack_details.as_ref()).unwrap(),
            AttackVector::UdpFlood
        );
        // The example lists two networks: refused, never one picked.
        let error = fastnetmon_hostgroup_network(ban.hostgroup_networks.as_deref()).unwrap_err();
        assert!(error.to_string().contains("2 were sent"), "{error}");
        let one = ["203.0.113.0/24".to_string()];
        assert_eq!(
            fastnetmon_hostgroup_network(Some(&one)).unwrap(),
            "203.0.113.0/24"
        );
        let v6 = ["2001:db8:1::/48".to_string()];
        assert_eq!(
            fastnetmon_hostgroup_network(Some(&v6)).unwrap(),
            "2001:db8:1::/48"
        );

        let unban: FastNetMonPayload = serde_json::from_str(include_str!(
            "../../../tests/fixtures/fastnetmon/total-hostgroup-unban.json"
        ))
        .unwrap();
        assert!(unban.ip.is_none() && unban.hostgroup_networks.is_none());
        assert_eq!(
            unban.attack_details.unwrap().attack_uuid.as_deref(),
            Some("de36a7bb-f0f5-431f-8980-cb55a3b5a437")
        );
    }

    #[test]
    fn hostgroup_counters_classify_only_when_complete_and_consistent() {
        let details = |udp: i64, tcp: i64, syn: i64, icmp: i64| FastNetMonAttackDetails {
            incoming_udp_pps: Some(udp),
            incoming_tcp_pps: Some(tcp),
            incoming_syn_tcp_pps: Some(syn),
            incoming_icmp_pps: Some(icmp),
            ..serde_json::from_value(json!({})).unwrap()
        };
        for (counters, expected) in [
            ((10, 1000, 700, 0), AttackVector::SynFlood),
            ((0, 1000, 600, 0), AttackVector::AckFlood),
            ((0, 1000, 601, 0), AttackVector::SynFlood),
            ((10, 1000, 100, 0), AttackVector::AckFlood),
            ((10, 0, 0, 1000), AttackVector::IcmpFlood),
            ((1000, 1000, 0, 1000), AttackVector::UdpFlood),
            ((0, 0, 0, 0), AttackVector::Unknown),
        ] {
            let (udp, tcp, syn, icmp) = counters;
            assert_eq!(
                classify_fastnetmon_hostgroup(Some(&details(udp, tcp, syn, icmp))).unwrap(),
                expected,
                "{counters:?}"
            );
        }
        for (counters, message) in [
            ((-1, 0, 0, 0), "incoming_udp_pps is negative"),
            ((0, -1, -2, 0), "incoming_tcp_pps is negative"),
            ((0, 0, 0, i64::MIN), "incoming_icmp_pps is negative"),
            ((0, 10, 11, 0), "exceeds incoming_tcp_pps"),
        ] {
            let (udp, tcp, syn, icmp) = counters;
            let error =
                classify_fastnetmon_hostgroup(Some(&details(udp, tcp, syn, icmp))).unwrap_err();
            assert!(error.to_string().contains(message), "{counters:?}: {error}");
        }
        let mut missing = details(1, 1, 1, 1);
        missing.incoming_syn_tcp_pps = None;
        let error = classify_fastnetmon_hostgroup(Some(&missing)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("incoming_syn_tcp_pps is required")
        );
        assert!(classify_fastnetmon_hostgroup(None).is_err());
    }

    #[test]
    fn alertmanager_port_lists_parse_or_reject_whole() {
        assert_eq!(parse_port_list("123"), Some(vec![123]));
        assert_eq!(
            parse_port_list(" 123, 11211 ,53"),
            Some(vec![123, 11211, 53])
        );
        for raw in ["", " ", "123,", "123,,53", "ntp", "70000", "-1", "123;53"] {
            assert_eq!(parse_port_list(raw), None, "{raw:?}");
        }
    }

    #[tokio::test]
    async fn confidence_typed_nonfinite_inputs_are_rejected_at_shared_ingestion_boundaries() {
        use crate::bgp::MockAnnouncer;
        use crate::config::{BgpMode, Inventory, Playbooks, Settings};
        use crate::correlation::{MatchDimension, SourceConfig, SourceMode};
        use crate::db::{ListParams, MockRepository, RepositoryTrait};
        use crate::domain::AttackEventInput;
        use std::sync::Arc;

        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.correlation.enabled = true;
        settings.correlation.sources.insert(
            "typed-corrob".into(),
            SourceConfig {
                mode: SourceMode::Corroborating,
                match_dimensions: vec![MatchDimension::Pop],
                ..Default::default()
            },
        );
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        let state = crate::AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        for confidence in [
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            -f32::EPSILON,
            1.0 + f32::EPSILON,
        ] {
            let mut input: AttackEventInput = serde_json::from_value(serde_json::json!({
                "timestamp": Timestamp::now(), "source": "typed-primary",
                "victim_ip": "203.0.113.10", "vector": "udp_flood",
            }))
            .unwrap();
            input.confidence = Some(confidence);
            let grant = crate::api::auth::SourceGrant::for_test("typed-primary");
            for result in [
                super::super::handle_ban(state.clone(), &grant, input.clone()).await,
                super::handle_unban(state.clone(), &grant, input).await,
            ] {
                let error = match result {
                    Err(error) => error,
                    Ok(_) => panic!("invalid typed confidence accepted"),
                };
                assert_eq!(error.0.status_code(), axum::http::StatusCode::BAD_REQUEST);
                assert!(error.0.to_string().contains("confidence must be finite"));
            }
            let input = super::CorroboratorInput {
                source: "typed-corrob".into(),
                vector: None,
                customer_id: None,
                pop: Some("typed-pop".into()),
                service_id: None,
                interface: None,
                confidence: Some(confidence),
                raw_details: None,
            };
            let grant = crate::api::auth::SourceGrant::for_test("typed-corrob");
            let error = match super::ingest_corroborator_inner(state.clone(), grant, input).await {
                Err(error) => error,
                Ok(_) => panic!("invalid typed corroborator confidence accepted"),
            };
            assert_eq!(error.0.status_code(), axum::http::StatusCode::BAD_REQUEST);
            assert!(error.0.to_string().contains("confidence must be finite"));
        }
        assert!(
            repo.list_events(&ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .is_empty()
        );
        assert!(repo.list_open_signal_groups().await.unwrap().is_empty());
        assert_eq!(
            repo.count_cached_corroborators(Timestamp::now())
                .await
                .unwrap(),
            0
        );
        assert_eq!(repo.count_active_global().await.unwrap(), 0);
        assert_eq!(speaker.announced_count().await, 0);
    }

    #[test]
    fn test_fastnetmon_syn_percentage_boundaries() {
        use AttackVector::{AckFlood, IcmpFlood, SynFlood, UdpFlood, Unknown};

        let max = i64::MAX;
        let scale = max / 100;
        for (name, tcp_pps, syn_pps, udp_pps, icmp_pps, expected) in [
            ("maximum", max, max, 0, 0, SynFlood),
            ("near maximum", max, max - 1, 0, 0, SynFlood),
            (
                "large below threshold",
                scale * 100,
                scale * 59,
                0,
                0,
                AckFlood,
            ),
            (
                "large exact threshold",
                scale * 100,
                scale * 60,
                0,
                0,
                AckFlood,
            ),
            (
                "large above threshold",
                scale * 100,
                scale * 61,
                0,
                0,
                SynFlood,
            ),
            ("below threshold", 100, 59, 0, 0, AckFlood),
            ("exact threshold", 100, 60, 0, 0, AckFlood),
            ("above threshold", 100, 61, 0, 0, SynFlood),
            ("exactly 60 percent", 1000, 600, 0, 0, AckFlood),
            ("just above 60 percent", 1000, 601, 0, 0, SynFlood),
            (
                "fractional percent is not truncated",
                1000,
                609,
                0,
                0,
                SynFlood,
            ),
            (
                "integer percent exceeds threshold",
                1000,
                610,
                0,
                0,
                SynFlood,
            ),
            ("zero TCP", 0, 1, 0, 0, SynFlood),
            ("zero TCP with maximum SYN", 0, max, 0, 0, SynFlood),
            ("all zero", 0, 0, 0, 0, Unknown),
            ("negative TCP clamps denominator", -1, 1, 0, 0, SynFlood),
            ("negative SYN", 100, -1, 0, 0, AckFlood),
            ("minimum SYN", max, i64::MIN, 0, 0, AckFlood),
            (
                "negative counters retain protocol tie",
                -1,
                -1,
                -1,
                -2,
                UdpFlood,
            ),
            ("ordinary SYN", 1000, 700, 100, 0, SynFlood),
            ("UDP dominates SYN", 100, 90, 1000, 0, UdpFlood),
            ("ordinary TCP", 1000, 200, 100, 0, AckFlood),
            ("ordinary ICMP", 100, 0, 0, 1000, IcmpFlood),
            ("ICMP dominates SYN", 60, 50, 0, 1000, IcmpFlood),
        ] {
            let details: FastNetMonAttackDetails = serde_json::from_value(serde_json::json!({
                "incoming_tcp_pps": tcp_pps,
                "incoming_syn_tcp_pps": syn_pps,
                "incoming_udp_pps": udp_pps,
                "incoming_icmp_pps": icmp_pps,
            }))
            .unwrap();
            assert_eq!(classify_fastnetmon_vector(&details), expected, "{name}");
        }
    }

    #[test]
    fn alertmanager_item_errors_map_to_api_codes() {
        use super::AlertError;
        use crate::error::{ApiErrorCode, GuardrailError, PrefixdError};

        assert_eq!(
            AlertError::validation("missing vector").code,
            ApiErrorCode::ValidationFailed
        );
        for (error, expected) in [
            (
                PrefixdError::GuardrailViolation(GuardrailError::Safelisted {
                    ip: "203.0.113.10".into(),
                }),
                ApiErrorCode::Safelisted,
            ),
            (
                PrefixdError::StorageUnavailable,
                ApiErrorCode::StorageUnavailable,
            ),
            (
                PrefixdError::WithdrawalIncomplete("pending".into()),
                ApiErrorCode::WithdrawalIncomplete,
            ),
        ] {
            let message = error.public_message();
            let mapped = AlertError::from_error(error);
            assert_eq!(mapped.code, expected, "{message}");
            assert_eq!(mapped.message, message);
        }
    }

    #[test]
    fn webhook_mapping_errors_map_to_api_codes() {
        use super::mapping_failure;
        use crate::correlation::MapError;
        use crate::error::ApiErrorCode;

        let cases = [
            (
                MapError::MissingRequired("victim_ip"),
                ApiErrorCode::ValidationFailed,
            ),
            (
                MapError::WrongType {
                    field: "victim_ip",
                    expected: "string",
                },
                ApiErrorCode::ValidationFailed,
            ),
            (
                MapError::InvalidIp("not-an-ip".into()),
                ApiErrorCode::ValidationFailed,
            ),
            (
                MapError::InvalidTimestamp("bad".into()),
                ApiErrorCode::ValidationFailed,
            ),
            (
                MapError::InvalidValue {
                    field: "action",
                    expected: "\"ban\" or \"unban\"",
                },
                ApiErrorCode::ValidationFailed,
            ),
            (
                MapError::InvalidPath {
                    field: "victim_ip".into(),
                    path: "$[".into(),
                    source: serde_json_path::JsonPath::parse("$[").unwrap_err(),
                },
                ApiErrorCode::ConfigInvalid,
            ),
            (
                MapError::InvalidRegex {
                    field: "vector".into(),
                    pattern: "[".into(),
                    source: regex::Error::Syntax("invalid character class".into()),
                },
                ApiErrorCode::ConfigInvalid,
            ),
            (
                MapError::InvalidMultiplier {
                    field: "bps".into(),
                    value: f64::INFINITY,
                },
                ApiErrorCode::ConfigInvalid,
            ),
            (
                MapError::UnsupportedTransformField("other".into()),
                ApiErrorCode::ConfigInvalid,
            ),
            (
                MapError::TransformTypeMismatch {
                    field: "bps".into(),
                    variant: "regex_extract",
                    expected: "numeric",
                },
                ApiErrorCode::ConfigInvalid,
            ),
        ];
        for (error, expected) in cases {
            let message = error.to_string();
            assert_eq!(mapping_failure(&error).0, expected, "{message}");
        }
    }
}
