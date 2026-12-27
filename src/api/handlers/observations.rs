use crate::api::error::{Json, Path, Query};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::api::auth::AuthPrincipal;
use crate::api::auth::{require_auth, require_role};
use crate::db::ListParams;
use crate::error::{ApiErrorCode, PrefixdError};

use super::{
    AppError, ErrorResponse, LimitQuery, MitigationResponse, clamp_limit, decode_list_cursor,
    encode_list_cursor, parse_date_range, validate_ip,
};

#[derive(Serialize, ToSchema)]
pub struct AuditListResponse {
    /// Distinct actions in the whole audit log, only with include_actions=true.
    #[serde(skip_serializing_if = "Option::is_none")]
    actions: Option<Vec<String>>,
    /// List of audit entries in this page
    entries: Vec<crate::db::AuditListEntry>,
    /// Number of entries returned in this page
    count: usize,
    /// Cursor for the next page (null if no more pages)
    next_cursor: Option<String>,
    /// Whether there are more pages
    has_more: bool,
}

#[derive(Deserialize)]
pub struct ListAuditQuery {
    action: Option<String>,
    actor_type: Option<String>,
    actor_id: Option<String>,
    operation_id: Option<String>,
    victim_ip: Option<String>,
    q: Option<String>,
    include_actions: Option<bool>,
    limit: Option<u32>,
    cursor: Option<String>,
    start: Option<String>,
    end: Option<String>,
    target_type: Option<String>,
    target_id: Option<String>,
}

/// List audit log entries
#[utoipa::path(
    get,
    path = "/v1/audit",
    tag = "audit",
    params(
        ("action" = Option<String>, Query, description = "Exact action name"),
        ("actor_type" = Option<String>, Query, description = "system, detector or operator"),
        ("actor_id" = Option<String>, Query, description = "Exact actor identifier"),
        ("operation_id" = Option<Uuid>, Query, description = "Exact operation UUID in details"),
        ("victim_ip" = Option<String>, Query, description = "Exact canonical address or CIDR recorded in details or on the targeted mitigation"),
        ("q" = Option<String>, Query, description = "Address or network searches like victim_ip; otherwise a literal ASCII case-insensitive substring of audit ID, action, actor or target type or ID. Text filters take 1-256 UTF-8 bytes without NUL."),
        ("include_actions" = Option<bool>, Query, description = "Include sorted distinct action names across the entire log, independent of filters"),
        ("target_type" = Option<String>, Query, description = "Exact case-sensitive target type, e.g. mitigation; 1-256 UTF-8 bytes without NUL. Omit for every type."),
        ("target_id" = Option<String>, Query, description = "Exact case-sensitive target identifier, e.g. a mitigation UUID; 1-256 UTF-8 bytes without NUL. Omit for every target."),
        ("limit" = Option<u32>, Query, description = "Max results (default 100)"),
        ("cursor" = Option<String>, Query, description = "Opaque a1 continuation from next_cursor (max 128 bytes); superseded timestamp-only cursors are rejected"),
        ("start" = Option<String>, Query, description = "Inclusive RFC3339 start; empty or malformed supplied values are invalid"),
        ("end" = Option<String>, Query, description = "Exclusive RFC3339 end; empty or malformed supplied values are invalid"),
    ),
    responses(
        (status = 200, description = "List of audit log entries", body = AuditListResponse),
        (status = 400, description = "Invalid audit filter, limit or cursor", body = ErrorResponse),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Operator role required"),
        (status = 500, description = "Audit read failed"),
        (status = 503, description = "Audit read timed out, including any wait for a search slot; retry with a narrower time range", body = ErrorResponse)
    )
)]
pub async fn list_audit(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<ListAuditQuery>,
) -> Result<axum::response::Response, StatusCode> {
    use crate::domain::OperatorRole;
    let _operator = require_role(&principal, OperatorRole::Operator)?;

    for (name, value) in [
        ("action", &query.action),
        ("actor_id", &query.actor_id),
        ("q", &query.q),
        ("target_type", &query.target_type),
        ("target_id", &query.target_id),
    ] {
        if value
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 256 || v.contains('\0'))
        {
            return Ok(AppError(PrefixdError::InvalidRequest(format!(
                "invalid audit {name} filter; expected 1-256 UTF-8 bytes without NUL"
            )))
            .into_response());
        }
    }

    let invalid =
        |message: &str| AppError(PrefixdError::InvalidRequest(message.into())).into_response();
    if !matches!(
        query.actor_type.as_deref(),
        None | Some("system" | "detector" | "operator")
    ) {
        return Ok(invalid("actor_type must be system, detector or operator"));
    }
    let operation_id = match query
        .operation_id
        .as_deref()
        .map(Uuid::parse_str)
        .transpose()
    {
        Ok(id) => id.map(|v| v.to_string()),
        Err(_) => return Ok(invalid("operation_id must be a UUID")),
    };
    let mut victim_ip = match query
        .victim_ip
        .as_deref()
        .map(crate::domain::canonical_destination)
        .transpose()
    {
        Ok(ip) => ip,
        Err(_) => {
            return Ok(invalid(
                "victim_ip must be an IP address or network CIDR without host bits",
            ));
        }
    };
    let mut search = query.q;
    if let Some(ip) = search
        .as_deref()
        .and_then(|q| crate::domain::canonical_destination(q).ok())
    {
        if victim_ip.as_ref().is_some_and(|v| v != &ip) {
            return Ok(invalid("q and victim_ip specify different addresses"));
        }
        victim_ip = Some(ip);
        search = None;
    }
    let limit = clamp_limit(query.limit.unwrap_or(100));
    let cursor = match query.cursor.as_deref() {
        None => None,
        Some(value) => match decode_list_cursor(value, "a1.") {
            Some(cursor) => Some(cursor),
            None => return Ok(AppError(PrefixdError::InvalidRequest(
                "invalid audit cursor; use next_cursor from a fresh audit listing (a1, at most 128 bytes)".into(),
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

    let include_actions = query.include_actions.unwrap_or(false);
    let plain = !include_actions
        && start.is_none()
        && end.is_none()
        && query.action.is_none()
        && query.actor_type.is_none()
        && query.actor_id.is_none()
        // No target filter, or an exact pair covered by idx_audit_target.
        && query.target_type.is_some() == query.target_id.is_some()
        && operation_id.is_none()
        && victim_ip.is_none()
        && search.is_none();
    let busy = || {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse::new(
                ApiErrorCode::StorageUnavailable,
                "Audit read timed out. Narrow the time range and retry.",
            )),
        )
            .into_response()
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let read = async {
        let _slot;
        let repo = if plain {
            &state.repo
        } else {
            _slot = state
                .audit_slots
                .acquire()
                .await
                .expect("audit slots are never closed");
            &state.audit_search
        };
        let repo = repo.clone().for_bounded_reads(deadline)?;
        let entries = repo
            .list_audit_filtered(&crate::db::AuditListParams {
                pagination: params,
                action: query.action,
                actor_type: query.actor_type,
                actor_id: query.actor_id,
                operation_id,
                victim_ip,
                query: search,
                target_type: query.target_type,
                target_id: query.target_id,
                targets: Vec::new(),
            })
            .await?;
        let actions = if include_actions {
            Some(repo.audit_actions().await?)
        } else {
            None
        };
        Ok((entries, actions))
    };
    let (mut entries, actions) = match tokio::time::timeout_at(deadline, read).await {
        Ok(Ok(page)) => page,
        Err(_)
        | Ok(Err(
            PrefixdError::DatabaseBudgetExceeded
            | PrefixdError::Database(sqlx::Error::PoolTimedOut),
        )) => return Ok(busy()),
        Ok(Err(e)) if e.sqlstate().as_deref() == Some("57014") => return Ok(busy()),
        Ok(Err(e)) => return Err(super::internal_error(e)),
    };

    let has_more = entries.len() > limit as usize;
    if has_more {
        entries.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        entries
            .last()
            .map(|e| encode_list_cursor(e.entry.timestamp, e.entry.audit_id, "a1."))
    } else {
        None
    };
    let count = entries.len();
    Ok(Json(AuditListResponse {
        actions,
        entries,
        count,
        next_cursor,
        has_more,
    })
    .into_response())
}

pub async fn metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    crate::observability::metrics::update_speaker_metrics(state.announcer.as_ref());
    crate::observability::metrics::update_lease_metrics(state.lease.as_deref());
    crate::observability::metrics::PLAYBOOKS_OBSERVING
        .set(state.playbooks.read().await.observing().count() as f64);
    if let Some(pool) = &state.db_pool {
        crate::observability::metrics::update_db_pool_metrics(pool);
    }
    state.fence.with_observation_epoch(|epoch| {
        crate::observability::metrics::update_export_metrics(&state, epoch);
        crate::observability::metrics::gather_controller_metrics(&state, epoch)
    })
}

// Multi-POP coordination

/// Get aggregate stats across all POPs
#[utoipa::path(
    get,
    path = "/v1/stats",
    tag = "multi-pop",
    responses(
        (status = 200, description = "Global statistics", body = crate::db::repository::GlobalStats),
        (status = 401, description = "Authentication required")
    )
)]
pub async fn get_stats(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let stats = state
        .repo
        .get_stats()
        .await
        .map_err(super::internal_error)?;
    Ok(Json(stats))
}

/// List all known POPs
#[utoipa::path(
    get,
    path = "/v1/pops",
    tag = "multi-pop",
    responses(
        (status = 200, description = "List of POPs", body = Vec<crate::db::repository::PopInfo>),
        (status = 401, description = "Authentication required")
    )
)]
pub async fn list_pops(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let mut pops = state
        .repo
        .list_pops()
        .await
        .map_err(super::internal_error)?;

    let current_pop = &state.settings.pop;
    if !pops.iter().any(|p| p.pop == *current_pop) {
        pops.push(crate::db::PopInfo {
            pop: current_pop.clone(),
            active_mitigations: 0,
            total_mitigations: 0,
        });
        pops.sort_by(|a, b| a.pop.cmp(&b.pop));
    }

    Ok(Json(pops))
}

// === Timeseries ===

#[derive(Deserialize)]
pub struct TimeseriesQuery {
    metric: Option<String>,
    range: Option<String>,
    bucket: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct TimeseriesResponse {
    pub metric: String,
    pub buckets: Vec<crate::db::TimeseriesBucket>,
}

fn parse_duration_hours(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(h) = s.strip_suffix('h') {
        h.parse().ok()
    } else if let Some(d) = s.strip_suffix('d') {
        d.parse::<u32>().ok().map(|d| d.saturating_mul(24))
    } else {
        s.parse().ok()
    }
}

fn parse_duration_minutes(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(m) = s.strip_suffix('m') {
        m.parse().ok()
    } else if let Some(h) = s.strip_suffix('h') {
        h.parse::<u32>().ok().map(|h| h.saturating_mul(60))
    } else {
        s.parse().ok()
    }
}

#[utoipa::path(
    get,
    path = "/v1/stats/timeseries",
    tag = "stats",
    params(
        ("metric" = Option<String>, Query, description = "Metric: mitigations or events (default: mitigations)"),
        ("range" = Option<String>, Query, description = "Time range, e.g. 24h, 7d (default: 24h)"),
        ("bucket" = Option<String>, Query, description = "Bucket size, e.g. 1h, 30m (default: 1h)"),
    ),
    responses(
        (status = 200, description = "Timeseries data", body = TimeseriesResponse),
        (status = 401, description = "Authentication required")
    )
)]
pub async fn get_timeseries(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<TimeseriesQuery>,
) -> Result<Json<TimeseriesResponse>, StatusCode> {
    require_auth(&principal)?;

    let metric = query.metric.as_deref().unwrap_or("mitigations");
    let range_hours = query
        .range
        .as_deref()
        .and_then(parse_duration_hours)
        .unwrap_or(24)
        .min(168); // cap at 7 days
    let bucket_minutes = query
        .bucket
        .as_deref()
        .and_then(parse_duration_minutes)
        .unwrap_or(60)
        .max(5); // minimum 5 minute buckets

    let buckets = match metric {
        "events" => {
            state
                .repo
                .timeseries_events(range_hours, bucket_minutes)
                .await
        }
        _ => {
            state
                .repo
                .timeseries_mitigations(range_hours, bucket_minutes)
                .await
        }
    }
    .map_err(super::internal_error)?;

    Ok(Json(TimeseriesResponse {
        metric: metric.to_string(),
        buckets,
    }))
}

// === IP History ===

#[derive(Serialize, ToSchema)]
pub struct IpHistoryResponse {
    pub ip: String,
    pub customer: Option<serde_json::Value>,
    pub service: Option<serde_json::Value>,
    pub events: Vec<serde_json::Value>,
    pub mitigations: Vec<MitigationResponse>,
}

#[utoipa::path(
    get,
    path = "/v1/ip/{ip}/history",
    tag = "ip-history",
    params(
        ("ip" = String, Path, description = "IP address to look up"),
        ("limit" = Option<u32>, Query, description = "Max results per type (default 100)"),
    ),
    responses(
        (status = 200, description = "IP history", body = IpHistoryResponse),
        (status = 401, description = "Authentication required")
    )
)]
pub async fn get_ip_history(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(ip): Path<String>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<IpHistoryResponse>, StatusCode> {
    require_auth(&principal)?;

    // Stored victims are canonical, so look up every spelling of the address.
    let Ok(address) = ip.parse::<IpAddr>().map(|address| address.to_canonical()) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let ip = address.to_string();

    let limit = query.limit.unwrap_or(100).min(1000);

    let (events, mitigations) = tokio::try_join!(
        state.repo.list_events_by_ip(&ip, limit),
        state.repo.list_mitigations_by_ip(&ip, limit),
    )
    .map_err(super::internal_error)?;

    // Inventory lookup for customer/service context.
    let (customer_json, service_json) = {
        let inventory = state.inventory.read().await;
        match inventory.lookup_ip(&ip) {
            Some(context) => (
                Some(serde_json::json!({
                    "customer_id": context.customer_id,
                    "name": context.customer_name,
                })),
                context
                    .service_id
                    .zip(context.service_name)
                    .map(|(service_id, name)| {
                        serde_json::json!({
                            "service_id": service_id,
                            "name": name,
                        })
                    }),
            ),
            None => (None, None),
        }
    };

    let events_json: Vec<serde_json::Value> = events
        .iter()
        .map(|e| {
            serde_json::json!({
                "event_id": e.event_id,
                "source": e.source,
                "event_timestamp": e.event_timestamp,
                "ingested_at": e.ingested_at,
                "vector": e.vector,
                "bps": e.bps,
                "pps": e.pps,
                "confidence": e.confidence,
                "port_coverage": e.outcome.port_coverage,
            })
        })
        .collect();

    let visibility =
        super::WithdrawalVisibility::load(&state, &principal, mitigations.iter()).await;
    let mitigation_responses: Vec<MitigationResponse> = mitigations
        .iter()
        .map(|m| MitigationResponse::visible(m, &visibility))
        .collect();

    Ok(Json(IpHistoryResponse {
        ip,
        customer: customer_json,
        service: service_json,
        events: events_json,
        mitigations: mitigation_responses,
    }))
}

// --- Incident Report ---

#[derive(Deserialize)]
pub struct IncidentReportQuery {
    mitigation_id: Option<Uuid>,
    ip: Option<String>,
}

fn incident_report_internal(error: PrefixdError) -> axum::response::Response {
    super::log_server_error(&error, "incident report");
    crate::api::error::error_response(
        ApiErrorCode::InternalError,
        "internal error: incident report could not be generated",
    )
}

/// Generate a markdown incident report for a given IP or mitigation
#[utoipa::path(
    get,
    path = "/v1/reports/incident",
    tag = "reports",
    params(
        ("mitigation_id" = Option<String>, Query, description = "Mitigation ID; report uses its exact stored destination, including CIDRs"),
        ("ip" = Option<String>, Query, description = "Bare host IP address to generate report for; CIDRs require mitigation_id"),
    ),
    responses(
        (status = 200, description = "Markdown incident report", content_type = "text/markdown"),
        (status = 400, description = "Invalid report target", body = super::ErrorResponse),
        (status = 401, description = "Not authenticated", body = super::ErrorResponse),
        (status = 403, description = "Not authorized", body = super::ErrorResponse),
        (status = 404, description = "Mitigation not found", body = super::ErrorResponse),
        (status = 500, description = "Report unavailable", body = super::ErrorResponse)
    )
)]
pub async fn generate_incident_report(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<IncidentReportQuery>,
) -> impl IntoResponse {
    if let Err(status) = require_auth(&principal) {
        return AppError(super::auth_status_error(status)).into_response();
    }

    // Require exactly one of mitigation_id or ip
    let (ip, saved_owner) = match (query.mitigation_id, &query.ip) {
        (Some(mid), None) => {
            let mitigation = match state.repo.get_mitigation(mid).await {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return AppError(PrefixdError::MitigationNotFound(mid)).into_response();
                }
                Err(error) => return incident_report_internal(error),
            };
            // Source-only VPN rules have no destination target to report on.
            if mitigation.match_criteria.dst_prefix.is_empty() {
                return AppError(PrefixdError::InvalidRequest(
                    "source-only mitigation has no destination for an incident report".into(),
                ))
                .into_response();
            }
            (
                mitigation.victim_ip,
                Some((mitigation.customer_id, mitigation.service_id)),
            )
        }
        (None, Some(ip_str)) => {
            // History lookups match every spelling; report the canonical one.
            match validate_ip(ip_str) {
                Ok(address) => (address.to_canonical().to_string(), None),
                Err(_) => {
                    return AppError(PrefixdError::InvalidRequest(
                        "ip must be a bare host IP address; use mitigation_id for a CIDR".into(),
                    ))
                    .into_response();
                }
            }
        }
        _ => {
            return AppError(PrefixdError::InvalidRequest(
                "provide exactly one of mitigation_id or ip".into(),
            ))
            .into_response();
        }
    };

    let is_cidr = ip.contains('/');
    if (is_cidr && ip.parse::<ipnet::IpNet>().is_err()) || (!is_cidr && validate_ip(&ip).is_err()) {
        return incident_report_internal(PrefixdError::Internal(
            "stored incident report destination could not be parsed".into(),
        ));
    }

    const EVENT_LIMIT: u32 = 1000;
    const MITIGATION_LIMIT: u32 = 100;
    const AUDIT_LIMIT: u32 = 1000;

    // CIDRs select exact stored targets. Detector events remain host-only; do not
    // substitute the network address or imply an aggregate of addresses inside it.
    let (events, events_truncated, mitigations) = if is_cidr {
        match state
            .repo
            .list_mitigations_by_ip(&ip, MITIGATION_LIMIT)
            .await
        {
            Ok(mitigations) => (Vec::new(), false, mitigations),
            Err(error) => return incident_report_internal(error),
        }
    } else {
        match tokio::try_join!(
            state.repo.list_events_by_ip(&ip, EVENT_LIMIT + 1),
            state.repo.list_mitigations_by_ip(&ip, MITIGATION_LIMIT),
        ) {
            Ok((mut events, mitigations)) => {
                let events_truncated = events.len() > EVENT_LIMIT as usize;
                events.truncate(EVENT_LIMIT as usize);
                (events, events_truncated, mitigations)
            }
            Err(error) => return incident_report_internal(error),
        }
    };
    let visibility =
        super::WithdrawalVisibility::load(&state, &principal, mitigations.iter()).await;
    let include_operator_details = visibility.operator;
    let mitigations_truncated = mitigations.len() == MITIGATION_LIMIT as usize
        && match state
            .repo
            .has_more_mitigations_by_ip(&ip, MITIGATION_LIMIT)
            .await
        {
            Ok(more) => more,
            Err(error) => return incident_report_internal(error),
        };

    // Filter by the incident's exact targets in SQL so the limit applies to
    // matching rows, not to newer unrelated rows of the whole controller.
    // No time bound: an event's time comes from the detector's clock.
    let audit_targets: Vec<(String, String)> = mitigations
        .iter()
        .map(|m| ("mitigation".to_string(), m.mitigation_id.to_string()))
        .chain(
            events
                .iter()
                .map(|e| ("event".to_string(), e.event_id.to_string())),
        )
        .collect();
    let (audit_entries, audit_truncated) = if audit_targets.is_empty() {
        (Vec::new(), false)
    } else {
        let audit_params = crate::db::ListParams {
            limit: AUDIT_LIMIT + 1,
            cursor: None,
            start: None,
            end: None,
        };
        let rows = match state
            .repo
            .list_audit_filtered(&crate::db::AuditListParams {
                pagination: audit_params,
                targets: audit_targets,
                ..Default::default()
            })
            .await
        {
            Ok(entries) => entries,
            Err(error) => return incident_report_internal(error),
        };
        let truncated = rows.len() > AUDIT_LIMIT as usize;
        let rows = if truncated {
            rows.into_iter().take(AUDIT_LIMIT as usize).collect()
        } else {
            rows
        };
        (
            rows.into_iter().map(|row| row.entry).collect::<Vec<_>>(),
            truncated,
        )
    };
    let audit_entries: Vec<&crate::observability::AuditEntry> = audit_entries.iter().collect();

    // A rule's saved customer is authoritative, and a saved service ID stays
    // even when inventory no longer lists it. The service name appears only
    // when inventory lists that ID under the saved customer; an address lookup
    // never supplies a service for a rule that recorded none.
    let inventory = state.inventory.read().await;
    let context = (!is_cidr).then(|| inventory.lookup_ip(&ip)).flatten();
    let (customer_id, customer_name, service_id, service_name) = match saved_owner {
        Some((Some(saved_customer), saved_service)) => {
            let customer = inventory
                .customers
                .iter()
                .find(|c| c.customer_id == saved_customer);
            let service_name = saved_service.as_deref().and_then(|sid| {
                customer?
                    .services
                    .iter()
                    .find(|service| service.service_id == sid)
                    .map(|service| service.name.clone())
            });
            (
                Some(saved_customer),
                customer.map(|c| c.name.clone()),
                saved_service,
                service_name,
            )
        }
        Some((None, saved_service)) => {
            let (service_id, service_name) = if saved_service.is_some() {
                (saved_service, None)
            } else {
                (
                    context.as_ref().and_then(|c| c.service_id.clone()),
                    context.as_ref().and_then(|c| c.service_name.clone()),
                )
            };
            (
                context.as_ref().map(|c| c.customer_id.clone()),
                context.as_ref().map(|c| c.customer_name.clone()),
                service_id,
                service_name,
            )
        }
        None => (
            context.as_ref().map(|c| c.customer_id.clone()),
            context.as_ref().map(|c| c.customer_name.clone()),
            context.as_ref().and_then(|c| c.service_id.clone()),
            context.as_ref().and_then(|c| c.service_name.clone()),
        ),
    };
    drop(inventory);

    // Compute derived fields
    let peak_bps: Option<i64> = events.iter().filter_map(|e| e.bps).max();
    let peak_pps: Option<i64> = events.iter().filter_map(|e| e.pps).max();

    let now = Timestamp::now();

    // Build timeline entries
    struct TimelineEntry {
        timestamp: Timestamp,
        kind: String,
        description: String,
    }

    let mut timeline: Vec<TimelineEntry> = Vec::new();

    for e in &events {
        timeline.push(TimelineEntry {
            timestamp: e.event_timestamp,
            kind: "Event".to_string(),
            description: format!(
                "Attack event `{}` — {} from source `{}`{}{}",
                e.event_id,
                e.vector,
                e.source,
                e.bps
                    .map(|b| format!(", {}", format_bps(b)))
                    .unwrap_or_default(),
                e.pps
                    .map(|p| format!(", {}", format_pps(p)))
                    .unwrap_or_default(),
            ),
        });
    }

    for m in &mitigations {
        timeline.push(TimelineEntry {
            timestamp: m.created_at,
            kind: "Mitigation".to_string(),
            description: format!(
                "Mitigation `{}` created — {} {} on `{}`",
                m.mitigation_id, m.action_type, m.vector, m.match_criteria.dst_prefix,
            ),
        });
        if let Some(withdrawn_at) = m.withdrawn_at {
            timeline.push(TimelineEntry {
                timestamp: withdrawn_at,
                kind: "Mitigation".to_string(),
                description: if let Some(reason) = visibility.reason(m) {
                    format!("Mitigation `{}` {} — {}", m.mitigation_id, m.status, reason,)
                } else {
                    format!("Mitigation `{}` {}", m.mitigation_id, m.status)
                },
            });
        }
    }

    for a in &audit_entries {
        timeline.push(TimelineEntry {
            timestamp: a.timestamp,
            kind: "Audit".to_string(),
            description: if include_operator_details {
                format!(
                    "`{}` by {}{}",
                    a.action,
                    a.actor_id.as_deref().unwrap_or("system"),
                    a.target_id
                        .as_ref()
                        .map(|tid| format!(" on `{}`", tid))
                        .unwrap_or_default(),
                )
            } else {
                format!(
                    "`{}`{}",
                    a.action,
                    a.target_id
                        .as_ref()
                        .map(|tid| format!(" on `{}`", tid))
                        .unwrap_or_default(),
                )
            },
        });
    }

    timeline.sort_by_key(|t| t.timestamp);

    // Build markdown
    let mut md = String::with_capacity(4096);

    md.push_str(&format!("# Incident Report — {}\n\n", ip));

    md.push_str(&format!("- **Generated**: {}\n", crate::time::rfc3339(now)));
    if is_cidr {
        md.push_str("- **Scope**: exact destination CIDR. Individual host events and mitigations within this range are not aggregated.\n");
    }
    md.push_str("- **Evidence**: saved mitigation intent; router enforcement is unobserved.\n");
    if let Some(ref cid) = customer_id {
        md.push_str(&format!(
            "- **Customer**: {} (`{}`)\n",
            customer_name.as_deref().unwrap_or(cid),
            cid
        ));
    }
    if let Some(ref sid) = service_id {
        md.push_str(&format!(
            "- **Service**: {} (`{}`)\n",
            service_name.as_deref().unwrap_or(sid),
            sid
        ));
    }
    if events_truncated {
        md.push_str(&format!(
            "- **Limit**: host events show the newest {EVENT_LIMIT}; older events are omitted.\n"
        ));
    }
    if mitigations_truncated {
        md.push_str(&format!(
            "- **Limit**: mitigations show the newest {MITIGATION_LIMIT}; older mitigations are omitted.\n"
        ));
    }
    if audit_truncated {
        md.push_str(&format!(
            "- **Limit**: the audit trail shows the newest {AUDIT_LIMIT} matching entries; older entries are omitted.\n"
        ));
    }
    md.push('\n');

    // Summary table
    md.push_str("## Summary\n\n");
    md.push_str("| Metric | Value |\n");
    md.push_str("|--------|-------|\n");
    md.push_str(&format!("| Total Events | {} |\n", events.len()));
    md.push_str(&format!("| Total Mitigations | {} |\n", mitigations.len()));
    md.push_str(&format!(
        "| Active Mitigations | {} |\n",
        mitigations.iter().filter(|m| m.is_active()).count()
    ));
    if let Some(bps) = peak_bps {
        md.push_str(&format!("| Peak Traffic | {} |\n", format_bps(bps)));
    }
    if let Some(pps) = peak_pps {
        md.push_str(&format!("| Peak PPS | {} |\n", format_pps(pps)));
    }
    md.push('\n');

    // Timeline
    if !timeline.is_empty() {
        md.push_str("## Timeline\n\n");
        md.push_str("| Timestamp | Type | Description |\n");
        md.push_str("|-----------|------|-------------|\n");
        for entry in &timeline {
            md.push_str(&format!(
                "| {} | {} | {} |\n",
                crate::time::rfc3339(entry.timestamp),
                entry.kind,
                entry.description,
            ));
        }
        md.push('\n');
    }

    // Events table
    if !events.is_empty() {
        md.push_str("## Events\n\n");
        md.push_str("| Event ID | Timestamp | Source | Vector | BPS | PPS |\n");
        md.push_str("|----------|-----------|--------|--------|-----|-----|\n");
        for e in &events {
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} |\n",
                e.event_id,
                crate::time::rfc3339(e.event_timestamp),
                e.source,
                e.vector,
                e.bps.map(format_bps).unwrap_or_else(|| "—".to_string()),
                e.pps.map(format_pps).unwrap_or_else(|| "—".to_string()),
            ));
        }
        md.push('\n');
    }

    // Mitigations table
    if !mitigations.is_empty() {
        md.push_str("## Mitigations\n\n");
        md.push_str("| Mitigation ID | Status | Action | Vector | Prefix | Match | Expires (UTC) | Duration |\n");
        md.push_str("|---------------|--------|--------|--------|--------|-------|---------------|----------|\n");
        for m in &mitigations {
            let end_time = m.withdrawn_at.unwrap_or(m.expires_at).min(now);
            let duration_secs = (end_time - m.created_at).as_secs().max(0);
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | `{}` | {} | {} | {} |\n",
                m.mitigation_id,
                m.status,
                if m.action_type == crate::domain::ActionType::Police
                    && let Some(rate) = m.action_params.rate_bps
                {
                    format!("police {rate} bps")
                } else if m.action_type == crate::domain::ActionType::Mark {
                    format!(
                        "mark DSCP {}",
                        m.action_params
                            .dscp
                            .map_or_else(|| "unavailable".into(), |dscp| dscp.to_string())
                    )
                } else {
                    m.action_type.to_string()
                },
                m.vector,
                m.match_criteria.dst_prefix,
                report_match(&m.match_criteria),
                crate::time::rfc3339(m.expires_at),
                crate::observability::format_duration(duration_secs),
            ));
        }
        md.push('\n');
    }

    // Correlation section (for correlated mitigations)
    let correlated: Vec<_> = mitigations
        .iter()
        .filter(|m| m.signal_group_id.is_some())
        .collect();
    if !correlated.is_empty() {
        md.push_str("## Correlation\n\n");
        for m in &correlated {
            if let Some(group_id) = m.signal_group_id {
                md.push_str(&format!(
                    "### Mitigation `{}` — Signal Group `{}`\n\n",
                    m.mitigation_id, group_id
                ));
                if let Ok(Some(group)) = state.repo.get_signal_group(group_id).await {
                    md.push_str(&format!(
                        "- **Derived Confidence**: {:.2}\n",
                        group.derived_confidence
                    ));
                    md.push_str(&format!("- **Source Count**: {}\n", group.source_count));
                    md.push_str(&format!(
                        "- **Corroboration Met**: {}\n",
                        if group.corroboration_met { "Yes" } else { "No" }
                    ));
                    md.push_str(&format!("- **Status**: {}\n", group.status));

                    if let Ok(group_events) = state.repo.list_signal_group_events(group_id).await {
                        if !group_events.is_empty() {
                            md.push_str("\n| Source | Confidence | Weight |\n");
                            md.push_str("|--------|------------|--------|\n");
                            for ge in &group_events {
                                md.push_str(&format!(
                                    "| {} | {:.2} | {:.1} |\n",
                                    ge.source.as_deref().unwrap_or("unknown"),
                                    ge.confidence.unwrap_or(0.0),
                                    ge.source_weight,
                                ));
                            }
                        }
                    }
                    md.push('\n');
                }
            }
        }
    }

    // Audit trail
    if !audit_entries.is_empty() {
        md.push_str("## Audit Trail\n\n");
        if include_operator_details {
            md.push_str("| Timestamp | Action | Actor | Target |\n");
            md.push_str("|-----------|--------|-------|--------|\n");
            for a in &audit_entries {
                md.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    crate::time::rfc3339(a.timestamp),
                    a.action,
                    a.actor_id.as_deref().unwrap_or("system"),
                    a.target_id.as_deref().unwrap_or("—"),
                ));
            }
        } else {
            md.push_str("| Timestamp | Action | Target |\n");
            md.push_str("|-----------|--------|--------|\n");
            for a in &audit_entries {
                md.push_str(&format!(
                    "| {} | {} | {} |\n",
                    crate::time::rfc3339(a.timestamp),
                    a.action,
                    a.target_id.as_deref().unwrap_or("—"),
                ));
            }
        }
        md.push('\n');
    }

    let mut response_headers = HeaderMap::new();
    response_headers.insert(header::CONTENT_TYPE, "text/markdown".parse().unwrap());
    response_headers.insert(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"incident-report.md\""
            .parse()
            .unwrap(),
    );

    (StatusCode::OK, response_headers, md).into_response()
}

fn report_match(criteria: &crate::domain::MatchCriteria) -> String {
    let protocol = match criteria.protocol {
        Some(1) => "ICMP".into(),
        Some(6) => "TCP".into(),
        Some(17) => "UDP".into(),
        Some(58) => "ICMPv6".into(),
        Some(number) => format!("protocol {number}"),
        None => "any protocol".into(),
    };
    let mut parts = vec![protocol];
    if let Some(source) = &criteria.src_prefix {
        parts.push(format!("from `{source}`"));
    }
    for (label, ports) in [
        ("dst ports", &criteria.dst_ports),
        ("src ports", &criteria.src_ports),
    ] {
        if !ports.is_empty() {
            parts.push(format!(
                "{label} {}",
                ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    if let Some(flags) = &criteria.tcp_flags {
        parts.push(format!("TCP flags {flags}"));
    }
    if let Some(icmp_type) = criteria.icmp_type {
        let icmp = match criteria.icmp_code {
            Some(code) => format!("type {icmp_type} code {code}"),
            None => format!("type {icmp_type}"),
        };
        if matches!(criteria.protocol, Some(1 | 58)) {
            parts[0].push_str(&format!(" {icmp}"));
        } else {
            parts.push(format!("ICMP {icmp}"));
        }
    }
    if criteria.fragment.is_some() {
        parts.push("non-first fragments".into());
    }
    if let Some(length) = &criteria.packet_length {
        parts.push(format!("length {}–{} B", length.min, length.max));
    }
    parts.join("; ")
}

fn format_bps(bps: i64) -> String {
    let abs = bps.unsigned_abs();
    if abs >= 1_000_000_000 {
        format!("{:.1} Gbps", bps as f64 / 1_000_000_000.0)
    } else if abs >= 1_000_000 {
        format!("{:.1} Mbps", bps as f64 / 1_000_000.0)
    } else {
        format!("{} Kbps", bps / 1_000)
    }
}

fn format_pps(pps: i64) -> String {
    let abs = pps.unsigned_abs();
    if abs >= 1_000_000 {
        format!("{:.1}M pps", pps as f64 / 1_000_000.0)
    } else if abs >= 1_000 {
        format!("{}K pps", pps / 1_000)
    } else {
        format!("{} pps", pps)
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_duration_hours, parse_duration_minutes, report_match};
    use crate::db::PopInfo;

    #[test]
    fn report_match_shows_exact_icmp_type_and_code_including_zero() {
        for (value, expected) in [
            (
                serde_json::json!({
                    "dst_prefix": "203.0.113.10/32", "protocol": 1, "dst_ports": [],
                    "icmp_type": 8, "icmp_code": 0
                }),
                "ICMP type 8 code 0",
            ),
            (
                serde_json::json!({
                    "dst_prefix": "2001:db8::10/128", "protocol": 58, "dst_ports": [],
                    "icmp_type": 0
                }),
                "ICMPv6 type 0",
            ),
        ] {
            let criteria = serde_json::from_value(value).unwrap();
            assert_eq!(report_match(&criteria), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn leased_alert_scrape_refreshes_overdue_without_renewal_task_progress() {
        use axum::response::IntoResponse;
        use std::sync::Arc;

        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.http.auth.mode = crate::config::AuthMode::None;
        let lease = Arc::new(crate::domain::LeaseKeeper::new("scrape-test".into(), 60));
        // A stored future expiry keeps renewal inside its TTL bound, so only
        // the missing renewal-task progress can turn the scrape overdue.
        lease.observe_intent_expiry(Some(
            jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10),
        ));
        lease.observe_add(crate::bgp::LeaseGeneration {
            incarnation: 1,
            sequence: 1,
        });
        let state = crate::state::AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            Arc::new(crate::db::MockRepository::new()),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap()
        .with_lease(lease)
        .unwrap();
        for expected in [0, 1] {
            let response = super::metrics(axum::extract::State(state.clone()))
                .await
                .into_response();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let text = std::str::from_utf8(&body).unwrap();
            assert!(
                text.contains(&format!(
                    "\nprefixd_injection_lease_renewal_overdue {expected}\n"
                )),
                "scrape expected renewal_overdue {expected}"
            );
            for state in crate::domain::LeaseState::ALL {
                let value = u8::from(state == crate::domain::LeaseState::Live);
                assert!(
                    text.lines().any(|line| {
                        line == format!(
                            "prefixd_injection_lease_state{{state=\"{}\"}} {value}",
                            state.as_str()
                        )
                    }),
                    "scrape expected one-hot live state for {state:?}"
                );
            }
            tokio::time::advance(std::time::Duration::from_secs(40)).await;
        }
    }

    #[tokio::test]
    async fn scrape_exports_all_lease_states_zero_without_a_keeper() {
        use axum::response::IntoResponse;
        use std::sync::Arc;

        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.http.auth.mode = crate::config::AuthMode::None;
        let state = crate::state::AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            Arc::new(crate::db::MockRepository::new()),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let response = super::metrics(axum::extract::State(state))
            .await
            .into_response();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        for state in crate::domain::LeaseState::ALL {
            assert!(
                text.lines().any(|line| {
                    line == format!(
                        "prefixd_injection_lease_state{{state=\"{}\"}} 0",
                        state.as_str()
                    )
                }),
                "disabled scrape expected zero state for {state:?}"
            );
        }
    }

    #[test]
    fn test_parse_duration_hours_saturates_conversion() {
        for (input, expected) in [
            ("24", Some(24)),
            ("24h", Some(24)),
            ("7d", Some(168)),
            (" 2d ", Some(48)),
            ("0d", Some(0)),
            ("178956970d", Some(4_294_967_280)),
            ("178956971d", Some(u32::MAX)),
            ("536870912d", Some(u32::MAX)),
            ("4294967295d", Some(u32::MAX)),
            ("4294967295h", Some(u32::MAX)),
            ("4294967295", Some(u32::MAX)),
            ("4294967296d", None),
            ("4294967296h", None),
            ("4294967296", None),
            ("", None),
            ("invalid", None),
            ("1m", None),
            ("1H", None),
            ("-1d", None),
            ("1 d", None),
        ] {
            assert_eq!(parse_duration_hours(input), expected, "{input:?}");
        }
    }

    #[test]
    fn test_parse_duration_minutes_saturates_conversion() {
        for (input, expected) in [
            ("60", Some(60)),
            ("5m", Some(5)),
            ("2h", Some(120)),
            (" 2h ", Some(120)),
            ("0h", Some(0)),
            ("71582788h", Some(4_294_967_280)),
            ("71582789h", Some(u32::MAX)),
            ("1073741824h", Some(u32::MAX)),
            ("4294967295h", Some(u32::MAX)),
            ("4294967295m", Some(u32::MAX)),
            ("4294967295", Some(u32::MAX)),
            ("4294967296h", None),
            ("4294967296m", None),
            ("4294967296", None),
            ("", None),
            ("invalid", None),
            ("1d", None),
            ("1M", None),
            ("-1h", None),
            ("1 h", None),
        ] {
            assert_eq!(parse_duration_minutes(input), expected, "{input:?}");
        }
    }

    #[test]
    fn test_list_pops_includes_current_pop_when_missing() {
        let mut pops = vec![
            PopInfo {
                pop: "fra1".to_string(),
                active_mitigations: 2,
                total_mitigations: 50,
            },
            PopInfo {
                pop: "ord1".to_string(),
                active_mitigations: 1,
                total_mitigations: 30,
            },
        ];
        let current_pop = "iad1";

        if !pops.iter().any(|p| p.pop == *current_pop) {
            pops.push(PopInfo {
                pop: current_pop.to_string(),
                active_mitigations: 0,
                total_mitigations: 0,
            });
            pops.sort_by(|a, b| a.pop.cmp(&b.pop));
        }

        assert_eq!(pops.len(), 3);
        assert_eq!(pops[0].pop, "fra1");
        assert_eq!(pops[1].pop, "iad1");
        assert_eq!(pops[2].pop, "ord1");
        assert_eq!(pops[1].active_mitigations, 0);
        assert_eq!(pops[1].total_mitigations, 0);
    }

    #[test]
    fn test_list_pops_does_not_duplicate_existing_pop() {
        let mut pops = vec![
            PopInfo {
                pop: "iad1".to_string(),
                active_mitigations: 5,
                total_mitigations: 100,
            },
            PopInfo {
                pop: "ord1".to_string(),
                active_mitigations: 1,
                total_mitigations: 30,
            },
        ];
        let current_pop = "iad1";

        if !pops.iter().any(|p| p.pop == *current_pop) {
            pops.push(PopInfo {
                pop: current_pop.to_string(),
                active_mitigations: 0,
                total_mitigations: 0,
            });
            pops.sort_by(|a, b| a.pop.cmp(&b.pop));
        }

        assert_eq!(pops.len(), 2);
        assert_eq!(pops[0].pop, "iad1");
        assert_eq!(pops[0].active_mitigations, 5);
    }

    #[test]
    fn test_list_pops_inserts_into_empty_list() {
        let mut pops: Vec<PopInfo> = vec![];
        let current_pop = "iad1";

        if !pops.iter().any(|p| p.pop == *current_pop) {
            pops.push(PopInfo {
                pop: current_pop.to_string(),
                active_mitigations: 0,
                total_mitigations: 0,
            });
            pops.sort_by(|a, b| a.pop.cmp(&b.pop));
        }

        assert_eq!(pops.len(), 1);
        assert_eq!(pops[0].pop, "iad1");
    }
}
