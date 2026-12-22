//! Reading what observing playbooks would have done (ADR 044).
use super::super::*;
use crate::db::ObservedListParams;
use crate::domain::{ObservedResult, ObservedRule};

const NOT_CHECKED: &[&str] = &[
    "blackhole_quotas",
    "quotas_across_observed_events",
    "scrubber_diversions",
    "group_corroboration_already_met",
    "group_evidence_of_refused_events",
    "unbans_across_sources",
    "speaker",
    "router",
];

#[derive(Deserialize)]
pub struct ObservedRulesQuery {
    playbook: Option<String>,
    event_id: Option<Uuid>,
    result: Option<ObservedResult>,
    start: Option<String>,
    end: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ObservedRulesResponse {
    observations: Vec<ObservedRule>,
    count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
    has_more: bool,
    /// What no result covers. `would_apply` is not proof that a rule would
    /// install or stop an attack.
    not_checked: &'static [&'static str],
}

/// List what observing playbooks would have done, newest first
#[utoipa::path(
    get,
    path = "/v1/playbooks/observations/rules",
    tag = "events",
    params(
        ("playbook" = Option<String>, Query, description = "Exact playbook name when it was observed, at most 128 bytes without NUL"),
        ("event_id" = Option<Uuid>, Query, description = "Exact event UUID"),
        ("result" = Option<ObservedResult>, Query, description = "would_apply, refused, awaiting_corroboration or not_evaluated"),
        ("limit" = Option<u32>, Query, description = "Max results (default 100, max 1000)"),
        ("cursor" = Option<String>, Query, description = "Opaque o1 continuation from next_cursor"),
        ("start" = Option<String>, Query, description = "Inclusive RFC3339 start"),
        ("end" = Option<String>, Query, description = "Exclusive RFC3339 end"),
    ),
    responses(
        (status = 200, description = "Observed rules at this POP. None of them exists", body = ObservedRulesResponse),
        (status = 400, description = "Invalid filter, window or cursor", body = ErrorResponse),
        (status = 401, description = "Not authenticated")
    )
)]
pub async fn list_observed_rules(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<ObservedRulesQuery>,
) -> Result<axum::response::Response, StatusCode> {
    require_auth(&principal)?;
    let refuse =
        |message: &str| Ok(AppError(PrefixdError::InvalidRequest(message.into())).into_response());
    if let Some(name) = &query.playbook
        && (name.len() > 128 || name.contains('\0'))
    {
        return refuse("invalid playbook filter; expected at most 128 bytes without NUL");
    }
    let cursor = match query.cursor.as_deref() {
        None => None,
        Some(value) => match decode_list_cursor(value, "o1.") {
            Some(cursor) => Some(cursor),
            None => return refuse("invalid cursor; use next_cursor from a fresh listing"),
        },
    };
    let (start, end) = match parse_date_range(query.start.as_deref(), query.end.as_deref()) {
        Ok(bounds) => bounds,
        Err(error) => return Ok(AppError(error).into_response()),
    };
    let limit = clamp_limit(query.limit.unwrap_or(100));
    let mut observations = state
        .repo
        .list_observed_rules(&ObservedListParams {
            pagination: ListParams {
                limit: limit + 1,
                cursor,
                start,
                end,
            },
            pop: state.settings.pop.clone(),
            playbook: query.playbook,
            event_id: query.event_id,
            result: query.result,
        })
        .await
        .map_err(internal_error)?;
    let has_more = observations.len() > limit as usize;
    observations.truncate(limit as usize);
    let next_cursor = observations
        .last()
        .filter(|_| has_more)
        .map(|row| encode_list_cursor(row.observed_at, row.observation_id, "o1."));
    Ok(Json(ObservedRulesResponse {
        count: observations.len(),
        observations,
        next_cursor,
        has_more,
        not_checked: NOT_CHECKED,
    })
    .into_response())
}
