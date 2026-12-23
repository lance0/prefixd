//! Reading what observing playbooks would have done (ADR 044).
use super::super::*;
use crate::db::ObservedListParams;
use crate::domain::{ObservedResult, ObservedRule, ObservedTotals};
use tokio::time::{Duration, Instant};

/// Each statement ends half a second earlier, so 3 seconds.
const LIST_LIMIT: Duration = Duration::from_millis(3_500);
const CURSOR_PREFIX: &str = "o1.";

const NOT_CHECKED: &[&str] = &[
    "blackhole_quotas",
    "quotas_across_observed_events",
    "scrubber_diversions",
    "group_corroboration_already_met",
    "group_evidence_of_refused_events",
    "signal_groups_over_1000_signals",
    "smaller_rule_renewals",
    "pauses_between_rules",
    "rule_end_after_unban",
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
    /// When the oldest stored row of this POP was observed, whatever the filters.
    /// Older ones were removed. Null when none is stored.
    oldest_kept: Option<Timestamp>,
    /// What no result covers. `would_apply` is not proof that a rule would
    /// install or stop an attack.
    not_checked: &'static [&'static str],
}

/// List what observing playbooks would have done, last decided first
#[utoipa::path(
    get,
    path = "/v1/playbooks/observations/rules",
    tag = "events",
    params(
        ("playbook" = Option<String>, Query, description = "Exact playbook name when it was observed, at most 128 bytes without NUL"),
        ("event_id" = Option<Uuid>, Query, description = "Exact event UUID"),
        ("result" = Option<ObservedResult>, Query, description = "would_apply, refused, awaiting_corroboration or not_evaluated"),
        ("limit" = Option<u32>, Query, description = "Max results (default 100, max 1000); 0 is refused"),
        ("cursor" = Option<String>, Query, description = "Opaque o1 continuation from next_cursor"),
        ("start" = Option<String>, Query, description = "Inclusive RFC3339 start"),
        ("end" = Option<String>, Query, description = "Exclusive RFC3339 end"),
    ),
    responses(
        (status = 200, description = "Observed rules at this POP. None of them exists", body = ObservedRulesResponse),
        (status = 400, description = "Invalid filter, window, limit or cursor", body = ErrorResponse),
        (status = 401, description = "Not authenticated"),
        (status = 503, description = "Two listings already run, or this one took too long", body = ErrorResponse)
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
    if query.limit == Some(0) {
        return refuse("invalid limit; expected 1 to 1000");
    }
    let before = match query.cursor.as_deref() {
        None => None,
        Some(value) => match value.strip_prefix(CURSOR_PREFIX).map(str::parse) {
            Some(Ok(sequence)) => Some(sequence),
            _ => return refuse("invalid cursor; use next_cursor from a fresh listing"),
        },
    };
    let (start, end) = match parse_date_range(query.start.as_deref(), query.end.as_deref()) {
        Ok(bounds) => bounds,
        Err(error) => return Ok(AppError(error).into_response()),
    };
    let limit = clamp_limit(query.limit.unwrap_or(100));
    let params = ObservedListParams {
        limit: limit + 1,
        before,
        start,
        end,
        pop: state.settings.pop.clone(),
        playbook: query.playbook,
        event_id: query.event_id,
        result: query.result,
    };
    let page = match report(&state, "observed rule report", |repo| async move {
        repo.list_observed_rules(&params).await
    })
    .await
    {
        Ok(page) => page,
        Err(error) => return Ok(error.into_response()),
    };
    let mut observations = page.rows;
    let has_more = observations.len() > limit as usize;
    observations.truncate(limit as usize);
    let next_cursor = observations
        .last()
        .filter(|_| has_more)
        .map(|row| format!("{CURSOR_PREFIX}{}", row.sequence));
    Ok(Json(ObservedRulesResponse {
        count: observations.len(),
        observations,
        next_cursor,
        has_more,
        oldest_kept: page.oldest_kept,
        not_checked: NOT_CHECKED,
    })
    .into_response())
}

// No report queues for a turn or shares a connection with real work.
pub(in crate::api::handlers) async fn report<
    T,
    F: Future<Output = crate::error::Result<T>> + Send,
>(
    state: &AppState,
    name: &'static str,
    read: impl FnOnce(Arc<dyn crate::db::RepositoryTrait>) -> F + Send,
) -> Result<T, AppError> {
    let busy = || AppError(PrefixdError::StorageUnavailable);
    let _slot = state.observer.lists.try_acquire().map_err(|_| busy())?;
    let deadline = Instant::now() + LIST_LIMIT;
    let work = async {
        let repo = state.observer.repo.clone().for_bounded_reads(deadline)?;
        read(repo).await
    };
    tokio::time::timeout_at(deadline, work)
        .await
        .map_err(|_| busy())?
        .map_err(|error| {
            log_server_error(&error, name);
            busy()
        })
}

#[derive(Deserialize)]
pub struct TotalsQuery {
    playbook: Option<String>,
    start: Option<String>,
    end: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct TotalsResponse {
    pop: String,
    start: Timestamp,
    end: Timestamp,
    #[serde(flatten)]
    totals: ObservedTotals,
    not_checked: Vec<&'static str>,
}

/// Compare proposed new rules with actual event outcomes at this POP
#[utoipa::path(
    get,
    path = "/v1/playbooks/observations",
    tag = "events",
    params(
        ("playbook" = Option<String>, Query, description = "Exact recorded name, 1 to 128 bytes without NUL"),
        ("start" = Option<String>, Query, description = "Inclusive RFC3339 start, default seven days before end"),
        ("end" = Option<String>, Query, description = "Exclusive RFC3339 end, default now"),
    ),
    responses(
        (status = 200, description = "Newest 100 policy versions, not enforcement evidence", body = TotalsResponse),
        (status = 400, description = "Invalid window or name", body = ErrorResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Viewer role required"),
        (status = 503, description = "Observation reads busy or timed out", body = ErrorResponse)
    )
)]
pub async fn observed_totals(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<TotalsQuery>,
) -> Result<axum::response::Response, StatusCode> {
    require_auth(&principal)?;
    let refuse =
        |message: &str| Ok(AppError(PrefixdError::InvalidRequest(message.into())).into_response());
    if let Some(name) = &query.playbook
        && (name.trim().is_empty() || name.len() > 128 || name.contains('\0'))
    {
        return refuse("invalid playbook filter; expected 1 to 128 bytes without NUL");
    }
    // `None` for text that is not a time, `Some(None)` without a bound.
    let parse = |value: Option<&str>| match value {
        Some(text) => crate::time::parse_rfc3339(text).map(Some),
        None => Some(None),
    };
    let (Some(start), Some(end)) = (parse(query.start.as_deref()), parse(query.end.as_deref()))
    else {
        return refuse("expected RFC3339 timestamps");
    };
    let now = state.clock.now();
    let end = end.unwrap_or(now);
    let start = start.unwrap_or_else(|| end - jiff::SignedDuration::from_hours(24 * 7));
    if start >= end {
        return refuse("start must precede end");
    }
    let pop = &state.settings.pop;
    let books = &state.playbooks;
    let totals = match report(&state, "observed rule report", |repo| async move {
        let observing = books
            .read()
            .await
            .observing()
            .map(|book| (book.name.clone(), book.policy_hash()))
            .collect();
        repo.observed_totals(pop, start, end, query.playbook.as_deref(), now, &observing)
            .await
    })
    .await
    {
        Ok(totals) => totals,
        Err(error) => return Ok(error.into_response()),
    };
    Ok(Json(TotalsResponse {
        pop: pop.clone(),
        start,
        end,
        totals,
        not_checked: [
            NOT_CHECKED,
            &["max_lifetime_across_repeats", "started_before_window"],
        ]
        .concat(),
    })
    .into_response())
}
