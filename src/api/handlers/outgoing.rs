//! Which of the operator's own addresses sent attacks (ADR 050).
use super::*;
use crate::domain::AttackSenders;
use jiff::SignedDuration;

const DEFAULT_PERIOD: SignedDuration = SignedDuration::from_hours(24 * 30);
/// As long as the documented cleanup keeps these reports.
const MAX_PERIOD: SignedDuration = SignedDuration::from_hours(24 * 90);

#[derive(Deserialize)]
pub struct OutgoingReportQuery {
    start: Option<String>,
    end: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct OutgoingReportResponse {
    /// The period that was read: `start` inclusive, `end` exclusive.
    start: Timestamp,
    end: Timestamp,
    #[serde(flatten)]
    report: AttackSenders,
}

/// List the addresses in the operator's own network that sent attacks
#[utoipa::path(
    get,
    path = "/v1/reports/outgoing",
    tag = "reports",
    params(
        ("start" = Option<String>, Query, description = "Inclusive RFC3339 start, default 30 days before end"),
        ("end" = Option<String>, Query, description = "Exclusive RFC3339 end, default now; at most 90 days after start"),
    ),
    responses(
        (status = 200, description = "Addresses that sent attacks, at every POP in this database. None of them got a rule for it", body = OutgoingReportResponse),
        (status = 400, description = "Invalid period", body = ErrorResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Viewer role required"),
        (status = 503, description = "Two reports already run, or this one took too long", body = ErrorResponse)
    )
)]
pub async fn outgoing_report(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<OutgoingReportQuery>,
) -> Result<axum::response::Response, StatusCode> {
    require_auth(&principal)?;
    let refuse =
        |message: &str| Ok(AppError(PrefixdError::InvalidRequest(message.into())).into_response());
    let (start, end) = match parse_date_range(query.start.as_deref(), query.end.as_deref()) {
        Ok(bounds) => bounds,
        Err(error) => return Ok(AppError(error).into_response()),
    };
    let end = end.unwrap_or_else(|| state.clock.now());
    let start = start.unwrap_or_else(|| end - DEFAULT_PERIOD);
    if start >= end {
        return refuse("start must precede end");
    }
    if end.duration_since(start) > MAX_PERIOD {
        return refuse("the period must not be longer than 90 days");
    }
    let mut report = match observe::report(&state, "outgoing report", |repo| async move {
        repo.attack_senders(start, end).await
    })
    .await
    {
        Ok(report) => report,
        Err(error) => return Ok(error.into_response()),
    };
    let inventory = state.inventory.read().await;
    let names: std::collections::HashMap<_, _> = (inventory.customers.iter())
        .map(|customer| (&customer.customer_id, &customer.name))
        .collect();
    for sender in &mut report.senders {
        let name = sender.customer_id.as_ref().and_then(|id| names.get(id));
        sender.customer_name = name.map(|name| name.to_string());
    }
    Ok(Json(OutgoingReportResponse { start, end, report }).into_response())
}
