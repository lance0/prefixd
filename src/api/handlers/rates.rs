//! What detectors reported over time, for the dashboard's charts.
use super::*;
use crate::domain::{AttackRates, RateWindow};
use tokio::time::{Duration, Instant};

/// How long one answer serves every reader of its window.
const FRESH: Duration = Duration::from_secs(5);

/// The last answer per window. Held while a new one is read, so each window has
/// at most one read at a time.
pub(crate) type RateCache = [tokio::sync::Mutex<Option<(Instant, Arc<AttackRates>)>>; 3];

#[derive(Clone, Copy, Default, Deserialize, ToSchema)]
pub(crate) enum ChartWindow {
    #[default]
    #[serde(rename = "15m")]
    Quarter,
    #[serde(rename = "30m")]
    Half,
    #[serde(rename = "60m")]
    Hour,
}

#[derive(Deserialize)]
pub(crate) struct RatesQuery {
    #[serde(default)]
    window: ChartWindow,
}

/// Report the attack rates that detectors sent, over time
#[utoipa::path(
    get,
    path = "/v1/events/rates",
    tag = "events",
    params(
        ("window" = Option<ChartWindow>, Query, description = "15m (default), 30m or 60m, each in 60 equal steps"),
    ),
    responses(
        (status = 200, description = "Reported rates, not measured traffic. Null is not zero", body = AttackRates),
        (status = 400, description = "Another window", body = ErrorResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Viewer role required"),
        (status = 503, description = "Report reads busy or timed out", body = ErrorResponse)
    )
)]
pub(crate) async fn attack_rates(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<RatesQuery>,
) -> Result<axum::response::Response, StatusCode> {
    require_auth(&principal)?;
    // Detached: a reader that disconnects must not fail the ones that wait for it.
    let answer = crate::api::detached(&state, |state| async move {
        current(&state, query.window).await
    });
    Ok(match answer.await {
        Ok(rates) => Json(&*rates).into_response(),
        Err(error) => error.into_response(),
    })
}

/// Only a request that finds no read running starts one. Those that wait share
/// its answer or its failure, so a database that does not answer gets one read
/// for all of them, and none waits longer than that read's limit.
async fn current(state: &AppState, chart: ChartWindow) -> Result<Arc<AttackRates>, AppError> {
    let cache = &state.attack_rates[chart as usize];
    let (mut last, waited) = match cache.try_lock() {
        Ok(last) => (last, false),
        Err(_) => (cache.lock().await, true),
    };
    if let Some((read_at, rates)) = &*last
        && (waited || read_at.elapsed() < FRESH)
    {
        return Ok(rates.clone());
    }
    if waited {
        return Err(AppError(PrefixdError::StorageUnavailable));
    }
    *last = None;
    let window = RateWindow::new(state.clock.now(), [900, 1800, 3600][chart as usize]);
    let rows = observe::report(state, "attack rates", |repo| async move {
        repo.reported_rates(window.first(), window.now, window.step)
            .await
    })
    .await?;
    // Many small attacks take a while to add up, which must not hold up a ban.
    let pop = state.settings.pop.clone();
    let rates = tokio::task::spawn_blocking(move || window.fold(pop, rows))
        .await
        .map_err(|_| PrefixdError::Internal("adding up attack rates failed".into()))?;
    let rates = Arc::new(rates);
    *last = Some((Instant::now(), rates.clone()));
    Ok(rates)
}

#[cfg(all(test, feature = "test-utils"))]
mod tests;
