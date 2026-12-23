use serde_json::{Value, json};

// Keep every wire value explicit, including nulls and invalid state codes.
#[expect(
    clippy::too_many_arguments,
    reason = "one argument per watch field in CLI test tables"
)]
pub fn watch(
    source: &str,
    interval: u64,
    elapsed: Option<u64>,
    last: Option<u64>,
    liveness: &str,
    traffic: &str,
    traffic_age: Option<u64>,
    reset: Option<&str>,
) -> Value {
    json!({
        "source": source,
        "interval_seconds": interval,
        "watch_elapsed_seconds": elapsed,
        "last_heartbeat_age_seconds": last,
        "liveness": liveness,
        "traffic": traffic,
        "traffic_age_seconds": traffic_age,
        "reset_reason": reset,
    })
}
