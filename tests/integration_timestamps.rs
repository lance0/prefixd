//! What PostgreSQL keeps of a time, and what comes back. Times come from JSON,
//! so these tests name no date library and hold for any other one.
mod common;

use prefixd::domain::{AttackEvent, AttackEventInput};
use serde_json::json;

/// Store an event reported at `time`; return its text in SQL and in JSON.
async fn stored(context: &common::TestContext, time: &str) -> (String, String) {
    let input: AttackEventInput = serde_json::from_value(json!({
        "timestamp": time, "source": "test", "victim_ip": "203.0.113.10", "vector": "udp_flood",
    }))
    .unwrap();
    let event = AttackEvent::from_input(input);
    context.repo.insert_event(&event).await.unwrap();
    let sql = sqlx::query_scalar(
        "SELECT (event_timestamp AT TIME ZONE 'UTC')::text FROM events WHERE event_id = $1",
    )
    .bind(event.event_id)
    .fetch_one(&context.pool)
    .await
    .unwrap();
    let events = context
        .repo
        .list_events_by_ip("203.0.113.10", 100)
        .await
        .unwrap();
    let read = events.iter().find(|row| row.event_id == event.event_id);
    let json = serde_json::to_value(read.unwrap()).unwrap();
    (sql, json["event_timestamp"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn postgres_cuts_bound_times_to_microseconds() {
    let context = common::TestContext::new().await;
    for (time, sql, json) in [
        (
            "2026-12-22T10:00:00.123456789Z",
            "2026-12-22 10:00:00.123456",
            "2026-12-22T10:00:00.123456Z",
        ),
        (
            "2026-12-22T10:00:00.999999999Z",
            "2026-12-22 10:00:00.999999",
            "2026-12-22T10:00:00.999999Z",
        ),
        (
            "2026-12-22T10:00:00.12Z",
            "2026-12-22 10:00:00.12",
            "2026-12-22T10:00:00.120Z",
        ),
        (
            "2026-12-22T10:00:00Z",
            "2026-12-22 10:00:00",
            "2026-12-22T10:00:00Z",
        ),
        // PostgreSQL has no leap second: it becomes the next second.
        (
            "2016-12-31T23:59:60.5Z",
            "2017-01-01 00:00:00.5",
            "2017-01-01T00:00:00.500Z",
        ),
        // Before 2000, PostgreSQL's epoch, the cut goes up.
        (
            "1999-12-31T23:59:59.999999999Z",
            "2000-01-01 00:00:00",
            "2000-01-01T00:00:00Z",
        ),
    ] {
        assert_eq!(stored(&context, time).await, (sql.into(), json.into()));
    }

    // As text or JSON, the way observed rules are written, the same time is
    // rounded instead.
    let rounded: String =
        sqlx::query_scalar("SELECT (($1::jsonb->>0)::timestamptz AT TIME ZONE 'UTC')::text")
            .bind(json!(["2026-12-22T10:00:00.123456789Z"]))
            .fetch_one(&context.pool)
            .await
            .unwrap();
    assert_eq!(rounded, "2026-12-22 10:00:00.123457");
}

/// A detector can report any year, and one unreadable row fails its whole page.
#[tokio::test]
async fn events_in_far_years_stay_readable() {
    let context = common::TestContext::new().await;
    for (time, sql) in [
        ("0000-01-01T00:00:00Z", "0001-01-01 00:00:00 BC"),
        ("9999-12-31T23:59:59Z", "9999-12-31 23:59:59"),
        ("+10000-01-01T00:00:00Z", "10000-01-01 00:00:00"),
    ] {
        assert_eq!(stored(&context, time).await, (sql.into(), time.into()));
    }
}
