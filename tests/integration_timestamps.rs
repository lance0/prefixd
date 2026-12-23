//! What PostgreSQL keeps of a time, and what comes back. Times come from JSON,
//! so these tests name no date library and hold for any other one.
mod common;

use prefixd::db::{EventListParams, ListCursor};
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
            "2026-12-22T10:00:00.12Z",
        ),
        (
            "2026-12-22T10:00:00Z",
            "2026-12-22 10:00:00",
            "2026-12-22T10:00:00Z",
        ),
        // A leap second is the second before it.
        (
            "2016-12-31T23:59:60.5Z",
            "2016-12-31 23:59:59.5",
            "2016-12-31T23:59:59.5Z",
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

/// One unreadable row fails its whole page. An earlier version stored any year a
/// detector reported, so a later time than the last one reads as the last one.
#[tokio::test]
async fn events_in_far_years_stay_readable() {
    let context = common::TestContext::new().await;
    let (sql, json) = stored(&context, "0000-01-01T00:00:00Z").await;
    assert_eq!(sql, "0001-01-01 00:00:00 BC");
    assert_eq!(json, "0000-01-01T00:00:00Z");

    let last = "9999-12-30T22:00:00.999999Z";
    let far = [
        (
            "9999-12-30 22:00:00.999998+00",
            "9999-12-30T22:00:00.999998Z",
        ),
        ("9999-12-30 22:00:00.999999+00", last),
        ("9999-12-30 22:00:01+00", last),
        ("9999-12-31 23:59:59+00", last),
        ("10000-01-01 00:00:00+00", last),
        ("infinity", last),
    ];
    let mut ids = Vec::new();
    for (index, (time, _)) in far.iter().enumerate() {
        let input: AttackEventInput = serde_json::from_value(json!({
            "timestamp": "2026-12-22T10:00:00Z", "source": "far", "victim_ip": "203.0.113.11",
            "vector": "udp_flood", "event_id": format!("far-{index}"),
        }))
        .unwrap();
        let event = AttackEvent::from_input(input);
        context.repo.insert_event(&event).await.unwrap();
        sqlx::query(
            "UPDATE events SET event_timestamp = $1::text::timestamptz WHERE event_id = $2",
        )
        .bind(time)
        .bind(event.event_id)
        .execute(&context.pool)
        .await
        .unwrap();
        ids.push(event.event_id);
    }
    let read = |event: &AttackEvent| {
        let json = serde_json::to_value(event).unwrap();
        json["event_timestamp"].as_str().unwrap().to_owned()
    };
    let expected = |id| far[ids.iter().position(|known| *known == id).unwrap()].1;

    let history = context.repo.list_events_by_ip("203.0.113.11", 100).await;
    let history = history.unwrap();
    assert_eq!(history.len(), far.len());
    for event in &history {
        assert_eq!(read(event), expected(event.event_id));
    }
    // What a repeated ban finds.
    for (index, (_, json)) in far.iter().enumerate() {
        let id = format!("far-{index}");
        let ban = context.repo.find_ban_event_by_external_id("far", &id).await;
        assert_eq!(read(&ban.unwrap().unwrap()), *json);
    }
    // Pages go by the time of receipt, so the cap neither repeats nor skips a row.
    let mut params = EventListParams {
        source: Some("far".into()),
        ..Default::default()
    };
    params.pagination.limit = 1;
    let mut paged = Vec::new();
    while let Some(event) = context
        .repo
        .list_events_filtered(&params)
        .await
        .unwrap()
        .pop()
    {
        assert_eq!(read(&event), expected(event.event_id));
        params.pagination.cursor = Some(ListCursor {
            timestamp: event.ingested_at,
            id: event.event_id,
        });
        paged.push(event.event_id);
    }
    ids.reverse();
    assert_eq!(paged, ids);
}
