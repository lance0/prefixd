//! `GET /v1/reports/outgoing` on both stores (ADR 050).
mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use jiff::{SignedDuration, Timestamp};
use prefixd::{AppState, api::create_test_router, bgp::MockAnnouncer, db::MockRepository};
use prefixd::{db::RepositoryTrait, domain::AttackEvent};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn app(pop: &str, repo: Arc<dyn RepositoryTrait>) -> Arc<AppState> {
    let mut settings = common::test_settings();
    settings.pop = pop.into();
    AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
}

fn mock() -> Arc<AppState> {
    app("pop-a", Arc::new(MockRepository::new()))
}

async fn call(state: &Arc<AppState>, request: Request<Body>) -> (StatusCode, Value) {
    let response = create_test_router(state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 16 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn try_report(state: &Arc<AppState>, query: &str) -> (StatusCode, Value) {
    let uri = format!("/v1/reports/outgoing{query}");
    call(state, Request::get(uri).body(Body::empty()).unwrap()).await
}

async fn report(state: &Arc<AppState>, start: &str, end: &str) -> Value {
    let (status, body) = try_report(state, &format!("?start={start}&end={end}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((&body["start"], &body["end"]), (&json!(start), &json!(end)));
    body
}

fn time(text: &str) -> Timestamp {
    text.parse().unwrap()
}

/// A stored report of an attack that `ip` sent.
fn sent(ip: &str, customer: Option<&str>, at: Timestamp) -> AttackEvent {
    let mut event = AttackEvent::from_input(
        serde_json::from_value(json!({"timestamp": at, "source": "fastnetmon",
            "victim_ip": ip, "vector": "udp_flood", "direction": "outgoing", "pps": 0, "bps": 0,
            "outgoing_pps": 1_000, "outgoing_bps": 8_000_000}))
        .unwrap(),
    );
    assert_eq!(event.sent_pps, Some(1_000));
    event.ingested_at = at;
    event.customer_id = customer.map(Into::into);
    event.ban_admission_pop = Some("pop-a".into());
    event
}

async fn store(state: &Arc<AppState>, events: impl IntoIterator<Item = AttackEvent>) {
    for event in events {
        state.repo.insert_event(&event).await.unwrap();
    }
}

const JUNE: &str = "2026-06-01T00:00:00Z";
const JULY: &str = "2026-07-01T00:00:00Z";
const OURS: Option<&str> = Some("cust_integration");

/// `[address, customer, attacks, days]` of each entry, in the order given.
fn rows(report: &Value) -> Value {
    let senders = report["senders"].as_array().unwrap().iter();
    let row = |s: &Value| {
        assert_eq!(
            s["attacks"].as_array().unwrap().len(),
            s["attack_count"],
            "{s}"
        );
        json!([
            s["address"],
            s["customer_id"],
            s["attack_count"],
            s["day_count"]
        ])
    };
    senders.map(row).collect()
}

/// An attack is a run of reports without a gap of more than an hour.
async fn an_hour_apart(state: &Arc<AppState>) {
    let start = time("2026-06-10T12:00:00Z");
    let after = |minutes: i64| start + SignedDuration::from_mins(minutes);
    // FastNetMon names an IPv6 attack that goes on about every half hour.
    store(
        state,
        (0..48).map(|n| {
            let mut event = sent("2001:db8::10", OURS, after(31 * n));
            if n % 2 == 1 {
                event.source = "second".into();
                event.ban_admission_pop = Some("pop-b".into());
                event.vector = "udp_amplification".into();
                event.sent_pps = Some(5_000);
            }
            if n == 6 {
                event.sent_bps = Some(9_000_000);
            }
            event
        }),
    )
    .await;
    for (ip, minutes) in [("203.0.113.60", 60), ("203.0.113.61", 61)] {
        store(state, [0, minutes].map(|m| sent(ip, OURS, after(m)))).await;
    }

    let report = report(state, JUNE, JULY).await;
    assert_eq!(report["complete"], true);
    assert_eq!(
        rows(&report),
        json!([
            ["203.0.113.61", "cust_integration", 2, 1],
            ["2001:db8::10", "cust_integration", 1, 1],
            ["203.0.113.60", "cust_integration", 1, 1],
        ])
    );
    // 47 gaps of 31 minutes: it ends the next day, and counts on its first.
    let attack = json!({"first_at": "2026-06-10T12:00:00Z", "last_at": "2026-06-11T12:17:00Z",
        "kinds": ["udp_amplification", "udp_flood"], "max_bps": 9_000_000, "max_pps": 5_000,
        "reports": 48, "sources": ["fastnetmon", "second"], "pops": ["pop-a", "pop-b"]});
    assert_eq!(
        report["senders"][1],
        json!({"address": "2001:db8::10", "customer_id": "cust_integration",
            "customer_name": "Integration Test Customer", "attack_count": 1, "day_count": 1,
            "max_bps": 9_000_000, "max_pps": 5_000, "first_at": "2026-06-10T12:00:00Z",
            "last_at": "2026-06-11T12:17:00Z", "attacks": [attack]})
    );
    let two = &report["senders"][0];
    assert_eq!(two["first_at"], "2026-06-10T12:00:00Z");
    assert_eq!(two["last_at"], "2026-06-10T13:01:00Z");
    assert_eq!(two["attacks"][0]["first_at"], "2026-06-10T13:01:00Z");
    assert_eq!(two["attacks"][1]["first_at"], "2026-06-10T12:00:00Z");
}

/// An address that moved, one without a customer and a network each stand alone.
async fn entries_and_order(state: &Arc<AppState>) {
    let at = |text: &str| time(&format!("2026-06-{text}:00Z"));
    let gone = Some("cust_gone");
    store(
        state,
        [
            // Reports of two customers within one hour are two attacks.
            sent("203.0.113.70", gone, at("10T10:00")),
            sent("203.0.113.70", OURS, at("10T10:30")),
            sent("203.0.113.70", gone, at("10T10:40")),
            sent("203.0.113.70", OURS, at("12T10:00")),
            sent("203.0.113.70", None, at("10T10:20")),
            // A network and an address in it.
            sent("203.0.113.0/25", OURS, at("10T10:40")),
            sent("203.0.113.71", OURS, at("10T10:40")),
            // Three attacks on one day come after two on two days.
            sent("203.0.113.72", OURS, at("20T01:00")),
            sent("203.0.113.72", OURS, at("20T03:00")),
            sent("203.0.113.72", OURS, at("20T05:00")),
        ],
    )
    .await;
    let report = report(state, JUNE, JULY).await;
    assert_eq!(
        rows(&report),
        json!([
            ["203.0.113.70", "cust_integration", 2, 2],
            ["203.0.113.72", "cust_integration", 3, 1],
            // The same days, attacks and last report: by address.
            ["203.0.113.0/25", "cust_integration", 1, 1],
            ["203.0.113.70", "cust_gone", 1, 1],
            ["203.0.113.71", "cust_integration", 1, 1],
            // An older last report.
            ["203.0.113.70", null, 1, 1],
        ])
    );
    let names: Vec<_> = (0..6)
        .map(|n| &report["senders"][n]["customer_name"])
        .collect();
    let ours = &json!("Integration Test Customer");
    assert_eq!(
        names,
        [ours, ours, ours, &Value::Null, ours, &Value::Null],
        "a customer that is gone keeps its ID"
    );
    assert_eq!(report["senders"][3]["attacks"][0]["reports"], 2);
}

/// Only reports inside the period count, so an attack across its edge shows
/// the part inside.
async fn edges_of_the_period(state: &Arc<AppState>) {
    store(
        state,
        [
            "2026-05-31T23:30:00Z",
            "2026-06-01T00:00:00Z",
            "2026-06-01T00:30:00Z",
            "2026-06-30T23:30:00Z",
            "2026-06-30T23:59:59.999999Z",
            "2026-07-01T00:00:00Z",
        ]
        .map(|at| sent("203.0.113.80", OURS, time(at))),
    )
    .await;
    let report = report(state, JUNE, JULY).await;
    assert_eq!(
        rows(&report),
        json!([["203.0.113.80", "cust_integration", 2, 2]])
    );
    let attacks = &report["senders"][0]["attacks"];
    assert_eq!(attacks[0]["last_at"], "2026-06-30T23:59:59.999999Z");
    assert_eq!(attacks[1]["first_at"], "2026-06-01T00:00:00Z");
    assert_eq!(attacks[1]["reports"], 2);
}

async fn periods(state: &Arc<AppState>) {
    let hours = |n: i64| SignedDuration::from_hours(n);
    let now = Timestamp::now();
    store(
        state,
        [
            sent("203.0.113.90", OURS, now - hours(1)),
            sent("203.0.113.91", OURS, now - hours(24 * 29)),
            sent("203.0.113.92", OURS, now - hours(24 * 31)),
        ],
    )
    .await;
    let (status, body) = try_report(state, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bound = |name: &str| time(body[name].as_str().unwrap());
    assert_eq!(bound("end").duration_since(bound("start")), hours(24 * 30));
    assert!(bound("end") >= now, "{body}");
    assert_eq!(
        rows(&body),
        json!([
            ["203.0.113.90", "cust_integration", 1, 1],
            ["203.0.113.91", "cust_integration", 1, 1],
        ])
    );
    // 90 days are allowed, a second more is not.
    report(state, "2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z").await;
    for query in [
        "?start=2026-01-01T00:00:00Z&end=2026-04-01T00:00:01Z",
        "?start=2026-01-01T00:00:00Z",
        "?start=2026-06-01T00:00:00Z&end=2026-06-01T00:00:00Z",
        "?start=2026-06-02T00:00:00Z&end=2026-06-01T00:00:00Z",
        "?start=",
        "?end=yesterday",
    ] {
        let (status, body) = try_report(state, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(body["code"], "validation_failed", "{query}");
    }
}

const ATTACKED: &str = "198.51.100.77";

/// Reports as a detector sends them, at two POPs of one database.
async fn from_ingest(state: &Arc<AppState>) -> Value {
    let peer = app("pop-b", state.repo.clone());
    let post = async |state: &Arc<AppState>, id: &str, ip: &str, direction: &str, pps: u32| {
        let body = json!({"source": "test", "event_id": id, "timestamp": "2026-12-22T00:00:00Z",
            "victim_ip": ip, "vector": "syn_flood", "direction": direction,
            "pps": pps, "bps": 240_000, "outgoing_pps": 200_000, "outgoing_bps": 160_000_000,
            "confidence": 0.95, "top_dst_ports": [443], "raw_details": {"flows": format!("{ip} > {ATTACKED}:80")}});
        let request = Request::post("/v1/events")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, answer) = call(state, request).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{id}: {answer}");
        answer["status"].as_str().unwrap().to_string()
    };
    for (id, ip) in [
        ("v4", "203.0.113.20"),
        ("v4-host", "203.0.113.20/32"),
        ("v4-mapped", "::ffff:203.0.113.20"),
        ("v6", "2001:db8::20"),
        ("v6-long", "2001:0DB8:0:0:0:0:0:20/128"),
    ] {
        assert_eq!(post(state, id, ip, "outgoing", 300).await, "outgoing_only");
    }
    // The same detector's resend is the same report.
    post(state, "v4", "203.0.113.20", "outgoing", 300).await;
    post(&peer, "peer", "203.0.113.20", "outgoing", 300).await;
    let incoming = post(state, "in", "203.0.113.21", "incoming", 300).await;
    let mixed = post(state, "mixed", "203.0.113.22", "outgoing", 200_000).await;
    assert_eq!((&*incoming, &*mixed), ("accepted", "accepted"));
    let pause = state
        .repo
        .set_automation("pop-a", true, "admin", Some("test"), None, None);
    pause.await.unwrap();
    for (id, ip, direction, pps) in [
        ("paused", "203.0.113.23", "outgoing", 300),
        ("paused-in", "203.0.113.24", "incoming", 300),
        ("paused-mixed", "203.0.113.25", "outgoing", 200_000),
    ] {
        assert_eq!(post(state, id, ip, direction, pps).await, "paused");
    }

    let end = Timestamp::now() + SignedDuration::from_hours(1);
    let start = end - SignedDuration::from_hours(24);
    let report = report(state, &start.to_string(), &end.to_string()).await;
    // All reports are of this moment, so the last one stored is the first row.
    assert_eq!(
        rows(&report),
        json!([
            ["203.0.113.23", "cust_integration", 1, 1],
            ["203.0.113.20", "cust_integration", 1, 1],
            ["2001:db8::20", null, 1, 1],
        ])
    );
    let attack = &report["senders"][1]["attacks"][0];
    assert_eq!(attack["reports"], 4);
    assert_eq!(attack["pops"], json!(["pop-a", "pop-b"]));
    assert_eq!(attack["max_pps"], 200_000);
    assert_eq!(attack["max_bps"], 160_000_000);
    // The stored text names it, the answer does not.
    let stored = state.repo.find_ban_event_by_external_id("test", "v4").await;
    let raw = stored.unwrap().unwrap().raw_details.unwrap().to_string();
    assert!(raw.contains(ATTACKED), "{raw}");
    assert!(!report.to_string().contains(ATTACKED), "{report}");
    report
}

const LAST: &str = "2026-06-20T00:00:00Z";

/// 10,000 addresses sent one attack each, a second apart, and the one with the
/// newest sent another before all of them.
async fn too_many(state: &Arc<AppState>) {
    let full = report(state, "2026-06-10T00:00:00Z", JULY).await;
    assert_eq!(full["complete"], true);
    assert_eq!(full["senders"].as_array().unwrap().len(), 10_000);
    let cut = report(state, JUNE, JULY).await;
    assert_eq!(cut["complete"], false);
    assert_eq!(cut["senders"], full["senders"], "only the newest 10,000");
    let newest = &cut["senders"][0];
    assert_eq!(
        (&newest["last_at"], &newest["attack_count"]),
        (&json!(LAST), &json!(1))
    );
    let first = report(state, JUNE, "2026-06-10T00:00:00Z").await;
    assert_eq!(first["complete"], true);
    assert_eq!(first["senders"][0]["address"], newest["address"]);
}

/// The 10,000 counted attacks of `too_many` keep their older reports, although
/// attacks over the limit lie between them.
async fn counted_attacks_stay_whole(state: &Arc<AppState>) {
    let oldest = time(LAST) - SignedDuration::from_secs(9_999);
    let before = |minutes: i64| oldest - SignedDuration::from_mins(minutes);
    let kept = "198.18.39.15";
    let mut older = sent(kept, None, before(30));
    older.vector = "syn_flood".into();
    older.source = "second".into();
    older.sent_pps = Some(5_000);
    older.sent_bps = Some(9_000_000);
    store(
        state,
        [
            sent("203.0.113.99", OURS, before(10)),
            older,
            // Over an hour older than every newest report, but not than the last
            // one that was counted.
            sent("203.0.113.99", OURS, before(70)),
            // Also within an hour of the report before, not of the newest one.
            sent(kept, None, before(85)),
            // Its counted attack was over long before.
            sent("198.18.0.0", None, before(100)),
        ],
    )
    .await;
    let report = report(state, JUNE, JULY).await;
    assert_eq!(report["complete"], false);
    let senders = report["senders"].as_array().unwrap();
    assert_eq!(senders.len(), 10_000);
    let find = |address: &str| senders.iter().find(|s| s["address"] == address);
    assert_eq!(find("203.0.113.99"), None, "only over the limit");
    assert_eq!(find("198.18.0.0").unwrap()["attacks"][0]["reports"], 1);
    assert_eq!(find("198.18.0.0").unwrap()["attack_count"], 1);
    let attack = &find(kept).unwrap()["attacks"][0];
    assert_eq!(attack["last_at"], oldest.to_string());
    assert_eq!(attack["first_at"], before(85).to_string());
    assert_eq!(attack["reports"], 3);
    assert_eq!(attack["kinds"], json!(["syn_flood", "udp_flood"]));
    assert_eq!(
        (&attack["max_bps"], &attack["max_pps"]),
        (&json!(9_000_000), &json!(5_000))
    );
    assert!(
        attack["sources"]
            .as_array()
            .unwrap()
            .contains(&json!("second"))
    );
}

#[tokio::test]
async fn outgoing_report_mock() {
    an_hour_apart(&mock()).await;
    entries_and_order(&mock()).await;
    edges_of_the_period(&mock()).await;
    periods(&mock()).await;
    from_ingest(&mock()).await;

    let state = mock();
    let second = |n: i64| time(LAST) - SignedDuration::from_secs(n);
    let address = |n: i64| format!("198.18.{}.{}", n / 256, n % 256);
    store(
        &state,
        (0..10_000).map(|n| sent(&address(n), None, second(n))),
    )
    .await;
    store(
        &state,
        [sent(&address(0), None, time("2026-06-02T00:00:00Z"))],
    )
    .await;
    too_many(&state).await;
    counted_attacks_stay_whole(&state).await;
}

#[tokio::test]
async fn outgoing_report_postgres() {
    for check in 0..4 {
        let ctx = common::TestContext::new().await;
        match check {
            0 => an_hour_apart(&ctx.state).await,
            1 => entries_and_order(&ctx.state).await,
            2 => edges_of_the_period(&ctx.state).await,
            _ => periods(&ctx.state).await,
        }
    }
}

#[tokio::test]
async fn outgoing_report_postgres_after_a_restart() {
    let ctx = common::TestContext::new().await;
    let before = from_ingest(&app("pop-a", ctx.repo.clone())).await;
    let restarted = app(
        "pop-a",
        Arc::new(prefixd::db::Repository::new(ctx.pool.clone())),
    );
    let bound = |name: &str| before[name].as_str().unwrap();
    assert_eq!(
        report(&restarted, bound("start"), bound("end")).await,
        before
    );
}

/// The longest accepted value in every indexed column of one report. Its index
/// entries still fit, so the report is stored and listed.
#[tokio::test]
async fn outgoing_report_postgres_longest_values() {
    let ctx = common::TestContext::new().await;
    let [customer, pop] = ["customer", "pop"].map(|name| common::noise(name, 255));
    let [source, id] = ["source", "id"].map(|name| common::noise(name, 1024));
    let mut settings = common::test_settings();
    settings.pop = pop.clone();
    let mut owner = common::test_inventory().customers.remove(0);
    owner.customer_id = customer.clone();
    owner.prefixes = vec!["2001:db8::/32".into()];
    let state = AppState::new(
        settings,
        prefixd::config::Inventory::new(vec![owner]),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let address = "2001:db8:1111:2222:3333:4444:5555:6660";
    let body = json!({"source": source, "event_id": id, "timestamp": "2026-12-22T00:00:00Z",
        "victim_ip": address, "vector": "udp_amplification", "direction": "outgoing",
        "outgoing_pps": i64::MAX, "outgoing_bps": i64::MAX, "pps": 0, "bps": 0});
    let request = Request::post("/v1/events")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, answer) = call(&state, request).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let stored: i32 = sqlx::query_scalar(
        "SELECT pg_column_size(source) + pg_column_size(customer_id)
                + pg_column_size(ban_admission_pop) FROM events",
    )
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    assert!(
        stored >= 1024 + 2 * 255,
        "PostgreSQL compressed it: {stored}"
    );
    let (status, report) = try_report(&state, "").await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let sender = &report["senders"][0];
    assert_eq!(rows(&report), json!([[address, customer, 1, 1]]));
    let attack = &sender["attacks"][0];
    assert_eq!(
        (&attack["sources"], &attack["pops"]),
        (&json!([source]), &json!([pop]))
    );
}

#[tokio::test]
async fn outgoing_report_postgres_limit() {
    let ctx = common::TestContext::new().await;
    let address = "('198.18.' || n / 256 || '.' || n % 256)";
    let insert = |at: &str, last: i32| {
        format!(
            "INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip,
                 vector, top_dst_ports_json, sent_bps, sent_pps)
             SELECT gen_random_uuid(), 'test', now(), {at}, {address}, 'udp_flood', '[]', 8, 1
             FROM generate_series(0, {last}) n;"
        )
    };
    let seed = insert(
        &format!("'{LAST}'::timestamptz - n * interval '1 second'"),
        9_999,
    ) + &insert("'2026-06-02T00:00:00Z'::timestamptz", 0);
    sqlx::raw_sql(sqlx::AssertSqlSafe(seed))
        .execute(&ctx.pool)
        .await
        .unwrap();
    // More than the pool holds: an answer that stops early returns its connection.
    for _ in 0..12 {
        too_many(&ctx.state).await;
    }
    counted_attacks_stay_whole(&ctx.state).await;
}

#[tokio::test]
async fn outgoing_report_answers_when_the_database_does_not() {
    let ctx = common::TestContext::new().await;
    let mut held = ctx.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *held)
        .await
        .unwrap();
    let wait = std::time::Duration::from_secs(30);
    let waiting = tokio::time::timeout(wait, try_report(&ctx.state, ""));
    let (status, body) = waiting.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "storage_unavailable");
    held.rollback().await.unwrap();
    let (status, body) = try_report(&ctx.state, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
