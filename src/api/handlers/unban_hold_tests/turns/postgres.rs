//! A stored end is final against a ban with the same attack ID, also when the
//! ban waited for a different withdrawal and released the lifecycle lock.
//! These run against PostgreSQL with explicit lock handshakes, never sleeps.

use crate::AppState;
use crate::bgp::FaultyBlackholes;
use crate::clock::ManualClock;
use crate::config::{BgpMode, Inventory, OperationMode, Playbooks, Settings, parse_yaml};
use crate::correlation::SourceConfig;
use crate::db::postgres_server::SharedDatabase;
use crate::db::turn_tests::{lock_waiter, postgres};
use crate::db::{Repository, RepositoryTrait};
use crate::domain::{
    AttackEvent, AttackEventInput, EventOutcome, EventOutcomeRecord, MitigationStatus,
    WithdrawalRequest,
};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const LATE_SOURCE: &str = "late-firing";
const OWNER_SOURCE: &str = "pending-owner";
const LATE_VICTIM: &str = "203.0.113.10";

struct PgFixture {
    _database: SharedDatabase,
    probe: PgPool,
    state: Arc<AppState>,
    repo: Arc<Repository>,
    speaker: Arc<FaultyBlackholes>,
    app: Router,
    start: DateTime<Utc>,
}

fn playbooks(observe: bool) -> Playbooks {
    let observing = if observe {
        "  - name: observe-drop
    mode: observe
    match: {vector: udp_flood}
    correlation: {min_sources: 1, confidence_threshold: 0.5}
    steps: [{action: discard, ttl_seconds: 600}]
"
    } else {
        ""
    };
    parse_yaml(&format!(
        "playbooks:
{observing}  - name: drop
    match: {{vector: udp_flood}}
    correlation: {{min_sources: 1, confidence_threshold: 0.5}}
    steps: [{{action: discard, ttl_seconds: 600}}]
"
    ))
    .unwrap()
}

async fn pg_fixture(observe: bool) -> PgFixture {
    let (database, probe) = postgres().await;
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(
            probe
                .connect_options()
                .as_ref()
                .clone()
                .application_name("late-firing"),
        )
        .await
        .unwrap();
    let mut settings: Settings =
        parse_yaml(include_str!("../../../../../configs/prefixd.yaml")).unwrap();
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.mode = OperationMode::Enforced;
    settings.http.auth.mode = crate::config::AuthMode::None;
    settings.timers.unban_hold_seconds = 0;
    settings.correlation.enabled = true;
    settings.correlation.min_sources = 1;
    settings.correlation.confidence_threshold = 0.5;
    settings.correlation.sources.insert(
        LATE_SOURCE.into(),
        SourceConfig {
            reports_end: Some(true),
            ..Default::default()
        },
    );
    let inventory: Inventory =
        parse_yaml(include_str!("../../../../../configs/inventory.yaml")).unwrap();
    let repo = Arc::new(Repository::new(pool.clone()));
    let repo_view: Arc<dyn RepositoryTrait> = repo.clone();
    let speaker = Arc::new(FaultyBlackholes::default());
    let start = Utc::now();
    let clock = Arc::new(ManualClock::new(start));
    let state = crate::AppState::new(
        settings,
        Inventory::new(inventory.customers),
        playbooks(observe),
        repo_view,
        speaker.clone(),
        ".".into(),
    )
    .unwrap()
    .with_clock(clock)
    .unwrap();
    let app = crate::api::create_test_router(state.clone());
    PgFixture {
        _database: database,
        probe,
        state,
        repo,
        speaker,
        app,
        start,
    }
}

fn event_request_for(source: &str, action: &str, external_id: &str) -> Request<Body> {
    let payload = json!({
        "event_id": (!external_id.is_empty()).then_some(external_id),
        "timestamp": Utc::now(),
        "source": source,
        "victim_ip": LATE_VICTIM,
        "vector": "udp_flood",
        "pps": 50_000,
        "confidence": 0.9,
        "top_dst_ports": [53],
        "action": action,
    });
    Request::builder()
        .method("POST")
        .uri("/v1/events")
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap()
}

fn event_request(action: &str, external_id: &str) -> Request<Body> {
    event_request_for(LATE_SOURCE, action, external_id)
}

async fn send_app(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

async fn send_event(f: &PgFixture, action: &str, external_id: &str) -> (StatusCode, Value) {
    send_app(&f.app, event_request(action, external_id)).await
}

async fn send_owner_event(f: &PgFixture, action: &str, external_id: &str) -> (StatusCode, Value) {
    send_app(&f.app, event_request_for(OWNER_SOURCE, action, external_id)).await
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("the handshaken request completes")
}

fn replay_key(pop: &str, source: &str, external_id: &str) -> String {
    serde_json::to_string(&("prefixd:unban", pop, source, external_id)).unwrap()
}

async fn lock_replay(pool: &PgPool, key: &str) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let mut connection = pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(hashtextextended($1, 0))")
        .bind(key)
        .execute(&mut *connection)
        .await
        .unwrap();
    connection
}

async fn unlock_replay(connection: &mut sqlx::pool::PoolConnection<sqlx::Postgres>, key: &str) {
    sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(key)
        .execute(&mut **connection)
        .await
        .unwrap();
}

fn body_id(body: &Value, field: &str) -> Uuid {
    body[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} in {body}"))
        .parse()
        .unwrap()
}

/// The one answer, stored outcome and audit entry of a ban for an ended attack.
async fn late_answer(f: &PgFixture, status: StatusCode, body: &Value) -> Uuid {
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "attack_already_ended", "{body}");
    assert_eq!(body["reason"], "matching unban already received", "{body}");
    assert_eq!(body["mitigation_ids"], json!([]), "{body}");
    assert!(body["mitigation_id"].is_null(), "{body}");
    assert!(
        body.get("announcement_outcome").is_none_or(Value::is_null),
        "{body}"
    );
    let event_id = body_id(body, "event_id");
    let (outcome, reason, ids): (Option<String>, Option<String>, Vec<Uuid>) = sqlx::query_as(
        "SELECT outcome, outcome_reason, outcome_mitigation_ids FROM events WHERE event_id = $1",
    )
    .bind(event_id)
    .fetch_one(&f.probe)
    .await
    .unwrap();
    assert_eq!(outcome.as_deref(), Some("attack_already_ended"));
    assert_eq!(reason.as_deref(), Some("matching unban already received"));
    assert!(ids.is_empty(), "{ids:?}");
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log
         WHERE action = 'attack_already_ended' AND target_id = $1",
    )
    .bind(event_id.to_string())
    .fetch_one(&f.probe)
    .await
    .unwrap();
    assert_eq!(audits, 1, "audit entry for {event_id}");
    event_id
}

async fn seed_pending_owner(f: &PgFixture) -> (Uuid, WithdrawalRequest) {
    let (status, body) = send_owner_event(f, "ban", "owner").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted", "{body}");
    let owner_id = body_id(&body, "mitigation_id");
    let owner = f.repo.get_mitigation(owner_id).await.unwrap().unwrap();
    let request = WithdrawalRequest::new(
        &owner,
        false,
        "operator",
        "test",
        "pending owner withdrawal".into(),
        true,
    )
    .unwrap();
    let request = f.repo.begin_withdrawal(&request, None).await.unwrap();
    (owner_id, request)
}

/// End commits first while the ban waits for the end's replay lock. The ban is
/// stored as `attack_already_ended`, creates no rule, and a resend agrees.
#[tokio::test]
async fn a_stored_end_before_a_ban_leaves_no_rule_postgres() {
    let f = pg_fixture(false).await;
    let key = replay_key(&f.state.settings.pop, LATE_SOURCE, "edge");
    let mut blocker = lock_replay(&f.probe, &key).await;

    let app = f.app.clone();
    let unban = tokio::spawn(async move { send_app(&app, event_request("unban", "edge")).await });
    lock_waiter(&f.probe, "%pg_advisory_xact_lock(hashtextextended%").await;

    let mut ban = std::pin::pin!(send_event(&f, "ban", "edge"));
    assert!(
        futures_util::poll!(&mut ban).is_pending(),
        "the ban waits behind the unban's lifecycle lock"
    );
    unlock_replay(&mut blocker, &key).await;

    let (unban_status, unban_body) = within(unban).await.unwrap();
    assert_eq!(unban_status, StatusCode::ACCEPTED, "{unban_body}");
    assert_eq!(unban_body["status"], "no_active_mitigation", "{unban_body}");
    let (ban_status, ban_body) = within(&mut ban).await;
    let event_id = late_answer(&f, ban_status, &ban_body).await;

    let rows = f
        .repo
        .list_mitigations_by_ip(LATE_VICTIM, 100)
        .await
        .unwrap();
    assert!(rows.is_empty(), "{rows:?}");
    assert_eq!(f.speaker.all_adds(), 0);
    assert_eq!(f.speaker.all_deletes(), 0);

    let (again_status, again_body) = send_event(&f, "ban", "edge").await;
    let again_id = late_answer(&f, again_status, &again_body).await;
    assert_eq!(again_id, event_id);
    assert_eq!(again_body, ban_body);
    assert!(
        f.repo
            .list_mitigations_by_ip(LATE_VICTIM, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(f.speaker.all_adds(), 0);
}

/// Ban commits first while the end waits for its lifecycle lock. The rule is
/// created, then the stored end withdraws it through the normal path.
#[tokio::test]
async fn a_ban_before_its_end_is_created_and_withdrawn_postgres() {
    let f = pg_fixture(false).await;
    let key = replay_key(&f.state.settings.pop, LATE_SOURCE, "edge");
    let mut blocker = lock_replay(&f.probe, &key).await;

    let app = f.app.clone();
    let ban = tokio::spawn(async move { send_app(&app, event_request("ban", "edge")).await });
    lock_waiter(&f.probe, "%pg_advisory_xact_lock(hashtextextended%").await;

    let mut unban = std::pin::pin!(send_event(&f, "unban", "edge"));
    assert!(
        futures_util::poll!(&mut unban).is_pending(),
        "the unban waits behind the ban's lifecycle lock"
    );
    unlock_replay(&mut blocker, &key).await;

    let (ban_status, ban_body) = within(ban).await.unwrap();
    assert_eq!(ban_status, StatusCode::ACCEPTED, "{ban_body}");
    assert_eq!(ban_body["status"], "accepted", "{ban_body}");
    let mitigation_id = body_id(&ban_body, "mitigation_id");
    let (unban_status, unban_body) = within(&mut unban).await;
    assert_eq!(unban_status, StatusCode::ACCEPTED, "{unban_body}");
    assert_eq!(unban_body["status"], "withdrawn", "{unban_body}");
    assert_eq!(
        unban_body["mitigation_ids"],
        json!([mitigation_id.to_string()]),
        "{unban_body}"
    );

    let row = f.repo.get_mitigation(mitigation_id).await.unwrap().unwrap();
    assert_eq!(row.status, MitigationStatus::Withdrawn);
    assert_eq!(f.speaker.all_adds(), 1);
    assert_eq!(f.speaker.all_deletes(), 1);
}

/// The ban reaches its withdrawal wait, releases the lifecycle lock, and the
/// end commits before the retry. Fixing the other owner's pending withdrawal
/// lets the retry admit a rule, so only the stored end keeps it uncreated.
#[tokio::test]
async fn an_end_stored_during_a_released_ban_wait_prevents_the_rule_postgres() {
    for (case, stored, end_id, end_matches) in [
        ("same ID", false, "b1", true),
        ("unrelated", false, "other", false),
        ("stored, different ID", true, "other", true),
        ("stored, no ID", true, "", true),
    ] {
        let f = pg_fixture(false).await;
        let (owner_id, request) = seed_pending_owner(&f).await;
        if stored {
            seed_failed_ban(&f, "b1").await;
        }

        let guard = f.state.mitigation_lock.clone().lock_owned().await;
        let mut ban = std::pin::pin!(send_event(&f, "ban", "b1"));
        assert!(futures_util::poll!(&mut ban).is_pending(), "{case}");
        let mut unban = std::pin::pin!(send_event(&f, "unban", end_id));
        assert!(futures_util::poll!(&mut unban).is_pending(), "{case}");
        let repo = f.repo.clone();
        let lock = f.state.mitigation_lock.clone();
        let pending = request.clone();
        let mut finish = std::pin::pin!(async move {
            let _guard = lock.lock().await;
            repo.finish_withdrawal(&pending, None).await.unwrap();
        });
        assert!(futures_util::poll!(&mut finish).is_pending(), "{case}");
        drop(guard);

        let ((ban_status, ban_body), (unban_status, unban_body), ()) =
            within(async { tokio::join!(&mut ban, &mut unban, &mut finish) }).await;
        assert_eq!(unban_status, StatusCode::ACCEPTED, "{case}: {unban_body}");
        assert_eq!(
            unban_body["status"], "no_active_mitigation",
            "{case}: {unban_body}"
        );

        let rows = f
            .repo
            .list_mitigations_by_ip(LATE_VICTIM, 100)
            .await
            .unwrap();
        if end_matches {
            let event_id = late_answer(&f, ban_status, &ban_body).await;
            assert_eq!(ban_body["external_event_id"], "b1", "{case}");
            assert_eq!(rows.len(), 1, "{case}: {rows:?}");
            assert_eq!(rows[0].mitigation_id, owner_id, "{case}");
            assert_eq!(rows[0].status, MitigationStatus::Withdrawn, "{case}");
            assert_eq!(f.speaker.all_adds(), 1, "{case}");
            let stored = f
                .repo
                .find_ban_event_by_external_id(LATE_SOURCE, "b1")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.event_id, event_id, "{case}");
        } else {
            assert_eq!(ban_status, StatusCode::ACCEPTED, "{case}: {ban_body}");
            assert_eq!(ban_body["status"], "accepted", "{case}: {ban_body}");
            let new_id = body_id(&ban_body, "mitigation_id");
            assert_ne!(new_id, owner_id, "{case}");
            assert_eq!(rows.len(), 2, "{case}: {rows:?}");
            let active: Vec<_> = rows.iter().filter(|row| row.is_active()).collect();
            assert_eq!(active.len(), 1, "{case}: {active:?}");
            assert_eq!(active[0].mitigation_id, new_id, "{case}");
            assert_eq!(f.speaker.all_adds(), 2, "{case}");
        }
    }
}

async fn seed_failed_ban(f: &PgFixture, external_id: &str) -> Uuid {
    let input: AttackEventInput = serde_json::from_value(json!({
        "event_id": external_id,
        "timestamp": f.start,
        "source": LATE_SOURCE,
        "victim_ip": LATE_VICTIM,
        "vector": "udp_flood",
        "pps": 50_000,
        "confidence": 0.9,
        "top_dst_ports": [53],
        "action": "ban",
    }))
    .unwrap();
    let mut event = AttackEvent::from_input(input);
    event.ingested_at = f.start;
    event.ban_admission_pop = Some(f.state.settings.pop.clone());
    event.attack_mode = Some(OperationMode::Enforced);
    event.outcome = EventOutcomeRecord::new(
        EventOutcome::Failed,
        Some("503 Service Unavailable; see controller logs".into()),
        vec![],
    );
    f.repo.insert_event(&event).await.unwrap();
    event.event_id
}

/// A stored failed ban is ended before its resend. The resend finalizes it as
/// `attack_already_ended`, still creates no rule, and a second resend agrees.
/// The control has no stored end and recovers into a rule.
#[tokio::test]
async fn a_failed_stored_ban_retried_after_its_end_leaves_no_rule_postgres() {
    let f = pg_fixture(false).await;
    let failed_id = seed_failed_ban(&f, "b1").await;
    let (unban_status, unban_body) = send_event(&f, "unban", "b1").await;
    assert_eq!(unban_status, StatusCode::ACCEPTED, "{unban_body}");
    assert_eq!(unban_body["status"], "no_active_mitigation", "{unban_body}");

    let (status, body) = send_event(&f, "ban", "b1").await;
    assert_eq!(late_answer(&f, status, &body).await, failed_id);
    assert_eq!(body["external_event_id"], "b1", "{body}");
    assert!(
        f.repo
            .list_mitigations_by_ip(LATE_VICTIM, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(f.speaker.all_adds(), 0);

    let (again_status, again) = send_event(&f, "ban", "b1").await;
    assert_eq!(late_answer(&f, again_status, &again).await, failed_id);
    assert_eq!(again, body);
    assert!(
        f.repo
            .list_mitigations_by_ip(LATE_VICTIM, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(f.speaker.all_adds(), 0);

    let control_id = seed_failed_ban(&f, "control").await;
    let (control_status, control) = send_event(&f, "ban", "control").await;
    assert_eq!(control_status, StatusCode::ACCEPTED, "{control}");
    assert_eq!(control["status"], "accepted", "{control}");
    assert_eq!(body_id(&control, "event_id"), control_id);
    let rows = f
        .repo
        .list_mitigations_by_ip(LATE_VICTIM, 100)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].is_active(), "{rows:?}");
    assert_eq!(f.speaker.all_adds(), 1);
}

/// The age boundary is relative to the stored receipt, not the retry.
#[tokio::test]
async fn matching_uses_the_original_pop_and_inclusive_day_postgres() {
    for (pop, extra_us, late) in [("iad1", 0, true), ("iad1", 1, false), ("ams1", 0, false)] {
        let f = pg_fixture(false).await;
        let (status, body) = send_event(&f, "unban", "edge").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let id = seed_failed_ban(&f, "edge").await;
        sqlx::query(
            "UPDATE events SET unban_pop = $1, ingested_at =
             (SELECT ingested_at FROM events WHERE event_id = $2)
             - interval '24 hours' - $3::int * interval '1 microsecond'
             WHERE action = 'unban'",
        )
        .bind(pop)
        .bind(id)
        .bind(extra_us)
        .execute(&f.probe)
        .await
        .unwrap();
        let (status, answer) = send_event(&f, "ban", "edge").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(body_id(&answer, "event_id"), id);
        if late {
            late_answer(&f, status, &answer).await;
        } else {
            assert_eq!(answer["status"], "accepted", "{answer}");
        }
        assert_eq!(f.speaker.all_adds(), usize::from(!late));
    }
}

/// An ended attack records no observing playbook row, also with an observing
/// playbook above the enforced one. An ended-free control records one.
#[tokio::test]
async fn a_late_ban_leaves_no_observed_rule_postgres() {
    let f = pg_fixture(true).await;
    let (unban_status, unban_body) = send_event(&f, "unban", "gone").await;
    assert_eq!(unban_status, StatusCode::ACCEPTED, "{unban_body}");
    assert_eq!(unban_body["status"], "no_active_mitigation", "{unban_body}");

    let (status, body) = send_event(&f, "ban", "gone").await;
    let gone_event = late_answer(&f, status, &body).await;
    crate::api::handlers::observe::drain(&f.state).await;
    let gone_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM observed_rules WHERE event_id = $1")
            .bind(gone_event)
            .fetch_one(&f.probe)
            .await
            .unwrap();
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM observed_rules")
        .fetch_one(&f.probe)
        .await
        .unwrap();
    assert_eq!(gone_rows, 0, "ended attack observed");
    assert_eq!(total, 0);
    assert!(
        f.repo
            .list_mitigations_by_ip(LATE_VICTIM, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(f.speaker.all_adds(), 0);

    let (control_status, control) = send_event(&f, "ban", "fresh").await;
    assert_eq!(control_status, StatusCode::ACCEPTED, "{control}");
    assert_eq!(control["status"], "accepted", "{control}");
    let fresh_event = body_id(&control, "event_id");
    crate::api::handlers::observe::drain(&f.state).await;
    let observed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM observed_rules WHERE event_id = $1")
            .bind(fresh_event)
            .fetch_one(&f.probe)
            .await
            .unwrap();
    let gone_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM observed_rules WHERE event_id = $1")
            .bind(gone_event)
            .fetch_one(&f.probe)
            .await
            .unwrap();
    assert_eq!(observed, 1, "enforced-free control observed");
    assert_eq!(gone_rows, 0);
    assert_eq!(f.speaker.all_adds(), 1);
}
