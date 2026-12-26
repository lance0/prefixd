//! Detector bans against PostgreSQL: one lifecycle budget for the lookup, reads,
//! event, correlation and rules of a ban, its reserve, and the COMMIT boundary.
use super::manual_budget_tests::{ADMISSION_LOCK, post, public_database_error};
use super::*;
use crate::bgp::FaultyBlackholes;
use crate::config::{AuthMode, BgpMode, Inventory, OperationMode, Playbooks, Settings};
use crate::correlation::{
    CorrelationEngine, CorroboratingSignal, EventDimensions, MatchDimension, SourceConfig,
    SourceMode,
};
use crate::db::turn_tests::{
    TestPostgres, configure_synchronous_standby, lock_waiter, postgres_own, wait_backend_gone,
    wait_sync_rep,
};
use crate::observability::metrics::METRICS_TEST_LOCK;
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

const BAN_APP: &str = "prefixd-ban-budget-test";
/// What a ban may spend before its one-second reserve.
const SPENDABLE: Duration = Duration::from_millis(4_001);
const MISSING_STANDBY: &str = "prefixd_missing_standby";
const RESEND_NOTICE: &str = "1 rule(s) not confirmed as created or extended; the missing rules are not created by a resend of the same event; create them by hand or send a new event ID";

fn ban_settings() -> Settings {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    settings.pop = POP.into();
    settings.http.auth.mode = AuthMode::None;
    settings.mode = OperationMode::Enforced;
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.safelist.prefixes.clear();
    settings.guardrails.dst_prefix_minlen = 24;
    settings.timers.min_ttl_seconds = 1;
    settings.guardrails.max_ports = 1;
    settings.guardrails.allow_detector_prefix = true;
    settings.guardrails.detector_prefix_sources = vec!["detector-a".into()];
    settings.quotas.max_active_per_customer = 20;
    settings.quotas.max_active_per_pop = 50;
    settings.quotas.max_active_global = 100;
    settings.quotas.max_new_per_minute = 100;
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    settings.blackhole.next_hop_ipv6 = Some("2001:db8:ffff::66".parse().unwrap());
    settings.blackhole.communities = vec!["64512:1".into()];
    settings.blackhole.detector_sources = vec!["bh-detector".into()];
    settings
}

fn ban_inventory() -> Inventory {
    serde_json::from_value(json!({
        "customers": [{
            "customer_id": "owner",
            "name": "Owner",
            "prefixes": ["203.0.113.0/24", "2001:db8::/32"],
            "services": []
        }]
    }))
    .unwrap()
}

fn default_playbooks() -> Playbooks {
    Playbooks::from_yaml(
        "playbooks:\n\
         \x20 - name: discard_udp\n\
         \x20   match:\n\
         \x20     vector: udp_flood\n\
         \x20   steps:\n\
         \x20     - action: discard\n\
         \x20       ttl_seconds: 300\n\
         \x20 - name: udp_amp\n\
         \x20   match:\n\
         \x20     vector: udp_amplification\n\
         \x20   steps:\n\
         \x20     - ttl_seconds: 300\n\
         \x20       rules:\n\
         \x20         - match:\n\
         \x20             src_ports: from_event\n\
         \x20           action: discard\n\
         \x20 - name: syn_blackhole\n\
         \x20   match:\n\
         \x20     vector: syn_flood\n\
         \x20   steps:\n\
         \x20     - action: blackhole\n\
         \x20       ttl_seconds: 300\n",
    )
    .unwrap()
}

fn ban_state(
    pool: &PgPool,
    speaker: Arc<FaultyBlackholes>,
    settings: Settings,
    playbooks: Playbooks,
) -> Arc<AppState> {
    AppState::new(
        settings,
        ban_inventory(),
        playbooks,
        Arc::new(Repository::new(pool.clone())),
        speaker,
        ".".into(),
    )
    .unwrap()
}

fn udp_event(event_id: &str, host: &str) -> Value {
    json!({
        "event_id": event_id,
        "timestamp": jiff::Timestamp::now(),
        "source": "detector-a",
        "victim_ip": host,
        "vector": "udp_flood",
        "pps": 50000,
        "top_dst_ports": [53],
        "confidence": 0.9
    })
}

fn alertmanager_firing(fingerprint: &str, host: &str) -> Value {
    json!({
        "version": "4",
        "groupKey": format!("group-{fingerprint}"),
        "status": "firing",
        "receiver": "prefixd",
        "alerts": [{
            "status": "firing",
            "labels": {
                "alertname": "UdpFlood",
                "victim_ip": host,
                "vector": "udp_amplification",
                "severity": "critical"
            },
            "annotations": { "top_src_ports": "123" },
            "startsAt": jiff::Timestamp::now(),
            "fingerprint": fingerprint
        }]
    })
}

fn amplification_event(event_id: &str, host: &str, src_ports: &[u16]) -> Value {
    json!({
        "event_id": event_id,
        "timestamp": jiff::Timestamp::now(),
        "source": "detector-a",
        "victim_ip": host,
        "vector": "udp_amplification",
        "pps": 80000,
        "top_src_ports": src_ports,
        "confidence": 0.95
    })
}

fn correlated_settings() -> Settings {
    let mut settings = ban_settings();
    settings.correlation.enabled = true;
    settings.correlation.min_sources = 2;
    settings.correlation.confidence_threshold = 0.7;
    for (source, kind, mode, match_dimensions) in [
        ("detector-a", "detector", SourceMode::Primary, vec![]),
        (
            "telemetry-b",
            "telemetry",
            SourceMode::Corroborating,
            vec![MatchDimension::CustomerId],
        ),
    ] {
        settings.correlation.sources.insert(
            source.into(),
            SourceConfig {
                weight: 1.0,
                r#type: kind.into(),
                mode,
                match_dimensions,
                ..Default::default()
            },
        );
    }
    settings
}

struct Ban {
    _container: TestPostgres,
    pool: PgPool,
    single: PgPool,
    speaker: Arc<FaultyBlackholes>,
    state: Arc<AppState>,
    app: axum::Router,
}

async fn fixture_with(settings: Settings, own: bool) -> Ban {
    let (container, pool) = if own {
        let (container, pool) = postgres_own().await;
        (TestPostgres::Own(Box::new(container)), pool)
    } else {
        let (database, pool) = postgres().await;
        (TestPostgres::Shared(database), pool)
    };
    let single = lifecycle_pool(&pool, BAN_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = ban_state(&single, speaker.clone(), settings, default_playbooks());
    let app = crate::api::create_test_router(state.clone());
    Ban {
        _container: container,
        pool,
        single,
        speaker,
        state,
        app,
    }
}

async fn fixture(settings: Settings) -> Ban {
    fixture_with(settings, false).await
}

/// A fixture that changes synchronous_standby_names for the whole server.
async fn fixture_own(settings: Settings) -> Ban {
    fixture_with(settings, true).await
}

type Held = sqlx::Transaction<'static, sqlx::Postgres>;

/// Another session that holds what `sql` locks until it rolls back.
async fn hold(pool: &PgPool, sql: &'static str) -> (Held, i32) {
    let mut held = pool.begin().await.unwrap();
    let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *held)
        .await
        .unwrap();
    sqlx::raw_sql(sql).execute(&mut *held).await.unwrap();
    (held, pid)
}

/// Polls until a statement like `pattern` waits for `blocker`.
async fn until_blocked<F>(ban: &Ban, call: &mut Pin<&mut F>, blocker: i32, pattern: &str)
where
    F: Future,
    F::Output: std::fmt::Debug,
{
    tokio::select! {
        result = call.as_mut() => panic!("nothing waited for {pattern}: {result:?}"),
        _ = wait_on_lock(&ban.pool, blocker, BAN_APP, pattern) => {}
    }
}

/// Moves the clock and polls once.
async fn advance<F: Future>(call: &mut Pin<&mut F>, time: Duration) -> Poll<F::Output> {
    tokio::time::pause();
    tokio::time::advance(time).await;
    let polled = futures_util::poll!(call.as_mut());
    tokio::time::resume();
    polled
}

/// The blocked statement gives up as soon as `time` has passed. Only then is
/// the lock released, so the rest of the turn can use the reserve.
async fn expire<F: Future>(
    call: &mut Pin<&mut F>,
    time: Duration,
    (operation, phase): (&str, &str),
    logs: &crate::test_support::CapturedLogs,
    held: Held,
) -> F::Output {
    with_frozen_client(expire_frozen(call, time, (operation, phase), logs, held)).await
}

async fn expire_frozen<F: Future>(
    call: &mut Pin<&mut F>,
    time: Duration,
    (operation, phase): (&str, &str),
    logs: &crate::test_support::CapturedLogs,
    held: Held,
) -> F::Output {
    tokio::time::advance(time).await;
    let polled = futures_util::poll!(call.as_mut());
    assert_timeout(logs, operation, phase, "client_deadline");
    held.rollback().await.unwrap();
    match polled {
        Poll::Ready(output) => output,
        Poll::Pending => call.await,
    }
}

async fn partial_admission<F: Future>(
    ban: &Ban,
    request: F,
    logs: &crate::test_support::CapturedLogs,
    held: Held,
    pid: i32,
) -> F::Output
where
    F::Output: std::fmt::Debug,
{
    // Earlier successful rules must not spend the final outcome's reserve.
    with_frozen_client(async {
        let mut call = std::pin::pin!(request);
        until_blocked(ban, &mut call, pid, "%INSERT INTO mitigations%").await;
        expire_frozen(
            &mut call,
            SPENDABLE,
            ("admit_mitigation", "prepare"),
            logs,
            held,
        )
        .await
    })
    .await
}

async fn finish<F: Future>(call: &mut Pin<&mut F>) -> F::Output {
    tokio::time::timeout(EVENT_WAIT, call.as_mut())
        .await
        .expect("the ban finishes once nothing holds it")
}

async fn settled(ban: &Ban) {
    assert!(ban.state.mitigation_lock.try_lock().is_ok());
    wait_app_idle(&ban.pool, BAN_APP).await;
    original_pool_settings(&ban.single).await;
}

async fn memberships(ban: &Ban, signal_id: Uuid) -> (i64, Vec<Uuid>) {
    sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM signal_group_events WHERE corroborator_signal_id = $1),
                attached_group_ids
         FROM corroborating_signals WHERE signal_id = $1",
    )
    .bind(signal_id)
    .fetch_one(&ban.pool)
    .await
    .unwrap()
}

async fn event_row(
    pool: &PgPool,
    external_id: &str,
) -> Option<(Uuid, Option<String>, Option<String>, Vec<Uuid>)> {
    sqlx::query_as(
        "SELECT event_id, outcome, outcome_reason, outcome_mitigation_ids
         FROM events WHERE external_event_id = $1 ORDER BY ingested_at DESC LIMIT 1",
    )
    .bind(external_id)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn row_counts(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM events),
                (SELECT COUNT(*) FROM mitigations),
                (SELECT COUNT(*) FROM audit_log)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn ban_lookup_and_event_insert_share_one_budget_and_store_nothing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;

    let body = udp_event("ban-lookup", "203.0.113.10");
    let (held, pid) = hold(&ban.pool, "LOCK TABLE events IN ACCESS EXCLUSIVE MODE").await;
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
    until_blocked(&ban, &mut call, pid, "%FROM events%FOR UPDATE%").await;
    let lookup = ("find_ban_event_by_external_id", "prepare");
    let (status, answer) = expire(&mut call, SPENDABLE, lookup, &logs, held).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(answer["error"], public_database_error(), "{answer}");
    settled(&ban).await;
    assert_eq!(row_counts(&ban.pool).await, (0, 0, 0));
    assert_eq!(ban.speaker.all_adds(), 0);
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(ban.speaker.all_adds(), 1);

    // The lookup spends 2.5 s, so the insert has only 1.5 s left.
    sqlx::raw_sql(
        "CREATE FUNCTION hold_insert() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(743, 1); RETURN NEW; END $$;
         CREATE TRIGGER hold_insert BEFORE INSERT ON events
           FOR EACH ROW EXECUTE FUNCTION hold_insert();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (insert_held, insert_pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 1)").await;
    let (lookup_held, lookup_pid) =
        hold(&ban.pool, "LOCK TABLE events IN ACCESS EXCLUSIVE MODE").await;
    let body = alertmanager_firing("ban-insert", "203.0.113.11");
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&ban.app, "/v1/signals/alertmanager", body.clone()));
    until_blocked(&ban, &mut call, lookup_pid, "%FROM events%FOR UPDATE%").await;
    let polled = advance(&mut call, Duration::from_millis(2_500)).await;
    assert!(polled.is_pending(), "{polled:?}");
    lookup_held.rollback().await.unwrap();
    until_blocked(&ban, &mut call, insert_pid, "%INSERT INTO events%").await;
    let rest = SPENDABLE - Duration::from_millis(2_500);
    let insert = ("insert_event", "prepare");
    let (status, answer) = expire(&mut call, rest, insert, &logs, insert_held).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(answer["results"][0]["error"], public_database_error());
    settled(&ban).await;
    assert_eq!(row_counts(&ban.pool).await, (1, 1, 1), "only the first ban");
    let (status, answer) = post(&ban.app, "/v1/signals/alertmanager", body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(
        answer["results"][0]["mitigation_id"].is_string(),
        "{answer}"
    );
    assert_eq!(ban.speaker.all_adds(), 2);
}

#[tokio::test]
async fn ban_that_loses_the_fence_at_its_event_insert_stores_nothing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_insert() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(743, 2); RETURN NEW; END $$;
         CREATE TRIGGER hold_insert BEFORE INSERT ON events
           FOR EACH ROW EXECUTE FUNCTION hold_insert();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    for regained in [false, true] {
        let (held, pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 2)").await;
        let body = udp_event("ban-fence", "203.0.113.12");
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body));
        until_blocked(&ban, &mut call, pid, "%INSERT INTO events%").await;
        ban.state.fence.set(false);
        ban.state.fence.set(regained);
        held.rollback().await.unwrap();
        let (status, answer) = finish(&mut call).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "regained {regained}: {answer}"
        );
        settled(&ban).await;
        assert_eq!(
            row_counts(&ban.pool).await,
            (0, 0, 0),
            "regained {regained}: a lost fence stores nothing"
        );
        assert_eq!(ban.speaker.all_adds(), 0, "regained {regained}");
        ban.state.fence.set(true);
    }
}

/// A read that times out is not "no owner" and not "not safelisted".
#[tokio::test]
async fn ban_whose_ownership_or_safelist_read_times_out_admits_nothing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    for (case, lock, operation, pattern, stored) in [
        (
            "withdrawal",
            "LOCK TABLE withdrawal_requests IN ACCESS EXCLUSIVE MODE",
            "pending_withdrawals",
            "%FROM withdrawal_requests%",
            false,
        ),
        (
            "owner",
            "LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE",
            "active_mitigation_inventory",
            "%FROM mitigations%",
            false,
        ),
        (
            "safelist",
            "LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE",
            "is_safelisted",
            "%FROM safelist%",
            true,
        ),
    ] {
        let before = row_counts(&ban.pool).await;
        let adds = ban.speaker.all_adds();
        let body = udp_event(case, &format!("203.0.113.{}", 20 + adds));
        let (held, pid) = hold(&ban.pool, lock).await;
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
        until_blocked(&ban, &mut call, pid, pattern).await;
        let (status, answer) = expire(&mut call, SPENDABLE, (operation, "read"), &logs, held).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{case}: {answer}");
        settled(&ban).await;
        let after = row_counts(&ban.pool).await;
        assert_eq!(after.0, before.0 + i64::from(stored), "{case}");
        assert_eq!((after.1, after.2), (before.1, before.2), "{case}");
        assert_eq!(ban.speaker.all_adds(), adds, "{case}");
        if stored {
            let (_, outcome, _, ids) = event_row(&ban.pool, case).await.unwrap();
            assert_eq!(outcome.as_deref(), Some("failed"), "the reserve is kept");
            assert!(ids.is_empty());
        }
        let (status, answer) = post(&ban.app, "/v1/events", body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{case}: {answer}");
        assert_eq!(ban.speaker.all_adds(), adds + 1, "{case}");
    }
}

/// Every repository call a ban makes besides the ones above.
#[tokio::test]
async fn ban_quota_and_correlation_calls_charge_the_lifecycle_budget() {
    let ban = fixture(ban_settings()).await;
    let group = CorrelationEngine::create_group("203.0.113.1", "udp_flood", 300);
    let mut dims = EventDimensions::default();
    dims.add_customer("owner");
    for (operation, phase, lock) in [
        (
            "count_active_detector_prefix_by_customer",
            "read",
            "LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE",
        ),
        (
            "update_signal_group",
            "prepare",
            "LOCK TABLE signal_groups IN ACCESS EXCLUSIVE MODE",
        ),
        (
            "get_signal_group",
            "read",
            "LOCK TABLE signal_groups IN ACCESS EXCLUSIVE MODE",
        ),
        (
            "add_event_to_group",
            "prepare",
            "LOCK TABLE signal_group_events IN ACCESS EXCLUSIVE MODE",
        ),
        (
            "list_signal_group_events",
            "read",
            "LOCK TABLE signal_group_events IN ACCESS EXCLUSIVE MODE",
        ),
        (
            "find_matching_corroborators",
            "read",
            "LOCK TABLE corroborating_signals IN ACCESS EXCLUSIVE MODE",
        ),
    ] {
        let repo = scoped(&ban.single, DbBudget::new(None, Duration::from_secs(1)));
        let (held, pid) = hold(&ban.pool, lock).await;
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(async {
            match operation {
                "count_active_detector_prefix_by_customer" => repo
                    .count_active_detector_prefix_by_customer("owner")
                    .await
                    .map(drop),
                "update_signal_group" => {
                    repo.update_signal_group(&group, crate::db::GroupRefresh::Members(0), None)
                        .await
                }
                "get_signal_group" => repo.get_signal_group(group.group_id).await.map(drop),
                "add_event_to_group" => repo
                    .add_event_to_group(group.group_id, Uuid::new_v4(), 1.0, None)
                    .await
                    .map(drop),
                "list_signal_group_events" => repo
                    .list_signal_group_events(group.group_id)
                    .await
                    .map(drop),
                _ => repo
                    .find_matching_corroborators("udp_flood", &dims, jiff::Timestamp::now())
                    .await
                    .map(drop),
            }
        });
        until_blocked(&ban, &mut call, pid, "%").await;
        let result = expire(&mut call, SPENDABLE, (operation, phase), &logs, held).await;
        assert!(
            matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)),
            "{operation}: {result:?}"
        );
        settled(&ban).await;
    }
}

#[tokio::test]
async fn ban_correlation_timeouts_keep_corroboration_and_attach_atomically() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;

    // A group that cannot be stored fails the ban. It does not skip corroboration.
    let body = udp_event("corr-group", "203.0.113.20");
    let (held, pid) = hold(
        &ban.pool,
        "LOCK TABLE signal_groups IN ACCESS EXCLUSIVE MODE",
    )
    .await;
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
    until_blocked(&ban, &mut call, pid, "%signal_groups%").await;
    let insert = ("insert_signal_group", "prepare");
    let (status, answer) = expire(&mut call, SPENDABLE, insert, &logs, held).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    settled(&ban).await;
    let (_, outcome, _, ids) = event_row(&ban.pool, "corr-group").await.unwrap();
    assert_eq!((outcome.as_deref(), ids.len()), (Some("failed"), 0));
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let (_, outcome, reason, ids) = event_row(&ban.pool, "corr-group").await.unwrap();
    assert_eq!(answer["status"], "awaiting_corroboration");
    assert_eq!(
        answer["reason"],
        "No mitigation: 1 distinct source; minimum 2."
    );
    assert_eq!(outcome.as_deref(), answer["status"].as_str());
    assert_eq!(reason.as_deref(), answer["reason"].as_str());
    assert!(ids.is_empty());
    assert_eq!(ban.speaker.all_adds(), 0);

    // The back-reference times out after the membership insert: both roll back.
    let signal = CorroboratingSignal {
        signal_id: Uuid::new_v4(),
        source: "telemetry-b".into(),
        vector: Some("udp_flood".into()),
        customer_id: Some("owner".into()),
        pop: None,
        service_id: None,
        interface: None,
        confidence: Some(0.9),
        weight: 1.0,
        ingested_at: jiff::Timestamp::now(),
        expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_secs(300),
        raw_details: None,
        attached_group_ids: vec![],
    };
    Repository::new(ban.pool.clone())
        .insert_corroborating_signal(&signal)
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION hold_attach() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(743, 3); RETURN NEW; END $$;
         CREATE TRIGGER hold_attach BEFORE UPDATE ON corroborating_signals
           FOR EACH ROW EXECUTE FUNCTION hold_attach();
         CREATE FUNCTION hold_resolve() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF NEW.status = 'resolved' THEN
             PERFORM pg_advisory_xact_lock(743, 4); END IF; RETURN NEW; END $$;
         CREATE TRIGGER hold_resolve BEFORE UPDATE ON signal_groups
           FOR EACH ROW EXECUTE FUNCTION hold_resolve();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let body = udp_event("corr-attach", "203.0.113.21");
    let (held, pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 3)").await;
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
    until_blocked(&ban, &mut call, pid, "%UPDATE corroborating_signals%").await;
    let attach = ("attach_corroborators_to_group", "prepare");
    let (status, answer) = expire(&mut call, SPENDABLE, attach, &logs, held).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    settled(&ban).await;
    assert_eq!(memberships(&ban, signal.signal_id).await, (0, vec![]));
    let (_, outcome, _, _) = event_row(&ban.pool, "corr-attach").await.unwrap();
    assert_eq!(outcome.as_deref(), Some("failed"));
    assert_eq!(ban.speaker.all_adds(), 0);

    // The resend attaches and mitigates. Resolving the group afterward is best
    // effort: its timeout changes neither the answer nor the stored outcome.
    let (held, pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 4)").await;
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body));
    until_blocked(
        &ban,
        &mut call,
        pid,
        "%UPDATE signal_groups SET status = 'resolved'%",
    )
    .await;
    let polled = advance(&mut call, SPENDABLE).await;
    assert_timeout_and_warning(
        &logs,
        "update_signal_group",
        "prepare",
        "client_deadline",
        "failed to mark signal group resolved",
    );
    assert!(polled.is_pending(), "the outcome is still to be written");
    held.rollback().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert!(answer.get("warning").is_none(), "{answer}");
    settled(&ban).await;
    let (count, groups) = memberships(&ban, signal.signal_id).await;
    assert_eq!((count, groups.len()), (1, 1));
    let (_, outcome, _, ids) = event_row(&ban.pool, "corr-attach").await.unwrap();
    assert_eq!((outcome.as_deref(), ids.len()), (Some("mitigated"), 1));
    assert_eq!(ban.speaker.all_adds(), 1);

    // A membership without its back-reference, as two separate writes could
    // leave it, is repaired by the next attachment.
    sqlx::query("UPDATE corroborating_signals SET attached_group_ids = '{}'")
        .execute(&ban.pool)
        .await
        .unwrap();
    let attached = Repository::new(ban.pool.clone())
        .attach_corroborators_to_group(groups[0], std::slice::from_ref(&signal), None)
        .await
        .unwrap();
    assert!(attached.is_empty(), "the membership is not new");
    assert_eq!(memberships(&ban, signal.signal_id).await, (1, groups));
}

/// Caches `count` signals that match every `udp_flood` ban of this fixture.
async fn cache_signals(ban: &Ban, count: i32) {
    sqlx::query(
        "INSERT INTO corroborating_signals
           (signal_id, source, vector, customer_id, confidence, weight, expires_at)
         SELECT ('00000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid,
                'telemetry-b', 'udp_flood', 'owner', 0.9, 1.0, now() + interval '1 hour'
         FROM generate_series(1, $1) n",
    )
    .bind(count)
    .execute(&ban.pool)
    .await
    .unwrap();
}

fn lose_and_regain_fence(ban: &Ban) {
    ban.state.fence.set(false);
    ban.state.fence.set(true);
}

/// A lock on every group row that updates wait for and foreign keys do not.
const GROUP_ROWS: &str = "SELECT group_id FROM signal_groups FOR NO KEY UPDATE";
const GROUP_REFRESH_LOCK: &str = "%FROM signal_groups WHERE group_id%FOR NO KEY UPDATE%";

/// Each correlation write checks the turn's fence right before its COMMIT, also
/// when it waited for a row lock while the fence was lost and taken again.
#[tokio::test]
async fn ban_that_loses_the_fence_in_correlation_stores_no_correlation_state() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_step() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(743, TG_ARGV[0]::int); RETURN NEW; END $$;
         CREATE TRIGGER hold_group BEFORE INSERT ON signal_groups
           FOR EACH ROW EXECUTE FUNCTION hold_step('11');
         CREATE TRIGGER hold_member BEFORE INSERT ON signal_group_events
           FOR EACH ROW EXECUTE FUNCTION hold_step('12');",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let body = udp_event("corr-fence", "203.0.113.22");
    // Groups, memberships and the sources counted on the group.
    const MEMBER: &str = "SELECT pg_advisory_xact_lock(743, 12)";
    const MEMBER_INSERT: &str = "%INSERT INTO signal_group_events%";
    for (lock, pattern, row_lock, stored) in [
        (
            "SELECT pg_advisory_xact_lock(743, 11)",
            "%INSERT INTO signal_groups%",
            false,
            (0, 0, 0),
        ),
        (MEMBER, MEMBER_INSERT, false, (1, 0, 0)),
        // The membership is stored, then the group's row lock holds the update.
        (MEMBER, MEMBER_INSERT, true, (1, 1, 0)),
    ] {
        let (mut held, pid) = hold(&ban.pool, lock).await;
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
        until_blocked(&ban, &mut call, pid, pattern).await;
        if row_lock {
            let (row, pid) = hold(&ban.pool, GROUP_ROWS).await;
            std::mem::replace(&mut held, row).rollback().await.unwrap();
            until_blocked(&ban, &mut call, pid, GROUP_REFRESH_LOCK).await;
        }
        lose_and_regain_fence(&ban);
        held.rollback().await.unwrap();
        let (status, answer) = finish(&mut call).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
        settled(&ban).await;
        let rows: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM signal_groups),
                    (SELECT COUNT(*) FROM signal_group_events),
                    (SELECT COALESCE(SUM(source_count), 0) FROM signal_groups)",
        )
        .fetch_one(&ban.pool)
        .await
        .unwrap();
        assert_eq!(rows, stored, "{pattern} row lock {row_lock}");
    }

    // A former controller does not resolve the group for its successor. The
    // rule it admitted before the loss stays.
    cache_signals(&ban, 1).await;
    let (admission, pid) = hold(&ban.pool, ADMISSION_LOCK).await;
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body));
    until_blocked(&ban, &mut call, pid, "%1886545528%").await;
    let (row, pid) = hold(&ban.pool, GROUP_ROWS).await;
    admission.rollback().await.unwrap();
    until_blocked(
        &ban,
        &mut call,
        pid,
        "%UPDATE signal_groups SET status = 'resolved'%",
    )
    .await;
    lose_and_regain_fence(&ban);
    row.rollback().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(ban.speaker.all_adds(), 1);
    settled(&ban).await;
    let group: String = sqlx::query_scalar("SELECT status FROM signal_groups")
        .fetch_one(&ban.pool)
        .await
        .unwrap();
    assert_eq!(group, "open", "only the current controller resolves it");
}

/// Rows written by one transaction carry one `xmin`, and one transaction has
/// one COMMIT to wait for under the lifecycle lock.
#[tokio::test]
async fn ban_attaches_its_cached_signals_with_one_commit() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    cache_signals(&ban, 3).await;
    let body = udp_event("corr-commit", "203.0.113.24");
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert!(answer["mitigation_id"].is_string(), "{answer}");
    let (rows, transactions): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(DISTINCT xid) FROM (
           SELECT xmin::text AS xid FROM signal_group_events WHERE is_corroborating
           UNION ALL
           SELECT xmin::text FROM corroborating_signals
           WHERE cardinality(attached_group_ids) = 1) written",
    )
    .fetch_one(&ban.pool)
    .await
    .unwrap();
    assert_eq!((rows, transactions), (6, 1));
}

/// All matching corroborators are attached in one transaction, and 10,000 of
/// them fit in a ban's budget with real time.
#[tokio::test]
async fn ban_attaches_ten_thousand_corroborators_at_once_or_not_at_all() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    cache_signals(&ban, 10_000).await;
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_last() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(743, 10); RETURN NEW; END $$;
         CREATE TRIGGER refuse_last BEFORE UPDATE ON corroborating_signals FOR EACH ROW
           WHEN (NEW.signal_id = '00000000-0000-4000-8000-000000010000')
           EXECUTE FUNCTION refuse_last();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let attached = async || -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM signal_group_events WHERE is_corroborating),
                    (SELECT COUNT(*) FROM corroborating_signals
                     WHERE cardinality(attached_group_ids) = 1)",
        )
        .fetch_one(&ban.pool)
        .await
        .unwrap()
    };
    let body = udp_event("corr-many", "203.0.113.23");
    let (held, pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 10)").await;
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
    until_blocked(&ban, &mut call, pid, "%UPDATE corroborating_signals%").await;
    lose_and_regain_fence(&ban);
    held.rollback().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(attached().await, (0, 0), "a lost fence attaches nothing");
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION refuse_last() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN RAISE EXCEPTION 'seeded last attachment'; END $$;",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (status, answer) = post(&ban.app, "/v1/events", body.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(attached().await, (0, 0), "one failure attaches nothing");
    assert_eq!(ban.speaker.all_adds(), 0);
    sqlx::raw_sql("DROP TRIGGER refuse_last ON corroborating_signals")
        .execute(&ban.pool)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    println!("ban with 10,000 corroborators: {:?}", started.elapsed());
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(attached().await, (10_000, 10_000));
    assert_eq!(ban.speaker.all_adds(), 1);
}

#[tokio::test]
async fn ban_admission_and_extension_timeouts_are_retryable_and_keep_the_reserve() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    for (case, lock, pattern, operation, answered) in [
        (
            "ban-admit",
            ADMISSION_LOCK,
            "%1886545528%",
            "admit_mitigation",
            "accepted",
        ),
        (
            "ban-extend",
            "SELECT mitigation_id FROM mitigations FOR UPDATE",
            "%FROM mitigations WHERE mitigation_id = $1 FOR UPDATE%",
            "extend_mitigation_for_event",
            "extended",
        ),
    ] {
        let adds = ban.speaker.all_adds();
        let body = udp_event(case, "203.0.113.30");
        let (held, pid) = hold(&ban.pool, lock).await;
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
        until_blocked(&ban, &mut call, pid, pattern).await;
        let (status, answer) =
            expire(&mut call, SPENDABLE, (operation, "prepare"), &logs, held).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
        assert_eq!(ban.speaker.all_adds(), adds);
        settled(&ban).await;
        let (_, outcome, _, ids) = event_row(&ban.pool, case).await.unwrap();
        assert_eq!((outcome.as_deref(), ids.len()), (Some("failed"), 0));
        let (status, answer) = post(&ban.app, "/v1/events", body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(answer["status"], answered, "{answer}");
        assert_eq!(ban.speaker.all_adds(), 1);
        assert_eq!(row_counts(&ban.pool).await.1, 1);
    }

    // A blackhole spends 3.3 s on admission. Its audit then waits 0.8 s, which
    // only fits with the reserve.
    sqlx::raw_sql(
        "CREATE FUNCTION hold_audit() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF NEW.action = 'announce' THEN
             PERFORM pg_advisory_xact_lock(743, 7); END IF; RETURN NEW; END $$;
         CREATE TRIGGER hold_audit BEFORE INSERT ON audit_log
           FOR EACH ROW EXECUTE FUNCTION hold_audit();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (admit_held, admit_pid) = hold(&ban.pool, ADMISSION_LOCK).await;
    let (audit_held, audit_pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 7)").await;
    let body = json!({
        "event_id": "ban-blackhole",
        "timestamp": jiff::Timestamp::now(),
        "source": "bh-detector",
        "victim_ip": "203.0.113.31",
        "vector": "syn_flood",
        "pps": 90000,
        "confidence": 0.95
    });
    let (logs, _capture) = capture_timeouts();
    let (status, answer) = with_frozen_client(async {
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body));
        until_blocked(&ban, &mut call, admit_pid, "%1886545528%").await;
        tokio::time::advance(Duration::from_millis(3_300)).await;
        let polled = futures_util::poll!(&mut call);
        assert!(polled.is_pending(), "{polled:?}");
        admit_held.rollback().await.unwrap();
        until_blocked(&ban, &mut call, audit_pid, "%INSERT INTO audit_log%").await;
        tokio::time::advance(Duration::from_millis(800)).await;
        let polled = futures_util::poll!(&mut call);
        assert!(polled.is_pending(), "the audit has the reserve: {polled:?}");
        audit_held.rollback().await.unwrap();
        call.await
    })
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert!(!logs.text().contains("timed out"), "{}", logs.text());
    settled(&ban).await;
    let audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE target_id = $1 AND action = 'announce'",
    )
    .bind(answer["mitigation_id"].as_str().unwrap())
    .fetch_one(&ban.pool)
    .await
    .unwrap();
    assert_eq!(audits, 1);
}

#[tokio::test]
async fn ban_with_a_full_pool_fails_within_the_budget() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    // Without an event ID the first database call still reads the pause state.
    let mut body = udp_event("unused", "203.0.113.35");
    body.as_object_mut().unwrap().remove("event_id");
    let held = ban.single.begin().await.unwrap();
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
    assert!(futures_util::poll!(call.as_mut()).is_pending());
    let first = ("find_ban_event_by_external_id", "prepare");
    let (status, answer) = expire(&mut call, SPENDABLE, first, &logs, held).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    settled(&ban).await;
    assert_eq!(row_counts(&ban.pool).await, (0, 0, 0));
    assert_eq!(ban.speaker.all_adds(), 0);
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(ban.speaker.all_adds(), 1);
}

#[tokio::test]
async fn ban_outcome_commit_outlives_the_budget() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_commit() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF NEW.outcome IS NOT NULL THEN
             PERFORM pg_advisory_xact_lock(743, 5); END IF; RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hold_commit AFTER UPDATE ON events
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_commit();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (held, _) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 5)").await;
    let body = udp_event("ban-commit", "203.0.113.40");
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body));
    tokio::select! {
        result = &mut call => panic!("the outcome COMMIT never waited: {result:?}"),
        _ = lock_waiter(&ban.pool, "COMMIT%") => {}
    }
    let polled = advance(&mut call, Duration::from_secs(6)).await;
    assert!(polled.is_pending(), "the COMMIT was cut off: {polled:?}");
    held.rollback().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert!(!logs.text().contains("timed out"), "{}", logs.text());
    assert!(!logs.text().contains("commit outcome unknown"));
    settled(&ban).await;
    let (_, outcome, _, ids) = event_row(&ban.pool, "ban-commit").await.unwrap();
    assert_eq!((outcome.as_deref(), ids.len()), (Some("mitigated"), 1));
}

async fn require_missing_standby(ban: &Ban) {
    configure_synchronous_standby(
        &ban.pool,
        "ALTER SYSTEM SET synchronous_standby_names = 'prefixd_missing_standby'",
        MISSING_STANDBY,
    )
    .await;
}

/// Ends the backend that waits in COMMIT, so its reply never arrives.
async fn lose_commit_reply(ban: &Ban, pid: i32) {
    let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(&ban.pool)
        .await
        .unwrap();
    assert!(terminated);
    wait_backend_gone(&ban.pool, pid).await;
    // The terminated lifecycle connection is gone; reset through the main pool
    // so later commits in this turn open a connection with the cleared setting.
    configure_synchronous_standby(
        &ban.pool,
        "ALTER SYSTEM RESET synchronous_standby_names",
        "",
    )
    .await;
}

#[tokio::test]
async fn ban_lost_event_commit_reply_is_retryable_with_the_same_id() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture_own(ban_settings()).await;
    require_missing_standby(&ban).await;
    let body = udp_event("lost-event", "203.0.113.41");
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
    let pid = tokio::select! {
        result = &mut call => panic!("the event COMMIT never waited: {result:?}"),
        pid = wait_sync_rep(&ban.pool, BAN_APP) => pid,
    };
    let polled = advance(&mut call, Duration::from_secs(6)).await;
    assert!(polled.is_pending(), "the COMMIT was cut off: {polled:?}");
    lose_commit_reply(&ban, pid).await;
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    let text = logs.text();
    assert!(text.contains("database commit outcome unknown"), "{text}");
    assert!(text.contains("operation=\"insert_event\""), "{text}");
    settled(&ban).await;
    let (event_id, outcome, _, ids) = event_row(&ban.pool, "lost-event").await.unwrap();
    assert!(text.contains(&format!("event_id={event_id}")), "{text}");
    assert_eq!((outcome, ids.len()), (None, 0));
    assert_eq!(ban.speaker.all_adds(), 0);
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["event_id"], event_id.to_string(), "{answer}");
    assert_eq!(row_counts(&ban.pool).await, (1, 1, 1));
    assert_eq!(ban.speaker.all_adds(), 1);
}

#[tokio::test]
async fn ban_lost_rule_commit_reply_stays_a_duplicate() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture_own(ban_settings()).await;
    // The event is stored before the rule commits; keep that first transaction
    // from waiting on the standby so the rule commit is the one that waits.
    sqlx::raw_sql(
        "CREATE FUNCTION keep_ban_event_insert_async() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM set_config('synchronous_commit', 'off', true); RETURN NEW; END $$;
         CREATE TRIGGER keep_ban_event_insert_async BEFORE INSERT ON events
           FOR EACH ROW EXECUTE FUNCTION keep_ban_event_insert_async();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    for (case, lock, pattern, operation) in [
        (
            "lost-admit",
            ADMISSION_LOCK,
            "%1886545528%",
            "admit_mitigation",
        ),
        (
            "lost-extend",
            "SELECT mitigation_id FROM mitigations FOR UPDATE",
            "%FROM mitigations WHERE mitigation_id = $1 FOR UPDATE%",
            "extend_mitigation_for_event",
        ),
    ] {
        let body = udp_event(case, "203.0.113.42");
        // Hold the rule until the event is stored and its COMMIT must wait.
        let (held, pid) = hold(&ban.pool, lock).await;
        require_missing_standby(&ban).await;
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
        until_blocked(&ban, &mut call, pid, pattern).await;
        held.rollback().await.unwrap();
        let pid = tokio::select! {
            result = &mut call => panic!("{case}: the COMMIT never waited: {result:?}"),
            pid = wait_sync_rep(&ban.pool, BAN_APP) => pid,
        };
        lose_commit_reply(&ban, pid).await;
        let (status, answer) = finish(&mut call).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{case}: {answer}");
        let text = logs.text();
        assert!(text.contains("database commit outcome unknown"), "{text}");
        assert!(
            text.contains(&format!("operation=\"{operation}\"")),
            "{text}"
        );
        settled(&ban).await;
        let (_, _, _, ids) = event_row(&ban.pool, case).await.unwrap();
        assert_eq!(
            ids.len(),
            1,
            "{case}: the rule's commit names it on the event"
        );
        let (status, answer) = post(&ban.app, "/v1/events", body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{case}: {answer}");
        assert_eq!(row_counts(&ban.pool).await.1, 1, "{case}");
        // Reconciliation, not the resend, announces the committed rule.
        assert_eq!(ban.speaker.all_adds(), 0, "{case}");
    }
}

#[tokio::test]
async fn destination_partial_distinguishes_budget_failure_from_policy_omissions() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let mut settings = ban_settings();
    settings.guardrails.max_ports = 5;
    let ban = fixture(settings).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_tail() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF (SELECT COUNT(*) FROM mitigations) = 1 THEN
             PERFORM pg_advisory_xact_lock(743, 7); END IF; RETURN NEW; END $$;
         CREATE TRIGGER hold_tail BEFORE INSERT ON mitigations
           FOR EACH ROW EXECUTE FUNCTION hold_tail();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (held, pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 7)").await;
    let mut body = udp_event("destination-partial", "203.0.113.50");
    body["top_dst_ports"] = json!([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let (logs, _capture) = capture_timeouts();
    let (status, answer) =
        partial_admission(&ban, post(&ban.app, "/v1/events", body), &logs, held, pid).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let notice = answer["warning"].as_str().unwrap();
    assert!(
        notice.contains("created [1, 2, 3, 4, 5]") && notice.contains("unconfirmed [6, 7, 8]"),
        "{notice}"
    );
    assert!(
        notice.contains(RESEND_NOTICE)
            && notice.contains("omitted by policy")
            && notice.contains("[9]"),
        "{notice}"
    );
    assert_eq!(answer["rules"][1]["reason"], public_database_error());
    let (_, _, reason, ids) = event_row(&ban.pool, "destination-partial").await.unwrap();
    assert_eq!(ids.len(), 1);
    assert!(reason.unwrap().contains(notice));
}

#[tokio::test]
async fn partial_ban_reports_its_missing_rule_and_stays_a_duplicate() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_rule() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF (SELECT COUNT(*) FROM mitigations) = 2 THEN
             PERFORM pg_advisory_xact_lock(743, 6); END IF; RETURN NEW; END $$;
         CREATE TRIGGER hold_rule BEFORE INSERT ON mitigations
           FOR EACH ROW EXECUTE FUNCTION hold_rule();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (held, pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 6)").await;
    let body = amplification_event("partial", "203.0.113.50", &[123, 389, 1900]);
    let (logs, _capture) = capture_timeouts();
    let (status, answer) = partial_admission(
        &ban,
        post(&ban.app, "/v1/events", body.clone()),
        &logs,
        held,
        pid,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let outcomes = |answer: &Value| -> Vec<String> {
        let rules = answer["rules"].as_array().unwrap();
        rules
            .iter()
            .map(|rule| rule["outcome"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(outcomes(&answer), ["created", "created", "rejected"]);
    assert_eq!(answer["rules"][2]["reason"], public_database_error());
    let ids: Vec<Uuid> = serde_json::from_value(answer["mitigation_ids"].clone()).unwrap();
    assert_eq!(ids.len(), 2);
    assert_eq!(answer["warning"], RESEND_NOTICE);
    let text = logs.text();
    let line = text
        .lines()
        .find(|line| line.contains("partial ban admission"))
        .unwrap_or_else(|| panic!("no partial admission warning: {text}"));
    let event_id = answer["event_id"].as_str().unwrap();
    let (first, second) = (ids[0].to_string(), ids[1].to_string());
    for part in [
        "WARN",
        event_id,
        &first,
        &second,
        "missing_rules=1",
        RESEND_NOTICE,
    ] {
        assert!(line.contains(part), "{part}: {line}");
    }
    settled(&ban).await;
    let (_, outcome, reason, stored) = event_row(&ban.pool, "partial").await.unwrap();
    assert_eq!(outcome.as_deref(), Some("mitigated"));
    assert_eq!(stored, ids);
    let reason = reason.unwrap();
    assert!(reason.contains(RESEND_NOTICE), "{reason}");

    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(row_counts(&ban.pool).await.1, 2);
    let fresh = amplification_event("partial-fresh", "203.0.113.50", &[123, 389, 1900]);
    let (status, answer) = post(&ban.app, "/v1/events", fresh).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(outcomes(&answer), ["extended", "extended", "created"]);
    assert!(answer.get("warning").is_none(), "{answer}");
    assert_eq!(ban.speaker.all_adds(), 3);

    // With time left, a rule that PostgreSQL times out does not stop the next.
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_rule() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF NEW.match_json LIKE '%389%' THEN
             RAISE EXCEPTION 'seeded lock timeout' USING ERRCODE = '55P03';
           END IF; RETURN NEW; END $$;
         CREATE TRIGGER refuse_rule BEFORE INSERT ON mitigations
           FOR EACH ROW EXECUTE FUNCTION refuse_rule();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let body = amplification_event("partial-later", "203.0.113.51", &[123, 389, 1900]);
    let batch = json!({ "events": [body] });
    let (status, answer) = post(&ban.app, "/v1/events/batch", batch).await;
    assert!(status.is_success(), "{answer}");
    let result = &answer["results"][0];
    assert_eq!(
        result["mitigation_ids"].as_array().unwrap().len(),
        2,
        "{answer}"
    );
    assert_eq!(result["warning"], RESEND_NOTICE, "{answer}");
    assert_eq!(ban.speaker.all_adds(), 5);
}

/// The lines that warn about a partial admission.
fn partial_warnings(logs: &crate::test_support::CapturedLogs) -> Vec<String> {
    logs.text()
        .lines()
        .filter(|line| line.contains("partial ban admission"))
        .map(str::to_string)
        .collect()
}

/// A lost fence and a pending withdrawal leave rules out just like a database
/// failure: the ban is accepted and a resend of its ID is a duplicate.
#[tokio::test]
async fn partial_ban_reports_a_lost_fence_and_a_pending_withdrawal() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_rule() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF NEW.match_json LIKE '%1900%' THEN
             PERFORM pg_advisory_xact_lock(743, 9); END IF; RETURN NEW; END $$;
         CREATE TRIGGER hold_rule BEFORE INSERT ON mitigations
           FOR EACH ROW EXECUTE FUNCTION hold_rule();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    for (case, host, batch) in [
        ("fence", "203.0.113.70", false),
        ("fence-batch", "203.0.113.71", true),
        ("pending", "203.0.113.72", false),
        ("pending-batch", "203.0.113.73", true),
    ] {
        let body = amplification_event(case, host, &[123, 389, 1900]);
        let (path, sent) = if batch {
            ("/v1/events/batch", json!({ "events": [body.clone()] }))
        } else {
            ("/v1/events", body.clone())
        };
        let (logs, _capture) = capture_timeouts();
        let (status, answer) = if case.starts_with("fence") {
            // The fence is lost while the last of three rules is admitted.
            let (held, pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 9)").await;
            let mut call = std::pin::pin!(post(&ban.app, path, sent));
            until_blocked(&ban, &mut call, pid, "%INSERT INTO mitigations%").await;
            ban.state.fence.set(false);
            held.rollback().await.unwrap();
            let answered = finish(&mut call).await;
            ban.state.fence.set(true);
            answered
        } else {
            let seed = amplification_event(&format!("{case}-seed"), host, &[389]);
            let (status, seeded) = post(&ban.app, "/v1/events", seed).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{seeded}");
            let id = seeded["mitigation_id"].as_str().unwrap().parse().unwrap();
            let repo = Repository::new(ban.pool.clone());
            let row = repo.get_mitigation(id).await.unwrap().unwrap();
            let request = crate::domain::WithdrawalRequest::new(
                &row,
                false,
                "operator",
                "test",
                "pending".into(),
                false,
            )
            .unwrap();
            repo.begin_withdrawal(&request, None).await.unwrap();
            post(&ban.app, path, sent).await
        };
        assert_eq!(status, StatusCode::ACCEPTED, "{case}: {answer}");
        let result = if batch {
            &answer["results"][0]
        } else {
            &answer
        };
        let created = result["mitigation_ids"].as_array().unwrap().len();
        assert_eq!(created, 2, "{case}: {answer}");
        assert_eq!(result["warning"], RESEND_NOTICE, "{case}: {answer}");
        let warnings = partial_warnings(&logs);
        assert_eq!(warnings.len(), 1, "{case}: {}", logs.text());
        let cause = if case.starts_with("fence") {
            "controller lost the fence"
        } else {
            "mitigation changed during detector admission"
        };
        for part in [RESEND_NOTICE, cause] {
            assert!(warnings[0].contains(part), "{case}: {part}: {warnings:?}");
        }
        settled(&ban).await;
        // Without its fence the controller cannot write the outcome row.
        let (_, _, reason, ids) = event_row(&ban.pool, case).await.unwrap();
        assert_eq!(ids.len(), 2, "{case}");
        assert_eq!(
            reason.is_some_and(|reason| reason.contains(RESEND_NOTICE)),
            case.starts_with("pending"),
            "{case}"
        );
        let (status, answer) = post(&ban.app, "/v1/events", body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{case}: {answer}");
    }
}

#[tokio::test]
async fn partial_ban_warning_leaves_out_refused_rules_and_fits_events_without_an_id() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let mut settings = ban_settings();
    settings.quotas.max_active_per_customer = 1;
    let ban = fixture(settings).await;
    let seed = "CREATE FUNCTION refuse_rule() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF NEW.match_json LIKE '%123%' THEN
             RAISE EXCEPTION 'seeded rule failure'; END IF; RETURN NEW; END $$;
         CREATE TRIGGER refuse_rule BEFORE INSERT ON mitigations
           FOR EACH ROW EXECUTE FUNCTION refuse_rule();";
    sqlx::raw_sql(seed).execute(&ban.pool).await.unwrap();
    // One rule fails on the database, one is created and the quota refuses one.
    let body = amplification_event("partial-quota", "203.0.113.80", &[123, 389, 1900]);
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["rules"][1]["outcome"], "created", "{answer}");
    assert_eq!(answer["rules"][2]["quota_type"], "customer", "{answer}");
    assert_eq!(answer["warning"], RESEND_NOTICE, "{answer}");
    let withdrawn = async || {
        sqlx::raw_sql("UPDATE mitigations SET status = 'withdrawn'")
            .execute(&ban.pool)
            .await
            .unwrap();
    };
    withdrawn().await;

    // The compact Alertmanager result shows one mitigation, so it needs the warning.
    let mut body = alertmanager_firing("partial-alert", "203.0.113.82");
    body["alerts"][0]["annotations"]["top_src_ports"] = json!("123,389");
    let (status, answer) = post(&ban.app, "/v1/signals/alertmanager", body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let result = &answer["results"][0];
    assert!(result["mitigation_id"].is_string(), "{answer}");
    assert_eq!(result["warning"], RESEND_NOTICE, "{answer}");
    withdrawn().await;

    let mut body = amplification_event("unused", "203.0.113.81", &[123, 389]);
    body.as_object_mut().unwrap().remove("event_id");
    let (status, answer) = post(&ban.app, "/v1/events", body.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(
        answer["warning"],
        "1 rule(s) not confirmed as created or extended; create them by hand or send the event again",
        "{answer}"
    );
    // What the notice says is true: the same event is admitted again.
    sqlx::raw_sql(
        "DROP TRIGGER refuse_rule ON mitigations; UPDATE mitigations SET status = 'withdrawn'",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["rules"][0]["outcome"], "created", "{answer}");
}

#[tokio::test]
async fn ban_refusal_audits_share_one_limit_after_the_lifecycle_lock() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let mut settings = ban_settings();
    // Both rules are refused, and so is the event: three audit entries.
    settings.quotas.max_active_per_customer = 0;
    let ban = fixture(settings).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_audit_commit() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(743, 8); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hold_audit_commit AFTER INSERT ON audit_log
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_audit_commit();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    for (case, lock, waits) in [
        (
            "audit-insert",
            "LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE",
            "%INSERT INTO audit_log%",
        ),
        // Best-effort evidence does not hold the answer for its COMMIT either.
        (
            "audit-commit",
            "SELECT pg_advisory_xact_lock(743, 8)",
            "COMMIT%",
        ),
    ] {
        let (held, pid) = hold(&ban.pool, lock).await;
        let body = amplification_event(case, "203.0.113.60", &[123, 389]);
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body));
        until_blocked(&ban, &mut call, pid, waits).await;
        assert!(
            ban.state.mitigation_lock.try_lock().is_ok(),
            "{case}: the audits wait without the lifecycle lock"
        );
        let polled = advance(&mut call, Duration::from_millis(2_001)).await;
        let Poll::Ready((status, answer)) = polled else {
            panic!("{case}: the audits outlived their shared limit");
        };
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{case}: {answer}");
        let (event_id, outcome, _, _) = event_row(&ban.pool, case).await.unwrap();
        assert_eq!(outcome.as_deref(), Some("guardrail_rejected"), "{case}");
        let text = logs.text();
        let line = text
            .lines()
            .find(|line| line.contains("refusal audit entries not confirmed"))
            .unwrap_or_else(|| panic!("{case}: no warning: {text}"));
        let event_id = event_id.to_string();
        for part in ["WARN", &event_id, "written=0", "unconfirmed=3"] {
            assert!(line.contains(part), "{case}: {part}: {line}");
        }
        held.rollback().await.unwrap();
        settled(&ban).await;
    }

    let before = row_counts(&ban.pool).await.2;
    let body = amplification_event("audit-written", "203.0.113.60", &[123, 389]);
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(row_counts(&ban.pool).await.2, before + 3);
    assert_eq!(ban.speaker.all_adds(), 0);
}

#[path = "pause_tests.rs"]
mod pause_tests;
