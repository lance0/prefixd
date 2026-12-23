//! Safelist POST database budget and durable partial progress against PostgreSQL.
use super::*;
use crate::bgp::{BlackholeSpeaker, FaultyBlackholes, FlowSpecWriter};
use crate::config::{
    AuthMode, BgpMode, BlackholeConfig, Inventory, OperationMode, Playbooks, Settings,
};
use crate::db::turn_tests::{
    configure_synchronous_standby, postgres_own, wait_backend_gone, wait_sync_rep,
};
use crate::domain::{
    ActionParams, ActionType, AttackVector, BlackholeRule, MatchCriteria, Mitigation,
    MitigationIntent, WithdrawalRequest,
};
use crate::observability::metrics::METRICS_TEST_LOCK;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;
use tower::ServiceExt;

const SAFELIST_APP: &str = "prefixd-safelist-budget-test";

fn blackhole_config() -> BlackholeConfig {
    BlackholeConfig {
        enabled: true,
        next_hop_ipv4: Some("192.0.2.66".parse().unwrap()),
        next_hop_ipv6: Some("2001:db8:ffff::66".parse().unwrap()),
        communities: vec!["64512:1".into()],
        ..Default::default()
    }
}

fn settings() -> Settings {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    settings.pop = POP.into();
    settings.mode = OperationMode::Enforced;
    settings.http.auth.mode = AuthMode::None;
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.safelist.prefixes.clear();
    settings.blackhole = blackhole_config();
    settings.quotas.max_new_per_minute = 100;
    settings
}

fn inventory() -> Inventory {
    serde_json::from_value(json!({
        "customers": [{
            "customer_id": "owner",
            "name": "Owner",
            "prefixes": ["203.0.112.0/20", "2001:db8::/32"],
            "services": []
        }]
    }))
    .unwrap()
}

fn state(pool: &PgPool, speaker: Arc<FaultyBlackholes>) -> Arc<AppState> {
    AppState::new(
        settings(),
        inventory(),
        Playbooks { playbooks: vec![] },
        Arc::new(Repository::new(pool.clone())),
        speaker,
        ".".into(),
    )
    .unwrap()
}

fn router(state: &Arc<AppState>) -> Router {
    crate::api::create_test_router(state.clone())
}

fn blackhole(host: &str, dry_run: bool) -> Mitigation {
    let prefix = ipnet::IpNet::from(host.parse::<std::net::IpAddr>().unwrap());
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: Some("owner".into()),
            service_id: None,
            pop: POP.into(),
            match_criteria: MatchCriteria {
                dst_prefix: prefix.to_string(),
                ..Default::default()
            },
            action_type: ActionType::Blackhole,
            action_params: ActionParams {
                blackhole: Some(BlackholeRule::from_config(&blackhole_config(), prefix).unwrap()),
                ..Default::default()
            },
            ttl_seconds: 600,
            reason: "safelist budget test".into(),
            unban_hold_seconds: 0,
        },
        host.into(),
        AttackVector::Unknown,
    );
    mitigation.activate();
    mitigation.origin_mode = Some(if dry_run {
        OperationMode::DryRun
    } else {
        OperationMode::Enforced
    });
    mitigation
}

fn flowspec(host: &str) -> Mitigation {
    let prefix = ipnet::IpNet::from(host.parse::<std::net::IpAddr>().unwrap());
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: Some("owner".into()),
            service_id: None,
            pop: POP.into(),
            match_criteria: MatchCriteria {
                dst_prefix: prefix.to_string(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 600,
            reason: "safelist budget test".into(),
            unban_hold_seconds: 0,
        },
        host.into(),
        AttackVector::UdpFlood,
    );
    mitigation.activate();
    mitigation.origin_mode = Some(OperationMode::Enforced);
    mitigation
}

async fn live(repo: &Repository, speaker: &FaultyBlackholes, mitigation: &Mitigation) {
    repo.insert_mitigation(mitigation).await.unwrap();
    if mitigation.is_dry_run_origin() {
        return;
    }
    if mitigation.action_type == ActionType::Blackhole {
        let route = crate::domain::blackhole_rule(mitigation)
            .unwrap()
            .route()
            .unwrap();
        speaker
            .inner
            .announce_blackhole(&route, crate::fence::fixture::auth())
            .await
            .unwrap();
    } else {
        let rule = crate::domain::mitigation_rule(mitigation).unwrap();
        speaker
            .inner
            .announce(&rule, crate::fence::fixture::auth())
            .await
            .unwrap();
    }
}

async fn post_json(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, value)
}

async fn add_safelist(app: &Router, prefix: &str) -> (StatusCode, Value) {
    post_json(
        app,
        "/v1/safelist",
        json!({"prefix": prefix, "reason": "test"}),
    )
    .await
}

async fn delete_safelist(app: &Router, prefix: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v1/safelist/{}", prefix.replace('/', "%2F")))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, value)
}

async fn post_blackhole(app: &Router, host: &str) -> (StatusCode, Value) {
    post_json(
        app,
        "/v1/mitigations",
        json!({
            "victim_ip": host,
            "action": "blackhole",
            "confirm_victim_ip": host,
            "ttl_seconds": 300,
            "reason": "admission race"
        }),
    )
    .await
}

fn response_ids(body: &Value) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = body["withdrawn_mitigation_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap().parse().unwrap())
        .collect();
    ids.sort_unstable();
    ids
}

async fn pending_ids(pool: &PgPool) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT mitigation_id FROM withdrawal_requests WHERE completed_at IS NULL",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    ids.sort_unstable();
    ids
}

async fn row_status(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM mitigations WHERE mitigation_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn error_lines(logs: &crate::test_support::CapturedLogs) -> Vec<String> {
    logs.text()
        .lines()
        .filter(|line| line.split_whitespace().any(|token| token == "ERROR"))
        .map(str::to_owned)
        .collect()
}

/// The log names each of `rows`, and no other, as left out of the batch.
fn assert_left_out_once(logs: &crate::test_support::CapturedLogs, rows: &[&Mitigation]) {
    let text = logs.text();
    let left_out: Vec<_> = text
        .lines()
        .filter(|line| line.contains("left out of the safelist withdrawal"))
        .collect();
    assert_eq!(left_out.len(), rows.len(), "{text}");
    for row in rows {
        let id = row.mitigation_id.to_string();
        assert!(left_out.iter().any(|line| line.contains(&id)), "{text}");
    }
}

fn assert_single_timeout_error(
    logs: &crate::test_support::CapturedLogs,
    operation: &str,
    phase: &str,
    cause: &str,
) {
    assert_timeout(logs, operation, phase, cause);
    assert_eq!(error_lines(logs).len(), 1, "{}", logs.text());
}

fn capture_queries() -> (
    crate::test_support::CapturedLogs,
    tracing::subscriber::DefaultGuard,
) {
    let logs = crate::test_support::CapturedLogs::default();
    let guard = crate::test_support::capture(
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(logs.clone())
            .finish(),
    );
    (logs, guard)
}

fn sql_query_texts(logs: &crate::test_support::CapturedLogs) -> Vec<String> {
    logs.text()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|value| value["target"] == "sqlx::query")
        .map(|value| {
            let fields = &value["fields"];
            format!(
                "{} {}",
                fields["summary"].as_str().unwrap_or_default(),
                fields["db.statement"].as_str().unwrap_or_default()
            )
        })
        .collect()
}

async fn logging_pool(main: &PgPool) -> PgPool {
    use sqlx::ConnectOptions;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(30))
        .connect_with(
            main.connect_options()
                .as_ref()
                .clone()
                .log_statements(tracing::log::LevelFilter::Debug)
                .application_name("prefixd-safelist-query-test"),
        )
        .await
        .unwrap()
}

async fn seed_active_requests(
    pool: &PgPool,
    count: usize,
    third_octet: u8,
    binding: &crate::domain::VerifiedSpeakerBinding,
) -> Vec<WithdrawalRequest> {
    let repo = Repository::new(pool.clone());
    let mut requests = Vec::with_capacity(count);
    for index in 1..=count {
        let row = blackhole(&format!("198.51.{third_octet}.{index}"), false);
        repo.insert_mitigation(&row).await.unwrap();
        let stored = repo
            .get_mitigation(row.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        requests.push(
            crate::domain::safelisted_withdrawal_request(&stored, false, Some(binding)).unwrap(),
        );
    }
    requests
}

#[tokio::test]
async fn safelist_upsert_read_and_recording_phases_time_out() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    // Upsert timeout: storage 500, no entry, no sweep.
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, SAFELIST_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = state(&single, speaker.clone());
        let app = router(&state);
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        // Let the coverage SELECT through; block the upsert itself.
        sqlx::query("LOCK TABLE safelist IN SHARE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(add_safelist(&app, "203.0.113.0/24"));
        tokio::select! {
            result = &mut call => panic!("upsert never blocked: {result:?}"),
            _ = wait_on_lock(&pool, pid, SAFELIST_APP, "%INSERT INTO safelist%") => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(5_500)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        let (status, body) = match polled {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => panic!("upsert outlived the budget"),
        };
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["code"], "internal_error", "{body}");
        assert_single_timeout_error(&logs, "insert_safelist", "prepare", "client_deadline");
        assert!(state.mitigation_lock.try_lock().is_ok());
        blocker.rollback().await.unwrap();
        wait_app_idle(&pool, SAFELIST_APP).await;
        assert!(
            Repository::new(pool.clone())
                .list_safelist()
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        original_pool_settings(&single).await;
    }
    // Pending and active reads: entry stays, lookup error, no intent or RPC.
    for (table, operation, pattern) in [
        (
            "withdrawal_requests",
            "pending_withdrawals",
            "%FROM withdrawal_requests%",
        ),
        (
            "mitigations",
            "active_mitigation_inventory",
            "%FROM mitigations WHERE%",
        ),
    ] {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, SAFELIST_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = state(&single, speaker.clone());
        let app = router(&state);
        let live_row = blackhole("203.0.113.10", false);
        live(&Repository::new(pool.clone()), &speaker, &live_row).await;
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"
        )))
        .execute(&mut *blocker)
        .await
        .unwrap();
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(add_safelist(&app, "203.0.113.0/24"));
        tokio::select! {
            result = &mut call => panic!("{table} read never blocked: {result:?}"),
            _ = wait_on_lock(&pool, pid, SAFELIST_APP, pattern) => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(5_500)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        let (status, body) = match polled {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => panic!("{table} read outlived the budget"),
        };
        assert_eq!(status, StatusCode::CREATED, "{table}: {body}");
        assert!(
            body["withdrawal_error"]
                .as_str()
                .unwrap()
                .contains("nothing was withdrawn"),
            "{table}: {body}"
        );
        assert_single_timeout_error(&logs, operation, "read", "client_deadline");
        assert!(state.mitigation_lock.try_lock().is_ok());
        blocker.rollback().await.unwrap();
        wait_app_idle(&pool, SAFELIST_APP).await;
        assert!(
            Repository::new(pool.clone())
                .is_safelisted("203.0.113.10")
                .await
                .unwrap()
        );
        assert!(pending_ids(&pool).await.is_empty());
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        original_pool_settings(&single).await;
    }
    // Atomic recording timeout: entry stays, no requests, no deletes.
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, SAFELIST_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = state(&single, speaker.clone());
        let app = router(&state);
        let row = blackhole("203.0.113.10", false);
        live(&Repository::new(pool.clone()), &speaker, &row).await;
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::query("SELECT mitigation_id FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
            .bind(row.mitigation_id)
            .execute(&mut *blocker)
            .await
            .unwrap();
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(add_safelist(&app, "203.0.113.0/24"));
        tokio::select! {
            result = &mut call => panic!("batch recording never blocked: {result:?}"),
            _ = wait_on_lock(&pool, pid, SAFELIST_APP, "%ORDER BY mitigation_id FOR UPDATE%") => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(5_500)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        let (status, body) = match polled {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => panic!("recording outlived the budget"),
        };
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(
            body["withdrawal_error"].as_str().unwrap().contains(
                "withdrawal recording was not confirmed, and this request attempted no deletes"
            ),
            "{body}"
        );
        assert!(response_ids(&body).is_empty());
        assert_single_timeout_error(
            &logs,
            "begin_safelisted_withdrawals",
            "prepare",
            "client_deadline",
        );
        assert!(state.mitigation_lock.try_lock().is_ok());
        blocker.rollback().await.unwrap();
        wait_app_idle(&pool, SAFELIST_APP).await;
        assert!(pending_ids(&pool).await.is_empty());
        assert_eq!(row_status(&pool, row.mitigation_id).await, "active");
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        original_pool_settings(&single).await;
    }
    // Completion timeout: saved intent stays pending after the delete; no completion ID.
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, SAFELIST_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = state(&single, speaker.clone());
        let app = router(&state);
        let row = blackhole("203.0.113.10", false);
        live(&Repository::new(pool.clone()), &speaker, &row).await;
        sqlx::raw_sql(
            "CREATE FUNCTION hold_safelist_finish() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN PERFORM pg_advisory_xact_lock(742, 77); RETURN NEW; END $$;
             CREATE TRIGGER hold_safelist_finish BEFORE UPDATE ON withdrawal_requests
               FOR EACH ROW WHEN (OLD.completed_at IS NULL AND NEW.completed_at IS NOT NULL)
               EXECUTE FUNCTION hold_safelist_finish();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(742, 77)")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(add_safelist(&app, "203.0.113.0/24"));
        tokio::select! {
            result = &mut call => panic!("finish never blocked: {result:?}"),
            _ = wait_on_lock(&pool, pid, SAFELIST_APP, "%UPDATE withdrawal_requests SET completed_at%") => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(5_500)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        let (status, body) = match polled {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => panic!("finish outlived the budget"),
        };
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(response_ids(&body).is_empty());
        assert!(body["withdrawal_error"].is_string(), "{body}");
        assert_single_timeout_error(&logs, "finish_withdrawal", "prepare", "client_deadline");
        assert!(state.mitigation_lock.try_lock().is_ok());
        blocker.rollback().await.unwrap();
        wait_app_idle(&pool, SAFELIST_APP).await;
        assert_eq!(pending_ids(&pool).await, vec![row.mitigation_id]);
        assert_eq!(row_status(&pool, row.mitigation_id).await, "active");
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        original_pool_settings(&single).await;
    }
}

#[tokio::test]
async fn two_safelist_changes_at_once_serialize_without_duplicate_intent() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker.clone());
    let app = router(&state);
    let row = blackhole("203.0.113.10", false);
    live(&Repository::new(pool.clone()), &speaker, &row).await;
    let mut blocker = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("SELECT mitigation_id FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
        .bind(row.mitigation_id)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let app1 = app.clone();
    let first = tokio::spawn(async move { add_safelist(&app1, "203.0.113.0/24").await });
    wait_on_lock(
        &pool,
        pid,
        SAFELIST_APP,
        "%ORDER BY mitigation_id FOR UPDATE%",
    )
    .await;
    let app2 = app.clone();
    let second = tokio::spawn(async move { add_safelist(&app2, "203.0.113.0/24").await });
    blocker.rollback().await.unwrap();
    let (first_status, first_body) = first.await.unwrap();
    let (second_status, second_body) = second.await.unwrap();
    assert_eq!(first_status, StatusCode::CREATED, "{first_body}");
    assert_eq!(second_status, StatusCode::CREATED, "{second_body}");
    assert!(first_body.get("withdrawal_error").is_none(), "{first_body}");
    assert!(
        second_body.get("withdrawal_error").is_none(),
        "{second_body}"
    );
    let mut completed = response_ids(&first_body);
    completed.extend(response_ids(&second_body));
    assert_eq!(
        completed,
        vec![row.mitigation_id],
        "{first_body} {second_body}"
    );
    assert!(pending_ids(&pool).await.is_empty());
    assert_eq!(row_status(&pool, row.mitigation_id).await, "withdrawn");
    assert_eq!(speaker.deletes.load(SeqCst), 1);
    let entries: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM safelist")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(entries, 1);
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_addition_and_new_admission_serialize_in_both_orders() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    // Admission gets the mutex first: the safelist then finds and withdraws the new row.
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, SAFELIST_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = state(&single, speaker.clone());
        let app = router(&state);
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(1886545528, 1903522164)")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let app1 = app.clone();
        let admission = tokio::spawn(async move { post_blackhole(&app1, "203.0.113.50").await });
        wait_on_lock(&pool, pid, SAFELIST_APP, "%1886545528%").await;
        let app2 = app.clone();
        let safelist = tokio::spawn(async move { add_safelist(&app2, "203.0.113.50/32").await });
        blocker.rollback().await.unwrap();
        let (created_status, created_body) = admission.await.unwrap();
        assert_eq!(created_status, StatusCode::CREATED, "{created_body}");
        let id: Uuid = created_body["mitigation_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let (safe_status, safe_body) = safelist.await.unwrap();
        assert_eq!(safe_status, StatusCode::CREATED, "{safe_body}");
        assert_eq!(response_ids(&safe_body), vec![id], "{safe_body}");
        assert_eq!(row_status(&pool, id).await, "withdrawn");
        assert!(pending_ids(&pool).await.is_empty());
        assert_eq!(speaker.adds.load(SeqCst), 1);
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        original_pool_settings(&single).await;
    }
    // Safelist gets the mutex first: the new admission sees the stored entry and is refused.
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, SAFELIST_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = state(&single, speaker.clone());
        let app = router(&state);
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::query("LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let app1 = app.clone();
        let safelist = tokio::spawn(async move { add_safelist(&app1, "203.0.113.51/32").await });
        wait_on_lock(&pool, pid, SAFELIST_APP, "%INSERT INTO safelist%").await;
        let app2 = app.clone();
        let admission = tokio::spawn(async move { post_blackhole(&app2, "203.0.113.51").await });
        blocker.rollback().await.unwrap();
        let (safe_status, safe_body) = safelist.await.unwrap();
        assert_eq!(safe_status, StatusCode::CREATED, "{safe_body}");
        assert!(response_ids(&safe_body).is_empty(), "{safe_body}");
        let (created_status, created_body) = admission.await.unwrap();
        assert_eq!(
            created_status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{created_body}"
        );
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mitigations")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 0);
        assert_eq!(speaker.adds.load(SeqCst), 0);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        original_pool_settings(&single).await;
    }
}

#[tokio::test]
async fn safelist_reports_conflicting_and_malformed_rows_but_saves_and_withdraws_the_rest() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker.clone());
    let app = router(&state);
    let repo = Repository::new(pool.clone());
    let good = blackhole("203.0.113.10", false);
    let conflict = blackhole("203.0.113.11", false);
    let mut malformed = flowspec("203.0.113.12");
    malformed.match_criteria.dst_prefix = "not-a-prefix".into();
    let mut source_only = flowspec("203.0.113.13");
    source_only.match_criteria.dst_prefix.clear();
    source_only.match_criteria.src_prefix = Some("198.51.100.0/24".into());
    live(&repo, &speaker, &good).await;
    live(&repo, &speaker, &conflict).await;
    repo.insert_mitigation(&malformed).await.unwrap();
    repo.insert_mitigation(&source_only).await.unwrap();
    let mut blocker = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE mitigations SET updated_at = updated_at + interval '1 microsecond'
         WHERE mitigation_id = $1",
    )
    .bind(conflict.mitigation_id)
    .execute(&mut *blocker)
    .await
    .unwrap();
    let (logs, _capture) = capture_timeouts();
    let app1 = app.clone();
    let call = tokio::spawn(async move { add_safelist(&app1, "203.0.113.0/24").await });
    wait_on_lock(
        &pool,
        pid,
        SAFELIST_APP,
        "%ORDER BY mitigation_id FOR UPDATE%",
    )
    .await;
    blocker.commit().await.unwrap();
    let (status, body) = call.await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(response_ids(&body), vec![good.mitigation_id], "{body}");
    assert_eq!(row_status(&pool, good.mitigation_id).await, "withdrawn");
    assert_eq!(row_status(&pool, conflict.mitigation_id).await, "active");
    assert_eq!(row_status(&pool, malformed.mitigation_id).await, "active");
    assert_eq!(row_status(&pool, source_only.mitigation_id).await, "active");
    let error = body["withdrawal_error"].as_str().unwrap();
    assert!(!error.contains(&source_only.mitigation_id.to_string()));
    assert_left_out_once(&logs, &[&conflict, &malformed]);
    assert!(
        error.contains(&conflict.mitigation_id.to_string()),
        "{error}"
    );
    assert!(error.contains("withdrawal was persisted"), "{error}");
    assert!(
        error.contains(&malformed.mitigation_id.to_string()),
        "{error}"
    );
    assert!(
        error.contains("invalid stored destination prefix"),
        "{error}"
    );
    assert!(pending_ids(&pool).await.is_empty());
    assert_eq!(speaker.deletes.load(SeqCst), 1);
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_failing_speaker_stops_after_first_completion_and_reconciles_the_rest() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker.clone());
    let app = router(&state);
    let repo = Repository::new(pool.clone());
    let rows = [
        blackhole("203.0.113.1", false),
        blackhole("203.0.113.2", false),
        blackhole("203.0.113.3", false),
    ];
    for row in &rows {
        live(&repo, &speaker, row).await;
    }
    speaker.fail_delete_at.store(2, SeqCst);
    let (status, body) = add_safelist(&app, "203.0.113.0/24").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let completed = response_ids(&body);
    assert_eq!(completed.len(), 1, "{body}");
    assert!(body["withdrawal_error"].is_string(), "{body}");
    assert_eq!(speaker.deletes.load(SeqCst), 2);
    assert_eq!(pending_ids(&pool).await.len(), 2, "{body}");
    let completed_row = rows
        .iter()
        .find(|row| row.mitigation_id == completed[0])
        .unwrap();
    assert_eq!(
        row_status(&pool, completed_row.mitigation_id).await,
        "withdrawn"
    );
    let saved: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT mitigation_id, operation_id FROM withdrawal_requests ORDER BY mitigation_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(saved.len(), 3, "{body}");
    speaker.fail_delete_at.store(0, SeqCst);
    crate::scheduler::ReconciliationLoop::new(
        state.repo.clone(),
        state.announcer.clone(),
        30,
        false,
        state.fence.clone(),
    )
    .with_app_state(state.clone())
    .reconcile()
    .await
    .unwrap();
    assert!(pending_ids(&pool).await.is_empty());
    assert!(speaker.routes().await.is_empty());
    assert_eq!(speaker.adds.load(SeqCst), 0);
    for (mitigation_id, operation_id) in saved {
        assert_eq!(row_status(&pool, mitigation_id).await, "withdrawn");
        let audited: String = sqlx::query_scalar(
            "SELECT details_json::jsonb->>'operation_id' FROM audit_log
             WHERE action = 'withdraw' AND target_id = $1",
        )
        .bind(mitigation_id.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audited, operation_id.to_string());
    }
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_lost_commit_reply_and_lost_fence_do_not_claim_rollback() {
    // Changes synchronous_standby_names for the whole server; keep its own server.
    let _metrics = METRICS_TEST_LOCK.lock().await;
    // Lost COMMIT reply for the safelist upsert: durable entry, unknown log, no sweep.
    {
        let (_container, pool) = postgres_own().await;
        let single = lifecycle_pool(&pool, SAFELIST_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = state(&single, speaker.clone());
        let app = router(&state);
        let row = blackhole("203.0.113.10", false);
        live(&Repository::new(pool.clone()), &speaker, &row).await;
        configure_synchronous_standby(
            &pool,
            "ALTER SYSTEM SET synchronous_standby_names = 'prefixd_missing_standby'",
            "prefixd_missing_standby",
        )
        .await;
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(add_safelist(&app, "203.0.113.0/24"));
        let pid = tokio::select! {
            result = &mut call => panic!("safelist COMMIT never waited: {result:?}"),
            pid = wait_sync_rep(&pool, SAFELIST_APP) => pid,
        };
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(6)).await;
        let early = futures_util::poll!(&mut call);
        tokio::time::resume();
        assert!(early.is_pending(), "COMMIT was canceled: {early:?}");
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1)")
                .bind(pid)
                .fetch_one(&pool)
                .await
                .unwrap()
        );
        let (status, body) = tokio::time::timeout(Duration::from_secs(5), &mut call)
            .await
            .expect("terminated COMMIT returns");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["code"], "mutation_outcome_unknown", "{body}");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|error| error.contains("database could not complete")),
            "{body}"
        );
        wait_backend_gone(&pool, pid).await;
        let text = logs.text();
        let unknown: Vec<_> = text
            .lines()
            .filter(|line| line.contains("database commit outcome unknown"))
            .collect();
        assert_eq!(unknown.len(), 1, "{text}");
        assert!(
            unknown[0].contains("operation=\"insert_safelist\""),
            "{text}"
        );
        assert!(unknown[0].contains("prefix=203.0.113.0/24"), "{text}");
        assert!(!unknown[0].contains("mitigation_id="), "{text}");
        let errors = error_lines(&logs);
        assert_eq!(errors.len(), 2, "{text}");
        assert!(
            errors
                .iter()
                .any(|line| line.contains("database request failed")
                    && line.contains("add_safelist")),
            "{text}"
        );
        assert_ne!(errors[0], errors[1], "{text}");
        assert!(
            Repository::new(pool.clone())
                .list_safelist()
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.prefix == "203.0.113.0/24")
        );
        assert!(pending_ids(&pool).await.is_empty());
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        configure_synchronous_standby(&pool, "ALTER SYSTEM RESET synchronous_standby_names", "")
            .await;
        original_pool_settings(&single).await;
    }
    // Fence loss before the upsert commits: 503 and no entry or sweep.
    {
        let (_container, pool) = postgres_own().await;
        let single = lifecycle_pool(&pool, SAFELIST_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = state(&single, speaker.clone());
        let app = router(&state);
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::query("LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let (logs, _capture) = capture_timeouts();
        let app1 = app.clone();
        let call = tokio::spawn(async move { add_safelist(&app1, "203.0.113.10/32").await });
        wait_on_lock(&pool, pid, SAFELIST_APP, "%INSERT INTO safelist%").await;
        state.fence.set(false);
        state.fence.set(true);
        blocker.rollback().await.unwrap();
        let (status, _) = call.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(error_lines(&logs).is_empty(), "{}", logs.text());
        assert!(
            Repository::new(pool.clone())
                .list_safelist()
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        original_pool_settings(&single).await;
    }
}

#[tokio::test]
async fn safelist_delete_lost_commit_reply_answers_unknown_outcome() {
    // Changes synchronous_standby_names for the whole server; keep its own server.
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres_own().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker);
    let app = router(&state);
    Repository::new(pool.clone())
        .insert_safelist("203.0.113.0/24", "seed", Some("seed"))
        .await
        .unwrap();
    configure_synchronous_standby(
        &pool,
        "ALTER SYSTEM SET synchronous_standby_names = 'prefixd_missing_standby'",
        "prefixd_missing_standby",
    )
    .await;
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(delete_safelist(&app, "203.0.113.0/24"));
    let pid = tokio::select! {
        result = &mut call => panic!("delete COMMIT never waited: {result:?}"),
        pid = wait_sync_rep(&pool, SAFELIST_APP) => pid,
    };
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    let early = futures_util::poll!(&mut call);
    tokio::time::resume();
    assert!(early.is_pending(), "COMMIT was canceled: {early:?}");
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .expect("terminated COMMIT returns");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "mutation_outcome_unknown", "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("database could not complete")),
        "{body}"
    );
    wait_backend_gone(&pool, pid).await;
    let text = logs.text();
    let unknown: Vec<_> = text
        .lines()
        .filter(|line| line.contains("database commit outcome unknown"))
        .collect();
    assert_eq!(unknown.len(), 1, "{text}");
    assert!(
        unknown[0].contains("operation=\"remove_safelist\""),
        "{text}"
    );
    assert!(unknown[0].contains("prefix=203.0.113.0/24"), "{text}");
    let errors = error_lines(&logs);
    assert_eq!(errors.len(), 2, "{text}");
    assert!(
        errors.iter().any(
            |line| line.contains("database request failed") && line.contains("remove_safelist")
        ),
        "{text}"
    );
    assert!(
        !Repository::new(pool.clone())
            .is_safelisted("203.0.113.0")
            .await
            .unwrap()
    );
    configure_synchronous_standby(&pool, "ALTER SYSTEM RESET synchronous_standby_names", "").await;
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn dropped_safelist_request_still_protects_the_prefix_via_reconciliation() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker.clone());
    let app = router(&state);
    let row = blackhole("203.0.113.10", false);
    live(&Repository::new(pool.clone()), &speaker, &row).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_safelist_insert() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(742, 60); RETURN NEW; END $$;
         CREATE TRIGGER hold_safelist_insert BEFORE INSERT ON withdrawal_requests
           FOR EACH ROW EXECUTE FUNCTION hold_safelist_insert();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut blocker = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(742, 60)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let app1 = app.clone();
    let call = tokio::spawn(async move { add_safelist(&app1, "203.0.113.10/32").await });
    wait_on_lock(
        &pool,
        pid,
        SAFELIST_APP,
        "%INSERT INTO withdrawal_requests%",
    )
    .await;
    call.abort();
    let _ = call.await;
    blocker.rollback().await.unwrap();
    wait_app_idle(&pool, SAFELIST_APP).await;
    assert!(
        Repository::new(pool.clone())
            .is_safelisted("203.0.113.10")
            .await
            .unwrap()
    );
    assert!(pending_ids(&pool).await.is_empty());
    assert_eq!(row_status(&pool, row.mitigation_id).await, "active");
    assert_eq!(speaker.routes().await.len(), 1);
    crate::scheduler::ReconciliationLoop::new(
        state.repo.clone(),
        state.announcer.clone(),
        30,
        false,
        state.fence.clone(),
    )
    .with_app_state(state.clone())
    .reconcile()
    .await
    .unwrap();
    assert_eq!(row_status(&pool, row.mitigation_id).await, "withdrawn");
    assert!(speaker.routes().await.is_empty());
    assert!(pending_ids(&pool).await.is_empty());
    assert_eq!(speaker.adds.load(SeqCst), 0);
    let reason: String = sqlx::query_scalar(
        "SELECT details_json::jsonb->>'reason' FROM audit_log
         WHERE action = 'withdraw' AND target_id = $1",
    )
    .bind(row.mitigation_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reason, "safelisted after admission");
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_skips_scheduler_pending_withdrawal_and_keeps_its_identity() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker.clone());
    let app = router(&state);
    let repo = Repository::new(pool.clone());
    let row = blackhole("203.0.113.10", false);
    live(&repo, &speaker, &row).await;
    let stored = repo
        .get_mitigation(row.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let pending = WithdrawalRequest::new(
        &stored,
        false,
        "system",
        "scheduler",
        "TTL expired".into(),
        true,
    )
    .unwrap();
    let pending = repo.begin_withdrawal(&pending, None).await.unwrap();
    let safelist = add_safelist(&app, "203.0.113.10/32");
    let reconciler = crate::scheduler::ReconciliationLoop::new(
        state.repo.clone(),
        state.announcer.clone(),
        30,
        false,
        state.fence.clone(),
    )
    .with_app_state(state.clone());
    let (safe_result, rec_result) = tokio::join!(safelist, reconciler.reconcile());
    rec_result.unwrap();
    let (status, body) = safe_result;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(response_ids(&body).is_empty(), "{body}");
    assert!(body.get("withdrawal_error").is_none(), "{body}");
    assert_eq!(row_status(&pool, row.mitigation_id).await, "withdrawn");
    let stored_requests: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT operation_id, actor, reason FROM withdrawal_requests
         WHERE mitigation_id = $1",
    )
    .bind(row.mitigation_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        stored_requests,
        vec![(
            pending.operation_id,
            "scheduler".into(),
            "TTL expired".into()
        )]
    );
    assert_eq!(speaker.deletes.load(SeqCst), 1);
    assert!(pending_ids(&pool).await.is_empty());
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_batch_queries_grow_only_with_inserts_and_conflicts_are_isolated() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let query_pool = logging_pool(&pool).await;
    let repo = Repository::new(query_pool.clone());
    let target = crate::domain::SpeakerTarget {
        backend: "rustbgpd",
        endpoint: "http://127.0.0.1:50051".into(),
        namespace: "GLOBAL",
    };
    let binding = repo
        .register_speaker_target(POP, &target, false)
        .await
        .unwrap();
    let small = seed_active_requests(&pool, 2, 100, &binding).await;
    let (logs, guard) = capture_queries();
    let outcome = repo
        .begin_safelisted_withdrawals(&small, None)
        .await
        .unwrap();
    assert_eq!(outcome.stored.len(), 2, "{:?}", outcome.conflicts);
    assert!(
        outcome
            .stored
            .iter()
            .all(|request| request.target_id == Some(binding.target_id()))
    );
    assert!(outcome.conflicts.is_empty(), "{:?}", outcome.conflicts);
    let small_queries = sql_query_texts(&logs).len();
    drop(guard);
    let large = seed_active_requests(&pool, 50, 101, &binding).await;
    let (logs, guard) = capture_queries();
    let outcome = repo
        .begin_safelisted_withdrawals(&large, None)
        .await
        .unwrap();
    assert_eq!(outcome.stored.len(), 50, "{:?}", outcome.conflicts);
    assert!(outcome.conflicts.is_empty(), "{:?}", outcome.conflicts);
    let statements = sql_query_texts(&logs);
    let large_queries = statements.len();
    assert_eq!(
        large_queries - small_queries,
        48,
        "2 rules ran {small_queries} queries; 50 ran {large_queries}:\n{}",
        logs.text()
    );
    assert_eq!(
        statements
            .iter()
            .filter(|statement| statement.contains("speaker_pop_bindings"))
            .count(),
        50,
        "every insert checks its speaker target, and nothing else does:\n{}",
        logs.text()
    );
    drop(guard);

    let repo = Repository::new(pool.clone());
    let mut rows = Vec::new();
    for index in 1..=3 {
        let row = blackhole(&format!("198.51.102.{index}"), false);
        repo.insert_mitigation(&row).await.unwrap();
        let stored = repo
            .get_mitigation(row.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        let request =
            crate::domain::safelisted_withdrawal_request(&stored, false, Some(&binding)).unwrap();
        rows.push((stored, request));
    }
    let [
        (pending_stored, pending_request),
        (bad_target_stored, mut bad_target_request),
        (good_stored, good_request),
    ]: [(Mitigation, WithdrawalRequest); 3] = rows.try_into().unwrap();
    repo.begin_withdrawal(&pending_request, None).await.unwrap();
    bad_target_request.target_id = Some(Uuid::new_v4());
    let outcome = repo
        .begin_safelisted_withdrawals(&[pending_request, bad_target_request, good_request], None)
        .await
        .unwrap();
    assert_eq!(
        outcome
            .stored
            .iter()
            .map(|request| request.mitigation_id)
            .collect::<Vec<_>>(),
        vec![good_stored.mitigation_id],
        "{:?}",
        outcome.conflicts
    );
    let conflicts: Vec<(Uuid, String)> = outcome
        .conflicts
        .iter()
        .map(|conflict| (conflict.mitigation_id, conflict.message.clone()))
        .collect();
    assert!(
        conflicts.contains(&(
            pending_stored.mitigation_id,
            "mitigation already has a pending withdrawal".into()
        )),
        "{conflicts:?}"
    );
    assert!(
        conflicts.contains(&(
            bad_target_stored.mitigation_id,
            "mitigation or speaker target changed before withdrawal was persisted".into()
        )),
        "{conflicts:?}"
    );
    let pending = pending_ids(&pool).await;
    assert!(
        pending.contains(&pending_stored.mitigation_id),
        "{pending:?}"
    );
    assert!(pending.contains(&good_stored.mitigation_id), "{pending:?}");
    assert!(
        !pending.contains(&bad_target_stored.mitigation_id),
        "{pending:?}"
    );
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_leaves_rule_with_another_active_owner() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker.clone());
    let app = router(&state);
    let repo = Repository::new(pool.clone());
    let mut canonical = flowspec("2001:db8::1");
    canonical.match_criteria.dst_prefix = "2001:db8::/64".into();
    canonical.scope_hash = canonical.match_criteria.scope_hash_for(ActionType::Discard);
    let mut expanded = flowspec("2001:db8::1");
    expanded.match_criteria.dst_prefix = "2001:0DB8:0:0:0:0:0:0/64".into();
    expanded.scope_hash = expanded.match_criteria.scope_hash_for(ActionType::Discard);
    assert_ne!(canonical.scope_hash, expanded.scope_hash);
    assert_eq!(
        crate::domain::mitigation_rule(&canonical)
            .unwrap()
            .nlri_hash(),
        crate::domain::mitigation_rule(&expanded)
            .unwrap()
            .nlri_hash()
    );
    repo.insert_mitigation(&canonical).await.unwrap();
    repo.insert_mitigation(&expanded).await.unwrap();
    let (logs, _capture) = capture_timeouts();
    let (status, body) = add_safelist(&app, "2001:db8::1/128").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let error = body["withdrawal_error"].as_str().unwrap_or_default();
    assert!(error.contains("another active owner"), "{body}");
    assert_left_out_once(&logs, &[&canonical, &expanded]);
    for owner in [&canonical, &expanded] {
        assert!(error.contains(&owner.mitigation_id.to_string()), "{body}");
        assert_eq!(row_status(&pool, owner.mitigation_id).await, "active");
    }
    assert!(pending_ids(&pool).await.is_empty());
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_batch_lost_commit_reply_keeps_durable_intent_and_logs_two_errors() {
    // Changes synchronous_standby_names for the whole server; keep its own server.
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres_own().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker.clone());
    let app = router(&state);
    let row = blackhole("203.0.113.10", false);
    live(&Repository::new(pool.clone()), &speaker, &row).await;
    // The safelist upsert commits before the withdrawal batch; keep that first
    // transaction from waiting on the standby so only the batch commit does.
    sqlx::raw_sql(
        "CREATE FUNCTION keep_safelist_insert_async() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM set_config('synchronous_commit', 'off', true); RETURN NEW; END $$;
         CREATE TRIGGER keep_safelist_insert_async BEFORE INSERT OR UPDATE ON safelist
           FOR EACH ROW EXECUTE FUNCTION keep_safelist_insert_async();",
    )
    .execute(&pool)
    .await
    .unwrap();
    configure_synchronous_standby(
        &pool,
        "ALTER SYSTEM SET synchronous_standby_names = 'prefixd_missing_standby'",
        "prefixd_missing_standby",
    )
    .await;
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(add_safelist(&app, "203.0.113.0/24"));
    let pid = tokio::select! {
        result = &mut call => panic!("batch COMMIT never waited: {result:?}"),
        pid = wait_sync_rep(&pool, SAFELIST_APP) => pid,
    };
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    let early = futures_util::poll!(&mut call);
    tokio::time::resume();
    assert!(early.is_pending(), "COMMIT was canceled: {early:?}");
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .expect("terminated batch COMMIT returns");
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(response_ids(&body).is_empty(), "{body}");
    assert!(
        body["withdrawal_error"]
            .as_str()
            .unwrap_or_default()
            .contains(
                "withdrawal recording was not confirmed, and this request attempted no deletes"
            ),
        "{body}"
    );
    wait_backend_gone(&pool, pid).await;
    let text = logs.text();
    let errors = error_lines(&logs);
    assert_eq!(errors.len(), 2, "{text}");
    assert_ne!(errors[0], errors[1], "{text}");
    assert!(
        errors.iter().any(|line| {
            line.contains("database commit outcome unknown")
                && line.contains("operation=\"begin_safelisted_withdrawals\"")
                && line.contains("phase=\"commit\"")
        }),
        "{text}"
    );
    assert!(
        errors
            .iter()
            .any(|line| line.contains("failed to record safelisted withdrawals")),
        "{text}"
    );
    assert!(
        !text.contains("database work timed out before commit"),
        "{text}"
    );
    assert!(
        Repository::new(pool.clone())
            .list_safelist()
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.prefix == "203.0.113.0/24")
    );
    assert_eq!(pending_ids(&pool).await, vec![row.mitigation_id]);
    assert_eq!(row_status(&pool, row.mitigation_id).await, "active");
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    configure_synchronous_standby(&pool, "ALTER SYSTEM RESET synchronous_standby_names", "").await;
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_batch_lost_fence_does_not_log_an_error() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker.clone());
    let app = router(&state);
    let row = blackhole("203.0.113.10", false);
    live(&Repository::new(pool.clone()), &speaker, &row).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_batch_fence() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(742, 81); RETURN NEW; END $$;
         CREATE TRIGGER hold_batch_fence BEFORE INSERT ON withdrawal_requests
           FOR EACH ROW EXECUTE FUNCTION hold_batch_fence();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut blocker = pool.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(742, 81)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(add_safelist(&app, "203.0.113.0/24"));
    tokio::select! {
        result = &mut call => panic!("batch insert never blocked: {result:?}"),
        _ = wait_on_lock(
            &pool,
            blocker_pid,
            SAFELIST_APP,
            "%INSERT INTO withdrawal_requests%",
        ) => {}
    }
    state.fence.set(false);
    state.fence.set(true);
    blocker.commit().await.unwrap();
    let (status, body) = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .expect("lost-fence batch returns");
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(
        body["withdrawal_error"]
            .as_str()
            .unwrap_or_default()
            .contains(
                "withdrawal recording was not confirmed, and this request attempted no deletes"
            ),
        "{body}"
    );
    assert!(error_lines(&logs).is_empty(), "{}", logs.text());
    assert!(pending_ids(&pool).await.is_empty());
    assert_eq!(row_status(&pool, row.mitigation_id).await, "active");
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    assert!(
        Repository::new(pool.clone())
            .list_safelist()
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.prefix == "203.0.113.0/24")
    );
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_delete_refuses_standby_and_keeps_the_entry() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    Repository::new(pool.clone())
        .insert_safelist("203.0.113.10/32", "seed", Some("seed"))
        .await
        .unwrap();
    let state = state(&single, speaker)
        .with_fence(Arc::new(crate::fence::ControllerFence::new(false)))
        .unwrap();
    let app = router(&state);
    let (add_status, add_body) = add_safelist(&app, "203.0.113.99/32").await;
    assert_eq!(add_status, StatusCode::SERVICE_UNAVAILABLE, "{add_body}");
    let (status, body) = delete_safelist(&app, "203.0.113.10/32").await;
    assert_eq!(status, add_status);
    assert_eq!(body, add_body);
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("standby")),
        "{body}"
    );
    let direct = crate::api::handlers::remove_safelist(
        axum::extract::State(state.clone()),
        crate::api::auth::AuthPrincipal(Some(crate::api::auth::Principal::Operator(
            crate::domain::Operator {
                operator_id: Uuid::nil(),
                username: "admin".into(),
                password_hash: Default::default(),
                role: crate::domain::OperatorRole::Admin,
                created_at: chrono::Utc::now(),
                created_by: None,
                last_login_at: None,
            },
            crate::api::auth::Credential::Anonymous,
        ))),
        crate::api::error::Path("203.0.113.10/32".into()),
    )
    .await;
    match direct {
        Ok(_) => panic!("handler deleted a safelist entry on standby"),
        Err(status) => assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE),
    }
    assert!(
        Repository::new(pool.clone())
            .is_safelisted("203.0.113.10")
            .await
            .unwrap()
    );
    let audit: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'safelist_remove'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audit, 0);
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_delete_lost_fence_before_commit_keeps_the_entry() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker);
    let app = router(&state);
    Repository::new(pool.clone())
        .insert_safelist("203.0.113.12/32", "seed", Some("seed"))
        .await
        .unwrap();
    let mut blocker = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let delete_app = app.clone();
    let call = tokio::spawn(async move { delete_safelist(&delete_app, "203.0.113.12/32").await });
    wait_on_lock(&pool, pid, SAFELIST_APP, "%DELETE FROM safelist%").await;
    state.fence.set(false);
    state.fence.set(true);
    blocker.rollback().await.unwrap();
    let (status, body) = call.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        Repository::new(pool.clone())
            .is_safelisted("203.0.113.12")
            .await
            .unwrap()
    );
    let audits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'safelist_remove'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audits, 0);
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_delete_waits_for_the_lifecycle_lock() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker);
    let app = router(&state);
    Repository::new(pool.clone())
        .insert_safelist("203.0.113.10/32", "seed", Some("seed"))
        .await
        .unwrap();
    let guard = state.mitigation_lock.lock().await;
    let delete_app = app.clone();
    let delete = tokio::spawn(async move { delete_safelist(&delete_app, "203.0.113.10/32").await });
    state.safelist_delete_attempted.notified().await;
    assert!(
        futures_util::FutureExt::now_or_never(state.safelist_delete_acquired.notified()).is_none(),
        "delete acquired the lifecycle lock while the test held it"
    );
    assert!(
        Repository::new(pool.clone())
            .is_safelisted("203.0.113.10")
            .await
            .unwrap()
    );
    drop(guard);
    let (status, body) = delete.await.unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(
        !Repository::new(pool.clone())
            .is_safelisted("203.0.113.10")
            .await
            .unwrap()
    );
    let (action, actor_type, actor_id, target_type, target_id, details): (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT action, actor_type, actor_id, target_type, target_id, details_json
         FROM audit_log WHERE action = 'safelist_remove'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(action, "safelist_remove");
    assert_eq!(actor_type, "operator");
    assert_eq!(actor_id.as_deref(), Some("anonymous"));
    assert_eq!(target_type.as_deref(), Some("safelist"));
    assert_eq!(target_id.as_deref(), Some("203.0.113.10/32"));
    assert_eq!(
        serde_json::from_str::<Value>(&details).unwrap(),
        json!({"reason": null})
    );
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_add_and_delete_write_actor_prefix_and_reason_audits() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker);
    let app = router(&state);

    let (status, body) = add_safelist(&app, "203.0.113.30/32").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = delete_safelist(&app, "203.0.113.30/32").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let add: (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT action, actor_type, actor_id, target_type, target_id, details_json
             FROM audit_log WHERE action = 'safelist_add'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(add.0, "safelist_add");
    assert_eq!(add.1, "operator");
    assert_eq!(add.2.as_deref(), Some("anonymous"));
    assert_eq!(add.3.as_deref(), Some("safelist"));
    assert_eq!(add.4.as_deref(), Some("203.0.113.30/32"));
    assert_eq!(
        serde_json::from_str::<Value>(&add.5).unwrap(),
        json!({"reason": "test"})
    );

    let remove: (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT action, actor_type, actor_id, target_type, target_id, details_json
             FROM audit_log WHERE action = 'safelist_remove'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remove.0, "safelist_remove");
    assert_eq!(remove.1, "operator");
    assert_eq!(remove.2.as_deref(), Some("anonymous"));
    assert_eq!(remove.3.as_deref(), Some("safelist"));
    assert_eq!(remove.4.as_deref(), Some("203.0.113.30/32"));
    assert_eq!(
        serde_json::from_str::<Value>(&remove.5).unwrap(),
        json!({"reason": null})
    );
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_audit_failure_rolls_back_add_and_delete() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker);
    let app = router(&state);
    let observer = Repository::new(pool.clone());
    observer
        .insert_safelist("203.0.113.41/32", "seed", Some("seed"))
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION reject_safelist_audit() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
             IF NEW.action IN ('safelist_add', 'safelist_remove') THEN
               RAISE EXCEPTION 'injected safelist audit failure';
             END IF;
             RETURN NEW;
           END $$;
         CREATE TRIGGER reject_safelist_audit BEFORE INSERT ON audit_log
           FOR EACH ROW EXECUTE FUNCTION reject_safelist_audit();",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = add_safelist(&app, "203.0.113.40/32").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "internal_error", "{body}");
    assert!(
        !body.to_string().contains("injected safelist audit failure"),
        "{body}"
    );
    assert!(!observer.is_safelisted("203.0.113.40").await.unwrap());
    let (status, body) = delete_safelist(&app, "203.0.113.41/32").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "internal_error", "{body}");
    assert!(
        !body.to_string().contains("injected safelist audit failure"),
        "{body}"
    );
    assert!(observer.is_safelisted("203.0.113.41").await.unwrap());
    let audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE action IN ('safelist_add', 'safelist_remove')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 0);

    sqlx::raw_sql(
        "DROP TRIGGER reject_safelist_audit ON audit_log;
         DROP FUNCTION reject_safelist_audit();",
    )
    .execute(&pool)
    .await
    .unwrap();
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn safelist_delete_does_not_cancel_a_saved_withdrawal() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = state(&single, speaker.clone());
    let app = router(&state);
    let row = blackhole("203.0.113.10", false);
    live(&Repository::new(pool.clone()), &speaker, &row).await;
    let key = crate::domain::blackhole_rule(&row)
        .unwrap()
        .route()
        .unwrap()
        .prefix();
    // The speaker removes the route but the reply is lost, so only the saved
    // withdrawal keeps reconciliation from adding it back.
    speaker.withdraw_fault.store(2, SeqCst);

    let (status, body) = add_safelist(&app, "203.0.113.0/24").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body["withdrawal_error"].is_string(), "{body}");
    assert_eq!(pending_ids(&pool).await, vec![row.mitigation_id]);
    assert!(
        Repository::new(pool.clone())
            .is_safelisted("203.0.113.10")
            .await
            .unwrap()
    );

    let (status, body) = delete_safelist(&app, "203.0.113.0/24").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(
        !Repository::new(pool.clone())
            .is_safelisted("203.0.113.10")
            .await
            .unwrap()
    );
    assert_eq!(pending_ids(&pool).await, vec![row.mitigation_id]);
    assert_eq!(row_status(&pool, row.mitigation_id).await, "active");

    assert!(speaker.routes().await.iter().all(|r| r.prefix() != key));
    let adds_before = speaker.all_adds();

    speaker.withdraw_fault.store(0, SeqCst);
    crate::scheduler::ReconciliationLoop::new(
        state.repo.clone(),
        state.announcer.clone(),
        30,
        false,
        state.fence.clone(),
    )
    .with_app_state(state.clone())
    .reconcile()
    .await
    .unwrap();
    assert_eq!(
        speaker.all_adds(),
        adds_before,
        "reconcile announced a route after the safelist delete"
    );
    assert!(
        speaker.routes().await.iter().all(|r| r.prefix() != key),
        "reconcile put {key} back on the speaker"
    );
    assert_eq!(row_status(&pool, row.mitigation_id).await, "withdrawn");
    assert!(pending_ids(&pool).await.is_empty());
    assert_eq!(speaker.deletes.load(SeqCst), 2);
    let remove_audit: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'safelist_remove'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remove_audit, 1);
    original_pool_settings(&single).await;
}

const RELOAD_ALERTING: &str = "destinations: []\n";

fn reload_state(
    pool: &PgPool,
    speaker: Arc<FaultyBlackholes>,
    running_inventory: Inventory,
    disk_inventory: &Inventory,
) -> (tempfile::TempDir, Arc<AppState>) {
    let mut settings = settings();
    settings.alerting = Default::default();
    let books = include_str!("../../configs/playbooks.yaml");
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [
        ("prefixd.yaml", serde_saphyr::to_string(&settings).unwrap()),
        (
            "inventory.yaml",
            serde_saphyr::to_string(disk_inventory).unwrap(),
        ),
        ("playbooks.yaml", books.into()),
        ("alerting.yaml", RELOAD_ALERTING.into()),
    ] {
        std::fs::write(dir.path().join(name), content).unwrap();
    }
    let state = AppState::new(
        settings,
        running_inventory,
        Playbooks::from_yaml(books).unwrap(),
        Arc::new(Repository::new(pool.clone())),
        speaker,
        dir.path().to_path_buf(),
    )
    .unwrap();
    (dir, state)
}

async fn blocker_pid(blocker: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **blocker)
        .await
        .unwrap()
}

#[tokio::test]
async fn reload_blocked_on_safelist_does_not_hold_config_readers() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let inventory = inventory();
    let (_dir, state) = reload_state(&single, speaker, inventory.clone(), &inventory);

    let mut blocker = pool.begin().await.unwrap();
    let pid = blocker_pid(&mut blocker).await;
    sqlx::query("LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();

    let mut reload = std::pin::pin!(state.reload_config());
    tokio::select! {
        result = &mut reload => panic!("reload never blocked on the safelist read: {result:?}"),
        _ = wait_on_lock(&pool, pid, SAFELIST_APP, "%FROM safelist%") => {}
    }

    // A ban waits for the lifecycle turn. Config readers and alert queueing
    // must still work, and health must answer with unknown coverage.
    let app = router(&state);
    let mut ban = std::pin::pin!(post_json(
        &app,
        "/v1/events",
        json!({
            "event_id": "queued-ban", "source": "detector-a", "timestamp": chrono::Utc::now(),
            "victim_ip": "203.0.113.10", "vector": "udp_flood", "top_dst_ports": [53],
            "pps": 50000, "confidence": 0.9
        })
    ));
    assert!(state.mitigation_lock.try_lock().is_err());
    assert!(futures_util::poll!(ban.as_mut()).is_pending());
    let get = async |path: &'static str| {
        let request = Request::get(path).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        serde_json::from_slice::<Value>(&to_bytes(response.into_body(), 1 << 20).await.unwrap())
            .unwrap()
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        for path in [
            "/v1/config/inventory",
            "/v1/config/playbooks",
            "/v1/config/alerting",
            "/v1/config/correlation",
            "/v1/config/settings",
        ] {
            get(path).await;
        }
        let alerts = state.alerting.read().await;
        alerts.notify(crate::alerting::Alert::test_alert());
        assert_eq!(alerts.lock_notified().len(), 1);
    })
    .await
    .expect("configuration or alert queue blocked by reload");

    // The only connection is busy. Drive health's three-second observation
    // deadline, then the rest of the five-second lifecycle read budget.
    let mut health = std::pin::pin!(get("/v1/health/detail"));
    tokio::time::pause();
    assert!(futures_util::poll!(health.as_mut()).is_pending());
    tokio::time::advance(Duration::from_millis(3001)).await;
    let detail = tokio::time::timeout(Duration::from_millis(500), health)
        .await
        .expect("health waited for reload");
    tokio::time::resume();
    assert_eq!(detail.get("protection_warnings"), Some(&Value::Null));
    assert!(futures_util::poll!(reload.as_mut()).is_pending());
    assert!(futures_util::poll!(ban.as_mut()).is_pending());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    let result = futures_util::poll!(reload.as_mut());
    tokio::time::resume();
    assert!(
        matches!(
            result,
            std::task::Poll::Ready(Err(crate::ReloadError::Internal(
                PrefixdError::StorageUnavailable
            )))
        ),
        "{result:?}"
    );
    blocker.rollback().await.unwrap();
    let (status, body) = tokio::time::timeout(Duration::from_secs(5), ban)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(body["mitigation_id"].is_string(), "{body}");
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn reload_reads_inventory_before_waiting_for_the_lifecycle_lock() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let inventory = inventory();
    let (dir, state) = reload_state(&single, speaker, inventory.clone(), &inventory);

    let held = state.mitigation_lock.lock().await;
    std::fs::write(dir.path().join("inventory.yaml"), "customers: [\n").unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), state.reload_config()).await;
    drop(held);
    match result {
        Ok(Err(crate::ReloadError::Invalid { file, .. })) => {
            assert_eq!(file, "inventory.yaml")
        }
        Ok(Ok(report)) => panic!("invalid inventory reloaded: {report:?}"),
        Ok(Err(error)) => panic!("unexpected reload error: {error:?}"),
        Err(_) => panic!("reload waited for the lifecycle lock before reading inventory.yaml"),
    }
    assert_eq!(
        state.inventory.read().await.customers[0].prefixes,
        inventory.customers[0].prefixes
    );
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn reload_publishes_inventory_read_before_a_safelist_wait() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let approved = inventory();
    let (dir, state) = reload_state(&single, speaker, Inventory::new(vec![]), &approved);

    let mut blocker = pool.begin().await.unwrap();
    let pid = blocker_pid(&mut blocker).await;
    sqlx::query("LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();

    let mut reload = std::pin::pin!(state.reload_config());
    tokio::select! {
        result = &mut reload => panic!("reload never blocked on the safelist read: {result:?}"),
        _ = wait_on_lock(&pool, pid, SAFELIST_APP, "%FROM safelist%") => {}
    }
    // The reload already read inventory.yaml. Reopening it at publish would
    // fail on this unparsable content instead of publishing the reviewed bytes.
    std::fs::write(dir.path().join("inventory.yaml"), "customers: [\n").unwrap();

    blocker.rollback().await.unwrap();
    let report = reload
        .await
        .expect("reload publishes the inventory bytes read before the wait");
    assert!(report.reloaded.contains(&"inventory".to_string()));
    let live = state.inventory.read().await;
    assert_eq!(live.customers.len(), 1);
    assert_eq!(live.customers[0].customer_id, "owner");
    assert_eq!(live.customers[0].prefixes, approved.customers[0].prefixes);
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn reload_answer_is_bounded_when_the_audit_log_is_locked() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, SAFELIST_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let inventory = inventory();
    let (_dir, state) = reload_state(&single, speaker, inventory.clone(), &inventory);
    let app = router(&state);

    let mut blocker = pool.begin().await.unwrap();
    let pid = blocker_pid(&mut blocker).await;
    sqlx::query("LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();

    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post_json(&app, "/v1/config/reload", json!({})));
    tokio::select! {
        result = &mut call => panic!("audit insert never blocked: {result:?}"),
        _ = wait_on_lock(&pool, pid, SAFELIST_APP, "%INSERT INTO audit_log%") => {}
    }
    let (status, body) = match tokio::time::timeout(Duration::from_secs(3), &mut call).await {
        Ok(answer) => answer,
        Err(_) => panic!("reload answer waited on the locked audit_log"),
    };
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["reloaded"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == "inventory"),
        "{body}"
    );
    assert!(
        logs.text().contains("configuration reload audit timed out"),
        "{}",
        logs.text()
    );

    // The cancelled write must return its session even before the blocker releases.
    original_pool_settings(&single).await;
    blocker.rollback().await.unwrap();
}
