//! Database failures keep the database's own error text in the controller log
//! and out of normal, batch, signal and status-only API answers, with one log
//! line each.
mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use common::TestContext;
use common::log_capture::CapturedLogs;
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::MockAnnouncer,
    config::{OperationMode, Playbooks, Settings},
    correlation::{WebhookAdapter, WebhookAuth, WebhookFieldMap},
    domain::{ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent},
    observability::CreationActor,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const PUBLIC: &str =
    "The database could not complete the request; check the current state before retrying.";

fn state_with(
    ctx: &TestContext,
    tweak: impl FnOnce(&mut Settings),
    playbooks: Playbooks,
) -> Arc<AppState> {
    let mut settings = ctx.state.settings.clone();
    settings.mode = OperationMode::Enforced;
    tweak(&mut settings);
    AppState::new(
        settings,
        common::test_inventory(),
        playbooks,
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
}

fn trained_state(ctx: &TestContext) -> Arc<AppState> {
    state_with(ctx, |_| {}, common::test_playbooks())
}

fn trained_router(ctx: &TestContext) -> Router {
    create_test_router(trained_state(ctx))
}

async fn fail_mitigation_insert(ctx: &TestContext, marker: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION reject_mitigation_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '{marker}' USING ERRCODE = '42501'; END $$; CREATE TRIGGER reject_mitigation_insert BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION reject_mitigation_insert();"
    )))
    .execute(&ctx.pool)
    .await
    .unwrap();
}

async fn fail_mitigation_insert_by_rule(ctx: &TestContext, source: &str, fragment: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION reject_mitigation_by_rule() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.match_json LIKE '%fragment%' THEN RAISE EXCEPTION '{fragment}' USING ERRCODE = '42501'; ELSE RAISE EXCEPTION '{source}' USING ERRCODE = '42501'; END IF; END $$; CREATE TRIGGER reject_mitigation_by_rule BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION reject_mitigation_by_rule();"
    )))
    .execute(&ctx.pool)
    .await
    .unwrap();
}

/// The first lookup raises `first`, every later one `second`. A ban's reads are
/// read-only transactions, so a session advisory lock marks the first call: it
/// is no write, it outlives the rollback and every connection can see it.
async fn fail_owner_lookups(ctx: &TestContext, first: &str, second: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE withdrawal_requests RENAME TO withdrawal_requests_real; \
         CREATE FUNCTION fail_owner_lookup() RETURNS SETOF withdrawal_requests_real LANGUAGE plpgsql AS $$ \
         BEGIN \
           IF EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND classid = 743 AND objid = 9 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) THEN \
             RAISE EXCEPTION '{second}' USING ERRCODE = '42501'; \
           END IF; \
           PERFORM pg_advisory_lock(743, 9); \
           RAISE EXCEPTION '{first}' USING ERRCODE = '42501'; \
           RETURN QUERY SELECT * FROM withdrawal_requests_real; \
         END $$; \
         CREATE VIEW withdrawal_requests AS SELECT * FROM fail_owner_lookup();"
    )))
    .execute(&ctx.pool)
    .await
    .unwrap();
}

async fn fail_table_reads(ctx: &TestContext, table: &str, marker: &str) {
    let real = format!("{table}_real");
    let function = format!("fail_{table}_read");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {table} RENAME TO {real}; \
         CREATE FUNCTION {function}() RETURNS SETOF {real} LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '{marker}' USING ERRCODE = '42501'; RETURN QUERY SELECT * FROM {real}; END $$; \
         CREATE VIEW {table} AS SELECT * FROM {function}();"
    )))
    .execute(&ctx.pool)
    .await
    .unwrap();
}

async fn send(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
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
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn get(app: &Router, path: &str) -> (StatusCode, String) {
    let response = app
        .clone()
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn capture() -> (CapturedLogs, tracing::subscriber::DefaultGuard) {
    let logs = CapturedLogs::default();
    let guard = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    (logs, guard)
}

fn event(id: &str) -> Value {
    json!({
        "event_id": id,
        "timestamp": "2026-12-20T00:00:00Z",
        "source": "db-error-test",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 1_000_000_000,
        "pps": 100_000,
        "top_dst_ports": [53],
        "confidence": 0.95
    })
}

fn assert_seeded_text(body: &Value, marker: &str) {
    assert!(!body.to_string().contains(marker), "{body}");
    assert!(body.to_string().contains(PUBLIC), "{body}");
}

fn assert_logged_once(logs: &CapturedLogs, marker: &str) {
    let text = logs.text();
    assert_eq!(text.matches(marker).count(), 1, "{text}");
    assert!(text.contains("database error:"), "{text}");
}

async fn wait_for_lock_waiter(pool: &PgPool, query: &str) {
    let waiting = async {
        loop {
            let waiter: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1 AND pid <> pg_backend_pid() AND datname = current_database() LIMIT 1",
            )
            .bind(query)
            .fetch_optional(pool)
            .await
            .unwrap();
            if waiter.is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the request waits on the database lock");
}

#[tokio::test]
async fn normal_route_database_error_text_is_in_the_log_once_not_the_answer() {
    let ctx = TestContext::new().await;
    let app = trained_router(&ctx);
    const MARKER: &str = "seeded driver normal response detail";
    fail_mitigation_insert(&ctx, MARKER).await;
    let (logs, _capture) = capture();
    let (status, body) = send(&app, "/v1/events", event("normal-db-error")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], PUBLIC, "{body}");
    assert_seeded_text(&body, MARKER);
    assert_logged_once(&logs, MARKER);
}

#[tokio::test]
async fn batch_item_database_error_text_is_in_the_log_once_not_the_answer() {
    let ctx = TestContext::new().await;
    let app = trained_router(&ctx);
    const MARKER: &str = "seeded driver batch item detail";
    fail_mitigation_insert(&ctx, MARKER).await;
    let (logs, _capture) = capture();
    let (status, body) = send(
        &app,
        "/v1/events/batch",
        json!({"events": [event("batch-db-error")]}),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    assert_eq!(body["results"][0]["error"], PUBLIC, "{body}");
    assert_seeded_text(&body, MARKER);
    assert_logged_once(&logs, MARKER);
}

#[tokio::test]
async fn signal_item_database_error_text_is_in_the_log_once_not_the_answer() {
    let ctx = TestContext::new().await;
    let app = trained_router(&ctx);
    const MARKER: &str = "seeded driver signal item detail";
    fail_mitigation_insert(&ctx, MARKER).await;
    let (logs, _capture) = capture();
    let (status, body) = send(
        &app,
        "/v1/signals/alertmanager",
        json!({
            "version": "4",
            "status": "firing",
            "alerts": [{
                "status": "firing",
                "labels": {
                    "victim_ip": "203.0.113.10",
                    "vector": "udp_flood",
                    "severity": "critical",
                    "alertname": "DDoS_Alert"
                },
                "annotations": {"bps": "100000000", "pps": "50000"},
                "startsAt": "2026-12-20T00:00:00Z",
                "endsAt": "0001-01-01T00:00:00Z",
                "fingerprint": "db-signal-error"
            }],
            "groupLabels": {"alertname": "udp_flood"},
            "commonLabels": {},
            "commonAnnotations": {},
            "externalURL": "http://alertmanager.example.com"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["results"][0]["error"], PUBLIC, "{body}");
    assert_seeded_text(&body, MARKER);
    assert_logged_once(&logs, MARKER);
}

#[tokio::test]
async fn webhook_item_database_error_text_is_in_the_log_once_not_the_answer() {
    let ctx = TestContext::new().await;
    let state = trained_state(&ctx);
    {
        let mut config = state.correlation_config.write().await;
        config.webhook_adapters.push(WebhookAdapter {
            name: "db-error-hook".into(),
            description: "test".into(),
            enabled: true,
            auth: WebhookAuth::None,
            root_path: None,
            fields: WebhookFieldMap {
                victim_ip: "$.ip".into(),
                vector: Some("$.vector".into()),
                timestamp: None,
                bps: Some("$.bps".into()),
                pps: Some("$.pps".into()),
                confidence: Some("$.score".into()),
                source_id: Some("$.id".into()),
                top_dst_ports: None,
                top_src_ports: None,
                action: None,
            },
            vector_map: Default::default(),
            default_vector: None,
            confidence_scale: None,
            source_id_prefix: None,
            transforms: Default::default(),
        });
    }
    let app = create_test_router(state);
    const MARKER: &str = "seeded driver webhook item detail";
    fail_mitigation_insert(&ctx, MARKER).await;
    let (logs, _capture) = capture();
    let (status, body) = send(
        &app,
        "/v1/signals/webhook/db-error-hook",
        json!({
            "id": "webhook-db-error",
            "ip": "203.0.113.10",
            "vector": "udp_flood",
            "score": 0.95,
            "bps": 1_000_000_000,
            "pps": 100_000
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["results"][0]["error"], PUBLIC, "{body}");
    assert_seeded_text(&body, MARKER);
    assert_logged_once(&logs, MARKER);
}

#[tokio::test]
async fn multi_rule_ban_logs_each_database_error_once() {
    let ctx = TestContext::new().await;
    let mut playbooks = common::test_playbooks();
    let multi = Playbooks::from_yaml(
        r#"
playbooks:
  - name: multi-rule-db-error
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 120
        rules:
          - match: { src_ports: from_event }
            action: discard
          - match: { fragment: non_first }
            action: discard
"#,
    )
    .unwrap();
    playbooks.playbooks.extend(multi.playbooks);
    let state = state_with(
        &ctx,
        |settings| settings.guardrails.allow_fragment_match = true,
        playbooks,
    );
    let app = create_test_router(state);
    const SOURCE: &str = "seeded multi-rule source database detail";
    const FRAGMENT: &str = "seeded multi-rule fragment database detail";
    fail_mitigation_insert_by_rule(&ctx, SOURCE, FRAGMENT).await;
    let (logs, _capture) = capture();
    let (status, body) = send(
        &app,
        "/v1/events",
        json!({
            "event_id": "multi-rule-db-error",
            "timestamp": "2026-12-20T00:00:00Z",
            "source": "multi-rule-test",
            "victim_ip": "203.0.113.10",
            "vector": "udp_amplification",
            "bps": 1_000_000_000,
            "pps": 100_000,
            "top_dst_ports": [53],
            "top_src_ports": [53],
            "confidence": 0.95
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], PUBLIC, "{body}");
    for marker in [SOURCE, FRAGMENT] {
        assert!(!body.to_string().contains(marker), "{body}");
        assert_logged_once(&logs, marker);
    }
}

#[tokio::test]
async fn guardrail_quota_read_failure_is_logged_once_for_one_rule() {
    let ctx = TestContext::new().await;
    let app = trained_router(&ctx);
    const MARKER: &str = "seeded driver guardrail quota read detail";
    fail_table_reads(&ctx, "scrubber_diversions", MARKER).await;
    let (logs, _capture) = capture();
    let (status, body) = send(&app, "/v1/events", event("quota-one-rule")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_seeded_text(&body, MARKER);
    assert_logged_once(&logs, MARKER);
    let text = logs.text();
    assert!(!text.contains("guardrail rejected mitigation"), "{text}");
}

#[tokio::test]
async fn guardrail_quota_read_failure_is_logged_once_for_each_failing_rule() {
    let ctx = TestContext::new().await;
    let mut playbooks = common::test_playbooks();
    let multi = Playbooks::from_yaml(
        r#"
playbooks:
  - name: quota-multi-rule
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 120
        rules:
          - match: { src_ports: from_event }
            action: discard
          - match: { fragment: non_first }
            action: discard
"#,
    )
    .unwrap();
    playbooks.playbooks.extend(multi.playbooks);
    let state = state_with(
        &ctx,
        |settings| settings.guardrails.allow_fragment_match = true,
        playbooks,
    );
    let app = create_test_router(state);
    const MARKER: &str = "seeded driver multi-rule guardrail quota detail";
    fail_table_reads(&ctx, "scrubber_diversions", MARKER).await;
    let (logs, _capture) = capture();
    let (status, body) = send(
        &app,
        "/v1/events",
        json!({
            "event_id": "quota-multi-rule",
            "timestamp": "2026-12-20T00:00:00Z",
            "source": "quota-multi-test",
            "victim_ip": "203.0.113.10",
            "vector": "udp_amplification",
            "bps": 1_000_000_000,
            "pps": 100_000,
            "top_dst_ports": [53],
            "top_src_ports": [53],
            "confidence": 0.95
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_seeded_text(&body, MARKER);
    let text = logs.text();
    assert_eq!(text.matches(MARKER).count(), 2, "{text}");
    assert!(!text.contains("guardrail rejected mitigation"), "{text}");
}

#[tokio::test]
async fn all_failed_owner_lookups_log_each_database_error_once() {
    let ctx = TestContext::new().await;
    let mut playbooks = common::test_playbooks();
    let multi = Playbooks::from_yaml(
        r#"
playbooks:
  - name: owner-lookup-db-error
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 120
        rules:
          - match: { src_ports: from_event }
            action: discard
          - match: { fragment: non_first }
            action: discard
"#,
    )
    .unwrap();
    playbooks.playbooks.extend(multi.playbooks);
    let state = state_with(
        &ctx,
        |settings| settings.guardrails.allow_fragment_match = true,
        playbooks,
    );
    let app = create_test_router(state);
    const FIRST: &str = "seeded first owner lookup database detail";
    const SECOND: &str = "seeded second owner lookup database detail";
    fail_owner_lookups(&ctx, FIRST, SECOND).await;
    let (logs, _capture) = capture();
    let (status, body) = send(
        &app,
        "/v1/events",
        json!({
            "event_id": "owner-lookup-db-error",
            "timestamp": "2026-12-20T00:00:00Z",
            "source": "owner-lookup-test",
            "victim_ip": "203.0.113.10",
            "vector": "udp_amplification",
            "bps": 1_000_000_000,
            "pps": 100_000,
            "top_dst_ports": [53],
            "top_src_ports": [53],
            "confidence": 0.95
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], PUBLIC, "{body}");
    for marker in [FIRST, SECOND] {
        assert!(!body.to_string().contains(marker), "{body}");
        assert_logged_once(&logs, marker);
    }
}

/// FastNetMon's own JSON without an `attack_uuid` has no event ID to
/// deduplicate by. Its resend after the `503` still leaves one rule.
#[tokio::test]
async fn fastnetmon_ban_database_error_is_retryable_without_an_event_id() {
    let ctx = TestContext::new().await;
    let app = trained_router(&ctx);
    const MARKER: &str = "seeded driver fastnetmon detail";
    fail_mitigation_insert(&ctx, MARKER).await;
    let (logs, _capture) = capture();
    let ban = json!({
        "action": "ban",
        "ip": "203.0.113.10",
        "attack_details": { "incoming_udp_pps": 500_000, "total_incoming_pps": 500_000 }
    });
    let (status, body) = send(&app, "/v1/signals/fastnetmon", ban.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_seeded_text(&body, MARKER);
    assert_logged_once(&logs, MARKER);
    sqlx::raw_sql("DROP TRIGGER reject_mitigation_insert ON mitigations")
        .execute(&ctx.pool)
        .await
        .unwrap();
    for answered in ["accepted", "extended"] {
        let (status, body) = send(&app, "/v1/signals/fastnetmon", ban.clone()).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["status"], answered, "{body}");
    }
    assert_eq!(ctx.repo.count_active_global().await.unwrap(), 1);
}

#[tokio::test]
async fn scrubber_read_database_error_text_is_in_the_log_once_not_the_answer() {
    let ctx = TestContext::new().await;
    let app = trained_router(&ctx);
    const MARKER: &str = "seeded driver scrubber read detail";
    fail_table_reads(&ctx, "scrubber_diversions", MARKER).await;
    let (logs, _capture) = capture();
    let (status, body) = get(&app, "/v1/diversions").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(!body.contains(MARKER), "{body}");
    assert!(
        body.contains("scrubber operation could not be confirmed"),
        "{body}"
    );
    assert_logged_once(&logs, MARKER);
}

#[tokio::test]
async fn status_only_read_database_error_text_is_in_the_log_once() {
    let ctx = TestContext::new().await;
    let app = trained_router(&ctx);
    const MARKER: &str = "seeded driver status-only read detail";
    fail_table_reads(&ctx, "safelist", MARKER).await;
    let (logs, _capture) = capture();
    let (status, body) = get(&app, "/v1/safelist").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["code"], "internal_error", "{body}");
    assert!(!body.contains(MARKER), "{body}");
    assert_logged_once(&logs, MARKER);
}

#[tokio::test]
async fn budget_timeout_on_http_route_logs_one_line() {
    let ctx = TestContext::new().await;
    let state = trained_state(&ctx);
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: state.settings.pop.clone(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.10/32".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 300,
            reason: "budget timeout".into(),
            unban_hold_seconds: 0,
        },
        "203.0.113.10".into(),
        AttackVector::UdpFlood,
    );
    mitigation.activate();
    mitigation.origin_mode = Some(OperationMode::Enforced);
    ctx.repo.insert_mitigation(&mitigation).await.unwrap();
    let app = create_test_router(state);
    let mut hold = ctx.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *hold)
        .await
        .unwrap();
    let logs = CapturedLogs::default();
    let _capture = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let call = app.clone().oneshot(
        Request::post(format!(
            "/v1/mitigations/{}/withdraw",
            mitigation.mitigation_id
        ))
        .header("content-type", "application/json")
        .body(Body::from(json!({"reason": "budget timeout"}).to_string()))
        .unwrap(),
    );
    tokio::pin!(call);
    tokio::select! {
        done = &mut call => panic!("withdrawal did not wait on the table lock: {}", done.map(|r| r.status()).unwrap_or_else(|e| panic!("{e}"))),
        _ = wait_for_lock_waiter(&ctx.pool, "%FROM mitigations WHERE mitigation_id%") => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(5)).await;
    let response = match futures_util::poll!(&mut call) {
        std::task::Poll::Ready(Ok(response)) => response,
        std::task::Poll::Ready(Err(error)) => panic!("{error}"),
        std::task::Poll::Pending => panic!("the budget did not expire after five seconds"),
    };
    tokio::time::resume();
    hold.rollback().await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = logs.text();
    let budget_lines: Vec<_> = text
        .lines()
        .filter(|line| {
            line.contains("database work timed out before commit") && line.contains("cause=")
        })
        .collect();
    assert_eq!(budget_lines.len(), 1, "{text}");
    let failed_lines: Vec<_> = text
        .lines()
        .filter(|line| line.contains("withdrawal failed"))
        .collect();
    assert_eq!(failed_lines.len(), 1, "{text}");
    assert!(
        failed_lines[0].contains(&format!("mitigation_id={}", mitigation.mitigation_id)),
        "{text}"
    );
}

fn timeout_mitigation(state: &AppState) -> Mitigation {
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: state.settings.pop.clone(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.10/32".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 300,
            reason: "admission timeout".into(),
            unban_hold_seconds: 0,
        },
        "203.0.113.10".into(),
        AttackVector::UdpFlood,
    );
    mitigation.activate();
    mitigation.origin_mode = Some(OperationMode::Enforced);
    mitigation
}

#[tokio::test]
async fn admission_lock_timeout_logs_once_with_the_mitigation_id() {
    let ctx = TestContext::new().await;
    let state = trained_state(&ctx);
    let mitigation = timeout_mitigation(&state);
    let mut hold = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(1886545528, 1903522164)")
        .execute(&mut *hold)
        .await
        .unwrap();
    let logs = CapturedLogs::default();
    let _capture = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let blackhole = Default::default();
    let actor = CreationActor::Operator("admin".into());
    let call = ctx.repo.admit_mitigation(
        &mitigation,
        &state.settings.quotas,
        &blackhole,
        &actor,
        None,
    );
    tokio::pin!(call);
    tokio::select! {
        done = &mut call => panic!("admission did not wait on the advisory lock: {done:?}"),
        _ = wait_for_lock_waiter(&ctx.pool, "%pg_advisory_xact_lock%") => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(5)).await;
    let timed_out = match futures_util::poll!(&mut call) {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => panic!("the admission timeout did not fire after five seconds"),
    };
    tokio::time::resume();
    hold.rollback().await.unwrap();
    let error = timed_out.expect_err("the admission timeout must be an error");
    assert!(
        matches!(error, prefixd::error::PrefixdError::Internal(_)),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        "internal error: mitigation admission timed out"
    );
    assert!(
        ctx.repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .is_none()
    );
    let text = logs.text();
    let lines: Vec<_> = text
        .lines()
        .filter(|line| line.contains("mitigation admission timed out"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].contains(&format!("mitigation_id={}", mitigation.mitigation_id)),
        "{text}"
    );
}

#[tokio::test]
async fn extension_lock_timeout_logs_once_with_the_mitigation_id() {
    let ctx = TestContext::new().await;
    let state = trained_state(&ctx);
    let mitigation = timeout_mitigation(&state);
    ctx.repo.insert_mitigation(&mitigation).await.unwrap();
    let mitigation = ctx
        .repo
        .get_mitigation(mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let mut extended = mitigation.clone();
    extended.expires_at += jiff::SignedDuration::from_secs(60);
    let mut hold = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT mitigation_id FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
        .bind(mitigation.mitigation_id)
        .execute(&mut *hold)
        .await
        .unwrap();
    let logs = CapturedLogs::default();
    let _capture = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let actor = CreationActor::Operator("admin".into());
    let call = ctx
        .repo
        .extend_mitigation_for_event(&mitigation, &extended, None, &actor, None);
    tokio::pin!(call);
    tokio::select! {
        done = &mut call => panic!("extension did not wait on the row lock: {done:?}"),
        _ = wait_for_lock_waiter(&ctx.pool, "%FROM mitigations WHERE mitigation_id%") => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(5)).await;
    let timed_out = match futures_util::poll!(&mut call) {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => panic!("the extension timeout did not fire after five seconds"),
    };
    tokio::time::resume();
    hold.rollback().await.unwrap();
    let error = timed_out.expect_err("the extension timeout must be an error");
    assert!(
        matches!(error, prefixd::error::PrefixdError::Internal(_)),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        "internal error: mitigation extension timed out"
    );
    let stored = ctx
        .repo
        .get_mitigation(mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.expires_at, mitigation.expires_at);
    assert_eq!(stored.updated_at, mitigation.updated_at);
    let text = logs.text();
    let lines: Vec<_> = text
        .lines()
        .filter(|line| line.contains("mitigation extension timed out"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].contains(&format!("mitigation_id={}", mitigation.mitigation_id)),
        "{text}"
    );
}
