mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::log_capture::{CapturedLogs, capture};
use common::{TestContext, test_inventory, test_playbooks};
use jiff::{SignedDuration, Timestamp};
use prefixd::AppState;
use prefixd::auth::create_auth_layer;
use prefixd::bgp::MockAnnouncer;
use prefixd::config::AuthMode;
use prefixd::db::{Repository, RepositoryTrait};
use prefixd::domain::{
    ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
    OperatorRole, WithdrawalRequest,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

async fn request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn fixture_mitigation(pop: &str, host: &str, created_at: Timestamp) -> Mitigation {
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: pop.into(),
            match_criteria: MatchCriteria {
                dst_prefix: format!("{host}/32"),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 600,
            reason: "pending fixture".into(),
            unban_hold_seconds: 0,
        },
        host.into(),
        AttackVector::UdpFlood,
    );
    mitigation.activate();
    mitigation.created_at = created_at;
    mitigation.updated_at = created_at;
    mitigation.expires_at = created_at + SignedDuration::from_secs(600);
    mitigation
}

async fn seed_pending(
    ctx: &TestContext,
    pop: &str,
    host: &str,
    created_at: Timestamp,
    requested_at: Timestamp,
    actor: &str,
    reason: &str,
) -> (Mitigation, WithdrawalRequest) {
    let mitigation = fixture_mitigation(pop, host, created_at);
    ctx.repo.insert_mitigation(&mitigation).await.unwrap();
    let stored = ctx
        .repo
        .get_mitigation(mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let mut withdrawal =
        WithdrawalRequest::new(&stored, true, "operator", actor, reason.into(), true).unwrap();
    withdrawal.requested_at = requested_at;
    let withdrawal = ctx.repo.begin_withdrawal(&withdrawal, None).await.unwrap();
    (stored, withdrawal)
}

fn by_id<'a>(body: &'a Value, id: &Uuid) -> &'a Value {
    body["mitigations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["mitigation_id"] == id.to_string())
        .unwrap_or_else(|| panic!("missing {id} in {body}"))
}

async fn explain_plan(connection: &mut sqlx::PgConnection, statement: &str) -> String {
    let plan: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
        .fetch_all(connection)
        .await
        .unwrap();
    plan.iter()
        .map(|(line,)| line.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn ids(body: &Value) -> Vec<String> {
    body["mitigations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["mitigation_id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn pending_withdrawal_shows_in_list_detail_health_and_completed_is_hidden() {
    let ctx = TestContext::new().await;
    let now = Timestamp::now();
    let (pending, pending_request) = seed_pending(
        &ctx,
        "test-pop",
        "203.0.113.10",
        now - SignedDuration::from_secs(10),
        now - SignedDuration::from_secs(92),
        "alice",
        "alice: false positive",
    )
    .await;
    let (completed, _) = seed_pending(
        &ctx,
        "test-pop",
        "203.0.113.11",
        now - SignedDuration::from_secs(20),
        now - SignedDuration::from_secs(200),
        "bob",
        "completed request",
    )
    .await;
    sqlx::query("UPDATE withdrawal_requests SET completed_at = now() WHERE mitigation_id = $1")
        .bind(completed.mitigation_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    let (other_pop, _) = seed_pending(
        &ctx,
        "other-pop",
        "203.0.113.12",
        now - SignedDuration::from_secs(30),
        now - SignedDuration::from_secs(300),
        "carol",
        "other pop",
    )
    .await;
    let app = ctx.router().await;

    let (status, body) = request(&app, "GET", "/v1/mitigations?limit=100", None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let shown = &by_id(&body, &pending.mitigation_id)["withdrawal_pending"];
    assert_eq!(
        shown,
        &json!({
            "requested_at": prefixd::time::rfc3339(pending_request.requested_at),
            "operation_id": pending_request.operation_id,
            "actor": "alice",
            "reason": "alice: false positive"
        }),
        "{shown}"
    );
    assert!(shown.get("last_error").is_none(), "{shown}");
    assert!(
        by_id(&body, &completed.mitigation_id)["withdrawal_pending"].is_null(),
        "{body}"
    );
    assert!(
        by_id(&body, &other_pop.mitigation_id)["withdrawal_pending"].is_object(),
        "{body}"
    );

    let (status, detail) = request(
        &app,
        "GET",
        &format!("/v1/mitigations/{}", pending.mitigation_id),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["withdrawal_pending"]["operation_id"],
        pending_request.operation_id.to_string()
    );
    assert!(detail["withdrawal_pending"].get("last_error").is_none());
    let (status, detail) = request(
        &app,
        "GET",
        &format!("/v1/mitigations/{}", completed.mitigation_id),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert!(detail["withdrawal_pending"].is_null(), "{detail}");

    let (status, filtered) = request(
        &app,
        "GET",
        "/v1/mitigations?status=withdrawing&pop=test-pop",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    assert_eq!(
        ids(&filtered),
        vec![pending.mitigation_id.to_string()],
        "{filtered}"
    );

    let (status, all_pops) = request(
        &app,
        "GET",
        "/v1/mitigations?status=withdrawing&limit=100",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{all_pops}");
    let mut returned = ids(&all_pops);
    returned.sort();
    let mut expected = vec![
        pending.mitigation_id.to_string(),
        other_pop.mitigation_id.to_string(),
    ];
    expected.sort();
    assert_eq!(returned, expected, "{all_pops}");

    let (status, invalid) = request(
        &app,
        "GET",
        "/v1/mitigations?status=withdrawing,bogus",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
    assert!(invalid["error"].as_str().unwrap().contains("withdrawing"));

    let (status, health) = request(&app, "GET", "/v1/health/detail", None, None).await;
    assert_eq!(status, StatusCode::OK, "{health}");
    assert_eq!(
        health["withdrawal_backlog"]["status"], "observed",
        "{health}"
    );
    assert_eq!(health["withdrawal_backlog"]["pending"], 1, "{health}");
    let age = health["withdrawal_backlog"]["oldest_age_seconds"]
        .as_f64()
        .unwrap();
    assert!((90.0..=110.0).contains(&age), "{age}");
    let (status, public) = request(&app, "GET", "/v1/health", None, None).await;
    assert_eq!(status, StatusCode::OK, "{public}");
    assert_eq!(public["status"], "ok");
    assert!(public.get("withdrawal_backlog").is_none(), "{public}");
}

#[tokio::test]
async fn withdrawing_filter_pages_in_order_without_dropping_rows() {
    let ctx = TestContext::new().await;
    let now = Timestamp::now();
    let mut expected = Vec::new();
    for index in 0..5u64 {
        let host = format!("203.0.113.{}", 40 + index);
        let (mitigation, _) = seed_pending(
            &ctx,
            "test-pop",
            &host,
            now - SignedDuration::from_secs(i64::try_from(index).unwrap() * 10),
            now - SignedDuration::from_secs(60),
            "alice",
            &format!("page {index}"),
        )
        .await;
        expected.push(mitigation.mitigation_id);
    }
    let (expired_pending, _) = seed_pending(
        &ctx,
        "test-pop",
        "203.0.113.45",
        now - SignedDuration::from_secs(60),
        now - SignedDuration::from_secs(60),
        "alice",
        "expired pending",
    )
    .await;
    expected.push(expired_pending.mitigation_id);
    sqlx::query("UPDATE mitigations SET status = 'expired' WHERE mitigation_id = $1")
        .bind(expired_pending.mitigation_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    let non_pending = fixture_mitigation(
        "test-pop",
        "203.0.113.99",
        now - SignedDuration::from_secs(1),
    );
    ctx.repo.insert_mitigation(&non_pending).await.unwrap();
    let expired_non_pending = fixture_mitigation(
        "test-pop",
        "203.0.113.98",
        now - SignedDuration::from_secs(2),
    );
    ctx.repo
        .insert_mitigation(&expired_non_pending)
        .await
        .unwrap();
    sqlx::query("UPDATE mitigations SET status = 'expired' WHERE mitigation_id = $1")
        .bind(expired_non_pending.mitigation_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    let app = ctx.router().await;

    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for page in 0..3 {
        let path = match &cursor {
            Some(cursor) => format!("/v1/mitigations?status=withdrawing&limit=2&cursor={cursor}"),
            None => "/v1/mitigations?status=withdrawing&limit=2".to_string(),
        };
        let (status, body) = request(&app, "GET", &path, None, None).await;
        assert_eq!(status, StatusCode::OK, "page {page}: {body}");
        let page_ids = ids(&body);
        assert_eq!(page_ids.len(), 2, "page {page}: {body}");
        assert_eq!(body["count"], 2, "page {page}: {body}");
        assert_eq!(body["has_more"], page < 2, "page {page}: {body}");
        seen.extend(page_ids);
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if page < 2 {
            assert!(cursor.is_some(), "page {page}: {body}");
        } else {
            assert!(cursor.is_none(), "page {page}: {body}");
        }
    }
    assert_eq!(
        seen,
        expected.iter().map(Uuid::to_string).collect::<Vec<_>>()
    );

    let (status, union) = request(
        &app,
        "GET",
        "/v1/mitigations?status=active,withdrawing&limit=100",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{union}");
    let union_ids = ids(&union);
    assert_eq!(union_ids.len(), 7, "{union}");
    assert!(
        union_ids.contains(&non_pending.mitigation_id.to_string()),
        "{union}"
    );
    assert!(
        union_ids.contains(&expired_pending.mitigation_id.to_string()),
        "{union}"
    );
    assert!(
        !union_ids.contains(&expired_non_pending.mitigation_id.to_string()),
        "{union}"
    );
}

#[tokio::test]
async fn mutation_response_omits_withdrawal_pending_while_detail_reports_null() {
    let ctx = TestContext::new().await;
    let app = ctx.router().await;
    let (status, created) = request(
        &app,
        "POST",
        "/v1/mitigations",
        None,
        Some(json!({
            "victim_ip": "203.0.113.10",
            "protocol": "udp",
            "dst_ports": [53],
            "action": "discard",
            "ttl_seconds": 120,
            "reason": "absent field fixture"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert!(
        created
            .as_object()
            .unwrap()
            .get("withdrawal_pending")
            .is_none(),
        "mutation response did not read the ledger and must omit the field: {created}"
    );
    let id = created["mitigation_id"].as_str().unwrap();
    let (status, detail) = request(&app, "GET", &format!("/v1/mitigations/{id}"), None, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert!(
        detail
            .as_object()
            .unwrap()
            .contains_key("withdrawal_pending"),
        "{detail}"
    );
    assert!(detail["withdrawal_pending"].is_null(), "{detail}");
}

#[tokio::test]
async fn failed_ledger_read_is_api_error_and_health_unknown() {
    let ctx = TestContext::new().await;
    let now = Timestamp::now();
    let (mitigation, _) = seed_pending(
        &ctx,
        "test-pop",
        "203.0.113.60",
        now - SignedDuration::from_secs(5),
        now - SignedDuration::from_secs(30),
        "alice",
        "failed read",
    )
    .await;
    sqlx::query("ALTER TABLE withdrawal_requests RENAME TO withdrawal_requests_offline")
        .execute(&ctx.pool)
        .await
        .unwrap();
    let settings = ctx.state.settings.clone();
    let pool = sqlx::PgPool::connect_with(ctx.pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool.clone()));
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let auth = create_auth_layer(
        pool.clone(),
        repo.clone(),
        state.settings.http.auth.clone(),
        false,
    )
    .await;
    let app = prefixd::api::create_router(state, auth);

    let (status, body) = request(&app, "GET", "/v1/mitigations?limit=100", None, None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let (status, body) = request(
        &app,
        "GET",
        &format!("/v1/mitigations/{}", mitigation.mitigation_id),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let (status, health) = request(&app, "GET", "/v1/health/detail", None, None).await;
    assert_eq!(status, StatusCode::OK, "{health}");
    assert_eq!(
        health["status"], "healthy",
        "an unknown backlog is not a failed active count: {health}"
    );
    assert_eq!(health["active_mitigations"], 1, "{health}");
    assert_eq!(
        health["withdrawal_backlog"],
        json!({"status": "unknown"}),
        "{health}"
    );
    assert!(
        health["withdrawal_backlog"].get("pending").is_none(),
        "{health}"
    );
    assert!(
        health["withdrawal_backlog"]
            .get("oldest_age_seconds")
            .is_none(),
        "{health}"
    );
    let (status, public) = request(&app, "GET", "/v1/health", None, None).await;
    assert_eq!(status, StatusCode::OK, "{public}");
    assert_eq!(public["status"], "ok");

    sqlx::query("ALTER TABLE withdrawal_requests_offline RENAME TO withdrawal_requests")
        .execute(&ctx.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn withdrawing_filter_works_for_every_role_and_pop_rule() {
    use argon2::{Argon2, PasswordHasher};

    let ctx = TestContext::new().await;
    let now = Timestamp::now();
    let (test_pop, test_request) = seed_pending(
        &ctx,
        "test-pop",
        "203.0.113.70",
        now - SignedDuration::from_secs(5),
        now - SignedDuration::from_secs(30),
        "alice",
        "alice: test pop",
    )
    .await;
    let (other_pop, _) = seed_pending(
        &ctx,
        "other-pop",
        "203.0.113.71",
        now - SignedDuration::from_secs(6),
        now - SignedDuration::from_secs(30),
        "alice",
        "alice: other pop",
    )
    .await;
    let hash = Argon2::default()
        .hash_password_with_salt(b"pending-role-password", b"pending-role-salt")
        .unwrap()
        .to_string();
    for (username, role) in [
        ("pending-viewer", OperatorRole::Viewer),
        ("pending-operator", OperatorRole::Operator),
        ("pending-admin", OperatorRole::Admin),
    ] {
        ctx.repo
            .create_operator(
                username,
                &hash,
                role,
                None,
                &prefixd::domain::AccessWriter::LocalCli,
            )
            .await
            .unwrap();
    }
    let mut settings = ctx.state.settings.clone();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let auth = create_auth_layer(
        ctx.pool.clone(),
        ctx.repo.clone(),
        state.settings.http.auth.clone(),
        false,
    )
    .await;
    let app = prefixd::api::create_router(state, auth);

    let (status, _) = request(
        &app,
        "GET",
        "/v1/mitigations?status=withdrawing",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for username in ["pending-viewer", "pending-operator", "pending-admin"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"username": username, "password": "pending-role-password"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{username}");
        let cookie = response.headers()[axum::http::header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let (status, body) = request(
            &app,
            "GET",
            "/v1/mitigations?status=withdrawing&pop=test-pop",
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{username}: {body}");
        assert_eq!(
            ids(&body),
            vec![test_pop.mitigation_id.to_string()],
            "{username}: {body}"
        );
        let pending = &body["mitigations"][0]["withdrawal_pending"];
        assert_eq!(
            pending["requested_at"],
            prefixd::time::rfc3339(test_request.requested_at),
            "{username}: {body}"
        );
        assert_eq!(
            pending["operation_id"],
            test_request.operation_id.to_string(),
            "{username}: {body}"
        );
        if username == "pending-viewer" {
            assert!(pending.get("actor").is_none(), "{username}: {body}");
            assert!(pending.get("reason").is_none(), "{username}: {body}");
        } else {
            assert_eq!(pending["actor"], "alice", "{username}: {body}");
            assert_eq!(pending["reason"], "alice: test pop", "{username}: {body}");
        }
        let (status, detail) = request(
            &app,
            "GET",
            &format!("/v1/mitigations/{}", test_pop.mitigation_id),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{username}: {detail}");
        let pending = &detail["withdrawal_pending"];
        assert_eq!(
            pending["requested_at"],
            prefixd::time::rfc3339(test_request.requested_at),
            "{username}: {detail}"
        );
        assert_eq!(
            pending["operation_id"],
            test_request.operation_id.to_string(),
            "{username}: {detail}"
        );
        if username == "pending-viewer" {
            assert!(pending.get("actor").is_none(), "{username}: {detail}");
            assert!(pending.get("reason").is_none(), "{username}: {detail}");
        } else {
            assert_eq!(pending["actor"], "alice", "{username}: {detail}");
            assert_eq!(pending["reason"], "alice: test pop", "{username}: {detail}");
        }
        let (status, body) = request(
            &app,
            "GET",
            "/v1/mitigations?status=withdrawing&pop=other-pop",
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{username}: {body}");
        assert_eq!(
            ids(&body),
            vec![other_pop.mitigation_id.to_string()],
            "{username}: {body}"
        );
    }
}

#[tokio::test]
async fn list_page_reads_pending_withdrawals_in_one_query() {
    use sqlx::ConnectOptions;

    let ctx = TestContext::new().await;
    let now = Timestamp::now();
    for index in 0..20u64 {
        let host = format!("198.51.100.{}", index + 1);
        seed_pending(
            &ctx,
            "test-pop",
            &host,
            now - SignedDuration::from_secs(i64::try_from(index).unwrap()),
            now - SignedDuration::from_secs(60),
            "alice",
            &format!("query {index}"),
        )
        .await;
    }
    let options = ctx
        .pool
        .connect_options()
        .as_ref()
        .clone()
        .log_statements(tracing::log::LevelFilter::Debug);
    let log_pool = sqlx::PgPool::connect_with(options).await.unwrap();
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(log_pool.clone()));
    let state = AppState::new(
        ctx.state.settings.clone(),
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let auth = create_auth_layer(
        log_pool.clone(),
        repo.clone(),
        state.settings.http.auth.clone(),
        false,
    )
    .await;
    let app = prefixd::api::create_router(state, auth);

    let logs = CapturedLogs::default();
    let guard = capture(
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(logs.clone())
            .finish(),
    );
    let (status, body) = request(
        &app,
        "GET",
        "/v1/mitigations?status=withdrawing&limit=100",
        None,
        None,
    )
    .await;
    drop(guard);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], 20, "{body}");
    let queries: Vec<String> = logs
        .text()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["target"] == "sqlx::query")
        .filter(|event| {
            let statement = event["fields"]["db.statement"].as_str().unwrap_or_default();
            // Session and sign-in cleanup runs in the background.
            !["tower_sessions", "oidc_"]
                .iter()
                .any(|table| statement.contains(table))
        })
        .map(|event| {
            format!(
                "{} {}",
                event["fields"]["summary"].as_str().unwrap_or_default(),
                event["fields"]["db.statement"].as_str().unwrap_or_default()
            )
        })
        .collect();
    assert_eq!(
        queries.len(),
        1,
        "list page issued more than one query:\n{}",
        logs.text()
    );
    assert!(
        queries[0].contains("LEFT JOIN withdrawal_requests"),
        "{}",
        logs.text()
    );
}

#[tokio::test]
async fn list_query_plan_on_million_terminal_rows_and_five_pending() {
    let ctx = TestContext::new().await;
    sqlx::raw_sql(
        r#"
        INSERT INTO mitigations (
            mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type,
            status, created_at, updated_at, expires_at, triggering_event_id, last_event_id, reason
        )
        SELECT gen_random_uuid(), 'terminal-' || lpad(g::text, 7, '0'), 'test-pop',
               '198.51.100.' || ((g % 250) + 1), 'udp_flood',
               '{"dst_prefix":"198.51.100.1/32"}', 'discard', 'withdrawn',
               now() - make_interval(secs => g), now(), now() - interval '1 hour',
               gen_random_uuid(), gen_random_uuid(), 'terminal seed'
        FROM generate_series(1, 1000000) g;
        INSERT INTO mitigations (
            mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type,
            status, created_at, updated_at, expires_at, triggering_event_id, last_event_id, reason
        )
        SELECT gen_random_uuid(), 'active-' || lpad(g::text, 5, '0'), 'test-pop',
               '198.51.100.' || ((g % 250) + 1), 'udp_flood',
               '{"dst_prefix":"198.51.100.1/32"}', 'discard', 'active',
               now() - make_interval(secs => g), now(), now() + interval '1 hour',
               gen_random_uuid(), gen_random_uuid(), 'active seed'
        FROM generate_series(1, 50) g;
        INSERT INTO withdrawal_requests (
            operation_id, mitigation_id, pop, nlri_hash, rule_json, mitigation_updated_at,
            terminal_status, actor_type, actor, reason, requested_at, speaker_delete_required
        )
        SELECT gen_random_uuid(), mitigation_id, pop, '', '{}', updated_at, 'withdrawn',
               'operator', 'alice', 'alice: plan seed',
               now() - make_interval(secs => 30), true
        FROM mitigations
        WHERE scope_hash LIKE 'active-%'
        ORDER BY scope_hash
        LIMIT 5;
        "#,
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
    sqlx::raw_sql("ANALYZE mitigations; ANALYZE withdrawal_requests;")
        .execute(&ctx.pool)
        .await
        .unwrap();

    let list_sql = r#"
        SELECT m.mitigation_id, m.scope_hash, m.pop, m.customer_id, m.service_id, m.victim_ip,
               m.vector, m.match_json, m.action_type, m.action_params_json, m.status,
               m.created_at, m.updated_at, m.expires_at, m.withdrawn_at,
               m.triggering_event_id, m.last_event_id, m.escalated_from_id, m.reason,
               m.rejection_reason, m.acknowledged_at, m.acknowledged_by, m.signal_group_id,
               m.origin_mode, m.unban_hold_requested_until, m.deferred_unban_operation_id,
               m.deferred_unban_event_id, m.deferred_unban_source,
               m.deferred_unban_actor_type, m.deferred_unban_actor, m.deferred_unban_reason,
               m.deferred_unban_at,
               w.requested_at AS pending_requested_at,
               w.operation_id AS pending_operation_id,
               w.actor AS pending_actor,
               w.reason AS pending_reason
        FROM mitigations m
        LEFT JOIN withdrawal_requests w
          ON w.mitigation_id = m.mitigation_id AND w.completed_at IS NULL
        WHERE ((NOT $13::bool AND $1::text[] IS NULL)
               OR ($1::text[] IS NOT NULL AND m.status = ANY($1))
               OR ($13::bool AND w.mitigation_id IS NOT NULL))
          AND ($2::text IS NULL OR m.customer_id = $2)
          AND ($3::text IS NULL OR m.victim_ip = $3
               OR prefixd_victim_inet(m.victim_ip) = ANY($12::inet[]))
          AND ($10::text IS NULL OR m.pop = $10)
          AND ($11::text IS NULL OR strpos(lower(m.victim_ip), lower($11)) > 0
               OR strpos(lower(m.vector), lower($11)) > 0
               OR strpos(lower(m.customer_id), lower($11)) > 0
               OR strpos(m.mitigation_id::text, lower($11)) > 0)
          AND ($4::timestamptz IS NULL OR (m.created_at, m.mitigation_id) < ($4, $9::uuid))
          AND ($5::timestamptz IS NULL OR m.created_at >= $5)
          AND ($6::timestamptz IS NULL OR m.created_at < $6)
          AND ($7::bool IS NULL OR ($7 = true AND m.acknowledged_at IS NOT NULL) OR ($7 = false AND m.acknowledged_at IS NULL))
        ORDER BY m.created_at DESC, m.mitigation_id DESC
        LIMIT $8
    "#;
    let by_end_sql = list_sql
        .replace(
            "(m.created_at, m.mitigation_id) < (",
            "(m.expires_at, m.mitigation_id) > (",
        )
        .replace(
            "m.created_at DESC, m.mitigation_id DESC",
            "m.expires_at, m.mitigation_id",
        );
    let main_sql = r#"
        SELECT mitigation_id, scope_hash, pop, customer_id, service_id, victim_ip, vector,
               match_json, action_type, action_params_json, status,
               created_at, updated_at, expires_at, withdrawn_at,
               triggering_event_id, last_event_id, escalated_from_id, reason, rejection_reason,
               acknowledged_at, acknowledged_by, signal_group_id, origin_mode,
               unban_hold_requested_until, deferred_unban_operation_id, deferred_unban_event_id,
               deferred_unban_source, deferred_unban_actor_type, deferred_unban_actor,
               deferred_unban_reason, deferred_unban_at
        FROM mitigations
        WHERE ($1::text[] IS NULL OR status = ANY($1))
          AND ($2::text IS NULL OR customer_id = $2)
          AND ($3::text IS NULL OR victim_ip = $3
               OR prefixd_victim_inet(victim_ip) = ANY($12::inet[]))
          AND ($10::text IS NULL OR pop = $10)
          AND ($11::text IS NULL OR strpos(lower(victim_ip), lower($11)) > 0
               OR strpos(lower(vector), lower($11)) > 0
               OR strpos(lower(customer_id), lower($11)) > 0
               OR strpos(mitigation_id::text, lower($11)) > 0)
          AND ($4::timestamptz IS NULL OR (created_at, mitigation_id) < ($4, $9::uuid))
          AND ($5::timestamptz IS NULL OR created_at >= $5)
          AND ($6::timestamptz IS NULL OR created_at < $6)
          AND ($7::bool IS NULL OR ($7 = true AND acknowledged_at IS NOT NULL) OR ($7 = false AND acknowledged_at IS NULL))
        ORDER BY created_at DESC, mitigation_id DESC
        LIMIT $8
    "#;
    let mut connection = ctx.pool.acquire().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "PREPARE prefixd_current_plan AS {list_sql}; PREPARE prefixd_by_end_plan AS {by_end_sql};
         PREPARE prefixd_main_plan AS {main_sql}"
    )))
    .execute(&mut *connection)
    .await
    .unwrap();
    let active = explain_plan(
        &mut connection,
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) EXECUTE prefixd_current_plan(
            ARRAY['active']::text[], NULL::text, NULL::text, NULL::timestamptz,
            NULL::timestamptz, NULL::timestamptz, NULL::bool, 100::bigint,
            NULL::uuid, 'test-pop'::text, NULL::text, ARRAY[]::inet[], false
        )",
    )
    .await;
    let withdrawing = explain_plan(
        &mut connection,
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) EXECUTE prefixd_current_plan(
            NULL::text[], NULL::text, NULL::text, NULL::timestamptz,
            NULL::timestamptz, NULL::timestamptz, NULL::bool, 100::bigint,
            NULL::uuid, 'test-pop'::text, NULL::text, ARRAY[]::inet[], true
        )",
    )
    .await;
    let union = explain_plan(
        &mut connection,
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) EXECUTE prefixd_current_plan(
            ARRAY['active']::text[], NULL::text, NULL::text, NULL::timestamptz,
            NULL::timestamptz, NULL::timestamptz, NULL::bool, 100::bigint,
            NULL::uuid, 'test-pop'::text, NULL::text, ARRAY[]::inet[], true
        )",
    )
    .await;
    let mut by_end = Vec::new();
    // The rules of the API filter, and what the dashboard asks for.
    for withdrawing in [false, true] {
        by_end.push(
            explain_plan(
                &mut connection,
                &format!(
                    "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) EXECUTE prefixd_by_end_plan(
                        ARRAY['active']::text[], NULL::text, NULL::text, NULL::timestamptz,
                        NULL::timestamptz, NULL::timestamptz, NULL::bool, 100::bigint,
                        NULL::uuid, 'test-pop'::text, NULL::text, ARRAY[]::inet[], {withdrawing}
                    )"
                ),
            )
            .await,
        );
    }
    let main_active = explain_plan(
        &mut connection,
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) EXECUTE prefixd_main_plan(
            ARRAY['active']::text[], NULL::text, NULL::text, NULL::timestamptz,
            NULL::timestamptz, NULL::timestamptz, NULL::bool, 100::bigint,
            NULL::uuid, 'test-pop'::text, NULL::text, ARRAY[]::inet[]
        )",
    )
    .await;
    println!("CURRENT ACTIVE\n{active}");
    println!("CURRENT WITHDRAWING\n{withdrawing}");
    println!("CURRENT ACTIVE,WITHDRAWING\n{union}");
    println!("BY END ACTIVE\n{}", by_end[0]);
    println!("BY END ACTIVE,WITHDRAWING\n{}", by_end[1]);
    println!("MAIN ACTIVE\n{main_active}");
    for (name, plan) in [
        ("active", &active),
        ("withdrawing", &withdrawing),
        ("active,withdrawing", &union),
        ("by end, active", &by_end[0]),
        ("by end, active,withdrawing", &by_end[1]),
        ("main active", &main_active),
    ] {
        assert!(plan.contains("Limit"), "{name}: {plan}");
        assert!(plan.contains("Planning Time"), "{name}: {plan}");
        assert!(plan.contains("Execution Time"), "{name}: {plan}");
    }
    assert!(
        active.contains("idx_mitigations_expires"),
        "active status must keep using the live expiry index, not scan terminal history: {active}"
    );
    assert!(
        by_end[0].contains("idx_mitigations_expires"),
        "the next to expire must come from the live expiry index: {}",
        by_end[0]
    );
    assert!(by_end[1].contains("rows=50"), "{}", by_end[1]);
    assert!(
        withdrawing.contains("mitigations_pkey"),
        "withdrawing must start from the tiny pending set: {withdrawing}"
    );
    assert!(
        main_active.contains("idx_mitigations_expires"),
        "main active plan changed: {main_active}"
    );
    assert!(active.contains("rows=50"), "{active}");
    assert!(withdrawing.contains("rows=5"), "{withdrawing}");
    assert!(union.contains("rows=50"), "{union}");
    assert!(main_active.contains("rows=50"), "{main_active}");
    sqlx::raw_sql("DEALLOCATE prefixd_current_plan; DEALLOCATE prefixd_by_end_plan; DEALLOCATE prefixd_main_plan")
        .execute(&mut *connection)
        .await
        .unwrap();
}
