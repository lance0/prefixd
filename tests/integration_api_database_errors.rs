//! Database failures keep the database's own error text in the controller log
//! and out of normal, batch and signal API answers, with one log line each.
mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use common::TestContext;
use common::log_capture::CapturedLogs;
use prefixd::{AppState, api::create_test_router, bgp::MockAnnouncer, config::OperationMode};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const PUBLIC: &str =
    "The database could not complete the request; check the current state before retrying.";

fn trained_router(ctx: &TestContext) -> Router {
    let mut settings = ctx.state.settings.clone();
    settings.mode = OperationMode::Enforced;
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    create_test_router(state)
}

async fn fail_mitigation_insert(ctx: &TestContext, marker: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION reject_mitigation_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '{marker}'; END $$; CREATE TRIGGER reject_mitigation_insert BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION reject_mitigation_insert();"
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

#[tokio::test]
async fn normal_route_database_error_text_is_in_the_log_once_not_the_answer() {
    let ctx = TestContext::new().await;
    let app = trained_router(&ctx);
    const MARKER: &str = "seeded driver normal response detail 4114";
    fail_mitigation_insert(&ctx, MARKER).await;
    let (logs, _capture) = capture();
    let (status, body) = send(&app, "/v1/events", event("normal-db-error")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], PUBLIC, "{body}");
    assert_seeded_text(&body, MARKER);
    assert_logged_once(&logs, MARKER);
}

#[tokio::test]
async fn batch_item_database_error_text_is_in_the_log_once_not_the_answer() {
    let ctx = TestContext::new().await;
    let app = trained_router(&ctx);
    const MARKER: &str = "seeded driver batch item detail 4114";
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
    const MARKER: &str = "seeded driver signal item detail 4114";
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
