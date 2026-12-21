mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::MockAnnouncer,
    db::{MockRepository, Repository, RepositoryTrait},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

async fn get(app: &axum::Router, path: &str) -> (StatusCode, Value, String) {
    let response = app
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let json = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, json, text)
}

fn state(repo: Arc<dyn RepositoryTrait>) -> Arc<AppState> {
    AppState::new(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
}

#[tokio::test]
async fn automation_unreadable_503_code_is_additive_and_health_stays_state_only() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://automation-canary-secret@127.0.0.1:1/unused")
        .unwrap();
    pool.close().await;
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool));
    let app = create_test_router(state(repo));

    let (status, body, text) = get(&app, "/v1/automation").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert_eq!(
        body,
        json!({
            "state": "unknown",
            "code": "automation_state_unavailable"
        }),
        "{text}"
    );
    assert!(!text.contains("automation-canary-secret"), "{text}");

    let (status, health, text) = get(&app, "/v1/health/detail").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        health["automation"],
        json!({ "state": "unknown" }),
        "{text}"
    );
}

#[tokio::test]
async fn automation_200_has_no_error_code() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state(repo));
    let (status, body, text) = get(&app, "/v1/automation").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["state"], "active", "{text}");
    assert!(body.get("code").is_none(), "{text}");
}
