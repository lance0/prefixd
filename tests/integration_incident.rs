mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::MockAnnouncer,
    config::AuthMode,
    db::{MockRepository, Repository, RepositoryTrait},
    domain::{ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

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

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, Value, String) {
    let response = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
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

fn source_only_mitigation() -> Mitigation {
    Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test-pop".into(),
            match_criteria: MatchCriteria {
                dst_prefix: String::new(),
                src_prefix: Some("198.51.100.0/24".into()),
                protocol: Some(17),
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 300,
            reason: "source attack".into(),
            unban_hold_seconds: 0,
        },
        "source-only".into(),
        AttackVector::Unknown,
    )
}

#[tokio::test]
async fn incident_report_input_and_not_found_errors_are_typed_json() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state(repo.clone()));
    let canary = "incident-secret-canary";
    let missing = Uuid::new_v4();
    for (uri, expected_status, expected_code) in [
        (
            "/v1/reports/incident".to_string(),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            format!("/v1/reports/incident?mitigation_id={missing}&ip=203.0.113.10"),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            format!("/v1/reports/incident?ip={canary}"),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            format!("/v1/reports/incident?mitigation_id={missing}"),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            "/v1/reports/incident?mitigation_id=not-a-uuid".to_string(),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
    ] {
        let (status, body, text) = get(&app, &uri).await;
        assert_eq!(status, expected_status, "{uri}: {text}");
        assert_eq!(body["code"], expected_code, "{uri}: {text}");
        assert!(body["error"].is_string(), "{uri}: {text}");
        assert!(!text.contains(canary), "{uri}: {text}");
    }

    let source_only = source_only_mitigation();
    repo.insert_mitigation(&source_only).await.unwrap();
    let (status, body, text) = get(
        &app,
        &format!(
            "/v1/reports/incident?mitigation_id={}",
            source_only.mitigation_id
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert_eq!(body["code"], "validation_failed", "{text}");
    assert!(
        body["error"].as_str().unwrap().contains("source-only"),
        "{text}"
    );
}

#[tokio::test]
async fn incident_report_requires_typed_authentication() {
    let mut settings = common::test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let (status, body, text) = get(&app, "/v1/reports/incident?ip=203.0.113.10").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert_eq!(body["code"], "authentication_required", "{text}");
}

#[tokio::test]
async fn incident_report_storage_failure_is_redacted() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://incident-canary-secret@127.0.0.1:1/unused")
        .unwrap();
    pool.close().await;
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool));
    let app = create_test_router(state(repo));
    let (status, body, text) = get(&app, "/v1/reports/incident?ip=203.0.113.10").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
    assert_eq!(
        body,
        json!({
            "code": "internal_error",
            "error": "internal error: incident report could not be generated"
        }),
        "{text}"
    );
    assert!(!text.contains("incident-canary-secret"), "{text}");
    assert!(!text.contains("postgres"), "{text}");
}
