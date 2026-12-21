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
    fence::ControllerFence,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn state(repo: Arc<dyn RepositoryTrait>, active: bool) -> Arc<AppState> {
    AppState::new(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
    .with_fence(Arc::new(ControllerFence::new(active)))
    .unwrap()
}

async fn get(app: &axum::Router, path: &str, bearer: Option<&str>) -> (StatusCode, Value, String) {
    let mut request = Request::get(path);
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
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

#[tokio::test]
async fn readiness_503_shapes_map_each_not_ready_state_to_its_code() {
    for (active, shutting_down, expected_status, expected_code) in [
        (true, false, StatusCode::OK, None),
        (
            true,
            true,
            StatusCode::SERVICE_UNAVAILABLE,
            Some("shutting_down"),
        ),
        (
            false,
            false,
            StatusCode::SERVICE_UNAVAILABLE,
            Some("standby"),
        ),
        (
            false,
            true,
            StatusCode::SERVICE_UNAVAILABLE,
            Some("standby"),
        ),
    ] {
        let state = state(Arc::new(MockRepository::new()), active);
        if shutting_down {
            state.trigger_shutdown();
        }
        let app = create_test_router(state);
        let (status, body, text) = get(&app, "/v1/ready", None).await;
        assert_eq!(status, expected_status, "{text}");
        let expected_status_name = if !active {
            "standby"
        } else if shutting_down {
            "draining"
        } else {
            "ready"
        };
        assert_eq!(body["status"], expected_status_name, "{text}");
        match expected_code {
            Some(code) => assert_eq!(body["code"], code, "{text}"),
            None => assert!(body.get("code").is_none(), "{text}"),
        }
    }
}

#[tokio::test]
async fn health_detail_503_credential_outage_is_typed_and_secret_free() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://health-canary-secret@127.0.0.1:1/unused")
        .unwrap();
    pool.close().await;
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool));
    let mut settings = common::test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let (token, _) = prefixd::auth::token::generate().unwrap();

    let (status, body, text) = get(&app, "/v1/health/detail", Some(&token)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert_eq!(
        body,
        json!({
            "code": "lookup_unavailable",
            "error": "credential store unavailable; retry"
        }),
        "{text}"
    );
    assert!(!text.contains(&token[8..]), "{text}");
    assert!(!text.contains("health-canary-secret"), "{text}");

    let (status, body, text) = get(&app, "/v1/health/detail", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert_eq!(body["code"], "authentication_required", "{text}");
}
