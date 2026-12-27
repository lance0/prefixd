mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::MockAnnouncer,
    db::{ListParams, MockRepository, Repository, RepositoryTrait},
    error::{ApiErrorCode, PrefixdError},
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

async fn post(app: &axum::Router, path: &str, body: Value) -> (StatusCode, Value, String) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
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

fn is_revision_conflict(error: PrefixdError) {
    assert_eq!(
        error.code(),
        ApiErrorCode::ConflictAutomationRevision,
        "{error}"
    );
    assert_eq!(error.status_code(), StatusCode::CONFLICT, "{error}");
}

async fn automation_audits(repo: &MockRepository) -> Vec<(String, Option<String>)> {
    repo.list_audit(&ListParams {
        limit: 100,
        ..Default::default()
    })
    .await
    .unwrap()
    .into_iter()
    .filter(|entry| {
        matches!(
            entry.action.as_str(),
            "pause_automation" | "resume_automation"
        )
    })
    .map(|entry| (entry.action, entry.actor_id))
    .collect()
}

#[tokio::test]
async fn expected_revision_is_atomic_in_memory_and_on_the_api() {
    // Two admins start from revision 0 in a controlled order; the first polled
    // finishes under the mock's lock and the second sees its revision.
    let repo = MockRepository::new();
    let (alice, bob) = tokio::join!(
        repo.set_automation("pop", true, "alice", Some("first pause"), Some(0), None),
        repo.set_automation("pop", true, "bob", Some("second pause"), Some(0), None)
    );
    let (paused, changed) = alice.unwrap();
    assert!(changed);
    assert_eq!(paused.revision, 1);
    is_revision_conflict(bob.unwrap_err());
    let stored = repo.automation_control("pop").await.unwrap();
    assert_eq!(stored, paused);
    assert_eq!(stored.paused_by.as_deref(), Some("alice"));
    assert_eq!(stored.reason.as_deref(), Some("first pause"));
    assert_eq!(
        automation_audits(&repo).await,
        [("pause_automation".into(), Some("alice".into()))]
    );

    // A stale resume and a stale pause both leave the row and audit alone.
    is_revision_conflict(
        repo.set_automation("pop", false, "bob", Some("late"), Some(0), None)
            .await
            .unwrap_err(),
    );
    let (resumed, changed) = repo
        .set_automation("pop", false, "carol", Some("resume"), Some(1), None)
        .await
        .unwrap();
    assert!(changed);
    assert_eq!((resumed.paused, resumed.revision), (false, 2));
    is_revision_conflict(
        repo.set_automation("pop", true, "dave", Some("stale"), Some(1), None)
            .await
            .unwrap_err(),
    );
    assert_eq!(repo.automation_control("pop").await.unwrap(), resumed);
    let mut audits = automation_audits(&repo).await;
    audits.sort();
    assert_eq!(
        audits,
        [
            ("pause_automation".into(), Some("alice".into())),
            ("resume_automation".into(), Some("carol".into()))
        ]
    );

    // Omitted expected_revision still pauses, and a repeat changes nothing.
    let (paused, changed) = repo
        .set_automation("pop", true, "eve", Some("no revision"), None, None)
        .await
        .unwrap();
    assert!(changed);
    assert_eq!(paused.revision, 3);
    let (again, changed) = repo
        .set_automation("pop", true, "mallory", Some("other"), None, None)
        .await
        .unwrap();
    assert!(!changed);
    assert_eq!(again, paused);

    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state(repo.clone()));
    let (status, body, text) = post(
        &app,
        "/v1/automation/pause",
        json!({"reason": "first pause", "expected_revision": 0}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        (body["state"].as_str(), body["revision"].as_i64()),
        (Some("paused"), Some(1)),
        "{text}"
    );
    let (status, body, text) = post(
        &app,
        "/v1/automation/pause",
        json!({"reason": "second pause", "expected_revision": 0}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert_eq!(body["code"], "conflict_automation_revision", "{text}");
    let (_, state, text) = get(&app, "/v1/automation").await;
    assert_eq!(state["paused_by"], "anonymous", "{text}");
    assert_eq!(state["reason"], "first pause", "{text}");
    assert_eq!(state["revision"], 1, "{text}");
    let audits = automation_audits(&repo).await;
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0].0, "pause_automation");

    let (status, body, text) = post(
        &app,
        "/v1/automation/resume",
        json!({"reason": "late resume", "expected_revision": 0}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert_eq!(body["code"], "conflict_automation_revision", "{text}");
    let (status, body, text) = post(
        &app,
        "/v1/automation/resume",
        json!({"reason": "first resume", "expected_revision": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        (body["state"].as_str(), body["revision"].as_i64()),
        (Some("active"), Some(2)),
        "{text}"
    );
    assert_eq!(automation_audits(&repo).await.len(), 2);

    // A body without expected_revision keeps the old contract.
    let (status, body, text) = post(
        &app,
        "/v1/automation/pause",
        json!({"reason": "no revision"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["revision"], 3, "{text}");
    let (status, body, text) = post(&app, "/v1/automation/pause", json!({"reason": "again"})).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["changed"], false, "{text}");
    assert_eq!(body["revision"], 3, "{text}");
    assert_eq!(body["reason"], "no revision", "{text}");
    assert_eq!(automation_audits(&repo).await.len(), 3);
}
