use super::*;
use crate::error::ConflictCause;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn active(state: &Arc<AppState>) -> Diversion {
    ready(state).await;
    state
        .scrubber
        .create(state, &confirmed(state, "a", 20).await, "admin")
        .await
        .unwrap()
}

fn router(state: &Arc<AppState>) -> Router {
    crate::api::create_test_router(state.clone())
}

async fn withdraw(app: &Router, id: Uuid, reason: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/diversions/{id}/withdraw"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "reason": reason }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn marker(status: StatusCode, body: &Value, expected_status: StatusCode, code: &str, marker: &str) {
    assert_eq!(status, expected_status, "{body}");
    assert_eq!(body["code"], code, "{body}");
    assert_eq!(body["withdrawal"], marker, "{body}");
    assert!(body["error"].is_string(), "{body}");
    if marker == "not_saved" {
        // A refusal keeps its typed cause and never calls itself unconfirmed.
        assert_ne!(body["code"], "mutation_outcome_unknown", "{body}");
        assert!(
            !body["error"]
                .as_str()
                .unwrap()
                .contains("could not be confirmed"),
            "{body}"
        );
    }
}

#[tokio::test]
async fn diversion_withdrawal_refusals_before_save_are_not_saved() {
    // Invalid reason and unknown diversion.
    let (state, _repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    let app = router(&state);
    let (status, body) = withdraw(&app, row.id, " \t").await;
    marker(
        status,
        &body,
        StatusCode::BAD_REQUEST,
        "invalid_reason",
        "not_saved",
    );
    let (status, body) = withdraw(&app, Uuid::nil(), "investigated").await;
    marker(
        status,
        &body,
        StatusCode::NOT_FOUND,
        "not_found",
        "not_saved",
    );

    // A diversion owned by another POP.
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    let mut foreign = repo.get_diversion(row.id).await.unwrap().unwrap();
    foreign.id = Uuid::new_v4();
    foreign.pop = "other".into();
    repo.insert_diversion_for_test(foreign.clone());
    let (status, body) = withdraw(&router(&state), foreign.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::CONFLICT,
        "conflict_wrong_pop",
        "not_saved",
    );

    // Controller standby through the request gate.
    let (state, _repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    state.fence.set(false);
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::SERVICE_UNAVAILABLE,
        "standby",
        "not_saved",
    );

    // Fence loss in the read before the first save.
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    let fence = state.fence.clone();
    *repo.on_diversion_read.lock().unwrap() = Some(Box::new(move || {
        fence.set(false);
        fence.set(true);
    }));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::SERVICE_UNAVAILABLE,
        "fence_lost",
        "not_saved",
    );

    // A scrubber-state conflict on the first save writes nothing.
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    *repo.before_diversion_commit.lock().unwrap() = Some((
        "scrubber_withdraw_requested",
        Box::new(|| {
            Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "scrubber intent changed",
            ))
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::CONFLICT,
        "conflict_scrubber_state",
        "not_saved",
    );
    assert_eq!(
        repo.get_diversion(row.id).await.unwrap().unwrap().status,
        DiversionStatus::Active
    );

    // A budget refusal before the first save's commit keeps `internal_error`.
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    *repo.before_diversion_commit.lock().unwrap() = Some((
        "scrubber_withdraw_requested",
        Box::new(|| Err(PrefixdError::DatabaseBudgetExceeded)),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "not_saved",
    );
    assert_eq!(
        repo.get_diversion(row.id).await.unwrap().unwrap().status,
        DiversionStatus::Active
    );
}

#[tokio::test]
async fn diversion_withdrawal_first_save_with_fence_loss_keeps_the_save_outcome() {
    // A refused first save plus fence loss saved nothing.
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    let fence = state.fence.clone();
    *repo.before_diversion_commit.lock().unwrap() = Some((
        "scrubber_withdraw_requested",
        Box::new(move || {
            fence.set(false);
            fence.set(true);
            Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "scrubber intent changed",
            ))
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::SERVICE_UNAVAILABLE,
        "fence_lost",
        "not_saved",
    );
    assert_eq!(
        repo.get_diversion(row.id).await.unwrap().unwrap().status,
        DiversionStatus::Active
    );

    // A lost COMMIT reply plus fence loss may have saved the intent.
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    let fence = state.fence.clone();
    *repo.after_diversion_commit.lock().unwrap() = Some((
        "scrubber_withdraw_requested",
        Box::new(move || {
            fence.set(false);
            fence.set(true);
            Err(PrefixdError::Database(sqlx::Error::Protocol(
                "commit reply lost".into(),
            )))
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::SERVICE_UNAVAILABLE,
        "fence_lost",
        "unknown",
    );
}

#[tokio::test]
async fn diversion_withdrawal_unconfirmed_first_save_is_unknown() {
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    *repo.after_diversion_commit.lock().unwrap() = Some((
        "scrubber_withdraw_requested",
        Box::new(|| {
            Err(PrefixdError::Database(sqlx::Error::Protocol(
                "commit reply lost".into(),
            )))
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::INTERNAL_SERVER_ERROR,
        "mutation_outcome_unknown",
        "unknown",
    );
}

#[tokio::test]
async fn diversion_withdrawal_fence_loss_sites_after_save_are_pending() {
    // Save committed, then the save's own post-commit turn check fails.
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    let fence = state.fence.clone();
    *repo.after_diversion_commit.lock().unwrap() = Some((
        "scrubber_withdraw_requested",
        Box::new(move || {
            fence.set(false);
            fence.set(true);
            Ok(())
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::SERVICE_UNAVAILABLE,
        "fence_lost",
        "pending",
    );

    // Drive failed, and the epoch check after drive observes the lost turn.
    let (state, _repo, fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    let fence = state.fence.clone();
    *fake.on_call.lock().unwrap() = Some((
        0,
        Box::new(move || {
            fence.set(false);
            fence.set(true);
            Err(PrefixdError::Internal("delete outcome unknown".into()))
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::SERVICE_UNAVAILABLE,
        "fence_lost",
        "pending",
    );

    // Drive succeeded, and the final epoch check observes the lost turn.
    let (state, _repo, fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    let fence = state.fence.clone();
    *fake.on_call.lock().unwrap() = Some((
        0,
        Box::new(move || {
            fence.set(false);
            fence.set(true);
            Ok(())
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::SERVICE_UNAVAILABLE,
        "fence_lost",
        "pending",
    );
}

#[tokio::test]
async fn diversion_withdrawal_conflicts_and_unknowns_after_save_are_pending() {
    // A conflict from the unconfirmed-withdrawal save comes after deletes.
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    *fake.on_call.lock().unwrap() = Some((
        0,
        Box::new(|| Err(PrefixdError::Internal("delete outcome unknown".into()))),
    ));
    *repo.before_diversion_commit.lock().unwrap() = Some((
        "scrubber_withdraw_unconfirmed",
        Box::new(|| {
            Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "scrubber intent changed",
            ))
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::CONFLICT,
        "conflict_scrubber_state",
        "pending",
    );

    // A database failure on the save after deletes stays a 500, but pending.
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    *fake.on_call.lock().unwrap() = Some((
        0,
        Box::new(|| Err(PrefixdError::Internal("delete outcome unknown".into()))),
    ));
    *repo.before_diversion_commit.lock().unwrap() = Some((
        "scrubber_withdraw_unconfirmed",
        Box::new(|| {
            Err(PrefixdError::Database(sqlx::Error::Protocol(
                "commit reply lost".into(),
            )))
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::INTERNAL_SERVER_ERROR,
        "mutation_outcome_unknown",
        "pending",
    );

    // A database failure from drive after the saved intent also stays pending.
    let (state, _repo, fake) = fixture(OperationMode::Enforced).await;
    let row = active(&state).await;
    *fake.on_call.lock().unwrap() = Some((
        0,
        Box::new(|| {
            Err(PrefixdError::Database(sqlx::Error::Protocol(
                "delete connection lost".into(),
            )))
        }),
    ));
    let (status, body) = withdraw(&router(&state), row.id, "investigated").await;
    marker(
        status,
        &body,
        StatusCode::INTERNAL_SERVER_ERROR,
        "mutation_outcome_unknown",
        "pending",
    );
}

#[tokio::test]
async fn diversion_withdrawal_extractor_errors_are_not_saved() {
    let (state, _repo, _fake) = fixture(OperationMode::Enforced).await;
    let app = router(&state);
    let id = Uuid::new_v4();
    let cases = [
        (
            "bare request",
            None,
            "",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
        ),
        (
            "malformed JSON",
            Some("application/json"),
            "{",
            StatusCode::BAD_REQUEST,
            "malformed_json",
        ),
        (
            "missing reason",
            Some("application/json"),
            "{}",
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_body",
        ),
    ];
    for (case, content_type, body, status, code) in cases {
        let mut request = Request::post(format!("/v1/diversions/{id}/withdraw"));
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let actual = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap();
        marker(actual, &json, status, code, "not_saved");
        let _ = case;
    }
}
