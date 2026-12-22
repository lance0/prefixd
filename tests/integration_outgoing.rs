mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use prefixd::{AppState, api::create_test_router, bgp::MockAnnouncer, db::MockRepository};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn mock() -> Arc<AppState> {
    AppState::new(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
}

fn sample(id: &str, direction: Option<&str>) -> Value {
    json!({"source":"test","event_id":id,"timestamp":"2026-12-22T00:00:00Z",
        "victim_ip":"203.0.113.10","vector":"syn_flood","direction":direction,
        "top_dst_ports":[443],
        "pps":300,"bps":240000,"outgoing_pps":200000,"outgoing_bps":160000000,"confidence":0.95})
}

async fn post(state: &Arc<AppState>, body: Value) -> Value {
    let batch = body.get("events").is_some();
    let path = if batch {
        "/v1/events/batch"
    } else {
        "/v1/events"
    };
    let response = create_test_router(state.clone())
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
    let result: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::ACCEPTED, "{result}");
    if batch {
        result["results"][0].clone()
    } else {
        result
    }
}

async fn release(state: &Arc<AppState>, id: &str, direction: Option<&str>) -> Value {
    let mut unban = sample(id, direction);
    unban["action"] = json!("unban");
    post(state, unban).await
}

async fn lifecycle(state: &Arc<AppState>) {
    let incoming = sample("victim", Some("incoming"));
    let id = post(state, incoming).await["mitigation_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let before = state.repo.get_mitigation(id).await.unwrap().unwrap();
    let mut skipped = sample("skip", Some("outgoing"));
    skipped["raw_details"] = json!({"extra":7,"_prefixd":{"direction":"incoming"}});
    let answer = post(state, skipped.clone()).await;
    assert_eq!(answer["status"], "outgoing_only");
    assert_eq!(answer, post(state, skipped).await);
    let stored = state
        .repo
        .find_ban_event_by_external_id("test", "skip")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.outcome.outcome_reason.as_deref(),
        Some("incoming 300 pps, 240000 bps; outgoing 200000 pps, 160000000 bps")
    );
    let raw = stored.raw_details.unwrap();
    assert_eq!(raw["extra"], 7);
    assert_eq!(raw["_prefixd"]["direction"], "outgoing");
    assert_eq!(
        release(state, "skip-end", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    let after = state.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(after.last_event_id, before.last_event_id);
    assert_eq!(after.status, before.status);
    let mut mixed = sample("mixed", Some("outgoing"));
    mixed["pps"] = json!(200000);
    assert_eq!(post(state, mixed.clone()).await["status"], "extended");
    assert_eq!(
        post(state, sample("next", Some("incoming"))).await["status"],
        "extended"
    );
    assert_eq!(
        release(state, "late", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    assert_eq!(
        release(state, "incoming-end", Some("incoming")).await["status"],
        "withdrawn"
    );
    mixed["event_id"] = json!("another");
    assert_eq!(post(state, mixed).await["status"], "accepted");
    assert_eq!(
        release(state, "late", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    assert_eq!(
        release(state, "another-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
}

#[tokio::test]
async fn outgoing_unban_and_replay_mock() {
    lifecycle(&mock()).await;
}

#[tokio::test]
async fn outgoing_unban_and_replay_postgres() {
    let ctx = common::TestContext::new().await;
    lifecycle(&ctx.state).await;
    let ban = sample("legacy", None);
    post(&ctx.state, ban).await;
    sqlx::query("UPDATE events SET schema_version=1, raw_details=' {\"_prefixd\":{\"direction\":\"incoming\"}}' WHERE external_event_id='legacy'").execute(&ctx.pool).await.unwrap();
    assert_eq!(
        release(&ctx.state, "legacy-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
}

#[tokio::test]
async fn outgoing_forged_metadata_cannot_select_or_prevent_withdrawal() {
    for batch in [false, true] {
        for forged in ["incoming", "outgoing"] {
            let state = mock();
            let mut e = sample("legacy", None);
            e.as_object_mut().unwrap().remove("direction");
            e["raw_details"] = json!({"direction":"outgoing","_prefixd":{"direction":forged,"outgoing_pps":200000,"outgoing_bps":160000000}});
            let body = if batch { json!({"events":[e]}) } else { e };
            assert_eq!(post(&state, body).await["status"], "accepted");
            let stored = state
                .repo
                .find_ban_event_by_external_id("test", "legacy")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.raw_details.unwrap(), json!({"direction":"outgoing"}));
            assert_eq!(
                release(&state, "end", Some("outgoing")).await["status"],
                "withdrawn"
            );
        }
    }
}

#[tokio::test]
async fn outgoing_batch_keeps_nonobject_evidence() {
    for raw in [json!("text"), json!([1, 2]), Value::Null] {
        let state = mock();
        let mut e = sample("batch", Some("outgoing"));
        e["raw_details"] = raw.clone();
        assert_eq!(
            post(&state, json!({"events":[e]})).await["status"],
            "outgoing_only"
        );
        let stored = state
            .repo
            .find_ban_event_by_external_id("test", "batch")
            .await
            .unwrap()
            .unwrap();
        let details = stored.raw_details.unwrap();
        assert_eq!(details.get("payload"), Some(&raw));
        assert_eq!(details["_prefixd"]["outgoing_pps"], 200000);
    }
}
