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

fn mixed(id: &str) -> Value {
    let mut ban = sample(id, Some("outgoing"));
    ban["pps"] = json!(200000);
    ban
}

async fn shared_pops(state: &Arc<AppState>) {
    let mut settings = common::test_settings();
    settings.pop = "second-pop".into();
    let peer = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        state.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    // Neither a skip nor a successful admission on the other POP has a vote.
    assert_eq!(post(state, mixed("local")).await["status"], "accepted");
    assert_eq!(
        post(&peer, sample("peer-skip", Some("outgoing"))).await["status"],
        "outgoing_only"
    );
    assert_eq!(
        release(state, "local-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
    assert_eq!(
        post(state, sample("protected", Some("incoming"))).await["status"],
        "accepted"
    );
    assert_eq!(post(&peer, mixed("peer")).await["status"], "accepted");
    assert_eq!(
        release(state, "local-late", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    assert_eq!(
        release(&peer, "peer-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
    assert_eq!(
        release(state, "protected-end", None).await["status"],
        "withdrawn"
    );
}

async fn untouched(state: &Arc<AppState>) {
    let pop = &state.settings.pop;
    // One victim-wide release must distinguish two live rules at the same POP.
    let kept = post(state, sample("keep-syn", Some("incoming"))).await;
    let mut udp = mixed("remove-udp");
    udp["vector"] = json!("udp_flood");
    udp["top_dst_ports"] = json!([]);
    let removed = post(state, udp).await;
    assert_eq!(removed["status"], "accepted", "{removed}");
    let mut wide = sample("end-udp", Some("outgoing"));
    wide["action"] = json!("unban");
    wide["vector"] = json!("unknown");
    let result = post(state, wide).await;
    assert_eq!(result["mitigation_ids"], json!([removed["mitigation_id"]]));
    assert_eq!(
        release(state, "end-syn", None).await["mitigation_id"],
        kept["mitigation_id"]
    );

    assert_eq!(
        post(state, mixed("before-pause")).await["status"],
        "accepted"
    );
    state
        .repo
        .set_automation(pop, true, "admin", Some("maintenance"), None)
        .await
        .unwrap();
    assert_eq!(post(state, mixed("paused")).await["status"], "paused");
    assert_eq!(
        release(state, "paused-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
    state
        .repo
        .set_automation(pop, false, "admin", Some("resume"), None)
        .await
        .unwrap();

    // A different detector can extend the rule but cannot change which of
    // the creating detector's releases applies to it.
    for (id, ban, mut extension, expected) in [
        (
            "first-out-end",
            sample("first-in", Some("incoming")),
            mixed("other-out"),
            "no_active_mitigation",
        ),
        (
            "ordinary",
            mixed("first-out"),
            sample("other-in", Some("incoming")),
            "withdrawn",
        ),
    ] {
        assert_eq!(post(state, ban).await["status"], "accepted");
        extension["source"] = json!("other");
        assert_eq!(post(state, extension).await["status"], "extended");
        assert_eq!(
            release(state, id, Some("outgoing")).await["status"],
            expected
        );
        if expected != "withdrawn" {
            assert_eq!(
                release(state, "first-in-end", None).await["status"],
                "withdrawn"
            );
        }
    }
    assert_eq!(
        post(state, sample("undirected", None)).await["status"],
        "accepted"
    );
    assert_eq!(
        release(state, "undirected-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
}

async fn incoming_extension_wins(state: &Arc<AppState>) {
    use prefixd::domain::{AttackEvent, prepare_detector_withdrawal};
    let pop = &state.settings.pop;
    let answer = post(state, mixed("original")).await;
    let id = answer["mitigation_id"].as_str().unwrap().parse().unwrap();
    let original = state.repo.get_mitigation(id).await.unwrap().unwrap();
    let target = prepare_detector_withdrawal(
        state.repo.as_ref(),
        &original,
        "test",
        "detector",
        "test",
        "release".into(),
        false,
        None,
    )
    .await
    .unwrap();
    let mut end = sample("racing", Some("outgoing"));
    end["action"] = json!("unban");
    let event = AttackEvent::from_input(serde_json::from_value(end).unwrap());
    assert_eq!(
        post(state, sample("extends", Some("incoming"))).await["status"],
        "extended"
    );
    let extended = state.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_ne!(extended.last_event_id, original.last_event_id);
    let err = state
        .repo
        .begin_unban_plan(
            &event,
            pop,
            &[target],
            &[],
            &[id],
            jiff::Timestamp::now(),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), prefixd::error::ApiErrorCode::ConflictUnbanState);
    assert!(
        state
            .repo
            .find_unban_replay(pop, "test", "racing")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        release(state, "racing", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    assert_eq!(
        state.repo.get_mitigation(id).await.unwrap().unwrap(),
        extended
    );
}

#[tokio::test]
async fn outgoing_per_rule_mock() {
    shared_pops(&mock()).await;
    untouched(&mock()).await;
    incoming_extension_wins(&mock()).await;
}

#[tokio::test]
async fn outgoing_per_rule_postgres() {
    let ctx = common::TestContext::new().await;
    shared_pops(&ctx.state).await;
    untouched(&ctx.state).await;
    incoming_extension_wins(&ctx.state).await;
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
async fn unclear_outgoing_input_does_not_refuse_bans_or_unbans() {
    for batch in [false, true] {
        let wrap = |v: Value| if batch { json!({"events":[v]}) } else { v };
        for (direction, pps, bps, stored) in [
            (
                json!("inbound"),
                json!(200000),
                json!(160000000),
                Value::Null,
            ),
            (json!(42), json!(200000), json!(160000000), Value::Null),
            (
                json!("Incoming"),
                json!(200000),
                json!(160000000),
                json!("incoming"),
            ),
            (
                json!("outgoing"),
                json!("bad"),
                json!(160000000),
                json!("outgoing"),
            ),
            (
                json!("outgoing"),
                json!(200000),
                json!(true),
                json!("outgoing"),
            ),
            (json!("OUTGOING"), json!(-1), json!(-2), json!("outgoing")),
        ] {
            let state = mock();
            let mut event = sample("ban", None);
            event["direction"] = direction.clone();
            event["outgoing_pps"] = pps;
            event["outgoing_bps"] = bps;
            let created = post(&state, wrap(event.clone())).await;
            assert_eq!(created["status"], "accepted", "{created}");
            let saved = state
                .repo
                .find_ban_event_by_external_id("test", "ban")
                .await
                .unwrap()
                .unwrap();
            let raw = saved.raw_details.unwrap_or_default();
            assert_eq!(raw["_prefixd"]["direction"], stored);
            if stored == "outgoing" {
                for field in ["outgoing_pps", "outgoing_bps"] {
                    let valid = event[field].as_i64().filter(|n| *n >= 0);
                    assert_eq!(raw["_prefixd"][field], json!(valid));
                }
            }
            event["action"] = json!("unban");
            event["event_id"] = json!("end");
            let ended = post(&state, wrap(event)).await;
            assert_eq!(ended["status"], "withdrawn", "{ended}");
            assert_eq!(ended["mitigation_id"], created["mitigation_id"]);
        }
        let answer = post(&mock(), wrap(sample("skip", Some("OuTgOiNg")))).await;
        assert_eq!(answer["status"], "outgoing_only");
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
