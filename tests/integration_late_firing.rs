//! Detector delivery order, through the HTTP routes and PostgreSQL.
mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use common::TestContext;
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::MockAnnouncer,
    config::{OperationMode, Playbooks},
    db::{ListParams, MitigationListParams},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const ENDED: &str = "attack_already_ended";
const REASON: &str = "matching unban already received";
const EVENTS: &str = "/v1/events";
const HOST: &str = "203.0.113.10";

fn report(id: &str, action: &str) -> Value {
    json!({"timestamp":"2026-12-22T00:00:00Z", "source":"late-test", "victim_ip": HOST,
        "vector":"udp_flood", "confidence":0.95, "event_id":id, "action":action})
}

async fn post(app: &Router, path: &str, input: Value) -> Value {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(input.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let expected = match path {
        EVENTS | "/v1/events/batch" | "/v1/signals/fastnetmon" => StatusCode::ACCEPTED,
        _ => StatusCode::OK,
    };
    assert_eq!(
        status,
        expected,
        "{path}: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

async fn rules(ctx: &TestContext) -> Vec<prefixd::domain::Mitigation> {
    ctx.repo
        .list_mitigations(
            None,
            None,
            None,
            None,
            &MitigationListParams {
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap()
}

fn assert_ended(answer: &Value) {
    assert_eq!(answer["status"], ENDED, "{answer}");
    assert_eq!(answer["reason"], REASON);
    assert!(answer["event_id"].is_string());
    assert!(answer["mitigation_id"].is_null());
    assert!(answer.get("rules").is_none());
}

#[tokio::test]
async fn successful_replay_and_new_episode_on_every_adapter() {
    let ctx = TestContext::new().await;
    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
    settings.correlation.webhook_adapters = vec![serde_json::from_value(json!({
        "name":"hook", "enabled":true, "auth":{"type":"none"},
        "fields":{"victim_ip":"$.ip", "vector":"$.vector", "source_id":"$.id", "action":"$.action"}
    })).unwrap()];
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let alert = |status: &str, start: &str| {
        json!({"version":"4", "status":status, "groupLabels":{}, "commonLabels":{}, "commonAnnotations":{}, "externalURL":"https://example.com",
        "alerts":[{"fingerprint":"same", "status":status, "startsAt":start, "annotations":{},
        "labels":{"victim_ip":HOST,"vector":"udp_flood","severity":"critical"}}]})
    };
    let host = |action: &str, id: &str| json!({"action":action,"ip":"203.0.113.11", "attack_details":{"attack_uuid":id, "incoming_udp_pps":80000, "attack_severity":"high"}});
    let hook = |action: &str, id: &str| json!({"id":id,"ip":"203.0.113.12","vector":"udp_flood","action":action});
    for (path, end, late, fresh) in [
        (
            "/v1/signals/alertmanager",
            alert("resolved", "2026-12-22T00:00:00Z"),
            alert("firing", "2026-12-22T00:00:00+00:00"),
            alert("firing", "2026-12-22T00:05:00Z"),
        ),
        (
            "/v1/signals/fastnetmon",
            host("unban", "old"),
            host("ban", "old"),
            host("ban", "new"),
        ),
        (
            "/v1/signals/webhook/hook",
            hook("unban", "old"),
            hook("ban", "old"),
            hook("ban", "new"),
        ),
    ] {
        let before = rules(&ctx).await;
        post(&app, path, end).await;
        let answer = post(&app, path, late.clone()).await;
        let item = |mut value: Value| {
            if path.ends_with("fastnetmon") {
                value
            } else {
                assert_eq!(value["failed"], 0, "{value}");
                assert_eq!(value["processed"], 1);
                value["results"][0].take()
            }
        };
        assert_ended(&item(answer.clone()));
        assert_eq!(post(&app, path, late).await, answer);
        assert_eq!(rules(&ctx).await, before);
        let new = item(post(&app, path, fresh).await);
        assert_eq!(new["status"], "accepted", "{path}: {new}");
        assert!(new["mitigation_id"].is_string());
        assert_eq!(rules(&ctx).await.len(), before.len() + 1);
    }
}

#[tokio::test]
async fn one_audit_and_no_correlation_or_extension_even_on_resend() {
    let ctx = TestContext::new().await;
    let mut settings = common::test_settings();
    settings.correlation.enabled = true;
    settings.correlation.min_sources = 1;
    settings.correlation.confidence_threshold = 0.5;
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    for id in ["old", "older"] {
        let end = post(&app, EVENTS, report(id, "unban")).await;
        assert_eq!(end["status"], "no_active_mitigation");
    }
    let answer = post(&app, EVENTS, report("old", "ban")).await;
    assert_ended(&answer);
    assert_eq!(answer["mitigation_ids"], json!([]));
    assert_eq!(post(&app, EVENTS, report("old", "ban")).await, answer);
    let row = ctx
        .repo
        .find_ban_event_by_external_id("late-test", "old")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(json!(row.event_id), answer["event_id"]);
    assert_eq!(row.outcome.outcome.as_str(), ENDED);
    assert_eq!(row.outcome.outcome_reason.as_deref(), Some(REASON));
    assert!(row.outcome.outcome_mitigation_ids.is_empty());
    let audit = ctx
        .repo
        .list_audit(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let mut entries = audit.iter().filter(|a| a.action == ENDED);
    let entry = entries.next().unwrap();
    assert_eq!(entry.target_id.as_deref(), answer["event_id"].as_str());
    assert_eq!(entry.details["reason"], REASON);
    assert!(entries.next().is_none());
    let counts = async || {
        sqlx::query_as::<_, (i64,i64)>("SELECT (SELECT count(*) FROM signal_groups), (SELECT count(*) FROM signal_group_events)").fetch_one(&ctx.pool).await.unwrap()
    };
    assert_eq!(counts().await, (0, 0));
    assert!(rules(&ctx).await.is_empty());
    let fresh = post(&app, EVENTS, report("new", "ban")).await;
    assert_eq!(fresh["status"], "accepted", "{fresh}");
    let saved = rules(&ctx).await;
    assert_eq!(saved.len(), 1);
    assert_eq!(counts().await, (1, 1));
    assert_ended(&post(&app, EVENTS, report("older", "ban")).await);
    assert_eq!(rules(&ctx).await, saved);
    assert_eq!(counts().await, (1, 1));
    let extended = post(&app, EVENTS, report("newest", "ban")).await;
    assert_eq!(extended["status"], "extended", "{extended}");
    assert_eq!(extended["mitigation_id"], fresh["mitigation_id"]);
    assert_ne!(rules(&ctx).await[0].last_event_id, saved[0].last_event_id);
}

#[tokio::test]
async fn mixed_batch_skips_both_simulated_rules_only_for_the_ended_attack() {
    let ctx = TestContext::new().await;
    let mut settings = common::test_settings();
    settings.guardrails.allow_fragment_match = true;
    let books = Playbooks::from_yaml(
        "playbooks:
  - name: pair
    match: {vector: udp_amplification}
    steps:
      - ttl_seconds: 300
        rules:
          - {match: {src_ports: [53]}, action: discard}
          - {match: {fragment: non_first}, action: police, rate_bps: 20000000}",
    )
    .unwrap();
    let state = AppState::new(
        settings,
        common::test_inventory(),
        books,
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let pair = |id: &str, action: &str| {
        let mut input = report(id, action);
        input["vector"] = json!("udp_amplification");
        input["top_dst_ports"] = json!([53]);
        input
    };
    let batch = post(
        &app,
        "/v1/events/batch",
        json!({"events":[pair("old","unban"), pair("old","ban"), pair("new","ban")]}),
    )
    .await;
    assert_eq!(batch["accepted"], 3, "{batch}");
    assert_eq!(batch["rejected"], 0);
    assert_ended(&batch["results"][1]);
    let new = &batch["results"][2];
    assert_eq!(new["mitigation_ids"].as_array().unwrap().len(), 2);
    let saved = rules(&ctx).await;
    assert_eq!(saved.len(), 2);
    assert!(
        saved
            .iter()
            .all(|m| json!(m.triggering_event_id) == new["event_id"])
    );
    let row = ctx
        .repo
        .find_ban_event_by_external_id("late-test", "new")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.outcome.outcome.as_str(), "dry_run");
}

#[tokio::test]
async fn pause_and_outgoing_take_precedence_and_missing_ids_never_pair() {
    let ctx = TestContext::new().await;
    let app = create_test_router(ctx.state.clone());
    for id in ["paused", "out", "active"] {
        post(&app, EVENTS, report(id, "unban")).await;
    }
    post(
        &app,
        "/v1/automation/pause",
        json!({"reason":"maintenance"}),
    )
    .await;
    assert_eq!(
        post(&app, EVENTS, report("paused", "ban")).await["status"],
        "paused"
    );
    post(&app, "/v1/automation/resume", json!({"reason":"done"})).await;
    let mut out = report("out", "ban");
    out.as_object_mut().unwrap().extend(json!({"direction":"outgoing", "pps":300,"bps":240000,"outgoing_pps":200000,"outgoing_bps":160000000}).as_object().unwrap().clone());
    assert_eq!(post(&app, EVENTS, out).await["status"], "outgoing_only");
    assert_ended(&post(&app, EVENTS, report("active", "ban")).await);
    assert!(rules(&ctx).await.is_empty());
    let mut no_id = report("", "unban");
    no_id["event_id"] = Value::Null;
    post(&app, EVENTS, no_id.clone()).await;
    no_id["action"] = json!("ban");
    assert_eq!(post(&app, EVENTS, no_id).await["status"], "accepted");
    assert_eq!(rules(&ctx).await.len(), 1);
}
