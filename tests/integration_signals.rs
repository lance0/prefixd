//! Per-item API error codes in the signal adapter result envelopes:
//! `POST /v1/signals/alertmanager`, `POST /v1/signals/webhook/{name}` and the
//! single-event `POST /v1/signals/fastnetmon`. Envelopes keep their existing
//! shape and status (200, 503 for retryable server failures), and each failed
//! item adds `code` beside `error`.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use prefixd::AppState;
use prefixd::api::create_test_router;
use prefixd::bgp::{
    AddAuth, FlowSpecAnnouncer, FlowSpecReader, FlowSpecWriter, MockAnnouncer, PeerObserver,
    PeerStatus,
};
use prefixd::config::{OperationMode, Settings};
use prefixd::correlation::{
    CorrelationConfig, SourceConfig, WebhookAdapter, WebhookAuth, WebhookFieldMap,
};
use prefixd::db::{ListParams, MockRepository, RepositoryTrait};
use prefixd::domain::FlowSpecRule;
use prefixd::error::{PrefixdError, Result as PrefixdResult};
use prefixd::fence::Turn;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use tower::ServiceExt;

struct FailingWithdrawals {
    inner: MockAnnouncer,
}

impl FlowSpecAnnouncer for FailingWithdrawals {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl FlowSpecWriter for FailingWithdrawals {
    async fn announce(&self, rule: &FlowSpecRule, auth: AddAuth<'_>) -> PrefixdResult<()> {
        self.inner.announce(rule, auth).await
    }
    async fn withdraw(&self, _: &FlowSpecRule, _: &Turn) -> PrefixdResult<()> {
        Err(PrefixdError::BgpWithdrawalFailed(
            "seeded withdrawal failure".into(),
        ))
    }
}

#[async_trait::async_trait]
impl FlowSpecReader for FailingWithdrawals {
    async fn list_active(&self) -> PrefixdResult<Vec<FlowSpecRule>> {
        self.inner.list_active().await
    }
}

#[async_trait::async_trait]
impl PeerObserver for FailingWithdrawals {
    async fn session_status(&self) -> PrefixdResult<Vec<PeerStatus>> {
        self.inner.session_status().await
    }
}

fn correlation_config() -> CorrelationConfig {
    let mut sources = HashMap::new();
    for (name, weight) in [("detector_a", 1.0), ("detector_b", 1.5)] {
        sources.insert(
            name.to_string(),
            SourceConfig {
                weight,
                r#type: "detector".to_string(),
                confidence_mapping: HashMap::new(),
                ..Default::default()
            },
        );
    }
    CorrelationConfig {
        enabled: true,
        window_seconds: 300,
        min_sources: 1,
        confidence_threshold: 0.5,
        sources,
        default_weight: 1.0,
        ..Default::default()
    }
}

fn adapter_settings(webhook_adapters: Vec<WebhookAdapter>) -> Settings {
    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
    settings.correlation = correlation_config();
    settings.correlation.webhook_adapters = webhook_adapters;
    settings
}

async fn router_for(
    webhook_adapters: Vec<WebhookAdapter>,
    speaker: Arc<dyn FlowSpecAnnouncer>,
    safelist: Option<&str>,
) -> (Router, Arc<MockRepository>) {
    router_with_settings(adapter_settings(webhook_adapters), speaker, safelist).await
}

async fn router_with_settings(
    settings: Settings,
    speaker: Arc<dyn FlowSpecAnnouncer>,
    safelist: Option<&str>,
) -> (Router, Arc<MockRepository>) {
    let repo = Arc::new(MockRepository::new());
    if let Some(prefix) = safelist {
        repo.insert_safelist(prefix, "test", None).await.unwrap();
    }
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        repo.clone(),
        speaker,
        ".".into(),
    )
    .expect("create app state");
    (create_test_router(state), repo)
}

fn settings_with_reports_end(reports_end: bool, unban_hold_seconds: u32) -> Settings {
    let mut settings = adapter_settings(Vec::new());
    settings.timers.unban_hold_seconds = unban_hold_seconds;
    settings.correlation.sources.insert(
        "alertmanager".to_string(),
        SourceConfig {
            weight: 1.0,
            r#type: "telemetry".to_string(),
            confidence_mapping: HashMap::new(),
            reports_end: Some(reports_end),
            ..Default::default()
        },
    );
    settings
}

fn webhook_adapter(name: &str) -> WebhookAdapter {
    WebhookAdapter {
        name: name.to_string(),
        description: "test".into(),
        enabled: true,
        auth: WebhookAuth::None,
        root_path: None,
        fields: WebhookFieldMap {
            victim_ip: "$.ip".into(),
            vector: Some("$.vector".into()),
            timestamp: None,
            bps: Some("$.bps".into()),
            pps: Some("$.pps".into()),
            confidence: Some("$.score".into()),
            source_id: Some("$.id".into()),
            top_dst_ports: None,
            top_src_ports: None,
            action: Some("$.action".into()),
        },
        vector_map: HashMap::new(),
        default_vector: None,
        confidence_scale: None,
        source_id_prefix: None,
        transforms: HashMap::new(),
    }
}

fn alert(fingerprint: &str, status: &str) -> Value {
    json!({
        "status": status,
        "labels": {
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood",
            "severity": "critical",
            "alertname": "DDoS_Alert"
        },
        "annotations": {
            "bps": "100000000",
            "pps": "50000"
        },
        "startsAt": "2026-01-16T14:00:00Z",
        "endsAt": "0001-01-01T00:00:00Z",
        "generatorURL": "http://prometheus:9090/graph",
        "fingerprint": fingerprint
    })
}

fn alertmanager_payload(alerts: &[Value]) -> Value {
    json!({
        "version": "4",
        "status": "firing",
        "alerts": alerts,
        "groupLabels": {},
        "commonLabels": {},
        "commonAnnotations": {},
        "externalURL": "http://alertmanager.example.com"
    })
}

async fn post_json(app: &Router, uri: &str, body: &Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(uri)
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
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
async fn unreadable_stored_bans_do_not_request_a_batch_resend() {
    let ctx = common::TestContext::new().await;
    ctx.state.correlation_config.write().await.webhook_adapters = vec![webhook_adapter("rows")];
    let app = create_test_router(ctx.state.clone());
    let requests = [
        (
            "/v1/signals/alertmanager",
            alertmanager_payload(&[alert("damaged", "firing")]),
        ),
        (
            "/v1/signals/webhook/rows",
            json!({"id":"damaged", "ip":"203.0.113.11", "vector":"udp_flood", "score":0.9}),
        ),
    ];
    for (path, payload) in &requests {
        let (_, body) = post_json(&app, path, payload).await;
        assert_eq!(body["processed"], 1, "{path}: {body}");
    }
    let changed = sqlx::query("UPDATE events SET port_coverage = 'false'::jsonb")
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 2);
    for (path, payload) in requests {
        let (status, body) = post_json(&app, path, &payload).await;
        assert_eq!(
            body["results"][0]["code"], "internal_error",
            "{path}: {body}"
        );
        assert_eq!(body["failed"], 1, "{body}");
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
}

/// Only `labels.victim_ip` and `labels.vector` make a firing attack report.
/// `labels.instance` and `labels.alertname` are ordinary labels, so a node
/// alert and alerts relying on either old fallback create no event or rule;
/// each failure stays in its own 200 result and never fails a sibling.
#[tokio::test]
async fn alertmanager_only_victim_ip_and_vector_labels_make_an_attack_report() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(Vec::new(), speaker.clone(), None).await;
    let alerts = [
        (
            json!({
                "status": "firing",
                "labels": {
                    "instance": "203.0.113.10:9100",
                    "alertname": "NodeDiskFull",
                    "severity": "critical"
                },
                "annotations": {"summary": "disk full"},
                "startsAt": "2026-01-16T14:00:00Z",
                "endsAt": "0001-01-01T00:00:00Z",
                "fingerprint": "node-disk-full"
            }),
            "labels.vector",
        ),
        (
            json!({
                "status": "firing",
                "labels": {
                    "instance": "203.0.113.10:9100",
                    "vector": "udp_flood",
                    "severity": "critical"
                },
                "annotations": {},
                "startsAt": "2026-01-16T14:00:00Z",
                "fingerprint": "instance-not-victim"
            }),
            "labels.victim_ip",
        ),
        (
            json!({
                "status": "firing",
                "labels": {
                    "victim_ip": "203.0.113.10",
                    "alertname": "udp_flood",
                    "severity": "critical"
                },
                "annotations": {},
                "startsAt": "2026-01-16T14:00:00Z",
                "fingerprint": "alertname-not-vector"
            }),
            "labels.vector",
        ),
    ];
    for (index, (alert, expected_label)) in alerts.into_iter().enumerate() {
        let (status, json) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &alertmanager_payload(&[alert]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "alert {index}: {json}");
        assert_eq!(json["processed"], 0, "alert {index}: {json}");
        assert_eq!(json["failed"], 1, "alert {index}: {json}");
        assert_eq!(
            json["results"][0]["status"], "error",
            "alert {index}: {json}"
        );
        assert_eq!(
            json["results"][0]["code"], "validation_failed",
            "alert {index}: {json}"
        );
        let error = json["results"][0]["error"].as_str().unwrap_or_default();
        assert!(error.contains(expected_label), "alert {index}: {json}");
    }
    assert!(
        repo.list_events(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .is_empty()
    );
    for ip in ["203.0.113.10", "203.0.113.11"] {
        assert!(
            repo.list_mitigations_by_ip(ip, 10)
                .await
                .unwrap()
                .is_empty(),
            "{ip}"
        );
    }
    assert_eq!(speaker.announced_count().await, 0);
}

#[tokio::test]
async fn alertmanager_mixed_batch_still_handles_attack_alert() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(Vec::new(), speaker.clone(), None).await;
    let node_alert = json!({
        "status": "firing",
        "labels": {
            "instance": "203.0.113.11:9100",
            "alertname": "NodeDiskFull",
            "severity": "critical"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "mixed-node"
    });
    let attack = alert("mixed-attack", "firing");

    let (status, json) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &alertmanager_payload(&[node_alert, attack]),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["processed"], 1, "{json}");
    assert_eq!(json["failed"], 1, "{json}");
    assert_eq!(json["results"][0]["status"], "error", "{json}");
    assert_eq!(json["results"][0]["code"], "validation_failed", "{json}");
    assert_eq!(json["results"][1]["status"], "accepted", "{json}");
    assert!(json["results"][1]["mitigation_id"].is_string(), "{json}");

    let events = repo
        .list_events(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].source, "alertmanager");
    assert_eq!(events[0].victim_ip, "203.0.113.10");
    assert_eq!(events[0].vector, "udp_flood");
    assert!(
        repo.list_mitigations_by_ip("203.0.113.11", 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        repo.list_mitigations_by_ip("203.0.113.10", 10)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(speaker.announced_count().await, 1);
}

/// A firing stored by 0.31.0 from `labels.instance` has a fingerprint and
/// `startsAt` that its resolve repeats, but no `victim_ip` or `vector` on the
/// resolved alert. The resolve still ends the stored firing's rule.
#[tokio::test]
async fn alertmanager_resolve_without_attack_labels_ends_stored_firing() {
    for kept in [
        None,
        Some(("victim_ip", "203.0.113.10")),
        Some(("vector", "udp_flood")),
    ] {
        resolve_ends_stored_firing(kept).await;
    }
}

/// `kept` is the one attack label the resolve still carries.
async fn resolve_ends_stored_firing(kept: Option<(&str, &str)>) {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(Vec::new(), speaker.clone(), None).await;
    let firing = alert("legacy-firing", "firing");
    let (status, seeded) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &alertmanager_payload(std::slice::from_ref(&firing)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{seeded}");
    assert_eq!(seeded["results"][0]["status"], "accepted", "{seeded}");
    let mitigation_id = seeded["results"][0]["mitigation_id"].clone();
    assert!(mitigation_id.is_string(), "{seeded}");
    assert_eq!(speaker.announced_count().await, 1);

    let mut resolved = json!({
        "status": "resolved",
        "labels": {
            "instance": "203.0.113.10:9090",
            "alertname": "udp_flood",
            "severity": "critical"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "endsAt": "2026-01-16T14:05:00Z",
        "fingerprint": "legacy-firing"
    });
    if let Some((label, value)) = kept {
        resolved["labels"][label] = json!(value);
    }
    let (status, json) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &alertmanager_payload(&[resolved]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["processed"], 1, "{json}");
    assert_eq!(json["failed"], 0, "{json}");
    assert!(
        json["results"][0]["status"]
            .as_str()
            .is_some_and(|status| status.starts_with("withdrawn")),
        "{json}"
    );
    assert_eq!(json["results"][0]["mitigation_id"], mitigation_id, "{json}");
    assert_eq!(speaker.announced_count().await, 0);
    let mitigations = repo
        .list_mitigations_by_ip("203.0.113.10", 10)
        .await
        .unwrap();
    assert_eq!(mitigations.len(), 1);
    assert_eq!(
        mitigations[0].status,
        prefixd::domain::MitigationStatus::Withdrawn
    );
}

/// Unsupported webhook versions stay refused with 400 before anything is stored.
#[tokio::test]
async fn alertmanager_refuses_unsupported_webhook_versions() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(Vec::new(), speaker, None).await;
    for version in ["2", "3", "5", ""] {
        let mut payload = alertmanager_payload(&[alert("unsupported-ver", "firing")]);
        payload["version"] = json!(version);

        let (status, json) = post_json(&app, "/v1/signals/alertmanager", &payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "version={version}: {json}");
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|text| text.contains("expected '4' or '1'")),
            "version={version}: {json}"
        );
    }
    let events = repo.list_events(&ListParams::default()).await.unwrap();
    assert!(events.is_empty());
}

fn grafana_v1_payload(alerts: &[Value]) -> Value {
    json!({
        "receiver": "prefixd",
        "status": alerts.first().and_then(|a| a["status"].as_str()).unwrap_or("firing"),
        "alerts": alerts,
        "groupLabels": {"alertname": "DDoS_Alert"},
        "commonLabels": {},
        "commonAnnotations": {},
        "externalURL": "http://grafana.example.com",
        "version": "1",
        "groupKey": "{}:{alertname=\"DDoS_Alert\"}",
        "truncatedAlerts": 0,
        "orgId": 1,
        "title": "[FIRING:1] DDoS_Alert",
        "state": "alerting",
        "message": "attack detected"
    })
}

fn alert_at(fingerprint: &str, status: &str, starts_at: &str, ends_at: &str) -> Value {
    let mut item = alert(fingerprint, status);
    item["startsAt"] = json!(starts_at);
    item["endsAt"] = json!(ends_at);
    item
}

#[tokio::test]
async fn grafana_v1_resolve_with_end_time_withdraws_and_second_end_is_replay() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(Vec::new(), speaker.clone(), None).await;

    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let firing = alert_at("graf-fp-1", "firing", t0, "0001-01-01T00:00:00Z");

    let (status, body) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(std::slice::from_ref(&firing)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 1, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    let mitigation_id = body["results"][0]["mitigation_id"].clone();
    assert_eq!(speaker.announced_count().await, 1);

    // Resend while firing keeps startsAt -> duplicate.
    let (status, dup) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[firing]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dup}");
    assert_eq!(dup["results"][0]["status"], "duplicate", "{dup}");
    assert_eq!(speaker.announced_count().await, 1);

    // Resolve with startsAt = endsAt = T1 withdraws the T0 rule.
    let resolved = alert_at("graf-fp-1", "resolved", t1, t1);
    let (status, end1) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(std::slice::from_ref(&resolved)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end1}");
    assert_eq!(end1["processed"], 1, "{end1}");
    assert_eq!(end1["failed"], 0, "{end1}");
    assert_eq!(end1["results"][0]["status"], "withdrawn", "{end1}");
    assert_eq!(end1["results"][0]["mitigation_id"], mitigation_id, "{end1}");
    assert_eq!(speaker.announced_count().await, 0);

    // Second resolve replays the first end's event and changes nothing.
    let events_before = repo
        .list_events(&ListParams::default())
        .await
        .unwrap()
        .len();
    let (status, end2) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[resolved]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end2}");
    assert_eq!(end2["processed"], 1, "{end2}");
    assert_eq!(end2["failed"], 0, "{end2}");
    assert_eq!(end2["results"][0]["status"], "withdrawn", "{end2}");
    assert_eq!(
        end2["results"][0]["event_id"], end1["results"][0]["event_id"],
        "second resolve must replay original unban event: {end2}"
    );
    let events_after = repo
        .list_events(&ListParams::default())
        .await
        .unwrap()
        .len();
    assert_eq!(events_before, events_after);
}

#[tokio::test]
async fn grafana_v1_late_end_after_newer_firing_leaves_newer_firing_intact() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, _) = router_for(Vec::new(), speaker.clone(), None).await;

    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let t2 = "2026-01-16T14:10:00Z";
    let t3 = "2026-01-16T14:15:00Z";

    let (status, first) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("graf-late", "firing", t0, "0001-01-01T00:00:00Z")]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["results"][0]["status"], "accepted", "{first}");

    let (status, second) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("graf-late", "firing", t2, "0001-01-01T00:00:00Z")]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["results"][0]["status"], "extended", "{second}");
    assert_eq!(speaker.announced_count().await, 1);

    // Late end at T1 (T0 < T1 < T2) matches T0, not T2, leaving T2 active.
    let (status, late) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("graf-late", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{late}");
    assert_eq!(
        late["results"][0]["status"], "no_active_mitigation",
        "{late}"
    );
    assert_eq!(speaker.announced_count().await, 1);

    // A resend of the same late end replays it and does not touch T2.
    let (status, late_again) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("graf-late", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{late_again}");
    assert_eq!(
        late_again["results"][0]["event_id"], late["results"][0]["event_id"],
        "{late_again}"
    );
    assert_eq!(speaker.announced_count().await, 1);

    // End at T3 >= T2 withdraws T2.
    let (status, current) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("graf-late", "resolved", t3, t3)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{current}");
    assert_eq!(current["results"][0]["status"], "withdrawn", "{current}");
    assert_eq!(speaker.announced_count().await, 0);
}

#[tokio::test]
async fn grafana_v1_resolve_ignores_other_source_and_other_pop() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(Vec::new(), speaker.clone(), None).await;

    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let t2 = "2026-01-16T14:06:00Z";
    let t3 = "2026-01-16T14:10:00Z";

    // Seed a ban from another source with the exact same fingerprint prefix.
    let other_source = json!({
        "timestamp": t0,
        "source": "detector_a",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "confidence": 0.9,
        "event_id": "shared-fp:2026-01-16T14:00:00.000000000Z",
        "action": "ban"
    });
    let (status, seeded) = post_json(&app, "/v1/events", &other_source).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{seeded}");
    assert_eq!(speaker.announced_count().await, 1);

    // Grafana v1 resolve for alertmanager must NOT match or withdraw detector_a's ban.
    let (status, res) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("shared-fp", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(res["results"][0]["status"], "no_active_mitigation", "{res}");
    assert_eq!(speaker.announced_count().await, 1);

    // Now fire an alertmanager ban on this POP for a second victim (203.0.113.11) at T1,
    // then insert a newer alertmanager ban for another POP (pop-other) at T2.
    let mut own_fire = alert_at("pop-scoped-fp", "firing", t1, "0001-01-01T00:00:00Z");
    own_fire["labels"]["victim_ip"] = json!("203.0.113.11");
    let (status, own_ban) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[own_fire]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own_ban}");
    assert_eq!(own_ban["results"][0]["status"], "accepted", "{own_ban}");
    assert_eq!(speaker.announced_count().await, 2);

    let mut foreign = prefixd::domain::AttackEvent::from_input(prefixd::domain::AttackEventInput {
        event_id: Some("pop-scoped-fp:2026-01-16T14:06:00.000000000Z".into()),
        timestamp: t2.parse().unwrap(),
        source: "alertmanager".into(),
        victim_ip: "203.0.113.11".into(),
        vector: prefixd::domain::AttackVector::UdpFlood,
        bps: None,
        pps: None,
        direction: None,
        outgoing_bps: None,
        outgoing_pps: None,
        top_dst_ports: None,
        top_src_ports: None,
        confidence: Some(0.9),
        action: "ban".into(),
        raw_details: None,
    });
    foreign.ban_admission_pop = Some("pop-other".into());
    repo.insert_event(&foreign).await.unwrap();

    // Resolving at T3 on this POP skips pop-other's T2 ban and withdraws this POP's T1 ban,
    // leaving detector_a's 203.0.113.10 rule intact.
    let mut own_resolve = alert_at("pop-scoped-fp", "resolved", t3, t3);
    own_resolve["labels"]["victim_ip"] = json!("203.0.113.11");
    let (status, end_own) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[own_resolve]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end_own}");
    assert_eq!(end_own["results"][0]["status"], "withdrawn", "{end_own}");
    assert_eq!(speaker.announced_count().await, 1);
}

#[tokio::test]
async fn alertmanager_unmatched_end_closes_earlier_firing_and_replays() {
    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let t2 = "2026-01-16T14:10:00Z";
    for reports_end in [false, true] {
        for version in ["1", "4"] {
            let speaker = Arc::new(MockAnnouncer::new());
            let (app, _) = router_with_settings(
                settings_with_reports_end(reports_end, 0),
                speaker.clone(),
                None,
            )
            .await;
            let wrap = |alerts: &[Value]| {
                let mut p = grafana_v1_payload(alerts);
                p["version"] = json!(version);
                p
            };
            let (status, fired) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &wrap(&[alert_at("unmatched", "firing", t0, "0001-01-01T00:00:00Z")]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{fired}");
            assert_eq!(speaker.announced_count().await, 1);

            // No firing with startsAt T1 is stored; the earliest firing T0 still closes.
            let (status, end) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &wrap(&[alert_at("unmatched", "resolved", t1, t1)]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{end}");
            assert_eq!(
                end["results"][0]["status"], "withdrawn",
                "v={version} reports_end={reports_end}: {end}"
            );
            assert_eq!(speaker.announced_count().await, 0);

            // A late firing with the end's own ID answers attack_already_ended.
            let (status, late) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &wrap(&[alert_at("unmatched", "firing", t1, "0001-01-01T00:00:00Z")]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{late}");
            assert_eq!(
                late["results"][0]["status"], "attack_already_ended",
                "v={version} reports_end={reports_end}: {late}"
            );
            assert_eq!(speaker.announced_count().await, 0);

            // A newer firing opens a rule; resending the old end replays its stored answer.
            let (status, next) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &wrap(&[alert_at("unmatched", "firing", t2, "0001-01-01T00:00:00Z")]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{next}");
            assert_eq!(speaker.announced_count().await, 1);
            let (status, replay) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &wrap(&[alert_at("unmatched", "resolved", t1, t1)]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{replay}");
            assert_eq!(
                replay["results"][0]["event_id"],
                end["results"][0]["event_id"]
            );
            assert_eq!(speaker.announced_count().await, 1);

            let (status, real) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &wrap(&[alert_at("unmatched", "resolved", t2, t2)]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{real}");
            assert_eq!(real["results"][0]["status"], "withdrawn", "{real}");
            assert_eq!(speaker.announced_count().await, 0);
        }
    }
}

#[tokio::test]
async fn grafana_v1_lookup_failure_returns_503_retryable() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(Vec::new(), speaker.clone(), None).await;

    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let (status, fired) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("graf-fail", "firing", t0, "0001-01-01T00:00:00Z")]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fired}");
    assert_eq!(speaker.announced_count().await, 1);

    repo.fail_unban_reads
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, failed) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("graf-fail", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{failed}");
    assert_eq!(failed["processed"], 0, "{failed}");
    assert_eq!(failed["failed"], 1, "{failed}");
    assert_eq!(failed["results"][0]["status"], "error", "{failed}");
    assert_eq!(
        failed["results"][0]["code"], "lookup_unavailable",
        "{failed}"
    );
    assert_eq!(speaker.announced_count().await, 1);

    // Retry succeeds after storage recovers.
    repo.fail_unban_reads
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, recovered) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("graf-fail", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{recovered}");
    assert_eq!(
        recovered["results"][0]["status"], "withdrawn",
        "{recovered}"
    );
    assert_eq!(speaker.announced_count().await, 0);
}

#[tokio::test]
async fn grafana_v1_and_v4_skip_health_alerts_and_outage_reasons_but_keep_keeplast_firings() {
    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let t2 = "2026-01-16T14:10:00Z";
    let t3 = "2026-01-16T14:15:00Z";

    for reports_end in [false, true] {
        for version in ["1", "4"] {
            let speaker = Arc::new(MockAnnouncer::new());
            let (app, repo) = router_with_settings(
                settings_with_reports_end(reports_end, 0),
                speaker.clone(),
                None,
            )
            .await;
            let wrap = |alerts: &[Value]| {
                let mut p = grafana_v1_payload(alerts);
                p["version"] = json!(version);
                p
            };

            // 1. Firing and resolved DatasourceNoData / DatasourceError with static labels
            // are skipped in BOTH v1 and v4 with HTTP 200 and validation_failed.
            for alertname in ["DatasourceNoData", "DatasourceError"] {
                for status_str in ["firing", "resolved"] {
                    let mut health = alert_at("ds-health", status_str, t0, t1);
                    health["labels"]["alertname"] = json!(alertname);
                    health["labels"]["rulename"] = json!("DDoS_Alert");
                    let (status, body) =
                        post_json(&app, "/v1/signals/alertmanager", &wrap(&[health])).await;
                    assert_eq!(
                        status,
                        StatusCode::OK,
                        "{version} {alertname} {status_str}: {body}"
                    );
                    assert_eq!(body["processed"], 0, "{body}");
                    assert_eq!(body["failed"], 1, "{body}");
                    assert_eq!(body["results"][0]["code"], "validation_failed", "{body}");
                }
            }

            // 2. Firing with exact reason Error or NoData (Grafana "Alerting" on error/no-data)
            // never creates a ban or event.
            for reason in ["NoData", "Error"] {
                let mut outage_fire = alert_at("outage-fire", "firing", t0, "0001-01-01T00:00:00Z");
                outage_fire["annotations"]["grafana_state_reason"] = json!(reason);
                let (status, body) =
                    post_json(&app, "/v1/signals/alertmanager", &wrap(&[outage_fire])).await;
                assert_eq!(status, StatusCode::OK, "{version} {reason}: {body}");
                assert_eq!(body["processed"], 0, "{body}");
                assert_eq!(body["failed"], 1, "{body}");
                assert_eq!(body["results"][0]["code"], "validation_failed", "{body}");
            }
            assert_eq!(speaker.announced_count().await, 0);
            assert!(
                repo.list_events(&ListParams::default())
                    .await
                    .unwrap()
                    .is_empty()
            );

            // 3. Firing with "Error, KeepLast" or "NoData, KeepLast" stays a real attack.
            let mut kl_fire = alert_at("kl-attack", "firing", t0, "0001-01-01T00:00:00Z");
            kl_fire["annotations"]["grafana_state_reason"] = json!("Error, KeepLast");
            let (status, body) =
                post_json(&app, "/v1/signals/alertmanager", &wrap(&[kl_fire])).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{version} reports_end={reports_end}: {body}"
            );
            assert_eq!(body["results"][0]["status"], "accepted", "{body}");
            assert_eq!(speaker.announced_count().await, 1);

            let mut kl_nodata = alert_at("kl-attack", "firing", t1, "0001-01-01T00:00:00Z");
            kl_nodata["annotations"]["grafana_state_reason"] = json!("NoData, KeepLast");
            let (status, body) =
                post_json(&app, "/v1/signals/alertmanager", &wrap(&[kl_nodata])).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["results"][0]["status"], "extended", "{body}");

            // 4. Resolves with Updated or any reason containing NoData/Error do NOT end the attack.
            for reason in [
                "Updated",
                "NoData",
                "Error",
                "Error, KeepLast",
                "NoData, KeepLast",
            ] {
                let mut bad_end = alert_at("kl-attack", "resolved", t1, t2);
                bad_end["annotations"]["grafana_state_reason"] = json!(reason);
                let (status, body) =
                    post_json(&app, "/v1/signals/alertmanager", &wrap(&[bad_end])).await;
                assert_eq!(status, StatusCode::OK, "{version} {reason}: {body}");
                assert_eq!(body["processed"], 0, "{body}");
                assert_eq!(body["failed"], 1, "{body}");
                assert_eq!(body["results"][0]["code"], "validation_failed", "{body}");
            }
            assert_eq!(speaker.announced_count().await, 1);

            // 5. After an Updated resolve, a new firing with later startsAt followed by a real
            // resolve withdraws the rule (closing earlier firings of the same fingerprint too).
            let new_fire = alert_at("kl-attack", "firing", t2, "0001-01-01T00:00:00Z");
            let (status, body) =
                post_json(&app, "/v1/signals/alertmanager", &wrap(&[new_fire])).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["results"][0]["status"], "extended", "{body}");

            let real_end = alert_at("kl-attack", "resolved", t2, t3);
            let (status, body) =
                post_json(&app, "/v1/signals/alertmanager", &wrap(&[real_end])).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{version} reports_end={reports_end}: {body}"
            );
            assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
            assert_eq!(speaker.announced_count().await, 0);

            // 6. Paused and RuleDeleted resolves DO withdraw an active mitigation.
            for (fp, reason) in [("paused-fp", "Paused"), ("deleted-fp", "RuleDeleted")] {
                let fire = alert_at(fp, "firing", t0, "0001-01-01T00:00:00Z");
                let (status, _) = post_json(&app, "/v1/signals/alertmanager", &wrap(&[fire])).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(speaker.announced_count().await, 1);

                let mut end = alert_at(fp, "resolved", t0, t1);
                end["annotations"]["grafana_state_reason"] = json!(reason);
                let (status, body) =
                    post_json(&app, "/v1/signals/alertmanager", &wrap(&[end])).await;
                assert_eq!(status, StatusCode::OK, "{version} {reason}: {body}");
                assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
                assert_eq!(speaker.announced_count().await, 0);
            }

            // 7. Plain Alertmanager rules named like Grafana health alerts work without
            // rulename, and a reason merely containing Error is not skipped.
            for alertname in ["DatasourceNoData", "DatasourceError"] {
                let fp = format!("plain-{alertname}");
                let mut plain = alert_at(&fp, "firing", t0, "0001-01-01T00:00:00Z");
                plain["labels"]["alertname"] = json!(alertname);
                let (status, body) =
                    post_json(&app, "/v1/signals/alertmanager", &wrap(&[plain])).await;
                assert_eq!(status, StatusCode::OK, "{version} {alertname}: {body}");
                assert_eq!(body["results"][0]["status"], "accepted", "{body}");
                assert_eq!(speaker.announced_count().await, 1);
                let end = alert_at(&fp, "resolved", t0, t1);
                let (status, body) =
                    post_json(&app, "/v1/signals/alertmanager", &wrap(&[end])).await;
                assert_eq!(status, StatusCode::OK, "{version} {alertname}: {body}");
                assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
                assert_eq!(speaker.announced_count().await, 0);
            }
            let fire = alert_at("no-error-fp", "firing", t0, "0001-01-01T00:00:00Z");
            let (status, body) = post_json(&app, "/v1/signals/alertmanager", &wrap(&[fire])).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(speaker.announced_count().await, 1);
            let mut end = alert_at("no-error-fp", "resolved", t0, t1);
            end["annotations"]["grafana_state_reason"] = json!("No Error");
            let (status, body) = post_json(&app, "/v1/signals/alertmanager", &wrap(&[end])).await;
            assert_eq!(status, StatusCode::OK, "{version}: {body}");
            assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
            assert_eq!(speaker.announced_count().await, 0);
        }
    }
}

#[tokio::test]
async fn grafana_v1_ha_ends_at_lookup_reports_end_other_fp_hold_and_pause() {
    let t0 = "2026-01-16T14:00:10Z";
    let t_before = "2026-01-16T14:00:00Z";
    let t_end = "2026-01-16T14:05:00Z";

    // HA peer resolve with startsAt < stored firing <= endsAt withdraws (both reports_end values).
    for reports_end in [false, true] {
        let speaker = Arc::new(MockAnnouncer::new());
        let (app, _) = router_with_settings(
            settings_with_reports_end(reports_end, 0),
            speaker.clone(),
            None,
        )
        .await;
        let (status, fired) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &grafana_v1_payload(&[alert_at("ha-fp", "firing", t0, "0001-01-01T00:00:00Z")]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{fired}");
        assert_eq!(speaker.announced_count().await, 1);

        let (status, resolved) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &grafana_v1_payload(&[alert_at("ha-fp", "resolved", t_before, t_end)]),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "reports_end={reports_end}: {resolved}"
        );
        assert_eq!(resolved["results"][0]["status"], "withdrawn", "{resolved}");
        assert_eq!(speaker.announced_count().await, 0);
    }

    // With reports_end: true, another open fingerprint on the same victim keeps holding the rule.
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, _) =
        router_with_settings(settings_with_reports_end(true, 0), speaker.clone(), None).await;
    for fp in ["fp-a", "fp-b"] {
        let (status, body) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &grafana_v1_payload(&[alert_at(fp, "firing", t0, "0001-01-01T00:00:00Z")]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, kept) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("fp-a", "resolved", t_end, t_end)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{kept}");
    assert_eq!(kept["results"][0]["status"], "rule_kept", "{kept}");
    assert_eq!(speaker.announced_count().await, 1);

    let (status, withdrawn) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("fp-b", "resolved", t_end, t_end)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(
        withdrawn["results"][0]["status"], "withdrawn",
        "{withdrawn}"
    );
    assert_eq!(speaker.announced_count().await, 0);

    // Held unban (unban_hold_seconds = 60) defers withdrawal on version "1".
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, _) =
        router_with_settings(settings_with_reports_end(true, 60), speaker.clone(), None).await;
    let (status, fired) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("hold-fp", "firing", t0, "0001-01-01T00:00:00Z")]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fired}");
    let (status, deferred) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("hold-fp", "resolved", t_end, t_end)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deferred}");
    assert_eq!(
        deferred["results"][0]["status"], "unban_deferred",
        "{deferred}"
    );
    assert_eq!(speaker.announced_count().await, 1);

    // Paused POP refuses new version "1" firing with status "paused" and creates no rule.
    let speaker = Arc::new(MockAnnouncer::new());
    let settings = settings_with_reports_end(true, 0);
    let pop = settings.pop.clone();
    let (app, repo) = router_with_settings(settings, speaker.clone(), None).await;
    repo.set_automation(&pop, true, "admin", Some("maintenance"), None, None)
        .await
        .unwrap();
    let (status, paused) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at(
            "paused-pop-fp",
            "firing",
            t0,
            "0001-01-01T00:00:00Z",
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{paused}");
    assert_eq!(paused["results"][0]["status"], "paused", "{paused}");
    assert_eq!(speaker.announced_count().await, 0);
}

#[tokio::test]
async fn grafana_resolve_missing_labels_uses_same_id_firing_before_refusal() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, _) = router_for(Vec::new(), speaker.clone(), None).await;

    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    for (i, (fp, victim)) in [
        ("graf-nolabel", "203.0.113.10"),
        ("graf-nolabel-shift", "203.0.113.11"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut fire = alert_at(fp, "firing", t0, "0001-01-01T00:00:00Z");
        fire["labels"]["victim_ip"] = json!(victim);
        let (status, fired) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &grafana_v1_payload(&[fire]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{fired}");
        assert_eq!(speaker.announced_count().await, i + 1);
    }

    // Same startsAt finds the stored firing and reads the missing labels.
    let resolved_missing = json!({
        "status": "resolved",
        "labels": {"alertname": "DDoS_Alert"},
        "annotations": {},
        "startsAt": t0,
        "endsAt": t1,
        "fingerprint": "graf-nolabel"
    });
    let (status, end) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[resolved_missing]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end}");
    assert_eq!(end["results"][0]["status"], "withdrawn", "{end}");
    assert_eq!(speaker.announced_count().await, 1);

    // Missing labels with a shifted startsAt cannot read the labels without the old lookup.
    let shifted_missing = json!({
        "status": "resolved",
        "labels": {"alertname": "DDoS_Alert"},
        "annotations": {},
        "startsAt": t1,
        "endsAt": t1,
        "fingerprint": "graf-nolabel-shift"
    });
    let (status, miss) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[shifted_missing]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{miss}");
    assert_eq!(miss["results"][0]["code"], "validation_failed", "{miss}");
    assert!(
        miss["results"][0]["error"]
            .as_str()
            .is_some_and(|e| e.contains("matches this fingerprint and startsAt")),
        "{miss}"
    );
    assert_eq!(speaker.announced_count().await, 1);
}

/// Alertmanager keeps its 200 envelope: a validation failure carries
/// `validation_failed`, and a processed alert omits `code`.
#[tokio::test]
async fn alertmanager_batch_reports_per_alert_codes() {
    let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());
    let (app, _) = router_for(Vec::new(), speaker, None).await;
    let good = alert("code-am-good", "firing");
    let missing_ip = json!({
        "status": "firing",
        "labels": {"vector": "udp_flood"},
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "code-am-bad"
    });

    let (status, json) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &alertmanager_payload(&[good, missing_ip]),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["processed"], 1, "{json}");
    assert_eq!(json["failed"], 1, "{json}");
    assert_eq!(json["results"][0]["status"], "accepted", "{json}");
    assert!(
        json["results"][0].get("code").is_none(),
        "processed alert must omit code: {json}"
    );
    assert_eq!(json["results"][1]["status"], "error", "{json}");
    assert_eq!(json["results"][1]["code"], "validation_failed", "{json}");
    assert!(
        json["results"][1]["error"]
            .as_str()
            .unwrap()
            .contains("missing victim_ip"),
        "{json}"
    );
}

/// Alertmanager answers 503 when a failed item is a retryable server failure,
/// and that item carries the failure's code.
#[tokio::test]
async fn alertmanager_retryable_unban_returns_503_with_item_code() {
    let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(FailingWithdrawals {
        inner: MockAnnouncer::new(),
    });
    let (app, _) = router_for(Vec::new(), speaker, None).await;
    let firing = alert("code-am-retry", "firing");
    let (status, seeded) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &alertmanager_payload(std::slice::from_ref(&firing)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{seeded}");
    assert_eq!(seeded["results"][0]["status"], "accepted", "{seeded}");
    assert!(seeded["results"][0].get("code").is_none(), "{seeded}");

    let mut resolved = firing;
    resolved["status"] = json!("resolved");
    let (status, json) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &alertmanager_payload(&[resolved]),
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
    assert_eq!(json["processed"], 0, "{json}");
    assert_eq!(json["failed"], 1, "{json}");
    assert_eq!(json["results"][0]["status"], "error", "{json}");
    assert_eq!(
        json["results"][0]["code"], "withdrawal_incomplete",
        "{json}"
    );
    assert!(json["results"][0]["error"].is_string(), "{json}");
}

/// Webhook keeps its 200 envelope: a mapping failure carries
/// `validation_failed`, and a processed event omits `code`.
#[tokio::test]
async fn webhook_batch_reports_per_event_codes() {
    let mut adapter = webhook_adapter("codes");
    adapter.root_path = Some("$.events[*]".into());
    let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());
    let (app, _) = router_for(vec![adapter], speaker, None).await;
    let body = json!({
        "events": [
            {
                "id": "code-web-ok",
                "ip": "203.0.113.10",
                "vector": "udp_flood",
                "bps": 100000,
                "pps": 500,
                "score": 0.9
            },
            {
                "id": "code-web-bad",
                "ip": "https://canary.invalid/private-token",
                "vector": "udp_flood"
            }
        ]
    });

    let (status, json) = post_json(&app, "/v1/signals/webhook/codes", &body).await;
    assert!(!json.to_string().contains("private-token"));

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["processed"], 1, "{json}");
    assert_eq!(json["failed"], 1, "{json}");
    assert_eq!(json["results"][0]["status"], "accepted", "{json}");
    assert!(
        json["results"][0].get("code").is_none(),
        "processed event must omit code: {json}"
    );
    assert_eq!(json["results"][1]["status"], "error", "{json}");
    assert_eq!(json["results"][1]["code"], "validation_failed", "{json}");
    assert!(
        json["results"][1]["error"]
            .as_str()
            .unwrap()
            .contains("victim_ip"),
        "{json}"
    );
}

/// Several values on a field path are a per-item mapping error, never a
/// defaulted action. An action path selecting two "unban" values must not
/// become a ban that creates or extends a rule.
#[tokio::test]
async fn webhook_refuses_several_action_matches_without_creating_a_rule() {
    let mut adapter = webhook_adapter("ambiguous");
    adapter.fields.action = Some("$.actions[*]".into());
    let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(vec![adapter], speaker, None).await;
    let body = json!({
        "id": "ambiguous-action",
        "ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 100000,
        "pps": 500,
        "score": 0.9,
        "actions": ["unban", "unban"]
    });

    let (status, answer) = post_json(&app, "/v1/signals/webhook/ambiguous", &body).await;

    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["processed"], 0, "{answer}");
    assert_eq!(answer["failed"], 1, "{answer}");
    assert_eq!(answer["results"][0]["status"], "error", "{answer}");
    assert_eq!(
        answer["results"][0]["code"], "validation_failed",
        "{answer}"
    );
    assert!(
        answer["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("action"),
        "{answer}"
    );
    assert!(
        repo.list_mitigations_by_ip("203.0.113.10", 10)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A mixed batch keeps HTTP 200, processes the valid item and refuses only
/// the item whose field path selects several values.
#[tokio::test]
async fn webhook_mixed_batch_processes_valid_item_and_refuses_several_matches() {
    let mut adapter = webhook_adapter("mixed");
    adapter.root_path = Some("$.events[*]".into());
    adapter.fields.action = Some("$.actions[*]".into());
    let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(vec![adapter], speaker, None).await;
    let body = json!({
        "events": [
            {
                "id": "mixed-valid",
                "ip": "203.0.113.10",
                "vector": "udp_flood",
                "bps": 100000,
                "pps": 500,
                "score": 0.9,
                "actions": ["ban"]
            },
            {
                "id": "mixed-ambiguous",
                "ip": "203.0.113.11",
                "vector": "udp_flood",
                "bps": 100000,
                "pps": 500,
                "score": 0.9,
                "actions": ["unban", "unban"]
            }
        ]
    });
    let (status, answer) = post_json(&app, "/v1/signals/webhook/mixed", &body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["processed"], 1, "{answer}");
    assert_eq!(answer["failed"], 1, "{answer}");
    assert_eq!(answer["results"][0]["status"], "accepted", "{answer}");
    assert!(
        answer["results"][0]["mitigation_id"].is_string(),
        "{answer}"
    );
    assert_eq!(answer["results"][1]["status"], "error", "{answer}");
    assert_eq!(
        answer["results"][1]["code"], "validation_failed",
        "{answer}"
    );
    assert!(
        answer["results"][1]["error"]
            .as_str()
            .unwrap()
            .contains("action"),
        "{answer}"
    );
    assert!(
        !repo
            .list_mitigations_by_ip("203.0.113.10", 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        repo.list_mitigations_by_ip("203.0.113.11", 10)
            .await
            .unwrap()
            .is_empty()
    );
}

/// An unban with several confidence values drops confidence and still reaches
/// its rules; a ban with several confidence values stays refused.
#[tokio::test]
async fn webhook_unban_drops_several_confidence_matches_and_withdraws_the_rule() {
    let mut adapter = webhook_adapter("confidence");
    adapter.fields.confidence = Some("$.scores[*]".into());
    let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());
    let (app, _) = router_for(vec![adapter], speaker, None).await;
    let ban = json!({
        "id": "confidence-ban",
        "ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 100000,
        "pps": 500,
        "scores": [0.9],
        "action": "ban"
    });
    let (status, answer) = post_json(&app, "/v1/signals/webhook/confidence", &ban).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["processed"], 1, "{answer}");
    assert_eq!(answer["failed"], 0, "{answer}");
    assert_eq!(answer["results"][0]["status"], "accepted", "{answer}");
    let mitigation_id = answer["results"][0]["mitigation_id"].clone();
    assert!(mitigation_id.is_string(), "{answer}");

    let ban_several = json!({
        "id": "confidence-ban-several",
        "ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 100000,
        "pps": 500,
        "scores": [0.9, 0.8],
        "action": "ban"
    });
    let (status, answer) = post_json(&app, "/v1/signals/webhook/confidence", &ban_several).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["processed"], 0, "{answer}");
    assert_eq!(answer["failed"], 1, "{answer}");
    assert_eq!(answer["results"][0]["status"], "error", "{answer}");
    assert_eq!(
        answer["results"][0]["code"], "validation_failed",
        "{answer}"
    );

    let unban = json!({
        "id": "confidence-unban",
        "ip": "203.0.113.10",
        "vector": "udp_flood",
        "scores": [0.9, 0.8],
        "action": "unban"
    });
    let (status, answer) = post_json(&app, "/v1/signals/webhook/confidence", &unban).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["processed"], 1, "{answer}");
    assert_eq!(answer["failed"], 0, "{answer}");
    assert_eq!(answer["results"][0]["status"], "withdrawn", "{answer}");
    assert_eq!(
        answer["results"][0]["mitigation_id"], mitigation_id,
        "{answer}"
    );
}

/// A webhook admission refusal keeps its typed cause code in the 200 envelope.
#[tokio::test]
async fn webhook_admission_refusal_reports_typed_code() {
    let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());
    let (app, _) = router_for(
        vec![webhook_adapter("typed")],
        speaker,
        Some("203.0.113.10"),
    )
    .await;
    let body = json!({
        "id": "code-web-typed",
        "ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 100000,
        "pps": 500,
        "score": 0.9
    });

    let (status, json) = post_json(&app, "/v1/signals/webhook/typed", &body).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["processed"], 0, "{json}");
    assert_eq!(json["failed"], 1, "{json}");
    assert_eq!(json["results"][0]["status"], "error", "{json}");
    assert_eq!(json["results"][0]["code"], "safelisted", "{json}");
    assert!(
        json["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("safelisted"),
        "{json}"
    );
}

/// A webhook unban whose withdrawal fails answers 503 and reports
/// `withdrawal_incomplete` on the failed item.
#[tokio::test]
async fn webhook_retryable_unban_returns_503_with_item_code() {
    let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(FailingWithdrawals {
        inner: MockAnnouncer::new(),
    });
    let (app, _) = router_for(vec![webhook_adapter("retry")], speaker, None).await;
    let ban = json!({
        "id": "code-web-retry-ban",
        "ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 100000,
        "pps": 500,
        "score": 0.9
    });
    let (status, seeded) = post_json(&app, "/v1/signals/webhook/retry", &ban).await;
    assert_eq!(status, StatusCode::OK, "{seeded}");
    assert_eq!(seeded["results"][0]["status"], "accepted", "{seeded}");

    let unban = json!({
        "id": "code-web-retry-unban",
        "ip": "203.0.113.10",
        "vector": "udp_flood",
        "score": 0.9,
        "action": "unban"
    });
    let (status, json) = post_json(&app, "/v1/signals/webhook/retry", &unban).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
    assert_eq!(json["processed"], 0, "{json}");
    assert_eq!(json["failed"], 1, "{json}");
    assert_eq!(json["results"][0]["status"], "error", "{json}");
    assert_eq!(
        json["results"][0]["code"], "withdrawal_incomplete",
        "{json}"
    );
    assert!(json["results"][0]["error"].is_string(), "{json}");
}

/// FastNetMon has no result envelope; its failures are standard coded
/// `ErrorResponse` bodies.
#[tokio::test]
async fn fastnetmon_validation_error_is_coded() {
    let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());
    let (app, _) = router_for(Vec::new(), speaker, None).await;
    let (status, json) = post_json(&app, "/v1/signals/fastnetmon", &json!({"action": "ban"})).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["code"], "validation_failed", "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains("missing required field: ip"),
        "{json}"
    );
}

fn ban_event(id: Option<&str>, n: u8, source: &str) -> Value {
    let mut body = json!({
        "timestamp": "2026-12-21T00:00:00Z", "source": source,
        "victim_ip": format!("203.0.113.{n}"), "vector": "udp_flood",
        "confidence": 0.9, "top_dst_ports": [53],
    });
    if let Some(id) = id {
        body["event_id"] = json!(id);
    }
    body
}

fn mapped_event(id: &str, n: u8) -> Value {
    json!({
        "id": id, "ip": format!("203.0.113.{n}"), "vector": "udp_flood",
        "score": 0.9, "bps": 1_000_000_000, "pps": 100_000,
    })
}

fn notify_event(id: &str, n: u8) -> Value {
    json!({
        "action": "ban", "ip": format!("203.0.113.{n}"), "attack_details": {
            "attack_uuid": id, "incoming_udp_pps": 5000, "incoming_tcp_pps": 0,
            "incoming_syn_tcp_pps": 0, "incoming_icmp_pps": 0,
        },
    })
}

#[tokio::test]
async fn empty_event_id_is_no_id_on_every_route_in_memory() {
    use prefixd::db::ListParams;

    let mut adapter = webhook_adapter("empty");
    adapter.root_path = Some("$.events[*]".into());
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(vec![adapter], speaker, None).await;
    let mut n = 10u8;
    let mut victims = Vec::new();
    for id in ["", "   "] {
        // /v1/events
        let first = n + 1;
        let second = n + 2;
        n += 2;
        let mut answers = Vec::new();
        for k in [first, second] {
            let (status, answer) =
                post_json(&app, "/v1/events", &ban_event(Some(id), k, "sample")).await;
            assert_eq!(status, StatusCode::ACCEPTED, "events {id:?} {k}: {answer}");
            assert!(
                answer["mitigation_id"].is_string(),
                "events {id:?} {k}: {answer}"
            );
            answers.push((k, answer));
        }
        for (k, answer) in answers {
            assert!(
                answer["external_event_id"].is_null(),
                "events {id:?} {k}: {answer}"
            );
            victims.push(k);
        }

        // Batch
        let first = n + 1;
        let second = n + 2;
        n += 2;
        let batch = json!({"events": [
            ban_event(Some(id), first, "sample"), ban_event(Some(id), second, "sample")
        ]});
        let (status, answer) = post_json(&app, "/v1/events/batch", &batch).await;
        assert_eq!(status, StatusCode::ACCEPTED, "batch {id:?}: {answer}");
        assert_eq!(answer["accepted"], 2, "batch {id:?}: {answer}");
        for result in answer["results"].as_array().unwrap() {
            assert!(
                result["mitigation_id"].is_string(),
                "batch {id:?}: {answer}"
            );
        }
        victims.extend([first, second]);

        // Webhook adapter with an empty or blank source ID
        let first = n + 1;
        let second = n + 2;
        n += 2;
        let webhook = json!({"events": [mapped_event(id, first), mapped_event(id, second)]});
        let (status, answer) = post_json(&app, "/v1/signals/webhook/empty", &webhook).await;
        assert_eq!(status, StatusCode::OK, "webhook {id:?}: {answer}");
        assert_eq!(answer["processed"], 2, "webhook {id:?}: {answer}");
        for result in answer["results"].as_array().unwrap() {
            assert!(
                result["mitigation_id"].is_string(),
                "webhook {id:?}: {answer}"
            );
        }
        victims.extend([first, second]);

        // FastNetMon adapter
        let first = n + 1;
        let second = n + 2;
        n += 2;
        let mut answers = Vec::new();
        for k in [first, second] {
            let (status, answer) =
                post_json(&app, "/v1/signals/fastnetmon", &notify_event(id, k)).await;
            assert_eq!(
                status,
                StatusCode::ACCEPTED,
                "fastnetmon {id:?} {k}: {answer}"
            );
            assert!(
                answer["mitigation_id"].is_string(),
                "fastnetmon {id:?} {k}: {answer}"
            );
            answers.push((k, answer));
        }
        for (k, answer) in answers {
            assert!(
                answer["external_event_id"].is_null(),
                "fastnetmon {id:?} {k}: {answer}"
            );
            victims.push(k);
        }
    }

    let events = repo
        .list_events(&ListParams {
            limit: 200,
            ..Default::default()
        })
        .await
        .unwrap();
    for victim in &victims {
        let ip = format!("203.0.113.{victim}");
        let rows: Vec<_> = events
            .iter()
            .filter(|event| event.victim_ip == ip)
            .collect();
        assert_eq!(rows.len(), 1, "{ip}: {rows:?}");
        assert_eq!(rows[0].external_event_id, None, "{ip}: {rows:?}");
        assert!(
            !repo
                .list_mitigations_by_ip(&ip, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn prefixed_webhook_source_id_keeps_empty_and_blank_ids_missing_in_memory() {
    use prefixd::db::ListParams;

    let mut adapter = webhook_adapter("prefixed");
    adapter.source_id_prefix = Some("radware-".into());
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(vec![adapter], speaker, None).await;
    for (id, n) in [("", 80u8), ("   ", 81u8)] {
        let (status, answer) =
            post_json(&app, "/v1/signals/webhook/prefixed", &mapped_event(id, n)).await;
        assert_eq!(status, StatusCode::OK, "{id:?}: {answer}");
        assert_eq!(answer["processed"], 1, "{id:?}: {answer}");
        assert!(
            answer["results"][0]["mitigation_id"].is_string(),
            "{id:?}: {answer}"
        );
    }
    let events = repo
        .list_events(&ListParams {
            limit: 200,
            ..Default::default()
        })
        .await
        .unwrap();
    for n in [80u8, 81u8] {
        let ip = format!("203.0.113.{n}");
        let rows: Vec<_> = events
            .iter()
            .filter(|event| event.victim_ip == ip)
            .collect();
        assert_eq!(rows.len(), 1, "{ip}: {rows:?}");
        assert_eq!(rows[0].external_event_id, None, "{ip}: {rows:?}");
        assert!(
            !repo
                .list_mitigations_by_ip(&ip, 10)
                .await
                .unwrap()
                .is_empty(),
            "{ip}"
        );
    }
}

#[tokio::test]
async fn empty_event_id_stored_row_does_not_block_in_memory() {
    use prefixd::domain::{AttackEvent, AttackEventInput};

    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(Vec::new(), speaker, None).await;
    let seeded = AttackEvent::from_input(
        serde_json::from_value::<AttackEventInput>(ban_event(Some(""), 90, "sample")).unwrap(),
    );
    assert_eq!(seeded.external_event_id.as_deref(), Some(""));
    repo.insert_event(&seeded).await.unwrap();
    let (status, answer) = post_json(&app, "/v1/events", &ban_event(Some(""), 91, "sample")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert!(answer["mitigation_id"].is_string(), "{answer}");
    assert!(answer["external_event_id"].is_null(), "{answer}");
}

#[tokio::test]
async fn empty_event_id_on_tracked_source_opens_no_attack_in_memory() {
    use prefixd::correlation::SourceConfig;
    use prefixd::db::ListParams;
    use prefixd::domain::AttackScope;

    let mut settings = adapter_settings(Vec::new());
    settings.correlation.sources.insert(
        "sample".into(),
        SourceConfig {
            reports_end: Some(true),
            ..Default::default()
        },
    );
    let tracked = Arc::new(MockRepository::new());
    let tracked_state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        tracked.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let tracked_app = create_test_router(tracked_state);
    for (k, id) in [(100, Some("")), (101, Some("   ")), (102, None)] {
        let (status, answer) =
            post_json(&tracked_app, "/v1/events", &ban_event(id, k, "sample")).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{id:?} {answer}");
        assert!(answer["mitigation_id"].is_string(), "{id:?} {answer}");
    }
    let stored = tracked
        .list_events(&ListParams {
            limit: 200,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        stored.iter().all(|event| event.attack_mode.is_none()),
        "{stored:?}"
    );
    let attacks = tracked
        .attacks(
            "test-pop",
            AttackScope::OpenAfter(jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1)),
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
    assert!(attacks.is_empty(), "{attacks:?}");
}

#[tokio::test]
async fn empty_event_id_unban_acts_like_missing_id_in_memory() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, _) = router_for(Vec::new(), speaker, None).await;
    for (n, unban_id) in [(50u8, Some("")), (51u8, None)] {
        let (status, ban) = post_json(&app, "/v1/events", &ban_event(None, n, "sample")).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{ban}");
        let mitigation = ban["mitigation_id"].clone();
        assert!(mitigation.is_string(), "{ban}");

        let mut unban = ban_event(unban_id, n, "sample");
        unban["action"] = json!("unban");
        let (status, answer) = post_json(&app, "/v1/events", &unban).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{unban_id:?}: {answer}");
        assert_eq!(answer["status"], "withdrawn", "{unban_id:?}: {answer}");
        assert_eq!(
            answer["mitigation_id"], mitigation,
            "{unban_id:?}: {answer}"
        );
        assert!(
            answer["external_event_id"].is_null(),
            "{unban_id:?}: {answer}"
        );
    }
}

#[tokio::test]
async fn alertmanager_end_time_uses_ends_at_clamped_to_now_and_floored_at_starts_at() {
    for reports_end in [false, true] {
        let speaker = Arc::new(MockAnnouncer::new());
        let (app, _) = router_with_settings(
            settings_with_reports_end(reports_end, 0),
            speaker.clone(),
            None,
        )
        .await;

        // Version "1": a firing between startsAt and endsAt closes with the resolve.
        for t in ["2026-01-16T14:00:00Z", "2026-01-16T14:05:00Z"] {
            let (status, body) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &grafana_v1_payload(&[alert_at("ends-at", "firing", t, "0001-01-01T00:00:00Z")]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let (status, end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &grafana_v1_payload(&[alert_at(
                "ends-at",
                "resolved",
                "2026-01-16T14:00:00Z",
                "2026-01-16T14:10:00Z",
            )]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{end}");
        assert_eq!(
            end["results"][0]["status"], "withdrawn",
            "v=1 reports_end={reports_end}: {end}"
        );
        assert_eq!(speaker.announced_count().await, 0);
    }

    // Version "1": a future endsAt counts as the controller's clock, so a later firing stays open.
    let now = jiff::Timestamp::now();
    let stamp = |t: jiff::Timestamp| format!("{t}");
    let (t0, later, future) = (
        stamp(now - jiff::SignedDuration::from_secs(600)),
        stamp(now + jiff::SignedDuration::from_secs(600)),
        stamp(now + jiff::SignedDuration::from_secs(3600)),
    );
    for reports_end in [false, true] {
        let speaker = Arc::new(MockAnnouncer::new());
        let (app, _) = router_with_settings(
            settings_with_reports_end(reports_end, 0),
            speaker.clone(),
            None,
        )
        .await;
        for t in [&t0, &later] {
            let (status, body) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &grafana_v1_payload(&[alert_at("future-end", "firing", t, "0001-01-01T00:00:00Z")]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let (status, end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &grafana_v1_payload(&[alert_at("future-end", "resolved", &t0, &future)]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{end}");
        let expected = if reports_end {
            "rule_kept"
        } else {
            "no_active_mitigation"
        };
        assert_eq!(
            end["results"][0]["status"], expected,
            "v=1 reports_end={reports_end}: {end}"
        );
        assert_eq!(speaker.announced_count().await, 1);
    }

    // Version "1": a future endsAt never precedes startsAt: a firing before startsAt still closes.
    let (t0, later, starts, future) = (
        stamp(now - jiff::SignedDuration::from_secs(600)),
        stamp(now + jiff::SignedDuration::from_secs(300)),
        stamp(now + jiff::SignedDuration::from_secs(600)),
        stamp(now + jiff::SignedDuration::from_secs(3600)),
    );
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, _) =
        router_with_settings(settings_with_reports_end(true, 0), speaker.clone(), None).await;
    for t in [&t0, &later] {
        let (status, body) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &grafana_v1_payload(&[alert_at("floor-end", "firing", t, "0001-01-01T00:00:00Z")]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, end) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("floor-end", "resolved", &starts, &future)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end}");
    assert_eq!(end["results"][0]["status"], "withdrawn", "{end}");
    assert_eq!(speaker.announced_count().await, 0);
}

#[tokio::test]
async fn alertmanager_v4_stale_ends_at_leaves_ongoing_attack_active() {
    for reports_end in [false, true] {
        // Case 1a (two Prometheus servers, one Alertmanager): P1 fires Attack 1 at 14:00:00,
        // resolves 14:00:00..14:01:00, then fires Attack 2 at 14:01:05. Staggered P2 resolves
        // Attack 1 with startsAt=14:00:10, endsAt=14:01:10 (after Attack 2's startsAt).
        let speaker = Arc::new(MockAnnouncer::new());
        let (app, _) = router_with_settings(
            settings_with_reports_end(reports_end, 0),
            speaker.clone(),
            None,
        )
        .await;
        let (status, _) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &alertmanager_payload(&[alert_at(
                "v4-two-prom",
                "firing",
                "2026-01-16T14:00:00Z",
                "0001-01-01T00:00:00Z",
            )]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, end1) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &alertmanager_payload(&[alert_at(
                "v4-two-prom",
                "resolved",
                "2026-01-16T14:00:00Z",
                "2026-01-16T14:01:00Z",
            )]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{end1}");
        assert_eq!(end1["results"][0]["status"], "withdrawn", "{end1}");
        assert_eq!(speaker.announced_count().await, 0);

        let (status, fire2) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &alertmanager_payload(&[alert_at(
                "v4-two-prom",
                "firing",
                "2026-01-16T14:01:05Z",
                "0001-01-01T00:00:00Z",
            )]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{fire2}");
        assert_eq!(speaker.announced_count().await, 1);

        let (status, stale) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &alertmanager_payload(&[alert_at(
                "v4-two-prom",
                "resolved",
                "2026-01-16T14:00:10Z",
                "2026-01-16T14:01:10Z",
            )]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{stale}");
        assert_eq!(
            stale["results"][0]["status"], "no_active_mitigation",
            "case 1a reports_end={reports_end}: {stale}"
        );
        assert_eq!(
            speaker.announced_count().await,
            1,
            "case 1a must keep Attack 2 active"
        );

        let (status, real_end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &alertmanager_payload(&[alert_at(
                "v4-two-prom",
                "resolved",
                "2026-01-16T14:01:05Z",
                "2026-01-16T14:02:00Z",
            )]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{real_end}");
        assert_eq!(real_end["results"][0]["status"], "withdrawn", "{real_end}");
        assert_eq!(speaker.announced_count().await, 0);

        // Case 1b (Alertmanager HA pair + resolve_timeout / ValidUntil): AM1 sends Attack 1
        // (14:00:00), coalesces Attack 1's resolve with Attack 2 (14:01:10), and flushes Attack 2.
        // AM2 times out Attack 1 with startsAt=14:00:00, endsAt=14:05:00.
        let speaker = Arc::new(MockAnnouncer::new());
        let (app, _) = router_with_settings(
            settings_with_reports_end(reports_end, 0),
            speaker.clone(),
            None,
        )
        .await;
        for t in ["2026-01-16T14:00:00Z", "2026-01-16T14:01:10Z"] {
            let (status, body) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &alertmanager_payload(&[alert_at("v4-am-ha", "firing", t, "0001-01-01T00:00:00Z")]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        assert_eq!(speaker.announced_count().await, 1);

        let (status, timeout_end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &alertmanager_payload(&[alert_at(
                "v4-am-ha",
                "resolved",
                "2026-01-16T14:00:00Z",
                "2026-01-16T14:05:00Z",
            )]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{timeout_end}");
        let expected = if reports_end {
            "rule_kept"
        } else {
            "no_active_mitigation"
        };
        assert_eq!(
            timeout_end["results"][0]["status"], expected,
            "case 1b reports_end={reports_end}: {timeout_end}"
        );
        assert_eq!(
            speaker.announced_count().await,
            1,
            "case 1b must keep Attack 2 active"
        );

        let (status, real_end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &alertmanager_payload(&[alert_at(
                "v4-am-ha",
                "resolved",
                "2026-01-16T14:01:10Z",
                "2026-01-16T14:06:00Z",
            )]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{real_end}");
        assert_eq!(real_end["results"][0]["status"], "withdrawn", "{real_end}");
        assert_eq!(speaker.announced_count().await, 0);
    }
}

#[tokio::test]
async fn shifted_resolve_ending_kept_rule_blocks_earned_rule_renewal() {
    use prefixd::config::{Playbook, PlaybookAction, PlaybookMatch, PlaybookStep, Playbooks};
    use prefixd::correlation::PlaybookCorrelationOverride;
    use prefixd::db::LiveRules;
    use prefixd::domain::AttackVector;

    let mut settings = settings_with_reports_end(true, 0);
    settings.correlation.sources.insert(
        "detector_b".into(),
        SourceConfig {
            weight: 1.0,
            r#type: "detector".into(),
            confidence_mapping: HashMap::new(),
            reports_end: Some(true),
            ..Default::default()
        },
    );
    let mut large_match = PlaybookMatch::new(AttackVector::UdpFlood);
    large_match.min_bps = Some(500_000_000);
    let playbooks = Playbooks {
        playbooks: vec![
            Playbook {
                name: "large".into(),
                mode: None,
                match_criteria: large_match,
                correlation: Some(PlaybookCorrelationOverride {
                    min_sources: Some(3),
                    confidence_threshold: None,
                    confidence_decay_half_life_seconds: None,
                }),
                unban_hold_seconds: None,
                steps: vec![PlaybookStep {
                    action: Some(PlaybookAction::Police),
                    rate_bps: Some(1_000_000),
                    ttl_seconds: 120,
                    require_confidence_at_least: None,
                    require_persistence_seconds: None,
                    rules: Vec::new(),
                }],
            },
            Playbook {
                name: "small".into(),
                mode: None,
                match_criteria: PlaybookMatch::new(AttackVector::UdpFlood),
                correlation: Some(PlaybookCorrelationOverride {
                    min_sources: Some(1),
                    confidence_threshold: None,
                    confidence_decay_half_life_seconds: None,
                }),
                unban_hold_seconds: None,
                steps: vec![PlaybookStep {
                    action: Some(PlaybookAction::Police),
                    rate_bps: Some(10_000_000),
                    ttl_seconds: 120,
                    require_confidence_at_least: None,
                    require_persistence_seconds: None,
                    rules: Vec::new(),
                }],
            },
        ],
    };

    let speaker = Arc::new(MockAnnouncer::new());
    let repo = Arc::new(MockRepository::new());
    let state = AppState::new(
        settings,
        common::test_inventory(),
        playbooks,
        repo.clone(),
        speaker.clone(),
        std::path::PathBuf::from("."),
    )
    .expect("app state");
    let app = create_test_router(state.clone());

    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let t2 = "2026-01-16T14:06:00Z";

    // Alertmanager opens earned police rule M0 (small), then detector_b also holds M0.
    let (status, fire0) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("renew-fp", "firing", t0, "0001-01-01T00:00:00Z")]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fire0}");
    assert_eq!(fire0["results"][0]["status"], "accepted", "{fire0}");

    let (status, other) = post_json(
        &app,
        "/v1/events",
        &json!({
            "timestamp": t0,
            "source": "detector_b",
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood",
            "bps": 100_000_000,
            "pps": 50_000,
            "confidence": 0.9,
            "event_id": "other-open-1",
            "action": "ban"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{other}");

    // Another alertmanager firing takes last_event_id = B0 (still open before the shifted resolve).
    let (status, fire_b0) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at(
            "renew-fp",
            "firing",
            "2026-01-16T14:01:00Z",
            "0001-01-01T00:00:00Z",
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fire_b0}");

    // Shifted resolve (startsAt=T1) ends alertmanager's firings in attack_ends, while detector_b keeps M0.
    let (status, end) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[alert_at("renew-fp", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end}");
    assert_eq!(end["results"][0]["status"], "rule_kept", "{end}");

    // Resolvable must exclude M0 because its last_event_id is ended in attack_ends.
    let resolvable = repo
        .list_live_by_victim_and_source(
            "203.0.113.10",
            &state.settings.pop,
            "alertmanager",
            LiveRules::Resolvable,
        )
        .await
        .unwrap();
    assert!(
        resolvable.is_empty(),
        "ended firing must not remain resolvable: {resolvable:?}"
    );

    // A later larger firing waiting for corroboration must not renew M0 under small.
    let mut large = alert_at("renew-fp-2", "firing", t2, "0001-01-01T00:00:00Z");
    large["annotations"]["bps"] = json!("900000000");
    let (status, waiting) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &grafana_v1_payload(&[large]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{waiting}");
    assert_eq!(
        waiting["results"][0]["status"], "awaiting_corroboration",
        "must not renew an already-ended earned rule: {waiting}"
    );
}
