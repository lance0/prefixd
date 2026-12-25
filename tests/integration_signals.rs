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
    let repo = Arc::new(MockRepository::new());
    if let Some(prefix) = safelist {
        repo.insert_safelist(prefix, "test", None).await.unwrap();
    }
    let state = AppState::new(
        adapter_settings(webhook_adapters),
        common::test_inventory(),
        common::test_playbooks(),
        repo.clone(),
        speaker,
        ".".into(),
    )
    .expect("create app state");
    (create_test_router(state), repo)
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

/// Grafana's webhook contact point sends Alertmanager's alert fields with
/// version "1", but its resolved alerts usually carry another `startsAt`. A
/// firing that is accepted could then keep its rule after the end, so the
/// payload is refused before anything is stored.
#[tokio::test]
async fn alertmanager_refuses_grafana_webhook_version_one() {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = router_for(Vec::new(), speaker, None).await;
    let mut payload = alertmanager_payload(&[alert("grafana-v1", "firing")]);
    payload["version"] = json!("1");

    let (status, json) = post_json(&app, "/v1/signals/alertmanager", &payload).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let events = repo.list_events(&ListParams::default()).await.unwrap();
    assert!(events.is_empty());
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
