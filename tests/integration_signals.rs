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
use prefixd::db::{MockRepository, RepositoryTrait};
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
