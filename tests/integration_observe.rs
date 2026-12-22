//! An observing playbook changes no real decision on any ingest route (ADR 044).
mod common;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use prefixd::AppState;
use prefixd::bgp::MockAnnouncer;
use prefixd::config::{OperationMode, Playbooks};
use prefixd::correlation::{WebhookAdapter, WebhookAuth, WebhookFieldMap};
use prefixd::db::{MockRepository, RepositoryTrait};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const ENFORCED: &str = "
  - name: real
    match: {vector: udp_flood}
    correlation: {min_sources: 1, confidence_threshold: 0.1}
    unban_hold_seconds: 30
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
";
const OBSERVING: &str = "
  - name: trial
    mode: observe
    match: {vector: udp_flood}
    correlation: {min_sources: 3, confidence_threshold: 0.9}
    unban_hold_seconds: 60
    steps: [{action: discard, ttl_seconds: 600}]
";

type Payload = fn(&str, &str) -> Value;

fn event(ip: &str, id: &str) -> Value {
    json!({
        "event_id": id, "source": "detector_a", "victim_ip": ip, "vector": "udp_flood",
        "bps": 100000, "pps": 500, "confidence": 0.9, "timestamp": "2026-01-16T14:00:00Z",
    })
}

const ROUTES: [(&str, Payload); 5] = [
    ("/v1/events", event),
    (
        "/v1/events/batch",
        |ip, id| json!({"events": [event(ip, id), event(ip, &format!("{id}-again"))]}),
    ),
    ("/v1/signals/alertmanager", |ip, id| {
        json!({
            "version": "4", "status": "firing", "groupLabels": {}, "commonLabels": {},
            "commonAnnotations": {}, "externalURL": "http://alertmanager.example.com",
            "alerts": [{
                "status": "firing", "fingerprint": id, "startsAt": "2026-01-16T14:00:00Z",
                "labels": {"victim_ip": ip, "vector": "udp_flood", "severity": "critical"},
                "annotations": {"bps": "100000", "pps": "500"},
            }],
        })
    }),
    ("/v1/signals/fastnetmon", |ip, id| {
        json!({
            "action": "ban", "ip": ip, "alert_scope": "host",
            "attack_details": {
                "attack_uuid": id, "attack_severity": "high",
                "attack_detection_source": "automatic",
                "incoming_udp_pps": 500000, "incoming_udp_traffic_bits": 4000000000_i64,
                "incoming_tcp_pps": 100, "incoming_tcp_traffic_bits": 800000,
                "incoming_syn_tcp_pps": 0, "incoming_icmp_pps": 0,
                "total_incoming_pps": 500100, "total_incoming_traffic_bits": 4000800000_i64,
                "total_incoming_flows": 12000,
            },
        })
    }),
    (
        "/v1/signals/webhook/custom",
        |ip, id| json!({"id": id, "ip": ip, "vector": "udp_flood", "bps": 100000, "pps": 500, "score": 0.9}),
    ),
];

fn adapter() -> WebhookAdapter {
    WebhookAdapter {
        name: "custom".into(),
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
            action: None,
        },
        vector_map: Default::default(),
        default_vector: None,
        confidence_scale: None,
        source_id_prefix: None,
        transforms: Default::default(),
    }
}

/// Random IDs and times differ between two runs; everything else must not.
fn scrub(value: &mut Value) {
    let varies = |word: &str| {
        let word = word.trim_end_matches(['.', ',', ':', ';']);
        uuid::Uuid::parse_str(word).is_ok() || chrono::DateTime::parse_from_rfc3339(word).is_ok()
    };
    match value {
        Value::String(text) => {
            let words = text.split(' ').map(|w| if varies(w) { "*" } else { w });
            *text = words.collect::<Vec<_>>().join(" ");
        }
        Value::Array(items) => items.iter_mut().for_each(scrub),
        Value::Object(map) => map.values_mut().for_each(scrub),
        _ => {}
    }
}

async fn send(app: &Router, method: &str, path: &str, body: Option<Value>) -> Value {
    let mut request = Request::builder().method(method).uri(path);
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
    let response = app.clone().oneshot(request.body(body).unwrap()).await;
    let response = response.unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await;
    let body: Value = serde_json::from_slice(&bytes.unwrap()).unwrap();
    json!({"status": status, "body": body})
}

/// Create, refuse on the customer quota, extend: every answer and everything
/// stored or announced.
async fn run(route: &str, payload: Payload, books: &str) -> Value {
    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
    settings.quotas.max_active_per_customer = 1;
    settings.correlation.enabled = true;
    settings.correlation.webhook_adapters = vec![adapter()];
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let state = AppState::new(
        settings,
        common::test_inventory(),
        Playbooks::from_yaml(&format!("playbooks:{books}")).unwrap(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let app = prefixd::api::create_test_router(state);
    let mut seen = Vec::new();
    for (ip, id) in [
        ("203.0.113.10", "one"),
        ("203.0.113.11", "two"),
        ("203.0.113.10", "three"),
    ] {
        seen.push(send(&app, "POST", route, Some(payload(ip, id))).await);
    }
    let list = send(&app, "GET", "/v1/mitigations", None).await;
    for rule in list["body"]["mitigations"].as_array().unwrap() {
        let id = rule["mitigation_id"].as_str().unwrap();
        seen.push(send(&app, "GET", &format!("/v1/mitigations/{id}"), None).await);
    }
    for path in ["/v1/events", "/v1/signal-groups"] {
        seen.push(send(&app, "GET", path, None).await);
    }
    seen.push(json!([
        repo.count_active_flowspec_global().await.unwrap(),
        repo.count_active_flowspec_by_customer("cust_integration")
            .await
            .unwrap(),
        speaker.announced_count().await,
        speaker.mutation_calls(),
    ]));
    let mut seen = Value::Array(seen);
    scrub(&mut seen);
    seen
}

#[tokio::test]
async fn an_observing_playbook_changes_nothing_real_on_any_ingest_route() {
    let mut changed = Vec::new();
    for (route, payload) in ROUTES {
        let without = run(route, payload, ENFORCED).await;
        let text = without.to_string();
        // The run really covers a rule with its policy record and a refusal.
        for part in ["quota_exceeded", "\"playbook\":\"real\"", "extended"] {
            assert!(text.contains(part), "{route}: no {part} in {text}");
        }
        assert_eq!(without.as_array().unwrap().last().unwrap()[0], 1, "{route}");
        let mut with = run(route, payload, &format!("{OBSERVING}{ENFORCED}")).await;
        // `observed` on an accepted ban is the only difference allowed.
        let mut observed = 0_usize;
        for answer in with.as_array_mut().unwrap() {
            if let Some(body) = answer.get_mut("body").and_then(Value::as_object_mut) {
                observed += usize::from(body.remove("observed").is_some());
            }
        }
        let single = ["/v1/events", "/v1/signals/fastnetmon"].contains(&route);
        // A stall of the host can skip one record, never the answer.
        assert_eq!(observed > 0, single, "{route}");
        if with != without {
            changed.push(format!("{route}\nwith: {with}\nwithout: {without}"));
        }
    }
    assert!(changed.is_empty(), "{}", changed.join("\n\n"));
}

/// Startup logs the takeover warning of a hand-edited file and keeps going.
#[tokio::test]
async fn startup_warns_what_may_take_over() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let ctx = common::TestContext::new().await;
    let mut settings = ctx.state.settings.clone();
    settings.http.listen = "127.0.0.1:0".into();
    let directory = tempfile::tempdir().unwrap();
    let inventory = serde_saphyr::to_string(&common::test_inventory()).unwrap();
    for (name, yaml) in [
        ("prefixd.yaml", serde_saphyr::to_string(&settings).unwrap()),
        ("inventory.yaml", inventory),
        (
            "playbooks.yaml",
            format!(
                "playbooks:{OBSERVING}{}",
                ENFORCED.replace("police, rate_bps: 5000000", "discard")
            ),
        ),
    ] {
        common::write_yaml(directory.path(), name, &yaml);
    }
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd"))
        .arg("--config")
        .arg(directory.path())
        .env("DATABASE_URL", &settings.storage.connection_string)
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let warned = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("may go to discard playbook") {
                return line;
            }
        }
        panic!("the controller stopped without the warning");
    })
    .await
    .expect("startup warned in time");
    assert!(
        warned.contains("trial") && warned.contains("real"),
        "{warned}"
    );
}
