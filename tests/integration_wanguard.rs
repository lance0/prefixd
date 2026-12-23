#![forbid(unsafe_code)]

//! The Wanguard 9 recipe's published-sample fixture through the real signed
//! generic webhook route, using the adapter configuration from the docs page.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use prefixd::AppState;
use prefixd::api::create_test_router;
use prefixd::bgp::{FlowSpecReader, MockAnnouncer};
use prefixd::config::{Inventory, OperationMode, Playbooks};
use prefixd::correlation::CorrelationConfig;
use prefixd::db::{ListParams, MitigationListParams, MockRepository, RepositoryTrait};
use prefixd::domain::{ActionType, AttackVector, EventOutcome, MitigationStatus};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const TEST_NAME: &str = "wanguard_published_sample_builds_a_dry_run_rule";
const CHILD_ENV: &str = "PREFIXD_WANGUARD_TEST_CHILD";
const SECRET_ENV: &str = "PREFIXD_WEBHOOK_WANGUARD_SECRET";
const SECRET: &str = "wanguard-integration-secret-0123456789abcdef";
const COMPLETION: &str = "prefixd-wanguard-completed";
const FIXTURE: &str = include_str!("fixtures/wanguard/wanguard-9-anomaly.json");
const PAGE: &str = include_str!("../docs/how-to/detectors/wanguard.md");

fn adapter_config_from_page() -> String {
    let start = PAGE
        .find("<!-- wanguard-adapter-config -->")
        .expect("the page has the adapter config marker");
    let after_start = &PAGE[start..];
    let fence = "```yaml\n";
    let body_start = after_start.find(fence).expect("the adapter block is YAML") + fence.len();
    let body = &after_start[body_start..];
    let body_end = body
        .find("\n```")
        .expect("the adapter YAML block is closed");
    body[..body_end].to_string()
}

fn message_template_from_page() -> String {
    let marker = "{anomaly_id}:{duration}";
    let index = PAGE
        .find(marker)
        .expect("the page has a Message as body template");
    let start = PAGE[..index]
        .rfind("```json\n")
        .expect("the template is a JSON block")
        + "```json\n".len();
    let end = PAGE[index..]
        .find("\n```")
        .expect("the template JSON block closes")
        + index;
    PAGE[start..end].to_string()
}

fn expand_message_template(
    template: &str,
    direction: &str,
    duration: &str,
    decoder: &str,
) -> Vec<u8> {
    let expanded = template
        .replace("{anomaly_id}", "4711")
        .replace("{duration}", duration)
        .replace("{prefix}", "203.0.113.10")
        .replace("{direction}", direction)
        .replace("{decoder}", decoder)
        .replace("{latest_anomaly_bps}", "1200000000")
        .replace("{latest_anomaly_pps}", "900000");
    serde_json::from_str::<Value>(&expanded)
        .unwrap_or_else(|error| panic!("expanded template is not JSON: {error}: {expanded}"));
    expanded.into_bytes()
}

fn signature(secret: &str, body: &[u8]) -> String {
    use hmac::{KeyInit, Mac};
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn post_signed(app: &Router, body: &[u8], signature: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/signals/webhook/wanguard")
                .header("content-type", "application/json")
                .header("X-Wanguard-Signature", signature)
                .body(Body::from(body.to_vec()))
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

async fn spawn_child() -> bool {
    if std::env::var(CHILD_ENV).ok().as_deref() == Some(TEST_NAME) {
        assert_eq!(
            std::env::var(SECRET_ENV).ok().as_deref(),
            Some(SECRET),
            "the HMAC child must receive the recipe secret"
        );
        return true;
    }

    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", TEST_NAME, "--test-threads=1", "--nocapture"])
        .env(CHILD_ENV, TEST_NAME)
        .env(SECRET_ENV, SECRET)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .expect("the Wanguard child exceeded fifteen seconds")
        .expect("the Wanguard child ran");
    let stdout = String::from_utf8_lossy(&output.stdout).replace(SECRET, "[redacted]");
    let stderr = String::from_utf8_lossy(&output.stderr).replace(SECRET, "[redacted]");
    assert!(
        output.status.success(),
        "Wanguard child failed ({:?})\n{stdout}\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.lines().any(|line| line == COMPLETION),
        "Wanguard child did not complete its assertions\n{stdout}\n{stderr}"
    );
    false
}

#[tokio::test]
async fn wanguard_published_sample_builds_a_dry_run_rule() {
    if !spawn_child().await {
        return;
    }

    let page_config = adapter_config_from_page();
    let (correlation, unknown_keys) =
        CorrelationConfig::from_yaml(&page_config).expect("the page's adapter config parses");
    assert!(
        unknown_keys.is_empty(),
        "unknown keys in the page config: {unknown_keys:?}"
    );

    let mut settings = common::test_settings();
    settings.mode = OperationMode::DryRun;
    settings.correlation = correlation;
    let errors = settings
        .correlation
        .validate(&settings.ingest_authorization());
    assert!(
        errors.is_empty(),
        "the page's adapter config is invalid: {errors:?}"
    );

    let (inventory, keys) =
        Inventory::from_yaml(include_str!("../configs/inventory.yaml")).expect("inventory");
    assert!(keys.is_empty(), "inventory: {keys:?}");
    let playbooks =
        Playbooks::from_yaml(include_str!("../configs/playbooks.yaml")).expect("playbooks");
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let state = AppState::new(
        settings,
        inventory,
        playbooks,
        repo.clone(),
        speaker.clone(),
        PathBuf::from("."),
    )
    .expect("test app state");
    let app = create_test_router(state);

    let list_events = || ListParams {
        limit: 10,
        ..Default::default()
    };
    let list_params = MitigationListParams {
        limit: 10,
        ..Default::default()
    };

    // Control: a wrong signature stores nothing.
    let (status, body) = post_signed(
        &app,
        FIXTURE.as_bytes(),
        &signature("wrong-secret", FIXTURE.as_bytes()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], "webhook_signature_invalid", "{body}");
    assert!(repo.list_events(&list_events()).await.unwrap().is_empty());
    assert!(
        repo.list_mitigations(None, None, None, None, &list_params)
            .await
            .unwrap()
            .is_empty()
    );

    // Control: a signed payload without the victim field is a per-event
    // validation error and stores nothing.
    let mut missing_victim: Value = serde_json::from_str(FIXTURE).unwrap();
    missing_victim["anomaly"]
        .as_object_mut()
        .unwrap()
        .remove("prefix");
    let missing_body = serde_json::to_vec(&missing_victim).unwrap();
    let (status, body) = post_signed(&app, &missing_body, &signature(SECRET, &missing_body)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 0, "{body}");
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "error", "{body}");
    assert_eq!(body["results"][0]["code"], "validation_failed", "{body}");
    assert!(
        body["results"][0]["error"]
            .as_str()
            .is_some_and(|error| error.contains("required field 'victim_ip' missing from payload")),
        "{body}"
    );
    assert!(repo.list_events(&list_events()).await.unwrap().is_empty());
    assert!(
        repo.list_mitigations(None, None, None, None, &list_params)
            .await
            .unwrap()
            .is_empty()
    );

    // Control: outgoing and missing-direction anomalies select no root_path node.
    for mutate in [
        |value: &mut Value| value["anomaly"]["direction"] = Value::String("outgoing".into()),
        |value: &mut Value| {
            value["anomaly"]
                .as_object_mut()
                .unwrap()
                .remove("direction");
        },
    ] {
        let mut payload: Value = serde_json::from_str(FIXTURE).unwrap();
        mutate(&mut payload);
        let body_bytes = serde_json::to_vec(&payload).unwrap();
        let (status, body) = post_signed(&app, &body_bytes, &signature(SECRET, &body_bytes)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "validation_failed", "{body}");
        assert_eq!(
            body["error"], "invalid request: no events extracted from payload",
            "{body}"
        );
        assert!(repo.list_events(&list_events()).await.unwrap().is_empty());
        assert!(
            repo.list_mitigations(None, None, None, None, &list_params)
                .await
                .unwrap()
                .is_empty()
        );
    }

    // Control: an incoming subnet anomaly maps no IP and stores nothing.
    let mut subnet: Value = serde_json::from_str(FIXTURE).unwrap();
    subnet["anomaly"]["prefix"] = Value::String("203.0.113.0/24".into());
    let subnet_body = serde_json::to_vec(&subnet).unwrap();
    let (status, body) = post_signed(&app, &subnet_body, &signature(SECRET, &subnet_body)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 0, "{body}");
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "error", "{body}");
    assert_eq!(body["results"][0]["code"], "validation_failed", "{body}");
    assert_eq!(
        body["results"][0]["error"], "invalid IP address in victim_ip",
        "{body}"
    );
    assert!(repo.list_events(&list_events()).await.unwrap().is_empty());
    assert!(
        repo.list_mitigations(None, None, None, None, &list_params)
            .await
            .unwrap()
            .is_empty()
    );

    // The published sample, signed the way Wanguard signs it.
    let (status, body) = post_signed(
        &app,
        FIXTURE.as_bytes(),
        &signature(SECRET, FIXTURE.as_bytes()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 1, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    assert!(body["results"][0]["mitigation_id"].is_string(), "{body}");

    let events = repo.list_events(&list_events()).await.unwrap();
    assert_eq!(events.len(), 1, "one stored event");
    let event = &events[0];
    assert_eq!(event.source, "wanguard");
    assert_eq!(event.external_event_id.as_deref(), Some("wanguard-4711"));
    assert_eq!(event.victim_ip, "203.0.113.10");
    assert_eq!(event.vector, "unknown");
    assert_eq!(event.bps, Some(9_437_184_000));
    assert_eq!(event.pps, Some(1_843_200));
    assert_eq!(event.confidence, None);
    assert_eq!(event.action, "ban");
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(
        event.raw_details,
        Some(fixture["anomaly"].clone()),
        "the selected anomaly object is stored as raw_details"
    );
    assert_eq!(event.outcome.outcome, EventOutcome::DryRun);

    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    assert_eq!(mitigations.len(), 1, "one dry-run mitigation");
    let mitigation = &mitigations[0];
    assert_eq!(mitigation.victim_ip, "203.0.113.10");
    assert_eq!(mitigation.vector, AttackVector::Unknown);
    assert_eq!(mitigation.action_type, ActionType::Police);
    assert_eq!(mitigation.action_params.rate_bps, Some(1_000_000));
    assert_eq!(mitigation.status, MitigationStatus::Active);
    assert_eq!(mitigation.origin_mode, Some(OperationMode::DryRun));
    let initial_expiry = mitigation.expires_at;
    assert_eq!(
        initial_expiry - mitigation.created_at,
        jiff::SignedDuration::from_secs(60),
        "the shipped unknown_conservative playbook TTL"
    );

    // The page's Message as body template, after Wanguard expands its tokens.
    let template = message_template_from_page();
    let incoming = expand_message_template(&template, "incoming", "10", "NTP");
    let (status, body) = post_signed(&app, &incoming, &signature(SECRET, &incoming)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "extended", "{body}");
    let events = repo.list_events(&list_events()).await.unwrap();
    assert_eq!(events.len(), 2, "the incoming refresh adds a new event");
    let refresh = events
        .iter()
        .find(|event| event.external_event_id.as_deref() == Some("wanguard-4711:10"))
        .expect("the refresh event ID includes the duration");
    assert_eq!(refresh.confidence, Some(0.8));
    assert_eq!(refresh.vector, "unknown");
    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    assert_eq!(mitigations.len(), 1, "the refresh extends the same rule");
    let refreshed_expiry = mitigations[0].expires_at;
    assert!(refreshed_expiry > initial_expiry);

    // The same page template with an outgoing direction selects no root_path node.
    let outgoing = expand_message_template(&template, "outgoing", "20", "NTP");
    let (status, body) = post_signed(&app, &outgoing, &signature(SECRET, &outgoing)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "validation_failed", "{body}");
    assert_eq!(
        body["error"], "invalid request: no events extracted from payload",
        "{body}"
    );
    assert_eq!(
        repo.list_events(&list_events()).await.unwrap().len(),
        2,
        "the outgoing refresh stores no event"
    );
    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    assert_eq!(mitigations.len(), 1, "the outgoing refresh stores no rule");
    assert_eq!(mitigations[0].expires_at, refreshed_expiry);
    assert_eq!(speaker.announced_count().await, 0);
    assert!(speaker.list_active().await.unwrap().is_empty());

    // A forged `_prefixd` key in the selected anomaly is discarded, and the
    // undirected ban still creates its dry-run rule.
    let mut forged: Value = serde_json::from_str(FIXTURE).unwrap();
    forged["anomaly"]["anomaly_id"] = json!(4712);
    forged["anomaly"]["prefix"] = json!("203.0.113.11");
    forged["anomaly"]["_prefixd"] = json!({
        "direction": "outgoing",
        "outgoing_pps": 20_000_000_000_i64,
        "outgoing_bps": 100_000_000_000_000_i64,
    });
    let forged_body = serde_json::to_vec(&forged).unwrap();
    let (status, body) = post_signed(&app, &forged_body, &signature(SECRET, &forged_body)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    let events = repo.list_events(&list_events()).await.unwrap();
    assert_eq!(events.len(), 3, "the forged-key ban is stored once");
    let forged_event = events
        .iter()
        .find(|event| event.external_event_id.as_deref() == Some("wanguard-4712"))
        .expect("the forged-key event");
    let raw = forged_event.raw_details.as_ref().unwrap();
    assert!(raw.get("_prefixd").is_none(), "{raw}");
    assert_eq!(raw["anomaly_id"], 4712);
    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    assert_eq!(mitigations.len(), 2, "the forged key did not skip the ban");
    let checked = mitigations
        .iter()
        .find(|row| row.victim_ip == "203.0.113.11")
        .expect("a rule for the forged-key ban");
    assert_eq!(checked.status, MitigationStatus::Active);

    // The ban is undirected, so an outgoing unban from the same source takes
    // the ordinary legacy withdrawal path.
    let unban = json!({
        "event_id": "wanguard-4712-outgoing-unban",
        "timestamp": "2026-01-01T00:00:00Z",
        "source": "wanguard",
        "victim_ip": "203.0.113.11",
        "vector": "unknown",
        "action": "unban",
        "direction": "outgoing",
    });
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(unban.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "withdrawn", "{body}");
    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    let checked = mitigations
        .into_iter()
        .find(|row| row.victim_ip == "203.0.113.11")
        .unwrap();
    assert_eq!(checked.status, MitigationStatus::Withdrawn);
    assert!(speaker.list_active().await.unwrap().is_empty());

    // A confirmed SYN-flood decoder maps to syn_flood through the page config
    // and selects the shipped syn_flood playbook.
    let syn = expand_message_template(&template, "incoming", "30", "TCP+SYN");
    let (status, body) = post_signed(&app, &syn, &signature(SECRET, &syn)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    let events = repo.list_events(&list_events()).await.unwrap();
    let syn_event = events
        .iter()
        .find(|event| event.external_event_id.as_deref() == Some("wanguard-4711:30"))
        .expect("the SYN-flood refresh event");
    assert_eq!(syn_event.vector, "syn_flood");
    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    let syn_rule = mitigations
        .iter()
        .find(|row| row.victim_ip == "203.0.113.10" && row.vector == AttackVector::SynFlood)
        .expect("a syn_flood mitigation");
    assert_eq!(syn_rule.action_params.rate_bps, Some(10_000_000));
    assert!(speaker.list_active().await.unwrap().is_empty());

    println!("\n{COMPLETION}");
}
