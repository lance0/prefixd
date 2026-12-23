#![forbid(unsafe_code)]

//! The generic webhook guide's adapter block and sample, repeat and unban
//! payloads through the real signed route in dry-run.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use prefixd::AppState;
use prefixd::api::create_test_router;
use prefixd::bgp::{FlowSpecReader, MockAnnouncer};
use prefixd::config::{AuthMode, Inventory, OperationMode, Playbooks};
use prefixd::correlation::CorrelationConfig;
use prefixd::db::{ListParams, MitigationListParams, MockRepository, RepositoryTrait};
use prefixd::domain::{ActionType, AttackVector, EventOutcome, MitigationStatus};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const TEST_NAME: &str = "generic_webhook_guide_sample_runs_start_repeat_and_end";
const CHILD_ENV: &str = "PREFIXD_GENERIC_WEBHOOK_TEST_CHILD";
const SECRET_ENV: &str = "PREFIXD_WEBHOOK_RADWARE_SECRET";
const SECRET: &str = "radware-integration-secret-0123456789abcdef";
const COMPLETION: &str = "prefixd-generic-webhook-completed";
const PAGE: &str = include_str!("../docs/how-to/detectors/generic-webhook.md");

fn marked_block(start_marker: &str, end_marker: &str, fence: &str) -> String {
    let start = PAGE.find(start_marker).expect("the page has the marker") + start_marker.len();
    let rest = &PAGE[start..];
    let body_start = rest.find(fence).expect("the block is fenced") + fence.len();
    let body = &rest[body_start..];
    let body_end = body.find(end_marker).expect("the block is closed");
    body[..body_end]
        .trim_end()
        .strip_suffix("```")
        .expect("the block has a closing fence")
        .trim_end()
        .to_string()
}

fn adapter_config_from_page() -> String {
    marked_block(
        "<!-- generic-webhook-adapter-config -->",
        "<!-- /generic-webhook-adapter-config -->",
        "```yaml\n",
    )
}

fn payload_from_page(start_marker: &str, end_marker: &str) -> String {
    marked_block(start_marker, end_marker, "```json\n")
}

fn signature(secret: &str, body: &[u8]) -> String {
    use hmac::{KeyInit, Mac};
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

async fn post_signed(app: &Router, body: &[u8], signature: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/signals/webhook/radware")
                .header("content-type", "application/json")
                .header("X-Signature-SHA256", signature)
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
            "the HMAC child must receive the page secret"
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
        .expect("the generic webhook child exceeded fifteen seconds")
        .expect("the generic webhook child ran");
    let stdout = String::from_utf8_lossy(&output.stdout).replace(SECRET, "[redacted]");
    let stderr = String::from_utf8_lossy(&output.stderr).replace(SECRET, "[redacted]");
    assert!(
        output.status.success(),
        "generic webhook child failed ({:?})\n{stdout}\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.lines().any(|line| line == COMPLETION),
        "generic webhook child did not complete its assertions\n{stdout}\n{stderr}"
    );
    false
}

#[tokio::test]
async fn generic_webhook_guide_sample_runs_start_repeat_and_end() {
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
    settings.http.auth.mode = AuthMode::Credentials;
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
        limit: 100,
        ..Default::default()
    };
    let list_params = MitigationListParams {
        limit: 100,
        ..Default::default()
    };

    let sample = payload_from_page(
        "<!-- generic-webhook-sample-payload -->",
        "<!-- /generic-webhook-sample-payload -->",
    );
    let unban = payload_from_page(
        "<!-- generic-webhook-unban-payload -->",
        "<!-- /generic-webhook-unban-payload -->",
    );

    // Control: a wrong signature stores nothing.
    let (status, body) = post_signed(
        &app,
        sample.as_bytes(),
        &signature("wrong-secret", sample.as_bytes()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(repo.list_events(&list_events()).await.unwrap().is_empty());
    assert!(
        repo.list_mitigations(None, None, None, None, &list_params)
            .await
            .unwrap()
            .is_empty()
    );

    // Start: the sample creates both dry-run rules.
    let (status, body) = post_signed(
        &app,
        sample.as_bytes(),
        &signature(SECRET, sample.as_bytes()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 2, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    assert_eq!(body["results"][1]["status"], "accepted", "{body}");

    let events = repo.list_events(&list_events()).await.unwrap();
    assert_eq!(events.len(), 2, "one event per alert");
    let first = events
        .iter()
        .find(|event| event.external_event_id.as_deref() == Some("radware-alert-12345"))
        .expect("the first alert event");
    assert_eq!(first.source, "radware");
    assert_eq!(first.victim_ip, "203.0.113.10");
    assert_eq!(first.vector, "udp_flood");
    assert_eq!(first.bps, Some(1_800_000_000));
    assert_eq!(first.pps, Some(1_200_000));
    assert_eq!(first.confidence, Some(0.87));
    assert_eq!(first.action, "ban");
    let sample_value: Value = serde_json::from_str(&sample).unwrap();
    assert_eq!(
        first.raw_details,
        Some(sample_value["alerts"][0].clone()),
        "the matched alert node is stored as raw_details"
    );
    let second = events
        .iter()
        .find(|event| event.external_event_id.as_deref() == Some("radware-alert-12346"))
        .expect("the second alert event");
    assert_eq!(second.victim_ip, "203.0.113.11");
    assert_eq!(second.vector, "udp_amplification");
    assert_eq!(second.top_src_ports_json.as_deref(), Some("[123]"));
    assert_eq!(first.outcome.outcome, EventOutcome::DryRun);

    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    assert_eq!(mitigations.len(), 2, "one dry-run mitigation per alert");
    let first_rule = mitigations
        .iter()
        .find(|row| row.victim_ip == "203.0.113.10")
        .expect("the first rule");
    assert_eq!(first_rule.vector, AttackVector::UdpFlood);
    assert_eq!(first_rule.action_type, ActionType::Police);
    assert_eq!(first_rule.action_params.rate_bps, Some(5_000_000));
    assert_eq!(first_rule.match_criteria.dst_ports, vec![53]);
    assert_eq!(first_rule.status, MitigationStatus::Active);
    assert_eq!(first_rule.origin_mode, Some(OperationMode::DryRun));
    let initial_expiry = first_rule.expires_at;
    let second_rule = mitigations
        .iter()
        .find(|row| row.victim_ip == "203.0.113.11")
        .expect("the second rule");
    assert_eq!(second_rule.vector, AttackVector::UdpFlood);
    assert_eq!(second_rule.action_params.rate_bps, Some(5_000_000));
    assert_eq!(second_rule.match_criteria.protocol, Some(17));
    assert!(second_rule.match_criteria.dst_ports.is_empty());
    assert_eq!(speaker.announced_count().await, 0);
    assert!(speaker.list_active().await.unwrap().is_empty());

    // Repeat: the same signed payload is a duplicate and extends nothing.
    let (status, body) = post_signed(
        &app,
        sample.as_bytes(),
        &signature(SECRET, sample.as_bytes()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["results"][0]["status"], "duplicate", "{body}");
    assert_eq!(body["results"][1]["status"], "duplicate", "{body}");
    assert_eq!(repo.list_events(&list_events()).await.unwrap().len(), 2);
    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    assert_eq!(mitigations.len(), 2);
    assert_eq!(
        mitigations
            .iter()
            .find(|row| row.victim_ip == "203.0.113.10")
            .unwrap()
            .expires_at,
        initial_expiry
    );

    // End: the unban payload withdraws the first rule only.
    let (status, body) =
        post_signed(&app, unban.as_bytes(), &signature(SECRET, unban.as_bytes())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 1, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    assert_eq!(
        mitigations
            .iter()
            .find(|row| row.victim_ip == "203.0.113.10")
            .unwrap()
            .status,
        MitigationStatus::Withdrawn
    );
    assert_eq!(
        mitigations
            .iter()
            .find(|row| row.victim_ip == "203.0.113.11")
            .unwrap()
            .status,
        MitigationStatus::Active
    );
    assert!(speaker.list_active().await.unwrap().is_empty());

    println!("\n{COMPLETION}");
}
