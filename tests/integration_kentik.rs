#![forbid(unsafe_code)]

//! The Kentik recipe's rendered alarm fixture through the real bearer webhook
//! route, using the adapter configuration from the docs page.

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
use prefixd::domain::{ActionType, AttackVector, EventOutcome, MitigationStatus, TokenScope};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

const FIXTURE: &str = include_str!("fixtures/kentik/kentik-alarm.json");
const SKIPPED_FIRST_FIXTURE: &str = include_str!("fixtures/kentik/kentik-alarm-skipped-first.json");
const ALL_SKIPPED_FIXTURE: &str = include_str!("fixtures/kentik/kentik-alarm-all-skipped.json");
const PAGE: &str = include_str!("../docs/how-to/detectors/kentik.md");
const TOKEN: &str = "prefixd_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const OTHER_TOKEN: &str = "prefixd_AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

fn adapter_config_from_page() -> String {
    let start = PAGE
        .find("<!-- kentik-adapter-config -->")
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

async fn post_path(
    app: &Router,
    path: &str,
    body: &[u8],
    authorization: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::post(path).header("content-type", "application/json");
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_vec())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn post(app: &Router, body: &[u8], authorization: Option<&str>) -> (StatusCode, Value) {
    post_path(app, "/v1/signals/webhook/kentik", body, authorization).await
}

#[tokio::test]
async fn kentik_published_fixture_builds_a_dry_run_rule_and_filters_cleared() {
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
    repo.insert_token(TOKEN, "kentik-webhook", TokenScope::Ingest, Some("kentik"));
    repo.insert_token(
        OTHER_TOKEN,
        "other-webhook",
        TokenScope::Ingest,
        Some("other"),
    );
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
    let assert_nothing_stored = || async {
        assert!(repo.list_events(&list_events()).await.unwrap().is_empty());
        assert!(
            repo.list_mitigations(None, None, None, None, &list_params)
                .await
                .unwrap()
                .is_empty()
        );
    };

    // Controls: missing/wrong bearer and a token bound to another source.
    let (status, body) = post(&app, FIXTURE.as_bytes(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, body) = post(&app, FIXTURE.as_bytes(), Some("Bearer not-a-token")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, body) = post(
        &app,
        FIXTURE.as_bytes(),
        Some(&format!("Bearer {OTHER_TOKEN}")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "source_not_bound", "{body}");
    assert_nothing_stored().await;

    // Control: a source-keyed alarm has no IP_dst victim.
    let mut source_keyed: Value = serde_json::from_str(FIXTURE).unwrap();
    source_keyed["Events"][0]["Dimensions"] = serde_json::json!({"IP_src": "203.0.113.10"});
    let source_body = serde_json::to_vec(&source_keyed).unwrap();
    let (status, body) = post(&app, &source_body, Some(&format!("Bearer {TOKEN}"))).await;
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
    assert_nothing_stored().await;

    // Control: a cleared alarm must never become a ban.
    let mut cleared: Value = serde_json::from_str(FIXTURE).unwrap();
    cleared["Events"][0]["IsActive"] = Value::Bool(false);
    let cleared_body = serde_json::to_vec(&cleared).unwrap();
    let (status, body) = post(&app, &cleared_body, Some(&format!("Bearer {TOKEN}"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "validation_failed", "{body}");
    assert_eq!(
        body["error"], "invalid request: no events extracted from payload",
        "{body}"
    );
    assert_nothing_stored().await;

    // Control: a subnet in IP_dst fails victim parsing.
    let mut subnet: Value = serde_json::from_str(FIXTURE).unwrap();
    subnet["Events"][0]["Dimensions"]["IP_dst"] = Value::String("203.0.113.0/24".into());
    let subnet_body = serde_json::to_vec(&subnet).unwrap();
    let (status, body) = post(&app, &subnet_body, Some(&format!("Bearer {TOKEN}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 0, "{body}");
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "error", "{body}");
    assert_eq!(body["results"][0]["code"], "validation_failed", "{body}");
    assert_eq!(
        body["results"][0]["error"], "invalid IP address in victim_ip",
        "{body}"
    );
    assert_nothing_stored().await;

    // The published alarm fixture, rendered by the page template.
    let (status, body) = post(&app, FIXTURE.as_bytes(), Some(&format!("Bearer {TOKEN}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 1, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    assert!(body["results"][0]["mitigation_id"].is_string(), "{body}");

    let events = repo.list_events(&list_events()).await.unwrap();
    assert_eq!(events.len(), 1, "one stored event");
    let event = &events[0];
    assert_eq!(event.source, "kentik");
    assert_eq!(
        event.external_event_id.as_deref(),
        Some("kentik-0190db1d-5d37-70a8-95bd-4092c918ecbe")
    );
    assert_eq!(event.victim_ip, "203.0.113.10");
    assert_eq!(event.vector, "unknown");
    assert_eq!(event.bps, Some(58_555));
    assert_eq!(event.pps, Some(11));
    assert_eq!(event.confidence, Some(0.8));
    assert_eq!(event.action, "ban");
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(
        event.raw_details,
        Some(fixture["Events"][0].clone()),
        "the selected event object is stored as raw_details"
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
    assert_eq!(
        mitigation.expires_at - mitigation.created_at,
        jiff::SignedDuration::from_secs(60),
        "the shipped unknown_conservative playbook TTL"
    );
    assert_eq!(speaker.announced_count().await, 0);
    assert!(speaker.list_active().await.unwrap().is_empty());

    // A skipped first event must still render valid JSON with the second event.
    let (status, body) = post(
        &app,
        SKIPPED_FIRST_FIXTURE.as_bytes(),
        Some(&format!("Bearer {TOKEN}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 1, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    let events = repo.list_events(&list_events()).await.unwrap();
    assert_eq!(events.len(), 2, "the second event was stored");
    let skipped_first = events
        .iter()
        .find(|event| event.victim_ip == "203.0.113.11")
        .expect("the active second event");
    assert_eq!(
        skipped_first.external_event_id.as_deref(),
        Some("kentik-0190db1d-5d37-70a8-95bd-4092c918ecbf")
    );

    // An all-skipped render has an empty Events array and stores nothing new.
    let (status, body) = post(
        &app,
        ALL_SKIPPED_FIXTURE.as_bytes(),
        Some(&format!("Bearer {TOKEN}")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "validation_failed", "{body}");
    assert_eq!(
        body["error"], "invalid request: no events extracted from payload",
        "{body}"
    );
    assert_eq!(repo.list_events(&list_events()).await.unwrap().len(), 2);
    assert_eq!(
        repo.list_mitigations(None, None, None, None, &list_params)
            .await
            .unwrap()
            .len(),
        2
    );

    // A controlled template label maps through the page's vector_map.
    let mut vectored: Value = serde_json::from_str(FIXTURE).unwrap();
    vectored["Events"][0]["AlarmID"] = json!("vector-syn");
    vectored["Events"][0]["Dimensions"]["IP_dst"] = json!("203.0.113.20");
    vectored["Events"][0]["vector"] = json!("SYN_FLOOD");
    let vectored_body = serde_json::to_vec(&vectored).unwrap();
    let (status, body) = post(&app, &vectored_body, Some(&format!("Bearer {TOKEN}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    let events = repo.list_events(&list_events()).await.unwrap();
    let syn_event = events
        .iter()
        .find(|event| event.external_event_id.as_deref() == Some("kentik-vector-syn"))
        .expect("the vectored alarm");
    assert_eq!(syn_event.vector, "syn_flood");
    let mitigations = repo
        .list_mitigations(None, None, None, None, &list_params)
        .await
        .unwrap();
    let syn_rule = mitigations
        .iter()
        .find(|row| row.victim_ip == "203.0.113.20")
        .expect("the syn_flood mitigation");
    assert_eq!(syn_rule.vector, AttackVector::SynFlood);
    assert_eq!(syn_rule.action_params.rate_bps, Some(10_000_000));
}

#[tokio::test]
async fn kentik_forged_prefixd_key_is_removed_and_outgoing_unban_withdraws_legacy_ban() {
    let page_config = adapter_config_from_page();
    let (correlation, unknown_keys) =
        CorrelationConfig::from_yaml(&page_config).expect("the page's adapter config parses");
    assert!(unknown_keys.is_empty(), "{unknown_keys:?}");

    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
    settings.http.auth.mode = AuthMode::Credentials;
    settings.correlation = correlation;
    let errors = settings
        .correlation
        .validate(&settings.ingest_authorization());
    assert!(errors.is_empty(), "{errors:?}");

    let (inventory, keys) =
        Inventory::from_yaml(include_str!("../configs/inventory.yaml")).expect("inventory");
    assert!(keys.is_empty(), "{keys:?}");
    let playbooks =
        Playbooks::from_yaml(include_str!("../configs/playbooks.yaml")).expect("playbooks");
    let repo = Arc::new(MockRepository::new());
    repo.insert_token(TOKEN, "kentik-webhook", TokenScope::Ingest, Some("kentik"));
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
    let bearer = format!("Bearer {TOKEN}");

    for (direction, victim) in [("incoming", "203.0.113.10"), ("outgoing", "203.0.113.11")] {
        let alarm_id = format!("forged-{direction}");
        let mut payload: Value = serde_json::from_str(FIXTURE).unwrap();
        payload["Events"][0]["AlarmID"] = json!(alarm_id);
        payload["Events"][0]["Dimensions"]["IP_dst"] = json!(victim);
        payload["Events"][0]["_prefixd"] = json!({
            "direction": direction,
            "outgoing_pps": 200_000,
            "outgoing_bps": 100_000_000,
        });
        let body = serde_json::to_vec(&payload).unwrap();
        let (status, response) = post(&app, &body, Some(&bearer)).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["processed"], 1, "{response}");
        assert_eq!(response["results"][0]["status"], "accepted", "{response}");

        let event_id = format!("kentik-{alarm_id}");
        let events = repo.list_events(&list_events()).await.unwrap();
        let event = events
            .iter()
            .find(|event| event.external_event_id.as_deref() == Some(event_id.as_str()))
            .unwrap_or_else(|| panic!("missing ban event for {direction}: {events:?}"));
        let raw = event.raw_details.as_ref().unwrap();
        assert!(raw.get("_prefixd").is_none(), "{raw}");
        assert_eq!(raw["AlarmID"], alarm_id);
        let mitigations = repo
            .list_mitigations(None, None, None, None, &list_params)
            .await
            .unwrap();
        let row = mitigations
            .iter()
            .find(|row| row.victim_ip == victim)
            .unwrap_or_else(|| panic!("missing mitigation for {victim}"));
        assert_eq!(row.status, MitigationStatus::Active);

        // The ban is undirected, so an outgoing unban from the same source
        // takes the legacy ordinary-withdrawal path.
        let unban = json!({
            "event_id": format!("kentik-outgoing-unban-{direction}"),
            "timestamp": "2026-01-01T00:00:00Z",
            "source": "kentik",
            "victim_ip": victim,
            "vector": "unknown",
            "action": "unban",
            "direction": "outgoing",
        });
        let (status, response) = post_path(
            &app,
            "/v1/events",
            &serde_json::to_vec(&unban).unwrap(),
            Some(&bearer),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{response}");
        assert_eq!(response["status"], "withdrawn", "{response}");
        let mitigations = repo
            .list_mitigations(None, None, None, None, &list_params)
            .await
            .unwrap();
        let row = mitigations
            .into_iter()
            .find(|row| row.victim_ip == victim)
            .unwrap();
        assert_eq!(row.status, MitigationStatus::Withdrawn);
    }
}
