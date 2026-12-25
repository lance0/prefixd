#![forbid(unsafe_code)]

//! Outgoing reports through the native FastNetMon host and total-hostgroup
//! adapters and the generic webhook. A forged `_prefixd` key from any sender
//! is discarded, and an outgoing-only ban leaves no rule.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use prefixd::AppState;
use prefixd::api::create_test_router;
use prefixd::bgp::{FlowSpecReader, MockAnnouncer};
use prefixd::config::{
    AuthMode, EventScope, OperationMode, Playbook, PlaybookAction, PlaybookMatch, PlaybookStep,
    Playbooks, Settings,
};
use prefixd::correlation::CorrelationConfig;
use prefixd::db::{ListParams, MitigationListParams, MockRepository, RepositoryTrait};
use prefixd::domain::{AttackVector, MitigationStatus, TokenScope};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

// FastNetMon Advanced payloads made by hand after its published format, not
// captured from a running detector.
const HOST_BAN: &str = include_str!("fixtures/fastnetmon/outgoing-host-ban.json");
const HOST_UNBAN: &str = include_str!("fixtures/fastnetmon/outgoing-host-unban.json");
const HOSTGROUP_BAN: &str = include_str!("fixtures/fastnetmon/outgoing-hostgroup-ban.json");
const HOSTGROUP_UNBAN: &str = include_str!("fixtures/fastnetmon/outgoing-hostgroup-unban.json");

struct Fixture {
    app: Router,
    repo: Arc<dyn RepositoryTrait>,
    speaker: Arc<MockAnnouncer>,
}

fn fastnetmon_settings() -> Settings {
    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
    settings.http.auth.mode = AuthMode::Credentials;
    settings.guardrails.allow_detector_prefix = true;
    settings.guardrails.detector_prefix_sources = vec!["fastnetmon-hostgroup".into()];
    settings.guardrails.dst_prefix_minlen = 24;
    settings
}

fn prefix_playbook() -> Playbook {
    Playbook {
        name: "hostgroup_udp_flood".into(),
        match_criteria: PlaybookMatch {
            vector: AttackVector::UdpFlood,
            require_top_ports: false,
            scope: EventScope::Prefix,
            ..PlaybookMatch::new(AttackVector::UdpFlood)
        },
        correlation: None,
        mode: None,
        unban_hold_seconds: None,
        steps: vec![PlaybookStep {
            action: Some(PlaybookAction::Police),
            rate_bps: Some(50_000_000),
            ttl_seconds: 120,
            require_confidence_at_least: None,
            require_persistence_seconds: None,
            rules: Vec::new(),
        }],
    }
}

fn playbooks_with_prefix() -> Playbooks {
    let mut playbooks = common::test_playbooks();
    playbooks.playbooks.push(prefix_playbook());
    playbooks
}

fn app_with(settings: Settings, playbooks: Playbooks, repo: Arc<dyn RepositoryTrait>) -> Fixture {
    let speaker = Arc::new(MockAnnouncer::new());
    let state = AppState::new(
        settings,
        common::test_inventory(),
        playbooks,
        repo.clone(),
        speaker.clone(),
        PathBuf::from("."),
    )
    .unwrap();
    Fixture {
        app: create_test_router(state),
        repo,
        speaker,
    }
}

async fn token(f: &Fixture, source: &str) -> String {
    format!(
        "Bearer {}",
        common::mint_token(f.repo.as_ref(), source, TokenScope::Ingest, Some(source)).await
    )
}

async fn post_json(
    app: &Router,
    path: &str,
    auth: Option<&str>,
    body: &Value,
) -> (StatusCode, Value) {
    let mut request = Request::post(path).header("content-type", "application/json");
    if let Some(auth) = auth {
        request = request.header("authorization", auth);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn events(f: &Fixture) -> Vec<prefixd::domain::AttackEvent> {
    f.repo
        .list_events(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
}

async fn mitigations(f: &Fixture) -> Vec<prefixd::domain::Mitigation> {
    f.repo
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

fn direct_unban(event_id: &str, source: &str, victim_ip: &str, direction: Option<&str>) -> Value {
    let mut body = json!({
        "event_id": event_id,
        "timestamp": "2026-01-01T00:00:00Z",
        "source": source,
        "victim_ip": victim_ip,
        "vector": "unknown",
        "action": "unban",
    });
    if let Some(direction) = direction {
        body["direction"] = json!(direction);
    }
    body
}

#[tokio::test]
async fn fastnetmon_host_maps_outgoing_rates_and_skips_outgoing_only() {
    let f = app_with(
        fastnetmon_settings(),
        common::test_playbooks(),
        Arc::new(MockRepository::new()),
    );
    let auth = token(&f, "fastnetmon").await;
    let ban: Value = serde_json::from_str(HOST_BAN).unwrap();

    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "outgoing_only", "{body}");
    assert!(body["mitigation_id"].is_null(), "{body}");
    let stored = events(&f).await;
    assert_eq!(stored.len(), 1);
    let event = &stored[0];
    assert_eq!(event.action, "ban");
    assert_eq!(event.outcome.outcome.as_str(), "outgoing_only");
    let reason = event.outcome.outcome_reason.as_deref().unwrap_or_default();
    assert!(
        reason.contains("200000") && reason.contains("100000000"),
        "{reason}"
    );
    let raw = event.raw_details.as_ref().unwrap();
    assert_eq!(raw["_prefixd"]["direction"], "outgoing");
    assert_eq!(raw["_prefixd"]["outgoing_pps"], 200_000);
    assert_eq!(raw["_prefixd"]["outgoing_bps"], 100_000_000);
    assert_eq!(raw["ip"], "203.0.113.10", "sender fields stay");
    assert!(mitigations(&f).await.is_empty());
    assert_eq!(f.speaker.announced_count().await, 0);

    // A resend returns the same outgoing_only answer without a second event.
    let (status, repeat) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{repeat}");
    assert_eq!(repeat["status"], "outgoing_only", "{repeat}");
    assert_eq!(repeat["event_id"], body["event_id"], "{repeat}");
    assert_eq!(events(&f).await.len(), 1);
}

/// An address that sends a SYN flood and gets a few ACKs back is stored as a
/// SYN flood. With a tenth of the packets coming back it can be the victim, so
/// the incoming counters still name the attack and choose its rule.
#[tokio::test]
async fn native_sent_attack_is_named_by_what_the_address_sends() {
    for (source, ban) in [
        ("fastnetmon", HOST_BAN),
        ("fastnetmon-hostgroup", HOSTGROUP_BAN),
    ] {
        for (incoming, vector, status, sent) in [
            ("incoming_tcp_pps", "syn_flood", "outgoing_only", true),
            ("incoming_udp_pps", "udp_flood", "accepted", false),
        ] {
            let f = app_with(
                fastnetmon_settings(),
                playbooks_with_prefix(),
                Arc::new(MockRepository::new()),
            );
            let auth = token(&f, source).await;
            let mut ban: Value = serde_json::from_str(ban).unwrap();
            let details = &mut ban["attack_details"];
            let pps = if sent { 300 } else { 20_000 };
            details["incoming_udp_pps"] = json!(0);
            details[incoming] = json!(pps);
            details["total_incoming_pps"] = json!(pps);
            details["outgoing_udp_pps"] = json!(0);
            details["outgoing_tcp_pps"] = json!(200_000);
            details["outgoing_syn_tcp_pps"] = json!(200_000);
            let (code, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &ban).await;
            assert_eq!(code, StatusCode::ACCEPTED, "{source}: {body}");
            assert_eq!(body["status"], status, "{source}: {body}");
            let stored = events(&f).await;
            assert_eq!(stored[0].vector, vector, "{source}");
            assert_eq!(
                (stored[0].sent_bps, stored[0].sent_pps),
                (sent.then_some(100_000_000), sent.then_some(200_000)),
                "{source}"
            );
            assert_eq!(
                stored[0].customer_id.as_deref(),
                Some("cust_integration"),
                "{source}"
            );
            let rules = mitigations(&f).await;
            assert_eq!(rules.len(), usize::from(!sent), "{source}");
            assert!(
                rules
                    .iter()
                    .all(|rule| rule.vector == AttackVector::UdpFlood)
            );
        }
    }
}

#[tokio::test]
async fn fastnetmon_host_outgoing_mixed_ban_withdraws_on_outgoing_unban() {
    let f = app_with(
        fastnetmon_settings(),
        common::test_playbooks(),
        Arc::new(MockRepository::new()),
    );
    let unban = serde_json::from_str(HOST_UNBAN).unwrap();
    withdraw_mixed_host_ban(&f, &unban).await;
}

#[tokio::test]
async fn fastnetmon_unban_before_year_zero_still_withdraws_postgres() {
    let ctx = common::TestContext::new().await;
    let f = app_with(
        fastnetmon_settings(),
        common::test_playbooks(),
        ctx.repo.clone(),
    );
    let mut unban: Value = serde_json::from_str(HOST_UNBAN).unwrap();
    unban["attack_details"]["attack_start"] = json!("-005000-01-01T00:00:00Z");
    withdraw_mixed_host_ban(&f, &unban).await;
}

async fn withdraw_mixed_host_ban(f: &Fixture, unban: &Value) {
    let auth = token(f, "fastnetmon").await;
    let mut ban: Value = serde_json::from_str(HOST_BAN).unwrap();
    ban["attack_details"]["total_outgoing_pps"] = json!(2_000);
    ban["attack_details"]["total_outgoing_traffic_bits"] = json!(100_000);

    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted", "{body}");
    assert!(body["mitigation_id"].is_string(), "{body}");
    let stored = events(f).await;
    let raw = stored[0].raw_details.as_ref().unwrap();
    assert_eq!(raw["_prefixd"]["direction"], "outgoing");
    assert_eq!(raw["_prefixd"]["outgoing_pps"], 2_000);
    assert_eq!(raw["_prefixd"]["outgoing_bps"], 100_000);
    assert_eq!(mitigations(f).await.len(), 1);
    assert_eq!(f.speaker.announced_count().await, 1);

    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(mitigations(f).await[0].status, MitigationStatus::Withdrawn);
    assert!(f.speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
async fn fastnetmon_host_forged_prefixd_key_is_discarded() {
    let f = app_with(
        fastnetmon_settings(),
        common::test_playbooks(),
        Arc::new(MockRepository::new()),
    );
    let auth = token(&f, "fastnetmon").await;
    let mut ban: Value = serde_json::from_str(HOST_BAN).unwrap();
    ban["attack_details"]["attack_detection_threshold_direction"] = json!("incoming");
    ban["attack_details"]["incoming_udp_pps"] = json!(100_000);
    ban["attack_details"]["total_incoming_pps"] = json!(100_000);
    ban["attack_details"]["total_incoming_traffic_bits"] = json!(100_000_000);
    ban["attack_details"]["total_outgoing_pps"] = json!(300);
    ban["attack_details"]["total_outgoing_traffic_bits"] = json!(10_000);
    ban["_prefixd"] = json!({
        "direction": "outgoing",
        "outgoing_pps": 200_000,
        "outgoing_bps": 100_000_000,
    });

    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted", "{body}");
    let stored = events(&f).await;
    let raw = stored[0].raw_details.as_ref().unwrap();
    assert_eq!(raw["_prefixd"]["direction"], "incoming");
    assert_eq!(raw["_prefixd"]["outgoing_pps"], 300);
    assert_eq!(raw["_prefixd"]["outgoing_bps"], 10_000);
    assert_eq!(mitigations(&f).await.len(), 1);

    // The typed incoming ban is not withdrawn by an outgoing unban.
    let unban = direct_unban(
        "fnm-forged-out-unban",
        "fastnetmon",
        "203.0.113.10",
        Some("outgoing"),
    );
    let (status, body) = post_json(&f.app, "/v1/events", Some(&auth), &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "no_active_mitigation", "{body}");
    assert_eq!(mitigations(&f).await[0].status, MitigationStatus::Active);

    // An untyped unban withdraws it as today.
    let mut unban: Value = serde_json::from_str(HOST_UNBAN).unwrap();
    unban["attack_details"]
        .as_object_mut()
        .unwrap()
        .remove("attack_detection_threshold_direction");
    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(mitigations(&f).await[0].status, MitigationStatus::Withdrawn);
}

#[tokio::test]
async fn fastnetmon_hostgroup_maps_outgoing_rates_and_skips_outgoing_only() {
    let f = app_with(
        fastnetmon_settings(),
        playbooks_with_prefix(),
        Arc::new(MockRepository::new()),
    );
    let auth = token(&f, "fastnetmon-hostgroup").await;
    let ban: Value = serde_json::from_str(HOSTGROUP_BAN).unwrap();

    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "outgoing_only", "{body}");
    let stored = events(&f).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].outcome.outcome.as_str(), "outgoing_only");
    let raw = stored[0].raw_details.as_ref().unwrap();
    assert_eq!(raw["_prefixd"]["direction"], "outgoing");
    assert_eq!(raw["_prefixd"]["outgoing_pps"], 200_000);
    assert_eq!(raw["_prefixd"]["outgoing_bps"], 100_000_000);
    assert_eq!(raw["hostgroup_name"], "Customers_total");
    assert!(mitigations(&f).await.is_empty());
    assert_eq!(f.speaker.announced_count().await, 0);

    let (status, repeat) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{repeat}");
    assert_eq!(repeat["status"], "outgoing_only", "{repeat}");
    assert_eq!(events(&f).await.len(), 1);
}

#[tokio::test]
async fn fastnetmon_hostgroup_outgoing_mixed_ban_withdraws_on_outgoing_unban() {
    let f = app_with(
        fastnetmon_settings(),
        playbooks_with_prefix(),
        Arc::new(MockRepository::new()),
    );
    let auth = token(&f, "fastnetmon-hostgroup").await;
    let mut ban: Value = serde_json::from_str(HOSTGROUP_BAN).unwrap();
    ban["attack_details"]["total_outgoing_pps"] = json!(2_000);
    ban["attack_details"]["total_outgoing_traffic_bits"] = json!(100_000);

    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted", "{body}");
    let stored = events(&f).await;
    let raw = stored[0].raw_details.as_ref().unwrap();
    assert_eq!(raw["_prefixd"]["direction"], "outgoing");
    assert_eq!(raw["_prefixd"]["outgoing_pps"], 2_000);
    assert_eq!(raw["_prefixd"]["outgoing_bps"], 100_000);
    let rows = mitigations(&f).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].victim_ip, "203.0.113.0/24");
    assert_eq!(f.speaker.announced_count().await, 1);

    let unban: Value = serde_json::from_str(HOSTGROUP_UNBAN).unwrap();
    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(mitigations(&f).await[0].status, MitigationStatus::Withdrawn);
    assert!(f.speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
async fn fastnetmon_hostgroup_forged_prefixd_without_direction_is_absent() {
    let f = app_with(
        fastnetmon_settings(),
        playbooks_with_prefix(),
        Arc::new(MockRepository::new()),
    );
    let auth = token(&f, "fastnetmon-hostgroup").await;
    let mut ban: Value = serde_json::from_str(HOSTGROUP_BAN).unwrap();
    ban["attack_details"]
        .as_object_mut()
        .unwrap()
        .remove("attack_detection_threshold_direction");
    ban["attack_details"]["incoming_udp_pps"] = json!(100_000);
    ban["attack_details"]["total_incoming_pps"] = json!(100_000);
    ban["attack_details"]["total_incoming_traffic_bits"] = json!(100_000_000);
    ban["attack_details"]["total_outgoing_pps"] = json!(300);
    ban["attack_details"]["total_outgoing_traffic_bits"] = json!(10_000);
    ban["_prefixd"] = json!({
        "direction": "outgoing",
        "outgoing_pps": 200_000,
        "outgoing_bps": 100_000_000,
    });

    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted", "{body}");
    let stored = events(&f).await;
    let raw = stored[0].raw_details.as_ref().unwrap();
    assert!(
        raw.get("_prefixd").is_none(),
        "an undirected report keeps no sender _prefixd: {raw}"
    );
    assert_eq!(raw["hostgroup_name"], "Customers_total");
    assert_eq!(mitigations(&f).await.len(), 1);

    let mut unban: Value = serde_json::from_str(HOSTGROUP_UNBAN).unwrap();
    unban["attack_details"]
        .as_object_mut()
        .unwrap()
        .remove("attack_detection_threshold_direction");
    let (status, body) = post_json(&f.app, "/v1/signals/fastnetmon", Some(&auth), &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(mitigations(&f).await[0].status, MitigationStatus::Withdrawn);
}

/// Two hostgroup episodes on separate owned prefixes create distinct active
/// rules. Each unban names its attack UUID. An incoming episode's direction
/// must not block the exact episode's withdrawal.
async fn two_hostgroup_episodes(f: &Fixture) {
    let auth = token(f, "fastnetmon-hostgroup").await;
    let path = "/v1/signals/fastnetmon";
    let episodes = [
        (
            "203.0.113.0/25",
            "1a2b3c4d-5555-4666-8777-88889999aaaa",
            "outgoing",
        ),
        (
            "203.0.113.128/25",
            "9c858901-8a57-4791-81fe-4c455b066cb5",
            "incoming",
        ),
    ];
    let mut ids = Vec::new();
    for (network, uuid, direction) in episodes {
        let mut ban: Value = serde_json::from_str(HOSTGROUP_BAN).unwrap();
        ban["hostgroup_networks"] = json!([network]);
        ban["attack_details"]["attack_uuid"] = json!(uuid);
        ban["attack_details"]["attack_detection_threshold_direction"] = json!(direction);
        ban["attack_details"]["total_outgoing_pps"] = json!(2000);
        let (status, body) = post_json(&f.app, path, Some(&auth), &ban).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["status"], "accepted", "{body}");
        ids.push(body["mitigation_id"].clone());
    }
    assert_ne!(ids[0], ids[1]);
    assert_eq!(f.speaker.list_active().await.unwrap().len(), 2);
    for (i, (_, uuid, _)) in episodes.iter().enumerate().rev() {
        let mut end: Value = serde_json::from_str(HOSTGROUP_UNBAN).unwrap();
        end["attack_details"]["attack_uuid"] = json!(uuid);
        end["attack_details"]["attack_detection_threshold_direction"] = json!("outgoing");
        let (status, body) = post_json(&f.app, path, Some(&auth), &end).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["status"], "withdrawn", "{body}");
        assert_eq!(body["mitigation_ids"], json!([ids[i]]), "{body}");
        let active = f.speaker.list_active().await.unwrap();
        assert_eq!(active.len(), i);
        if i == 1 {
            assert_eq!(active[0].nlri.dst_prefix, episodes[0].0);
        }
    }
}

#[tokio::test]
async fn fastnetmon_hostgroup_two_episodes_withdraw_each_uuid_mock() {
    let f = app_with(
        fastnetmon_settings(),
        playbooks_with_prefix(),
        Arc::new(MockRepository::new()),
    );
    two_hostgroup_episodes(&f).await;
}

#[tokio::test]
async fn fastnetmon_hostgroup_two_episodes_withdraw_each_uuid_postgres() {
    let ctx = common::TestContext::new().await;
    let f = app_with(
        fastnetmon_settings(),
        playbooks_with_prefix(),
        ctx.repo.clone(),
    );
    two_hostgroup_episodes(&f).await;
}

fn generic_settings() -> Settings {
    let yaml = r#"
enabled: true
min_sources: 1
confidence_threshold: 0.5
sources:
  generic:
    weight: 1.0
    type: detector
webhook_adapters:
  - name: generic
    description: "Generic outgoing test adapter"
    enabled: true
    auth:
      type: none
    fields:
      victim_ip: "$.victim_ip"
      vector: "$.vector"
      timestamp: "$.timestamp"
      bps: "$.bps"
      pps: "$.pps"
      confidence: "$.confidence"
      source_id: "$.id"
      action: "$.action"
    default_vector: unknown
    source_id_prefix: "generic-"
"#;
    let (correlation, unknown_keys) =
        CorrelationConfig::from_yaml(yaml).expect("generic adapter config parses");
    assert!(unknown_keys.is_empty(), "{unknown_keys:?}");
    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
    settings.correlation = correlation;
    let errors = settings
        .correlation
        .validate(&settings.ingest_authorization());
    assert!(errors.is_empty(), "{errors:?}");
    settings
}

#[tokio::test]
async fn generic_webhook_unban_before_year_zero_still_withdraws_postgres() {
    let ctx = common::TestContext::new().await;
    let f = app_with(
        generic_settings(),
        common::test_playbooks(),
        ctx.repo.clone(),
    );
    let path = "/v1/signals/webhook/generic";
    let ban = json!({
        "id": "start", "victim_ip": "203.0.113.10", "vector": "udp_flood",
        "action": "ban", "confidence": 0.95, "bps": 10_000, "pps": 300
    });
    let (status, body) = post_json(&f.app, path, None, &ban).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    assert_eq!(f.speaker.list_active().await.unwrap().len(), 1);

    let unban = json!({
        "id": "end", "victim_ip": "203.0.113.10", "vector": "udp_flood",
        "action": "unban", "timestamp": "-005000-01-01T00:00:00Z"
    });
    let (status, body) = post_json(&f.app, path, None, &unban).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
    assert_eq!(mitigations(&f).await[0].status, MitigationStatus::Withdrawn);
    assert!(f.speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
async fn generic_webhook_forged_prefixd_key_is_removed_on_ban_and_unban() {
    let f = app_with(
        generic_settings(),
        common::test_playbooks(),
        Arc::new(MockRepository::new()),
    );
    for (direction, victim) in [("incoming", "203.0.113.10"), ("outgoing", "203.0.113.11")] {
        let ban_id = format!("forged-ban-{direction}");
        let ban = json!({
            "id": ban_id,
            "confidence": 0.95,
            "victim_ip": victim,
            "vector": "udp_flood",
            "bps": 10_000,
            "pps": 300,
            "action": "ban",
            "_prefixd": {
                "direction": direction,
                "outgoing_pps": 200_000,
                "outgoing_bps": 100_000_000,
            },
        });
        let (status, body) = post_json(&f.app, "/v1/signals/webhook/generic", None, &ban).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["processed"], 1, "{body}");
        assert_eq!(body["results"][0]["status"], "accepted", "{body}");
        let ban_external_id = format!("generic-{ban_id}");
        let stored = events(&f).await;
        let event = stored
            .iter()
            .find(|event| event.external_event_id.as_deref() == Some(ban_external_id.as_str()))
            .unwrap_or_else(|| panic!("missing ban event for {direction}: {stored:?}"));
        let raw = event.raw_details.as_ref().unwrap();
        assert!(raw.get("_prefixd").is_none(), "{raw}");
        assert_eq!(raw["id"], ban_id);
        let rows = mitigations(&f).await;
        let row = rows
            .iter()
            .find(|row| row.victim_ip == victim)
            .unwrap_or_else(|| panic!("missing mitigation for {victim}"));
        assert_eq!(row.status, MitigationStatus::Active);

        let unban_id = format!("forged-unban-{direction}");
        let unban = json!({
            "id": unban_id,
            "victim_ip": victim,
            "vector": "udp_flood",
            "action": "unban",
            "_prefixd": {
                "direction": "outgoing",
                "outgoing_pps": 200_000,
                "outgoing_bps": 100_000_000,
            },
        });
        let (status, body) = post_json(&f.app, "/v1/signals/webhook/generic", None, &unban).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
        let unban_external_id = format!("generic-{unban_id}");
        let stored = events(&f).await;
        let event = stored
            .iter()
            .find(|event| event.external_event_id.as_deref() == Some(unban_external_id.as_str()))
            .unwrap_or_else(|| panic!("missing unban event for {direction}: {stored:?}"));
        assert!(
            event
                .raw_details
                .as_ref()
                .unwrap()
                .get("_prefixd")
                .is_none()
        );
        let row = mitigations(&f)
            .await
            .into_iter()
            .find(|row| row.victim_ip == victim)
            .unwrap();
        assert_eq!(row.status, MitigationStatus::Withdrawn);
    }
}
