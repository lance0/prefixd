#![cfg(feature = "test-utils")]

mod common;

use common::log_capture::{CapturedLogs, capture};
use std::path::PathBuf;
use std::sync::Arc;

use argon2::{Argon2, PasswordHasher};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use prefixd::{
    AppState,
    bgp::{FlowSpecReader, MockAnnouncer},
    config::{AuthMode, OperationMode, Settings, TlsConfig},
    domain::{
        ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
        OperatorRole, SpeakerTarget,
    },
    scrubber::{ScrubberConfig, ScrubberProfile},
};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const SENTINEL: &str = "seed-nul-canary";
const NUL_FIELD: &str = "must not contain a NUL character";

fn nul_text() -> String {
    format!("bad\u{0}{SENTINEL}")
}

fn scrubber_profile(id: &str, scope: &str) -> ScrubberProfile {
    ScrubberProfile {
        id: id.into(),
        revision: "v1".into(),
        scope: scope.into(),
        ipv4_target: Some("192.0.2.99".parse().unwrap()),
        ipv6_target: None,
        redirect_route_target: None,
        destinations: vec!["203.0.113.0/24".parse().unwrap()],
        router_peers: vec!["192.0.2.2".into()],
        policy_binding: "fixture-policy".into(),
        qualification_receipt: "isolated NUL test".into(),
        readiness_url: "https://127.0.0.1:1/readiness".into(),
        readiness_token_env: "PATH".into(),
        max_ttl_seconds: 300,
        max_active: 10,
        max_new_per_minute: 20,
        reserved_targets: vec![],
        return_leg: None,
    }
}

fn state_settings(ctx: &common::TestContext, mode: OperationMode) -> Settings {
    let mut settings = ctx.state.settings.clone();
    settings.mode = mode;
    settings.http.auth.mode = AuthMode::None;
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    settings.guardrails.allow_src_prefix_match = true;
    settings.bgp.vpn_scopes = serde_json::from_value(json!({
        "V4": {
            "family": "ipv4",
            "rd": "64500:40",
            "route_targets": ["64500:777"],
            "allow_source_only": true
        }
    }))
    .unwrap();
    settings.scrubber = ScrubberConfig {
        enabled: mode == OperationMode::DryRun,
        profiles: vec![
            scrubber_profile("d", "global"),
            scrubber_profile("vpn", "V4"),
        ],
        readiness_ca_cert: None,
    };
    settings
}

async fn build_app_in(
    ctx: &common::TestContext,
    settings: Settings,
    speaker: Arc<MockAnnouncer>,
    config_dir: PathBuf,
) -> (Router, Arc<AppState>) {
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    let binding = ctx
        .repo
        .register_speaker_target(&settings.pop, &target, false)
        .await
        .unwrap();
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        speaker,
        config_dir,
    )
    .unwrap()
    .with_speaker_binding(binding)
    .unwrap();
    let app = prefixd::api::create_test_router(state.clone());
    (app, state)
}

async fn build_app(
    ctx: &common::TestContext,
    settings: Settings,
    speaker: Arc<MockAnnouncer>,
) -> Router {
    build_app_in(ctx, settings, speaker, PathBuf::from("."))
        .await
        .0
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (StatusCode, HeaderMap, Value, String) {
    let mut request = Request::builder().method(method).uri(path);
    let body = match body {
        Some(body) => {
            request = request.header("content-type", "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, headers, value, text)
}

async fn stored_snapshot(ctx: &common::TestContext) -> String {
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
            'mitigations', COALESCE((SELECT jsonb_agg(to_jsonb(t) ORDER BY t.mitigation_id) FROM mitigations t), '[]'::jsonb),
            'events', COALESCE((SELECT jsonb_agg(to_jsonb(t) ORDER BY t.event_id) FROM events t), '[]'::jsonb),
            'audit_log', COALESCE((SELECT jsonb_agg(to_jsonb(t) ORDER BY t.audit_id) FROM audit_log t), '[]'::jsonb),
            'safelist', COALESCE((SELECT jsonb_agg(to_jsonb(t) ORDER BY t.prefix) FROM safelist t), '[]'::jsonb),
            'scrubber_diversions', COALESCE((SELECT jsonb_agg(to_jsonb(t) ORDER BY t.id) FROM scrubber_diversions t), '[]'::jsonb),
            'withdrawal_requests', COALESCE((SELECT jsonb_agg(to_jsonb(t) ORDER BY t.operation_id) FROM withdrawal_requests t), '[]'::jsonb),
            'automation_controls', COALESCE((SELECT jsonb_agg(to_jsonb(t) ORDER BY t.pop) FROM automation_controls t), '[]'::jsonb)
        )::text",
    )
    .fetch_one(&ctx.pool)
    .await
    .unwrap()
}

#[allow(
    clippy::too_many_arguments,
    reason = "one test helper sends the request and asserts the stored-state snapshot"
)]
async fn expect_nul(
    failures: &mut Vec<String>,
    ctx: &common::TestContext,
    app: &Router,
    speaker: &MockAnnouncer,
    method: &str,
    path: &str,
    body: &Value,
    field: &str,
    withdrawal: bool,
) {
    let before = stored_snapshot(ctx).await;
    let rules_before = serde_json::to_value(speaker.list_active().await.unwrap()).unwrap();
    let calls_before = speaker.mutation_calls();
    let (status, _, value, text) = send(app, method, path, Some(body)).await;
    let after = stored_snapshot(ctx).await;
    let rules_after = serde_json::to_value(speaker.list_active().await.unwrap()).unwrap();
    let calls_after = speaker.mutation_calls();
    let expected_error = format!("invalid request: {field} {NUL_FIELD}");
    let mut wrong = Vec::new();
    if status != StatusCode::BAD_REQUEST {
        wrong.push(format!("status {status}"));
    }
    if value["code"] != "validation_failed" {
        wrong.push(format!("code {}", value["code"]));
    }
    if value["error"] != expected_error {
        wrong.push(format!("error {}", value["error"]));
    }
    if withdrawal && value["withdrawal"] != "not_saved" {
        wrong.push(format!("withdrawal {}", value["withdrawal"]));
    }
    if text.contains(SENTINEL) {
        wrong.push("echoed the value".into());
    }
    if after != before {
        wrong.push(format!("stored rows changed: {before} -> {after}"));
    }
    if rules_after != rules_before {
        wrong.push("speaker rules changed".into());
    }
    if calls_after != calls_before {
        wrong.push(format!(
            "speaker mutation calls {calls_before} -> {calls_after}"
        ));
    }
    if !wrong.is_empty() {
        failures.push(format!("{method} {path}: {}: {text}", wrong.join(", ")));
    }
}

async fn seed_any_mitigation(ctx: &common::TestContext) -> Uuid {
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: Some("cust_integration".into()),
            service_id: None,
            pop: "test-pop".into(),
            match_criteria: MatchCriteria {
                dst_prefix: String::new(),
                src_prefix: Some("198.51.100.0/24".into()),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 120,
            reason: "source-only detector event".into(),
            unban_hold_seconds: 0,
        },
        "any".into(),
        AttackVector::UdpFlood,
    );
    mitigation.activate();
    mitigation.origin_mode = Some(OperationMode::Enforced);
    ctx.repo.insert_mitigation(&mitigation).await.unwrap();
    mitigation.mitigation_id
}

async fn seed_live_mitigation(ctx: &common::TestContext) -> Uuid {
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: Some("cust_integration".into()),
            service_id: None,
            pop: "test-pop".into(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.10/32".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 120,
            reason: "detector event".into(),
            unban_hold_seconds: 0,
        },
        "203.0.113.10".into(),
        AttackVector::UdpFlood,
    );
    mitigation.activate();
    mitigation.origin_mode = Some(OperationMode::Enforced);
    ctx.repo.insert_mitigation(&mitigation).await.unwrap();
    mitigation.mitigation_id
}

#[tokio::test]
async fn operator_text_nul_is_refused_before_storage_on_every_write_route() {
    let ctx = common::TestContext::new().await;
    let speaker = Arc::new(MockAnnouncer::new());
    let app = build_app(
        &ctx,
        state_settings(&ctx, OperationMode::DryRun),
        speaker.clone(),
    )
    .await;
    let reason = json!(nul_text());
    let mut failures = Vec::new();

    // Rule creation, including the VPN and blackhole variants.
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/mitigations",
        &json!({
            "victim_ip": "203.0.113.10", "protocol": "udp", "dst_ports": [53],
            "action": "discard", "ttl_seconds": 60, "reason": reason
        }),
        "reason",
        false,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/mitigations",
        &json!({
            "victim_ip": "203.0.113.10", "action": "blackhole",
            "confirm_victim_ip": "203.0.113.10", "ttl_seconds": 60, "reason": reason
        }),
        "reason",
        false,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/vpn/mitigations",
        &json!({
            "scope": format!("V4\0{SENTINEL}"),
            "rule": {
                "victim_ip": "203.0.113.10", "protocol": "udp", "dst_ports": [53],
                "action": "discard", "ttl_seconds": 60, "reason": "scope check"
            }
        }),
        "scope",
        false,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/vpn/mitigations",
        &json!({
            "scope": "V4",
            "rule": {
                "victim_ip": "203.0.113.10", "protocol": "udp", "dst_ports": [53],
                "action": "discard", "ttl_seconds": 60, "reason": reason
            }
        }),
        "reason",
        false,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/vpn/source-rules",
        &json!({
            "scope": "V4", "src_prefix": "198.51.100.0/24", "protocol": "udp",
            "action": "discard", "ttl_seconds": 60, "reason": reason,
            "confirm_destination_any": true
        }),
        "reason",
        false,
    )
    .await;

    // Extend and withdrawals, including bulk.
    let mitigation_id = seed_live_mitigation(&ctx).await;
    let enforced_speaker = Arc::new(MockAnnouncer::new());
    let enforced = build_app(
        &ctx,
        state_settings(&ctx, OperationMode::Enforced),
        enforced_speaker.clone(),
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &enforced,
        &enforced_speaker,
        "POST",
        &format!("/v1/mitigations/{mitigation_id}/extend"),
        &json!({ "ttl_seconds": 600, "reason": reason }),
        "reason",
        false,
    )
    .await;
    let long_nul = format!("{}\0{SENTINEL}", "a".repeat(1024));
    expect_nul(
        &mut failures,
        &ctx,
        &enforced,
        &enforced_speaker,
        "POST",
        &format!("/v1/mitigations/{mitigation_id}/extend"),
        &json!({ "ttl_seconds": 600, "reason": long_nul }),
        "reason",
        false,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &enforced,
        &enforced_speaker,
        "POST",
        &format!("/v1/mitigations/{mitigation_id}/withdraw"),
        &json!({ "reason": reason }),
        "reason",
        true,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &enforced,
        &enforced_speaker,
        "POST",
        "/v1/mitigations/withdraw",
        &json!({ "mitigation_ids": [mitigation_id], "reason": reason }),
        "reason",
        true,
    )
    .await;

    // Safelist add/remove and automation pause/resume.
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/safelist",
        &json!({ "prefix": "198.51.100.0/24", "reason": reason }),
        "reason",
        false,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/safelist",
        &json!({ "prefix": format!("198.51.100.0/24\0{SENTINEL}") }),
        "prefix",
        false,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "DELETE",
        "/v1/safelist/198.51.100.0%2F24%00",
        &json!(null),
        "prefix",
        false,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/automation/pause",
        &json!({ "reason": reason }),
        "reason",
        false,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/automation/resume",
        &json!({ "reason": reason }),
        "reason",
        false,
    )
    .await;

    // Diversions: preview for confirmation, then the NUL create; also withdraw.
    let scope = json!({
        "dst_prefix": "203.0.113.11/32", "protocol": 6, "dst_ports": [443]
    });
    let preview = json!({
        "profile": "d", "scope": scope, "ttl_seconds": 180, "reason": "preview reason"
    });
    let (status, _, preview_answer, text) =
        send(&app, "POST", "/v1/diversions/preview", Some(&preview)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let confirmation = preview_answer["confirmation"].as_str().unwrap();
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/diversions",
        &json!({
            "profile": "d", "scope": scope, "ttl_seconds": 180,
            "reason": reason, "confirmation": confirmation
        }),
        "reason",
        false,
    )
    .await;

    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/vpn/diversions",
        &json!({
            "scope": format!("V4\0{SENTINEL}"),
            "diversion": {
                "profile": "vpn", "scope": scope, "ttl_seconds": 180,
                "reason": "scope check"
            }
        }),
        "scope",
        false,
    )
    .await;
    let vpn_preview = json!({
        "scope": "V4",
        "diversion": {
            "profile": "vpn", "scope": scope, "ttl_seconds": 180, "reason": "preview reason"
        }
    });
    let (status, _, preview_answer, text) = send(
        &app,
        "POST",
        "/v1/vpn/diversions/preview",
        Some(&vpn_preview),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let vpn_confirmation = preview_answer["confirmation"].as_str().unwrap();
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/vpn/diversions",
        &json!({
            "scope": "V4",
            "diversion": {
                "profile": "vpn", "scope": scope, "ttl_seconds": 180,
                "reason": reason, "confirmation": vpn_confirmation
            }
        }),
        "reason",
        false,
    )
    .await;

    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/diversions",
        &json!({
            "profile": "d", "scope": scope, "ttl_seconds": 180,
            "reason": format!("{}\0{SENTINEL}", "a".repeat(1024)),
            "confirmation": confirmation
        }),
        "reason",
        false,
    )
    .await;
    let valid = json!({
        "profile": "d", "scope": scope, "ttl_seconds": 180,
        "reason": "rehearsal", "confirmation": confirmation
    });
    let (status, _, diversion, text) = send(&app, "POST", "/v1/diversions", Some(&valid)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{text}");
    let diversion_id = diversion["id"].as_str().unwrap();
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        &format!("/v1/diversions/{diversion_id}/withdraw"),
        &json!({ "reason": reason }),
        "reason",
        true,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        &format!("/v1/diversions/{diversion_id}/withdraw"),
        &json!({
            "reason": format!("{}\0{SENTINEL}", "a".repeat(1024))
        }),
        "reason",
        true,
    )
    .await;
    expect_nul(
        &mut failures,
        &ctx,
        &app,
        &speaker,
        "POST",
        "/v1/signals/corroborator",
        &json!({
            "source": format!("{}\0{SENTINEL}", "a".repeat(1024)),
            "vector": "udp_flood",
            "confidence": 0.5
        }),
        "source",
        false,
    )
    .await;
    let row: (String, Option<String>) = sqlx::query_as(
        "SELECT status::text, snapshot_json::jsonb->>'withdrawal_reason'
         FROM scrubber_diversions WHERE id = $1",
    )
    .bind(Uuid::parse_str(diversion_id).unwrap())
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(row, ("simulated".into(), None));
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[tokio::test]
async fn mtls_password_login_is_refused_without_a_session_and_credentials_still_works() {
    let ctx = common::TestContext::new().await;
    let password = "seed-mtls-password";
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .unwrap()
        .to_string();
    ctx.repo
        .create_operator(
            "local-admin",
            &hash,
            OperatorRole::Admin,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();

    let mut settings = ctx.state.settings.clone();
    settings.http.auth.mode = AuthMode::Mtls;
    settings.http.tls = Some(TlsConfig {
        cert_path: "cert.pem".into(),
        key_path: "key.pem".into(),
        ca_path: Some("ca.pem".into()),
    });
    let state = AppState::new(
        settings.clone(),
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let auth_layer = prefixd::auth::create_auth_layer(
        ctx.pool.clone(),
        ctx.repo.clone(),
        settings.http.auth.clone(),
        false,
    )
    .await;
    let mtls = prefixd::api::create_router(state, auth_layer);
    let login = json!({ "username": "local-admin", "password": password });
    let (status, headers, answer, text) = send(&mtls, "POST", "/v1/auth/login", Some(&login)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    assert_eq!(answer["code"], "login_disabled_mtls", "{text}");
    assert!(
        headers.get("set-cookie").is_none(),
        "mTLS login issued a cookie"
    );
    let last_login: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT last_login_at FROM operators WHERE username = 'local-admin'")
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert!(last_login.is_none(), "mTLS login stamped last_login_at");
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tower_sessions.session")
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0, "mTLS login created a session");

    let mut credentials = settings;
    credentials.http.auth.mode = AuthMode::Credentials;
    credentials.http.tls = None;
    let state = AppState::new(
        credentials.clone(),
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let auth_layer = prefixd::auth::create_auth_layer(
        ctx.pool.clone(),
        ctx.repo.clone(),
        credentials.http.auth.clone(),
        false,
    )
    .await;
    let credentials = prefixd::api::create_router(state, auth_layer);
    let (status, headers, answer, text) =
        send(&credentials, "POST", "/v1/auth/login", Some(&login)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(answer["username"], "local-admin", "{text}");
    let cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let response = credentials
        .clone()
        .oneshot(
            Request::get("/v1/auth/me")
                .header("cookie", cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn refused_nul_playbook_save_and_reload_keep_previous_playbooks_active() {
    let ctx = common::TestContext::new().await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        include_str!("../configs/prefixd.yaml"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("inventory.yaml"),
        include_str!("../configs/inventory.yaml"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        include_str!("../configs/playbooks.yaml"),
    )
    .unwrap();
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, state) = build_app_in(
        &ctx,
        state_settings(&ctx, OperationMode::Enforced),
        speaker.clone(),
        dir.path().to_path_buf(),
    )
    .await;
    let marker = "seed-nul-playbook-save";
    let (status, _, current, text) = send(&app, "GET", "/v1/config/playbooks", None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let revision = current["revision"].as_str().unwrap().to_owned();
    let mut bad_playbooks = current["playbooks"].clone();
    bad_playbooks[0]["name"] = json!(format!("bad\0{marker}"));
    let bad_body = json!({"playbooks": bad_playbooks.clone(), "revision": revision});
    let (status, _, answer, text) =
        send(&app, "PUT", "/v1/config/playbooks", Some(&bad_body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert_eq!(answer["code"], "validation_failed", "{text}");
    let errors = answer["details"]["errors"].as_array().unwrap();
    assert!(
        errors.iter().any(|error| {
            error.as_str() == Some("playbook[0]: name must not contain a NUL character")
        }),
        "{text}"
    );
    assert!(!text.contains(marker), "{text}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("playbooks.yaml")).unwrap(),
        include_str!("../configs/playbooks.yaml")
    );
    let (_, _, after, _) = send(&app, "GET", "/v1/config/playbooks", None).await;
    assert_eq!(after["playbooks"][0]["name"], "udp_flood");

    let event = |id: &str, n: &str| {
        json!({
            "event_id": id, "timestamp": "2026-12-22T00:00:00Z", "source": "sample",
            "victim_ip": format!("203.0.113.{n}"), "vector": "udp_flood", "confidence": 0.9
        })
    };
    let mut preview_event = event("nul-playbook-preview", "10");
    let fields = preview_event.as_object_mut().unwrap();
    fields.remove("event_id");
    fields.remove("timestamp");
    let preview = json!({
        "event": preview_event,
        "policy": {"kind": "draft", "playbooks": bad_playbooks.clone()}
    });
    let (status, _, answer, text) = send(&app, "POST", "/v1/events/preview", Some(&preview)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert_eq!(answer["code"], "validation_failed", "{text}");
    assert!(
        answer["details"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|error| error.as_str()
                == Some("playbook[0]: name must not contain a NUL character")),
        "{text}"
    );
    assert!(!text.contains(marker), "{text}");

    let (status, _, first, text) = send(
        &app,
        "POST",
        "/v1/events",
        Some(&event("nul-playbook-ban-1", "10")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{text}");
    assert!(first["mitigation_id"].is_string(), "{text}");
    assert_eq!(speaker.announced_count().await, 1);

    std::fs::write(
        dir.path().join("playbooks.yaml"),
        json!({"playbooks": bad_playbooks}).to_string(),
    )
    .unwrap();
    let error = state.reload_config().await.unwrap_err().to_string();
    assert!(
        error.contains("playbook[0]: name must not contain a NUL character"),
        "{error}"
    );
    assert!(!error.contains(marker), "{error}");
    let (_, _, reloaded, _) = send(&app, "GET", "/v1/config/playbooks", None).await;
    assert_eq!(reloaded["playbooks"][0]["name"], "udp_flood");

    let (status, _, second, text) = send(
        &app,
        "POST",
        "/v1/events",
        Some(&event("nul-playbook-ban-2", "11")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{text}");
    assert!(second["mitigation_id"].is_string(), "{text}");
    assert_eq!(speaker.announced_count().await, 2);
}

#[tokio::test]
async fn list_filters_refuse_nul_and_keep_ordinary_matches() {
    let ctx = common::TestContext::new().await;
    let speaker = Arc::new(MockAnnouncer::new());
    let app = build_app(&ctx, state_settings(&ctx, OperationMode::DryRun), speaker).await;
    let live = seed_live_mitigation(&ctx).await;
    let any = seed_any_mitigation(&ctx).await;
    let marker = "seed-nul-list-filter";
    let bad_customer_value = format!("cust\0{marker}");
    let bad_victim_value = format!("any\0{marker}");
    let bad_customer = urlencoding::encode(&bad_customer_value);
    let bad_victim = urlencoding::encode(&bad_victim_value);
    let mut failures = Vec::new();
    for (path, field) in [
        (
            format!("/v1/mitigations?customer_id={bad_customer}"),
            "customer_id",
        ),
        (
            format!("/v1/mitigations?victim_ip={bad_victim}"),
            "victim_ip",
        ),
        (
            "/v1/signal-groups?vector=udp_flood%00".to_string(),
            "vector",
        ),
        (
            "/v1/signals/corroborator/cache?source=sample%00".to_string(),
            "source",
        ),
    ] {
        let (status, _, answer, text) = send(&app, "GET", &path, None).await;
        if status != StatusCode::BAD_REQUEST
            || answer["code"] != "validation_failed"
            || answer["error"] != format!("invalid request: {field} {NUL_FIELD}")
            || text.contains(marker)
        {
            failures.push(format!("{path}: {status} {text}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );

    let (status, _, rows, text) = send(
        &app,
        "GET",
        "/v1/mitigations?customer_id=cust_integration",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        rows["mitigations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["mitigation_id"] == live.to_string())
    );
    let (status, _, rows, text) =
        send(&app, "GET", "/v1/mitigations?victim_ip=203.0.113.10", None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        rows["mitigations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["mitigation_id"] == live.to_string())
    );
    let (status, _, rows, text) = send(&app, "GET", "/v1/mitigations?victim_ip=any", None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        rows["mitigations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["mitigation_id"] == any.to_string())
    );
    let (status, _, _, text) = send(&app, "GET", "/v1/signal-groups?vector=udp_flood", None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, _, _, text) = send(
        &app,
        "GET",
        "/v1/signals/corroborator/cache?source=sample",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
}

#[tokio::test]
async fn unknown_action_logs_fixed_classification_without_submitted_text() {
    let ctx = common::TestContext::new().await;
    let mut settings = state_settings(&ctx, OperationMode::DryRun);
    settings.correlation = serde_json::from_value(json!({
        "enabled": true,
        "sources": {"witness": {"mode": "corroborating", "match_dimensions": ["pop"]}}
    }))
    .unwrap();
    let speaker = Arc::new(MockAnnouncer::new());
    let app = build_app(&ctx, settings, speaker).await;
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let marker = "seed-unknown-action";
    let event = |source: &str, id: &str| {
        json!({
            "event_id": id, "timestamp": "2026-12-22T00:00:00Z", "source": source,
            "victim_ip": "203.0.113.10", "vector": "udp_flood",
            "action": format!("review\0{marker}")
        })
    };
    let mut failures = Vec::new();
    let (status, _, answer, text) = send(
        &app,
        "POST",
        "/v1/events",
        Some(&event("sample", "unknown-action-1")),
    )
    .await;
    if status != StatusCode::BAD_REQUEST
        || answer["code"] != "validation_failed"
        || text.contains(marker)
    {
        failures.push(format!("unknown action response: {status} {text}"));
    }
    let captured = logs.text();
    if !captured.contains("unknown action type") {
        failures.push(format!("unknown action warning missing: {captured}"));
    }
    if !captured.contains("action=unknown") {
        failures.push(format!("unknown action classification missing: {captured}"));
    }
    if captured.contains(marker) {
        failures.push(format!("unknown action log leaked marker: {captured}"));
    }

    logs.clear();
    let (status, _, answer, text) = send(
        &app,
        "POST",
        "/v1/events",
        Some(&event("witness", "unknown-action-2")),
    )
    .await;
    if status != StatusCode::BAD_REQUEST
        || answer["code"] != "validation_failed"
        || text.contains(marker)
    {
        failures.push(format!("corroborating refusal response: {status} {text}"));
    }
    let captured = logs.text();
    if !captured.contains("rejected /v1/events from corroborating-only source") {
        failures.push(format!("corroborating refusal warning missing: {captured}"));
    }
    if !captured.contains("action=unknown") {
        failures.push(format!(
            "corroborating refusal classification missing: {captured}"
        ));
    }
    if captured.contains(marker) {
        failures.push(format!(
            "corroborating refusal log leaked marker: {captured}"
        ));
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
