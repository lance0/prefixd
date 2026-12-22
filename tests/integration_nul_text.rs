#![cfg(feature = "test-utils")]

mod common;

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

async fn build_app(
    ctx: &common::TestContext,
    settings: Settings,
    speaker: Arc<MockAnnouncer>,
) -> Router {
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
        ".".into(),
    )
    .unwrap()
    .with_speaker_binding(binding)
    .unwrap();
    prefixd::api::create_test_router(state)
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

async fn counts(ctx: &common::TestContext) -> (i64, i64, i64, i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM mitigations),
            (SELECT COUNT(*) FROM events),
            (SELECT COUNT(*) FROM audit_log),
            (SELECT COUNT(*) FROM safelist),
            (SELECT COUNT(*) FROM scrubber_diversions),
            (SELECT COUNT(*) FROM withdrawal_requests),
            (SELECT COUNT(*) FROM automation_controls)",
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
    let before = counts(ctx).await;
    let rules_before = speaker.list_active().await.unwrap().len();
    let (status, _, value, text) = send(app, method, path, Some(body)).await;
    let after = counts(ctx).await;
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
        wrong.push(format!("stored rows {before:?} -> {after:?}"));
    }
    if speaker.list_active().await.unwrap().len() != rules_before {
        wrong.push("sent a speaker change".into());
    }
    if !wrong.is_empty() {
        failures.push(format!("{method} {path}: {}: {text}", wrong.join(", ")));
    }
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
