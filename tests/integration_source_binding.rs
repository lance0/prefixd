//! Source binding at every ingest route (ADR 034 §4): an ingest credential acts
//! only as the source it is bound to, Operators get no detector privilege, a
//! detector unban withdraws only what its source created for the victim on its
//! POP, and the configuration refusals hold at startup, reload and the editor.
//! These use the mock repository.

mod common;

use argon2::{Argon2, PasswordHasher};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use prefixd::AppState;
use prefixd::bgp::MockAnnouncer;
use prefixd::config::{AuthMode, Customer, Inventory, PlaybookAction, Playbooks, Settings};
use prefixd::correlation::{
    CorrelationConfig, MatchDimension, SourceConfig, SourceMode, WebhookAdapter, WebhookAuth,
    WebhookFieldMap,
};
use prefixd::db::{ListParams, MockRepository, RepositoryTrait};
use prefixd::domain::{AttackVector, MitigationStatus, OperatorRole, TokenScope};
use serde_json::{Value, json};
use std::process::Command;
use std::sync::Arc;
use tower::ServiceExt;
use tower_sessions::MemoryStore;

const PASSWORD: &str = "source-binding-test-password";

struct Fixture {
    app: Router,
    repo: Arc<MockRepository>,
    state: Arc<AppState>,
}

fn source(weight: f32) -> SourceConfig {
    SourceConfig {
        weight,
        r#type: "detector".into(),
        ..Default::default()
    }
}

fn webhook_adapter(name: &str, auth: WebhookAuth) -> WebhookAdapter {
    WebhookAdapter {
        name: name.into(),
        description: "test".into(),
        enabled: true,
        auth,
        root_path: None,
        fields: WebhookFieldMap {
            victim_ip: "$.ip".into(),
            vector: Some("$.vector".into()),
            timestamp: None,
            bps: None,
            pps: None,
            confidence: Some("$.score".into()),
            source_id: Some("$.id".into()),
            top_dst_ports: None,
            top_src_ports: None,
            action: Some("$.action".into()),
        },
        vector_map: Default::default(),
        default_vector: None,
        confidence_scale: None,
        source_id_prefix: None,
        transforms: Default::default(),
    }
}

fn settings(mode: AuthMode, pop: &str, min_sources: u32) -> Settings {
    let mut settings = common::test_settings();
    settings.pop = pop.into();
    settings.http.auth.mode = mode;
    if mode == AuthMode::Mtls {
        // Router-level requests stand for requests after native TLS verified
        // the client certificate; the paths are never opened here.
        settings.http.tls = Some(prefixd::config::TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
            ca_path: Some("ca.pem".into()),
        });
    }
    settings.correlation = CorrelationConfig {
        enabled: true,
        window_seconds: 300,
        min_sources,
        confidence_threshold: 0.1,
        sources: [
            ("fastnetmon".to_string(), source(1.0)),
            ("alertmanager".to_string(), source(1.0)),
            ("radware".to_string(), source(1.0)),
            ("heavy".to_string(), source(3.0)),
            (
                "router-cpu".to_string(),
                SourceConfig {
                    mode: SourceMode::Corroborating,
                    match_dimensions: vec![MatchDimension::Pop],
                    ..source(1.0)
                },
            ),
        ]
        .into(),
        default_weight: 1.0,
        ..Default::default()
    };
    settings
}

// Native adapters report no destination ports; these lifecycle fixtures police TCP floods.
fn detector_fixture_playbooks() -> Playbooks {
    let mut playbooks = common::test_playbooks();
    let syn = playbooks
        .playbooks
        .iter_mut()
        .find(|playbook| playbook.match_criteria.vector == AttackVector::SynFlood)
        .unwrap();
    syn.steps[0].action = Some(PlaybookAction::Police);
    syn.steps[0].rate_bps = Some(10_000_000);
    playbooks
}

async fn fixture_with(settings: Settings, repo: Arc<MockRepository>) -> Fixture {
    let inventory = Inventory::new(vec![Customer {
        customer_id: "bound".into(),
        name: "Source binding".into(),
        prefixes: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
        services: vec![],
    }]);
    let state = AppState::new(
        settings,
        inventory,
        detector_fixture_playbooks(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    state.correlation_config.write().await.webhook_adapters =
        vec![webhook_adapter("radware", WebhookAuth::Bearer)];
    let app =
        prefixd::api::create_test_router_with_session_store(state.clone(), MemoryStore::default());
    Fixture { app, repo, state }
}

async fn fixture(mode: AuthMode) -> Fixture {
    fixture_with(
        settings(mode, "test-pop", 1),
        Arc::new(MockRepository::new()),
    )
    .await
}

async fn send(
    app: &Router,
    path: &str,
    auth: Option<(&str, &str)>,
    body: &Value,
) -> (StatusCode, Value) {
    let mut request = Request::post(path).header("content-type", "application/json");
    if let Some((name, value)) = auth {
        request = request.header(name, value);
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

async fn login(app: &Router, repo: &MockRepository, username: &str, role: OperatorRole) -> String {
    let hash = Argon2::default()
        .hash_password_with_salt(PASSWORD.as_bytes(), b"source-binding-tests")
        .unwrap()
        .to_string();
    repo.create_operator(
        username,
        &hash,
        role,
        None,
        &prefixd::domain::AccessWriter::LocalCli,
    )
    .await
    .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"username": username, "password": PASSWORD}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn event(source: &str, victim: &str, id: &str) -> Value {
    json!({
        "event_id": id, "timestamp": jiff::Timestamp::now(), "source": source,
        "victim_ip": victim, "vector": "udp_flood", "confidence": 0.9,
    })
}

fn unban(source: &str, victim: &str, id: &str) -> Value {
    let mut unban = event(source, victim, id);
    unban["action"] = "unban".into();
    unban
}

fn fastnetmon(victim: &str, uuid: &str, scope: &str) -> Value {
    json!({
        "action": "ban", "ip": victim, "alert_scope": scope,
        "attack_details": {
            "attack_uuid": uuid, "incoming_udp_pps": 5000, "total_incoming_pps": 5000,
            "total_incoming_traffic_bits": 50000000,
        }
    })
}

fn alertmanager(victim: &str, fingerprint: &str) -> Value {
    json!({
        "version": "4", "status": "firing", "groupLabels": {}, "commonLabels": {},
        "commonAnnotations": {}, "externalURL": "http://alertmanager.example.com",
        "alerts": [{
            "status": "firing", "fingerprint": fingerprint,
            "labels": {"victim_ip": victim, "vector": "udp_flood", "severity": "critical"},
            "annotations": {}, "startsAt": "2026-11-16T00:00:00Z",
            "endsAt": "0001-01-01T00:00:00Z",
        }]
    })
}

#[tokio::test]
async fn alertmanager_episodes_refire_and_keep_replay_targets() {
    let f = fixture(AuthMode::Credentials).await;
    let am = bearer(
        &f.repo
            .mint_token_for_test("am", TokenScope::Ingest, Some("alertmanager")),
    );
    let mut firing = alertmanager("203.0.113.80", "episode");
    let mut previous_resolve = None;
    let mut ids = Vec::new();
    for starts_at in [
        "2026-11-16T00:00:00.000000001Z",
        "2026-11-16T00:00:00.000000002Z",
    ] {
        firing["alerts"][0]["startsAt"] = starts_at.into();
        let (status, body) = send(
            &f.app,
            "/v1/signals/alertmanager",
            Some(("authorization", &am)),
            &firing,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["results"][0]["status"], "accepted", "{body}");
        let id: uuid::Uuid = body["results"][0]["mitigation_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        ids.push(id);

        let (_, duplicate) = send(
            &f.app,
            "/v1/signals/alertmanager",
            Some(("authorization", &am)),
            &firing,
        )
        .await;
        assert_eq!(
            duplicate["results"][0]["status"], "duplicate",
            "{duplicate}"
        );
        if let Some(resolve) = previous_resolve.as_ref() {
            let (_, replay) = send(
                &f.app,
                "/v1/signals/alertmanager",
                Some(("authorization", &am)),
                resolve,
            )
            .await;
            assert_eq!(
                replay["results"][0]["mitigation_id"],
                ids[0].to_string(),
                "{replay}"
            );
            assert_eq!(
                f.repo.get_mitigation(id).await.unwrap().unwrap().status,
                MitigationStatus::Active
            );
        }

        let mut resolved = firing.clone();
        resolved["alerts"][0]["status"] = "resolved".into();
        let (_, body) = send(
            &f.app,
            "/v1/signals/alertmanager",
            Some(("authorization", &am)),
            &resolved,
        )
        .await;
        assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
        assert_eq!(
            body["results"][0]["mitigation_id"],
            id.to_string(),
            "{body}"
        );
        assert_eq!(
            f.repo.get_mitigation(id).await.unwrap().unwrap().status,
            MitigationStatus::Withdrawn
        );
        previous_resolve = Some(resolved);
    }
    assert_ne!(ids[0], ids[1]);
    assert_eq!(written(&f.repo).await.1, 2);
}

#[tokio::test]
async fn alertmanager_old_resolve_cannot_withdraw_an_extended_episode() {
    let f = fixture(AuthMode::Credentials).await;
    let am = bearer(
        &f.repo
            .mint_token_for_test("am", TokenScope::Ingest, Some("alertmanager")),
    );
    let first = alertmanager("203.0.113.81", "overlap");
    let (_, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &first,
    )
    .await;
    let id: uuid::Uuid = body["results"][0]["mitigation_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut next = first.clone();
    next["alerts"][0]["startsAt"] = "2026-11-16T00:01:00Z".into();
    let (_, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &next,
    )
    .await;
    assert_eq!(body["results"][0]["status"], "extended", "{body}");
    assert_eq!(body["results"][0]["mitigation_id"], id.to_string());
    let mut old_resolve = first;
    old_resolve["alerts"][0]["status"] = "resolved".into();
    for _ in 0..2 {
        let (_, body) = send(
            &f.app,
            "/v1/signals/alertmanager",
            Some(("authorization", &am)),
            &old_resolve,
        )
        .await;
        assert_eq!(
            body["results"][0]["status"], "no_active_mitigation",
            "{body}"
        );
        assert_eq!(
            f.repo.get_mitigation(id).await.unwrap().unwrap().status,
            MitigationStatus::Active
        );
    }
    next["alerts"][0]["status"] = "resolved".into();
    let (_, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &next,
    )
    .await;
    assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
    assert_eq!(
        f.repo.get_mitigation(id).await.unwrap().unwrap().status,
        MitigationStatus::Withdrawn
    );
}

#[tokio::test]
async fn alertmanager_requires_stable_firing_identity_before_mutation() {
    let f = fixture(AuthMode::Credentials).await;
    let am = bearer(
        &f.repo
            .mint_token_for_test("am", TokenScope::Ingest, Some("alertmanager")),
    );
    for status in ["firing", "resolved"] {
        for (field, value) in [
            ("fingerprint", None),
            ("fingerprint", Some("")),
            ("fingerprint", Some(" \t")),
            ("startsAt", None),
            ("startsAt", Some("")),
            ("startsAt", Some("not-a-timestamp")),
        ] {
            let mut payload = alertmanager("203.0.113.82", "invalid");
            payload["alerts"][0]["status"] = status.into();
            match value {
                Some(value) => payload["alerts"][0][field] = value.into(),
                None => {
                    payload["alerts"][0].as_object_mut().unwrap().remove(field);
                }
            }
            let (_, body) = send(
                &f.app,
                "/v1/signals/alertmanager",
                Some(("authorization", &am)),
                &payload,
            )
            .await;
            assert_eq!(body["failed"], 1, "{field}: {value:?}: {body}");
            assert_eq!(body["results"][0]["status"], "error", "{body}");
            assert_eq!(written(&f.repo).await, (0, 0, 0));
        }
    }
    let mut payload = alertmanager("203.0.113.82", "offset");
    let (_, first) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &payload,
    )
    .await;
    assert_eq!(first["results"][0]["status"], "accepted", "{first}");
    payload["alerts"][0]["startsAt"] = "2026-11-15T19:00:00.000000000-05:00".into();
    let (_, same) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &payload,
    )
    .await;
    assert_eq!(same["results"][0]["status"], "duplicate", "{same}");
    assert_eq!(written(&f.repo).await.1, 1);
}

#[tokio::test]
async fn alertmanager_resolve_preserves_another_sources_extension() {
    let f = fixture(AuthMode::Credentials).await;
    let am = bearer(
        &f.repo
            .mint_token_for_test("am", TokenScope::Ingest, Some("alertmanager")),
    );
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let mut payload = alertmanager("203.0.113.83", "shared-rule");
    let (_, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &payload,
    )
    .await;
    let id: uuid::Uuid = body["results"][0]["mitigation_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (_, body) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &fnm)),
        &event("fastnetmon", "203.0.113.83", "new-signal"),
    )
    .await;
    assert_eq!(body["status"], "extended", "{body}");
    assert_eq!(body["mitigation_id"], id.to_string());
    payload["alerts"][0]["status"] = "resolved".into();
    let (_, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &payload,
    )
    .await;
    assert_eq!(
        body["results"][0]["status"], "no_active_mitigation",
        "{body}"
    );
    assert_eq!(
        f.repo.get_mitigation(id).await.unwrap().unwrap().status,
        MitigationStatus::Active
    );
}

#[tokio::test]
async fn alertmanager_failed_resolve_cannot_later_delete_a_new_extension() {
    for extender in ["alertmanager", "fastnetmon"] {
        let f = fixture(AuthMode::Credentials).await;
        let am = bearer(&f.repo.mint_token_for_test(
            "am",
            TokenScope::Ingest,
            Some("alertmanager"),
        ));
        let mut first = alertmanager("203.0.113.84", "failed-resolve");
        let (_, body) = send(
            &f.app,
            "/v1/signals/alertmanager",
            Some(("authorization", &am)),
            &first,
        )
        .await;
        let id = body["results"][0]["mitigation_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        *f.repo.fail_withdrawal_begin.lock().unwrap() = Some(id);
        first["alerts"][0]["status"] = "resolved".into();
        let (status, body) = send(
            &f.app,
            "/v1/signals/alertmanager",
            Some(("authorization", &am)),
            &first,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert_eq!(written(&f.repo).await.0, 1, "the failed unban rolled back");
        *f.repo.fail_withdrawal_begin.lock().unwrap() = None;
        if extender == "alertmanager" {
            let mut next = first.clone();
            next["alerts"][0]["status"] = "firing".into();
            next["alerts"][0]["startsAt"] = "2026-11-16T00:01:00Z".into();
            let (_, body) = send(
                &f.app,
                "/v1/signals/alertmanager",
                Some(("authorization", &am)),
                &next,
            )
            .await;
            assert_eq!(body["results"][0]["status"], "extended", "{body}");
        } else {
            let fnm = bearer(&f.repo.mint_token_for_test(
                "fnm",
                TokenScope::Ingest,
                Some("fastnetmon"),
            ));
            let (_, body) = send(
                &f.app,
                "/v1/events",
                Some(("authorization", &fnm)),
                &event("fastnetmon", "203.0.113.84", "later"),
            )
            .await;
            assert_eq!(body["status"], "extended", "{body}");
        }
        let (_, body) = send(
            &f.app,
            "/v1/signals/alertmanager",
            Some(("authorization", &am)),
            &first,
        )
        .await;
        assert_eq!(
            body["results"][0]["status"], "no_active_mitigation",
            "{extender}: {body}"
        );
        assert!(
            f.repo
                .get_mitigation(id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
    }
}

#[cfg(feature = "test-utils")]
#[tokio::test]
async fn a_legacy_unban_without_intent_never_builds_a_new_snapshot() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.85";
    let ids = ban_vectors(&f, auth, victim, &[("original", "udp_flood")]).await;
    let input = unban("fastnetmon", victim, "legacy-unban");
    let legacy =
        prefixd::domain::AttackEvent::from_input(serde_json::from_value(input.clone()).unwrap());
    f.repo
        .insert_legacy_unban_for_test(&legacy, "test-pop", &ids)
        .await
        .unwrap();
    let (_, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &event("fastnetmon", victim, "newer"),
    )
    .await;
    assert_eq!(body["status"], "extended", "{body}");
    let (status, body) = send(&f.app, "/v1/events", auth, &input).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert!(
        f.repo
            .get_mitigation(ids[0])
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
}

/// What an ingest request left behind: events, mitigations and audit rows.
async fn written(repo: &MockRepository) -> (usize, usize, usize) {
    let all = ListParams {
        limit: 1000,
        ..Default::default()
    };
    (
        repo.list_events(&all).await.unwrap().len(),
        repo.list_mitigations(
            None,
            None,
            None,
            None,
            &prefixd::db::MitigationListParams {
                limit: 1000,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .len(),
        repo.list_audit(&all).await.unwrap().len(),
    )
}

/// Every ingest route with the source it claims for a request, the body, and
/// the source a token needs there.
fn routes(victim: &str) -> Vec<(&'static str, Value, &'static str)> {
    vec![
        (
            "/v1/events",
            event("fastnetmon", victim, "e1"),
            "fastnetmon",
        ),
        (
            "/v1/events/batch",
            json!({"events": [event("fastnetmon", victim, "b1")]}),
            "fastnetmon",
        ),
        (
            "/v1/signals/fastnetmon",
            fastnetmon(victim, "u1", "host"),
            "fastnetmon",
        ),
        (
            "/v1/signals/fastnetmon",
            json!({
                "action": "ban", "alert_scope": "hostgroup",
                "hostgroup_name": "customers_total", "hostgroup_networks": ["203.0.113.0/24"],
                "attack_details": {
                    "attack_uuid": "u2", "incoming_udp_pps": 5000, "incoming_tcp_pps": 0,
                    "incoming_syn_tcp_pps": 0, "incoming_icmp_pps": 0,
                }
            }),
            "fastnetmon-hostgroup",
        ),
        (
            "/v1/signals/alertmanager",
            alertmanager(victim, "f1"),
            "alertmanager",
        ),
        (
            "/v1/signals/webhook/radware",
            json!({"id": "w1", "ip": victim, "vector": "udp_flood", "score": 0.9}),
            "radware",
        ),
        (
            "/v1/signals/corroborator",
            json!({"source": "router-cpu", "pop": "test-pop", "confidence": 0.9}),
            "router-cpu",
        ),
    ]
}

/// Each route refuses an ingest token bound to another source, an Operator
/// session and an operator token with 403, and writes nothing. A token bound to
/// the route's source passes the same request. Negative control: on code that
/// trusted the claimed source, the mismatched requests succeed.
#[tokio::test]
async fn every_ingest_route_refuses_a_credential_not_bound_to_its_source() {
    for (path, body, needed) in routes("203.0.113.10") {
        // The hostgroup route's bound token reaches prefix admission.
        let mut settings = settings(AuthMode::Credentials, "test-pop", 1);
        settings.guardrails.allow_detector_prefix = true;
        settings.guardrails.detector_prefix_sources = vec!["fastnetmon-hostgroup".into()];
        settings.guardrails.dst_prefix_minlen = 24;
        let f = fixture_with(settings, Arc::new(MockRepository::new())).await;
        let other = f
            .repo
            .mint_token_for_test("other", TokenScope::Ingest, Some("heavy"));
        let operator_token = f
            .repo
            .mint_token_for_test("automation", TokenScope::Operator, None);
        let session = login(&f.app, &f.repo, "ops", OperatorRole::Operator).await;
        let viewer = login(&f.app, &f.repo, "watcher", OperatorRole::Viewer).await;
        let before = written(&f.repo).await;
        for (label, auth) in [
            ("wrong-source token", ("authorization", bearer(&other))),
            ("operator token", ("authorization", bearer(&operator_token))),
            ("operator session", ("cookie", session.clone())),
            ("viewer session", ("cookie", viewer.clone())),
        ] {
            let (status, response) = send(&f.app, path, Some((auth.0, &auth.1)), &body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path} {label}: {response}");
            let error = response["error"].as_str().unwrap();
            assert!(!error.contains("udp_flood"), "{error}");
            assert_eq!(written(&f.repo).await, before, "{path} {label} wrote state");
        }
        let (status, response) = send(&f.app, path, None, &body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {response}");

        // The wrong-source refusal names both sources and nothing else.
        let (_, response) = send(
            &f.app,
            path,
            Some(("authorization", &bearer(&other))),
            &body,
        )
        .await;
        let error = response["error"].as_str().unwrap();
        if path != "/v1/events/batch" {
            assert!(
                error.contains(&format!("{needed:?}")) && error.contains("bound to \"heavy\""),
                "{path}: {error}"
            );
        }

        let bound = f
            .repo
            .mint_token_for_test("bound", TokenScope::Ingest, Some(needed));
        let (status, response) = send(
            &f.app,
            path,
            Some(("authorization", &bearer(&bound))),
            &body,
        )
        .await;
        assert!(
            status.is_success(),
            "{path} bound token: {status} {response}"
        );
    }
}

/// The ingest routes grant an Admin any source, in every mode that has one:
/// an Admin session or admin token in `credentials`, the anonymous Admin in
/// `none`, every client certificate in `mtls`. The audit names the Admin.
#[tokio::test]
async fn admins_in_every_auth_mode_may_claim_any_source() {
    for mode in [AuthMode::None, AuthMode::Mtls, AuthMode::Credentials] {
        let f = fixture(mode).await;
        let credentials: Vec<(String, (&str, String))> = match mode {
            AuthMode::Credentials => vec![
                (
                    "admin".into(),
                    (
                        "cookie",
                        login(&f.app, &f.repo, "admin", OperatorRole::Admin).await,
                    ),
                ),
                (
                    "token:root".into(),
                    (
                        "authorization",
                        bearer(&f.repo.mint_token_for_test("root", TokenScope::Admin, None)),
                    ),
                ),
            ],
            AuthMode::None => vec![("anonymous".into(), ("x-none", String::new()))],
            AuthMode::Mtls => vec![("mtls-client".into(), ("x-none", String::new()))],
        };
        for (index, (actor, (name, value))) in credentials.into_iter().enumerate() {
            let victim = format!("203.0.113.{}", 20 + index);
            let (status, body) = send(
                &f.app,
                "/v1/events",
                Some((name, &value)),
                &event("fastnetmon", &victim, &format!("admin-{index}")),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{mode:?} {actor}: {body}");
            let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
            let audit = f
                .repo
                .list_audit(&ListParams {
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap();
            let create = audit
                .iter()
                .find(|entry| entry.target_id.as_deref() == Some(id.to_string().as_str()))
                .unwrap();
            let create = serde_json::to_value(create).unwrap();
            assert_eq!(create["actor_type"], "operator", "{mode:?}");
            assert_eq!(create["actor_id"], actor.as_str(), "{mode:?}");
            assert_eq!(create["details"]["source"], "fastnetmon", "{mode:?}");
        }
    }
}

/// A batch is authorized as a whole: one mismatched item refuses the request
/// and nothing is stored, while an unparsable item keeps its own rejection.
#[tokio::test]
async fn a_batch_with_one_mismatched_item_is_refused_whole() {
    let f = fixture(AuthMode::Credentials).await;
    let token = f
        .repo
        .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon"));
    let auth = bearer(&token);
    let (status, body) = send(
        &f.app,
        "/v1/events/batch",
        Some(("authorization", &auth)),
        &json!({"events": [
            event("fastnetmon", "203.0.113.10", "ok-1"),
            event("radware", "203.0.113.11", "spoof-1"),
        ]}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["error"].as_str().unwrap().contains("\"radware\""));
    assert_eq!(written(&f.repo).await, (0, 0, 0));

    let (status, body) = send(
        &f.app,
        "/v1/events/batch",
        Some(("authorization", &auth)),
        &json!({"events": [
            event("fastnetmon", "203.0.113.10", "ok-1"),
            {"source": "radware", "not": "an event"},
        ]}),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    assert_eq!(body["accepted"], 1, "{body}");
    assert_eq!(body["results"][1]["status"], "rejected", "{body}");
}

/// `min_sources` counts bound sources, and a weight is the bound source's: two
/// tokens bound to one source are one source, and a token cannot borrow a
/// heavier source's weight by naming it.
#[tokio::test]
async fn correlation_counts_and_weighs_bound_sources() {
    let f = fixture_with(
        settings(AuthMode::Credentials, "test-pop", 2),
        Arc::new(MockRepository::new()),
    )
    .await;
    let first = f
        .repo
        .mint_token_for_test("fnm-a", TokenScope::Ingest, Some("fastnetmon"));
    let second = f
        .repo
        .mint_token_for_test("fnm-b", TokenScope::Ingest, Some("fastnetmon"));
    let other = f
        .repo
        .mint_token_for_test("am", TokenScope::Ingest, Some("alertmanager"));
    let victim = "203.0.113.30";
    for (token, id) in [(&first, "a"), (&second, "b")] {
        let (status, body) = send(
            &f.app,
            "/v1/events",
            Some(("authorization", &bearer(token))),
            &event("fastnetmon", victim, id),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert!(
            body["mitigation_id"].is_null(),
            "one source is not two: {body}"
        );
    }
    // A token cannot add a second source by naming one.
    let (status, _) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &bearer(&first))),
        &event("alertmanager", victim, "c"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &bearer(&other))),
        &alertmanager(victim, "fp-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["results"][0]["mitigation_id"].is_string(), "{body}");

    let groups = f
        .repo
        .list_signal_groups(
            &prefixd::correlation::SignalGroupFilter::default(),
            &ListParams {
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let group = groups.iter().find(|g| g.victim_ip == victim).unwrap();
    assert_eq!(group.source_count, 2);
    let links = f
        .repo
        .list_signal_group_events(group.group_id)
        .await
        .unwrap();
    assert!(
        links
            .iter()
            .all(|link| (link.source_weight - 1.0).abs() < f32::EPSILON),
        "every weight is the bound source's 1.0, never heavy's 3.0: {links:?}"
    );
}

/// A detector unban withdraws only the live mitigations its source created
/// for the victim on this POP. Another source's mitigation for the same
/// victim and a manual one are untouched. The victim is compared in
/// canonical form, a re-ban's extension is withdrawn, and with nothing left
/// the answer is a definitive `no_active_mitigation`. The withdrawal is
/// audited as the token.
#[tokio::test]
async fn detector_unban_withdraws_only_its_own_sources_mitigations() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(&f.repo.mint_token_for_test(
        "fnm-pop1",
        TokenScope::Ingest,
        Some("fastnetmon"),
    ));
    let am = bearer(&f.repo.mint_token_for_test(
        "am-pop1",
        TokenScope::Ingest,
        Some("alertmanager"),
    ));
    let admin = login(&f.app, &f.repo, "admin", OperatorRole::Admin).await;
    let victim = "2001:db8:113::10";

    let (_, ours) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &fnm)),
        &event("fastnetmon", victim, "ban-1"),
    )
    .await;
    let ours: uuid::Uuid = ours["mitigation_id"].as_str().unwrap().parse().unwrap();
    // A re-ban with a new event ID extends the same mitigation.
    let (_, again) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &fnm)),
        &event("fastnetmon", "2001:0db8:0113::0010", "ban-2"),
    )
    .await;
    assert_eq!(again["status"], "extended", "{again}");
    // Another source's mitigation for the same victim, on another port so it
    // is its own rule, and a manual one.
    let mut theirs = alertmanager(victim, "fp-1");
    theirs["alerts"][0]["labels"]["vector"] = "syn_flood".into();
    let (_, theirs) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &theirs,
    )
    .await;
    let theirs: uuid::Uuid = theirs["results"][0]["mitigation_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (status, manual) = send(
        &f.app,
        "/v1/mitigations",
        Some(("cookie", &admin)),
        &json!({"victim_ip": victim, "protocol": "tcp", "dst_ports": [443],
            "action": "discard", "ttl_seconds": 600, "reason": "manual"}),
    )
    .await;
    assert!(status.is_success(), "{manual}");
    let manual: uuid::Uuid = manual["mitigation_id"].as_str().unwrap().parse().unwrap();

    // The zero-padded spelling FastNetMon sends.
    let (status, body) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &fnm)),
        &unban("fastnetmon", "2001:0db8:0113::0010", "unban-1"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(body["mitigation_ids"], json!([ours.to_string()]));
    let status_of = |id| {
        let repo = f.repo.clone();
        async move { repo.get_mitigation(id).await.unwrap().unwrap().status }
    };
    assert_eq!(status_of(ours).await, MitigationStatus::Withdrawn);
    assert_eq!(status_of(theirs).await, MitigationStatus::Active);
    assert_eq!(status_of(manual).await, MitigationStatus::Active);
    let audit = serde_json::to_value(
        f.repo
            .list_audit(&ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap(),
    )
    .unwrap();
    let withdraw = audit
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "withdraw" && e["target_id"] == ours.to_string())
        .unwrap_or_else(|| panic!("{audit}"));
    assert_eq!(withdraw["actor_type"], "detector");
    assert_eq!(withdraw["actor_id"], "token:fnm-pop1");

    // An unban after a lost one, or with nothing to match, is definitive.
    let (status, body) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &fnm)),
        &unban("fastnetmon", victim, "unban-2"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "no_active_mitigation", "{body}");
    // The other source's unban for the victim withdraws its own, and only
    // for the vector it names: a resolved udp_flood alert leaves its
    // syn_flood mitigation.
    let resolved = |vector: &str| {
        let fingerprint = if vector == "syn_flood" {
            "fp-1"
        } else {
            "fp-udp"
        };
        let mut resolved = alertmanager(victim, fingerprint);
        resolved["alerts"][0]["status"] = "resolved".into();
        resolved["alerts"][0]["labels"]["vector"] = vector.into();
        resolved
    };
    let (status, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &resolved("udp_flood"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["results"][0]["status"], "no_active_mitigation",
        "{body}"
    );
    assert_eq!(status_of(theirs).await, MitigationStatus::Active);
    let (_, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &resolved("syn_flood"),
    )
    .await;
    assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
    assert_eq!(status_of(theirs).await, MitigationStatus::Withdrawn);
    assert_eq!(status_of(manual).await, MitigationStatus::Active);
}

/// Two POPs share one database. A POP-A token is refused on POP B's
/// controller, and an unban on POP A never touches POP B's mitigation for the
/// same victim and source.
#[tokio::test]
async fn detector_unban_never_crosses_pops() {
    let repo = Arc::new(MockRepository::new());
    let pop_a = fixture_with(settings(AuthMode::Credentials, "pop-a", 1), repo.clone()).await;
    let pop_b = fixture_with(settings(AuthMode::Credentials, "pop-b", 1), repo.clone()).await;
    let (_, a_secret) = prefixd::auth::token::create(
        repo.as_ref(),
        prefixd::auth::token::NewToken {
            name: "fnm-a".into(),
            scope: TokenScope::Ingest,
            source: Some("fastnetmon".into()),
            pop: Some("pop-a".into()),
            expires_at: None,
        },
        "admin",
        &prefixd::domain::AccessWriter::LocalCli,
        jiff::Timestamp::now(),
    )
    .await
    .unwrap();
    let b_secret = repo.mint_token_for_test("fnm-b", TokenScope::Ingest, Some("fastnetmon"));
    let victim = "203.0.113.40";
    let (status, body) = send(
        &pop_b.app,
        "/v1/events",
        Some(("authorization", &bearer(&a_secret))),
        &event("fastnetmon", victim, "b-via-a"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (_, body) = send(
        &pop_b.app,
        "/v1/events",
        Some(("authorization", &bearer(&b_secret))),
        &event("fastnetmon", victim, "b-1"),
    )
    .await;
    let on_b: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();

    let (status, body) = send(
        &pop_a.app,
        "/v1/events",
        Some(("authorization", &bearer(&a_secret))),
        &unban("fastnetmon", victim, "a-unban"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "no_active_mitigation", "{body}");
    assert_eq!(
        repo.get_mitigation(on_b).await.unwrap().unwrap().status,
        MitigationStatus::Active
    );

    // Replay identity includes the POP: the same event ID on POP B is its own
    // unban there, not a resend of POP A's empty one. Negative control: a
    // lookup without the POP answers POP A's `no_active_mitigation`.
    let (status, body) = send(
        &pop_b.app,
        "/v1/events",
        Some(("authorization", &bearer(&b_secret))),
        &unban("fastnetmon", victim, "a-unban"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(
        repo.get_mitigation(on_b).await.unwrap().unwrap().status,
        MitigationStatus::Withdrawn
    );
    let _ = (&pop_a.state, &pop_b.state);
}

/// The blackhole allowlist is authorization: an Operator cannot reach a
/// detector blackhole through any route, while a token bound to the
/// allowlisted source and an Admin can.
#[tokio::test]
async fn the_blackhole_allowlist_admits_a_bound_token_and_an_admin_only() {
    let mut settings = settings(AuthMode::Credentials, "test-pop", 1);
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    settings.blackhole.detector_sources = vec!["fastnetmon".into()];
    settings.safelist.prefixes = vec!["10.0.0.0/8".into()];
    let f = fixture_with(settings, Arc::new(MockRepository::new())).await;
    let mut playbooks = common::test_playbooks();
    playbooks.playbooks[0].steps[0].action = Some(prefixd::config::PlaybookAction::Blackhole);
    playbooks.playbooks[0].steps[0].rate_bps = None;
    f.state.playbooks.write().await.value = playbooks;
    let operator = login(&f.app, &f.repo, "ops", OperatorRole::Operator).await;
    let operator_token = f
        .repo
        .mint_token_for_test("automation", TokenScope::Operator, None);
    let before = written(&f.repo).await;
    // Both spoofs are tried before asserting, so a regression shows each
    // route's outcome: through the event body and through the adapter route.
    let mut outcomes = Vec::new();
    for (auth, path, body) in [
        (
            ("cookie", operator.clone()),
            "/v1/events",
            event("fastnetmon", "203.0.113.50", "op-1"),
        ),
        (
            ("authorization", bearer(&operator_token)),
            "/v1/signals/fastnetmon",
            fastnetmon("203.0.113.51", "op-2", "host"),
        ),
    ] {
        let (status, response) = send(&f.app, path, Some((auth.0, &auth.1)), &body).await;
        outcomes.push((path, status, response["mitigation_id"].clone()));
    }
    assert_eq!(
        outcomes,
        [
            ("/v1/events", StatusCode::FORBIDDEN, Value::Null),
            ("/v1/signals/fastnetmon", StatusCode::FORBIDDEN, Value::Null),
        ]
    );
    assert_eq!(written(&f.repo).await, before);

    let fnm = f
        .repo
        .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon"));
    let admin = login(&f.app, &f.repo, "admin", OperatorRole::Admin).await;
    for (index, auth) in [("authorization", bearer(&fnm)), ("cookie", admin.clone())]
        .into_iter()
        .enumerate()
    {
        let (status, body) = send(
            &f.app,
            "/v1/signals/fastnetmon",
            Some((auth.0, &auth.1)),
            &fastnetmon(
                &format!("203.0.113.{}", 51 + index),
                &format!("ok-{index}"),
                "host",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let id = body["mitigation_id"].as_str().unwrap().parse().unwrap();
        let stored = f.repo.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(stored.action_type, prefixd::domain::ActionType::Blackhole);
    }
}

/// The dashboard edits what `GET` returns and sends it all back. That works
/// with an enabled HMAC adapter, and no reply holds the secret's value.
#[tokio::test]
async fn a_correlation_get_can_be_edited_and_put_back_with_an_hmac_adapter() {
    const SECRET: &str = "0123456789abcdef0123456789abcdef-round-trip";
    if !rerun_with(
        "a_correlation_get_can_be_edited_and_put_back_with_an_hmac_adapter",
        &[("PREFIXD_WEBHOOK_TEST_ROUND_TRIP", SECRET)],
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut state = fixture(AuthMode::None).await.state;
    Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
    state.correlation_config.write().await.webhook_adapters = vec![webhook_adapter(
        "signed",
        WebhookAuth::Hmac {
            secret_env: "PREFIXD_WEBHOOK_TEST_ROUND_TRIP".into(),
            header: "X-Signature-SHA256".into(),
            algorithm: "sha256".into(),
        },
    )];
    let app = prefixd::api::create_test_router_with_session_store(
        state.clone(),
        tower_sessions::MemoryStore::default(),
    );
    let call = |method: &'static str, body: String| {
        let app = app.clone();
        async move {
            let request = Request::builder()
                .method(method)
                .uri("/v1/config/correlation")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains(SECRET));
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            )
        }
    };
    let (_, mut current) = call("GET", String::new()).await;
    current["config"]["window_seconds"] = 901.into();
    let (status, saved) = call("PUT", current.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["config"], current["config"]);
    let file = std::fs::read_to_string(dir.path().join("correlation.yaml")).unwrap();
    assert!(file.contains("PREFIXD_WEBHOOK_TEST_ROUND_TRIP") && !file.contains(SECRET));
}

/// An HMAC adapter's verified signature is its own credential, bound to the
/// adapter name and audited as `webhook:<adapter>`; `Authorization` is ignored.
/// The secret must be in the environment, which a test can set only in a child
/// process.
#[tokio::test]
async fn an_hmac_adapter_signature_grants_its_name() {
    const SECRET: &str = "0123456789abcdef0123456789abcdef-signed";
    if !rerun_with(
        "an_hmac_adapter_signature_grants_its_name",
        &[("PREFIXD_WEBHOOK_TEST_SIGNED", SECRET)],
    ) {
        return;
    }
    let f = fixture(AuthMode::Credentials).await;
    f.state.correlation_config.write().await.webhook_adapters = vec![webhook_adapter(
        "signed",
        WebhookAuth::Hmac {
            secret_env: "PREFIXD_WEBHOOK_TEST_SIGNED".into(),
            header: "X-Signature-SHA256".into(),
            algorithm: "sha256".into(),
        },
    )];
    let body = json!({"id": "s1", "ip": "203.0.113.60", "vector": "udp_flood", "score": 0.9});
    let signature = {
        use hmac::{KeyInit, Mac};
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(body.to_string().as_bytes());
        hex::encode(mac.finalize().into_bytes())
    };
    let request = |signature: &str| {
        Request::post("/v1/signals/webhook/signed")
            .header("content-type", "application/json")
            .header("x-signature-sha256", signature)
            .header("authorization", "Bearer prefixd_not-a-real-token")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let response = f.app.clone().oneshot(request("00")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = f.app.clone().oneshot(request(&signature)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mitigations = f
        .repo
        .list_mitigations(
            None,
            None,
            None,
            None,
            &prefixd::db::MitigationListParams {
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(mitigations.len(), 1);
    let audit = serde_json::to_value(
        f.repo
            .list_audit(&ListParams {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap(),
    )
    .unwrap();
    let create = &audit[0];
    assert_eq!(create["actor_type"], "detector", "{audit}");
    assert_eq!(create["actor_id"], "webhook:signed", "{audit}");
    assert_eq!(create["details"]["source"], "signed", "{audit}");
}

/// Run `test` again in a child process with `vars` set, because setting the
/// environment in-process needs `unsafe`. Returns true in the child, which
/// runs the test body; the parent asserts the child passed.
fn rerun_with(test: &str, vars: &[(&str, &str)]) -> bool {
    if std::env::var_os("PREFIXD_SOURCE_BINDING_CHILD").is_some() {
        return true;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--test-threads=1"])
        .env("PREFIXD_SOURCE_BINDING_CHILD", "1")
        .envs(vars.iter().copied())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test} in a child: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

/// A correlation document with one adapter, for the refusal tests.
fn adapter_yaml(adapter: &str) -> String {
    format!(
        "enabled: true\nwebhook_adapters:\n  - name: radware\n    enabled: true\n{adapter}    fields:\n      victim_ip: \"$.ip\"\n"
    )
}

const LONG_SECRET: &str = "0123456789abcdef0123456789abcdef";
const PASTED: &str = "PREFIXD_WEBHOOK_GOOD=pasted-secret";

/// Each refused shape, its prefixd.yaml inputs and the text its error carries.
fn refused_shapes() -> Vec<(&'static str, String, AuthMode, Vec<String>, &'static str)> {
    let hmac = |env: &str| {
        format!(
            "    auth:\n      type: hmac\n      secret_env: {env}\n      header: X-Signature-SHA256\n"
        )
    };
    vec![
        (
            "auth none outside mode none",
            adapter_yaml("    auth:\n      type: none\n"),
            AuthMode::Credentials,
            vec![],
            "auth.type none",
        ),
        (
            "allowlisted hmac without source_id",
            adapter_yaml(&hmac("PREFIXD_WEBHOOK_GOOD")),
            AuthMode::Credentials,
            vec!["radware".into()],
            "fields.source_id",
        ),
        (
            "secret_env PATH",
            adapter_yaml(&hmac("PATH")),
            AuthMode::Credentials,
            vec![],
            "PREFIXD_WEBHOOK_",
        ),
        (
            "secret_env outside the namespace",
            adapter_yaml(&hmac("RADWARE_WEBHOOK_SECRET")),
            AuthMode::Credentials,
            vec![],
            "PREFIXD_WEBHOOK_",
        ),
        (
            "secret pasted after the variable name",
            adapter_yaml(&hmac(PASTED)),
            AuthMode::Credentials,
            vec![],
            "'radware': auth.secret_env must be PREFIXD_WEBHOOK_",
        ),
        (
            "secret pasted into a disabled adapter",
            adapter_yaml(&hmac(PASTED)).replace("    enabled: true", "    enabled: false"),
            AuthMode::Credentials,
            vec![],
            "'radware': auth.secret_env must be PREFIXD_WEBHOOK_",
        ),
        (
            "short secret",
            adapter_yaml(&hmac("PREFIXD_WEBHOOK_SHORT")),
            AuthMode::Credentials,
            vec![],
            "at least 32 bytes",
        ),
        (
            "adapter name outside the source pattern",
            adapter_yaml("    auth:\n      type: bearer\n")
                .replace("name: radware", "name: -radware"),
            AuthMode::Credentials,
            vec![],
            "name must match",
        ),
        (
            "hmac mapping action without source_id",
            adapter_yaml(&hmac("PREFIXD_WEBHOOK_GOOD")) + "      action: \"$.action\"\n",
            AuthMode::Credentials,
            vec![],
            "maps fields.action must map fields.source_id",
        ),
        (
            "unset secret",
            adapter_yaml(&hmac("PREFIXD_WEBHOOK_UNSET")),
            AuthMode::Credentials,
            vec![],
            "is not set",
        ),
    ]
}

/// Every refused shape is refused at startup (and by `prefixd --check`), on
/// reload and through `PUT /v1/config/correlation`, and the accepted shapes
/// pass all three. No error carries the secret's value.
#[tokio::test]
async fn correlation_refusals_hold_at_startup_reload_and_the_editor() {
    if !rerun_with(
        "correlation_refusals_hold_at_startup_reload_and_the_editor",
        &[
            ("PREFIXD_WEBHOOK_GOOD", LONG_SECRET),
            ("PREFIXD_WEBHOOK_SHORT", "short-secret-value"),
        ],
    ) {
        return;
    }
    for (label, document, mode, allowlist, wanted) in refused_shapes() {
        let mut running = settings(mode, "test-pop", 1);
        running.blackhole.detector_sources = allowlist.clone();
        running.correlation = CorrelationConfig::default();

        // Startup and --check read the files. JSON is YAML.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_json::to_string(&running).unwrap(),
        )
        .unwrap();
        common::reload::complete(dir.path(), &running);
        std::fs::write(dir.path().join("correlation.yaml"), &document).unwrap();
        let startup = prefixd::config::AppConfig::load(dir.path())
            .err()
            .unwrap_or_else(|| panic!("{label}: startup accepted it"))
            .to_string();
        assert!(startup.contains(wanted), "{label} startup: {startup}");
        let check = prefixd::config::AppConfig::check(dir.path());
        assert!(
            check.errors.iter().any(|error| error.contains(wanted)),
            "{label} --check: {:?}",
            check.errors
        );
        for text in [startup.as_str(), &check.errors.join("\n")] {
            assert!(!text.contains(LONG_SECRET) && !text.contains("short-secret-value"));
            assert!(!text.contains("pasted-secret"), "{label}: {text}");
        }

        // Reload against the same settings and standalone correlation.
        let f = fixture_with(running.clone(), Arc::new(MockRepository::new())).await;
        let mut state = f.state.clone();
        drop(f);
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        let reload = state.reload_config().await.unwrap_err().to_string();
        assert!(reload.contains(wanted), "{label} reload: {reload}");
        assert!(!reload.contains("pasted-secret"), "{label}: {reload}");
        assert!(
            state.correlation_config.read().await.webhook_adapters.len() == 1,
            "{label}: a refused reload published nothing"
        );

        // The editor.
        let f = fixture_with(running, Arc::new(MockRepository::new())).await;
        let admin = match mode {
            AuthMode::Credentials => {
                Some(login(&f.app, &f.repo, "admin", OperatorRole::Admin).await)
            }
            _ => None,
        };
        let (config, _) = CorrelationConfig::from_yaml(&document).unwrap();
        let response = f
            .app
            .clone()
            .oneshot(
                Request::get("/v1/config/correlation")
                    .header("cookie", admin.clone().unwrap_or_default())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let current: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let request_body = serde_json::json!({
            "config": config,
            "revision": current["revision"],
        });
        let response = f
            .app
            .clone()
            .oneshot(
                Request::put("/v1/config/correlation")
                    .header("content-type", "application/json")
                    .header("cookie", admin.clone().unwrap_or_default())
                    .body(Body::from(serde_json::to_string(&request_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label} PUT: {body}");
        assert!(body.contains(wanted), "{label} PUT: {body}");
        assert!(!body.contains(LONG_SECRET) && !body.contains("short-secret-value"));
        assert!(!body.contains("pasted-secret"), "{label}: {body}");
    }

    // Control: the accepted shapes pass the same validation.
    let ok_hmac = "    auth:\n      type: hmac\n      secret_env: PREFIXD_WEBHOOK_GOOD\n      header: X-Signature-SHA256\n";
    for (document, mode, allowlist) in [
        (
            adapter_yaml("    auth:\n      type: none\n"),
            AuthMode::None,
            vec![],
        ),
        (adapter_yaml(ok_hmac), AuthMode::Credentials, vec![]),
        (
            adapter_yaml(ok_hmac) + "      action: \"$.action\"\n      source_id: \"$.id\"\n",
            AuthMode::Credentials,
            vec![],
        ),
        (
            adapter_yaml("    auth:\n      type: bearer\n"),
            AuthMode::Credentials,
            vec!["radware".to_string()],
        ),
    ] {
        let (config, _) = CorrelationConfig::from_yaml(&document).unwrap();
        let errors = config.validate(&prefixd::correlation::IngestAuthorization {
            auth_mode: mode,
            detector_sources: &allowlist,
            prefix_sources: &[],
        });
        assert!(errors.is_empty(), "{document}: {errors:?}");
    }
}

/// `PUT /v1/config/correlation` refuses adapters that the on-disk
/// `prefixd.yaml` will refuse on the next restart (as `POST /v1/config/reload`
/// does), while keeping the warning-only behavior when `prefixd.yaml` cannot be
/// read.
#[tokio::test]
async fn correlation_put_refuses_adapter_incompatible_with_on_disk_prefixd_yaml() {
    if !rerun_with(
        "correlation_put_refuses_adapter_incompatible_with_on_disk_prefixd_yaml",
        &[("PREFIXD_WEBHOOK_GOOD", LONG_SECRET)],
    ) {
        return;
    }

    let ok_hmac = "    auth:\n      type: hmac\n      secret_env: PREFIXD_WEBHOOK_GOOD\n      header: X-Signature-SHA256\n";
    let none_auth = "    auth:\n      type: none\n";

    // Case 1: running settings have auth.mode=none, while on-disk prefixd.yaml
    // switches to auth.mode=credentials -> auth.type: none must be refused.
    // Case 2: running settings have empty allowlists, while on-disk prefixd.yaml
    // adds "radware" to blackhole.detector_sources -> HMAC without source_id refused.
    // Case 3: running settings have empty allowlists, while on-disk prefixd.yaml
    // adds "radware" to guardrails.detector_prefix_sources -> HMAC without source_id refused.
    for (label, running_mode, on_disk_change, document, wanted) in [
        (
            "on-disk credentials mode refuses auth.type none",
            AuthMode::None,
            Box::new(|s: &mut prefixd::config::Settings| {
                s.http.auth.mode = AuthMode::Credentials;
            }) as Box<dyn FnOnce(&mut prefixd::config::Settings)>,
            adapter_yaml(none_auth),
            "http.auth.mode none",
        ),
        (
            "on-disk blackhole.detector_sources refuses HMAC without source_id",
            AuthMode::Credentials,
            Box::new(|s: &mut prefixd::config::Settings| {
                s.blackhole.detector_sources = vec!["radware".into()];
            }),
            adapter_yaml(ok_hmac),
            "fields.source_id",
        ),
        (
            "on-disk guardrails.detector_prefix_sources refuses HMAC without source_id",
            AuthMode::Credentials,
            Box::new(|s: &mut prefixd::config::Settings| {
                s.guardrails.allow_detector_prefix = true;
                s.guardrails.detector_prefix_sources = vec!["radware".into()];
            }),
            adapter_yaml(ok_hmac),
            "fields.source_id",
        ),
    ] {
        let mut running = settings(running_mode, "test-pop", 1);
        running.correlation = CorrelationConfig::default();
        let mut on_disk = running.clone();
        on_disk_change(&mut on_disk);

        let dir = tempfile::tempdir().unwrap();
        let original_corr = "enabled: false\n";
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_json::to_string(&running).unwrap(),
        )
        .unwrap();
        common::reload::complete(dir.path(), &running);
        std::fs::write(dir.path().join("correlation.yaml"), original_corr).unwrap();

        let repo = Arc::new(MockRepository::new());
        let state = prefixd::AppState::new(
            running.clone(),
            prefixd::config::Inventory::new(vec![]),
            prefixd::config::Playbooks { playbooks: vec![] },
            repo.clone(),
            Arc::new(prefixd::bgp::MockAnnouncer::new()),
            dir.path().to_path_buf(),
        )
        .unwrap();
        // Record the on-disk correlation.yaml revision as loaded, then edit
        // prefixd.yaml on disk to represent a pending restart change.
        state.reload_config().await.unwrap();
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_json::to_string(&on_disk).unwrap(),
        )
        .unwrap();
        let app = prefixd::api::create_test_router(state);
        let admin = match running_mode {
            AuthMode::Credentials => Some(login(&app, &repo, "admin", OperatorRole::Admin).await),
            _ => None,
        };

        let response = app
            .clone()
            .oneshot(
                Request::get("/v1/config/correlation")
                    .header("cookie", admin.clone().unwrap_or_default())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let current: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let (config, _) = CorrelationConfig::from_yaml(&document).unwrap();
        let request_body = serde_json::json!({
            "config": config,
            "revision": current["revision"],
        });

        let response = app
            .oneshot(
                Request::put("/v1/config/correlation")
                    .header("content-type", "application/json")
                    .header("cookie", admin.unwrap_or_default())
                    .body(Body::from(serde_json::to_string(&request_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        assert!(body.contains(wanted), "{label}: {body}");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("correlation.yaml")).unwrap(),
            original_corr,
            "{label}: refused PUT must not overwrite correlation.yaml"
        );
    }

    // Control: when prefixd.yaml is unreadable, PUT keeps the warning behavior
    // and still accepts a configuration valid against the running settings.
    let mut running = settings(AuthMode::Credentials, "test-pop", 1);
    running.correlation = CorrelationConfig::default();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_json::to_string(&running).unwrap(),
    )
    .unwrap();
    common::reload::complete(dir.path(), &running);
    std::fs::write(dir.path().join("correlation.yaml"), "enabled: false\n").unwrap();

    let repo = Arc::new(MockRepository::new());
    let state = prefixd::AppState::new(
        running.clone(),
        prefixd::config::Inventory::new(vec![]),
        prefixd::config::Playbooks { playbooks: vec![] },
        repo.clone(),
        Arc::new(prefixd::bgp::MockAnnouncer::new()),
        dir.path().to_path_buf(),
    )
    .unwrap();
    state.reload_config().await.unwrap();
    std::fs::write(dir.path().join("prefixd.yaml"), "not: [valid: yaml").unwrap();
    let app = prefixd::api::create_test_router(state);
    let admin = login(&app, &repo, "admin", OperatorRole::Admin).await;
    let response = app
        .clone()
        .oneshot(
            Request::get("/v1/config/correlation")
                .header("cookie", admin.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let current: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let (config, _) = CorrelationConfig::from_yaml(&adapter_yaml(ok_hmac)).unwrap();
    let request_body = serde_json::json!({
        "config": config,
        "revision": current["revision"],
    });
    let response = app
        .oneshot(
            Request::put("/v1/config/correlation")
                .header("content-type", "application/json")
                .header("cookie", admin)
                .body(Body::from(serde_json::to_string(&request_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// Allowlist entries a token cannot carry are refused at load.
#[test]
fn allowlist_names_outside_the_token_source_pattern_are_refused() {
    for (key, value) in [
        ("blackhole.detector_sources", "Fast.Net"),
        ("guardrails.detector_prefix_sources", "-leading"),
    ] {
        let mut settings = settings(AuthMode::Credentials, "test-pop", 1);
        match key {
            "blackhole.detector_sources" => {
                settings.blackhole.detector_sources = vec![value.into()]
            }
            _ => {
                settings.guardrails.allow_detector_prefix = true;
                settings.guardrails.detector_prefix_sources = vec![value.into()];
            }
        }
        let errors = settings.validate_errors();
        assert!(
            errors
                .iter()
                .any(|error| error.contains(key) && error.contains("token source pattern")),
            "{key}: {errors:?}"
        );
    }
}

/// The prefix allowlist is authorization too, and a separate source: the host
/// token cannot reach prefix events under either name, while a token bound to
/// `fastnetmon-hostgroup` and an Admin reach the ordinary prefix guardrails.
#[tokio::test]
async fn the_prefix_allowlist_admits_only_its_bound_source_and_an_admin() {
    let mut settings = settings(AuthMode::Credentials, "test-pop", 1);
    settings.guardrails.allow_detector_prefix = true;
    settings.guardrails.detector_prefix_sources = vec!["fastnetmon-hostgroup".into()];
    settings.guardrails.dst_prefix_minlen = 24;
    let f = fixture_with(settings, Arc::new(MockRepository::new())).await;
    let host = bearer(&f.repo.mint_token_for_test(
        "fnm-host",
        TokenScope::Ingest,
        Some("fastnetmon"),
    ));
    let hostgroup = bearer(&f.repo.mint_token_for_test(
        "fnm-hostgroup",
        TokenScope::Ingest,
        Some("fastnetmon-hostgroup"),
    ));
    let operator = login(&f.app, &f.repo, "ops", OperatorRole::Operator).await;
    let admin = login(&f.app, &f.repo, "admin", OperatorRole::Admin).await;
    let prefix = |source: &str, id: &str| event(source, "203.0.113.0/24", id);

    for (auth, body, expected) in [
        (
            ("cookie", operator.as_str()),
            prefix("fastnetmon-hostgroup", "p1"),
            StatusCode::FORBIDDEN,
        ),
        (
            ("authorization", host.as_str()),
            prefix("fastnetmon-hostgroup", "p2"),
            StatusCode::FORBIDDEN,
        ),
        (
            ("authorization", host.as_str()),
            prefix("fastnetmon", "p3"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (status, response) = send(&f.app, "/v1/events", Some(auth), &body).await;
        assert_eq!(status, expected, "{body}: {response}");
    }
    for (auth, id) in [
        (("authorization", hostgroup.as_str()), "p4"),
        (("cookie", admin.as_str()), "p5"),
    ] {
        let (status, response) = send(
            &f.app,
            "/v1/events",
            Some(auth),
            &prefix("fastnetmon-hostgroup", id),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{response}");
        assert_eq!(response["status"], "accepted_no_playbook", "{response}");
    }
}

/// A speaker whose TCP deletes fail with `failure` while it is set.
struct FailingTcpWithdrawals {
    inner: MockAnnouncer,
    adds: std::sync::atomic::AtomicUsize,
    failure: std::sync::Mutex<Option<fn() -> prefixd::error::PrefixdError>>,
    deletes: std::sync::atomic::AtomicUsize,
}

/// A definite refusal: nothing changed.
fn refused_delete() -> prefixd::error::PrefixdError {
    prefixd::error::PrefixdError::InjectionOwnerMismatch {
        reason: prefixd::error::InjectionRefusalReason::OwnerMismatch,
        message: "seeded delete refusal".into(),
    }
}

/// What the rustbgpd adapter reports for a delete that timed out.
fn rustbgpd_timeout() -> prefixd::error::PrefixdError {
    prefixd::error::PrefixdError::Internal(
        "rustbgpd: DeleteFlowSpec RPC failed: DeadlineExceeded".into(),
    )
}

/// What the GoBGP adapter reports for a delete that timed out.
fn gobgp_timeout() -> prefixd::error::PrefixdError {
    prefixd::error::PrefixdError::BgpSessionError {
        peer: "gobgp".into(),
        error: "DeletePath RPC deadline exceeded".into(),
    }
}

impl prefixd::bgp::FlowSpecAnnouncer for FailingTcpWithdrawals {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn prefixd::bgp::FlowSpecReader> {
        Some(self)
    }
    fn peer_observer(&self) -> Option<&dyn prefixd::bgp::PeerObserver> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecWriter for FailingTcpWithdrawals {
    async fn announce(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<()> {
        self.adds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.announce(rule, auth).await
    }
    async fn withdraw(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        turn: &prefixd::fence::Turn,
    ) -> prefixd::error::Result<()> {
        self.deletes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let failure = *self.failure.lock().unwrap();
        if rule.nlri.protocol == Some(6)
            && let Some(failure) = failure
        {
            return Err(failure());
        }
        self.inner.withdraw(rule, turn).await
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecReader for FailingTcpWithdrawals {
    async fn list_active(&self) -> prefixd::error::Result<Vec<prefixd::domain::FlowSpecRule>> {
        self.inner.list_active().await
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::PeerObserver for FailingTcpWithdrawals {
    async fn session_status(&self) -> prefixd::error::Result<Vec<prefixd::bgp::PeerStatus>> {
        self.inner.session_status().await
    }
}

/// An enforced controller in credentials mode on the failing speaker.
async fn failing_fixture(pop: &str) -> (Fixture, Arc<FailingTcpWithdrawals>) {
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(FailingTcpWithdrawals {
        inner: MockAnnouncer::new(),
        adds: Default::default(),
        failure: std::sync::Mutex::new(Some(refused_delete)),
        deletes: Default::default(),
    });
    // Its own POP keeps its metric labels apart from concurrent tests.
    let mut settings = settings(AuthMode::Credentials, pop, 1);
    settings.mode = prefixd::config::OperationMode::Enforced;
    let inventory = Inventory::new(vec![Customer {
        customer_id: "bound".into(),
        name: "Source binding".into(),
        prefixes: vec!["203.0.113.0/24".into()],
        services: vec![],
    }]);
    let state = AppState::new(
        settings,
        inventory,
        detector_fixture_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    state.correlation_config.write().await.webhook_adapters =
        vec![webhook_adapter("radware", WebhookAuth::Bearer)];
    let app =
        prefixd::api::create_test_router_with_session_store(state.clone(), MemoryStore::default());
    (Fixture { app, repo, state }, speaker)
}

fn with_vector(mut event: Value, vector: &str) -> Value {
    event["vector"] = vector.into();
    event
}

async fn audit_for(repo: &MockRepository, action: &str, target: uuid::Uuid) -> Vec<Value> {
    serde_json::to_value(
        repo.list_audit(&ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap(),
    )
    .unwrap()
    .as_array()
    .unwrap()
    .iter()
    .filter(|entry| entry["action"] == action && entry["target_id"] == target.to_string())
    .cloned()
    .collect()
}

/// An unban that names a real vector withdraws only that attack's
/// mitigations for the victim; `unknown` keeps the whole victim, as the
/// FastNetMon script's unban needs. Negative control: without the vector
/// filter, the syn_flood unban also withdraws the udp_flood mitigation.
#[tokio::test]
async fn an_unban_vector_narrows_it_and_unknown_keeps_the_victim() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.70";
    let ban = |id: &str, vector: &str| with_vector(event("fastnetmon", victim, id), vector);
    let mut ids = Vec::new();
    for (id, vector) in [("u1", "udp_flood"), ("s1", "syn_flood")] {
        let (_, body) = send(&f.app, "/v1/events", auth, &ban(id, vector)).await;
        ids.push(
            body["mitigation_id"]
                .as_str()
                .unwrap()
                .parse::<uuid::Uuid>()
                .unwrap(),
        );
    }
    let (udp, syn) = (ids[0], ids[1]);
    let status_of = |id| {
        let repo = f.repo.clone();
        async move { repo.get_mitigation(id).await.unwrap().unwrap().status }
    };

    let (_, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &with_vector(unban("fastnetmon", victim, "x1"), "syn_flood"),
    )
    .await;
    assert_eq!(body["mitigation_ids"], json!([syn.to_string()]), "{body}");
    assert_eq!(status_of(udp).await, MitigationStatus::Active);

    let (_, again) = send(&f.app, "/v1/events", auth, &ban("s2", "syn_flood")).await;
    let syn: uuid::Uuid = again["mitigation_id"].as_str().unwrap().parse().unwrap();
    let (_, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &with_vector(unban("fastnetmon", victim, "x2"), "unknown"),
    )
    .await;
    let mut withdrawn: Vec<String> =
        serde_json::from_value(body["mitigation_ids"].clone()).unwrap();
    withdrawn.sort();
    let mut wanted = vec![udp.to_string(), syn.to_string()];
    wanted.sort();
    assert_eq!(withdrawn, wanted, "{body}");
}

/// A failed delete of any kind stops the unban: a definite refusal, a
/// rustbgpd timeout and a GoBGP timeout, as the adapters report them. Every
/// intent is recorded first, so the rule after the failure stays pending
/// rather than unrecorded, and reconciliation completes both with the
/// unban's source and actor. Negative control: carrying on after anything but
/// `BgpWithdrawalFailed` withdraws the UDP rule after each failure.
#[tokio::test]
async fn a_failed_delete_of_any_kind_stops_the_unban_and_leaves_the_rest_pending() {
    let (f, speaker) = failing_fixture("failing-pop").await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let withdrawn_metric = || {
        prefixd::observability::metrics::MITIGATIONS_WITHDRAWN
            .with_label_values(&["police", "failing-pop", "detector_unban"])
            .get()
    };
    let before = withdrawn_metric();
    let mut targets = Vec::new();
    for (shape, failure) in [
        (
            "refused",
            refused_delete as fn() -> prefixd::error::PrefixdError,
        ),
        ("rustbgpd", rustbgpd_timeout),
        ("gobgp", gobgp_timeout),
    ] {
        *speaker.failure.lock().unwrap() = Some(failure);
        let victim = match shape {
            "refused" => "203.0.113.71",
            "rustbgpd" => "203.0.113.74",
            _ => "203.0.113.75",
        };
        // The TCP rule first, so the UDP rule comes after the failure.
        let mut ids = Vec::new();
        for (id, vector) in [("s1", "syn_flood"), ("u1", "udp_flood")] {
            let (status, body) = send(
                &f.app,
                "/v1/events",
                auth,
                &with_vector(
                    event("fastnetmon", victim, &format!("{shape}-{id}")),
                    vector,
                ),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{shape}: {body}");
            ids.push(
                body["mitigation_id"]
                    .as_str()
                    .unwrap()
                    .parse::<uuid::Uuid>()
                    .unwrap(),
            );
        }
        let deletes = speaker.deletes.load(std::sync::atomic::Ordering::SeqCst);
        let (status, body) = send(
            &f.app,
            "/v1/events",
            auth,
            // The script's unban: no vector, the whole victim.
            &with_vector(
                unban("fastnetmon", victim, &format!("{shape}-unban")),
                "unknown",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{shape}: {body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("withdrawal incomplete"),
            "{shape}: {body}"
        );
        assert_eq!(
            speaker.deletes.load(std::sync::atomic::Ordering::SeqCst),
            deletes + 1,
            "{shape}: the unban stopped at the failed delete"
        );
        let mut pending: Vec<_> = f
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .into_iter()
            .filter(|request| ids.contains(&request.mitigation_id))
            .map(|request| {
                assert_eq!(request.detector_source.as_deref(), Some("fastnetmon"));
                request.mitigation_id
            })
            .collect();
        pending.sort();
        let mut wanted = ids.clone();
        wanted.sort();
        assert_eq!(pending, wanted, "{shape}: both intents stay pending");
        for id in &ids {
            assert_eq!(
                f.repo.get_mitigation(*id).await.unwrap().unwrap().status,
                MitigationStatus::Active,
                "{shape}"
            );
        }
        targets.extend(ids);
    }
    assert_eq!(withdrawn_metric(), before);

    *speaker.failure.lock().unwrap() = None;
    let reconciler = prefixd::scheduler::ReconciliationLoop::new(
        f.repo.clone(),
        speaker.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(f.state.clone());
    reconciler.reconcile().await.unwrap();
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
    for id in targets {
        assert_eq!(
            f.repo.get_mitigation(id).await.unwrap().unwrap().status,
            MitigationStatus::Withdrawn
        );
        let reconciled = audit_for(&f.repo, "withdraw", id).await;
        assert_eq!(reconciled.len(), 1, "{reconciled:?}");
        assert_eq!(reconciled[0]["details"]["source"], "fastnetmon");
        assert_eq!(reconciled[0]["actor_id"], "token:fnm");
    }
}

/// An adapter unban reports what it did: `no_active_mitigation` is not
/// `withdrawn`, and a failed delete is an error counted as failed with a 503
/// the sender retries, never a 200 no-op. Negative control: the earlier
/// `withdrawn` and `withdrawn_noop` reporting fails both checks.
#[tokio::test]
async fn adapter_unbans_report_their_outcome_and_retry_failures() {
    let (f, _speaker) = failing_fixture("adapter-pop").await;
    let am = bearer(
        &f.repo
            .mint_token_for_test("am", TokenScope::Ingest, Some("alertmanager")),
    );
    let radware = bearer(
        &f.repo
            .mint_token_for_test("rw", TokenScope::Ingest, Some("radware")),
    );
    let resolved = |victim: &str, fingerprint: &str| {
        let mut alert = alertmanager(victim, fingerprint);
        alert["alerts"][0]["status"] = "resolved".into();
        alert["alerts"][0]["labels"]["vector"] = "syn_flood".into();
        alert
    };

    // Nothing to withdraw: reported as such, 200.
    let (status, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &resolved("203.0.113.72", "fp-none"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["results"][0]["status"], "no_active_mitigation",
        "{body}"
    );

    // A TCP rule whose delete fails: 503, counted as failed.
    let mut firing = alertmanager("203.0.113.72", "fp-r");
    firing["alerts"][0]["labels"]["vector"] = "syn_flood".into();
    let (status, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &firing,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = send(
        &f.app,
        "/v1/signals/alertmanager",
        Some(("authorization", &am)),
        &resolved("203.0.113.72", "fp-r"),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "error", "{body}");

    // The webhook adapter alike.
    let ban = json!({"id": "w-1", "ip": "203.0.113.73", "vector": "syn_flood", "score": 0.9});
    let (status, body) = send(
        &f.app,
        "/v1/signals/webhook/radware",
        Some(("authorization", &radware)),
        &ban,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut unban = ban.clone();
    unban["action"] = "unban".into();
    unban["id"] = "w-2".into();
    let (status, body) = send(
        &f.app,
        "/v1/signals/webhook/radware",
        Some(("authorization", &radware)),
        &unban,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "error", "{body}");
}

/// The triggering event's source owns a mitigation. When another source
/// extends it, that source's unban finds nothing, and the creator's unban
/// withdraws it. Negative control: matching on `last_event_id` too lets the
/// extender withdraw it.
#[tokio::test]
async fn an_extending_source_cannot_unban_the_creators_mitigation() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let rw = bearer(
        &f.repo
            .mint_token_for_test("rw", TokenScope::Ingest, Some("radware")),
    );
    let victim = "203.0.113.74";
    let (_, created) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &fnm)),
        &event("fastnetmon", victim, "a-1"),
    )
    .await;
    let (_, extended) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &rw)),
        &event("radware", victim, "b-1"),
    )
    .await;
    assert_eq!(extended["status"], "extended", "{extended}");
    assert_eq!(extended["mitigation_id"], created["mitigation_id"]);

    let (_, body) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &rw)),
        &unban("radware", victim, "b-2"),
    )
    .await;
    assert_eq!(body["status"], "no_active_mitigation", "{body}");
    let (_, body) = send(
        &f.app,
        "/v1/events",
        Some(("authorization", &fnm)),
        &unban("fastnetmon", victim, "a-2"),
    )
    .await;
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(body["mitigation_ids"], json!([created["mitigation_id"]]));
}

/// A disabled adapter serves no requests, so it is no credential and the
/// ingest refusals skip it; enabled, the same adapter is refused.
#[test]
fn disabled_adapters_skip_the_ingest_refusals_until_enabled() {
    let document = "enabled: true\nwebhook_adapters:\n  - name: radware\n    enabled: false\n    auth:\n      type: hmac\n      secret_env: PREFIXD_WEBHOOK_TEST_UNSET\n      header: X-Signature-SHA256\n    fields:\n      victim_ip: \"$.ip\"\n  - name: lab\n    enabled: false\n    auth:\n      type: none\n    fields:\n      victim_ip: \"$.ip\"\n";
    let (mut config, _) = CorrelationConfig::from_yaml(document).unwrap();
    let ingest = prefixd::correlation::IngestAuthorization {
        auth_mode: AuthMode::Credentials,
        detector_sources: &["radware".to_string()],
        prefix_sources: &[],
    };
    assert!(
        config.validate(&ingest).is_empty(),
        "{:?}",
        config.validate(&ingest)
    );
    for adapter in &mut config.webhook_adapters {
        adapter.enabled = true;
    }
    let errors = config.validate(&ingest);
    for wanted in [
        "PREFIXD_WEBHOOK_TEST_UNSET is not set",
        "fields.source_id",
        "auth.type none",
    ] {
        assert!(
            errors.iter().any(|error| error.contains(wanted)),
            "{wanted}: {errors:?}"
        );
    }
}

/// Reload checks what it publishes against the next start's prefixd.yaml, not
/// only the running one: a prefixd.yaml that puts an HMAC adapter without
/// `fields.source_id` on an allowlist is refused, and the running
/// configuration is kept. Control: without the allowlist the same reload
/// publishes. Negative control: checking the running settings alone accepts
/// the refused reload.
#[tokio::test]
async fn reload_checks_the_correlation_against_the_next_prefixd_yaml() {
    if !rerun_with(
        "reload_checks_the_correlation_against_the_next_prefixd_yaml",
        &[("PREFIXD_WEBHOOK_GOOD", LONG_SECRET)],
    ) {
        return;
    }
    let document = adapter_yaml(
        "    auth:\n      type: hmac\n      secret_env: PREFIXD_WEBHOOK_GOOD\n      header: X-Signature-SHA256\n",
    );
    for (allowlist, refused) in [(vec!["radware".to_string()], true), (vec![], false)] {
        let mut running = settings(AuthMode::Credentials, "test-pop", 1);
        running.correlation = CorrelationConfig::default();
        let mut next = running.clone();
        next.blackhole.detector_sources = allowlist;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_json::to_string(&next).unwrap(),
        )
        .unwrap();
        common::reload::complete(dir.path(), &next);
        std::fs::write(dir.path().join("correlation.yaml"), &document).unwrap();
        let f = fixture_with(running, Arc::new(MockRepository::new())).await;
        let mut state = f.state.clone();
        drop(f);
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        let result = state.reload_config().await;
        let adapters = state
            .correlation_config
            .read()
            .await
            .webhook_adapters
            .clone();
        if refused {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("fields.source_id"), "{error}");
            assert!(
                matches!(adapters[0].auth, WebhookAuth::Bearer),
                "the running configuration is kept"
            );
        } else {
            result.unwrap();
            assert!(matches!(adapters[0].auth, WebhookAuth::Hmac { .. }));
        }
    }
}

/// An adapter on an allowlist reaches blackholes or prefix rules, and a
/// signed body has no nonce: a ban whose `fields.source_id` resolves to no ID
/// is refused with 400 before admission, so a replay cannot recreate the
/// mitigation. With an ID, the replay is a duplicate. Negative control:
/// without the check, the ID-less ban is admitted and its replay recreates
/// the mitigation.
#[tokio::test]
async fn an_allowlisted_adapter_refuses_bans_without_an_event_id() {
    const SECRET: &str = "0123456789abcdef0123456789abcdef-replay";
    if !rerun_with(
        "an_allowlisted_adapter_refuses_bans_without_an_event_id",
        &[("PREFIXD_WEBHOOK_TEST_SIGNED", SECRET)],
    ) {
        return;
    }
    let mut settings = settings(AuthMode::Credentials, "test-pop", 1);
    settings.blackhole.detector_sources = vec!["signed".into()];
    let f = fixture_with(settings, Arc::new(MockRepository::new())).await;
    let mut signed = webhook_adapter(
        "signed",
        WebhookAuth::Hmac {
            secret_env: "PREFIXD_WEBHOOK_TEST_SIGNED".into(),
            header: "X-Signature-SHA256".into(),
            algorithm: "sha256".into(),
        },
    );
    signed.source_id_prefix = Some("radware-".into());
    f.state.correlation_config.write().await.webhook_adapters = vec![signed];
    let post = |body: Value| {
        let app = f.app.clone();
        async move {
            use hmac::{KeyInit, Mac};
            let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
            mac.update(body.to_string().as_bytes());
            let response = app
                .oneshot(
                    Request::post("/v1/signals/webhook/signed")
                        .header("content-type", "application/json")
                        .header(
                            "x-signature-sha256",
                            hex::encode(mac.finalize().into_bytes()),
                        )
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };
    for (label, body) in [
        (
            "missing",
            json!({"ip": "203.0.113.75", "vector": "udp_flood", "score": 0.9}),
        ),
        (
            "null",
            json!({"id": null, "ip": "203.0.113.75", "vector": "udp_flood", "score": 0.9}),
        ),
        (
            "object",
            json!({"id": {"x": 1}, "ip": "203.0.113.75", "vector": "udp_flood", "score": 0.9}),
        ),
        (
            "empty",
            json!({"id": "", "ip": "203.0.113.75", "vector": "udp_flood", "score": 0.9}),
        ),
        (
            "blank",
            json!({"id": "   ", "ip": "203.0.113.75", "vector": "udp_flood", "score": 0.9}),
        ),
    ] {
        for replay in 0..2 {
            let (status, response) = post(body.clone()).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{label} {replay}: {response}"
            );
            assert!(
                response["error"]
                    .as_str()
                    .unwrap()
                    .contains("fields.source_id")
            );
        }
    }
    assert_eq!(written(&f.repo).await, (0, 0, 0));

    let identified =
        json!({"id": "s-1", "ip": "203.0.113.75", "vector": "udp_flood", "score": 0.9});
    let (status, first) = post(identified.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert!(first["results"][0]["mitigation_id"].is_string(), "{first}");
    let (status, replayed) = post(identified).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["results"][0]["status"], "duplicate", "{replayed}");
    assert_eq!(
        written(&f.repo).await.1,
        1,
        "the replay made no second mitigation"
    );
}

/// Several `fields.source_id` matches on a signed allowlisted adapter are a
/// per-item mapping error inside HTTP 200, not a whole-payload 400, and no
/// unidentified ban is admitted.
#[tokio::test]
async fn a_signed_allowlisted_adapter_refuses_several_source_id_matches_per_item() {
    const SECRET: &str = "0123456789abcdef0123456789abcdef-source-id";
    if !rerun_with(
        "a_signed_allowlisted_adapter_refuses_several_source_id_matches_per_item",
        &[("PREFIXD_WEBHOOK_TEST_SIGNED", SECRET)],
    ) {
        return;
    }
    let mut settings = settings(AuthMode::Credentials, "test-pop", 1);
    settings.blackhole.detector_sources = vec!["signed".into()];
    let f = fixture_with(settings, Arc::new(MockRepository::new())).await;
    let mut signed = webhook_adapter(
        "signed",
        WebhookAuth::Hmac {
            secret_env: "PREFIXD_WEBHOOK_TEST_SIGNED".into(),
            header: "X-Signature-SHA256".into(),
            algorithm: "sha256".into(),
        },
    );
    signed.fields.source_id = Some("$.ids[*]".into());
    f.state.correlation_config.write().await.webhook_adapters = vec![signed];
    let body = json!({
        "ids": ["first", "second"],
        "ip": "203.0.113.75",
        "vector": "udp_flood",
        "score": 0.9
    });
    let response = {
        use hmac::{KeyInit, Mac};
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(body.to_string().as_bytes());
        f.app
            .clone()
            .oneshot(
                Request::post("/v1/signals/webhook/signed")
                    .header("content-type", "application/json")
                    .header(
                        "x-signature-sha256",
                        hex::encode(mac.finalize().into_bytes()),
                    )
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    };
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let answer: Value = serde_json::from_slice(&bytes).unwrap();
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
            .contains("source_id"),
        "{answer}"
    );
    assert_eq!(written(&f.repo).await, (0, 0, 0));
}

/// A detector unban is counted as `detector_unban` whoever claims the source:
/// here the anonymous Admin of auth mode none, an operator actor.
#[tokio::test]
async fn an_admin_claimed_unban_counts_as_a_detector_unban() {
    let f = fixture_with(
        settings(AuthMode::None, "metric-pop", 1),
        Arc::new(MockRepository::new()),
    )
    .await;
    let counter = |reason: &str| {
        prefixd::observability::metrics::MITIGATIONS_WITHDRAWN
            .with_label_values(&["police", "metric-pop", reason])
            .get()
    };
    let (detector, operator) = (counter("detector_unban"), counter("operator"));
    let victim = "203.0.113.76";
    let (status, body) = send(
        &f.app,
        "/v1/events",
        None,
        &event("fastnetmon", victim, "m-1"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (_, body) = send(
        &f.app,
        "/v1/events",
        None,
        &unban("fastnetmon", victim, "m-2"),
    )
    .await;
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(counter("detector_unban"), detector + 1.0);
    assert_eq!(counter("operator"), operator);
}

const VECTOR_PLAYBOOKS: &str = r#"
playbooks:
  - name: udp_flood_police
    match: { vector: udp_flood }
    steps:
      - { action: police, rate_bps: 5000000, ttl_seconds: 120 }
  - name: udp_amplification
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 300
        rules:
          - match: { src_ports: from_event }
            action: discard
  - name: syn_flood
    match: { vector: syn_flood }
    steps:
      - { action: police, rate_bps: 10000000, ttl_seconds: 120 }
  - name: ack_flood
    match: { vector: ack_flood }
    steps:
      - { action: police, rate_bps: 5000000, ttl_seconds: 120 }
  - name: icmp_flood
    match: { vector: icmp_flood }
    steps:
      - { action: discard, ttl_seconds: 120 }
"#;

async fn live_for(repo: &MockRepository, victim: &str) -> Vec<prefixd::domain::Mitigation> {
    repo.list_live_by_victim_and_source(
        victim,
        "test-pop",
        "fastnetmon",
        prefixd::db::LiveRules::All,
    )
    .await
    .unwrap()
}

/// The native FastNetMon adapter's unban withdraws what its ban created, even
/// when the unban's own payload would classify as another vector: the end of
/// an attack has other counters and often no packet dump. The reviewer's
/// probe: an amplification ban from the ntp-memcached dump, then the same
/// payload as an unban without the dump; and a SYN ban whose unban counters
/// read as an ACK flood. Negative control: classifying the unban's payload
/// again leaves the SYN rule live.
#[tokio::test]
async fn native_fastnetmon_unbans_withdraw_what_the_ban_created() {
    let f = fixture(AuthMode::Credentials).await;
    f.state.playbooks.write().await.value =
        prefixd::config::Playbooks::from_yaml(VECTOR_PLAYBOOKS).unwrap();
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));

    let ban: Value = serde_json::from_str(include_str!(
        "fixtures/fastnetmon/native-ntp-memcached.json"
    ))
    .unwrap();
    let victim = ban["ip"].as_str().unwrap().to_string();
    let (status, body) = send(&f.app, "/v1/signals/fastnetmon", auth, &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let live = live_for(&f.repo, &victim).await;
    assert!(!live.is_empty());
    assert!(
        live.iter()
            .all(|m| m.vector == prefixd::domain::AttackVector::UdpAmplification),
        "{live:?}"
    );
    let mut unban = ban.clone();
    unban["action"] = "unban".into();
    unban
        .as_object_mut()
        .unwrap()
        .remove("packet_dump_detailed");
    let (status, body) = send(&f.app, "/v1/signals/fastnetmon", auth, &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert!(live_for(&f.repo, &victim).await.is_empty());

    let syn_victim = "203.0.113.77";
    let details = |syn: i64| {
        json!({
            "attack_uuid": "syn-ack-1", "incoming_tcp_pps": 10000,
            "incoming_syn_tcp_pps": syn, "total_incoming_pps": 10000,
        })
    };
    let ban = json!({"action": "ban", "ip": syn_victim, "alert_scope": "host",
        "attack_details": details(9000)});
    let (status, body) = send(&f.app, "/v1/signals/fastnetmon", auth, &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        live_for(&f.repo, syn_victim).await[0].vector,
        prefixd::domain::AttackVector::SynFlood
    );
    let unban = json!({"action": "unban", "ip": syn_victim, "alert_scope": "host",
        "attack_details": details(1000)});
    let (_, body) = send(&f.app, "/v1/signals/fastnetmon", auth, &unban).await;
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert!(live_for(&f.repo, syn_victim).await.is_empty());
}

/// UDP floods and amplification are one family for an unban: a
/// `udp_amplification` ban that fell back to a `udp_flood` rule (no
/// amplification playbook) is withdrawn by an amplification unban.
/// Negative control: without the family rule the unban finds nothing.
#[tokio::test]
async fn an_amplification_unban_withdraws_its_udp_flood_fallback() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.78";
    let mut ban = with_vector(event("fastnetmon", victim, "amp-1"), "udp_amplification");
    ban["top_src_ports"] = json!([123]);
    let (status, body) = send(&f.app, "/v1/events", auth, &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let live = live_for(&f.repo, victim).await;
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].vector, prefixd::domain::AttackVector::UdpFlood);
    let (_, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &with_vector(unban("fastnetmon", victim, "amp-2"), "udp_amplification"),
    )
    .await;
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert!(live_for(&f.repo, victim).await.is_empty());
}

/// A captured unban replayed after a new ban reuses its original targets and
/// never selects again, so the new mitigation stays live. Negative control:
/// selecting again withdraws the new mitigation.
#[tokio::test]
async fn a_replayed_unban_cannot_withdraw_a_later_mitigation() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.79";
    let (_, first) = send(
        &f.app,
        "/v1/events",
        auth,
        &event("fastnetmon", victim, "b-1"),
    )
    .await;
    let (_, withdrawn) = send(
        &f.app,
        "/v1/events",
        auth,
        &unban("fastnetmon", victim, "u-1"),
    )
    .await;
    assert_eq!(withdrawn["mitigation_ids"], json!([first["mitigation_id"]]));
    let (_, second) = send(
        &f.app,
        "/v1/events",
        auth,
        &event("fastnetmon", victim, "b-2"),
    )
    .await;
    let second: uuid::Uuid = second["mitigation_id"].as_str().unwrap().parse().unwrap();

    let (status, replayed) = send(
        &f.app,
        "/v1/events",
        auth,
        &unban("fastnetmon", victim, "u-1"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{replayed}");
    assert_eq!(replayed["event_id"], withdrawn["event_id"], "{replayed}");
    assert_eq!(replayed["mitigation_ids"], json!([first["mitigation_id"]]));
    assert_eq!(
        f.repo.get_mitigation(second).await.unwrap().unwrap().status,
        MitigationStatus::Active
    );

    // An unban that found nothing is remembered as nothing.
    let other = "203.0.113.80";
    let (_, empty) = send(
        &f.app,
        "/v1/events",
        auth,
        &unban("fastnetmon", other, "u-2"),
    )
    .await;
    assert_eq!(empty["status"], "no_active_mitigation", "{empty}");
    let (_, later) = send(
        &f.app,
        "/v1/events",
        auth,
        &event("fastnetmon", other, "b-3"),
    )
    .await;
    let (_, replayed) = send(
        &f.app,
        "/v1/events",
        auth,
        &unban("fastnetmon", other, "u-2"),
    )
    .await;
    assert_eq!(replayed["status"], "no_active_mitigation", "{replayed}");
    let later: uuid::Uuid = later["mitigation_id"].as_str().unwrap().parse().unwrap();
    assert!(
        f.repo
            .get_mitigation(later)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
}

/// A speaker whose TCP deletes never return.
struct HangingTcpWithdrawals {
    inner: MockAnnouncer,
    hanging: std::sync::atomic::AtomicBool,
    deletes: std::sync::atomic::AtomicUsize,
    /// Notified when a delete starts to hang.
    started: tokio::sync::Notify,
}

/// An enforced controller in credentials mode on the hanging speaker.
async fn hanging_fixture() -> (Fixture, Arc<HangingTcpWithdrawals>) {
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(HangingTcpWithdrawals {
        inner: MockAnnouncer::new(),
        hanging: std::sync::atomic::AtomicBool::new(true),
        deletes: std::sync::atomic::AtomicUsize::new(0),
        started: tokio::sync::Notify::new(),
    });
    let mut settings = settings(AuthMode::Credentials, "test-pop", 1);
    settings.mode = prefixd::config::OperationMode::Enforced;
    let state = AppState::new(
        settings,
        Inventory::new(vec![Customer {
            customer_id: "bound".into(),
            name: "Source binding".into(),
            prefixes: vec!["203.0.113.0/24".into()],
            services: vec![],
        }]),
        detector_fixture_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let app =
        prefixd::api::create_test_router_with_session_store(state.clone(), MemoryStore::default());
    (Fixture { app, repo, state }, speaker)
}

/// Ban `vectors` for `victim` and return their mitigations.
async fn ban_vectors(
    f: &Fixture,
    auth: Option<(&str, &str)>,
    victim: &str,
    vectors: &[(&str, &str)],
) -> Vec<uuid::Uuid> {
    let mut ids = Vec::new();
    for (id, vector) in vectors {
        let (status, body) = send(
            &f.app,
            "/v1/events",
            auth,
            &with_vector(event("fastnetmon", victim, id), vector),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        ids.push(
            body["mitigation_id"]
                .as_str()
                .unwrap_or_else(|| panic!("{body}"))
                .parse::<uuid::Uuid>()
                .unwrap(),
        );
    }
    ids
}

impl prefixd::bgp::FlowSpecAnnouncer for HangingTcpWithdrawals {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn prefixd::bgp::FlowSpecReader> {
        Some(self)
    }
    fn peer_observer(&self) -> Option<&dyn prefixd::bgp::PeerObserver> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecWriter for HangingTcpWithdrawals {
    async fn announce(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<()> {
        self.inner.announce(rule, auth).await
    }
    async fn withdraw(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        turn: &prefixd::fence::Turn,
    ) -> prefixd::error::Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        self.deletes.fetch_add(1, SeqCst);
        if rule.nlri.protocol == Some(6) && self.hanging.load(SeqCst) {
            self.started.notify_one();
            std::future::pending::<()>().await;
        }
        self.inner.withdraw(rule, turn).await
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecReader for HangingTcpWithdrawals {
    async fn list_active(&self) -> prefixd::error::Result<Vec<prefixd::domain::FlowSpecRule>> {
        self.inner.list_active().await
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::PeerObserver for HangingTcpWithdrawals {
    async fn session_status(&self) -> prefixd::error::Result<Vec<prefixd::bgp::PeerStatus>> {
        self.inner.session_status().await
    }
}

/// A delete that times out is ambiguous, so the unban stops there: the
/// lifecycle mutex is held for one bounded attempt, not one per rule, and the
/// rest stay pending with their intents recorded. A resend of the same unban
/// reuses those targets and finishes them once the speaker answers, leaving a
/// mitigation banned in between. Time is paused, so the 3 s deadline elapses
/// without waiting. Negative controls: carrying on after a timeout attempts
/// the second delete too, and selecting again on the resend withdraws the
/// later mitigation.
#[tokio::test(start_paused = true)]
async fn an_ambiguous_delete_stops_the_unban_and_a_resend_finishes_it() {
    let (f, speaker) = hanging_fixture().await;
    let Fixture { app, repo, state } = f;
    let fnm = bearer(&repo.mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")));
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.81";
    let mut ids = Vec::new();
    for (id, vector) in [("s1", "syn_flood"), ("u1", "udp_flood")] {
        let (_, body) = send(
            &app,
            "/v1/events",
            auth,
            &with_vector(event("fastnetmon", victim, id), vector),
        )
        .await;
        ids.push(
            body["mitigation_id"]
                .as_str()
                .unwrap()
                .parse::<uuid::Uuid>()
                .unwrap(),
        );
    }
    let unban = with_vector(unban("fastnetmon", victim, "u-timeout"), "unknown");
    let (status, body) = send(&app, "/v1/events", auth, &unban).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        speaker.deletes.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the unban stopped at the timed-out delete"
    );
    let mut pending: Vec<_> = repo
        .pending_withdrawals(None)
        .await
        .unwrap()
        .into_iter()
        .map(|request| request.mitigation_id)
        .collect();
    pending.sort();
    let mut wanted = ids.clone();
    wanted.sort();
    assert_eq!(pending, wanted, "both intents are recorded");

    // A ban after the 503, of another rule, is not one of the unban's targets.
    state.playbooks.write().await.value =
        prefixd::config::Playbooks::from_yaml(VECTOR_PLAYBOOKS).unwrap();
    let (_, later) = send(
        &app,
        "/v1/events",
        auth,
        &with_vector(event("fastnetmon", victim, "i1"), "icmp_flood"),
    )
    .await;
    let later: uuid::Uuid = later["mitigation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{later}"))
        .parse()
        .unwrap();

    speaker
        .hanging
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = send(&app, "/v1/events", auth, &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    for id in ids {
        assert_eq!(
            repo.get_mitigation(id).await.unwrap().unwrap().status,
            MitigationStatus::Withdrawn
        );
    }
    assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert_eq!(
        repo.get_mitigation(later).await.unwrap().unwrap().status,
        MitigationStatus::Active,
        "the resend completed only the original targets"
    );
}

/// Every HMAC adapter's unban needs an event ID, so a replay of it reuses its
/// targets. Only that item is refused, with a per-item error, not the whole
/// payload. Negative controls: without the check the ID-less unban runs, and
/// refusing the whole payload answers 400.
#[tokio::test]
async fn an_hmac_unban_without_an_event_id_is_refused() {
    const SECRET: &str = "0123456789abcdef0123456789abcdef-unban";
    if !rerun_with(
        "an_hmac_unban_without_an_event_id_is_refused",
        &[("PREFIXD_WEBHOOK_TEST_SIGNED", SECRET)],
    ) {
        return;
    }
    let f = fixture(AuthMode::Credentials).await;
    f.state.correlation_config.write().await.webhook_adapters = vec![webhook_adapter(
        "signed",
        WebhookAuth::Hmac {
            secret_env: "PREFIXD_WEBHOOK_TEST_SIGNED".into(),
            header: "X-Signature-SHA256".into(),
            algorithm: "sha256".into(),
        },
    )];
    let body = json!({"ip": "203.0.113.82", "vector": "udp_flood", "action": "unban"});
    let signature = {
        use hmac::{KeyInit, Mac};
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(body.to_string().as_bytes());
        hex::encode(mac.finalize().into_bytes())
    };
    let response = f
        .app
        .clone()
        .oneshot(
            Request::post("/v1/signals/webhook/signed")
                .header("content-type", "application/json")
                .header("x-signature-sha256", signature)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(status, StatusCode::OK, "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["results"][0]["status"], "error", "{body}");
    assert!(
        body["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("an unban from an HMAC adapter needs fields.source_id"),
        "{body}"
    );
    assert_eq!(written(&f.repo).await, (0, 0, 0));
}

/// The ingest extractor refuses a principal that cannot hold a grant before
/// the body is parsed: malformed JSON from an Operator gets 403 and without a
/// credential 401, not a parse error. Negative control: checking the
/// principal after extraction answers the parse error.
#[tokio::test]
async fn ingest_routes_refuse_the_principal_before_parsing_the_body() {
    let f = fixture(AuthMode::Credentials).await;
    let operator = bearer(
        &f.repo
            .mint_token_for_test("automation", TokenScope::Operator, None),
    );
    for path in ["/v1/events", "/v1/events/batch", "/v1/signals/corroborator"] {
        for (auth, expected) in [
            (Some(operator.as_str()), StatusCode::FORBIDDEN),
            (None, StatusCode::UNAUTHORIZED),
        ] {
            let mut request = Request::post(path).header("content-type", "application/json");
            if let Some(auth) = auth {
                request = request.header("authorization", auth);
            }
            let response = f
                .app
                .clone()
                .oneshot(request.body(Body::from("{not json")).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path} {auth:?}");
        }
    }
}

/// The replay record is written before anything else: when that write fails
/// the unban answers 503 and records no intent, deletes nothing and stores no
/// event; a resend then withdraws. Negative control: carrying on past the
/// failed write records intent and withdraws.
#[tokio::test]
async fn an_unban_whose_record_cannot_be_stored_touches_nothing() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.84";
    let ids = ban_vectors(&f, auth, victim, &[("b-1", "udp_flood")]).await;
    let stored = written(&f.repo).await;

    f.repo
        .fail_unban_records
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &unban("fastnetmon", victim, "u-1"),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("storage unavailable"),
        "{body}"
    );
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert_eq!(live_for(&f.repo, victim).await.len(), 1);
    assert_eq!(written(&f.repo).await, stored);

    f.repo
        .fail_unban_records
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &unban("fastnetmon", victim, "u-1"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["mitigation_ids"], json!(ids), "{body}");
    assert!(live_for(&f.repo, victim).await.is_empty());
}

/// An unban whose outcome write fails still has its replay record, so a
/// resend withdraws the original targets and not a mitigation banned in
/// between, and fills the missing outcome. Negative control: storing the
/// targets with the outcome, after the deletes, as before, leaves the resend
/// nothing to withdraw.
#[tokio::test]
async fn a_resend_after_a_failed_outcome_write_withdraws_the_original_targets() {
    let (f, speaker) = failing_fixture("outcome-pop").await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.85";
    let ids = ban_vectors(
        &f,
        auth,
        victim,
        &[("s1", "syn_flood"), ("u1", "udp_flood")],
    )
    .await;

    f.repo
        .fail_event_outcomes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let unban = with_vector(unban("fastnetmon", victim, "ow-unban"), "unknown");
    let (status, body) = send(&f.app, "/v1/events", auth, &unban).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    f.state.playbooks.write().await.value =
        prefixd::config::Playbooks::from_yaml(VECTOR_PLAYBOOKS).unwrap();
    let later = ban_vectors(&f, auth, victim, &[("i1", "icmp_flood")]).await[0];

    *speaker.failure.lock().unwrap() = None;
    let (status, body) = send(&f.app, "/v1/events", auth, &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["mitigation_ids"], json!(ids), "{body}");
    for id in &ids {
        assert_eq!(
            f.repo.get_mitigation(*id).await.unwrap().unwrap().status,
            MitigationStatus::Withdrawn
        );
    }
    assert!(
        f.repo
            .get_mitigation(later)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );

    // Once outcomes can be written, a resend fills the missing one.
    f.repo
        .fail_event_outcomes
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = send(&f.app, "/v1/events", auth, &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let event_id: uuid::Uuid = body["event_id"].as_str().unwrap().parse().unwrap();
    let event = f
        .repo
        .list_events(&ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .find(|event| event.event_id == event_id)
        .unwrap();
    assert_eq!(
        event.outcome.outcome,
        prefixd::domain::EventOutcome::Withdrawn
    );
    assert_eq!(event.outcome.outcome_mitigation_ids, ids);
}

/// A request dropped while its delete hangs, after the replay record and the
/// intents were written, leaves the record behind: the resend withdraws the
/// original targets and not a mitigation banned in between. The drop happens
/// on a handshake from the speaker, not a timer. Negative control: storing the
/// targets only after the deletes leaves the resend nothing to withdraw.
#[tokio::test]
async fn a_resend_after_a_dropped_unban_withdraws_the_original_targets() {
    let (f, speaker) = hanging_fixture().await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.86";
    let ids = ban_vectors(
        &f,
        auth,
        victim,
        &[("s1", "syn_flood"), ("u1", "udp_flood")],
    )
    .await;

    let unban = with_vector(unban("fastnetmon", victim, "drop-unban"), "unknown");
    let request = {
        let app = f.app.clone();
        let unban = unban.clone();
        let fnm = fnm.clone();
        tokio::spawn(async move {
            send(
                &app,
                "/v1/events",
                Some(("authorization", fnm.as_str())),
                &unban,
            )
            .await
        })
    };
    speaker.started.notified().await;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());

    f.state.playbooks.write().await.value =
        prefixd::config::Playbooks::from_yaml(VECTOR_PLAYBOOKS).unwrap();
    let later = ban_vectors(&f, auth, victim, &[("i1", "icmp_flood")]).await[0];

    speaker
        .hanging
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = send(&f.app, "/v1/events", auth, &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["mitigation_ids"], json!(ids), "{body}");
    for id in &ids {
        assert_eq!(
            f.repo.get_mitigation(*id).await.unwrap().unwrap().status,
            MitigationStatus::Withdrawn
        );
    }
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert!(
        f.repo
            .get_mitigation(later)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
}

/// A target whose withdrawal intent is refused is not part of the unban: the
/// replay record keeps only the targets whose intent was recorded, and the
/// unban answers the refusal. Negative control: keeping the selected set
/// stores the refused target.
#[tokio::test]
async fn a_refused_target_stays_out_of_the_replay_record() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.87";
    let ids = ban_vectors(
        &f,
        auth,
        victim,
        &[("s1", "syn_flood"), ("u1", "udp_flood")],
    )
    .await;
    let (syn, udp) = (ids[0], ids[1]);
    // A second live owner of the SYN rule refuses its withdrawal intent; with
    // no stored event it is not the detector's, so the unban never selects it.
    let mut twin = f.repo.get_mitigation(syn).await.unwrap().unwrap();
    twin.mitigation_id = uuid::Uuid::new_v4();
    twin.triggering_event_id = uuid::Uuid::new_v4();
    f.repo.insert_mitigation(&twin).await.unwrap();

    let (status, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &with_vector(unban("fastnetmon", victim, "r-unban"), "unknown"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let record = f
        .repo
        .find_unban_replay("test-pop", "fastnetmon", "r-unban")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.target_ids, vec![udp]);
    assert_eq!(
        f.repo.get_mitigation(udp).await.unwrap().unwrap().status,
        MitigationStatus::Withdrawn
    );
    assert!(
        f.repo
            .get_mitigation(syn)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
}

/// A resend of an unban event ID must name the same victim: another victim is
/// a 409 and withdraws nothing, while another spelling of the same victim
/// reuses the record. Negative control: without the victim check the resend
/// answers 202.
#[tokio::test]
async fn a_resent_unban_for_another_victim_is_a_conflict() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let first = ban_vectors(&f, auth, "203.0.113.88", &[("b-1", "udp_flood")]).await;
    let (status, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &unban("fastnetmon", "203.0.113.88", "v-unban"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let other = ban_vectors(&f, auth, "203.0.113.89", &[("b-2", "udp_flood")]).await[0];

    let (status, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &unban("fastnetmon", "203.0.113.89", "v-unban"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("another victim"),
        "{body}"
    );
    assert!(
        f.repo
            .get_mitigation(other)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );

    let (status, body) = send(
        &f.app,
        "/v1/events",
        auth,
        &unban("fastnetmon", "203.0.113.88/32", "v-unban"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["mitigation_ids"], json!(first), "{body}");
}

/// A failed intent write rolls back the entire unban, including its replay
/// record and any earlier targets. A retry selects against current state.
#[tokio::test]
async fn an_unrecorded_intent_rolls_back_the_entire_unban() {
    let (f, speaker) = failing_fixture("atomic-unban-pop").await;
    *speaker.failure.lock().unwrap() = None;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.92";
    let ids = ban_vectors(
        &f,
        auth,
        victim,
        &[("s1", "syn_flood"), ("u1", "udp_flood")],
    )
    .await;
    assert!(!f.state.is_dry_run());
    assert_eq!(
        prefixd::bgp::FlowSpecReader::list_active(speaker.as_ref())
            .await
            .unwrap()
            .len(),
        2,
        "both bans reached the enforced mock speaker before the storage failure",
    );
    *f.repo.fail_withdrawal_begin.lock().unwrap() = Some(ids[1]);

    let unban = with_vector(unban("fastnetmon", victim, "store-unban"), "unknown");
    let (status, body) = send(&f.app, "/v1/events", auth, &unban).await;
    assert_eq!(
        speaker.deletes.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no speaker call precedes the complete intent transaction"
    );
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let record = f
        .repo
        .find_unban_replay("atomic-unban-pop", "fastnetmon", "store-unban")
        .await
        .unwrap();
    assert!(record.is_none(), "a partial unban is never committed");
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert_eq!(
        f.repo
            .list_live_by_victim_and_source(
                victim,
                "atomic-unban-pop",
                "fastnetmon",
                prefixd::db::LiveRules::All
            )
            .await
            .unwrap()
            .len(),
        2,
        "nothing was deleted"
    );

    *f.repo.fail_withdrawal_begin.lock().unwrap() = None;
    let (status, body) = send(&f.app, "/v1/events", auth, &unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["mitigation_ids"], json!(ids), "{body}");
    assert!(
        f.repo
            .list_live_by_victim_and_source(
                victim,
                "atomic-unban-pop",
                "fastnetmon",
                prefixd::db::LiveRules::All
            )
            .await
            .unwrap()
            .is_empty()
    );
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert_eq!(speaker.deletes.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// A failed storage read on the unban path is a 503 the script and adapters
/// retry, never a 500, and stores nothing: the replay lookup with an event
/// ID, and the live-mitigation read without one. Negative control: passing
/// the storage error through answers 500.
#[tokio::test]
async fn unban_storage_read_failures_are_retryable() {
    let f = fixture(AuthMode::Credentials).await;
    let fnm = bearer(
        &f.repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")),
    );
    let auth = Some(("authorization", fnm.as_str()));
    let victim = "203.0.113.93";
    ban_vectors(&f, auth, victim, &[("b-1", "udp_flood")]).await;
    let stored = written(&f.repo).await;
    f.repo
        .fail_unban_reads
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut without_id = unban("fastnetmon", victim, "x");
    without_id.as_object_mut().unwrap().remove("event_id");
    for body in [unban("fastnetmon", victim, "read-unban"), without_id] {
        let (status, response) = send(&f.app, "/v1/events", auth, &body).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{body}: {response}"
        );
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("storage unavailable"),
            "{response}"
        );
    }
    assert_eq!(written(&f.repo).await, stored);
    f.repo
        .fail_unban_reads
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(live_for(&f.repo, victim).await.len(), 1);
}

async fn shared_withdrawal_wait(path: &str) {
    let (f, _) = failing_fixture(if path == "/v1/events/batch" {
        "batch-wait"
    } else {
        "alerts-wait"
    })
    .await;
    let token = bearer(&f.repo.mint_token_for_test(
        "wait",
        TokenScope::Ingest,
        Some("alertmanager"),
    ));
    let auth = Some(("authorization", token.as_str()));
    let stuck = "203.0.113.81";
    let free = "203.0.113.82";
    let report =
        |victim: &str, id: &str| with_vector(event("alertmanager", victim, id), "syn_flood");
    let (status, _) = send(&f.app, "/v1/events", auth, &report(stuck, "seed")).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let remove = with_vector(unban("alertmanager", stuck, "remove"), "syn_flood");
    let (status, _) = send(&f.app, "/v1/events", auth, &remove).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let reports = [(stuck, "a"), (stuck, "b"), (stuck, "c"), (free, "d")];
    let payload = if path == "/v1/events/batch" {
        json!({"events": reports.map(|(victim, id)| report(victim, id))})
    } else {
        let mut notification = alertmanager(stuck, "a");
        notification["alerts"] = json!(reports.map(|(victim, id)| {
            let mut alert = alertmanager(victim, id);
            alert["alerts"][0]["labels"]["vector"] = "syn_flood".into();
            alert["alerts"][0].take()
        }));
        notification
    };
    let start = tokio::time::Instant::now();
    let (status, body) = send(&f.app, path, auth, &payload).await;
    let elapsed = start.elapsed().as_millis();
    assert!((3000..=3200).contains(&elapsed), "{elapsed} ms: {body}");
    assert_eq!(
        status,
        if path == "/v1/events/batch" {
            StatusCode::MULTI_STATUS
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        }
    );
    for i in 0..3 {
        assert_eq!(
            body["results"][i]["code"], "ban_admission_changed",
            "{body}"
        );
    }
    let admitted = f
        .repo
        .list_live_by_victim_and_source(
            free,
            &f.state.settings.pop,
            "alertmanager",
            prefixd::db::LiveRules::All,
        )
        .await
        .unwrap();
    assert_eq!(admitted.len(), 1, "{body}");
    assert_eq!(
        body["results"][3]["mitigation_id"],
        json!(admitted[0].mitigation_id),
        "{body}"
    );
}

#[tokio::test(start_paused = true)]
async fn batch_shares_one_withdrawal_wait() {
    shared_withdrawal_wait("/v1/events/batch").await;
}

#[tokio::test(start_paused = true)]
async fn alertmanager_shares_one_withdrawal_wait() {
    shared_withdrawal_wait("/v1/signals/alertmanager").await;
}

/// A new report that waits for a withdrawal is decided under the inventory of
/// its last look, so its customer comes from there too, also when it is gone.
#[tokio::test(start_paused = true)]
async fn customer_follows_the_inventory_that_decided_after_a_withdrawal_wait() {
    let (f, _) = failing_fixture("customer-wait").await;
    let token = bearer(&f.repo.mint_token_for_test(
        "wait",
        TokenScope::Ingest,
        Some("alertmanager"),
    ));
    let auth = Some(("authorization", token.as_str()));
    let victim = "203.0.113.84";
    let ban = |id: &str| with_vector(event("alertmanager", victim, id), "syn_flood");
    let (status, _) = send(&f.app, "/v1/events", auth, &ban("seed")).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let remove = with_vector(unban("alertmanager", victim, "remove"), "syn_flood");
    let (status, _) = send(&f.app, "/v1/events", auth, &remove).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // The pause ends the wait and stores the report.
    let report = ban("waiting");
    let ((status, body), ()) = tokio::join!(send(&f.app, "/v1/events", auth, &report), async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        *f.state.inventory.write().await = Inventory::new(vec![]);
        f.repo
            .set_automation(
                &f.state.settings.pop,
                true,
                "admin",
                Some("test"),
                None,
                None,
            )
            .await
            .unwrap();
    });
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "paused", "{body}");
    let stored = f
        .repo
        .find_ban_event_by_external_id("alertmanager", "waiting");
    assert_eq!(stored.await.unwrap().unwrap().customer_id, None);
}

// A failed withdrawal keeps the next episode retryable across every ban adapter.
async fn pending_ban_route_recovers(route: &str) {
    use std::sync::atomic::Ordering::SeqCst;
    let (f, speaker) = failing_fixture(&format!("pending-{route}")).await;
    if route == "webhook" {
        f.state.correlation_config.write().await.webhook_adapters[0].root_path =
            Some("$[*]".into());
    }
    let source = match route {
        "alertmanager" => "alertmanager",
        "webhook" => "radware",
        _ => "fastnetmon",
    };
    let token = bearer(
        &f.repo
            .mint_token_for_test("pending", TokenScope::Ingest, Some(source)),
    );
    let auth = Some(("authorization", token.as_str()));
    let victim = "203.0.113.81";
    let (_, original) = send(
        &f.app,
        "/v1/events",
        auth,
        &with_vector(event(source, victim, "original"), "syn_flood"),
    )
    .await;
    let original_id: uuid::Uuid = original["mitigation_id"].as_str().unwrap().parse().unwrap();
    let remove = with_vector(unban(source, victim, "remove-original"), "syn_flood");
    let (status, body) = send(&f.app, "/v1/events", auth, &remove).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let immutable = f
        .repo
        .pending_withdrawals(Some(&f.state.settings.pop))
        .await
        .unwrap()
        .into_iter()
        .find(|request| request.mitigation_id == original_id)
        .unwrap();
    let (path, payload) = match route {
        "alertmanager" => {
            let mut failed = alertmanager(victim, "pending-next");
            failed["alerts"][0]["labels"]["vector"] = "syn_flood".into();
            let mut success = alertmanager("203.0.113.82", "independent");
            success["alerts"][0]["labels"]["vector"] = "syn_flood".into();
            success["alerts"]
                .as_array_mut()
                .unwrap()
                .push(failed["alerts"][0].clone());
            ("/v1/signals/alertmanager", success)
        }
        "webhook" => (
            "/v1/signals/webhook/radware",
            json!([
                {"id":"independent", "ip":"203.0.113.82", "vector":"syn_flood", "score":0.9},
                {"id":"pending-next", "ip":victim, "vector":"syn_flood", "score":0.9}
            ]),
        ),
        "fastnetmon" => (
            "/v1/signals/fastnetmon",
            json!({
                "action":"ban", "ip":victim, "alert_scope":"host",
                "attack_details":{"attack_uuid":"pending-next", "incoming_tcp_pps":5000, "incoming_syn_tcp_pps":5000, "total_incoming_pps":5000}
            }),
        ),
        "batch" => (
            "/v1/events/batch",
            json!({"events":[with_vector(event(source, victim, "pending-next"), "syn_flood")]}),
        ),
        "direct" => (
            "/v1/events",
            with_vector(event(source, victim, "pending-next"), "syn_flood"),
        ),
        _ => unreachable!(),
    };
    let aggregate = matches!(route, "alertmanager" | "webhook");
    for _ in 0..2 {
        let (status, body) = send(&f.app, path, auth, &payload).await;
        let item = if aggregate {
            &body["results"][1]
        } else if route == "batch" {
            &body["results"][0]
        } else {
            &body
        };
        assert_eq!(item["code"], "ban_admission_changed", "{route}: {body}");
        if route == "batch" {
            assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
            assert_eq!(body["results"][0]["status"], "rejected", "{body}");
            assert!(
                body["results"][0]["error"]
                    .as_str()
                    .unwrap()
                    .contains("retry the event"),
                "{body}"
            );
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        }
        if aggregate {
            assert_eq!(body["processed"], 1, "{body}");
            assert_eq!(body["failed"], 1, "{body}");
            assert_eq!(body["results"][1]["status"], "error", "{body}");
        }
        assert_eq!(speaker.adds.load(SeqCst), if aggregate { 2 } else { 1 });
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        let pending = f
            .repo
            .pending_withdrawals(Some(&f.state.settings.pop))
            .await
            .unwrap()
            .into_iter()
            .find(|request| request.mitigation_id == original_id)
            .unwrap();
        assert_eq!(pending.operation_id, immutable.operation_id);
        assert_eq!(pending.rule_json, immutable.rule_json);
        assert_eq!(pending.actor, immutable.actor);
        assert_eq!(pending.reason, immutable.reason);
    }
    *speaker.failure.lock().unwrap() = None;
    let (status, body) = send(&f.app, "/v1/events", auth, &remove).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(speaker.deletes.load(SeqCst), 2);
    let (status, body) = send(&f.app, path, auth, &payload).await;
    assert_eq!(
        status,
        if aggregate {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        },
        "{body}"
    );
    if aggregate {
        assert_eq!(body["processed"], 2, "{body}");
        assert_eq!(body["failed"], 0, "{body}");
        assert_eq!(body["results"][0]["status"], "duplicate", "{body}");
    }
    let adds = speaker.adds.load(SeqCst);
    assert_eq!(adds, if aggregate { 3 } else { 2 });
    let (status, body) = send(&f.app, path, auth, &payload).await;
    assert_eq!(
        status,
        if aggregate {
            StatusCode::OK
        } else if route == "batch" {
            StatusCode::MULTI_STATUS
        } else {
            StatusCode::CONFLICT
        },
        "{body}"
    );
    assert_eq!(speaker.adds.load(SeqCst), adds);
    assert_eq!(speaker.deletes.load(SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn pending_ban_alertmanager_mixed_notification_recovers() {
    pending_ban_route_recovers("alertmanager").await;
}
#[tokio::test(start_paused = true)]
async fn pending_ban_webhook_mixed_notification_recovers() {
    pending_ban_route_recovers("webhook").await;
}
#[tokio::test(start_paused = true)]
async fn pending_ban_fastnetmon_recovers() {
    pending_ban_route_recovers("fastnetmon").await;
}
#[tokio::test(start_paused = true)]
async fn pending_ban_direct_recovers() {
    pending_ban_route_recovers("direct").await;
}
#[tokio::test(start_paused = true)]
async fn pending_ban_batch_recovers() {
    pending_ban_route_recovers("batch").await;
}

/// Every host ingest path reaches the same hold (ADR 036): the ban's rule stays
/// up with the deferral recorded, a resend answers the same, and once the hold
/// is off the same path withdraws at once.
#[tokio::test]
async fn every_unban_route_defers_inside_the_hold() {
    for hold in [60, 0] {
        for route in ["direct", "batch", "alertmanager", "fastnetmon", "webhook"] {
            let mut settings = settings(AuthMode::Credentials, "test-pop", 1);
            settings.timers.unban_hold_seconds = hold;
            let f = fixture_with(settings, Arc::new(MockRepository::new())).await;
            let source = match route {
                "alertmanager" => "alertmanager",
                "webhook" => "radware",
                _ => "fastnetmon",
            };
            let token = bearer(&f.repo.mint_token_for_test(
                "hold",
                TokenScope::Ingest,
                Some(source),
            ));
            let auth = Some(("authorization", token.as_str()));
            let victim = "203.0.113.90";
            let (path, ban, unban) = match route {
                "direct" => (
                    "/v1/events",
                    with_vector(event(source, victim, "b"), "syn_flood"),
                    with_vector(unban(source, victim, "u"), "syn_flood"),
                ),
                "batch" => (
                    "/v1/events/batch",
                    json!({"events": [with_vector(event(source, victim, "b"), "syn_flood")]}),
                    json!({"events": [with_vector(unban(source, victim, "u"), "syn_flood")]}),
                ),
                "alertmanager" => {
                    let mut firing = alertmanager(victim, "hold");
                    firing["alerts"][0]["labels"]["vector"] = "syn_flood".into();
                    let mut resolved = firing.clone();
                    resolved["alerts"][0]["status"] = "resolved".into();
                    ("/v1/signals/alertmanager", firing, resolved)
                }
                "fastnetmon" => {
                    let alert = |action: &str| {
                        json!({
                            "action": action, "ip": victim, "alert_scope": "host",
                            "attack_details": {
                                "attack_uuid": "hold", "incoming_tcp_pps": 5000,
                                "incoming_syn_tcp_pps": 5000, "total_incoming_pps": 5000,
                            }
                        })
                    };
                    ("/v1/signals/fastnetmon", alert("ban"), alert("unban"))
                }
                _ => {
                    let alert = |action: &str| {
                        json!({"id": action, "ip": victim, "vector": "syn_flood",
                            "score": 0.9, "action": action})
                    };
                    ("/v1/signals/webhook/radware", alert("ban"), alert("unban"))
                }
            };
            let result = |body: Value| match body.get("results") {
                Some(results) => results[0].clone(),
                None => body,
            };
            let (_, body) = send(&f.app, path, auth, &ban).await;
            let banned = result(body);
            let id: uuid::Uuid = banned["mitigation_id"]
                .as_str()
                .unwrap_or_else(|| panic!("{route}: {banned}"))
                .parse()
                .unwrap();
            let expected = if hold > 0 {
                "unban_deferred"
            } else {
                "withdrawn"
            };
            let mut first = None;
            for _ in 0..2 {
                let (status, body) = send(&f.app, path, auth, &unban).await;
                assert!(status.is_success(), "{route}: {status} {body}");
                let answer = result(body);
                assert_eq!(answer["status"], expected, "{route}: {answer}");
                assert_eq!(answer["mitigation_id"], id.to_string(), "{route}: {answer}");
                let row = f.repo.get_mitigation(id).await.unwrap().unwrap();
                assert_eq!(row.is_active(), hold > 0, "{route}");
                assert_eq!(row.deferred_by.is_some(), hold > 0, "{route}");
                if hold > 0 {
                    assert_eq!(
                        Some(row.expires_at),
                        row.effective_unban_hold_until(),
                        "{route}"
                    );
                }
                assert_eq!(*first.get_or_insert(row.clone()), row, "{route}");
            }
        }
    }
}

const MATCHERS: &str = r#"
playbooks:
  - name: sized
    match: {vector: udp_flood, source: SOURCE, customer_id: bound, min_pps: 1000, min_bps: 1000}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 120}]
  - name: prefix-sized
    match: {vector: udp_flood, scope: prefix, source: SOURCE, customer_id: bound, min_pps: 1000}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 120}]
"#;

fn sized_routes(
    victim: &str,
    size: Option<i64>,
    id: &str,
) -> Vec<(&'static str, Value, &'static str)> {
    let mut plain = event("fastnetmon", victim, id);
    // A detector's own labels are evidence, never identity.
    plain["raw_details"] =
        json!({"source": "radware", "customer_id": "bound", "service_id": "svc"});
    let mut batched = plain.clone();
    batched["event_id"] = format!("{id}-batch").into();
    let mut native = fastnetmon(victim, &format!("{id}-fnm"), "host");
    native["customer_id"] = "bound".into();
    let mut alert = alertmanager(victim, &format!("{id}-am"));
    alert["alerts"][0]["labels"]["customer_id"] = "bound".into();
    let mut hook = json!({"id": format!("{id}-hook"), "ip": victim, "vector": "udp_flood",
        "score": 0.9, "customer_id": "bound"});
    let details = native["attack_details"].as_object_mut().unwrap();
    details.remove("total_incoming_pps");
    details.remove("total_incoming_traffic_bits");
    if let Some(size) = size {
        for body in [&mut plain, &mut batched, &mut hook] {
            body["pps"] = size.into();
            body["bps"] = size.into();
        }
        native["attack_details"]["total_incoming_pps"] = size.into();
        native["attack_details"]["total_incoming_traffic_bits"] = size.into();
        alert["alerts"][0]["annotations"] =
            json!({"pps": size.to_string(), "bps": size.to_string()});
    }
    vec![
        ("/v1/events", plain, "fastnetmon"),
        (
            "/v1/events/batch",
            json!({"events": [batched]}),
            "fastnetmon",
        ),
        ("/v1/signals/fastnetmon", native, "fastnetmon"),
        ("/v1/signals/alertmanager", alert, "alertmanager"),
        ("/v1/signals/webhook/radware", hook, "radware"),
    ]
}

/// Every ban route feeds the matchers the token's source, the inventory's
/// customer and the event's own size. Each seeded mismatch leaves the event
/// without a playbook, and a customer label from the detector changes nothing.
#[tokio::test]
async fn every_ban_route_selects_by_bound_source_inventory_and_size() {
    for victim in ["203.0.113.10", "2001:db8::10"] {
        for route in 0..5 {
            let (path, _, source) = sized_routes(victim, None, "x").swap_remove(route);
            for (case, wanted_source, customer, size, selected) in [
                ("match", source, "bound", Some(1000), true),
                ("below", source, "bound", Some(999), false),
                ("missing", source, "bound", None, false),
                ("source", "heavy", "bound", Some(1000), false),
                ("customer", source, "someone-else", Some(1000), false),
            ] {
                let f = fixture(AuthMode::Credentials).await;
                {
                    let mut config = f.state.correlation_config.write().await;
                    let fields = &mut config.webhook_adapters[0].fields;
                    fields.pps = Some("$.pps".into());
                    fields.bps = Some("$.bps".into());
                }
                f.state.playbooks.write().await.value =
                    Playbooks::from_yaml(&MATCHERS.replace("SOURCE", wanted_source)).unwrap();
                // The labels in the bodies still say "bound".
                *f.state.inventory.write().await = Inventory::new(vec![Customer {
                    customer_id: customer.into(),
                    name: "Matchers".into(),
                    prefixes: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
                    services: vec![],
                }]);
                let token = f
                    .repo
                    .mint_token_for_test("bound", TokenScope::Ingest, Some(source));
                let (_, body, _) = sized_routes(victim, size, case).swap_remove(route);
                let (status, answer) = send(
                    &f.app,
                    path,
                    Some(("authorization", &bearer(&token))),
                    &body,
                )
                .await;
                assert!(status.is_success(), "{path} {case}: {status} {answer}");
                let (events, mitigations, _) = written(&f.repo).await;
                assert_eq!(events, 1, "{victim} {path} {case}: {answer}");
                assert_eq!(
                    mitigations,
                    usize::from(selected),
                    "{victim} {path} {case}: {answer}"
                );
                if selected {
                    let list = prefixd::db::MitigationListParams {
                        limit: 1,
                        ..Default::default()
                    };
                    let rows = f.repo.list_mitigations(None, None, None, None, &list).await;
                    let row = rows.unwrap().remove(0);
                    let matched = row
                        .policy_record()
                        .unwrap()
                        .selection
                        .matched
                        .clone()
                        .unwrap();
                    assert_eq!(matched.source.as_deref(), Some(source));
                    assert_eq!(matched.customer_id.as_deref(), Some("bound"));
                    assert_eq!(matched.pps.unwrap().actual, 1000);
                    assert_eq!(matched.bps.unwrap().minimum, 1000);
                }
            }
        }
    }
}

/// The source a token is bound to is the one matched. Claiming the source a
/// playbook wants is refused before policy, and naming it anywhere else in the
/// body has no effect.
#[tokio::test]
async fn a_sender_cannot_claim_the_source_a_playbook_matches() {
    let f = fixture(AuthMode::Credentials).await;
    f.state.playbooks.write().await.value =
        Playbooks::from_yaml(&MATCHERS.replace("SOURCE", "fastnetmon")).unwrap();
    let token = bearer(
        &f.repo
            .mint_token_for_test("heavy", TokenScope::Ingest, Some("heavy")),
    );
    let mut body = event("fastnetmon", "203.0.113.10", "spoof");
    body["pps"] = 5000.into();
    body["bps"] = 5000.into();
    let (status, answer) = send(&f.app, "/v1/events", Some(("authorization", &token)), &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(written(&f.repo).await.0, 0);
    body["source"] = "heavy".into();
    body["raw_details"] = json!({"source": "fastnetmon", "detector": "fastnetmon"});
    let (status, answer) = send(&f.app, "/v1/events", Some(("authorization", &token)), &body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "accepted_no_playbook", "{answer}");
    assert_eq!(written(&f.repo).await.1, 0);
}

/// Prefix events use the same matchers, and an Operator's manual mitigation
/// uses none.
#[tokio::test]
async fn prefix_events_use_the_matchers_and_manual_mitigations_do_not() {
    for (wanted, size, selected) in [
        ("fastnetmon", Some(1000), true),
        ("fastnetmon", None, false),
        ("heavy", Some(1000), false),
    ] {
        let mut settings = settings(AuthMode::Credentials, "test-pop", 1);
        settings.guardrails.allow_detector_prefix = true;
        settings.guardrails.detector_prefix_sources = vec!["fastnetmon".into()];
        settings.guardrails.dst_prefix_minlen = 24;
        let f = fixture_with(settings, Arc::new(MockRepository::new())).await;
        f.state.playbooks.write().await.value =
            Playbooks::from_yaml(&MATCHERS.replace("SOURCE", wanted)).unwrap();
        let token = bearer(&f.repo.mint_token_for_test(
            "t",
            TokenScope::Ingest,
            Some("fastnetmon"),
        ));
        let mut body = event("fastnetmon", "203.0.113.0/24", "carpet");
        body["pps"] = size.into();
        let (status, answer) =
            send(&f.app, "/v1/events", Some(("authorization", &token)), &body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(answer["mitigation_id"].is_string(), selected, "{answer}");

        let operator = login(&f.app, &f.repo, "ops", OperatorRole::Operator).await;
        for victim in ["203.0.113.77", "2001:db8::77"] {
            let (status, manual) = send(
                &f.app,
                "/v1/mitigations",
                Some(("cookie", &operator)),
                &json!({"operator_id": "ops", "reason": "manual", "victim_ip": victim,
                    "protocol": "udp", "dst_ports": [53], "action": "police",
                    "rate_bps": 1000000, "ttl_seconds": 120}),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{manual}");
            assert!(manual.get("policy_decision").is_none(), "{manual}");
        }
    }
}
