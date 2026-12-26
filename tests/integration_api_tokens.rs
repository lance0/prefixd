//! Scoped API tokens at the HTTP boundary (ADR 034): credential precedence,
//! scopes, management, POP binding, every auth mode and secret exposure. These
//! use the mock repository; the PostgreSQL paths are in integration_postgres.rs.

mod common;
#[path = "integration_api_tokens/heartbeat.rs"]
mod heartbeat;

use argon2::{Argon2, PasswordHasher};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use prefixd::AppState;
use prefixd::bgp::MockAnnouncer;
use prefixd::config::{AuthMode, OperationMode};
use prefixd::db::{ListParams, MockRepository, RepositoryTrait};
use prefixd::domain::{OperatorRole, TokenScope};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use tower_sessions::MemoryStore;
use utoipa::OpenApi;

const PASSWORD: &str = "api-token-test-password";

struct Fixture {
    app: Router,
    repo: Arc<MockRepository>,
    state: Arc<AppState>,
}

fn state(mode: AuthMode, pop: &str, repo: Arc<MockRepository>) -> Arc<AppState> {
    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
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
    if mode == AuthMode::Credentials {
        // One watched source so the heartbeat route reaches past acceptance
        // for an ingest token; the other modes refuse the route before auth.
        settings.correlation.sources.insert(
            "fastnetmon".into(),
            prefixd::correlation::SourceConfig {
                heartbeat_interval_seconds: Some(60),
                ..Default::default()
            },
        );
    }
    AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
}

fn fixture(mode: AuthMode) -> Fixture {
    let repo = Arc::new(MockRepository::new());
    let state = state(mode, "test-pop", repo.clone());
    let app =
        prefixd::api::create_test_router_with_session_store(state.clone(), MemoryStore::default());
    Fixture { app, repo, state }
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (StatusCode, HeaderMap, String) {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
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
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn login(app: &Router, repo: &MockRepository, username: &str, role: OperatorRole) -> String {
    let hash = Argon2::default()
        .hash_password_with_salt(PASSWORD.as_bytes(), b"api-token-tests")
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

#[tokio::test]
async fn doctor_refuses_stale_auth_hash_without_flushing_the_session() {
    use tower_sessions::{SessionStore, session::Id};
    let repo = Arc::new(MockRepository::new());
    let store = MemoryStore::default();
    let app = prefixd::api::create_test_router_with_session_store(
        state(AuthMode::Credentials, "test-pop", repo.clone()),
        store.clone(),
    );
    let cookie = login(&app, &repo, "changed-password", OperatorRole::Viewer).await;
    let id: Id = cookie.strip_prefix("id=").unwrap().parse().unwrap();
    let mut record = store.load(&id).await.unwrap().unwrap();
    record.data.get_mut("axum-login.data").unwrap()["auth_hash"] = json!([0]);
    store.save(&record).await.unwrap();
    let headers = [("cookie", cookie.as_str())];
    let (status, response, _) = send(&app, "GET", "/v1/doctor", &headers, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!response.contains_key("set-cookie"));
    assert_eq!(store.load(&id).await.unwrap().unwrap().data, record.data);
    // A normal route still sees and invalidates that same stale session.
    assert_eq!(
        send(&app, "GET", "/v1/health/detail", &headers, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert!(store.load(&id).await.unwrap().is_none());
}

#[tokio::test]
async fn doctor_authentication_is_local_and_does_not_stamp_tokens() {
    let path = "/v1/doctor";
    for mode in [AuthMode::None, AuthMode::Mtls] {
        let f = fixture(mode);
        let (status, _, body) = send(&f.app, "GET", path, &[], None).await;
        assert_eq!(status, StatusCode::OK);
        let report: prefixd::doctor::DoctorReport = serde_json::from_str(&body).unwrap();
        assert_eq!(report.pop, "test-pop");
    }
    let f = fixture(AuthMode::Credentials);
    let viewer = login(&f.app, &f.repo, "doctor-viewer", OperatorRole::Viewer).await;
    let operator = bearer(
        &f.repo
            .mint_token_for_test("doctor", TokenScope::Operator, None),
    );
    let ingest = bearer(&f.repo.mint_token_for_test(
        "detector",
        TokenScope::Ingest,
        Some("fastnetmon"),
    ));
    let (_, other) = prefixd::auth::token::create(
        f.repo.as_ref(),
        prefixd::auth::token::NewToken {
            name: "doctor-other".into(),
            scope: TokenScope::Admin,
            source: None,
            pop: Some("another-pop".into()),
            expires_at: None,
        },
        "admin",
        &prefixd::domain::AccessWriter::LocalCli,
        jiff::Timestamp::now(),
    )
    .await
    .unwrap();
    let other = bearer(&other);
    for (headers, expected) in [
        (vec![], StatusCode::UNAUTHORIZED),
        (vec![("cookie", viewer.as_str())], StatusCode::OK),
        (vec![("authorization", operator.as_str())], StatusCode::OK),
        (
            vec![
                ("authorization", ingest.as_str()),
                ("cookie", viewer.as_str()),
            ],
            StatusCode::FORBIDDEN,
        ),
        (
            vec![("authorization", other.as_str())],
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (status, response, body) = send(&f.app, "GET", path, &headers, None).await;
        assert_eq!(status, expected);
        assert!(response.get("set-cookie").is_none());
        assert_eq!(body.contains("schema_version"), status == StatusCode::OK);
        assert!(!body.contains(operator.trim_start_matches("Bearer ")));
    }
    tokio::task::yield_now().await;
    assert!(
        f.repo
            .list_api_tokens(None)
            .await
            .unwrap()
            .iter()
            .all(|t| t.last_used_at.is_none())
    );
    let spec = prefixd::api::ApiDoc::openapi();
    assert!(spec.paths.paths[path].get.is_some());
}

#[tokio::test]
async fn outgoing_report_needs_a_viewer_of_this_pop() {
    let path = "/v1/reports/outgoing";
    for mode in [AuthMode::None, AuthMode::Mtls] {
        let (status, _, body) = send(&fixture(mode).app, "GET", path, &[], None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let f = fixture(AuthMode::Credentials);
    let mut allowed = Vec::new();
    for (name, role) in [
        ("out-viewer", OperatorRole::Viewer),
        ("out-operator", OperatorRole::Operator),
        ("out-admin", OperatorRole::Admin),
    ] {
        allowed.push(("cookie", login(&f.app, &f.repo, name, role).await));
    }
    let token = async |name: &str, scope, source: Option<&str>, pop: Option<&str>| {
        let request = prefixd::auth::token::NewToken {
            name: name.into(),
            scope,
            source: source.map(Into::into),
            pop: pop.map(Into::into),
            expires_at: None,
        };
        let created = prefixd::auth::token::create(
            f.repo.as_ref(),
            request,
            "admin",
            &prefixd::domain::AccessWriter::LocalCli,
            jiff::Timestamp::now(),
        );
        ("authorization", bearer(&created.await.unwrap().1))
    };
    for (name, scope) in [
        ("operator", TokenScope::Operator),
        ("admin", TokenScope::Admin),
    ] {
        allowed.push(token(name, scope, None, None).await);
        allowed.push(token(&format!("{name}-here"), scope, None, Some("test-pop")).await);
    }
    let ingest = token("ingest", TokenScope::Ingest, Some("fastnetmon"), None).await;
    let elsewhere = token("elsewhere", TokenScope::Admin, None, Some("another-pop")).await;

    let get = async |headers: &[(&str, &str)]| send(&f.app, "GET", path, headers, None).await;
    for (header, value) in &allowed {
        let (status, _, body) = get(&[(*header, value)]).await;
        assert_eq!(status, StatusCode::OK, "{header}: {body}");
        assert!(body.contains("\"senders\":[]"), "{body}");
    }
    let garbage = ("authorization", "Bearer prefixd_wrong".to_string());
    for (credential, expected) in [
        (None, "authentication_required"),
        (Some(&garbage), "invalid_token"),
        (Some(&ingest), "ingest_token_forbidden"),
        (Some(&elsewhere), "token_pop_mismatch"),
    ] {
        let headers: Vec<_> = (credential.iter()).map(|(h, v)| (*h, v.as_str())).collect();
        let (status, _, body) = get(&headers).await;
        let refused = match expected {
            "authentication_required" | "invalid_token" => StatusCode::UNAUTHORIZED,
            _ => StatusCode::FORBIDDEN,
        };
        assert_eq!(status, refused, "{body}");
        assert!(body.contains(&format!("\"code\":\"{expected}\"")), "{body}");
        assert!(!body.contains("senders"), "{body}");
    }
}

/// The routes an ingest token reaches (ADR 034 §3 and ADR 047).
const INGEST_ROUTES: [(&str, &str); 7] = [
    ("post", "/v1/events"),
    ("post", "/v1/events/batch"),
    ("post", "/v1/signals/fastnetmon"),
    ("post", "/v1/signals/alertmanager"),
    ("post", "/v1/signals/webhook/{name}"),
    ("post", "/v1/signals/corroborator"),
    ("post", "/v1/detectors/heartbeat"),
];

/// Send a JSON request whose body records whether anything read it.
async fn send_watched(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, bool) {
    let read = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = read.clone();
    let body = Body::from_stream(futures_util::stream::once(async move {
        seen.store(true, std::sync::atomic::Ordering::SeqCst);
        // Not valid JSON, so no handler can act on it.
        Ok::<_, std::io::Error>("{")
    }));
    let mut request = Request::builder()
        .method(method.to_uppercase().as_str())
        .uri(path)
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let read = read.load(std::sync::atomic::Ordering::SeqCst);
    (response.status(), read)
}

/// Operations that take a body and need an operator-equivalent principal get
/// 401 without a credential before the body is read (ADR 035 §13). A valid
/// credential, and a mode that needs none here, reads it. A new documented
/// route with a body joins this sweep automatically.
#[tokio::test]
async fn a_missing_credential_is_refused_before_the_body_is_read() {
    let doc = serde_json::to_value(prefixd::api::ApiDoc::openapi()).unwrap();
    let mut operations = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            if operation["requestBody"].is_object() && path != "/v1/auth/login" {
                let concrete = path
                    .replace("{id}", "00000000-0000-0000-0000-000000000000")
                    .replace("{name}", "fnm-pop1")
                    .replace("{profile}", "a");
                let ingest = INGEST_ROUTES.contains(&(method.as_str(), path.as_str()));
                // Webhook adapters authenticate the whole body.
                if path != "/v1/signals/webhook/{name}" {
                    operations.push((method.clone(), concrete, ingest));
                }
            }
        }
    }
    assert!(operations.iter().any(|(method, path, ingest)| {
        !ingest
            && method == "post"
            && path == "/v1/mitigations/00000000-0000-0000-0000-000000000000/upstreams"
    }));
    assert_eq!(
        operations.iter().filter(|o| o.2).count(),
        6,
        "{operations:#?}"
    );

    let credentials = fixture(AuthMode::Credentials);
    let admin = credentials
        .repo
        .mint_token_for_test("admin", TokenScope::Admin, None);
    let session = login(
        &credentials.app,
        &credentials.repo,
        "root",
        OperatorRole::Admin,
    )
    .await;
    let (admin, unknown) = (bearer(&admin), bearer("prefixd_unknown"));
    let (none, mtls) = (fixture(AuthMode::None), fixture(AuthMode::Mtls));
    let mut wrong = Vec::new();
    for (method, path, _) in &operations {
        for (case, app, headers, allowed) in [
            ("no credential", &credentials.app, vec![], false),
            (
                "an unknown token",
                &credentials.app,
                vec![("authorization", unknown.as_str())],
                false,
            ),
            (
                "a session cookie that is not signed in",
                &credentials.app,
                vec![("cookie", "id=unknown")],
                false,
            ),
            (
                "an Admin token",
                &credentials.app,
                vec![("authorization", admin.as_str())],
                true,
            ),
            (
                "an Admin session",
                &credentials.app,
                vec![("cookie", session.as_str())],
                true,
            ),
            ("mode none", &none.app, vec![], true),
            ("mode mtls", &mtls.app, vec![], true),
        ] {
            let (status, read) = send_watched(app, method, path, &headers).await;
            if path.as_str() == "/v1/detectors/heartbeat" {
                // The heartbeat route checks mode, token and watch before the
                // body. None of these credentials is a watched ingest token.
                let expected = match case {
                    "no credential"
                    | "an unknown token"
                    | "a session cookie that is not signed in"
                    | "an Admin session" => StatusCode::UNAUTHORIZED,
                    _ => StatusCode::FORBIDDEN,
                };
                if read || status != expected {
                    wrong.push(format!(
                        "{case}: {method} {path}: {status}, read={read}, expected {expected}"
                    ));
                }
                continue;
            }
            let refused = status == StatusCode::UNAUTHORIZED;
            if read != allowed || refused == allowed {
                wrong.push(format!("{case}: {method} {path}: {status}, read={read}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    let unwatched = bearer(&credentials.repo.mint_token_for_test(
        "unwatched",
        TokenScope::Ingest,
        Some("unwatched"),
    ));
    let headers = [("authorization", unwatched.as_str())];
    assert_eq!(
        send_watched(
            &credentials.app,
            "post",
            "/v1/detectors/heartbeat",
            &headers
        )
        .await,
        (StatusCode::FORBIDDEN, false)
    );
}

/// Every documented `/v1` operation refuses an ingest token with 403 before it
/// reads the body, except the ingest routes, the public liveness and readiness
/// routes, the WebSocket feed, and the session routes. The OpenAPI test proves
/// the document lists every routed operation, so a new route joins this sweep
/// automatically.
#[tokio::test]
async fn ingest_tokens_reach_only_the_ingest_routes() {
    let fixture = fixture(AuthMode::Credentials);
    let token =
        fixture
            .repo
            .mint_token_for_test("fnm-pop1", TokenScope::Ingest, Some("fastnetmon"));
    let authorization = bearer(&token);
    let doc = serde_json::to_value(prefixd::api::ApiDoc::openapi()).unwrap();
    let mut swept = 0;
    for (path, item) in doc["paths"].as_object().unwrap() {
        if !path.starts_with("/v1/")
            || matches!(path.as_str(), "/v1/health" | "/v1/ready" | "/v1/ws/feed")
            || path.starts_with("/v1/auth/")
        {
            continue;
        }
        for method in item.as_object().unwrap().keys() {
            if !["get", "post", "put", "delete"].contains(&method.as_str())
                || INGEST_ROUTES.contains(&(method.as_str(), path.as_str()))
            {
                continue;
            }
            let concrete = path
                .replace("{id}", "00000000-0000-0000-0000-000000000000")
                .replace("{prefix}", "192.0.2.1%2F32")
                .replace("{ip}", "203.0.113.10")
                .replace("{name}", "fnm-pop1")
                .replace("{profile}", "a");
            let body = (method != "get").then(|| json!({}));
            let (status, _, response) = send(
                &fixture.app,
                &method.to_uppercase(),
                &concrete,
                &[("authorization", &authorization)],
                body.as_ref(),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{method} {path} must refuse an ingest token: {response}"
            );
            swept += 1;
        }
    }
    assert!(swept > 50, "the sweep covered only {swept} operations");
    // Nothing was written by any refused request.
    assert!(
        fixture
            .repo
            .list_audit(&ListParams {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap()
            .is_empty()
    );

    // Control: a token bound to each route's source reaches every ingest route
    // past authentication.
    let alertmanager = bearer(&fixture.repo.mint_token_for_test(
        "am-pop1",
        TokenScope::Ingest,
        Some("alertmanager"),
    ));
    let event = json!({
        "source": "fastnetmon", "victim_ip": "203.0.113.10", "vector": "udp_flood",
        "timestamp": jiff::Timestamp::now(), "pps": 50000, "top_dst_ports": [53],
        "confidence": 0.9, "event_id": "ingest-sweep"
    });
    let corroborator = json!({"source": "fastnetmon"});
    let fnm = json!({"action": "ban", "ip": "203.0.113.11"});
    let alerts = json!({"alerts": []});
    for (path, body, authorization) in [
        ("/v1/events", &event, &authorization),
        (
            "/v1/events/batch",
            &json!({"events": [event.clone()]}),
            &authorization,
        ),
        ("/v1/signals/fastnetmon", &fnm, &authorization),
        ("/v1/signals/alertmanager", &alerts, &alertmanager),
        ("/v1/signals/corroborator", &corroborator, &authorization),
        ("/v1/detectors/heartbeat", &json!({}), &authorization),
    ] {
        let (status, _, response) = send(
            &fixture.app,
            "POST",
            path,
            &[("authorization", authorization)],
            Some(body),
        )
        .await;
        assert!(
            ![StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&status),
            "{path}: {status} {response}"
        );
    }
}

#[tokio::test]
async fn audit_filters_preserve_database_wide_operator_access() {
    use prefixd::observability::{ActorType, AuditEntry};
    for mode in [AuthMode::None, AuthMode::Mtls, AuthMode::Credentials] {
        let f = fixture(mode);
        let entry = AuditEntry::new(
            ActorType::Operator,
            Some("alice".into()),
            "create",
            Some("mitigation"),
            Some("external".into()),
            json!({"pop":"another-pop"}),
        );
        f.repo.insert_audit(&entry).await.unwrap();
        let mut cases = Vec::new();
        if mode == AuthMode::Credentials {
            cases.push((vec![], StatusCode::UNAUTHORIZED));
            for (name, role, expected) in [
                ("reader", OperatorRole::Viewer, StatusCode::FORBIDDEN),
                ("writer", OperatorRole::Operator, StatusCode::OK),
                ("owner", OperatorRole::Admin, StatusCode::OK),
            ] {
                cases.push((
                    vec![("cookie", login(&f.app, &f.repo, name, role).await)],
                    expected,
                ));
            }
            for (name, scope, source, pop, expected) in [
                (
                    "detector",
                    TokenScope::Ingest,
                    Some("fastnetmon"),
                    None,
                    StatusCode::FORBIDDEN,
                ),
                (
                    "operator-token",
                    TokenScope::Operator,
                    None,
                    None,
                    StatusCode::OK,
                ),
                ("admin-token", TokenScope::Admin, None, None, StatusCode::OK),
                (
                    "elsewhere",
                    TokenScope::Admin,
                    None,
                    Some("another-pop"),
                    StatusCode::FORBIDDEN,
                ),
            ] {
                let (_, secret) = prefixd::auth::token::create(
                    f.repo.as_ref(),
                    prefixd::auth::token::NewToken {
                        name: name.into(),
                        scope,
                        source: source.map(Into::into),
                        pop: pop.map(Into::into),
                        expires_at: None,
                    },
                    "admin",
                    &prefixd::domain::AccessWriter::LocalCli,
                    jiff::Timestamp::now(),
                )
                .await
                .unwrap();
                cases.push((vec![("authorization", bearer(&secret))], expected));
            }
        } else {
            cases.push((vec![], StatusCode::OK));
        }
        for (headers, expected) in cases {
            let headers: Vec<_> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let mut denied = None;
            for query in [
                "",
                "?include_actions=true&action=create&actor_id=alice",
                "?include_actions=true&q=absent",
            ] {
                let (status, _, text) =
                    send(&f.app, "GET", &format!("/v1/audit{query}"), &headers, None).await;
                assert_eq!(status, expected, "{mode:?}: {query}");
                for (_, value) in &headers {
                    assert!(!text.contains(value.trim_start_matches("Bearer ")));
                }
                if status == StatusCode::OK {
                    let data: Value = serde_json::from_str(&text).unwrap();
                    let found = data["entries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row["audit_id"] == json!(entry.audit_id));
                    assert_eq!(found, !query.contains("absent"));
                    if !query.is_empty() {
                        assert!(
                            data["actions"]
                                .as_array()
                                .unwrap()
                                .contains(&json!("create"))
                        );
                    }
                } else {
                    assert!(!text.contains("external") && !text.contains("actions"));
                    assert_eq!(denied.get_or_insert_with(|| text.clone()), &text);
                }
            }
        }
    }
}

/// An ingest token cannot read data or create or withdraw manual rules; an
/// operator token still can.
#[tokio::test]
async fn ingest_tokens_cannot_read_or_manage_rules_while_operator_tokens_can() {
    let fixture = fixture(AuthMode::Credentials);
    let ingest = bearer(&fixture.repo.mint_token_for_test(
        "fnm-ingest",
        TokenScope::Ingest,
        Some("fastnetmon"),
    ));
    let operator = bearer(&fixture.repo.mint_token_for_test(
        "automation",
        TokenScope::Operator,
        None,
    ));
    let rule = json!({"victim_ip": "203.0.113.10", "protocol": "udp", "dst_ports": [53],
        "action": "discard", "ttl_seconds": 120, "reason": "manual rule"});
    let (status, _, _) = send(
        &fixture.app,
        "POST",
        "/v1/mitigations",
        &[("authorization", &ingest)],
        Some(&rule),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, created) = send(
        &fixture.app,
        "POST",
        "/v1/mitigations",
        &[("authorization", &operator)],
        Some(&rule),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = serde_json::from_str::<Value>(&created).unwrap()["mitigation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for (method, path) in [
        ("GET", "/v1/mitigations".to_string()),
        ("GET", format!("/v1/mitigations/{id}")),
        ("GET", "/v1/events".to_string()),
        ("GET", "/v1/audit".to_string()),
    ] {
        let (status, _, _) = send(
            &fixture.app,
            method,
            &path,
            &[("authorization", &ingest)],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        let (status, _, _) = send(
            &fixture.app,
            method,
            &path,
            &[("authorization", &operator)],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    let withdraw = json!({"reason": "done"});
    let path = format!("/v1/mitigations/{id}/withdraw");
    let (status, _, refusal) = send(
        &fixture.app,
        "POST",
        &path,
        &[("authorization", &ingest)],
        Some(&withdraw),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let refusal: Value = serde_json::from_str(&refusal).unwrap();
    assert_eq!(refusal["code"], "ingest_token_forbidden");
    assert_eq!(refusal["withdrawal"], "not_saved");
    assert!(!refusal.to_string().contains(&ingest));
    let (status, _, body) = send(
        &fixture.app,
        "POST",
        &path,
        &[("authorization", &operator)],
        Some(&withdraw),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A 58-character token name is the longest whose actor ID, `token:<name>`,
/// fits every Operator mutation's 64-character actor check. Each mutation
/// succeeds and is audited under that actor; a 59-character name is refused at
/// creation.
#[tokio::test]
async fn the_longest_token_name_passes_every_operator_mutation() {
    let fixture = fixture(AuthMode::Credentials);
    let admin = login(
        &fixture.app,
        &fixture.repo,
        "token-admin",
        OperatorRole::Admin,
    )
    .await;
    let name = "a".repeat(58);
    let (status, _, created) = send(
        &fixture.app,
        "POST",
        "/v1/tokens",
        &[("cookie", &admin)],
        Some(&json!({"name": name, "scope": "admin"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let token = bearer(
        serde_json::from_str::<Value>(&created).unwrap()["token"]
            .as_str()
            .unwrap(),
    );
    let (status, _, refused) = send(
        &fixture.app,
        "POST",
        "/v1/tokens",
        &[("cookie", &admin)],
        Some(&json!({"name": "a".repeat(59), "scope": "admin"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    let baseline: Vec<uuid::Uuid> = fixture
        .repo
        .list_audit(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.audit_id)
        .collect();
    let auth = [("authorization", token.as_str())];
    let actor = format!("token:{name}");
    assert_eq!(actor.len(), 64);

    let mut ids = Vec::new();
    for ip in ["203.0.113.10", "203.0.113.11", "203.0.113.12"] {
        let rule = json!({"victim_ip": ip, "protocol": "udp", "dst_ports": [53],
            "action": "discard", "ttl_seconds": 120, "reason": "manual rule"});
        let (status, _, body) =
            send(&fixture.app, "POST", "/v1/mitigations", &auth, Some(&rule)).await;
        assert_eq!(status, StatusCode::CREATED, "create: {body}");
        ids.push(
            serde_json::from_str::<Value>(&body).unwrap()["mitigation_id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let (status, _, body) = send(
        &fixture.app,
        "POST",
        "/v1/mitigations/acknowledge",
        &auth,
        Some(&json!({"mitigation_ids": [ids[0]]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "acknowledge: {body}");
    let (status, _, body) = send(
        &fixture.app,
        "POST",
        &format!("/v1/mitigations/{}/extend", ids[0]),
        &auth,
        Some(&json!({"ttl_seconds": 600, "reason": "attack continues"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "extend: {body}");
    let (status, _, body) = send(
        &fixture.app,
        "POST",
        &format!("/v1/mitigations/{}/withdraw", ids[0]),
        &auth,
        Some(&json!({"reason": "done"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "withdraw: {body}");
    let (status, _, body) = send(
        &fixture.app,
        "POST",
        "/v1/mitigations/withdraw",
        &auth,
        Some(&json!({"mitigation_ids": [ids[1], ids[2]], "reason": "done"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "bulk withdraw: {body}");
    let (status, _, body) = send(
        &fixture.app,
        "POST",
        "/v1/safelist",
        &auth,
        Some(&json!({"prefix": "203.0.113.200/32", "reason": "lab"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "safelist add: {body}");
    let (_, _, listed) = send(&fixture.app, "GET", "/v1/safelist", &auth, None).await;
    let listed: Value = serde_json::from_str(&listed).unwrap();
    let entry = listed
        .as_array()
        .or_else(|| listed["entries"].as_array())
        .unwrap()
        .iter()
        .find(|entry| entry["prefix"] == "203.0.113.200/32")
        .cloned()
        .unwrap();
    assert_eq!(entry["added_by"], actor.as_str());
    let (status, _, body) = send(
        &fixture.app,
        "DELETE",
        "/v1/safelist/203.0.113.200%2F32",
        &auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "safelist remove: {body}");

    let audit = fixture
        .repo
        .list_audit(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let mutations: Vec<_> = audit
        .iter()
        .filter(|entry| !baseline.contains(&entry.audit_id))
        .collect();
    // Create three, extend, withdraw, bulk withdraw two, and safelist add and remove.
    assert_eq!(mutations.len(), 9, "{mutations:?}");
    for entry in mutations {
        assert_eq!(entry.actor_id.as_deref(), Some(actor.as_str()), "{entry:?}");
    }
    let row = fixture
        .repo
        .get_mitigation(ids[0].parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.acknowledged_by.as_deref(), Some(actor.as_str()));
}

/// `/v1/tokens` needs an Admin session. Admin, operator and ingest tokens get
/// 403, an Operator session gets 403, and the create response is the only
/// place the secret appears.
#[tokio::test]
async fn token_management_needs_an_admin_session() {
    let fixture = fixture(AuthMode::Credentials);
    let admin = login(&fixture.app, &fixture.repo, "admin", OperatorRole::Admin).await;
    let operator = login(
        &fixture.app,
        &fixture.repo,
        "operator",
        OperatorRole::Operator,
    )
    .await;
    let viewer = login(&fixture.app, &fixture.repo, "viewer", OperatorRole::Viewer).await;
    let (status, _, foreign) = send(
        &fixture.app,
        "POST",
        "/v1/tokens",
        &[("cookie", &admin)],
        Some(&json!({"name":"remote", "scope":"admin", "pop":"elsewhere"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let foreign_admin = bearer(
        serde_json::from_str::<Value>(&foreign).unwrap()["token"]
            .as_str()
            .unwrap(),
    );
    let admin_token = bearer(&fixture.repo.mint_token_for_test(
        "admin-token",
        TokenScope::Admin,
        None,
    ));
    let operator_token = bearer(&fixture.repo.mint_token_for_test(
        "operator-token",
        TokenScope::Operator,
        None,
    ));
    let create =
        json!({"name": "fnm-pop1", "scope": "ingest", "source": "fastnetmon", "pop": "test-pop"});
    let rotation = json!({"name": "fnm-pop1-r1", "expires_at": null});
    for (name, value) in [
        ("authorization", admin_token.as_str()),
        ("authorization", operator_token.as_str()),
        ("authorization", foreign_admin.as_str()),
        ("cookie", operator.as_str()),
        ("cookie", viewer.as_str()),
    ] {
        for (method, path, body) in [
            ("POST", "/v1/tokens", Some(&create)),
            ("GET", "/v1/tokens", None),
            ("POST", "/v1/tokens/admin-token/revoke", None),
            ("POST", "/v1/tokens/admin-token/rotate", Some(&rotation)),
        ] {
            let (status, _, _) = send(&fixture.app, method, path, &[(name, value)], body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{name} {method} {path}");
        }
    }
    let (status, _, _) = send(&fixture.app, "GET", "/v1/tokens", &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = rotate(&fixture.app, "admin-token", &[], &rotation).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A bearer token always displaces the Admin cookie, even when valid.
    let (status, _, _) = rotate(
        &fixture.app,
        "admin-token",
        &[
            ("authorization", admin_token.as_str()),
            ("cookie", admin.as_str()),
        ],
        &rotation,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // The admin token still works elsewhere: it is not revoked by the refusal.
    let (status, _, _) = send(
        &fixture.app,
        "GET",
        "/v1/operators",
        &[("authorization", &admin_token)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, headers, created) = send(
        &fixture.app,
        "POST",
        "/v1/tokens",
        &[("cookie", &admin)],
        Some(&create),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(headers["cache-control"], "no-store");
    let created: Value = serde_json::from_str(&created).unwrap();
    let secret = created["token"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("prefixd_") && secret.len() == 51);
    assert_eq!(created["name"], "fnm-pop1");
    assert_eq!(created["scope"], "ingest");
    assert_eq!(created["source"], "fastnetmon");
    assert_eq!(created["pop"], "test-pop");
    assert_eq!(created["created_by"], "admin");
    let hash = hex::encode(prefixd::auth::token::hash(&secret));
    // An expiry beyond the cap is a validation error, and one outside the
    // timestamp range is a client error; neither panics.
    for (expires_at, expected) in [
        ("9999-12-30T22:00:00Z", StatusCode::BAD_REQUEST),
        ("9999-12-31T00:00:00Z", StatusCode::UNPROCESSABLE_ENTITY),
        ("+262142-12-31T23:59:59Z", StatusCode::UNPROCESSABLE_ENTITY),
        ("+999999-01-01T00:00:00Z", StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let (status, _, body) = send(
            &fixture.app,
            "POST",
            "/v1/tokens",
            &[("cookie", &admin)],
            Some(&json!({"name": "far-future", "scope": "admin", "expires_at": expires_at})),
        )
        .await;
        assert_eq!(status, expected, "{expires_at}: {body}");
    }
    // Name reuse is refused, revoked or not.
    let (status, _, _) = send(
        &fixture.app,
        "POST",
        "/v1/tokens",
        &[("cookie", &admin)],
        Some(&create),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, list) = send(
        &fixture.app,
        "GET",
        "/v1/tokens",
        &[("cookie", &admin)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, revoked) = send(
        &fixture.app,
        "POST",
        "/v1/tokens/fnm-pop1/revoke",
        &[("cookie", &admin)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, again) = send(
        &fixture.app,
        "POST",
        "/v1/tokens/fnm-pop1/revoke",
        &[("cookie", &admin)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        revoked, again,
        "revoking a revoked token returns the same record"
    );
    let (status, _, _) = send(
        &fixture.app,
        "POST",
        "/v1/tokens/missing/revoke",
        &[("cookie", &admin)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, _, audit) = send(
        &fixture.app,
        "GET",
        "/v1/audit",
        &[("cookie", &admin)],
        None,
    )
    .await;
    assert!(audit.contains("api_token.create") && audit.contains("api_token.revoke"));
    for (label, body) in [("list", &list), ("revoke", &revoked), ("audit", &audit)] {
        assert!(!body.contains(&secret), "{label} leaked the secret");
        assert!(!body.contains(&hash), "{label} leaked the hash");
        assert!(!body.contains("token_hash"), "{label}: {body}");
    }
    let (status, _, body) = send(
        &fixture.app,
        "GET",
        "/v1/events",
        &[("authorization", &bearer(&secret))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "revoked: {body}");
    assert!(body.contains("revoked"), "{body}");
}

/// Only `Authorization: Bearer` is a token credential and it replaces the
/// session: a bad token gets 401 beside a valid cookie, session-only routes
/// refuse it, and a `Basic` header from a proxy leaves the session in charge.
#[tokio::test]
async fn bearer_replaces_the_session_and_other_schemes_fall_through() {
    let fixture = fixture(AuthMode::Credentials);
    let cookie = login(
        &fixture.app,
        &fixture.repo,
        "dash-admin",
        OperatorRole::Admin,
    )
    .await;
    let token = fixture
        .repo
        .mint_token_for_test("automation", TokenScope::Operator, None);
    let (revoked, _) = prefixd::auth::token::generate().unwrap();
    fixture
        .repo
        .insert_token(&revoked, "revoked-one", TokenScope::Admin, None);
    prefixd::auth::token::revoke(
        fixture.repo.as_ref(),
        "revoked-one",
        "admin",
        jiff::Timestamp::now(),
    )
    .await
    .unwrap();
    let unknown = prefixd::auth::token::generate().unwrap().0;
    // Basic plus a valid session uses the session.
    let (status, _, me) = send(
        &fixture.app,
        "GET",
        "/v1/auth/me",
        &[("authorization", "Basic dXNlcjpwYXNz"), ("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&me).unwrap()["username"],
        "dash-admin"
    );
    let (status, _, _) = send(
        &fixture.app,
        "GET",
        "/v1/tokens",
        &[("authorization", "Basic dXNlcjpwYXNz"), ("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the session keeps Admin");
    // A bad Bearer never falls back to the valid session.
    for presented in [
        "Bearer not-a-token",
        &bearer(&unknown),
        &bearer(&revoked),
        "Bearer",
    ] {
        let (status, headers, body) = send(
            &fixture.app,
            "GET",
            "/v1/mitigations",
            &[("authorization", presented), ("cookie", &cookie)],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{presented}: {body}");
        assert!(
            headers.get("set-cookie").is_none(),
            "the cookie was touched"
        );
    }
    // A valid Bearer acts as the token even beside the Admin session.
    let (status, _, _) = send(
        &fixture.app,
        "GET",
        "/v1/operators",
        &[("authorization", &bearer(&token)), ("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "operator scope, not the Admin session"
    );
    // Session-only routes refuse a token, with or without the cookie.
    for headers in [
        vec![("authorization", bearer(&token))],
        vec![
            ("authorization", bearer(&token)),
            ("cookie", cookie.clone()),
        ],
    ] {
        let headers: Vec<_> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let (status, _, _) = send(&fixture.app, "GET", "/v1/auth/me", &headers, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // Two Authorization headers are ambiguous, never a fallback, in either
    // order and even when every header holds a valid token.
    let other = fixture
        .repo
        .mint_token_for_test("other", TokenScope::Operator, None);
    let (valid, other) = (bearer(&token), bearer(&other));
    for pair in [
        ["Basic dXNlcjpwYXNz", valid.as_str()],
        [valid.as_str(), "Basic dXNlcjpwYXNz"],
        [valid.as_str(), other.as_str()],
    ] {
        for cookie in [None, Some(cookie.as_str())] {
            let mut headers = vec![("authorization", pair[0]), ("authorization", pair[1])];
            headers.extend(cookie.map(|cookie| ("cookie", cookie)));
            let (status, _, body) =
                send(&fixture.app, "GET", "/v1/mitigations", &headers, None).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{pair:?} cookie={}: {body}",
                cookie.is_some()
            );
        }
    }
    // Control: the valid token alone is accepted.
    let (status, _, _) = send(
        &fixture.app,
        "GET",
        "/v1/mitigations",
        &[("authorization", &valid)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// A token authenticates while only the session store is unavailable. This
/// mock token store remains readable; a total database outage is tested below.
#[tokio::test]
async fn bearer_with_a_stale_cookie_authenticates_during_a_session_store_outage() {
    let repo = Arc::new(MockRepository::new());
    let token = repo.mint_token_for_test("automation", TokenScope::Operator, None);
    let state = state(AuthMode::Credentials, "test-pop", repo.clone());
    // Nothing listens on port 1, so every session load fails.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(500))
        .connect_lazy("postgres://prefixd@127.0.0.1:1/prefixd")
        .unwrap();
    let auth_layer =
        prefixd::auth::create_auth_layer(pool, repo, AuthMode::Credentials, false).await;
    let app = prefixd::api::create_router(state, auth_layer);
    let cookie = format!("id={}", tower_sessions::session::Id::default());
    let (status, headers, body) = send(
        &app,
        "GET",
        "/v1/mitigations",
        &[("authorization", &bearer(&token)), ("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        headers.get("set-cookie").is_none(),
        "the stale cookie was cleared"
    );
    // An invalid token is still 401, not a session-store 503.
    let (status, _, _) = send(
        &app,
        "GET",
        "/v1/mitigations",
        &[("authorization", "Bearer not-a-token"), ("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Control: the cookie alone reaches the unreachable store and fails closed.
    let (status, _, _) = send(&app, "GET", "/v1/mitigations", &[("cookie", &cookie)], None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// Unknown paths never need a session, even when its store is unavailable.
#[tokio::test]
async fn unknown_paths_ignore_cookies_during_a_session_store_outage() {
    for mode in [AuthMode::Credentials, AuthMode::None, AuthMode::Mtls] {
        let repo = Arc::new(MockRepository::new());
        let state = state(mode, "test-pop", repo.clone());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .unwrap();
        pool.close().await;
        let auth_layer = prefixd::auth::create_auth_layer(pool, repo, mode, false).await;
        let apps = [
            prefixd::api::create_router(state.clone(), auth_layer),
            prefixd::api::create_test_router(state),
        ];
        let cookie = format!("id={}", tower_sessions::session::Id::default());
        for app in apps {
            for (method, path) in [("GET", "/missing"), ("POST", "/v1/missing")] {
                for headers in [vec![], vec![("cookie", cookie.as_str())]] {
                    let (status, response_headers, body) =
                        send(&app, method, path, &headers, None).await;
                    assert_eq!(
                        status,
                        StatusCode::NOT_FOUND,
                        "{mode:?} {method} {path}: {body}"
                    );
                    let error: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(error["code"], "route_not_found", "{body}");
                    assert!(!response_headers.contains_key("set-cookie"));
                    assert_eq!(response_headers["cache-control"], "no-store");
                }
            }
        }
    }
}

/// A token lookup failure denies health detail as well as other protected
/// routes. A cookie must not replace the token error with a session error.
#[tokio::test]
async fn a_token_store_outage_is_503_not_401() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .unwrap();
    pool.close().await;
    let mut settings = common::test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    let repo: Arc<dyn RepositoryTrait> = Arc::new(prefixd::db::Repository::new(pool.clone()));
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let auth_layer =
        prefixd::auth::create_auth_layer(pool, repo, AuthMode::Credentials, false).await;
    let app = prefixd::api::create_router(state, auth_layer);
    let (token, _) = prefixd::auth::token::generate().unwrap();
    let authorization = bearer(&token);
    let cookie = format!("id={}", tower_sessions::session::Id::default());
    for path in ["/v1/health/detail", "/v1/mitigations"] {
        for with_cookie in [false, true] {
            let mut headers = vec![("authorization", authorization.as_str())];
            if with_cookie {
                headers.push(("cookie", cookie.as_str()));
            }
            let (status, response_headers, body) = send(&app, "GET", path, &headers, None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
            assert_eq!(
                serde_json::from_str::<Value>(&body).unwrap(),
                json!({
                    "code": "lookup_unavailable",
                    "error": "credential store unavailable; retry"
                }),
                "{path} must not expose operational detail"
            );
            assert!(!body.contains(&token[8..]));
            assert!(!response_headers.contains_key("set-cookie"));

            // A malformed value never reaches storage, even beside a cookie.
            headers[0] = ("authorization", "Bearer not-a-token");
            let (status, _, _) = send(&app, "GET", path, &headers, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        }
        let (status, _, body) = send(&app, "GET", path, &[("cookie", &cookie)], None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let json: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["code"], "lookup_unavailable", "{path} leaked {body}");
        assert!(!body.contains(&token[8..]));
        let (status, _, body) = send(&app, "GET", path, &[], None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        let json: Value = serde_json::from_str(&body).unwrap();
        assert!(json["code"].is_string(), "{path}: {body}");
    }
    let (status, _, body) = send(&app, "GET", "/v1/health", &[("cookie", &cookie)], None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let health: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["status"], "ok");
    assert!(health.get("database").is_none());
}

/// `none` mode is anonymous Admin and `mtls` mode is Admin for a verified
/// certificate; neither consults a token. Token management needs a session, so
/// neither mode can mint tokens through the API.
#[tokio::test]
async fn none_and_mtls_modes_ignore_tokens() {
    for mode in [AuthMode::None, AuthMode::Mtls] {
        let fixture = fixture(mode);
        let ingest =
            fixture
                .repo
                .mint_token_for_test("fnm-ingest", TokenScope::Ingest, Some("fastnetmon"));
        for authorization in [
            None,
            Some("Bearer not-a-token".to_string()),
            Some(bearer(&ingest)),
        ] {
            let headers: Vec<_> = authorization
                .iter()
                .map(|value| ("authorization", value.as_str()))
                .collect();
            let (status, _, body) =
                send(&fixture.app, "GET", "/v1/operators", &headers, None).await;
            assert_eq!(status, StatusCode::OK, "{mode:?} {authorization:?}: {body}");
        }
        let (status, _, _) = send(
            &fixture.app,
            "POST",
            "/v1/tokens",
            &[],
            Some(&json!({"name": "x", "scope": "admin"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{mode:?}");
        assert!(
            fixture
                .repo
                .list_api_tokens(None)
                .await
                .unwrap()
                .iter()
                .all(|token| token.last_used_at.is_none()),
            "{mode:?} must not look tokens up"
        );
    }
}

/// A token bound to POP A works only on POP A's controller; a null-POP token
/// works on both. Both controllers share one repository, as POPs share one
/// database.
#[tokio::test]
async fn pop_bound_tokens_work_only_on_their_pop() {
    let repo = Arc::new(MockRepository::new());
    let mut secrets = Vec::new();
    for (name, pop) in [("pop-a-only", Some("pop-a")), ("any-pop", None)] {
        let (_, secret) = prefixd::auth::token::create(
            repo.as_ref(),
            prefixd::auth::token::NewToken {
                name: name.into(),
                scope: TokenScope::Operator,
                source: None,
                pop: pop.map(Into::into),
                expires_at: None,
            },
            "admin",
            &prefixd::domain::AccessWriter::LocalCli,
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
        secrets.push(secret);
    }
    for (pop, pop_a_status) in [("pop-a", StatusCode::OK), ("pop-b", StatusCode::FORBIDDEN)] {
        let app = prefixd::api::create_test_router(state(AuthMode::Credentials, pop, repo.clone()));
        let (status, _, body) = send(
            &app,
            "GET",
            "/v1/mitigations",
            &[("authorization", &bearer(&secrets[0]))],
            None,
        )
        .await;
        assert_eq!(status, pop_a_status, "{pop}: {body}");
        if status == StatusCode::FORBIDDEN {
            assert!(body.contains("bound to POP"), "{body}");
            assert!(body.contains("pop-a"), "{body}");
        }
        let (status, _, _) = send(
            &app,
            "GET",
            "/v1/mitigations",
            &[("authorization", &bearer(&secrets[1]))],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "null POP on {pop}");
    }
}

/// Pause and resume need Admin in every auth mode, act on this controller's POP
/// only, and record who did it (ADR 039 section 4).
#[tokio::test]
async fn pause_needs_an_admin_of_this_pop_in_every_auth_mode() {
    const PAUSE: &str = "/v1/automation/pause";
    const RESUME: &str = "/v1/automation/resume";
    let reason = json!({"reason": "detector sends bad data"});
    let last_audit = |repo: Arc<MockRepository>| async move {
        let all = ListParams {
            limit: 1000,
            ..Default::default()
        };
        let page = repo.list_audit(&all).await.unwrap();
        page.into_iter()
            .filter(|entry| entry.target_type.as_deref() == Some("pop"))
            .max_by_key(|entry| entry.timestamp)
    };

    // `none` and `mtls` are Admin with a fixed identity.
    for (mode, actor) in [
        (AuthMode::None, "anonymous"),
        (AuthMode::Mtls, "mtls-client"),
    ] {
        let fixture = fixture(mode);
        let (status, _, body) = send(&fixture.app, "POST", PAUSE, &[], Some(&reason)).await;
        assert_eq!(status, StatusCode::OK, "{mode:?}: {body}");
        let entry = last_audit(fixture.repo.clone()).await.unwrap();
        assert_eq!(
            (entry.action.as_str(), entry.actor_id.as_deref()),
            ("pause_automation", Some(actor)),
            "{mode:?}"
        );
    }

    let credentials = fixture(AuthMode::Credentials);
    let (app, repo) = (&credentials.app, &credentials.repo);
    let viewer = login(app, repo, "viewer", OperatorRole::Viewer).await;
    let operator = login(app, repo, "operator", OperatorRole::Operator).await;
    let admin = login(app, repo, "noc-lead", OperatorRole::Admin).await;
    let ingest = bearer(&repo.mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon")));
    let operator_token = bearer(&repo.mint_token_for_test("script", TokenScope::Operator, None));
    let admin_token = bearer(&repo.mint_token_for_test("admin-script", TokenScope::Admin, None));
    let (_, other_pop) = prefixd::auth::token::create(
        repo.as_ref(),
        prefixd::auth::token::NewToken {
            name: "other-pop-admin".into(),
            scope: TokenScope::Admin,
            source: None,
            pop: Some("other-pop".into()),
            expires_at: None,
        },
        "admin",
        &prefixd::domain::AccessWriter::LocalCli,
        jiff::Timestamp::now(),
    )
    .await
    .unwrap();
    let other_pop = bearer(&other_pop);

    for path in [PAUSE, RESUME] {
        for (name, headers, expected) in [
            ("no credential", vec![], StatusCode::UNAUTHORIZED),
            (
                "unknown token",
                vec![("authorization", "Bearer nope")],
                StatusCode::UNAUTHORIZED,
            ),
            (
                "viewer",
                vec![("cookie", viewer.as_str())],
                StatusCode::FORBIDDEN,
            ),
            (
                "operator",
                vec![("cookie", operator.as_str())],
                StatusCode::FORBIDDEN,
            ),
            (
                "ingest token",
                vec![("authorization", ingest.as_str())],
                StatusCode::FORBIDDEN,
            ),
            (
                "operator token",
                vec![("authorization", operator_token.as_str())],
                StatusCode::FORBIDDEN,
            ),
            (
                "admin token of another POP",
                vec![("authorization", other_pop.as_str())],
                StatusCode::FORBIDDEN,
            ),
        ] {
            let (status, _, body) = send(app, "POST", path, &headers, Some(&reason)).await;
            assert_eq!(status, expected, "{name} {path}: {body}");
        }
    }
    let session = [("cookie", admin.as_str())];
    for (body, why) in [
        (json!({}), "a pause needs a reason"),
        (json!({"reason": "  "}), "a blank reason"),
        (json!({"reason": "x".repeat(1025)}), "an overlong reason"),
        (json!({"reason": "bad\u{0}data"}), "a reason with NUL"),
        (
            json!({"reason": "x", "pop": "other-pop"}),
            "another POP cannot be named",
        ),
    ] {
        let (status, _, _) = send(app, "POST", PAUSE, &session, Some(&body)).await;
        assert!(status.is_client_error(), "{why}: {status}");
    }
    assert!(last_audit(repo.clone()).await.is_none(), "a refusal wrote");
    assert_eq!(
        repo.automation_control("test-pop").await.unwrap().revision,
        0
    );

    // The audit names the session's operator and the token, never a body field.
    let (status, _, body) = send(app, "POST", PAUSE, &session, Some(&reason)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entry = last_audit(repo.clone()).await.unwrap();
    assert_eq!(entry.actor_id.as_deref(), Some("noc-lead"));
    assert_eq!(entry.target_id.as_deref(), Some("test-pop"));
    assert_eq!(entry.details["reason"], "detector sends bad data");

    // Every reader learns the state; who and why need the Operator role.
    for path in ["/v1/automation", "/v1/automation/review"] {
        for (cookie, detail) in [(&viewer, false), (&operator, true)] {
            let (status, _, body) = send(app, "GET", path, &[("cookie", cookie)], None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let body: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(body["state"], "paused");
            assert!(body["paused_at"].is_string(), "{body}");
            assert_eq!(body["paused_by"].is_string(), detail, "{body}");
            assert_eq!(body["reason"].is_string(), detail, "{body}");
        }
        let (status, _, _) = send(app, "GET", path, &[("authorization", &ingest)], None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        let (status, _, _) = send(app, "GET", path, &[], None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let (_, _, health) = send(
        app,
        "GET",
        "/v1/health/detail",
        &[("cookie", &viewer)],
        None,
    )
    .await;
    let health: Value = serde_json::from_str(&health).unwrap();
    assert_eq!(health["automation"]["state"], "paused");
    assert!(health["automation"]["reason"].is_null(), "{health}");

    let resume = [("authorization", admin_token.as_str())];
    // Only a request with neither body nor content type has no reason; a body
    // must be JSON. Neither refusal resumes.
    for (content_type, body, expected) in [
        (
            None,
            r#"{"reason":"x"}"#,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (Some("application/json"), "", StatusCode::BAD_REQUEST),
    ] {
        let mut request = Request::post(RESUME).header("authorization", admin_token.as_str());
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{content_type:?} {body:?}");
        assert!(repo.automation_control("test-pop").await.unwrap().paused);
    }
    // A resume needs no body.
    let (status, _, body) = send(app, "POST", RESUME, &resume, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entry = last_audit(repo.clone()).await.unwrap();
    assert_eq!(
        (entry.action.as_str(), entry.actor_id.as_deref()),
        ("resume_automation", Some("token:admin-script"))
    );

    // A standby refuses both changes and still reads the state.
    let standby = prefixd::api::create_test_router(
        state(AuthMode::Credentials, "test-pop", repo.clone())
            .with_fence(Arc::new(prefixd::fence::ControllerFence::new(false)))
            .unwrap(),
    );
    for path in [PAUSE, RESUME] {
        let (status, _, body) = send(&standby, "POST", path, &resume, Some(&reason)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
    }
    let (status, _, body) = send(&standby, "GET", "/v1/automation", &resume, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        repo.automation_control("test-pop").await.unwrap().revision,
        2
    );
}

/// The active controller stamps `last_used_at`; a standby reads the token but
/// writes nothing. The throttle itself is proven with controlled time in the
/// unit tests.
#[tokio::test]
async fn standby_skips_the_last_used_stamp() {
    for active in [false, true] {
        let repo = Arc::new(MockRepository::new());
        let token = repo.mint_token_for_test("automation", TokenScope::Operator, None);
        let state = state(AuthMode::Credentials, "test-pop", repo.clone())
            .with_fence(Arc::new(prefixd::fence::ControllerFence::new(active)))
            .unwrap();
        let app = prefixd::api::create_test_router(state);
        let (status, _, _) = send(
            &app,
            "GET",
            "/v1/mitigations",
            &[("authorization", &bearer(&token))],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // The stamp runs in a spawned task. This runtime is single-threaded and
        // the mock never waits, so a few yields let any spawned stamp finish.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let stamped = repo.list_api_tokens(None).await.unwrap()[0].last_used_at;
        assert_eq!(stamped.is_some(), active, "active={active}");
    }
}

/// A seeded secret appears in no log line, error body, API or WebSocket
/// payload, or health detail, for successful, wrong-POP, revoked, expired,
/// unknown and malformed token requests. Revoked and expired tokens log their
/// name as a rotation signal.
#[tokio::test]
async fn seeded_token_secrets_never_leave_the_create_response() {
    let logs = common::log_capture::CapturedLogs::default();
    let _guard = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish(),
    );

    let fixture = fixture(AuthMode::Credentials);
    let mut feed = fixture.state.ws_broadcast.subscribe();
    let admin = login(&fixture.app, &fixture.repo, "admin", OperatorRole::Admin).await;
    let mut secrets = Vec::new();
    for (name, pop) in [
        ("good", None),
        ("other-pop", Some("elsewhere")),
        ("revoked", None),
    ] {
        let body = json!({"name": name, "scope": "operator", "pop": pop});
        let (status, _, created) = send(
            &fixture.app,
            "POST",
            "/v1/tokens",
            &[("cookie", &admin)],
            Some(&body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        secrets.push(
            serde_json::from_str::<Value>(&created).unwrap()["token"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    send(
        &fixture.app,
        "POST",
        "/v1/tokens/revoked/revoke",
        &[("cookie", &admin)],
        None,
    )
    .await;
    // An already expired token, stored directly: creation refuses a past expiry.
    let (expired, hash) = prefixd::auth::token::generate().unwrap();
    let now = jiff::Timestamp::now();
    let record = prefixd::domain::ApiToken {
        token_id: uuid::Uuid::new_v4(),
        name: "expired".into(),
        scope: TokenScope::Operator,
        source: None,
        pop: None,
        created_at: now - jiff::SignedDuration::from_hours(2),
        created_by: "admin".into(),
        expires_at: Some(now - jiff::SignedDuration::from_hours(1)),
        last_used_at: None,
        revoked_at: None,
        revoked_by: None,
    };
    let audit = prefixd::observability::AuditEntry::new(
        prefixd::observability::ActorType::Operator,
        Some("admin".into()),
        "api_token.create",
        Some("api_token"),
        Some("expired".into()),
        json!({}),
    );
    fixture
        .repo
        .create_api_token(
            &record,
            &hash,
            &audit,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    secrets.push(expired.clone());
    let unknown = prefixd::auth::token::generate().unwrap().0;
    let malformed = format!("{}!", secrets[0]);
    let mut bodies = Vec::new();
    let headers = [("cookie", admin.as_str())];
    let remote = prefixd::api::create_test_router(state(
        AuthMode::Credentials,
        "elsewhere",
        fixture.repo.clone(),
    ));
    for (original, expected) in [
        ("good", StatusCode::OK),
        ("expired", StatusCode::OK),
        ("other-pop", StatusCode::FORBIDDEN),
    ] {
        let name = format!("{original}-r1");
        let request = json!({"name": name, "expires_at": null});
        let (status, response_headers, body) =
            rotate(&fixture.app, original, &headers, &request).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(response_headers["cache-control"], "no-store");
        let created: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(created["name"], name);
        assert_eq!(created["created_by"], "admin");
        assert_eq!(created["scope"], "operator");
        assert!(created["expires_at"].is_null());
        assert!(created["source"].is_null());
        assert!(created["last_used_at"].is_null());
        let replacement = created["token"].as_str().unwrap();
        assert!(secrets.iter().all(|s| !body.contains(s)));
        secrets.push(replacement.to_owned());
        let auth = bearer(replacement);
        let local = send(
            &fixture.app,
            "GET",
            "/v1/mitigations",
            &[("authorization", &auth)],
            None,
        )
        .await;
        assert_eq!(local.0, expected);
        bodies.push(local.2);
        assert_eq!(
            send(
                &remote,
                "GET",
                "/v1/mitigations",
                &[("authorization", &auth)],
                None
            )
            .await
            .0,
            StatusCode::OK
        );

        // Treat the first receipt as lost: replay never discloses it again.
        let (status, _, body) = rotate(&fixture.app, original, &headers, &request).await;
        assert_eq!(status, StatusCode::CONFLICT);
        bodies.push(body);
    }
    for (name, status) in [
        ("revoked", StatusCode::BAD_REQUEST),
        ("missing", StatusCode::NOT_FOUND),
    ] {
        let (actual, _, body) = rotate(
            &fixture.app,
            name,
            &headers,
            &json!({"name":"unused", "expires_at":null}),
        )
        .await;
        assert_eq!(actual, status);
        bodies.push(body);
    }
    let (status, _, body) = rotate(
        &fixture.app,
        "good",
        &headers,
        &json!({"name":"unused","expires_at":null, (secrets[0].clone()):secrets[4]}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    bodies.push(body);
    assert_eq!(fixture.repo.list_api_tokens(None).await.unwrap().len(), 7);
    let (status, _, metrics) = send(&fixture.app, "GET", "/metrics", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    bodies.push(metrics);
    for (presented, expected) in [
        (secrets[0].as_str(), StatusCode::OK),
        (secrets[1].as_str(), StatusCode::FORBIDDEN),
        (secrets[2].as_str(), StatusCode::UNAUTHORIZED),
        (expired.as_str(), StatusCode::UNAUTHORIZED),
        (unknown.as_str(), StatusCode::UNAUTHORIZED),
        (malformed.as_str(), StatusCode::UNAUTHORIZED),
    ] {
        for path in ["/v1/mitigations", "/v1/health/detail", "/v1/stats"] {
            let (status, _, body) = send(
                &fixture.app,
                "GET",
                path,
                &[("authorization", &bearer(presented))],
                None,
            )
            .await;
            assert_eq!(status, expected, "{path}");
            bodies.push(body);
        }
    }
    for path in ["/v1/tokens", "/v1/audit", "/v1/health/detail"] {
        bodies.push(
            send(&fixture.app, "GET", path, &[("cookie", &admin)], None)
                .await
                .2,
        );
    }
    let mut messages = Vec::new();
    while let Ok(message) = feed.try_recv() {
        messages.push(serde_json::to_string(&message).unwrap());
    }
    drop(_guard);
    let logs = logs.text();
    assert!(logs.contains("revoked API token presented"), "{logs}");
    assert!(logs.contains("token=revoked"), "{logs}");
    assert!(logs.contains("expired API token presented"), "{logs}");
    assert!(logs.contains("token=expired"), "{logs}");
    assert!(logs.contains("API token bound to another POP"), "{logs}");
    assert!(logs.contains("API token rotated"), "{logs}");
    for field in [
        "token=good-r1",
        "scope=operator",
        "rotated_from=good",
        "created_by=admin",
    ] {
        assert!(logs.contains(field), "missing {field}: {logs}");
    }
    for secret in secrets.iter().chain([&unknown, &malformed]) {
        let body = &secret[8..];
        let hash = hex::encode(prefixd::auth::token::hash(secret));
        for (label, text) in [("logs", &logs)]
            .into_iter()
            .chain(bodies.iter().map(|body| ("response", body)))
            .chain(messages.iter().map(|message| ("websocket", message)))
        {
            assert!(!text.contains(body), "{label} leaked a secret: {text}");
            assert!(!text.contains(&hash), "{label} leaked a hash: {text}");
        }
    }
}

/// Every route that creates or changes a principal or its credentials.
fn identity_routes(target: &str) -> Vec<(&'static str, String, Option<Value>)> {
    vec![
        (
            "POST",
            "/v1/tokens".into(),
            Some(json!({"name": "minted", "scope": "admin"})),
        ),
        ("GET", "/v1/tokens".into(), None),
        (
            "POST",
            "/v1/tokens/existing/rotate".into(),
            Some(json!({"name": "rotated", "expires_at": null})),
        ),
        ("POST", "/v1/tokens/existing/revoke".into(), None),
        (
            "POST",
            "/v1/operators".into(),
            Some(
                json!({"username": "minted-admin", "password": "minted-password", "role": "admin"}),
            ),
        ),
        (
            "PUT",
            format!("/v1/operators/{target}/password"),
            Some(json!({"new_password": "reset-password"})),
        ),
        ("DELETE", format!("/v1/operators/{target}"), None),
    ]
}

/// Identity management needs a signed-in session. An admin token, an mTLS
/// client and `none` mode each get 403 on every identity route, while the
/// admin token keeps the other Admin routes; an Admin session succeeds on
/// every identity route.
#[tokio::test]
async fn identity_routes_need_a_session() {
    for mode in [AuthMode::Credentials, AuthMode::Mtls, AuthMode::None] {
        let fixture = fixture(mode);
        let target = fixture
            .repo
            .create_operator(
                "target",
                "x",
                OperatorRole::Operator,
                None,
                &prefixd::domain::AccessWriter::LocalCli,
            )
            .await
            .unwrap()
            .operator_id
            .to_string();
        let admin = bearer(
            &fixture
                .repo
                .mint_token_for_test("existing", TokenScope::Admin, None),
        );
        let headers: Vec<(&str, &str)> = if mode == AuthMode::Credentials {
            vec![("authorization", admin.as_str())]
        } else {
            vec![]
        };
        for (method, path, body) in identity_routes(&target) {
            let (status, _, response) =
                send(&fixture.app, method, &path, &headers, body.as_ref()).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{mode:?} {method} {path}: {response}"
            );
        }
        assert_eq!(fixture.repo.list_operators().await.unwrap().len(), 1);
        assert_eq!(fixture.repo.list_api_tokens(None).await.unwrap().len(), 1);
        assert!(
            fixture.repo.list_api_tokens(None).await.unwrap()[0]
                .revoked_at
                .is_none()
        );
        // The same caller keeps every other Admin capability.
        let (status, _, _) = send(&fixture.app, "GET", "/v1/operators", &headers, None).await;
        assert_eq!(status, StatusCode::OK, "{mode:?}");
        let (status, _, body) = send(
            &fixture.app,
            "POST",
            "/v1/safelist",
            &headers,
            Some(&json!({"prefix": "203.0.113.201/32"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{mode:?}: {body}");
    }

    // Control: an Admin session succeeds on every identity route.
    let fixture = fixture(AuthMode::Credentials);
    let cookie = login(&fixture.app, &fixture.repo, "admin", OperatorRole::Admin).await;
    let target = fixture
        .repo
        .create_operator(
            "target",
            "x",
            OperatorRole::Operator,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap()
        .operator_id
        .to_string();
    fixture
        .repo
        .mint_token_for_test("existing", TokenScope::Admin, None);
    for (method, path, body) in identity_routes(&target) {
        let (status, _, response) = send(
            &fixture.app,
            method,
            &path,
            &[("cookie", &cookie)],
            body.as_ref(),
        )
        .await;
        assert!(status.is_success(), "{method} {path}: {status} {response}");
    }
    // An Operator session may change only its own password.
    let operator = login(
        &fixture.app,
        &fixture.repo,
        "self-service",
        OperatorRole::Operator,
    )
    .await;
    let own = fixture
        .repo
        .get_operator_by_username("self-service")
        .await
        .unwrap()
        .unwrap()
        .operator_id;
    let admin_id = fixture
        .repo
        .get_operator_by_username("admin")
        .await
        .unwrap()
        .unwrap()
        .operator_id;
    let (status, _, _) = send(
        &fixture.app,
        "PUT",
        &format!("/v1/operators/{admin_id}/password"),
        &[("cookie", &operator)],
        Some(&json!({"new_password": "takeover-password"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Its own password, last: the change ends this session.
    let (status, _, _) = send(
        &fixture.app,
        "PUT",
        &format!("/v1/operators/{own}/password"),
        &[("cookie", &operator)],
        Some(&json!({"current_password": PASSWORD, "new_password": "rotated-password"})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

async fn sign_in(app: &Router, username: &str, password: &str) -> StatusCode {
    send(
        app,
        "POST",
        "/v1/auth/login",
        &[],
        Some(&json!({"username": username, "password": password})),
    )
    .await
    .0
}

/// The attack the session rule closes: a stolen admin token tries to create an
/// Admin operator, reset an Admin's password and mint a replacement token, so
/// that it could sign in and survive revocation. Each step is refused, and
/// after the token is revoked nothing it attempted persists.
#[tokio::test]
async fn a_stolen_admin_token_cannot_outlive_its_revocation() {
    let fixture = fixture(AuthMode::Credentials);
    let cookie = login(&fixture.app, &fixture.repo, "victim", OperatorRole::Admin).await;
    let victim = fixture
        .repo
        .get_operator_by_username("victim")
        .await
        .unwrap()
        .unwrap()
        .operator_id;
    let (status, _, created) = send(
        &fixture.app,
        "POST",
        "/v1/tokens",
        &[("cookie", &cookie)],
        Some(&json!({"name": "automation", "scope": "admin"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let stolen = bearer(
        serde_json::from_str::<Value>(&created).unwrap()["token"]
            .as_str()
            .unwrap(),
    );
    let auth = [("authorization", stolen.as_str())];

    let (create, _, _) = send(
        &fixture.app,
        "POST",
        "/v1/operators",
        &auth,
        Some(&json!({"username": "backdoor", "password": "backdoor-password", "role": "admin"})),
    )
    .await;
    let (reset, _, _) = send(
        &fixture.app,
        "PUT",
        &format!("/v1/operators/{victim}/password"),
        &auth,
        Some(&json!({"new_password": "takeover-password"})),
    )
    .await;
    let (mint, _, _) = send(
        &fixture.app,
        "POST",
        "/v1/tokens",
        &auth,
        Some(&json!({"name": "replacement", "scope": "admin"})),
    )
    .await;
    assert_eq!(
        [create, reset, mint],
        [StatusCode::FORBIDDEN; 3],
        "create operator, reset password, mint token"
    );

    let (status, _, _) = rotate(
        &fixture.app,
        "automation",
        &auth,
        &json!({"name": "replacement", "expires_at": null}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send(
        &fixture.app,
        "POST",
        "/v1/tokens/automation/revoke",
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Nothing the token attempted survives it.
    let (status, _, _) = send(&fixture.app, "GET", "/v1/operators", &auth, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the revoked token");
    assert_eq!(
        sign_in(&fixture.app, "backdoor", "backdoor-password").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(&fixture.app, "victim", "takeover-password").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(&fixture.app, "victim", PASSWORD).await,
        StatusCode::OK
    );
    let operators: Vec<_> = fixture
        .repo
        .list_operators()
        .await
        .unwrap()
        .into_iter()
        .map(|operator| operator.username)
        .collect();
    assert_eq!(operators, ["victim"]);
    let tokens = fixture.repo.list_api_tokens(None).await.unwrap();
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].revoked_at.is_some());
}

/// Notification preferences belong to an operator account. A token, an mTLS
/// client and `none` mode have none, so both routes refuse them with 403
/// rather than writing under an identity that is not an operator.
#[tokio::test]
async fn preferences_need_a_session() {
    let prefs = json!({"muted_events": [], "quiet_hours_start": null, "quiet_hours_end": null});
    for mode in [AuthMode::Credentials, AuthMode::Mtls, AuthMode::None] {
        let fixture = fixture(mode);
        let tokens: Vec<String> = if mode == AuthMode::Credentials {
            [TokenScope::Operator, TokenScope::Admin]
                .into_iter()
                .enumerate()
                .map(|(index, scope)| {
                    bearer(&fixture.repo.mint_token_for_test(
                        &format!("prefs-{index}"),
                        scope,
                        None,
                    ))
                })
                .collect()
        } else {
            vec![String::new()]
        };
        for token in &tokens {
            let headers: Vec<(&str, &str)> = if token.is_empty() {
                vec![]
            } else {
                vec![("authorization", token.as_str())]
            };
            for (method, body) in [("GET", None), ("PUT", Some(&prefs))] {
                let (status, _, response) =
                    send(&fixture.app, method, "/v1/preferences", &headers, body).await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{mode:?} {method} {token}: {response}"
                );
            }
        }
    }
    // Control: a session reads and writes its own preferences.
    let fixture = fixture(AuthMode::Credentials);
    let cookie = login(
        &fixture.app,
        &fixture.repo,
        "prefs-viewer",
        OperatorRole::Viewer,
    )
    .await;
    for (method, body, expected) in [
        ("PUT", Some(&prefs), StatusCode::OK),
        ("GET", None, StatusCode::OK),
    ] {
        let (status, _, response) = send(
            &fixture.app,
            method,
            "/v1/preferences",
            &[("cookie", &cookie)],
            body,
        )
        .await;
        assert_eq!(status, expected, "{method}: {response}");
    }
}

/// Exercise the actual axum-login Debug return trace and restored sessions,
/// alongside every account mutation and their public outputs.
#[tokio::test]
async fn operator_credentials_stay_out_of_debug_logs_and_responses() {
    let logs = common::log_capture::CapturedLogs::default();
    let _guard = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
            .with_ansi(false)
            .finish(),
    );
    let fixture = fixture(AuthMode::Credentials);
    let mut feed = fixture.state.ws_broadcast.subscribe();
    let cookie = login(
        &fixture.app,
        &fixture.repo,
        "credential-admin",
        OperatorRole::Admin,
    )
    .await;
    let admin = fixture
        .repo
        .get_operator_by_username("credential-admin")
        .await
        .unwrap()
        .unwrap();
    let mut secrets = vec![
        PASSWORD.to_owned(),
        admin.password_hash.expose_secret().to_owned(),
    ];
    let mut responses = Vec::new();
    for path in ["/v1/auth/me", "/v1/operators"] {
        let (status, _, body) = send(&fixture.app, "GET", path, &[("cookie", &cookie)], None).await;
        assert_eq!(status, StatusCode::OK);
        responses.push(body);
    }
    const CREATED_PASSWORD: &str = "created-password-secret-marker";
    const RESET_PASSWORD: &str = "reset-password-secret-marker";
    secrets.extend([CREATED_PASSWORD.into(), RESET_PASSWORD.into()]);
    let (status, _, body) = send(
        &fixture.app, "POST", "/v1/operators", &[("cookie", &cookie)],
        Some(&json!({"username":"credential-created", "password":CREATED_PASSWORD, "role":"operator"})),
    ).await;
    assert_eq!(status, StatusCode::CREATED);
    responses.push(body);
    let created = fixture
        .repo
        .get_operator_by_username("credential-created")
        .await
        .unwrap()
        .unwrap();
    secrets.push(created.password_hash.expose_secret().to_owned());
    let (status, _, body) = send(
        &fixture.app,
        "PUT",
        &format!("/v1/operators/{}/password", created.operator_id),
        &[("cookie", &cookie)],
        Some(&json!({"new_password":RESET_PASSWORD})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    responses.push(body);
    let changed = fixture
        .repo
        .get_operator_by_id(created.operator_id)
        .await
        .unwrap()
        .unwrap();
    secrets.push(changed.password_hash.expose_secret().to_owned());
    let (status, _, body) = send(
        &fixture.app,
        "DELETE",
        &format!("/v1/operators/{}", created.operator_id),
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    responses.push(body);
    assert!(
        fixture
            .repo
            .get_operator_by_id(created.operator_id)
            .await
            .unwrap()
            .is_none()
    );
    responses.push(serde_json::to_string(&admin).unwrap());
    while let Ok(message) = feed.try_recv() {
        responses.push(serde_json::to_string(&message).unwrap());
    }
    let captured = logs.text();
    for expected in [
        "authenticate",
        "login successful",
        "operator created",
        "password changed",
        "operator deleted",
    ] {
        assert!(captured.contains(expected), "missing trace for {expected}");
    }
    for secret in secrets.iter().map(String::as_str).chain(["$argon2"]) {
        assert!(
            !captured.contains(secret),
            "debug logs exposed a credential"
        );
        assert!(
            responses.iter().all(|body| !body.contains(secret)),
            "response exposed a credential"
        );
    }
    assert!(responses.iter().all(|body| !body.contains("password_hash")));
}

#[test]
fn credential_password_requests_redact_debug() {
    use prefixd::api::handlers::{ChangePasswordRequest, CreateOperatorRequest, LoginRequest};
    use prefixd::auth::Credentials;

    const SECRET: &str = "credential-format-secret-marker";
    let login: LoginRequest =
        serde_json::from_value(json!({"username":"admin", "password":SECRET})).unwrap();
    let create: CreateOperatorRequest =
        serde_json::from_value(json!({"username":"admin", "password":SECRET, "role":"admin"}))
            .unwrap();
    let change: ChangePasswordRequest =
        serde_json::from_value(json!({"current_password":SECRET, "new_password":SECRET})).unwrap();
    for debug in [
        format!("{login:?}"),
        format!("{create:?}"),
        format!("{change:?}"),
    ] {
        assert!(!debug.contains(SECRET));
        assert!(debug.contains("[redacted]"));
    }
    let credentials = Credentials {
        username: login.username,
        password: login.password,
    };
    assert_eq!(credentials.password.expose_secret(), SECRET);
}

#[test]
fn credential_storage_config_redacts_debug_without_changing_storage() {
    use prefixd::config::StorageConfig;
    const SECRET: &str = "storage-format-secret-marker";
    let storage = StorageConfig {
        connection_string: format!("postgres://user:{SECRET}@localhost/prefixd"),
    };
    assert!(!format!("{storage:?}").contains(SECRET));
    assert_eq!(
        serde_json::to_value(&storage).unwrap()["connection_string"],
        storage.connection_string
    );
}

#[test]
fn credential_alert_configs_redact_debug_without_changing_storage() {
    const SECRET: &str = "alert-format-secret-marker";
    for config in [
        json!({"type":"slack", "webhook_url":SECRET}),
        json!({"type":"discord", "webhook_url":SECRET}),
        json!({"type":"teams", "webhook_url":SECRET}),
        json!({"type":"telegram", "bot_token":SECRET, "chat_id":"test"}),
        json!({"type":"pagerduty", "routing_key":SECRET}),
        json!({"type":"opsgenie", "api_key":SECRET}),
        json!({"type":"generic", "url":SECRET, "secret":SECRET, "headers":{"Authorization":SECRET}}),
    ] {
        let destination: prefixd::alerting::DestinationConfig =
            serde_json::from_value(config).unwrap();
        assert!(!format!("{destination:?}").contains(SECRET));
        // Private configuration writes must preserve their credentials.
        assert!(
            serde_json::to_string(&destination)
                .unwrap()
                .contains(SECRET)
        );
    }
}

#[tokio::test]
async fn peer_sessions_projection_requires_viewer_privilege() {
    for mode in [AuthMode::None, AuthMode::Mtls] {
        let f = fixture(mode);
        let (status, _, body) = send(&f.app, "GET", "/v1/health/peers", &[], None).await;
        assert_eq!(status, StatusCode::OK, "{mode:?}: {body}");
        let json: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["status"], "observed", "{mode:?}: {json}");
        assert_eq!(json["peers"][0]["peer"], "mock-peer");
        assert_eq!(json["peers"][0]["address"], "127.0.0.1");
        assert_eq!(json["peers"][0]["state"], "established");
    }

    let f = fixture(AuthMode::Credentials);
    let (status, _, body) = send(&f.app, "GET", "/v1/health/peers", &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let viewer = login(&f.app, &f.repo, "peer-viewer", OperatorRole::Viewer).await;
    let operator_session = login(&f.app, &f.repo, "peer-operator", OperatorRole::Operator).await;
    let admin_session = login(&f.app, &f.repo, "peer-admin", OperatorRole::Admin).await;
    let operator_secret =
        f.repo
            .mint_token_for_test("peer-operator-token", TokenScope::Operator, None);
    let admin_secret = f
        .repo
        .mint_token_for_test("peer-admin-token", TokenScope::Admin, None);
    let ingest_secret =
        f.repo
            .mint_token_for_test("peer-ingest-token", TokenScope::Ingest, Some("fastnetmon"));
    let (_, other_pop_secret) = prefixd::auth::token::create(
        f.repo.as_ref(),
        prefixd::auth::token::NewToken {
            name: "peer-other-pop".into(),
            scope: TokenScope::Admin,
            source: None,
            pop: Some("another-pop".into()),
            expires_at: None,
        },
        "admin",
        &prefixd::domain::AccessWriter::LocalCli,
        jiff::Timestamp::now(),
    )
    .await
    .unwrap();
    let operator_bearer = bearer(&operator_secret);
    let admin_bearer = bearer(&admin_secret);
    let ingest_bearer = bearer(&ingest_secret);
    let other_pop_bearer = bearer(&other_pop_secret);

    type PeerCase<'a> = (&'a str, Vec<(&'a str, &'a str)>, StatusCode);
    let cases: Vec<PeerCase<'_>> = vec![
        (
            "viewer session",
            vec![("cookie", viewer.as_str())],
            StatusCode::OK,
        ),
        (
            "operator session",
            vec![("cookie", operator_session.as_str())],
            StatusCode::OK,
        ),
        (
            "admin session",
            vec![("cookie", admin_session.as_str())],
            StatusCode::OK,
        ),
        (
            "operator bearer",
            vec![("authorization", operator_bearer.as_str())],
            StatusCode::OK,
        ),
        (
            "admin bearer",
            vec![("authorization", admin_bearer.as_str())],
            StatusCode::OK,
        ),
        (
            "ingest wrong role",
            vec![("authorization", ingest_bearer.as_str())],
            StatusCode::FORBIDDEN,
        ),
        (
            "token bound to another POP",
            vec![("authorization", other_pop_bearer.as_str())],
            StatusCode::FORBIDDEN,
        ),
    ];
    for (label, headers, expected) in cases {
        let (status, _, body) = send(&f.app, "GET", "/v1/health/peers", &headers, None).await;
        assert_eq!(status, expected, "{label}: {body}");
        if expected == StatusCode::OK {
            let json: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["status"], "observed", "{label}: {json}");
            assert_eq!(json["peers"][0]["peer"], "mock-peer");
        }
    }
}

#[test]
fn credential_created_token_redacts_debug_without_changing_issuance() {
    use prefixd::api::handlers::CreatedToken;
    const SECRET: &str = "token-format-secret-marker";
    let record = prefixd::domain::ApiToken {
        token_id: uuid::Uuid::nil(),
        name: "format-test".into(),
        scope: TokenScope::Admin,
        source: None,
        pop: None,
        created_at: jiff::Timestamp::now(),
        created_by: "admin".into(),
        expires_at: None,
        last_used_at: None,
        revoked_at: None,
        revoked_by: None,
    };
    let created = CreatedToken {
        record,
        token: SECRET.into(),
    };
    assert!(!format!("{created:?}").contains(SECRET));
    assert_eq!(serde_json::to_value(created).unwrap()["token"], SECRET);
}

async fn rotate(
    app: &Router,
    original: &str,
    headers: &[(&str, &str)],
    request: &Value,
) -> (StatusCode, HeaderMap, String) {
    let path = format!("/v1/tokens/{original}/rotate");
    send(app, "POST", &path, headers, Some(request)).await
}

#[tokio::test]
async fn rotate_token_requires_an_explicit_expiry_and_forbids_binding_overrides() {
    let f = fixture(AuthMode::Credentials);
    let admin = login(&f.app, &f.repo, "admin", OperatorRole::Admin).await;
    f.repo
        .mint_token_for_test("old", TokenScope::Operator, None);
    let headers = [("cookie", admin.as_str())];
    for body in [
        json!({"name":"new"}),
        json!({"expires_at":null}),
        json!(["new", null]),
        json!({"name":"new","expires_at":"not-a-time"}),
        json!({"name":"new","expires_at":null,"scope":"admin"}),
        json!({"name":"new","expires_at":null,"source":null}),
        json!({"name":"new","expires_at":null,"pop":"test-pop"}),
    ] {
        let (status, _, _) = rotate(&f.app, "old", &headers, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
    for body in [
        json!({"name":"Bad-Name","expires_at":null}),
        json!({"name":"new","expires_at":"2000-01-01T00:00:00Z"}),
        json!({"name":"new","expires_at":"9999-12-30T00:00:00Z"}),
    ] {
        assert_eq!(
            rotate(&f.app, "old", &headers, &body).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(f.repo.list_api_tokens(None).await.unwrap().len(), 1);
    let entries = f
        .repo
        .list_audit(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        !entries
            .iter()
            .any(|entry| entry.action == "api_token.create")
    );
}

#[tokio::test]
async fn rotate_token_preserves_detector_identity_and_independent_deadlines() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::auth::token::verify;
    use prefixd::error::{PrefixdError, UnauthorizedCause};

    let f = fixture(AuthMode::Credentials);
    let admin = login(&f.app, &f.repo, "admin", OperatorRole::Admin).await;
    let headers = [("cookie", admin.as_str())];
    let first = Timestamp::now() + SignedDuration::from_hours(1);
    let second = first + SignedDuration::from_hours(1);
    let original = json!({"name":"old","scope":"ingest","source":"fastnetmon",
                          "pop":"test-pop","expires_at":first});
    let (status, _, body) = send(&f.app, "POST", "/v1/tokens", &headers, Some(&original)).await;
    assert_eq!(status, StatusCode::CREATED);
    let old: Value = serde_json::from_str(&body).unwrap();
    let request = json!({"name":"new","expires_at":second});
    let (status, _, body) = rotate(&f.app, "old", &headers, &request).await;
    assert_eq!(status, StatusCode::CREATED);
    let new: Value = serde_json::from_str(&body).unwrap();
    assert_ne!(old["token_id"], new["token_id"]);
    assert_eq!(new["expires_at"], request["expires_at"]);
    let repo = f.repo.as_ref();
    for record in [&old, &new] {
        let secret = record["token"].as_str().unwrap().as_bytes();
        let token = verify(repo, secret, "test-pop", Timestamp::now())
            .await
            .unwrap();
        assert_eq!(token.scope, TokenScope::Ingest);
        assert_eq!(token.source.as_deref(), Some("fastnetmon"));
        assert_eq!(token.pop.as_deref(), Some("test-pop"));
        assert!(matches!(
            verify(repo, secret, "test-pop", token.expires_at.unwrap()).await,
            Err(PrefixdError::Unauthorized {
                cause: UnauthorizedCause::TokenExpired,
                ..
            })
        ));
    }
    let replacement = new["token"].as_str().unwrap().as_bytes();
    assert!(verify(repo, replacement, "test-pop", first).await.is_ok());
    let (status, _, _) = send(&f.app, "POST", "/v1/tokens/old/revoke", &headers, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        verify(repo, replacement, "test-pop", Timestamp::now())
            .await
            .is_ok()
    );
    let (status, _, _) = send(&f.app, "POST", "/v1/tokens/new/revoke", &headers, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(matches!(
        verify(repo, replacement, "test-pop", Timestamp::now()).await,
        Err(PrefixdError::Unauthorized {
            cause: UnauthorizedCause::TokenRevoked,
            ..
        })
    ));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteAccess {
    Public,
    Logout,
    SessionAny,
    SessionViewer,
    AdminSession,
    Viewer,
    Operator,
    Admin,
    Ingest,
    Heartbeat,
    WebSocket,
}

#[derive(Clone, Copy, Debug)]
enum Credential {
    None,
    OperatorToken,
    AdminToken,
    ViewerSession,
    OperatorSession,
    AdminSession,
    Mtls,
    NoneMode,
    IngestToken,
}

impl Credential {
    fn role_rank(self) -> Option<u8> {
        match self {
            Credential::ViewerSession => Some(0),
            Credential::OperatorToken | Credential::OperatorSession => Some(1),
            Credential::AdminToken | Credential::AdminSession => Some(2),
            _ => None,
        }
    }
}

const ROUTE_ACCESS: &[(&str, &str, RouteAccess)] = &[
    ("get", "/v1/health", RouteAccess::Public),
    ("get", "/v1/ready", RouteAccess::Public),
    ("post", "/v1/auth/login", RouteAccess::Public),
    ("get", "/v1/auth/oidc/login", RouteAccess::Public),
    ("get", "/v1/auth/oidc/callback", RouteAccess::Public),
    ("get", "/v1/auth/me", RouteAccess::SessionAny),
    ("get", "/v1/ws/feed", RouteAccess::WebSocket),
    ("get", "/v1/preferences", RouteAccess::SessionViewer),
    ("put", "/v1/preferences", RouteAccess::SessionViewer),
    ("get", "/v1/tokens", RouteAccess::AdminSession),
    ("post", "/v1/tokens", RouteAccess::AdminSession),
    (
        "post",
        "/v1/tokens/{name}/rotate",
        RouteAccess::AdminSession,
    ),
    (
        "post",
        "/v1/tokens/{name}/revoke",
        RouteAccess::AdminSession,
    ),
    ("get", "/v1/sso-accounts", RouteAccess::AdminSession),
    ("delete", "/v1/sso-accounts/{id}", RouteAccess::AdminSession),
    ("get", "/v1/operators", RouteAccess::Admin),
    ("post", "/v1/operators", RouteAccess::AdminSession),
    ("delete", "/v1/operators/{id}", RouteAccess::AdminSession),
    (
        "put",
        "/v1/operators/{id}/password",
        RouteAccess::AdminSession,
    ),
    ("post", "/v1/config/reload", RouteAccess::Admin),
    ("put", "/v1/config/playbooks", RouteAccess::Admin),
    ("put", "/v1/config/alerting", RouteAccess::Admin),
    ("post", "/v1/config/alerting/test", RouteAccess::Admin),
    ("put", "/v1/config/correlation", RouteAccess::Admin),
    ("post", "/v1/safelist", RouteAccess::Admin),
    ("delete", "/v1/safelist/{prefix}", RouteAccess::Admin),
    ("post", "/v1/automation/pause", RouteAccess::Admin),
    ("post", "/v1/automation/resume", RouteAccess::Admin),
    ("post", "/v1/scrubbers/{profile}/arm", RouteAccess::Admin),
    ("post", "/v1/diversions", RouteAccess::Admin),
    ("post", "/v1/diversions/preview", RouteAccess::Admin),
    ("post", "/v1/vpn/diversions", RouteAccess::Admin),
    ("post", "/v1/vpn/diversions/preview", RouteAccess::Admin),
    ("post", "/v1/diversions/{id}/withdraw", RouteAccess::Admin),
    ("post", "/v1/vpn/source-rules", RouteAccess::Admin),
    ("get", "/v1/signals/corroborator/cache", RouteAccess::Admin),
    ("post", "/v1/mitigations", RouteAccess::Operator),
    ("post", "/v1/vpn/mitigations", RouteAccess::Operator),
    ("post", "/v1/mitigations/preview", RouteAccess::Operator),
    ("post", "/v1/vpn/mitigations/preview", RouteAccess::Operator),
    (
        "post",
        "/v1/vpn/source-rules/preview",
        RouteAccess::Operator,
    ),
    ("post", "/v1/mitigations/{id}/extend", RouteAccess::Operator),
    ("post", "/v1/mitigations/{id}/upstreams", RouteAccess::Admin),
    (
        "post",
        "/v1/mitigations/{id}/withdraw",
        RouteAccess::Operator,
    ),
    ("post", "/v1/mitigations/withdraw", RouteAccess::Operator),
    ("post", "/v1/mitigations/acknowledge", RouteAccess::Operator),
    ("post", "/v1/events/preview", RouteAccess::Operator),
    ("get", "/v1/audit", RouteAccess::Operator),
    ("get", "/v1/events", RouteAccess::Viewer),
    ("get", "/v1/events/rates", RouteAccess::Viewer),
    ("get", "/v1/events/{id}", RouteAccess::Viewer),
    ("get", "/v1/mitigations", RouteAccess::Viewer),
    ("get", "/v1/mitigations/{id}", RouteAccess::Viewer),
    ("get", "/v1/automation", RouteAccess::Viewer),
    ("get", "/v1/automation/review", RouteAccess::Viewer),
    ("get", "/v1/safelist", RouteAccess::Viewer),
    ("get", "/v1/config/settings", RouteAccess::Viewer),
    ("get", "/v1/config/inventory", RouteAccess::Viewer),
    ("get", "/v1/config/playbooks", RouteAccess::Viewer),
    ("get", "/v1/config/alerting", RouteAccess::Viewer),
    ("get", "/v1/config/correlation", RouteAccess::Viewer),
    ("get", "/v1/playbooks/observations", RouteAccess::Viewer),
    (
        "get",
        "/v1/playbooks/observations/rules",
        RouteAccess::Viewer,
    ),
    ("get", "/v1/stats", RouteAccess::Viewer),
    ("get", "/v1/stats/timeseries", RouteAccess::Viewer),
    ("get", "/v1/ip/{ip}/history", RouteAccess::Viewer),
    ("get", "/v1/pops", RouteAccess::Viewer),
    ("get", "/v1/reports/incident", RouteAccess::Viewer),
    ("get", "/v1/reports/outgoing", RouteAccess::Viewer),
    ("get", "/v1/signal-groups", RouteAccess::Viewer),
    ("get", "/v1/signal-groups/{id}", RouteAccess::Viewer),
    (
        "get",
        "/v1/signals/corroborator/activity",
        RouteAccess::Viewer,
    ),
    ("get", "/v1/speaker/routes", RouteAccess::Viewer),
    ("get", "/v1/scrubbers", RouteAccess::Viewer),
    ("get", "/v1/diversions", RouteAccess::Viewer),
    ("get", "/v1/diversions/{id}", RouteAccess::Viewer),
    ("get", "/v1/health/detail", RouteAccess::Viewer),
    ("get", "/v1/health/peers", RouteAccess::Viewer),
    ("get", "/v1/doctor", RouteAccess::Viewer),
    ("post", "/v1/events", RouteAccess::Ingest),
    ("post", "/v1/events/batch", RouteAccess::Ingest),
    ("post", "/v1/signals/fastnetmon", RouteAccess::Ingest),
    ("post", "/v1/signals/alertmanager", RouteAccess::Ingest),
    ("post", "/v1/signals/corroborator", RouteAccess::Ingest),
    ("post", "/v1/signals/webhook/{name}", RouteAccess::Ingest),
    ("post", "/v1/detectors/heartbeat", RouteAccess::Heartbeat),
    // Last: a successful logout ends the shared test sessions.
    ("post", "/v1/auth/logout", RouteAccess::Logout),
];

fn concrete_path(path: &str) -> String {
    match path {
        "/v1/signals/webhook/{name}" => "/v1/signals/webhook/role-webhook".into(),
        "/v1/tokens/{name}/rotate" | "/v1/tokens/{name}/revoke" => {
            path.replace("{name}", "role-missing-token")
        }
        _ => path
            .replace("{id}", "00000000-0000-0000-0000-000000000000")
            .replace("{prefix}", "203.0.113.1%2F32")
            .replace("{ip}", "203.0.113.10")
            .replace("{name}", "fnm-pop1")
            .replace("{profile}", "a"),
    }
}

fn role_request_body(method: &str, path: &str) -> Option<Value> {
    let rule = json!({
        "victim_ip": "203.0.113.10",
        "protocol": "udp",
        "action": "discard",
        "ttl_seconds": 60,
        "reason": "role test"
    });
    let vpn_rule = json!({"scope": "TRANSIT", "rule": rule});
    let source_only = json!({
        "scope": "TRANSIT",
        "src_prefix": "192.0.2.0/24",
        "protocol": "udp",
        "action": "discard",
        "ttl_seconds": 30,
        "reason": "role test"
    });
    let diversion = json!({
        "profile": "a",
        "scope": {"dst_prefix": "203.0.113.10/32", "protocol": 17, "dst_ports": [53]},
        "ttl_seconds": 60,
        "reason": "role test"
    });
    let vpn_diversion = json!({"scope": "TRANSIT", "diversion": diversion});
    match (method, path) {
        (_, "/v1/health")
        | (_, "/v1/ready")
        | ("get", _)
        | (_, "/v1/auth/logout")
        | (_, "/v1/config/reload")
        | (_, "/v1/config/alerting/test")
        | ("post", "/v1/tokens/{name}/revoke") => None,
        ("post", "/v1/auth/login") => Some(json!({"username": "", "password": ""})),
        ("post", "/v1/vpn/mitigations") | ("post", "/v1/vpn/mitigations/preview") => Some(vpn_rule),
        ("post", "/v1/vpn/source-rules") | ("post", "/v1/vpn/source-rules/preview") => {
            Some(source_only)
        }
        ("post", "/v1/scrubbers/{profile}/arm") => Some(json!({"revision": "role-test"})),
        ("post", "/v1/diversions") | ("post", "/v1/diversions/preview") => Some(diversion),
        ("post", "/v1/vpn/diversions") | ("post", "/v1/vpn/diversions/preview") => {
            Some(vpn_diversion)
        }
        ("post", "/v1/diversions/{id}/withdraw") | ("post", "/v1/mitigations/{id}/withdraw") => {
            Some(json!({"reason": "role test"}))
        }
        ("post", "/v1/events") => Some(json!({
            "timestamp": "2026-12-23T00:00:00Z",
            "source": "fastnetmon",
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood",
            "action": "ban"
        })),
        ("post", "/v1/events/batch") => Some(json!({"events": []})),
        ("post", "/v1/events/preview") => Some(json!({
            "event": {"source": "fastnetmon", "victim_ip": "203.0.113.10", "vector": "udp_flood"},
            "policy": {"kind": "loaded"}
        })),
        ("post", "/v1/mitigations") | ("post", "/v1/mitigations/preview") => Some(rule),
        ("post", "/v1/mitigations/{id}/upstreams") => Some(json!({
            "upstreams": [], "expected_updated_at": "2026-12-25T10:00:00Z", "reason": "role test"
        })),
        ("post", "/v1/mitigations/{id}/extend") => {
            Some(json!({"ttl_seconds": 60, "reason": "role test"}))
        }
        ("post", "/v1/mitigations/withdraw") => {
            Some(json!({"mitigation_ids": [], "reason": "role test"}))
        }
        ("post", "/v1/mitigations/acknowledge") => Some(json!({"mitigation_ids": []})),
        ("post", "/v1/automation/pause") | ("post", "/v1/automation/resume") => {
            Some(json!({"reason": ""}))
        }
        ("post", "/v1/safelist") => Some(json!({"prefix": ""})),
        ("put", "/v1/config/playbooks")
        | ("put", "/v1/config/alerting")
        | ("put", "/v1/config/correlation")
        | ("put", "/v1/preferences")
        | ("post", "/v1/signals/alertmanager")
        | ("post", "/v1/signals/fastnetmon")
        | ("post", "/v1/signals/webhook/{name}") => Some(json!({})),
        ("post", "/v1/signals/corroborator") => Some(json!({"source": "fastnetmon"})),
        ("post", "/v1/detectors/heartbeat") => Some(json!({})),
        ("post", "/v1/operators") => Some(json!({
            "username": "role-target",
            "password": "longenough",
            "role": "bogus"
        })),
        ("post", "/v1/tokens") => Some(json!({"name": "BAD NAME", "scope": "operator"})),
        ("post", "/v1/tokens/{name}/rotate") => Some(json!({})),
        ("put", "/v1/operators/{id}/password") => Some(json!({"new_password": "12345678"})),
        ("delete", _) => None,
        _ => panic!("add a role-test request body for {method} {path}"),
    }
}

fn ingest_token_for<'a>(
    path: &str,
    fastnetmon: &'a str,
    alertmanager: &'a str,
    webhook: &'a str,
) -> &'a str {
    match path {
        "/v1/signals/alertmanager" => alertmanager,
        "/v1/signals/webhook/{name}" => webhook,
        _ => fastnetmon,
    }
}

async fn request_with(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&Value>,
) -> (StatusCode, String) {
    let headers: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let (status, _, body) = send(app, method, path, &headers, body).await;
    (status, body)
}

async fn websocket_status(app: &Router, headers: &[(String, String)]) -> StatusCode {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = {
        let app = app.clone();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() })
    };
    let result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let extra: String = headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect();
        stream
            .write_all(
                format!(
                    "GET /v1/ws/feed HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\n\
                     Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{extra}\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
            assert!(head.len() < 16_384, "bounded handshake");
        }
        let text = String::from_utf8_lossy(&head);
        let code: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
        StatusCode::from_u16(code).unwrap()
    })
    .await
    .unwrap();
    server.abort();
    let _ = server.await;
    result
}

/// Every documented operation has a role decision here, and the HTTP status
/// for a missing credential, each role, each token scope, mTLS and `none`
/// matches it. A new route without a table entry fails before any request.
#[tokio::test]
async fn every_route_has_a_role_decision() {
    let doc = serde_json::to_value(prefixd::api::ApiDoc::openapi()).unwrap();
    let mut documented = std::collections::BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            if ["get", "post", "put", "delete"].contains(&method.as_str()) {
                documented.insert((method.clone(), path.clone()));
            }
        }
    }
    let table: std::collections::BTreeSet<_> = ROUTE_ACCESS
        .iter()
        .map(|(method, path, _)| ((*method).to_string(), (*path).to_string()))
        .collect();
    assert_eq!(
        table.len(),
        ROUTE_ACCESS.len(),
        "duplicate route access entry"
    );
    assert_eq!(
        documented, table,
        "every OpenAPI operation needs one route access entry"
    );

    let f = fixture(AuthMode::Credentials);
    {
        use prefixd::correlation::{WebhookAdapter, WebhookAuth, WebhookFieldMap};
        f.state.correlation_config.write().await.webhook_adapters = vec![WebhookAdapter {
            name: "role-webhook".into(),
            description: "role table".into(),
            enabled: true,
            auth: WebhookAuth::Bearer,
            root_path: None,
            fields: WebhookFieldMap {
                victim_ip: "$.ip".into(),
                vector: Some("$.vector".into()),
                timestamp: None,
                bps: None,
                pps: None,
                confidence: None,
                source_id: None,
                top_dst_ports: None,
                top_src_ports: None,
                action: None,
            },
            vector_map: Default::default(),
            default_vector: None,
            confidence_scale: None,
            source_id_prefix: None,
            transforms: Default::default(),
        }];
    }
    let operator_token = bearer(&f.repo.mint_token_for_test(
        "role-operator",
        TokenScope::Operator,
        None,
    ));
    let admin_token = bearer(
        &f.repo
            .mint_token_for_test("role-admin", TokenScope::Admin, None),
    );
    let fastnetmon_token = bearer(&f.repo.mint_token_for_test(
        "role-ingest-fnm",
        TokenScope::Ingest,
        Some("fastnetmon"),
    ));
    let alertmanager_token = bearer(&f.repo.mint_token_for_test(
        "role-ingest-am",
        TokenScope::Ingest,
        Some("alertmanager"),
    ));
    let webhook_token = bearer(&f.repo.mint_token_for_test(
        "role-ingest-wh",
        TokenScope::Ingest,
        Some("role-webhook"),
    ));
    let viewer_session = login(&f.app, &f.repo, "role-viewer-s", OperatorRole::Viewer).await;
    let operator_session = login(&f.app, &f.repo, "role-operator-s", OperatorRole::Operator).await;
    let admin_session = login(&f.app, &f.repo, "role-admin-s", OperatorRole::Admin).await;

    // Token scopes are ingest, operator and admin; Viewer exists only as a session role.
    let credentials = [
        Credential::None,
        Credential::OperatorToken,
        Credential::AdminToken,
        Credential::ViewerSession,
        Credential::OperatorSession,
        Credential::AdminSession,
        Credential::Mtls,
        Credential::NoneMode,
        Credential::IngestToken,
    ];
    let mtls = fixture(AuthMode::Mtls);
    let none = fixture(AuthMode::None);

    // Both public listener routes outside OpenAPI stay open with any credential.
    for path in ["/metrics", "/openapi.json"] {
        for headers in [
            Vec::new(),
            vec![("authorization".into(), admin_token.clone())],
            vec![("authorization".into(), fastnetmon_token.clone())],
        ] {
            let (status, body) = request_with(&f.app, "GET", path, &headers, None).await;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
        }
    }
    // The WebSocket feed needs a session in credentials and mTLS, works
    // without one in none, and refuses every token and mTLS without a session.
    for (app, headers, expected) in [
        (&f.app, vec![], StatusCode::UNAUTHORIZED),
        (
            &f.app,
            vec![("cookie".into(), viewer_session.clone())],
            StatusCode::SWITCHING_PROTOCOLS,
        ),
        (
            &f.app,
            vec![("cookie".into(), operator_session.clone())],
            StatusCode::SWITCHING_PROTOCOLS,
        ),
        (
            &f.app,
            vec![("cookie".into(), admin_session.clone())],
            StatusCode::SWITCHING_PROTOCOLS,
        ),
        (
            &f.app,
            vec![("authorization".into(), admin_token.clone())],
            StatusCode::UNAUTHORIZED,
        ),
        (
            &f.app,
            vec![("authorization".into(), fastnetmon_token.clone())],
            StatusCode::UNAUTHORIZED,
        ),
        (&mtls.app, vec![], StatusCode::UNAUTHORIZED),
        (&none.app, vec![], StatusCode::SWITCHING_PROTOCOLS),
    ] {
        let status = websocket_status(app, &headers).await;
        assert_eq!(status, expected, "ws headers={headers:?}");
    }

    let mut failures = Vec::new();
    for (method, path, access) in ROUTE_ACCESS {
        let concrete = concrete_path(path);
        let body = role_request_body(method, path);
        for credential in credentials {
            let mut headers = Vec::new();
            let app = match credential {
                Credential::None | Credential::IngestToken => &f.app,
                Credential::OperatorToken => {
                    headers.push(("authorization".into(), operator_token.clone()));
                    &f.app
                }
                Credential::AdminToken => {
                    headers.push(("authorization".into(), admin_token.clone()));
                    &f.app
                }
                Credential::ViewerSession => {
                    headers.push(("cookie".into(), viewer_session.clone()));
                    &f.app
                }
                Credential::OperatorSession => {
                    headers.push(("cookie".into(), operator_session.clone()));
                    &f.app
                }
                Credential::AdminSession => {
                    headers.push(("cookie".into(), admin_session.clone()));
                    &f.app
                }
                Credential::Mtls => &mtls.app,
                Credential::NoneMode => &none.app,
            };
            if matches!(credential, Credential::IngestToken) {
                let token =
                    ingest_token_for(path, &fastnetmon_token, &alertmanager_token, &webhook_token);
                headers.push(("authorization".into(), token.to_string()));
            }
            let (status, response) = if *access == RouteAccess::WebSocket {
                (websocket_status(app, &headers).await, String::new())
            } else {
                request_with(
                    app,
                    &method.to_uppercase(),
                    &concrete,
                    &headers,
                    body.as_ref(),
                )
                .await
            };
            let label = format!("{method} {path} {credential:?}");
            let mut check = |expected: &str, ok: bool| {
                if !ok {
                    failures.push(format!("{label}: {expected}; got {status}: {response}"));
                }
            };
            match access {
                RouteAccess::Public => {}
                RouteAccess::Logout => check("200", status == StatusCode::OK),
                RouteAccess::SessionAny => {
                    let allowed = matches!(
                        credential,
                        Credential::ViewerSession
                            | Credential::OperatorSession
                            | Credential::AdminSession
                    );
                    if allowed {
                        check(
                            "not 401/403",
                            status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
                        );
                    } else {
                        check("401", status == StatusCode::UNAUTHORIZED);
                    }
                }
                RouteAccess::AdminSession => match credential {
                    Credential::AdminSession => check(
                        "not 401/403",
                        status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
                    ),
                    Credential::None => check("401", status == StatusCode::UNAUTHORIZED),
                    _ => check("403", status == StatusCode::FORBIDDEN),
                },
                RouteAccess::SessionViewer => match credential {
                    Credential::ViewerSession
                    | Credential::OperatorSession
                    | Credential::AdminSession => check(
                        "not 401/403",
                        status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
                    ),
                    Credential::None => check("401", status == StatusCode::UNAUTHORIZED),
                    _ => check("403", status == StatusCode::FORBIDDEN),
                },
                RouteAccess::Viewer | RouteAccess::Operator | RouteAccess::Admin => {
                    let required = match access {
                        RouteAccess::Viewer => 0,
                        RouteAccess::Operator => 1,
                        RouteAccess::Admin => 2,
                        _ => unreachable!(),
                    };
                    let allowed = match credential {
                        Credential::Mtls | Credential::NoneMode => true,
                        Credential::OperatorToken
                        | Credential::AdminToken
                        | Credential::ViewerSession
                        | Credential::OperatorSession
                        | Credential::AdminSession => credential.role_rank().unwrap() >= required,
                        Credential::None | Credential::IngestToken => false,
                    };
                    if allowed {
                        check(
                            "not 401/403",
                            status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
                        );
                    } else if matches!(credential, Credential::None) {
                        check("401", status == StatusCode::UNAUTHORIZED);
                    } else {
                        check("403", status == StatusCode::FORBIDDEN);
                    }
                }
                RouteAccess::Ingest => {
                    let allowed = matches!(
                        credential,
                        Credential::IngestToken
                            | Credential::Mtls
                            | Credential::NoneMode
                            | Credential::AdminToken
                            | Credential::AdminSession
                    );
                    if allowed {
                        check(
                            "not 401/403",
                            status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
                        );
                    } else if matches!(credential, Credential::None) {
                        check("401", status == StatusCode::UNAUTHORIZED);
                    } else {
                        check("403", status == StatusCode::FORBIDDEN);
                    }
                }
                RouteAccess::Heartbeat => match credential {
                    Credential::IngestToken => check("204", status == StatusCode::NO_CONTENT),
                    Credential::None
                    | Credential::ViewerSession
                    | Credential::OperatorSession
                    | Credential::AdminSession => check("401", status == StatusCode::UNAUTHORIZED),
                    _ => check("403", status == StatusCode::FORBIDDEN),
                },
                RouteAccess::WebSocket => {
                    let allowed = matches!(
                        credential,
                        Credential::ViewerSession
                            | Credential::OperatorSession
                            | Credential::AdminSession
                            | Credential::NoneMode
                    );
                    if allowed {
                        check("101", status == StatusCode::SWITCHING_PROTOCOLS);
                    } else {
                        check("401", status == StatusCode::UNAUTHORIZED);
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");

    // Body-dependent minimums: a blackhole needs Admin on both creation routes.
    for (path, body) in [
        (
            "/v1/mitigations",
            json!({
                "victim_ip": "203.0.113.10",
                "action": "blackhole",
                "confirm_victim_ip": "192.0.2.1",
                "ttl_seconds": 60,
                "reason": "role test"
            }),
        ),
        (
            "/v1/mitigations",
            json!({
                "victim_ip": "203.0.113.10",
                "action": "blackhole",
                "confirm_victim_ip": "203.0.113.10",
                "ttl_seconds": 60,
                "reason": "role test",
                "upstreams": ["transit-a"]
            }),
        ),
        (
            "/v1/vpn/mitigations",
            json!({
                "scope": "TRANSIT",
                "rule": {
                    "victim_ip": "203.0.113.10",
                    "action": "blackhole",
                    "confirm_victim_ip": "192.0.2.1",
                    "ttl_seconds": 60,
                    "reason": "role test"
                }
            }),
        ),
    ] {
        let (status, _) = request_with(
            &f.app,
            "POST",
            path,
            &[("authorization".into(), operator_token.clone())],
            Some(&body),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "operator blackhole {path}");
        let (status, response) = request_with(
            &f.app,
            "POST",
            path,
            &[("authorization".into(), admin_token.clone())],
            Some(&body),
        )
        .await;
        assert!(
            status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
            "admin blackhole {path}: {status}: {response}"
        );
    }
}
