mod common;

use argon2::{Argon2, PasswordHasher};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use prefixd::AppState;
use prefixd::alerting::AlertingConfig;
use prefixd::bgp::MockAnnouncer;
use prefixd::config::{AuthMode, Settings, TlsConfig};
use prefixd::correlation::CorrelationConfig;
use prefixd::db::{ListParams, MockRepository, RepositoryTrait};
use prefixd::domain::{OperatorRole, TokenScope};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Barrier;
use tower::ServiceExt;
use tower_sessions::MemoryStore;

const PASSWORD: &str = "config-revision-test-password";
const PLAYBOOKS: &str = "/v1/config/playbooks";
const ALERTING: &str = "/v1/config/alerting";
const CORRELATION: &str = "/v1/config/correlation";
const SEEDED_SECRET: &str = "seed-alerting-secret-9d4a6f2c";

struct Fixture {
    state: Arc<AppState>,
    repo: Arc<MockRepository>,
    app: Router,
}

fn settings(mode: AuthMode) -> Settings {
    let mut settings = common::test_settings();
    settings.http.auth.mode = mode;
    if mode == AuthMode::Mtls {
        settings.http.tls = Some(TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
            ca_path: Some("ca.pem".into()),
        });
    }
    settings
}

fn fixture_at(_mode: AuthMode, config_dir: &Path, settings: Settings) -> Fixture {
    fixture_with_books(config_dir, settings, common::test_playbooks())
}

fn fixture_with_books(
    config_dir: &Path,
    settings: Settings,
    books: prefixd::config::Playbooks,
) -> Fixture {
    let repo = Arc::new(MockRepository::new());
    let state = AppState::new(
        settings,
        common::test_inventory(),
        books,
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        config_dir.to_path_buf(),
    )
    .expect("create config revision fixture state");
    let app =
        prefixd::api::create_test_router_with_session_store(state.clone(), MemoryStore::default());
    Fixture { state, repo, app }
}

fn fixture(mode: AuthMode) -> (tempfile::TempDir, Fixture) {
    let dir = tempfile::tempdir().unwrap();
    let fixture = fixture_at(mode, dir.path(), settings(mode));
    (dir, fixture)
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value, String, HeaderMap) {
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
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json, text, headers)
}

async fn login(app: &Router, repo: &MockRepository, username: &str, role: OperatorRole) -> String {
    let hash = Argon2::default()
        .hash_password_with_salt(PASSWORD.as_bytes(), b"config-revision-tests")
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

async fn get(app: &Router, path: &str, headers: &[(&str, &str)]) -> (StatusCode, Value, String) {
    let (status, body, text, _) = send(app, "GET", path, headers, None).await;
    (status, body, text)
}

async fn revision(app: &Router, path: &str, headers: &[(&str, &str)]) -> String {
    let (status, body, text) = get(app, path, headers).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    body["revision"]
        .as_str()
        .unwrap_or_else(|| panic!("no revision in {text}"))
        .to_owned()
}

fn base_value(path: &str) -> Value {
    match path {
        PLAYBOOKS => serde_json::to_value(common::test_playbooks()).unwrap(),
        ALERTING => json!({"destinations": [], "events": ["mitigation.created"]}),
        CORRELATION => serde_json::to_value(CorrelationConfig::default()).unwrap(),
        _ => panic!("unknown config path {path}"),
    }
}

fn put_value(path: &str, value: Value, revision: &str) -> Value {
    if path == CORRELATION {
        json!({"config": value, "revision": revision})
    } else {
        let mut value = value;
        value["revision"] = Value::String(revision.to_owned());
        value
    }
}

async fn udp_ban(app: &Router) -> (StatusCode, Value) {
    let event = json!({
        "timestamp": jiff::Timestamp::now(), "source": "fastnetmon",
        "victim_ip": "203.0.113.10", "vector": "udp_flood",
        "bps": 1_000_000_000, "pps": 100_000, "confidence": 0.95
    });
    let (status, body, _, _) = send(app, "POST", "/v1/events", &[], Some(event)).await;
    (status, body)
}

#[tokio::test]
async fn manual_preview_creation_and_extension_use_running_timers() {
    let dir = tempfile::tempdir().unwrap();
    let mut settings = settings(AuthMode::None);
    settings.mode = prefixd::config::OperationMode::Enforced;
    settings.timers.min_ttl_seconds = 90;
    settings.timers.max_ttl_seconds = 900;
    let f = fixture_at(AuthMode::None, dir.path(), settings);
    let (_, config, _) = get(&f.app, "/v1/config/settings", &[]).await;
    for (key, value) in [("min_ttl_seconds", 90), ("max_ttl_seconds", 900)] {
        assert_eq!(config["settings"]["timers"][key], value);
        assert!(config["settings"]["guardrails"].get(key).is_none());
    }
    let request = |ttl| {
        json!({"victim_ip":"203.0.113.10", "protocol":"udp", "dst_ports":[53],
        "action":"discard", "ttl_seconds":ttl, "reason":"manual timer check"})
    };
    for path in ["/v1/mitigations/preview", "/v1/mitigations"] {
        for ttl in [60, 1200] {
            let (status, body, _, _) = send(&f.app, "POST", path, &[], Some(request(ttl))).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert_eq!(body["code"], "ttl_out_of_bounds", "{body}");
        }
    }
    assert_eq!(f.repo.count_active_global().await.unwrap(), 0);
    let (status, body, _, _) =
        send(&f.app, "POST", "/v1/mitigations", &[], Some(request(90))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["mitigation_id"].as_str().unwrap();
    let path = format!("/v1/mitigations/{id}/extend");
    let saved = f.repo.get_mitigation(id.parse().unwrap()).await.unwrap();
    for ttl in [60, 1200, 900] {
        let input = json!({"ttl_seconds":ttl, "reason":"timer check"});
        let (status, body, _, _) = send(&f.app, "POST", &path, &[], Some(input)).await;
        if ttl == 900 {
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["extended"], true);
        } else {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert_eq!(body["code"], "ttl_out_of_bounds");
            assert_eq!(
                f.repo.get_mitigation(id.parse().unwrap()).await.unwrap(),
                saved
            );
        }
    }
}
#[tokio::test]
async fn incompatible_startup_ttls_leave_admission_guarded_and_show_in_health() {
    let mut warnings = Vec::new();
    for (ttl, lifetime, code, setting) in [
        (1900, None, "ttl_out_of_bounds", "timers.max_ttl_seconds"),
        (
            120,
            Some(100),
            "lifetime_cap_exceeded",
            "guardrails.max_lifetime_seconds",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = settings(AuthMode::None);
        settings.mode = prefixd::config::OperationMode::Enforced;
        settings.guardrails.max_lifetime_seconds = lifetime;
        let mut books =
            prefixd::config::Playbooks::from_yaml(include_str!("../configs/playbooks.yaml"))
                .unwrap();
        books.playbooks[0].steps[0].ttl_seconds = ttl;
        let fixture = fixture_with_books(dir.path(), settings, books);
        let (status, body) = udp_ban(&fixture.app).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["code"], code, "{body}");
        assert_eq!(fixture.repo.count_active_global().await.unwrap(), 0);
        let (status, detail, _) = get(&fixture.app, "/v1/health/detail", &[]).await;
        assert_eq!(status, StatusCode::OK);
        warnings.push((setting, detail["playbook_ttl_warnings"].to_string()));
    }
    for (setting, messages) in warnings {
        assert!(messages.contains(setting), "{messages}");
    }
}

#[tokio::test]
async fn removed_ttl_overrides_block_startup_check_and_atomic_reload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("prefixd.yaml");
    let settings = settings(AuthMode::None);
    common::reload::complete(dir.path(), &settings);
    let clean = std::fs::read_to_string(&path).unwrap();
    let f = fixture_at(AuthMode::None, dir.path(), settings);
    let mut changed = common::test_playbooks();
    changed.playbooks[0].steps[0].ttl_seconds = 150;
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&changed).unwrap(),
    )
    .unwrap();
    for keys in [
        "min_ttl_seconds: 30",
        "max_ttl_seconds: 900",
        "min_ttl_seconds: 30\n  max_ttl_seconds: 1800",
        "min_ttl_seconds: 60\n  max_ttl_seconds: 900",
        "max_ttl_seconds: secret-canary",
        // A sequence key in unrelated YAML cannot hide the old limit.
        "max_ttl_seconds: 900\n  metadata: {[a, b]: true}",
    ] {
        let yaml = clean.replace("guardrails:", &format!("guardrails:\n  {keys}"));
        std::fs::write(&path, yaml).unwrap();
        let refused = |message: &str| {
            for key in ["min_ttl_seconds", "max_ttl_seconds"] {
                let hint = format!("remove `guardrails.{key}`: move its value to `timers.{key}`");
                assert_eq!(message.contains(&hint), keys.contains(key), "{message}");
            }
            assert!(!message.contains("secret-canary"));
        };
        for args in [None, Some("--check")] {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_prefixd"))
                .args(args)
                .arg("--config")
                .arg(dir.path())
                .env_remove("DATABASE_URL")
                .output()
                .unwrap();
            assert!(!output.status.success());
            refused(&String::from_utf8_lossy(&output.stderr));
        }
        // The controller logs the detailed refusal. The HTTP response never
        // echoes loader text for a file that can contain secrets.
        refused(&f.state.reload_config().await.unwrap_err().to_string());
        let (status, body, text, _) = send(&f.app, "POST", "/v1/config/reload", &[], None).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
        assert_eq!(body["code"], "config_invalid");
        assert_eq!(
            body["error"],
            "reload failed: prefixd.yaml is invalid; running configuration unchanged; see controller log"
        );
        assert_eq!(
            f.state.playbooks.read().await.playbooks[0].steps[0].ttl_seconds,
            120
        );
    }
    std::fs::write(path, clean).unwrap();
    reload_ok(&f.app).await;
    assert_eq!(
        f.state.playbooks.read().await.playbooks[0].steps[0].ttl_seconds,
        150
    );
}

#[tokio::test]
async fn incompatible_ttl_never_replaces_running_playbooks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("playbooks.yaml");
    let original = serde_saphyr::to_string(&common::test_playbooks()).unwrap();
    std::fs::write(&path, &original).unwrap();
    let mut settings = settings(AuthMode::None);
    common::reload::complete(dir.path(), &settings);
    let fixture = fixture_at(AuthMode::None, dir.path(), settings.clone());
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let mut draft = base_value(PLAYBOOKS);
    draft["playbooks"][0]["steps"][0]["ttl_seconds"] = json!(1900);
    for check in [false, true] {
        let mut body = put_value(PLAYBOOKS, draft.clone(), &rev);
        body["check_only"] = json!(check);
        let (status, _, text, _) = send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert!(text.contains("timers.max_ttl_seconds 1800 (running limit; a change in prefixd.yaml needs a restart)"), "{text}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(revision(&fixture.app, PLAYBOOKS, &[]).await, rev);
    }
    settings.timers.max_ttl_seconds = 2100;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&settings).unwrap(),
    )
    .unwrap();
    std::fs::write(&path, serde_saphyr::to_string(&draft).unwrap()).unwrap();
    let (status, _, text, _) = send(&fixture.app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert!(text.contains("timers.max_ttl_seconds"), "{text}");
    assert!(
        text.contains("1800 (running limit; a change in prefixd.yaml needs a restart)"),
        "{text}"
    );
    assert_eq!(revision(&fixture.app, PLAYBOOKS, &[]).await, rev);
    assert_eq!(
        fixture.state.playbooks.read().await.playbooks[0].steps[0].ttl_seconds,
        120
    );
    // A TTL conflict against the next start only warns, as it does at startup.
    settings.timers.max_ttl_seconds = 100;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&settings).unwrap(),
    )
    .unwrap();
    std::fs::write(
        &path,
        serde_saphyr::to_string(&base_value(PLAYBOOKS)).unwrap(),
    )
    .unwrap();
    let (status, report, text, _) =
        send(&fixture.app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| {
                let warning = warning.as_str().unwrap();
                warning.contains("after the next restart (prefixd.yaml):")
                    && warning.contains("timers.max_ttl_seconds 100")
            }),
        "{report}"
    );
    assert_eq!(
        fixture.state.playbooks.read().await.playbooks[0].steps[0].ttl_seconds,
        120
    );
    let mut books = common::test_playbooks();
    books.playbooks[0].steps[0].ttl_seconds = 100;
    std::fs::write(&path, serde_saphyr::to_string(&books).unwrap()).unwrap();
    let (status, _, text, _) = send(&fixture.app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        fixture.state.playbooks.read().await.playbooks[0].steps[0].ttl_seconds,
        100
    );
}

fn blackhole_draft(ttl_seconds: u32, unban_hold_seconds: u32) -> Value {
    json!({
        "playbooks": [{
            "name": "rtbh",
            "match": {"vector": "udp_flood"},
            "unban_hold_seconds": unban_hold_seconds,
            "steps": [{"action": "blackhole", "ttl_seconds": ttl_seconds}]
        }]
    })
}

#[tokio::test]
async fn blackhole_limits_after_the_next_restart_refuse_save_check_preview_and_reload() {
    let dir = tempfile::tempdir().unwrap();
    let mut running = settings(AuthMode::None);
    running.blackhole.enabled = true;
    running.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
    running.blackhole.max_ttl_seconds = 600;
    let mut next = running.clone();
    next.blackhole.max_ttl_seconds = 300;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&next).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
    )
    .unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), running);
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let original = std::fs::read(dir.path().join("playbooks.yaml")).unwrap();
    let draft = blackhole_draft(450, 400);
    for check_only in [true, false] {
        let mut body = put_value(PLAYBOOKS, draft.clone(), &rev);
        if check_only {
            body["check_only"] = json!(true);
        }
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{check_only}: {text}");
        let errors = response["details"]["errors"].as_array().unwrap();
        assert!(
            errors.iter().any(|error| {
                let error = error.as_str().unwrap();
                error.contains("after the next restart (prefixd.yaml):")
                    && error.contains("ttl_seconds 450 exceeds blackhole.max_ttl_seconds 300")
            }),
            "{response}"
        );
        assert!(
            errors.iter().any(|error| {
                error.as_str().unwrap().contains(
                    "after the next restart (prefixd.yaml): playbook \"rtbh\": unban_hold_seconds 400 exceeds blackhole.max_ttl_seconds 300",
                )
            }),
            "{response}"
        );
        assert!(!text.contains("running limit"), "{text}");
    }
    assert_eq!(
        std::fs::read(dir.path().join("playbooks.yaml")).unwrap(),
        original
    );
    assert_eq!(revision(&fixture.app, PLAYBOOKS, &[]).await, rev);

    let preview = json!({
        "event": {"source": "fastnetmon", "victim_ip": "203.0.113.10", "vector": "udp_flood"},
        "policy": {"kind": "draft", "playbooks": draft["playbooks"]}
    });
    let (status, response, text, _) = send(
        &fixture.app,
        "POST",
        "/v1/events/preview",
        &[],
        Some(preview),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(
        response["details"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|error| error
                .as_str()
                .unwrap()
                .contains("after the next restart (prefixd.yaml):")),
        "{response}"
    );

    let books: prefixd::config::Playbooks = serde_json::from_value(draft).unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&books).unwrap(),
    )
    .unwrap();
    let (status, response, text, _) =
        send(&fixture.app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert!(
        text.contains("after the next restart (prefixd.yaml):"),
        "{text}"
    );
    assert!(text.contains("blackhole.max_ttl_seconds 300"), "{text}");
    assert_eq!(response["code"], "config_invalid", "{response}");
    assert_eq!(revision(&fixture.app, PLAYBOOKS, &[]).await, rev);
}

#[tokio::test]
async fn lowering_a_blackhole_limit_works_in_either_order_without_restart() {
    for disk_first in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut running = settings(AuthMode::None);
        running.blackhole.enabled = true;
        running.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
        running.blackhole.max_ttl_seconds = 600;
        let mut disk = running.clone();
        disk.blackhole.max_ttl_seconds = if disk_first { 300 } else { 600 };
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&disk).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("inventory.yaml"),
            serde_saphyr::to_string(&common::test_inventory()).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("playbooks.yaml"),
            serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
        )
        .unwrap();
        let fixture = fixture_at(AuthMode::None, dir.path(), running);
        let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
        let body = put_value(PLAYBOOKS, blackhole_draft(250, 200), &rev);
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::OK, "disk_first={disk_first}: {text}");
        assert_eq!(response["warnings"], Value::Null, "{response}");
        if !disk_first {
            disk.blackhole.max_ttl_seconds = 300;
            std::fs::write(
                dir.path().join("prefixd.yaml"),
                serde_saphyr::to_string(&disk).unwrap(),
            )
            .unwrap();
        }
        let report = reload_ok(&fixture.app).await;
        assert_eq!(report.get("warnings"), None, "{report}");
        assert_eq!(
            fixture.state.playbooks.read().await.playbooks[0].steps[0].ttl_seconds,
            250
        );
    }
}

#[tokio::test]
async fn an_unreadable_prefixd_warns_on_playbook_check_and_save_without_blocking() {
    const SECRET: &str = "postgres://operator:secret-canary@db.invalid/prefixd";
    let dir = tempfile::tempdir().unwrap();
    let running = settings(AuthMode::None);
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        format!("timers:\n  max_ttl_seconds: [\"{SECRET}\"\n"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
    )
    .unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), running);
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let mut draft = base_value(PLAYBOOKS);
    draft["playbooks"][0]["name"] = json!("edited");
    for (check_only, revision) in [(true, rev.clone()), (false, rev)] {
        let mut body = put_value(PLAYBOOKS, draft.clone(), &revision);
        if check_only {
            body["check_only"] = json!(true);
        }
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{check_only}: {text}");
        let warnings = response["warnings"].as_array().unwrap();
        assert!(
            warnings.iter().any(|warning| warning
                .as_str()
                .unwrap()
                .contains("prefixd.yaml could not be read or parsed")),
            "{response}"
        );
        assert!(!text.contains(SECRET), "{text}");
    }
    std::fs::remove_file(dir.path().join("prefixd.yaml")).unwrap();
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    draft["playbooks"][0]["name"] = json!("edited again");
    let mut body = put_value(PLAYBOOKS, draft, &rev);
    body["check_only"] = json!(true);
    let (status, response, text, _) = send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        response["warnings"][0]
            .as_str()
            .unwrap()
            .contains("prefixd.yaml could not be read or parsed"),
        "{response}"
    );
}

#[tokio::test]
async fn bad_ttl_after_the_next_restart_only_warns_on_save_and_check() {
    let dir = tempfile::tempdir().unwrap();
    let running = settings(AuthMode::None);
    let mut disk = running.clone();
    disk.timers.max_ttl_seconds = 100;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&disk).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
    )
    .unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), running);
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let mut draft = base_value(PLAYBOOKS);
    draft["playbooks"][0]["name"] = json!("edited");
    for check_only in [true, false] {
        let mut body = put_value(PLAYBOOKS, draft.clone(), &rev);
        if check_only {
            body["check_only"] = json!(true);
        }
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{check_only}: {text}");
        let warnings = response["warnings"].as_array().unwrap();
        assert!(
            warnings.iter().any(|warning| {
                let warning = warning.as_str().unwrap();
                warning.contains("after the next restart (prefixd.yaml):")
                    && warning.contains("timers.max_ttl_seconds 100")
            }),
            "{response}"
        );
    }
}

#[tokio::test]
async fn unchanged_prefixd_limits_report_each_blackhole_issue_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut running = settings(AuthMode::None);
    running.blackhole.enabled = true;
    running.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
    running.blackhole.max_ttl_seconds = 300;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&running).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
    )
    .unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), running);
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let draft = blackhole_draft(450, 400);
    let assert_once = |errors: &[Value], context: &str| {
        let count = |needle: &str| {
            errors
                .iter()
                .filter(|error| {
                    error.as_str().is_some_and(|error| {
                        error.contains(needle) && error.contains("running limit")
                    })
                })
                .count()
        };
        assert_eq!(
            count("blackhole step ttl_seconds 450 exceeds blackhole.max_ttl_seconds 300"),
            1,
            "{context}: {errors:?}"
        );
        assert_eq!(
            count("unban_hold_seconds 400 exceeds blackhole.max_ttl_seconds 300"),
            1,
            "{context}: {errors:?}"
        );
        assert!(
            errors.iter().all(|error| {
                !error
                    .as_str()
                    .unwrap()
                    .contains("after the next restart (prefixd.yaml)")
            }),
            "{context}: {errors:?}"
        );
    };
    for check_only in [true, false] {
        let mut body = put_value(PLAYBOOKS, draft.clone(), &rev);
        if check_only {
            body["check_only"] = json!(true);
        }
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{check_only}: {text}");
        assert_once(
            response["details"]["errors"].as_array().unwrap(),
            &format!("save check_only={check_only}"),
        );
    }
    let preview = json!({
        "event": {"source": "fastnetmon", "victim_ip": "203.0.113.10", "vector": "udp_flood"},
        "policy": {"kind": "draft", "playbooks": draft["playbooks"]}
    });
    let (status, response, text, _) = send(
        &fixture.app,
        "POST",
        "/v1/events/preview",
        &[],
        Some(preview),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert_once(
        response["details"]["errors"].as_array().unwrap(),
        "draft preview",
    );
    let books: prefixd::config::Playbooks = serde_json::from_value(draft).unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&books).unwrap(),
    )
    .unwrap();
    let (status, _, text, _) = send(&fixture.app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert_eq!(
        text.matches("exceeds blackhole.max_ttl_seconds 300")
            .count(),
        2,
        "{text}"
    );
    assert!(
        !text.contains("after the next restart (prefixd.yaml)"),
        "{text}"
    );
    assert_eq!(
        revision(&fixture.app, PLAYBOOKS, &[]).await,
        rev,
        "a refused save or reload must not publish"
    );
}

#[tokio::test]
async fn lowered_blackhole_limit_reports_both_limits_when_both_fail() {
    let dir = tempfile::tempdir().unwrap();
    let mut running = settings(AuthMode::None);
    running.blackhole.enabled = true;
    running.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
    running.blackhole.max_ttl_seconds = 600;
    let mut disk = running.clone();
    disk.blackhole.max_ttl_seconds = 300;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&disk).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
    )
    .unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), running);
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let draft = blackhole_draft(650, 400);
    let assert_both = |errors: &[Value], context: &str| {
        let has = |needle: &str| {
            errors
                .iter()
                .filter_map(Value::as_str)
                .any(|error| error.contains(needle))
        };
        assert!(
            has(
                "blackhole step ttl_seconds 650 exceeds blackhole.max_ttl_seconds 600 (running limit"
            ),
            "{context}: {errors:?}"
        );
        assert!(
            has(
                "after the next restart (prefixd.yaml): configuration error: playbook \"rtbh\" blackhole step ttl_seconds 650 exceeds blackhole.max_ttl_seconds 300"
            ),
            "{context}: {errors:?}"
        );
        assert!(
            has(
                "after the next restart (prefixd.yaml): playbook \"rtbh\": unban_hold_seconds 400 exceeds blackhole.max_ttl_seconds 300"
            ),
            "{context}: {errors:?}"
        );
        assert!(
            !errors.iter().filter_map(Value::as_str).any(|error| error
                .contains("unban_hold_seconds 400 exceeds blackhole.max_ttl_seconds 600")),
            "{context}: {errors:?}"
        );
        assert_eq!(errors.len(), 3, "{context}: {errors:?}");
    };
    for check_only in [true, false] {
        let mut body = put_value(PLAYBOOKS, draft.clone(), &rev);
        if check_only {
            body["check_only"] = json!(true);
        }
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{check_only}: {text}");
        assert_both(
            response["details"]["errors"].as_array().unwrap(),
            &format!("save check_only={check_only}"),
        );
    }
    let preview = json!({
        "event": {"source": "fastnetmon", "victim_ip": "203.0.113.10", "vector": "udp_flood"},
        "policy": {"kind": "draft", "playbooks": draft["playbooks"]}
    });
    let (status, response, text, _) = send(
        &fixture.app,
        "POST",
        "/v1/events/preview",
        &[],
        Some(preview),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert_both(
        response["details"]["errors"].as_array().unwrap(),
        "draft preview",
    );
    let books: prefixd::config::Playbooks = serde_json::from_value(draft).unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&books).unwrap(),
    )
    .unwrap();
    let (status, response, text, _) =
        send(&fixture.app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    let error = response["error"].as_str().unwrap();
    assert!(
        error.contains("ttl_seconds 650 exceeds blackhole.max_ttl_seconds 600 (running limit"),
        "{text}"
    );
    assert!(
        error.contains("after the next restart (prefixd.yaml): configuration error: playbook \"rtbh\" blackhole step ttl_seconds 650 exceeds blackhole.max_ttl_seconds 300"),
        "{text}"
    );
    assert!(
        error.contains("after the next restart (prefixd.yaml): playbook \"rtbh\": unban_hold_seconds 400 exceeds blackhole.max_ttl_seconds 300"),
        "{text}"
    );
    assert_eq!(
        error
            .matches("after the next restart (prefixd.yaml):")
            .count(),
        2,
        "{text}"
    );
}

fn repair_book(name: &str, mode: &str, vector: &str, ttl: u32) -> Value {
    json!({
        "name": name,
        "mode": mode,
        "match": {"vector": vector},
        "steps": [{"action": "blackhole", "ttl_seconds": ttl}]
    })
}

fn repair_books(a: u32, b: u32, observed: u32, police_min_pps: Option<u64>) -> Value {
    let mut police_match = json!({"vector": "icmp_flood"});
    if let Some(min) = police_min_pps {
        police_match["min_pps"] = json!(min);
    }
    json!({
        "playbooks": [
            repair_book("bh_a", "enforce", "udp_flood", a),
            repair_book("bh_b", "enforce", "syn_flood", b),
            repair_book("bh_obs", "observe", "ack_flood", observed),
            {
                "name": "police",
                "mode": "enforce",
                "match": police_match,
                "steps": [{"action": "discard", "ttl_seconds": 120}]
            }
        ]
    })
}

fn repair_setup(running_ttl: u32, disk_ttl: u32) -> (tempfile::TempDir, Fixture, Value) {
    let dir = tempfile::tempdir().unwrap();
    let mut running = settings(AuthMode::None);
    running.mode = prefixd::config::OperationMode::Enforced;
    running.blackhole.enabled = true;
    running.blackhole.leased = true;
    running.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
    running.blackhole.max_ttl_seconds = running_ttl;
    let mut disk = running.clone();
    disk.blackhole.max_ttl_seconds = disk_ttl;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&disk).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    let initial = repair_books(450, 450, 450, None);
    let books: prefixd::config::Playbooks = serde_json::from_value(initial.clone()).unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&books).unwrap(),
    )
    .unwrap();
    let fixture = fixture_with_books(dir.path(), running, books);
    (dir, fixture, initial)
}

fn assertions_for_next_start_warnings(response: &Value, names: &[&str]) {
    let warnings = response["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("no warnings in {response}"));
    assert_eq!(warnings.len(), names.len(), "{response}");
    for name in names {
        assert!(
            warnings.iter().any(|warning| {
                let warning = warning.as_str().unwrap();
                warning.contains("after the next restart (prefixd.yaml):")
                    && warning.contains(&format!("playbook {name:?}"))
            }),
            "{name}: {response}"
        );
    }
}

#[tokio::test]
async fn repairing_playbooks_one_at_a_time_warns_for_issues_that_already_exist() {
    let (_dir, fixture, _) = repair_setup(600, 300);
    let mut rev = revision(&fixture.app, PLAYBOOKS, &[]).await;

    // Repair bh_a: bh_b and bh_obs were already invalid under the file's limit.
    let body = put_value(PLAYBOOKS, repair_books(250, 450, 450, None), &rev);
    let (status, response, text, _) = send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assertions_for_next_start_warnings(&response, &["bh_b", "bh_obs"]);
    rev = response["revision"].as_str().unwrap().to_owned();

    // An edit of an unrelated playbook succeeds while the file still has issues.
    let body = put_value(PLAYBOOKS, repair_books(250, 450, 450, Some(1000)), &rev);
    let (status, response, text, _) = send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assertions_for_next_start_warnings(&response, &["bh_b", "bh_obs"]);
    rev = response["revision"].as_str().unwrap().to_owned();

    // Repair bh_b: only bh_obs remains invalid.
    let body = put_value(PLAYBOOKS, repair_books(250, 250, 450, Some(1000)), &rev);
    let (status, response, text, _) = send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assertions_for_next_start_warnings(&response, &["bh_obs"]);
    rev = response["revision"].as_str().unwrap().to_owned();

    // Repair bh_obs: no issues remain.
    let body = put_value(PLAYBOOKS, repair_books(250, 250, 250, Some(1000)), &rev);
    let (status, response, text, _) = send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(response["warnings"], Value::Null, "{response}");
    let rev = response["revision"].as_str().unwrap().to_owned();

    // A save that adds a new issue is refused, for save and check.
    for check_only in [true, false] {
        let mut body = put_value(PLAYBOOKS, repair_books(350, 250, 250, Some(1000)), &rev);
        if check_only {
            body["check_only"] = json!(true);
        }
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{check_only}: {text}");
        let errors = response["details"]["errors"].as_array().unwrap();
        assert!(
            errors.iter().any(|error| {
                let error = error.as_str().unwrap();
                error.contains("after the next restart (prefixd.yaml):")
                    && error.contains("playbook \"bh_a\"")
                    && error.contains("350")
            }),
            "{response}"
        );
    }
    assert_eq!(revision(&fixture.app, PLAYBOOKS, &[]).await, rev);
}

#[tokio::test]
async fn reload_repairs_playbooks_one_at_a_time_and_warns_for_remaining_issues() {
    let (dir, fixture, _) = repair_setup(600, 300);
    let path = dir.path().join("playbooks.yaml");
    let write = |value: Value| {
        let books: prefixd::config::Playbooks = serde_json::from_value(value).unwrap();
        std::fs::write(&path, serde_saphyr::to_string(&books).unwrap()).unwrap();
    };

    write(repair_books(250, 450, 450, None));
    let report = reload_ok(&fixture.app).await;
    assertions_for_next_start_warnings(&report, &["bh_b", "bh_obs"]);

    write(repair_books(250, 250, 450, None));
    let report = reload_ok(&fixture.app).await;
    assertions_for_next_start_warnings(&report, &["bh_obs"]);

    write(repair_books(250, 250, 250, None));
    let report = reload_ok(&fixture.app).await;
    assert_eq!(report.get("warnings"), None, "{report}");
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;

    // A reload that adds a new issue is refused and publishes nothing.
    write(repair_books(350, 250, 250, None));
    let (status, response, text, _) =
        send(&fixture.app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert!(
        text.contains("after the next restart (prefixd.yaml):")
            && text.contains("bh_a")
            && text.contains("350"),
        "{text}"
    );
    assert_eq!(response["code"], "config_invalid", "{response}");
    assert_eq!(revision(&fixture.app, PLAYBOOKS, &[]).await, rev);
    assert_eq!(
        fixture.state.playbooks.read().await.playbooks[0].steps[0].ttl_seconds,
        250
    );
}

#[tokio::test]
async fn next_start_check_uses_the_configured_backend_capabilities() {
    let dir = tempfile::tempdir().unwrap();
    let mut running = settings(AuthMode::None);
    running.mode = prefixd::config::OperationMode::Enforced;
    running.blackhole.enabled = true;
    running.blackhole.leased = true;
    running.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
    running.blackhole.max_ttl_seconds = 600;
    let mut disk = running.clone();
    disk.bgp.mode = prefixd::config::BgpMode::Gobgp;
    disk.bgp.gobgp_grpc = "127.0.0.1:50051".into();
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&disk).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
    )
    .unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), running);
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let draft = blackhole_draft(250, 200);
    for check_only in [true, false] {
        let mut body = put_value(PLAYBOOKS, draft.clone(), &rev);
        if check_only {
            body["check_only"] = json!(true);
        }
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{check_only}: {text}");
        let errors = response["details"]["errors"].as_array().unwrap();
        assert!(
            errors.iter().any(|error| {
                let error = error.as_str().unwrap();
                error.contains("after the next restart (prefixd.yaml):")
                    && error.contains("injection lease")
            }),
            "{response}"
        );
    }
    // Control: the same next start with the running Mock backend accepts it.
    disk.bgp.mode = prefixd::config::BgpMode::Mock;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&disk).unwrap(),
    )
    .unwrap();
    let body = put_value(PLAYBOOKS, draft, &rev);
    let (status, response, text, _) = send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(response["warnings"], Value::Null, "{response}");
}

#[tokio::test]
async fn fifo_prefixd_warns_on_playbook_check_and_save_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let running = settings(AuthMode::None);
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
    )
    .unwrap();
    make_fifo(&dir.path().join("prefixd.yaml"));
    let fixture = fixture_at(AuthMode::None, dir.path(), running);
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let mut draft = base_value(PLAYBOOKS);
    draft["playbooks"][0]["name"] = json!("edited");
    for check_only in [true, false] {
        let mut body = put_value(PLAYBOOKS, draft.clone(), &rev);
        if check_only {
            body["check_only"] = json!(true);
        }
        let (status, text) =
            send_within_deadline(fixture.app.clone(), "PUT", PLAYBOOKS, Some(body));
        assert_eq!(status, StatusCode::OK, "{check_only}: {text}");
        assert!(
            text.contains("prefixd.yaml could not be read or parsed"),
            "{check_only}: {text}"
        );
    }
}

#[tokio::test]
async fn unchanged_prefixd_limits_report_each_warning_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut running = settings(AuthMode::None);
    running.timers.unban_hold_seconds = 120;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&running).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
    )
    .unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), running);
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let mut draft = base_value(PLAYBOOKS);
    draft["playbooks"][0]["name"] = json!("udp_flood_edited");
    for check_only in [true, false] {
        let mut body = put_value(PLAYBOOKS, draft.clone(), &rev);
        if check_only {
            body["check_only"] = json!(true);
        }
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{check_only}: {text}");
        let warnings = response["warnings"].as_array().unwrap();
        let hold = warnings
            .iter()
            .filter(|warning| {
                warning.as_str().unwrap().contains(
                    "playbook \"syn_flood\" inherits unban_hold_seconds 120 above its first step ttl_seconds 60",
                )
            })
            .count();
        assert_eq!(hold, 1, "{check_only}: {response}");
        assert!(
            warnings.iter().all(|warning| {
                let warning = warning.as_str().unwrap();
                warning.contains("running limit")
                    && !warning.contains("after the next restart (prefixd.yaml)")
            }),
            "{check_only}: {response}"
        );
    }
    let report = reload_ok(&fixture.app).await;
    let warnings = report["warnings"].as_array().unwrap();
    assert_eq!(
        warnings
            .iter()
            .filter(|warning| warning
                .as_str()
                .unwrap()
                .contains("inherits unban_hold_seconds 120 above its first step ttl_seconds 60"))
            .count(),
        1,
        "{report}"
    );
    assert!(
        warnings.iter().all(|warning| {
            let warning = warning.as_str().unwrap();
            warning.contains("running limit")
                && !warning.contains("after the next restart (prefixd.yaml)")
        }),
        "{report}"
    );
}

#[tokio::test]
async fn an_unused_step_ttl_blocks_neither_save_nor_reload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("playbooks.yaml");
    let mut books = common::test_playbooks();
    std::fs::write(&path, serde_saphyr::to_string(&books).unwrap()).unwrap();
    let settings = settings(AuthMode::None);
    common::reload::complete(dir.path(), &settings);
    let fixture = fixture_at(AuthMode::None, dir.path(), settings);
    let mut later = books.playbooks[0].steps[0].clone();
    later.ttl_seconds = 3600;
    books.playbooks[0].steps.push(later);
    let rev = revision(&fixture.app, PLAYBOOKS, &[]).await;
    let mut draft = base_value(PLAYBOOKS);
    draft["playbooks"] = serde_json::to_value(&books.playbooks).unwrap();
    for (method, uri, body) in [
        ("PUT", PLAYBOOKS, Some(put_value(PLAYBOOKS, draft, &rev))),
        ("POST", "/v1/config/reload", None),
    ] {
        let (status, _, text, _) = send(&fixture.app, method, uri, &[], body).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {text}");
        let running = fixture.state.playbooks.read().await.playbooks[0].clone();
        assert_eq!(running.steps[1].ttl_seconds, 3600, "{uri}");
        let (_, detail, _) = get(&fixture.app, "/v1/health/detail", &[]).await;
        assert_eq!(detail["playbook_ttl_warnings"], json!([]), "{uri}");
    }
}

#[cfg(feature = "bgp-rustbgpd")]
#[tokio::test]
async fn detector_guide_playbooks_pass_with_their_settings() {
    use prefixd::config::AppConfig;
    let dir = tempfile::tempdir().unwrap();
    let mut tested_police = false;
    for entry in std::fs::read_dir("docs/how-to/detectors").unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "md") {
            continue;
        }
        let guide = std::fs::read_to_string(&path).unwrap();
        if !guide.contains("```yaml\nplaybooks:") {
            continue;
        }
        let shipped: Value =
            serde_saphyr::from_str(include_str!("../configs/prefixd.yaml")).unwrap();
        let mut settings = shipped.clone();
        for block in guide.split("```yaml\n").skip(1) {
            let yaml = block.split_once("```").unwrap().0;
            if !yaml.starts_with("playbooks:") {
                let patch: Value = serde_saphyr::from_str(yaml).unwrap();
                for section in ["guardrails", "timers", "blackhole"] {
                    let Some(fields) = patch.get(section) else {
                        continue;
                    };
                    for (key, value) in fields.as_object().unwrap() {
                        settings[section][key] = value.clone();
                    }
                }
                continue;
            }
            std::fs::write(
                dir.path().join("prefixd.yaml"),
                serde_saphyr::to_string(&settings).unwrap(),
            )
            .unwrap();
            std::fs::write(
                dir.path().join("inventory.yaml"),
                include_str!("../configs/inventory.yaml"),
            )
            .unwrap();
            std::fs::write(dir.path().join("playbooks.yaml"), yaml).unwrap();
            let check = AppConfig::check(dir.path());
            assert!(check.errors.is_empty(), "{path:?}: {:?}", check.errors);
            settings = shipped.clone();
            if !yaml.contains("udp_flood_police") {
                continue;
            }
            let mut config = AppConfig::load(dir.path()).unwrap();
            let mut old = config.settings.clone();
            config.settings.http.auth.mode = AuthMode::None;
            config.settings.bgp = common::test_settings().bgp;
            let fixture = fixture_with_books(dir.path(), config.settings, config.playbooks);
            let (status, body) = udp_ban(&fixture.app).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let rules = fixture
                .repo
                .active_mitigations_for_pop(&fixture.state.settings.pop)
                .await
                .unwrap();
            assert_eq!(rules.len(), 1);
            assert_eq!((rules[0].expires_at - rules[0].created_at).as_secs(), 2100);
            old.timers.max_ttl_seconds = 1800;
            std::fs::write(
                dir.path().join("prefixd.yaml"),
                serde_saphyr::to_string(&old).unwrap(),
            )
            .unwrap();
            let errors = AppConfig::check(dir.path()).errors.join(" ");
            assert!(
                errors.contains("udp_flood_police") && errors.contains("1800"),
                "{errors}"
            );
            tested_police = true;
        }
    }
    assert!(tested_police);
}

async fn audit_count(repo: &MockRepository) -> usize {
    repo.list_audit(&ListParams {
        limit: 100,
        ..Default::default()
    })
    .await
    .unwrap()
    .len()
}

#[tokio::test]
async fn revisions_are_opaque_keyed_and_change_on_restart_and_save() {
    let dir = tempfile::tempdir().unwrap();
    let playbooks = common::test_playbooks();
    let bytes = serde_saphyr::to_string(&playbooks).unwrap().into_bytes();
    std::fs::write(dir.path().join("playbooks.yaml"), &bytes).unwrap();

    let first = fixture_at(AuthMode::None, dir.path(), settings(AuthMode::None));
    let first_revision = revision(&first.app, PLAYBOOKS, &[]).await;
    assert_eq!(first_revision, revision(&first.app, PLAYBOOKS, &[]).await);
    assert_eq!(first_revision.len(), 64);
    assert!(first_revision.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_ne!(
        first_revision,
        hex::encode(Sha256::digest(&bytes)),
        "revision must be keyed, not a plain file hash"
    );

    let restarted = fixture_at(AuthMode::None, dir.path(), settings(AuthMode::None));
    let restarted_revision = revision(&restarted.app, PLAYBOOKS, &[]).await;
    assert_ne!(first_revision, restarted_revision);

    let mut changed = playbooks.clone();
    changed.playbooks[0].name = "udp_flood_renamed".into();
    let body = put_value(
        PLAYBOOKS,
        serde_json::to_value(&changed).unwrap(),
        &first_revision,
    );
    let (status, saved, text, _) = send(&first.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let saved_revision = saved["revision"].as_str().unwrap().to_owned();
    assert_ne!(saved_revision, first_revision);
    assert_eq!(saved_revision, revision(&first.app, PLAYBOOKS, &[]).await);
    assert_eq!(saved["playbooks"][0]["name"], "udp_flood_renamed");
}

#[tokio::test]
async fn alerting_secret_is_merged_and_never_returned_logged_or_hashed_plainly() {
    let dir = tempfile::tempdir().unwrap();
    let document = format!(
        "destinations:\n  - type: generic\n    url: https://example.invalid/hook\n    secret: {SEEDED_SECRET}\nevents:\n  - mitigation.created\n"
    );
    let (alerting, _) = AlertingConfig::from_yaml(&document).unwrap();
    let path = dir.path().join("alerting.yaml");
    std::fs::write(&path, &document).unwrap();
    let mut settings = settings(AuthMode::None);
    settings.alerting = alerting;
    let logs = common::log_capture::CapturedLogs::default();
    let _guard = common::log_capture::capture(
        tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(logs.clone())
            .finish(),
    );
    let fixture = fixture_at(AuthMode::None, dir.path(), settings);

    let initial_revision = revision(&fixture.app, ALERTING, &[]).await;
    let (status, current, text) = get(&fixture.app, ALERTING, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!text.contains(SEEDED_SECRET), "{text}");
    assert_eq!(current["destinations"][0]["secret"], "***");

    let mut update = current.clone();
    update["events"] = json!(["mitigation.created", "mitigation.withdrawn"]);
    update["revision"] = Value::String(initial_revision.clone());
    let (status, saved, text, _) = send(&fixture.app, "PUT", ALERTING, &[], Some(update)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(!text.contains(SEEDED_SECRET), "{text}");
    let saved_revision = saved["revision"].as_str().unwrap().to_owned();
    assert_ne!(saved_revision, initial_revision);
    assert_eq!(saved_revision, revision(&fixture.app, ALERTING, &[]).await);

    let written = std::fs::read(&path).unwrap();
    assert!(String::from_utf8_lossy(&written).contains(SEEDED_SECRET));
    assert_ne!(
        saved_revision,
        hex::encode(Sha256::digest(&written)),
        "alerting revision must not be a plain hash of secret-bearing bytes"
    );

    let stale = json!({
        "destinations": [{"type": "generic", "url": "https://example.invalid/hook", "secret": "***"}],
        "events": [],
        "revision": initial_revision,
    });
    let (status, conflict, text, _) = send(&fixture.app, "PUT", ALERTING, &[], Some(stale)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert_eq!(conflict["code"], "conflict_config_revision");
    assert!(!text.contains(SEEDED_SECRET), "{text}");
    assert!(!text.contains(&saved_revision), "{text}");

    let logs = logs.text();
    assert!(!logs.contains(SEEDED_SECRET), "{logs}");
}

#[tokio::test]
async fn missing_revision_is_refused_for_every_section_without_writing() {
    let (dir, fixture) = fixture(AuthMode::None);
    for path in [PLAYBOOKS, ALERTING, CORRELATION] {
        let current_revision = revision(&fixture.app, path, &[]).await;
        let body = if path == CORRELATION {
            json!({"config": base_value(path)})
        } else {
            base_value(path)
        };
        let (status, response, text, _) = send(&fixture.app, "PUT", path, &[], Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert_eq!(response["code"], "validation_failed");
        assert_eq!(
            response["details"]["errors"],
            json!(["revision is required"]),
            "{path}: {text}"
        );
        assert!(!text.contains(&current_revision), "{text}");
        assert!(response.get("revision").is_none(), "{text}");
        assert_eq!(
            get(&fixture.app, path, &[]).await.1["revision"],
            current_revision
        );
    }
    for file in ["playbooks.yaml", "alerting.yaml", "correlation.yaml"] {
        assert!(!dir.path().join(file).exists(), "{file} was written");
    }
    assert_eq!(audit_count(&fixture.repo).await, 0);
}

/// A client that predates revisions sends the correlation config unwrapped.
#[tokio::test]
async fn a_malformed_correlation_body_is_explained_without_its_values() {
    let (dir, fixture) = fixture(AuthMode::None);
    for (body, reason) in [
        (json!({"window_seconds": 300}), "missing field `config`"),
        (
            json!({"config": {"window_seconds": SEEDED_SECRET}, "revision": "r"}),
            "config.window_seconds: invalid type or value",
        ),
    ] {
        let (status, response, text, _) =
            send(&fixture.app, "PUT", CORRELATION, &[], Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert_eq!(response["code"], "validation_failed", "{text}");
        assert_eq!(response["details"]["errors"], json!([reason]), "{text}");
        assert!(!text.contains(SEEDED_SECRET), "{text}");
    }
    assert!(!dir.path().join("correlation.yaml").exists());
}

#[tokio::test]
async fn two_concurrent_saves_from_one_revision_have_one_winner() {
    for path in [PLAYBOOKS, ALERTING, CORRELATION] {
        let (_dir, fixture) = fixture(AuthMode::None);
        let current = revision(&fixture.app, path, &[]).await;
        let (first, second) = match path {
            PLAYBOOKS => {
                let make = |name: &str| {
                    let mut playbooks = common::test_playbooks();
                    playbooks.playbooks[0].name = name.into();
                    serde_json::to_value(playbooks).unwrap()
                };
                (make("winner_a"), make("winner_b"))
            }
            ALERTING => (
                json!({"destinations": [], "events": ["mitigation.created"]}),
                json!({"destinations": [], "events": ["mitigation.withdrawn"]}),
            ),
            CORRELATION => (
                json!({"enabled": true, "window_seconds": 111}),
                json!({"enabled": true, "window_seconds": 222}),
            ),
            _ => unreachable!(),
        };
        let barrier = Arc::new(Barrier::new(3));
        let spawn = |value: Value| {
            let app = fixture.app.clone();
            let barrier = barrier.clone();
            let current = current.clone();
            let path = path.to_owned();
            tokio::spawn(async move {
                barrier.wait().await;
                send(
                    &app,
                    "PUT",
                    &path,
                    &[],
                    Some(put_value(&path, value, &current)),
                )
                .await
            })
        };
        let first = spawn(first);
        let second = spawn(second);
        barrier.wait().await;
        let (first, second) = tokio::time::timeout(Duration::from_secs(5), async {
            (first.await.unwrap(), second.await.unwrap())
        })
        .await
        .unwrap();
        let results = [first, second];
        assert_eq!(
            results
                .iter()
                .filter(|(status, ..)| *status == StatusCode::OK)
                .count(),
            1,
            "{path}: {results:?}"
        );
        assert_eq!(
            results
                .iter()
                .filter(|(status, ..)| *status == StatusCode::CONFLICT)
                .count(),
            1,
            "{path}: {results:?}"
        );
        let winner = results
            .iter()
            .find(|(status, ..)| *status == StatusCode::OK)
            .unwrap();
        let conflict = results
            .iter()
            .find(|(status, ..)| *status == StatusCode::CONFLICT)
            .unwrap();
        assert_eq!(
            winner.1["revision"].as_str().unwrap(),
            revision(&fixture.app, path, &[]).await
        );
        assert_eq!(conflict.1["code"], "conflict_config_revision", "{path}");
        assert!(
            !conflict.2.contains(winner.1["revision"].as_str().unwrap()),
            "{path}: conflict leaked the current revision"
        );
        assert_eq!(audit_count(&fixture.repo).await, 1, "{path}");
    }
}

#[tokio::test]
async fn first_alerting_save_without_a_standalone_file_has_one_concurrent_winner() {
    let dir = tempfile::tempdir().unwrap();
    let settings = settings(AuthMode::None);
    let prefixd_bytes = serde_saphyr::to_string(&settings).unwrap().into_bytes();
    std::fs::write(dir.path().join("prefixd.yaml"), &prefixd_bytes).unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), settings);
    let current = revision(&fixture.app, ALERTING, &[]).await;
    assert!(!dir.path().join("alerting.yaml").exists());

    let barrier = Arc::new(Barrier::new(3));
    let spawn = |events: &[&str]| {
        let app = fixture.app.clone();
        let barrier = barrier.clone();
        let current = current.clone();
        let body = put_value(
            ALERTING,
            json!({
                "destinations": [{"type": "generic", "url": "https://example.invalid/hook"}],
                "events": events,
            }),
            &current,
        );
        tokio::spawn(async move {
            barrier.wait().await;
            send(&app, "PUT", ALERTING, &[], Some(body)).await
        })
    };
    let first = spawn(&["mitigation.created"]);
    let second = spawn(&["mitigation.withdrawn"]);
    barrier.wait().await;
    let results = tokio::time::timeout(Duration::from_secs(5), async {
        [first.await.unwrap(), second.await.unwrap()]
    })
    .await
    .unwrap();
    assert_eq!(
        results
            .iter()
            .filter(|(status, ..)| *status == StatusCode::OK)
            .count(),
        1,
        "{results:?}"
    );
    assert_eq!(
        results
            .iter()
            .filter(|(status, ..)| *status == StatusCode::CONFLICT)
            .count(),
        1,
        "{results:?}"
    );
    assert!(dir.path().join("alerting.yaml").exists());
    assert_eq!(
        std::fs::read(dir.path().join("prefixd.yaml")).unwrap(),
        prefixd_bytes
    );
    let after = revision(&fixture.app, ALERTING, &[]).await;
    assert_ne!(after, current);
    assert_eq!(audit_count(&fixture.repo).await, 1);
}

#[tokio::test]
async fn hand_edit_between_get_and_put_is_refused_and_valid_reload_adopts_it() {
    let dir = tempfile::tempdir().unwrap();
    let original = common::test_playbooks();
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&original).unwrap(),
    )
    .unwrap();
    let settings = settings(AuthMode::None);
    let fixture = fixture_at(AuthMode::None, dir.path(), settings.clone());
    let revision_before = revision(&fixture.app, PLAYBOOKS, &[]).await;

    let mut hand_edited = original.clone();
    hand_edited.playbooks[0].name = "hand_edited".into();
    let hand_bytes = serde_saphyr::to_string(&hand_edited).unwrap().into_bytes();
    std::fs::write(dir.path().join("playbooks.yaml"), &hand_bytes).unwrap();

    let body = put_value(
        PLAYBOOKS,
        serde_json::to_value(&original).unwrap(),
        &revision_before,
    );
    let (status, conflict, text, _) = send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert_eq!(conflict["code"], "conflict_config_revision");
    assert!(!text.contains(&revision_before), "{text}");
    assert_eq!(
        std::fs::read(dir.path().join("playbooks.yaml")).unwrap(),
        hand_bytes
    );
    assert_eq!(
        revision(&fixture.app, PLAYBOOKS, &[]).await,
        revision_before
    );
    assert_eq!(
        get(&fixture.app, PLAYBOOKS, &[]).await.1["playbooks"][0]["name"],
        "udp_flood"
    );
    assert_eq!(audit_count(&fixture.repo).await, 0);

    common::reload::complete(dir.path(), &settings);
    std::fs::write(dir.path().join("playbooks.yaml"), &hand_bytes).unwrap();
    let (status, report, text, _) =
        send(&fixture.app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        report["reloaded"]
            .as_array()
            .unwrap()
            .iter()
            .any(|section| section == "playbooks")
    );
    let revision_after = revision(&fixture.app, PLAYBOOKS, &[]).await;
    assert_ne!(revision_after, revision_before);
    assert_eq!(
        get(&fixture.app, PLAYBOOKS, &[]).await.1["playbooks"][0]["name"],
        "hand_edited"
    );

    let body = put_value(
        PLAYBOOKS,
        serde_json::to_value(&hand_edited).unwrap(),
        &revision_after,
    );
    let (status, saved, text, _) = send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(saved["playbooks"][0]["name"], "hand_edited");
    assert_eq!(audit_count(&fixture.repo).await, 2);
}

#[tokio::test]
async fn hand_edited_alerting_and_correlation_files_conflict_without_overwrite() {
    for (path, file, initial, edited) in [
        (
            ALERTING,
            "alerting.yaml",
            "destinations: []\nevents: []\n",
            "destinations: []\nevents: [mitigation.created]\n",
        ),
        (
            CORRELATION,
            "correlation.yaml",
            "enabled: false\nwindow_seconds: 123\n",
            "enabled: false\nwindow_seconds: 321\n",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join(file);
        std::fs::write(&source, initial).unwrap();
        let fixture = fixture_at(AuthMode::None, dir.path(), settings(AuthMode::None));
        let current = revision(&fixture.app, path, &[]).await;
        std::fs::write(&source, edited).unwrap();
        let body = put_value(path, base_value(path), &current);
        let (status, conflict, text, _) = send(&fixture.app, "PUT", path, &[], Some(body)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {text}");
        assert_eq!(conflict["code"], "conflict_config_revision", "{path}");
        assert_eq!(std::fs::read(&source).unwrap(), edited.as_bytes(), "{path}");
        assert_eq!(revision(&fixture.app, path, &[]).await, current, "{path}");
        assert_eq!(audit_count(&fixture.repo).await, 0, "{path}");
    }
}

#[tokio::test]
async fn hand_created_standalone_alerting_file_conflicts_with_inline_source() {
    let dir = tempfile::tempdir().unwrap();
    let settings = settings(AuthMode::None);
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&settings).unwrap(),
    )
    .unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), settings);
    let current = revision(&fixture.app, ALERTING, &[]).await;
    let hand_bytes = b"destinations: []\nevents: []\n";
    std::fs::write(dir.path().join("alerting.yaml"), hand_bytes).unwrap();
    let body = put_value(
        ALERTING,
        json!({"destinations": [], "events": ["mitigation.created"]}),
        &current,
    );
    let (status, conflict, text, _) = send(&fixture.app, "PUT", ALERTING, &[], Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert_eq!(conflict["code"], "conflict_config_revision");
    assert_eq!(
        std::fs::read(dir.path().join("alerting.yaml")).unwrap(),
        hand_bytes
    );
    assert_eq!(audit_count(&fixture.repo).await, 0);
}

#[tokio::test]
async fn disk_read_failures_write_nothing_and_never_echo_secrets() {
    for failure in ["missing", "unreadable", "too-large"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("playbooks.yaml");
        std::fs::write(
            &path,
            serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
        )
        .unwrap();
        let fixture = fixture_at(AuthMode::None, dir.path(), settings(AuthMode::None));
        let current = revision(&fixture.app, PLAYBOOKS, &[]).await;
        match failure {
            "missing" => std::fs::remove_file(&path).unwrap(),
            "unreadable" => {
                std::fs::remove_file(&path).unwrap();
                std::fs::create_dir(&path).unwrap();
            }
            "too-large" => {
                let file = std::fs::File::create(&path).unwrap();
                file.set_len(5 * 1024 * 1024).unwrap();
            }
            _ => unreachable!(),
        }
        let body = put_value(
            PLAYBOOKS,
            serde_json::to_value(common::test_playbooks()).unwrap(),
            &current,
        );
        let (status, response, text, _) =
            send(&fixture.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{failure}: {text}"
        );
        assert_eq!(response["code"], "internal_error");
        if failure == "missing" {
            assert!(
                text.contains("restore the file or reload the configuration"),
                "{failure}: {text}"
            );
        } else {
            assert!(text.contains("could not be checked"), "{failure}: {text}");
        }
        assert!(!text.contains(&current), "{failure}: {text}");
        assert_eq!(revision(&fixture.app, PLAYBOOKS, &[]).await, current);
        assert_eq!(audit_count(&fixture.repo).await, 0);
        assert!(
            !dir.path().join("playbooks.yaml.bak").exists(),
            "{failure}: wrote a backup"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let document = format!(
        "destinations:\n  - type: generic\n    url: https://example.invalid/hook\n    secret: {SEEDED_SECRET}\n"
    );
    let (alerting, _) = AlertingConfig::from_yaml(&document).unwrap();
    let path = dir.path().join("alerting.yaml");
    std::fs::write(&path, &document).unwrap();
    let mut settings = settings(AuthMode::None);
    settings.alerting = alerting;
    let logs = common::log_capture::CapturedLogs::default();
    let _guard = common::log_capture::capture(
        tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(logs.clone())
            .finish(),
    );
    let fixture = fixture_at(AuthMode::None, dir.path(), settings);
    let current = revision(&fixture.app, ALERTING, &[]).await;
    std::fs::remove_file(&path).unwrap();
    let body = put_value(
        ALERTING,
        json!({"destinations": [], "events": ["mitigation.created"]}),
        &current,
    );
    let (status, _, text, _) = send(&fixture.app, "PUT", ALERTING, &[], Some(body)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
    assert!(!text.contains(SEEDED_SECRET), "{text}");
    assert!(!logs.text().contains(SEEDED_SECRET), "{}", logs.text());
    assert_eq!(revision(&fixture.app, ALERTING, &[]).await, current);
    assert_eq!(audit_count(&fixture.repo).await, 0);
}

#[tokio::test]
async fn auth_modes_and_refused_callers_never_receive_a_revision() {
    let none_dir = tempfile::tempdir().unwrap();
    let none = fixture_at(AuthMode::None, none_dir.path(), settings(AuthMode::None));
    let mtls_dir = tempfile::tempdir().unwrap();
    let mtls = fixture_at(AuthMode::Mtls, mtls_dir.path(), settings(AuthMode::Mtls));
    let credentials_dir = tempfile::tempdir().unwrap();
    let credentials = fixture_at(
        AuthMode::Credentials,
        credentials_dir.path(),
        settings(AuthMode::Credentials),
    );
    let admin_cookie = login(
        &credentials.app,
        &credentials.repo,
        "admin",
        OperatorRole::Admin,
    )
    .await;
    let operator_cookie = login(
        &credentials.app,
        &credentials.repo,
        "operator",
        OperatorRole::Operator,
    )
    .await;
    let viewer_cookie = login(
        &credentials.app,
        &credentials.repo,
        "viewer",
        OperatorRole::Viewer,
    )
    .await;
    let admin_token = common::mint_token(
        credentials.repo.as_ref(),
        "admin-token",
        TokenScope::Admin,
        None,
    )
    .await;
    let operator_token = common::mint_token(
        credentials.repo.as_ref(),
        "operator-token",
        TokenScope::Operator,
        None,
    )
    .await;

    for (index, path) in [PLAYBOOKS, ALERTING, CORRELATION].into_iter().enumerate() {
        let suffix = index.to_string();
        let none_rev = revision(&none.app, path, &[]).await;
        let (status, body, text, _) = send(
            &none.app,
            "PUT",
            path,
            &[],
            Some(put_value(
                path,
                match path {
                    PLAYBOOKS => {
                        let mut value = base_value(path);
                        value["playbooks"][0]["name"] = json!(format!("none_{suffix}"));
                        value
                    }
                    ALERTING => json!({"destinations": [], "events": []}),
                    CORRELATION => json!({"enabled": false, "window_seconds": 301 + index}),
                    _ => unreachable!(),
                },
                &none_rev,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "none {path}: {text}");
        assert!(body["revision"].is_string(), "{text}");

        let mtls_rev = revision(&mtls.app, path, &[]).await;
        let (status, _, text, _) = send(
            &mtls.app,
            "PUT",
            path,
            &[],
            Some(put_value(
                path,
                match path {
                    PLAYBOOKS => {
                        let mut value = base_value(path);
                        value["playbooks"][0]["name"] = json!(format!("mtls_{suffix}"));
                        value
                    }
                    ALERTING => json!({"destinations": [], "events": []}),
                    CORRELATION => json!({"enabled": true, "window_seconds": 401 + index}),
                    _ => unreachable!(),
                },
                &mtls_rev,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "mtls {path}: {text}");

        let admin_rev = revision(&credentials.app, path, &[("cookie", &admin_cookie)]).await;
        let (status, _, text) = get(&credentials.app, path, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {text}");
        assert!(!text.contains(&admin_rev), "{path}: {text}");
        let (status, _, text, _) = send(
            &credentials.app,
            "PUT",
            path,
            &[],
            Some(put_value(path, base_value(path), &admin_rev)),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {text}");
        assert!(!text.contains(&admin_rev), "{path}: {text}");

        for cookie in [&operator_cookie, &viewer_cookie] {
            let (status, _, text, _) = send(
                &credentials.app,
                "PUT",
                path,
                &[("cookie", cookie)],
                Some(put_value(path, base_value(path), &admin_rev)),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {text}");
            assert!(!text.contains(&admin_rev), "{path}: {text}");
        }
        let (status, _, text, _) = send(
            &credentials.app,
            "PUT",
            path,
            &[("authorization", &format!("Bearer {operator_token}"))],
            Some(put_value(path, base_value(path), &admin_rev)),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {text}");
        assert!(!text.contains(&admin_rev), "{path}: {text}");

        let (status, saved, text, _) = send(
            &credentials.app,
            "PUT",
            path,
            &[("cookie", &admin_cookie)],
            Some(put_value(
                path,
                match path {
                    PLAYBOOKS => {
                        let mut value = base_value(path);
                        value["playbooks"][0]["name"] = json!(format!("credential_{suffix}"));
                        value
                    }
                    ALERTING => json!({"destinations": [], "events": ["mitigation.created"]}),
                    CORRELATION => json!({"enabled": true, "window_seconds": 501 + index}),
                    _ => unreachable!(),
                },
                &admin_rev,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "credentials admin {path}: {text}");
        let token_rev = saved["revision"].as_str().unwrap().to_owned();
        let (status, _, text, _) = send(
            &credentials.app,
            "PUT",
            path,
            &[("authorization", &format!("Bearer {admin_token}"))],
            Some(put_value(
                path,
                match path {
                    PLAYBOOKS => base_value(path),
                    ALERTING => json!({"destinations": [], "events": []}),
                    CORRELATION => json!({"enabled": false, "window_seconds": 601 + index}),
                    _ => unreachable!(),
                },
                &token_rev,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "credentials token {path}: {text}");
    }
}

fn alerting_from(yaml: &str) -> AlertingConfig {
    AlertingConfig::from_yaml(yaml)
        .expect("valid alerting fixture")
        .0
}

async fn reload_ok(app: &Router) -> Value {
    let (status, report, text, _) = send(app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    report
}

#[tokio::test]
async fn inline_alerting_reload_recovers_equal_and_reports_restart_required_when_different() {
    for different in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let running = alerting_from("events:\n  - mitigation.created\n");
        let inline = if different {
            alerting_from("events: []\n")
        } else {
            running.clone()
        };
        let mut file_settings = settings(AuthMode::None);
        file_settings.alerting = inline;
        let mut running_settings = settings(AuthMode::None);
        running_settings.alerting = running;
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&file_settings).unwrap(),
        )
        .unwrap();
        common::reload::complete(dir.path(), &file_settings);
        let fixture = fixture_at(AuthMode::None, dir.path(), running_settings);
        let before = revision(&fixture.app, ALERTING, &[]).await;

        // Edit an unrelated key so the prefixd.yaml bytes change.
        let mut edited = file_settings.clone();
        edited.timers.reconciliation_interval_seconds += 1;
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&edited).unwrap(),
        )
        .unwrap();
        let report = reload_ok(&fixture.app).await;
        let alerting_restart = report["restart_required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key.as_str().is_some_and(|key| key.starts_with("alerting")));
        assert_eq!(alerting_restart, different, "{report}");

        let after = revision(&fixture.app, ALERTING, &[]).await;

        if different {
            assert_eq!(after, before);
        } else {
            assert_ne!(after, before);
        }
        let body = put_value(
            ALERTING,
            json!({"destinations": [], "events": ["mitigation.withdrawn"]}),
            &after,
        );
        let (status, response, text, _) =
            send(&fixture.app, "PUT", ALERTING, &[], Some(body)).await;

        if !different {
            assert_eq!(status, StatusCode::OK, "{text}");
            assert!(dir.path().join("alerting.yaml").exists());
        } else {
            assert_eq!(status, StatusCode::CONFLICT, "{text}");
            assert_eq!(response["code"], "conflict_config_revision");
            assert_eq!(response["details"]["reason"], "restart_required");
            assert!(!dir.path().join("alerting.yaml").exists());

            std::fs::write(
                dir.path().join("alerting.yaml"),
                "events:\n  - mitigation.created\n",
            )
            .unwrap();
            let report = reload_ok(&fixture.app).await;
            assert!(
                report["reloaded"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|section| section == "alerting"),
                "{report}"
            );
            let fresh = revision(&fixture.app, ALERTING, &[]).await;
            let body = put_value(
                ALERTING,
                json!({"destinations": [], "events": ["mitigation.created"]}),
                &fresh,
            );
            let (status, _, text, _) = send(&fixture.app, "PUT", ALERTING, &[], Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{text}");
        }
    }
}

#[tokio::test]
async fn deleted_alerting_file_reload_adopts_or_blocks_instead_of_failing_every_save() {
    for different in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let running = alerting_from("events:\n  - mitigation.created\n");
        let inline = if different {
            alerting_from("events: []\n")
        } else {
            running.clone()
        };
        let mut file_settings = settings(AuthMode::None);
        file_settings.alerting = inline;
        let mut running_settings = settings(AuthMode::None);
        running_settings.alerting = running;
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&file_settings).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("alerting.yaml"),
            "events:\n  - mitigation.created\n",
        )
        .unwrap();
        common::reload::complete(dir.path(), &file_settings);
        let fixture = fixture_at(AuthMode::None, dir.path(), running_settings);

        std::fs::remove_file(dir.path().join("alerting.yaml")).unwrap();
        let report = reload_ok(&fixture.app).await;
        let alerting_restart = report["restart_required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key.as_str().is_some_and(|key| key.starts_with("alerting")));
        assert_eq!(alerting_restart, different, "{report}");

        let current = revision(&fixture.app, ALERTING, &[]).await;
        let body = put_value(
            ALERTING,
            json!({"destinations": [], "events": ["mitigation.withdrawn"]}),
            &current,
        );
        let (status, response, text, _) =
            send(&fixture.app, "PUT", ALERTING, &[], Some(body)).await;

        if !different {
            assert_eq!(status, StatusCode::OK, "{text}");
        } else {
            assert_eq!(status, StatusCode::CONFLICT, "{text}");
            assert_eq!(response["details"]["reason"], "restart_required");
            std::fs::write(
                dir.path().join("alerting.yaml"),
                "events:\n  - mitigation.withdrawn\n",
            )
            .unwrap();
            reload_ok(&fixture.app).await;
            let fresh = revision(&fixture.app, ALERTING, &[]).await;
            let body = put_value(
                ALERTING,
                json!({"destinations": [], "events": ["mitigation.created"]}),
                &fresh,
            );
            let (status, _, text, _) = send(&fixture.app, "PUT", ALERTING, &[], Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{text}");
        }
    }
}

#[tokio::test]
async fn startup_sources_keep_loaded_bytes_when_the_file_changes_before_state_builds() {
    use prefixd::config::AppConfig;

    let dir = tempfile::tempdir().unwrap();
    let settings = settings(AuthMode::None);
    common::reload::complete(dir.path(), &settings);
    let mut config = AppConfig::load(dir.path()).unwrap();
    let sources = config.take_startup_sources();

    let mut changed = config.playbooks.clone();
    changed.playbooks[0].name = "edited_after_load".into();
    let changed_bytes = serde_saphyr::to_string(&changed).unwrap();
    std::fs::write(dir.path().join("playbooks.yaml"), &changed_bytes).unwrap();

    let build = |sources: prefixd::config::StartupConfigSources,
                 playbooks: prefixd::config::Playbooks,
                 settings: Settings| {
        let repo = Arc::new(MockRepository::new());
        let state = AppState::with_loaded_config(
            settings,
            config.inventory.clone(),
            playbooks,
            repo,
            Arc::new(MockAnnouncer::new()),
            dir.path().to_path_buf(),
            None,
            sources,
        )
        .unwrap();
        prefixd::api::create_test_router_with_session_store(state, MemoryStore::default())
    };
    let app = build(sources, config.playbooks.clone(), config.settings.clone());
    let old_revision = revision(&app, PLAYBOOKS, &[]).await;
    let body = put_value(
        PLAYBOOKS,
        serde_json::to_value(&changed).unwrap(),
        &old_revision,
    );
    let (status, conflict, text, _) = send(&app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert_eq!(conflict["code"], "conflict_config_revision");
    assert_eq!(conflict["details"]["reason"], "file_changed");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("playbooks.yaml")).unwrap(),
        changed_bytes
    );

    // Control: building from the edited file's startup bytes accepts the save.
    let mut fresh = AppConfig::load(dir.path()).unwrap();
    let fresh_sources = fresh.take_startup_sources();
    let control = build(
        fresh_sources,
        fresh.playbooks.clone(),
        fresh.settings.clone(),
    );
    let control_revision = revision(&control, PLAYBOOKS, &[]).await;
    let body = put_value(
        PLAYBOOKS,
        serde_json::to_value(&changed).unwrap(),
        &control_revision,
    );
    let (status, saved, text, _) = send(&control, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(saved["playbooks"][0]["name"], "edited_after_load");
}

#[tokio::test]
async fn revisions_change_across_a_source_switch_and_inline_sections_are_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let mut settings = settings(AuthMode::None);
    settings.correlation.window_seconds = 123;
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&settings).unwrap(),
    )
    .unwrap();
    common::reload::complete(dir.path(), &settings);
    let fixture = fixture_at(AuthMode::None, dir.path(), settings);

    let alerting_inline = revision(&fixture.app, ALERTING, &[]).await;
    let correlation_inline = revision(&fixture.app, CORRELATION, &[]).await;
    assert_ne!(alerting_inline, correlation_inline);

    let prefixd_bytes = std::fs::read(dir.path().join("prefixd.yaml")).unwrap();
    std::fs::write(dir.path().join("correlation.yaml"), &prefixd_bytes).unwrap();
    reload_ok(&fixture.app).await;
    let correlation_standalone = revision(&fixture.app, CORRELATION, &[]).await;
    assert_ne!(correlation_inline, correlation_standalone);
    let (_, correlation, text) = get(&fixture.app, CORRELATION, &[]).await;
    assert_ne!(correlation["config"]["window_seconds"], 123, "{text}");
}

/// Sends the request from its own thread and runtime, so a blocking open there
/// cannot stop the deadline here. A timer in the same runtime never fires.
fn send_within_deadline(
    app: Router,
    method: &'static str,
    path: &'static str,
    body: Option<Value>,
) -> (StatusCode, String) {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (status, _, text, _) = runtime.block_on(send(&app, method, path, &[], body));
        let _ = sender.send((status, text));
    });
    receiver
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("a FIFO blocked {method} {path}"))
}

fn make_fifo(path: &Path) {
    let status = std::process::Command::new("mkfifo").arg(path).status();
    assert!(status.unwrap().success());
}

#[tokio::test]
async fn fifo_source_and_target_do_not_block_revision_checks() {
    let dir = tempfile::tempdir().unwrap();
    let playbooks = dir.path().join("playbooks.yaml");
    std::fs::write(
        &playbooks,
        serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
    )
    .unwrap();
    let fixture = fixture_at(AuthMode::None, dir.path(), settings(AuthMode::None));
    let current = revision(&fixture.app, PLAYBOOKS, &[]).await;
    std::fs::remove_file(&playbooks).unwrap();
    make_fifo(&playbooks);
    let body = put_value(
        PLAYBOOKS,
        serde_json::to_value(common::test_playbooks()).unwrap(),
        &current,
    );
    let (status, _) = send_within_deadline(fixture.app.clone(), "PUT", PLAYBOOKS, Some(body));
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    let dir = tempfile::tempdir().unwrap();
    let settings = settings(AuthMode::None);
    std::fs::write(
        dir.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&settings).unwrap(),
    )
    .unwrap();
    common::reload::complete(dir.path(), &settings);
    let fixture = fixture_at(AuthMode::None, dir.path(), settings);
    let current = revision(&fixture.app, ALERTING, &[]).await;
    make_fifo(&dir.path().join("alerting.yaml"));
    let body = put_value(
        ALERTING,
        json!({"destinations": [], "events": []}),
        &current,
    );
    let (status, _) = send_within_deadline(fixture.app.clone(), "PUT", ALERTING, Some(body));
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// Reload reads most of its files while it holds the lifecycle lock.
#[tokio::test]
async fn a_fifo_in_place_of_any_file_fails_the_reload_and_frees_mitigations() {
    for name in [
        "prefixd.yaml",
        "inventory.yaml",
        "playbooks.yaml",
        "alerting.yaml",
        "correlation.yaml",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let settings = settings(AuthMode::None);
        common::reload::complete(dir.path(), &settings);
        let fixture = fixture_at(AuthMode::None, dir.path(), settings);
        reload_ok(&fixture.app).await;
        let mut before = Vec::new();
        for path in [PLAYBOOKS, ALERTING, CORRELATION] {
            before.push(get(&fixture.app, path, &[]).await.1);
        }

        // Every other file changes, so a partial publication would show.
        let playbooks = std::fs::read_to_string(dir.path().join("playbooks.yaml")).unwrap();
        let playbooks = format!("{playbooks}\n# edited\n");
        for (file, content) in [
            ("inventory.yaml", "customers: []\n"),
            ("playbooks.yaml", playbooks.as_str()),
            ("alerting.yaml", "events:\n  - mitigation.created\n"),
            ("correlation.yaml", "window_seconds: 123\n"),
        ] {
            std::fs::write(dir.path().join(file), content).unwrap();
        }
        std::fs::remove_file(dir.path().join(name)).unwrap();
        make_fifo(&dir.path().join(name));

        let (status, text) =
            send_within_deadline(fixture.app.clone(), "POST", "/v1/config/reload", None);
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{name}: {text}");
        assert!(text.contains(&format!("{name} is invalid")), "{text}");
        assert!(fixture.state.mitigation_lock.try_lock().is_ok(), "{name}");
        for (path, before) in [PLAYBOOKS, ALERTING, CORRELATION].iter().zip(&before) {
            assert_eq!(&get(&fixture.app, path, &[]).await.1, before, "{name}");
        }
    }
}

/// A small police above a catch-all discard, as a file and as a save.
const NARROW_ABOVE_DISCARD: &str = "
playbooks:
  - name: narrow
    match: {vector: udp_flood, min_bps: 1000}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
  - name: catch_all
    match: {vector: udp_flood}
    steps: [{action: discard, ttl_seconds: 120}]
";

fn observe_books(yaml: &str) -> Value {
    serde_json::to_value(prefixd::config::Playbooks::from_yaml(yaml).unwrap()).unwrap()
}

async fn observe_fixture(mode: AuthMode, yaml: &str) -> (tempfile::TempDir, Fixture) {
    let dir = tempfile::tempdir().unwrap();
    let mut settings = settings(mode);
    settings.mode = prefixd::config::OperationMode::Enforced;
    common::reload::complete(dir.path(), &settings);
    std::fs::write(
        dir.path().join("inventory.yaml"),
        serde_saphyr::to_string(&common::test_inventory()).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.path().join("playbooks.yaml"), yaml).unwrap();
    let repo = Arc::new(MockRepository::new());
    let state = AppState::new(
        settings,
        common::test_inventory(),
        prefixd::config::Playbooks::from_yaml(yaml).unwrap(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        dir.path().to_path_buf(),
    )
    .unwrap();
    let app =
        prefixd::api::create_test_router_with_session_store(state.clone(), MemoryStore::default());
    (dir, Fixture { state, repo, app })
}

async fn put_books(
    f: &Fixture,
    headers: &[(&str, &str)],
    mut books: Value,
    options: Value,
) -> (StatusCode, Value) {
    books["revision"] = json!(revision(&f.app, PLAYBOOKS, headers).await);
    for (key, value) in options.as_object().unwrap() {
        books[key] = value.clone();
    }
    let (status, body, _, _) = send(&f.app, "PUT", PLAYBOOKS, headers, Some(books)).await;
    (status, body)
}

async fn audit_actions(f: &Fixture) -> Vec<String> {
    let params = ListParams {
        limit: 100,
        ..Default::default()
    };
    let entries = f.repo.list_audit(&params).await.unwrap();
    entries.into_iter().map(|entry| entry.action).collect()
}

#[tokio::test]
async fn a_switch_to_observe_is_refused_until_a_discard_takeover_is_confirmed() {
    let (dir, f) = observe_fixture(AuthMode::None, NARROW_ABOVE_DISCARD).await;
    let file = dir.path().join("playbooks.yaml");
    let event = json!({
        "source": "detector", "victim_ip": "203.0.113.10", "vector": "udp_flood",
        "bps": 5000, "confidence": 0.9, "timestamp": jiff::Timestamp::now(), "event_id": "live-1",
    });
    let (status, ban, _, _) = send(&f.app, "POST", "/v1/events", &[], Some(event)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{ban}");
    let audits = audit_actions(&f).await;

    let mut books = observe_books(NARROW_ABOVE_DISCARD);
    books["playbooks"][0]["mode"] = json!("observe");
    let seen = |playbook: &str, takes_over: &str, action: &str| json!([{"playbook": playbook, "takes_over": takes_over, "action": action}]);
    // Only exactly what the report says confirms it.
    for confirmed in [
        json!([]),
        seen("other", "catch_all", "discard"),
        seen("narrow", "narrow", "discard"),
        seen("narrow", "catch_all", "blackhole"),
    ] {
        let options = json!({"confirm_takeover": confirmed});
        let (status, refused) = put_books(&f, &[], books.clone(), options).await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(refused["code"], "takeover_unconfirmed");
        let switch = &refused["details"]["observe_switches"][0];
        assert_eq!(switch["playbook"], "narrow");
        assert_eq!(
            switch["may_take_over"],
            json!([{"playbook": "catch_all", "action": "discard"}])
        );
        assert_eq!(switch["may_match_nothing"], false);
        assert_eq!(switch["needs_confirmation"], true);
        assert_eq!(switch["live_rule_count"], 1);
        assert_eq!(switch["unattributed_rule_count"], 0);
        let live = &switch["live_rules"][0];
        assert_eq!(live["mitigation_id"], ban["mitigation_ids"][0]);
        assert_eq!(live["victim_ip"], "203.0.113.10");
        assert!(live["expires_at"].is_string());
    }
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        NARROW_ABOVE_DISCARD
    );
    assert_eq!(f.state.playbooks.read().await.observing().count(), 0);
    assert_eq!(audit_actions(&f).await, audits);

    let confirm = json!({"confirm_takeover": seen("narrow", "catch_all", "discard")});
    let (status, saved) = put_books(&f, &[], books, confirm).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["playbooks"][0]["mode"], "observe");
    assert_eq!(saved["playbooks"][1]["mode"], "enforce");
    assert_eq!(saved["observe_switches"][0]["needs_confirmation"], false);
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("mode: observe")
    );
    let actions = audit_actions(&f).await;
    assert_eq!(actions.len(), audits.len() + 2);
    assert!(actions.contains(&"change_playbook_mode".to_string()));
    // The switch leaves the live rule alone.
    let id = ban["mitigation_ids"][0].as_str().unwrap();
    let (_, rule, _) = get(&f.app, &format!("/v1/mitigations/{id}"), &[]).await;
    assert_eq!(rule["status"], "active", "{rule}");
}

#[tokio::test]
async fn a_switch_with_nothing_below_needs_no_confirmation_and_says_so() {
    const ALONE: &str = "
playbooks:
  - name: narrow
    match: {vector: udp_flood, min_bps: 1000}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
  - name: other_vector
    match: {vector: syn_flood}
    steps: [{action: discard, ttl_seconds: 120}]
";
    let (_dir, f) = observe_fixture(AuthMode::None, ALONE).await;
    let mut books = observe_books(ALONE);
    books["playbooks"][0]["mode"] = json!("observe");
    let (status, saved) = put_books(&f, &[], books, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let switch = &saved["observe_switches"][0];
    assert_eq!(switch["may_take_over"], json!([]));
    assert_eq!(switch["may_match_nothing"], true);
    assert_eq!(switch["live_rules"], json!([]));
}

/// `check_only` needs the same admin as a save, and changes nothing.
#[tokio::test]
async fn check_only_needs_an_admin_and_writes_nothing() {
    let (dir, f) = observe_fixture(AuthMode::Credentials, NARROW_ABOVE_DISCARD).await;
    let admin = login(&f.app, &f.repo, "admin", OperatorRole::Admin).await;
    let mut books = observe_books(NARROW_ABOVE_DISCARD);
    books["playbooks"][0]["mode"] = json!("observe");
    let current = revision(&f.app, PLAYBOOKS, &[("cookie", &admin)]).await;
    let mut body = put_value(PLAYBOOKS, books.clone(), &current);
    body["check_only"] = json!(true);
    let mut refused = vec![(StatusCode::UNAUTHORIZED, None)];
    for (name, role) in [
        ("operator", OperatorRole::Operator),
        ("viewer", OperatorRole::Viewer),
    ] {
        let cookie = login(&f.app, &f.repo, name, role).await;
        refused.push((StatusCode::FORBIDDEN, Some(cookie)));
    }
    let audits = audit_actions(&f).await;
    let files = || {
        let mut files: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap())
            .map(|e| {
                (
                    e.path(),
                    std::fs::read(e.path()).unwrap(),
                    e.metadata().unwrap().modified().unwrap(),
                )
            })
            .collect();
        files.sort();
        files
    };
    let before = files();
    for (expected, cookie) in &refused {
        let headers: Vec<_> = cookie.iter().map(|c| ("cookie", c.as_str())).collect();
        let (status, answer, _, _) =
            send(&f.app, "PUT", PLAYBOOKS, &headers, Some(body.clone())).await;
        assert_eq!(status, *expected, "{answer}");
        assert!(answer.get("observe_switches").is_none(), "{answer}");
    }
    let headers = [("cookie", admin.as_str())];
    // Confirmed or not, a check reports and saves nothing.
    let seen = json!([{"playbook": "narrow", "takes_over": "catch_all", "action": "discard"}]);
    for confirmed in [json!([]), seen] {
        body["confirm_takeover"] = confirmed.clone();
        let (status, report, _, _) =
            send(&f.app, "PUT", PLAYBOOKS, &headers, Some(body.clone())).await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(report["playbooks"][0]["mode"], "enforce");
        assert_eq!(report["revision"], current.as_str());
        let needs = &report["observe_switches"][0]["needs_confirmation"];
        assert_eq!(*needs, confirmed == json!([]));
    }
    assert_eq!(files(), before);
    assert_eq!(audit_actions(&f).await, audits);
    assert_eq!(revision(&f.app, PLAYBOOKS, &headers).await, current);
    assert_eq!(f.state.playbooks.read().await.observing().count(), 0);
}

/// A tuned copy may observe above its original. Enforcing both is refused,
/// because the copy would make the original unreachable.
#[tokio::test]
async fn a_tuned_copy_observes_above_its_original_and_a_save_must_name_modes() {
    const TUNED: &str = "
playbooks:
  - name: tuned
    mode: observe
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 120}]
  - name: original
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
";
    let (dir, f) = observe_fixture(AuthMode::None, TUNED).await;
    reload_ok(&f.app).await;
    assert_eq!(f.state.playbooks.read().await.observing().count(), 1);
    let refuse = async |books: Value| {
        let (status, body) = put_books(&f, &[], books, json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "validation_failed", "{body}");
        body.to_string()
    };
    let mut both = observe_books(TUNED);
    both["playbooks"][0]["mode"] = json!("enforce");
    both["playbooks"][1]["mode"] = json!("enforce");
    let text = refuse(both.clone()).await;
    assert!(
        text.contains("tuned") && text.contains("original"),
        "{text}"
    );

    // A client that does not know `mode` would silently enforce the copy: under
    // its own name, a new one, or the name of the original it replaces.
    let mut old_client = observe_books(TUNED);
    let books = old_client["playbooks"].as_array_mut().unwrap();
    books.truncate(1);
    books[0].as_object_mut().unwrap().remove("mode");
    for name in ["tuned", "renamed", "original"] {
        old_client["playbooks"][0]["name"] = json!(name);
        let text = refuse(old_client.clone()).await;
        assert!(text.contains("mode is required"), "{name}: {text}");
    }
    assert_eq!(
        std::fs::read_to_string(dir.path().join("playbooks.yaml")).unwrap(),
        TUNED
    );

    // Replacing the original is the way to enforce the copy.
    both["playbooks"].as_array_mut().unwrap().truncate(1);
    let (status, saved) = put_books(&f, &[], both, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(f.state.playbooks.read().await.observing().count(), 0);
}

/// The file is the operator's own edit: a reload warns, reports and audits the
/// switch, and never refuses it.
#[tokio::test]
async fn a_reload_warns_about_a_takeover_and_applies_the_switch() {
    let (dir, f) = observe_fixture(AuthMode::None, NARROW_ABOVE_DISCARD).await;
    let edited = NARROW_ABOVE_DISCARD.replacen("narrow\n", "narrow\n    mode: observe\n", 1);
    std::fs::write(dir.path().join("playbooks.yaml"), edited).unwrap();
    let logs = common::log_capture::CapturedLogs::default();
    let capture = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    let report = reload_ok(&f.app).await;
    drop(capture);
    let switch = &report["observe_switches"][0];
    assert_eq!(switch["may_take_over"][0]["playbook"], "catch_all");
    assert_eq!(switch["needs_confirmation"], true);
    assert_eq!(f.state.playbooks.read().await.observing().count(), 1);
    let mut actions = audit_actions(&f).await;
    actions.sort();
    assert_eq!(actions, ["change_playbook_mode", "config.reload"]);
    let logs = logs.text();
    assert!(logs.contains("WARN"), "{logs}");
    assert!(
        logs.contains("may go to discard playbook") && logs.contains("catch_all"),
        "{logs}"
    );
    // Nothing changed since, so the next reload reports no switch.
    assert_eq!(reload_ok(&f.app).await["observe_switches"], json!([]));
}

/// A check, a save and a reload each answer and log one warning for a playbook
/// that drops all traffic on an unclassified report. The status stays `200`.
#[tokio::test]
async fn a_playbook_that_drops_an_unclassified_attack_warns_and_still_applies() {
    const POLICE: &str = "
playbooks:
  - name: fallback
    match: {vector: unknown}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 60}]
";
    let discard = POLICE.replace("police, rate_bps: 1000000", "discard");
    let (dir, f) = observe_fixture(AuthMode::None, POLICE).await;
    let logs = common::log_capture::CapturedLogs::default();
    let capture = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    let logged = || {
        let text = logs.text();
        text.matches("takes the whole address offline").count()
    };
    let assert_warns = |answer: &Value| {
        let warnings = answer["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1, "{answer}");
        let warning = warnings[0].as_str().unwrap();
        assert!(
            warning.contains("\"fallback\"") && warning.contains("use a police step"),
            "{answer}"
        );
    };

    // Control: a police step has nothing to warn about.
    let (status, saved) = put_books(&f, &[], observe_books(POLICE), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert!(saved.get("warnings").is_none(), "{saved}");

    let books = observe_books(&discard);
    let check = json!({"check_only": true});
    let (status, checked) = put_books(&f, &[], books.clone(), check).await;
    assert_eq!(status, StatusCode::OK, "{checked}");
    assert_warns(&checked);
    assert_eq!(logged(), 0);

    let (status, saved) = put_books(&f, &[], books, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_warns(&saved);
    assert_eq!(logged(), 1);

    std::fs::write(dir.path().join("playbooks.yaml"), &discard).unwrap();
    assert_warns(&reload_ok(&f.app).await);
    assert_eq!(logged(), 2);
    drop(capture);
}

/// A switch hides behind no other edit: it is its own save. Everything else
/// that touches observing playbooks stays free.
#[tokio::test]
async fn a_switch_to_observe_is_its_own_save() {
    const THREE: &str = "
playbooks:
  - name: narrow
    mode: enforce
    match: {vector: udp_flood, min_bps: 1000}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
  - name: rest
    mode: enforce
    match: {vector: udp_flood}
    steps: [{action: discard, ttl_seconds: 120}]
  - name: trial
    mode: observe
    match: {vector: syn_flood}
    steps: [{action: discard, ttl_seconds: 60}]
";
    let (dir, f) = observe_fixture(AuthMode::None, THREE).await;
    let file = || std::fs::read_to_string(dir.path().join("playbooks.yaml")).unwrap();
    let extra = json!({
        "name": "extra", "mode": "enforce", "match": {"vector": "ack_flood"},
        "steps": [{"action": "discard", "ttl_seconds": 60}],
    });
    type Edit = fn(&mut Vec<Value>, &Value);
    let start = || {
        let mut books = observe_books(THREE);
        for book in books["playbooks"].as_array_mut().unwrap() {
            if book.get("mode").is_none() {
                book["mode"] = json!("enforce");
            }
        }
        books
    };
    let refused: &[(&str, Edit)] = &[
        ("rename and edit", |b, _| {
            b[0]["name"] = json!("renamed");
            b[0]["mode"] = json!("observe");
            b[0]["steps"][0]["ttl_seconds"] = json!(121);
        }),
        ("rename", |b, _| {
            b[0]["name"] = json!("renamed");
            b[0]["mode"] = json!("observe");
        }),
        ("rename and reuse the name", |b, extra| {
            b[0]["name"] = json!("renamed");
            b[0]["mode"] = json!("observe");
            b.push(extra.clone());
            b[3]["name"] = json!("narrow");
        }),
        ("move under the name of an observing playbook", |b, _| {
            let moved = b.remove(0);
            b[1] = moved;
            b[1]["name"] = json!("trial");
            b[1]["mode"] = json!("observe");
        }),
        ("edit the switched playbook", |b, _| {
            b[0]["mode"] = json!("observe");
            b[0]["match"]["min_bps"] = json!(2000);
        }),
        ("edit another", |b, _| {
            b[0]["mode"] = json!("observe");
            b[1]["steps"][0]["ttl_seconds"] = json!(121);
        }),
        ("add an enforced one", |b, extra| {
            b[0]["mode"] = json!("observe");
            b.push(extra.clone());
        }),
        ("remove one", |b, _| {
            b[0]["mode"] = json!("observe");
            b.remove(1);
        }),
        ("reorder", |b, extra| {
            b.push(extra.clone());
            b[3]["mode"] = json!("observe");
            b.swap(0, 1);
            b[0]["match"]["min_pps"] = json!(9);
        }),
        ("two switches", |b, _| {
            b[0]["mode"] = json!("observe");
            b[1]["mode"] = json!("observe");
        }),
        ("promote another", |b, _| {
            b[0]["mode"] = json!("observe");
            b[2]["mode"] = json!("enforce");
        }),
    ];
    for (case, edit) in refused {
        let mut books = start();
        edit(books["playbooks"].as_array_mut().unwrap(), &extra);
        let (status, body) = put_books(&f, &[], books, json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {body}");
        let text = body.to_string();
        assert!(
            text.contains(
                "Move one enforced playbook to observe at a time, and save policy, name or order changes separately."
            ),
            "{case}: {text}"
        );
        assert_eq!(file(), THREE, "{case}");
    }
    let allowed: &[(&str, Edit)] = &[
        ("add an observing one", |b, extra| {
            b.insert(0, extra.clone());
            b[0]["mode"] = json!("observe");
        }),
        ("edit an observing one", |b, _| {
            b[2]["steps"][0]["ttl_seconds"] = json!(61);
        }),
        ("promote, and change the rest", |b, _| {
            b[2]["mode"] = json!("enforce");
            b.remove(0);
        }),
        ("plain edit", |b, _| b[0]["name"] = json!("renamed")),
    ];
    for (case, edit) in allowed {
        let mut books = start();
        edit(books["playbooks"].as_array_mut().unwrap(), &extra);
        let options = json!({"check_only": true});
        let (status, body) = put_books(&f, &[], books, options).await;
        assert_eq!(status, StatusCode::OK, "{case}: {body}");
    }

    // A reload cannot refuse the same mix. It names what it can and says so.
    let mixed = THREE.replacen("narrow\n    mode: enforce", "renamed\n    mode: observe", 1);
    std::fs::write(dir.path().join("playbooks.yaml"), mixed).unwrap();
    let report = reload_ok(&f.app).await;
    assert_eq!(report["observe_switches"], json!([]));
    assert_eq!(report["observe_switches_incomplete"], true);
    assert_eq!(
        reload_ok(&f.app).await["observe_switches_incomplete"],
        false
    );
}

/// `amp` answers no report without a library port, so `flood` gets those until
/// both observe. Then `catch_all` discards them. One save would confirm that
/// under `amp` alone, so it takes two, in either order.
#[tokio::test]
async fn two_playbooks_move_to_observe_in_two_saves() {
    const FALLBACK: &str = "
playbooks:
  - name: amp
    match: {vector: udp_amplification, source: a}
    steps:
      - ttl_seconds: 120
        rules: [{match: {src_ports: from_event}, action: police, rate_bps: 5000000}]
  - name: catch_all
    match: {vector: udp_amplification}
    steps: [{action: discard, ttl_seconds: 120}]
  - name: flood
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
";
    let takeover = json!([{"playbook": "amp", "takes_over": "catch_all", "action": "discard"}]);
    let confirm = json!({"confirm_takeover": takeover});
    for order in [[0, 2], [2, 0]] {
        let (dir, f) = observe_fixture(AuthMode::None, FALLBACK).await;
        let mut books = observe_books(FALLBACK);
        for book in books["playbooks"].as_array_mut().unwrap() {
            book["mode"] = json!("enforce");
        }
        let mut both = books.clone();
        for i in order {
            both["playbooks"][i]["mode"] = json!("observe");
        }
        let (status, body) = put_books(&f, &[], both, confirm.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        for i in order {
            books["playbooks"][i]["mode"] = json!("observe");
            let (status, body) = put_books(&f, &[], books.clone(), json!({})).await;
            let amp = i == 0;
            let expected = if amp {
                StatusCode::CONFLICT
            } else {
                StatusCode::OK
            };
            assert_eq!(status, expected, "{order:?}: {body}");
            if amp {
                let (status, body) = put_books(&f, &[], books.clone(), confirm.clone()).await;
                assert_eq!(status, StatusCode::OK, "{order:?}: {body}");
            }
        }
        assert_eq!(f.state.playbooks.read().await.observing().count(), 2);

        // A reload cannot refuse both. It reports each and says so.
        std::fs::write(dir.path().join("playbooks.yaml"), FALLBACK).unwrap();
        reload_ok(&f.app).await;
        let mut edited = FALLBACK.to_string();
        for name in ["amp", "flood"] {
            edited = edited.replace(
                &format!("name: {name}\n"),
                &format!("name: {name}\n    mode: observe\n"),
            );
        }
        std::fs::write(dir.path().join("playbooks.yaml"), edited).unwrap();
        let report = reload_ok(&f.app).await;
        assert_eq!(report["observe_switches"].as_array().unwrap().len(), 2);
        assert_eq!(report["observe_switches_incomplete"], true);
    }
}

fn attack_books(extra: u32) -> Value {
    json!({"playbooks": [
        {"name":"udp", "mode":"enforce", "match":{"vector":"udp_flood"},
         "steps":[{"action":"police","rate_bps":5000000,"ttl_seconds":7200 + extra}]},
        {"name":"syn", "mode":"enforce", "match":{"vector":"syn_flood"},
         "steps":[{"action":"discard","ttl_seconds":3600 + extra}]}
    ]})
}

fn attack_fixture(tracked: bool, extra: u32, lower_on_disk: bool) -> (tempfile::TempDir, Fixture) {
    let dir = tempfile::tempdir().unwrap();
    let mut running = settings(AuthMode::None);
    running.timers.max_ttl_seconds = 10_000;
    running.timers.open_attack_max_age_seconds.police = 7200;
    running.correlation = serde_json::from_value(json!({
        "enabled": false, "sources": {"fastnetmon": {"reports_end": tracked}}
    }))
    .unwrap();
    let mut disk = running.clone();
    if lower_on_disk {
        disk.timers.open_attack_max_age_seconds.police = 3600;
    }
    for (file, value) in [
        ("prefixd.yaml", serde_json::to_value(disk).unwrap()),
        (
            "inventory.yaml",
            serde_json::to_value(common::test_inventory()).unwrap(),
        ),
        ("playbooks.yaml", attack_books(extra)),
        (
            "correlation.yaml",
            serde_json::to_value(&running.correlation).unwrap(),
        ),
    ] {
        std::fs::write(
            dir.path().join(file),
            serde_saphyr::to_string(&value).unwrap(),
        )
        .unwrap();
    }
    let books = serde_json::from_value(attack_books(extra)).unwrap();
    let fixture = fixture_with_books(dir.path(), running, books);
    (dir, fixture)
}

#[tokio::test]
async fn either_save_checks_open_attack_age_even_without_correlation() {
    for (path, file) in [
        (PLAYBOOKS, "playbooks.yaml"),
        (CORRELATION, "correlation.yaml"),
    ] {
        for (extra, next) in [(0, false), (1, false), (0, true)] {
            let books = path == PLAYBOOKS;
            let (dir, f) = attack_fixture(books, if books { 0 } else { extra }, next);
            let rev = revision(&f.app, path, &[]).await;
            let original = std::fs::read(dir.path().join(file)).unwrap();
            let candidate = if books {
                let mut value = attack_books(extra);
                if next {
                    value["playbooks"][0]["steps"][0]["ttl_seconds"] = json!(5000);
                }
                value
            } else {
                json!({"enabled":false, "sources":{"fastnetmon":{"reports_end":true}}})
            };
            for check_only in [true, false] {
                if check_only && !books {
                    continue;
                }
                let mut body = put_value(path, candidate.clone(), &rev);
                if check_only {
                    body["check_only"] = json!(true);
                }
                let (status, response, text, _) = send(&f.app, "PUT", path, &[], Some(body)).await;
                if extra == 0 && !next {
                    assert_eq!(status, StatusCode::OK, "{path}: {text}");
                    continue;
                }
                assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {text}");
                assert_eq!(response["code"], "validation_failed");
                assert!(
                    text.contains("open_attack_max_age_seconds.police"),
                    "{text}"
                );
                assert_eq!(
                    text.contains("after the next restart (prefixd.yaml)"),
                    next,
                    "{text}"
                );
                assert_eq!(
                    text.contains("open_attack_max_age_seconds.discard"),
                    !next,
                    "{text}"
                );
                assert_eq!(revision(&f.app, path, &[]).await, rev);
                assert_eq!(std::fs::read(dir.path().join(file)).unwrap(), original);
                assert_eq!(audit_count(&f.repo).await, 0);
            }
        }
    }
}

#[tokio::test]
async fn reload_checks_open_attack_age_on_the_proposed_pair_before_publishing() {
    let (dir, f) = attack_fixture(false, 1, false);
    let rev = revision(&f.app, CORRELATION, &[]).await;
    std::fs::write(
        dir.path().join("correlation.yaml"),
        "enabled: false\nsources: {fastnetmon: {reports_end: true}}",
    )
    .unwrap();
    let (status, response, text, _) = send(&f.app, "POST", "/v1/config/reload", &[], None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert_eq!(response["code"], "config_invalid");
    assert!(
        text.contains("open_attack_max_age_seconds.discard"),
        "{text}"
    );
    assert_eq!(revision(&f.app, CORRELATION, &[]).await, rev);
    assert!(
        !f.state
            .correlation_config
            .read()
            .await
            .reports_end("fastnetmon")
    );
    std::fs::write(
        dir.path().join("playbooks.yaml"),
        serde_saphyr::to_string(&attack_books(0)).unwrap(),
    )
    .unwrap();
    reload_ok(&f.app).await;
    assert!(
        f.state
            .correlation_config
            .read()
            .await
            .reports_end("fastnetmon")
    );
}

#[tokio::test]
async fn existing_open_attack_age_conflict_after_restart_only_warns() {
    let (_dir, f) = attack_fixture(true, 0, true);
    let mut draft = attack_books(0);
    draft["playbooks"][1]["steps"][0]["ttl_seconds"] = json!(60);
    let rev = revision(&f.app, PLAYBOOKS, &[]).await;
    let body = put_value(PLAYBOOKS, draft, &rev);
    let (status, response, text, _) = send(&f.app, "PUT", PLAYBOOKS, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let warnings = response["warnings"].to_string();
    assert!(
        warnings.contains("after the next restart (prefixd.yaml)"),
        "{text}"
    );
    assert!(
        warnings.contains("open_attack_max_age_seconds.police 3600"),
        "{text}"
    );
}
