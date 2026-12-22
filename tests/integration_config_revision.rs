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
    let repo = Arc::new(MockRepository::new());
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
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
    assert_eq!(audit_count(&fixture.repo).await, 1);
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
