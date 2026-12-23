mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::MockAnnouncer,
    config::AuthMode,
    db::{MockRepository, Repository, RepositoryTrait},
    fence::ControllerFence,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn state(repo: Arc<dyn RepositoryTrait>, active: bool) -> Arc<AppState> {
    AppState::new(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
    .with_fence(Arc::new(ControllerFence::new(active)))
    .unwrap()
}

async fn get(app: &axum::Router, path: &str, bearer: Option<&str>) -> (StatusCode, Value, String) {
    let mut request = Request::get(path);
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let json = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, json, text)
}

#[tokio::test]
async fn readiness_503_shapes_map_each_not_ready_state_to_its_code() {
    for (active, shutting_down, expected_status, expected_code) in [
        (true, false, StatusCode::OK, None),
        (
            true,
            true,
            StatusCode::SERVICE_UNAVAILABLE,
            Some("shutting_down"),
        ),
        (
            false,
            false,
            StatusCode::SERVICE_UNAVAILABLE,
            Some("standby"),
        ),
        (
            false,
            true,
            StatusCode::SERVICE_UNAVAILABLE,
            Some("standby"),
        ),
    ] {
        let state = state(Arc::new(MockRepository::new()), active);
        if shutting_down {
            state.trigger_shutdown();
        }
        let app = create_test_router(state);
        let (status, body, text) = get(&app, "/v1/ready", None).await;
        assert_eq!(status, expected_status, "{text}");
        let expected_status_name = if !active {
            "standby"
        } else if shutting_down {
            "draining"
        } else {
            "ready"
        };
        assert_eq!(body["status"], expected_status_name, "{text}");
        match expected_code {
            Some(code) => assert_eq!(body["code"], code, "{text}"),
            None => assert!(body.get("code").is_none(), "{text}"),
        }
    }
}

#[tokio::test]
async fn health_detail_503_credential_outage_is_typed_and_secret_free() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://health-canary-secret@127.0.0.1:1/unused")
        .unwrap();
    pool.close().await;
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool));
    let mut settings = common::test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let (token, _) = prefixd::auth::token::generate().unwrap();

    let (status, body, text) = get(&app, "/v1/health/detail", Some(&token)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert_eq!(
        body,
        json!({
            "code": "lookup_unavailable",
            "error": "credential store unavailable; retry"
        }),
        "{text}"
    );
    assert!(!text.contains(&token[8..]), "{text}");
    assert!(!text.contains("health-canary-secret"), "{text}");

    let (status, body, text) = get(&app, "/v1/health/detail", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert_eq!(body["code"], "authentication_required", "{text}");
}

#[tokio::test]
async fn protection_warnings_follow_persisted_rows_and_distinguish_unknown() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state(repo.clone(), true));
    let detail = || get(&app, "/v1/health/detail", None);
    assert_eq!(detail().await.1["protection_warnings"], json!([]));
    repo.insert_safelist("0.0.0.0/0", "seed", None)
        .await
        .unwrap();
    let (_, body, text) = detail().await;
    assert!(
        body["protection_warnings"][0]
            .as_str()
            .unwrap()
            .contains("1 customer"),
        "{text}"
    );
    assert!(
        get(&app, "/v1/health", None)
            .await
            .1
            .get("protection_warnings")
            .is_none()
    );
    repo.remove_safelist("0.0.0.0/0").await.unwrap();
    assert_eq!(detail().await.1["protection_warnings"], json!([]));
    repo.insert_safelist("broken", "seed", None).await.unwrap();
    assert_eq!(
        detail().await.1.get("protection_warnings"),
        Some(&Value::Null)
    );
}

/// The real binary: only `main` runs the startup gate.
#[tokio::test]
async fn startup_serves_with_a_ttl_conflict_and_status_names_it() {
    let ctx = common::TestContext::new().await;
    // The probe socket closes at the end of the statement.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut settings = ctx.state.settings.clone();
    settings.http.listen = format!("127.0.0.1:{port}");
    settings.http.auth.mode = AuthMode::None;
    settings.safelist.prefixes.push("203.0.113.0/24".into());
    let mut books = common::test_playbooks();
    books.playbooks[0].steps[0].ttl_seconds = 1900;
    let directory = tempfile::tempdir().unwrap();
    for (name, yaml) in [
        ("prefixd.yaml", serde_saphyr::to_string(&settings).unwrap()),
        (
            "inventory.yaml",
            serde_saphyr::to_string(&common::test_inventory()).unwrap(),
        ),
        ("playbooks.yaml", serde_saphyr::to_string(&books).unwrap()),
    ] {
        common::write_yaml(directory.path(), name, &yaml);
    }
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd"))
        .arg("--config")
        .arg(directory.path())
        .env("DATABASE_URL", &settings.storage.connection_string)
        .stdout(std::fs::File::create(directory.path().join("startup.log")).unwrap())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let ready = async {
        while !reqwest::get(format!("{base}/v1/ready"))
            .await
            .is_ok_and(|answer| answer.status().is_success())
        {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("startup refused the configuration: {status}");
            }
            // Another process: nothing here can signal that it is ready.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), ready)
        .await
        .expect("the controller became ready");
    let logs = std::fs::read_to_string(directory.path().join("startup.log")).unwrap();
    assert!(logs.contains("safelist covers all addresses of 1 customer"));
    let detail = reqwest::get(format!("{base}/v1/health/detail"))
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert!(
        detail["protection_warnings"][0]
            .as_str()
            .unwrap()
            .contains("1 customer")
    );
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args(["--api", &base, "status"])
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{text}");
    let warnings: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("Playbook TTL warning: "))
        .collect();
    assert_eq!(warnings.len(), 1, "{text}");
    for part in [
        books.playbooks[0].name.as_str(),
        "ttl_seconds 1900",
        "guardrails.max_ttl_seconds 1800",
    ] {
        assert!(warnings[0].contains(part), "{text}");
    }
    child.kill().await.unwrap();
}
