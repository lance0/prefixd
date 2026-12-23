use serde_json::Value;
use std::{fs, path::Path, process::Command};

const RELEASE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/update");
const TRUST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/update-trust");
const MANIFEST: &str = "prefixd-release-manifest.json";
const BUNDLE: &str = "prefixd-release-manifest.sigstore.json";
const SECRET: &str = "secret-that-must-never-appear";

fn verify(from: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
    cmd.env_remove("PREFIXD_TOKEN_FILE")
        .env_remove("PREFIXD_SESSION_COOKIE")
        .env("PREFIXD_TOKEN", SECRET)
        .env(
            "DATABASE_URL",
            format!("postgres://user:{SECRET}@localhost/db"),
        )
        .args([
            "--api",
            "http://127.0.0.1:0",
            "update",
            "verify",
            "--to",
            "v0.30.0",
            "--from-version",
            from,
        ]);
    cmd
}

fn offline(dir: &Path) -> Command {
    let mut cmd = verify("0.29.1");
    cmd.arg("--bundle-dir")
        .arg(dir)
        .arg("--trusted-root")
        .arg(Path::new(TRUST).join("trusted-root.json"));
    cmd
}

fn tags(cmd: &mut Command) -> &mut Command {
    cmd.arg("--tags").arg(Path::new(TRUST).join("tags.json"))
}

fn output(cmd: &mut Command, exit: i32) -> String {
    let result = cmd.output().unwrap();
    let out = String::from_utf8(result.stdout).unwrap();
    let err = String::from_utf8(result.stderr).unwrap();
    assert!(!out.contains(SECRET) && !err.contains(SECRET));
    assert_eq!(result.status.code(), Some(exit), "{out} {err}");
    out
}

fn refused(cmd: &mut Command, exit: i32) -> Value {
    let value: Value = serde_json::from_str(&output(cmd.args(["-f", "json"]), exit)).unwrap();
    assert_eq!(value["plan"], serde_json::json!([]));
    assert_ne!(value["status"], "manual only");
    value
}

#[test]
fn rejects_non_increasing_versions_and_missing_signature_or_verifier() {
    for from in ["0.30.0", "0.31.0"] {
        assert!(
            refused(&mut verify(from), 7)["reason"]
                .as_str()
                .unwrap()
                .contains("increase")
        );
    }
    let dir = tempfile::tempdir().unwrap();
    fs::copy(Path::new(RELEASE).join(MANIFEST), dir.path().join(MANIFEST)).unwrap();
    assert!(
        refused(&mut offline(dir.path()), 7)["reason"]
            .as_str()
            .unwrap()
            .contains("signature")
    );
    assert!(
        refused(offline(Path::new(RELEASE)).env("PATH", dir.path()), 8)["reason"]
            .as_str()
            .unwrap()
            .contains("cosign 3.1.6")
    );
}

#[test]
fn cannot_bootstrap_trust_from_a_release() {
    let dir = tempfile::tempdir().unwrap();
    for name in [MANIFEST, BUNDLE] {
        fs::copy(Path::new(RELEASE).join(name), dir.path().join(name)).unwrap();
    }
    let root = dir.path().join("root");
    fs::copy(Path::new(TRUST).join("trusted-root.json"), &root).unwrap();
    assert_eq!(
        refused(
            verify("0.29.1")
                .arg("--bundle-dir")
                .arg(dir.path())
                .arg("--trusted-root")
                .arg(root),
            8
        )["status"],
        "incomplete verification"
    );
}

#[test]
#[ignore = "requires independently installed cosign 3.1.6"]
fn recorded_release_and_tampered_copies() {
    let dir = tempfile::tempdir().unwrap();
    let release = Path::new(RELEASE);
    let text = output(tags(&mut offline(release)), 7);
    assert!(text.contains("one_way") && text.contains("27 → 28") && text.contains("manual only"));
    assert!(!text.contains(" up -d"));
    assert!(text.contains("unverified source") && text.contains("observed unknown"));
    assert!(text.contains("PREFIXD_IMAGE=ghcr.io/lance0/prefixd@sha256:6bd9cf41"));
    assert!(
        text.contains("PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard@sha256:a47f1a2d")
    );
    // The plan links to the guide; it prints no command that could migrate.
    for command in ["docker ", "--check", "pg_dump"] {
        assert!(!text.contains(command), "{command}");
    }
    assert!(text.contains("Back up the database your controller actually uses"));
    assert!(
        text.contains("upgrading.md#upgrade-prefixd")
            && text.contains("upgrading.md#docker-compose-upgrade")
    );
    assert_eq!(refused(&mut offline(release), 8)["signature"], "verified");
    let bad_root = dir.path().join("bad-root.json");
    fs::write(&bad_root, "{}").unwrap();
    let bad = refused(
        verify("0.29.1")
            .arg("--bundle-dir")
            .arg(release)
            .arg("--trusted-root")
            .arg(&bad_root),
        8,
    );
    assert!(bad["reason"].as_str().unwrap().contains("--trusted-root"));
    let bad_tags = dir.path().join("tags.json");
    fs::write(
        &bad_tags,
        r#"{"v0.30.0":"0000000000000000000000000000000000000000"}"#,
    )
    .unwrap();
    assert_eq!(
        refused(offline(release).arg("--tags").arg(bad_tags), 7)["tag"],
        "mismatch"
    );
    let unlisted = &mut verify("0.29.0");
    unlisted
        .arg("--bundle-dir")
        .arg(release)
        .arg("--trusted-root")
        .arg(Path::new(TRUST).join("trusted-root.json"));
    assert_eq!(refused(tags(unlisted), 7)["hop"], "unlisted");
    for name in [MANIFEST, BUNDLE] {
        fs::copy(release.join(name), dir.path().join(name)).unwrap();
    }
    let mut tampered = fs::read(dir.path().join(MANIFEST)).unwrap();
    tampered.push(b' ');
    fs::write(dir.path().join(MANIFEST), tampered).unwrap();
    assert_eq!(
        refused(tags(&mut offline(dir.path())), 7)["signature"],
        "not verified"
    );
    fs::copy(release.join(MANIFEST), dir.path().join(MANIFEST)).unwrap();
    fs::write(dir.path().join(BUNDLE), b"{}").unwrap();
    assert_eq!(
        refused(tags(&mut offline(dir.path())), 7)["signature"],
        "not verified"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Docker Compose and independently installed cosign 3.1.6"]
async fn authenticated_health_and_rendered_env_stay_private() {
    use axum::{
        Json, Router, http::HeaderMap, http::StatusCode, response::IntoResponse, routing::get,
    };
    use std::sync::{Arc, Mutex};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    // None makes the health detail read unavailable.
    let served: Arc<Mutex<Option<Value>>> = Arc::default();
    let state = served.clone();
    let app = Router::new().route("/v1/health/detail", get(move |headers: HeaderMap| async move {
        assert!(headers["authorization"] == format!("Bearer {SECRET}"));
        let Some(schema) = state.lock().unwrap().clone() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        Json(serde_json::json!({
            "version":"0.29.1", "pop":SECRET, "gobgp":{"status":"connected"}, "schema":schema,
            "speaker":{"backend":"rustbgpd","daemon":{"version":"0.83.0","status":"observed","ready":true}}
        }))
        .into_response()
    }));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let cwd = tempfile::tempdir().unwrap();
    let path = cwd.path();
    let env = format!(
        "COMPOSE_PROJECT_NAME=prefixd_verify_case\nCOMPOSE_PROFILES=rustbgpd\nPOSTGRES_PASSWORD={SECRET}\n"
    );
    fs::write(path.join(".env"), &env).unwrap();
    for file in ["docker-compose.yml", "docker-compose.postgres.yml"] {
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(file),
            path.join(file),
        )
        .unwrap();
    }
    fs::write(path.join("token"), SECRET).unwrap();
    // The signed hop starts at schema 27.
    let mismatch = "mismatch: observed";
    for (schema, expected, format) in [
        (
            Some(serde_json::json!({"applied":27,"expected":27})),
            "observed 27; matches controller and signed path",
            "json",
        ),
        (
            Some(serde_json::json!({"applied":26,"expected":26})),
            "older than signed start 27",
            "table",
        ),
        (
            Some(serde_json::json!({"applied":28,"expected":27})),
            "newer than signed start 27",
            "json",
        ),
        (
            Some(serde_json::json!({"applied":null,"expected":27})),
            "observed unknown",
            "table",
        ),
        (None, "observed unknown", "json"),
    ] {
        let available = schema.is_some();
        *served.lock().unwrap() = schema;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
        cmd.current_dir(path)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .args([
                "--api",
                &api,
                "--token-file",
                "token",
                "update",
                "verify",
                "--to",
                "v0.30.0",
                "--from-version",
                "0.29.1",
                "-f",
                format,
                "--bundle-dir",
                RELEASE,
                "--trusted-root",
            ])
            .arg(Path::new(TRUST).join("trusted-root.json"));
        let report = output(tags(&mut cmd), 7);
        assert!(report.contains("27 → 28 (one_way); "), "{report}");
        assert!(report.contains(expected), "{report}");
        assert_eq!(
            report.contains(mismatch),
            expected.contains("signed start"),
            "{report}"
        );
        assert!(report.contains("manual only"), "{report}");
        if available {
            assert!(
                report.contains("controller version matches") && report.contains("below minimum"),
                "{report}"
            );
        } else {
            assert!(report.contains("health detail unavailable"), "{report}");
        }
        assert!(report.contains("image selection disagrees"), "{report}");
        assert_eq!(fs::read_to_string(path.join(".env")).unwrap(), env);
    }
    server.abort();
}
#[test]
#[ignore = "requires independently installed cosign 3.1.6"]
fn unreachable_sigstore_trust_is_incomplete_not_invalid() {
    // With no CA roots, cosign cannot reach the TUF repository.
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    fs::create_dir(&certs).unwrap();
    fs::write(dir.path().join("none.pem"), "").unwrap();
    let report = refused(
        verify("0.29.1")
            .env("SSL_CERT_FILE", dir.path().join("none.pem"))
            .env("SSL_CERT_DIR", &certs),
        8,
    );
    assert_eq!(report["status"], "incomplete verification");
    assert!(
        report["reason"]
            .as_str()
            .unwrap()
            .contains("cannot load the Sigstore trusted root")
    );
}

#[test]
#[ignore = "requires network and independently installed cosign 3.1.6"]
fn published_release() {
    // An operator's custom mirror must survive and must not be used.
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".sigstore/root");
    fs::create_dir_all(&root).unwrap();
    let remote = r#"{"mirror":"https://tuf.example.invalid"}"#;
    fs::write(root.join("remote.json"), remote).unwrap();
    let report: Value = serde_json::from_str(&output(
        verify("0.29.1")
            .env("HOME", home.path())
            .args(["-f", "json"]),
        7,
    ))
    .unwrap();
    assert_eq!(
        fs::read_to_string(root.join("remote.json")).unwrap(),
        remote
    );
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    assert_eq!(report["signature"], "verified");
    assert_eq!(report["tag"], "verified");
    assert_eq!(report["hop"], "listed");
    assert_eq!(report["status"], "manual only");
    assert!(report["schema"].as_str().unwrap().contains("one_way"));
    assert!(report["speaker"].as_str().unwrap().contains("0.88.0"));
    assert!(
        report["host"]
            .as_str()
            .unwrap()
            .contains("unverified source")
    );
    let plan = report["plan"].as_array().unwrap();
    assert!(
        plan.iter()
            .any(|s| s.as_str().unwrap().contains("prefixdctl migrations"))
    );
    assert!(
        !plan
            .iter()
            .any(|s| s.as_str().unwrap().contains("compose up"))
    );
}
