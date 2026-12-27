use serde_json::Value;
use std::{fs, path::Path, process::Command};

const RELEASE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/update");
const TRUST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/update-trust");
const MANIFEST: &str = "prefixd-release-manifest.json";
const BUNDLE: &str = "prefixd-release-manifest.sigstore.json";
const SECRET: &str = "secret-that-must-never-appear";

#[test]
fn wrong_apply_binary_refuses_and_preview_reports_unavailable_verification() {
    let dir = tempfile::tempdir().unwrap();
    for (target, preview, code) in [("0.0.1", false, 7), (SECRET, true, 1), ("0.32.0", true, 7)] {
        for options in [
            vec![],
            vec!["-v"],
            vec!["-f", "json"],
            vec!["-v", "-f", "json"],
        ] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
            cmd.current_dir(dir.path())
                .env("PATH", dir.path())
                .env_remove("PREFIXD_SESSION_COOKIE")
                .env_remove("PREFIXD_TOKEN_FILE")
                .env("PREFIXD_TOKEN", SECRET)
                .env(
                    "DATABASE_URL",
                    format!("postgres://user:{SECRET}@localhost/db"),
                )
                .args(["--api", "http://127.0.0.1:0", "update", "apply", target])
                .args(&options);
            if preview {
                cmd.arg("--plan");
            }
            let out = cmd.output().unwrap();
            assert_eq!(out.status.code(), Some(code));
            for bytes in [&out.stdout, &out.stderr] {
                assert!(!String::from_utf8_lossy(bytes).contains(SECRET));
            }
            if !preview {
                let text = String::from_utf8(out.stdout).unwrap();
                assert!(text.contains("Refused."));
                assert!(text.contains("target release's prefixdctl"));
                assert!(text.contains("upgrading.md#upgrade-the-bundled-compose-installation"));
                assert!(!text.contains("Next:"));
            } else if options.contains(&"json") {
                let report: Value = serde_json::from_slice(&out.stdout).unwrap();
                if target != SECRET {
                    assert!(
                        report["unverified"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|r| r.as_str().unwrap().contains("cosign"))
                    );
                } else {
                    assert_eq!(report["status"], "error");
                }
            }
        }
    }
    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
}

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

#[cfg(unix)]
mod verifier {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const IMAGE: &str = "ghcr.io/sigstore/cosign/cosign@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769";

    fn fake(dir: &Path, program: &str, version: &str, action: &str) {
        let path = dir.join(program);
        fs::write(
            &path,
            format!(
                r#"#!/bin/sh
echo "$*" >> "$0.log"
[ -z "$PREFIXD_TOKEN$DATABASE_URL" ] || exit 99
case "$1" in
  image) exit 1 ;;
  pull) exit 0 ;;
  run)
    case "$*" in *"src=$DOCKER_CONFIG,"*) exit 99 ;; esac
    prev=
    for arg in "$@"; do
      if [ "$prev" = --cidfile ]; then
        cid="$arg"
        printf '%064d\n' 1 > "$cid"
      fi
      prev="$arg"
    done ;;
esac
case " $* " in
  *" version --json "*) echo '{{"gitVersion":"{version}"}}' ;;
  *" initialize "*|*" verify-blob "*) {action} ;;
  *) exit 125 ;;
esac
"#
            ),
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn run(cmd: &mut Command, dir: &Path, code: i32, source: &str) -> Value {
        let result = cmd.env("PATH", dir).args(["-f", "json"]).output().unwrap();
        let err = String::from_utf8(result.stderr).unwrap();
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(result.status.code(), Some(code), "{report} {err}");
        assert!(err.contains(source), "{err} {report}");
        assert_eq!(err.lines().count(), 1, "{err}");
        if err.contains("pulling") {
            assert!(err.contains("about 70 MB") && err.contains(IMAGE));
        }
        assert!(!err.contains(SECRET) && !report.to_string().contains(SECRET));
        report
    }

    #[test]
    fn preview_uses_only_the_pinned_verifier_when_cosign_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        fake(dir.path(), "docker", "v3.1.6", "exit 1");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
        cmd.current_dir(dir.path())
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .env("PREFIXD_TOKEN", SECRET)
            .env("DATABASE_URL", SECRET)
            .args([
                "--api",
                "http://127.0.0.1:0",
                "update",
                "apply",
                "0.32.0",
                "--plan",
            ]);
        let report = run(&mut cmd, dir.path(), 7, IMAGE);
        assert!(
            report["unverified"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason.as_str().unwrap().contains("trusted root"))
        );
        let log = fs::read_to_string(dir.path().join("docker.log")).unwrap();
        assert_online_verifier(&log);
    }

    #[test]
    fn path_version_is_authoritative() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        fake(dir, "docker", "v3.1.6", "exit 0");
        for (version, status) in [("v3.1.6", "verified"), ("v3.1.5", "not verified")] {
            fake(dir, "cosign", version, "exit 0");
            let r = run(&mut offline(Path::new(RELEASE)), dir, 8, "PATH");
            assert_eq!(r["signature"], status);
            assert!(!dir.join("docker.log").exists());
        }
    }

    #[test]
    fn broken_path_entry_never_uses_docker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        fake(path, "docker", "v3.1.6", "exit 0");
        fake(path, "cosign", "v3.1.6", "exit 0");
        fs::write(path.join("cosign"), "#!/missing/interpreter\n").unwrap();
        let r = run(&mut offline(Path::new(RELEASE)), path, 8, "PATH");
        assert_eq!(r["signature"], "not verified");
        assert!(!path.join("docker.log").exists());

        // An empty PATH entry is the current folder, not another search.
        let next = tempfile::tempdir().unwrap();
        fake(next.path(), "cosign", "v3.1.6", "exit 0");
        let release = fs::canonicalize(RELEASE).unwrap();
        let search = format!(":{}", next.path().display());
        let mut cmd = offline(&release);
        let r = run(cmd.current_dir(path), Path::new(&search), 8, "PATH");
        assert_eq!(r["signature"], "not verified");
        assert!(!next.path().join("cosign.log").exists());
    }

    #[test]
    fn daemon_and_mount_errors_are_incomplete() {
        for action in [
            r#"/bin/rm -f "$cid"; exit 1"#,
            "echo 'open /work/trusted_root.json: permission denied' >&2; exit 1",
            "echo 'mkdir /work/.sigstore: read-only file system' >&2; exit 1",
            "echo 'failed to connect to the docker API' >&2; exit 1",
        ] {
            let dir = tempfile::tempdir().unwrap();
            fake(
                dir.path(),
                "docker",
                "v3.1.6",
                &format!("echo '{SECRET}' >&2; {action}"),
            );
            for cmd in [&mut offline(Path::new(RELEASE)), &mut verify("0.29.1")] {
                let r = run(cmd, dir.path(), 8, IMAGE);
                assert!(
                    r["reason"]
                        .as_str()
                        .unwrap()
                        .contains(&format!("docker pull {IMAGE}")),
                    "{r}"
                );
            }
        }
    }

    /// Docker without an answer is no missing image: do not wait for a download.
    #[test]
    fn only_a_missing_image_is_pulled() {
        let dir = tempfile::tempdir().unwrap();
        let out = verify("0.29.1").env("PATH", dir.path()).output().unwrap();
        assert_eq!(out.status.code(), Some(8));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(IMAGE) && !err.contains("pulling"), "{err}");
    }

    #[test]
    fn a_workflow_name_is_no_docker_error() {
        let dir = tempfile::tempdir().unwrap();
        let name = "echo 'expected GithubWorkflowName, got \"Docker: Release\"' >&2; exit 1";
        fake(dir.path(), "docker", "v3.1.6", name);
        let r = run(&mut offline(Path::new(RELEASE)), dir.path(), 7, IMAGE);
        assert_eq!(r["status"], "refused");
    }

    #[test]
    fn unsafe_mount_paths_never_reach_docker() {
        for ch in [',', '"', '\n', '\r'] {
            let dir = tempfile::tempdir().unwrap();
            fake(dir.path(), "docker", "v3.1.6", "exit 0");
            let temp = dir.path().join(format!("bad{ch}path"));
            fs::create_dir(&temp).unwrap();
            let cmd = &mut offline(Path::new(RELEASE));
            cmd.env("TMPDIR", temp);
            let r = run(cmd, dir.path(), 8, IMAGE);
            assert_eq!(r["signature"], "not verified");
            let log = fs::read_to_string(dir.path().join("docker.log")).unwrap_or_default();
            assert!(!log.contains("--mount"));
        }
    }

    #[test]
    #[ignore = "exercises the real 20-second trust deadline"]
    fn docker_initialize_timeout_is_a_trust_failure() {
        let dir = tempfile::tempdir().unwrap();
        fake(dir.path(), "docker", "v3.1.6", "exec /bin/sleep 60");
        let r = run(&mut verify("0.29.1"), dir.path(), 8, IMAGE);
        assert!(r["reason"].as_str().unwrap().contains("trusted root"));
    }

    #[test]
    fn offline_image_checks_version_and_restricts_access() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        fake(dir, "docker", "v3.1.5", "exit 0");
        let check = || run(&mut offline(Path::new(RELEASE)), dir, 8, IMAGE);
        assert_eq!(check()["signature"], "not verified");
        fake(dir, "docker", "v3.1.6", "exit 0");
        assert_eq!(check()["signature"], "verified"); // no independent tags
        let log = fs::read_to_string(dir.join("docker.log")).unwrap();
        let lines: Vec<_> = log.lines().collect();
        assert_eq!(lines.len(), 3, "{log}");
        let user = format!(
            "--user {}:{}",
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw()
        );
        for line in &lines {
            for arg in [
                "run --rm",
                "--pull=never",
                "--network none",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--read-only",
                &user,
                IMAGE,
            ] {
                assert!(line.contains(arg), "{arg}: {line}");
            }
            assert!(!line.contains("docker.sock") && !line.contains(RELEASE));
            assert!(!line.contains(TRUST) && !line.contains(" -v "));
        }
        let blob = lines[2];
        assert_eq!(blob.matches("--mount").count(), 1);
        assert!(blob.contains(",readonly") && blob.contains("verify-blob"));
        assert_eq!(blob.matches("--certificate-").count(), 7);
        assert!(blob.contains("--trusted-root") && blob.contains("trusted_root.json"));
    }

    #[test]
    fn online_only_initialization_has_network() {
        let dir = tempfile::tempdir().unwrap();
        fake(dir.path(), "docker", "v3.1.6", "exit 1");
        let r = run(&mut verify("0.29.1"), dir.path(), 8, IMAGE);
        assert!(r["reason"].as_str().unwrap().contains("trusted root"));
        let log = fs::read_to_string(dir.path().join("docker.log")).unwrap();
        assert_online_verifier(&log);
    }

    fn assert_online_verifier(log: &str) {
        let lines: Vec<_> = log
            .lines()
            .filter(|line| !line.starts_with("--context default info "))
            .collect();
        let [inspect, pull, version, init] = lines.as_slice() else {
            panic!("{log}")
        };
        assert!(inspect.starts_with("image inspect "));
        assert_eq!(*pull, format!("pull {IMAGE}"));
        for call in [version, init] {
            assert!(call.starts_with("run --rm ") && call.contains("--pull=never"));
        }
        assert!(
            version.ends_with(&format!("{IMAGE} version --json"))
                && version.contains("--network none")
        );
        assert!(init.ends_with(&format!("{IMAGE} initialize")) && !init.contains("--network none"));
        assert!(init.contains("--mount") && !init.contains(",readonly"));
    }

    #[test]
    fn docker_failures_are_not_refusals() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        for action in [
            "exit 125",
            "exit 126",
            "exit 127",
            "exit 137",
            "kill -TERM $$",
            "exit 1",
        ] {
            fake(dir, "docker", "v3.1.6", action);
            let code = if action == "exit 1" { 7 } else { 8 };
            let r = run(&mut offline(Path::new(RELEASE)), dir, code, IMAGE);
            assert_eq!(r["signature"], "not verified");
            assert_eq!(r["plan"], serde_json::json!([]));
        }
        fake(dir, "docker", "v3.1.6", "exit 0");
        let path = dir.join("docker");
        fs::write(&path, "#!/bin/sh\nexit 125\n").unwrap();
        for cmd in [&mut offline(Path::new(RELEASE)), &mut verify("0.29.1")] {
            let r = run(cmd, dir, 8, IMAGE);
            assert!(
                r["reason"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("docker pull {IMAGE}"))
            );
        }
    }

    #[test]
    #[ignore = "exercises the real 20-second command timeout"]
    fn docker_timeout_removes_the_named_container() {
        let dir = tempfile::tempdir().unwrap();
        fake(dir.path(), "docker", "v3.1.6", "exec /bin/sleep 60");
        let r = run(&mut offline(Path::new(RELEASE)), dir.path(), 8, IMAGE);
        assert_eq!(r["signature"], "not verified");
        let log = fs::read_to_string(dir.path().join("docker.log")).unwrap();
        let line = log.lines().find(|l| l.contains("verify-blob")).unwrap();
        let name = line
            .split_once("--name ")
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap();
        assert!(log.lines().any(|l| l == format!("rm -f {name}")));
    }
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
