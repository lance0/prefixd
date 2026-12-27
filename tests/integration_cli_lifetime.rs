#![forbid(unsafe_code)]

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn cli_extends_with_authenticated_request_and_reports_saved_noop_and_refused_outcomes() {
    let id = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";
    let previous = "2026-10-24T12:05:00Z";
    let extended_expiry = "2026-10-24T12:10:00Z";
    for (status, extended, error, code) in [
        (StatusCode::OK, true, None, 0),
        (StatusCode::OK, false, None, 0),
        (
            StatusCode::FORBIDDEN,
            false,
            Some("Operator role required"),
            4,
        ),
        (StatusCode::CONFLICT, false, Some("withdrawal pending"), 1),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            false,
            Some("current TTL policy refuses longer exposure"),
            6,
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            false,
            Some("refresh mitigation and audit before retrying"),
            1,
        ),
    ] {
        let saved = if extended { extended_expiry } else { previous };
        let response = match error {
            Some(error) => serde_json::json!({ "error": error }),
            None => serde_json::json!({
                "extended": extended,
                "previous_expires_at": previous,
                "mitigation": {
                    "mitigation_id": id, "status": "active", "customer_id": "owner",
                    "victim_ip": "203.0.113.10", "vector": "udp_flood",
                    "action_type": "discard", "rate_bps": null,
                    "created_at": "2026-10-24T12:00:00Z", "expires_at": saved,
                    "scope_hash": "exact-saved-rule"
                }
            }),
        };
        let (sent, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let app = Router::new().route(
            &format!("/v1/mitigations/{id}/extend"),
            post(
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let response = response.clone();
                    let sent = sent.clone();
                    async move {
                        sent.send((headers, body)).unwrap();
                        (status, Json(response))
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for format in ["table", "json"] {
            let output = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                    .args([
                        "--api",
                        &api,
                        "--token",
                        "extension-test-token",
                        "--format",
                        format,
                        "mitigations",
                        "extend",
                        id,
                        "--ttl-seconds",
                        "600",
                        "--reason",
                        "attack continues",
                    ])
                    .stdin(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .unwrap()
            .unwrap();
            let (headers, body) = requests.try_recv().unwrap();
            assert_eq!(headers["authorization"], "Bearer extension-test-token");
            assert_eq!(
                body,
                serde_json::json!({ "ttl_seconds": 600, "reason": "attack continues" })
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(code), "{stderr}");
            if let Some(error) = error {
                assert!(stdout.is_empty(), "{stdout}");
                assert!(stderr.contains(&status.as_u16().to_string()), "{stderr}");
                assert!(stderr.contains(error), "{stderr}");
            } else if format == "json" {
                let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                assert_eq!(json["extended"], extended);
                assert_eq!(json["previous_expires_at"], previous);
                assert_eq!(json["mitigation"]["mitigation_id"], id);
                assert_eq!(json["mitigation"]["expires_at"], saved);
            } else {
                assert!(stdout.contains(if extended { "extended" } else { "unchanged" }));
                assert!(stdout.contains(id));
                assert!(stdout.contains(&format!("Previous expiry: {previous}")));
                assert!(stdout.contains(&format!("Saved expiry:    {saved}")));
            }
        }
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
    }
}

/// Help names the API, token and cookie variables but never prints their
/// values; reqwest sends URL userinfo in `PREFIXD_API` as Basic auth.
#[test]
fn cli_help_hides_credential_environment_values() {
    const SENTINEL: &str = "hunter2-help-canary";
    const TOKEN: &str = "prefixd_helpcanarytokenAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for flag in ["--help", "-h", "help"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .arg(flag)
            .env(
                "PREFIXD_API",
                format!("http://operator:{SENTINEL}@127.0.0.1:8080"),
            )
            .env("PREFIXD_TOKEN", TOKEN)
            .env("PREFIXD_API_TOKEN", SENTINEL)
            .env("PREFIXD_SESSION_COOKIE", SENTINEL)
            .env("PREFIXD_TOKEN_FILE", format!("/run/{SENTINEL}/token"))
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{flag}");
        for name in [
            "PREFIXD_API",
            "PREFIXD_TOKEN",
            "PREFIXD_TOKEN_FILE",
            "PREFIXD_SESSION_COOKIE",
        ] {
            assert!(stdout.contains(name), "{flag}: {stdout}");
        }
        for secret in [SENTINEL, TOKEN] {
            assert!(!stdout.contains(secret), "{flag}: {stdout}");
            assert!(!stderr.contains(secret), "{flag}: {stderr}");
        }
    }
    for subcommand in [["tokens", "--help"], ["tokens", "create"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args(subcommand)
            .args(if subcommand[1] == "create" {
                &["--help"][..]
            } else {
                &[][..]
            })
            .env("PREFIXD_TOKEN", TOKEN)
            .output()
            .unwrap();
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "{combined}");
        assert!(!combined.contains(TOKEN), "{combined}");
    }
}

/// A token and a session cookie together are a usage error before any request,
/// from flags or the environment. Only the old variable set warns by name.
#[test]
fn cli_refuses_two_credentials_and_warns_about_the_old_variable() {
    const TOKEN: &str = "prefixd_twocredentialscanaryAAAAAAAAAAAAAAAAAAAAAAA";
    const COOKIE: &str = "id=two-credentials-cookie-canary";
    // Nothing listens on port 1; a request would fail with "request failed".
    let run = |args: &[&str], env: &[(&str, &str)]| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
        command
            .args(["--api", "http://127.0.0.1:1"])
            .args(args)
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_API_TOKEN")
            .env_remove("PREFIXD_SESSION_COOKIE");
        for (name, value) in env {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)]);
    let cases: [Case; 3] = [
        (
            &["--token", TOKEN, "--session-cookie", COOKIE, "status"],
            &[],
        ),
        (
            &["status"],
            &[("PREFIXD_TOKEN", TOKEN), ("PREFIXD_SESSION_COOKIE", COOKIE)],
        ),
        (
            &["--session-cookie", COOKIE, "status"],
            &[("PREFIXD_TOKEN", TOKEN)],
        ),
    ];
    for (args, env) in cases {
        let (code, stderr) = run(args, env);
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("not both"), "{stderr}");
        assert!(!stderr.contains("request failed"), "{stderr}");
        assert!(
            !stderr.contains(TOKEN) && !stderr.contains(COOKIE),
            "{stderr}"
        );
    }
    // A token with URL userinfo would send two Authorization headers.
    for (args, env) in [
        (
            vec!["--api", "http://operator:secret@127.0.0.1:1", "status"],
            vec![("PREFIXD_TOKEN", TOKEN)],
        ),
        (
            vec!["--token", TOKEN, "status"],
            vec![("PREFIXD_API", "http://operator@127.0.0.1:1")],
        ),
    ] {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
        command
            .args(&args)
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_API_TOKEN")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .env_remove("PREFIXD_API");
        for (name, value) in &env {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains("cannot be combined with user:password"),
            "{stderr}"
        );
        assert!(!stderr.contains("request failed"), "{stderr}");
        assert!(
            !stderr.contains(TOKEN) && !stderr.contains("secret"),
            "{stderr}"
        );
    }
    // A malformed duration is a usage error, never a panic.
    let (code, stderr) = run(
        &[
            "tokens",
            "create",
            "--name",
            "x",
            "--scope",
            "admin",
            "--expires-in",
            "5µ",
        ],
        &[],
    );
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("invalid duration"), "{stderr}");
    // A duration that parses but would overflow the expiry timestamp.
    let (code, stderr) = run(
        &[
            "tokens",
            "create",
            "--name",
            "x",
            "--scope",
            "admin",
            "--expires-in",
            "100000000000000s",
        ],
        &[],
    );
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("at most 36525d"), "{stderr}");
    // Control: one credential reaches the request.
    let (code, stderr) = run(&["status"], &[("PREFIXD_TOKEN", TOKEN)]);
    assert_eq!(code, Some(3), "{stderr}");
    assert!(stderr.contains("request failed"), "{stderr}");
    assert!(!stderr.contains("no longer read"), "{stderr}");

    let (_, stderr) = run(&["status"], &[("PREFIXD_API_TOKEN", TOKEN)]);
    assert!(
        stderr.contains("PREFIXD_API_TOKEN is set but no longer read"),
        "{stderr}"
    );
    assert!(!stderr.contains(TOKEN), "{stderr}");
    // Both set: the new variable is read and nothing warns.
    let (_, stderr) = run(
        &["status"],
        &[("PREFIXD_API_TOKEN", TOKEN), ("PREFIXD_TOKEN", TOKEN)],
    );
    assert!(!stderr.contains("no longer read"), "{stderr}");
}

/// `PREFIXD_TOKEN_FILE` (or `--token-file`, including `/dev/stdin`) sends the
/// file's token on every request; `status` shows the running mode. A token
/// file together with a token or a session cookie, an unreadable file and a
/// file that is not one line are usage errors before any request, and no
/// error repeats the file's contents.
#[tokio::test]
async fn cli_reads_the_token_file_and_status_shows_the_mode() {
    const TOKEN: &str = "prefixd_tokenfilecanaryAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    type Sent = tokio::sync::mpsc::UnboundedSender<(String, String)>;
    let (sent, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let record = |sent: Sent, path: &'static str, body: serde_json::Value| {
        move |headers: HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_default();
            sent.send((path.to_owned(), auth)).unwrap();
            Json(body)
        }
    };
    let health = serde_json::json!({
        "status": "healthy", "bgp_sessions": {}, "active_mitigations": 0,
        "schema": {"applied": 28, "expected": 28},
        "database": "connected", "gobgp": { "status": "connected" }
    });
    let settings = serde_json::json!({ "settings": { "mode": "dry-run" } });
    let app = Router::new()
        .route(
            "/v1/health/detail",
            axum::routing::get(record(sent.clone(), "/v1/health/detail", health)),
        )
        .route(
            "/v1/config/settings",
            axum::routing::get(record(sent, "/v1/config/settings", settings)),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("cli.token");
    std::fs::write(&token_file, format!("{TOKEN}\n")).unwrap();
    let run = |args: Vec<String>, env: Vec<(&'static str, String)>, stdin: Option<String>| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
        command
            .arg("--api")
            .arg(&api)
            .args(args)
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .env_remove("PREFIXD_API_TOKEN")
            .envs(env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        async move {
            let mut child = command.spawn().unwrap();
            let mut input = child.stdin.take().unwrap();
            if let Some(text) = stdin {
                tokio::io::AsyncWriteExt::write_all(&mut input, text.as_bytes())
                    .await
                    .unwrap();
            }
            drop(input);
            let output =
                tokio::time::timeout(std::time::Duration::from_secs(15), child.wait_with_output())
                    .await
                    .unwrap()
                    .unwrap();
            (
                output.status.code(),
                String::from_utf8(output.stdout).unwrap(),
                String::from_utf8(output.stderr).unwrap(),
            )
        }
    };
    let file = token_file.display().to_string();
    let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    for (label, argv, env, stdin) in [
        (
            "env",
            args(&["status"]),
            vec![("PREFIXD_TOKEN_FILE", file.clone())],
            None,
        ),
        (
            "flag",
            args(&["--token-file", &file, "status"]),
            vec![],
            None,
        ),
        (
            "stdin",
            args(&["--format", "json", "status"]),
            vec![("PREFIXD_TOKEN_FILE", "/dev/stdin".to_owned())],
            Some(format!("{TOKEN}\n")),
        ),
    ] {
        let (code, stdout, stderr) = run(argv, env, stdin).await;
        assert_eq!(code, Some(0), "{label}: {stderr}");
        for path in ["/v1/health/detail", "/v1/config/settings"] {
            let (seen, auth) = requests.try_recv().unwrap();
            assert_eq!(seen, path, "{label}");
            assert_eq!(auth, format!("Bearer {TOKEN}"), "{label}");
        }
        if label == "stdin" {
            let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(json["mode"], "dry-run", "{stdout}");
            assert_eq!(
                json["schema"],
                serde_json::json!({"applied":28,"expected":28})
            );
        } else {
            assert!(
                stdout.contains("Schema: applied 28, expected 28"),
                "{stdout}"
            );
            assert!(stdout.contains("Mode: dry-run"), "{label}: {stdout}");
        }
        assert!(
            !stdout.contains(TOKEN) && !stderr.contains(TOKEN),
            "{label}"
        );
    }

    let two_lines = dir.path().join("two-lines.token");
    std::fs::write(&two_lines, format!("{TOKEN}\nsecond-line-canary\n")).unwrap();
    let missing = dir.path().join("missing.token").display().to_string();
    let two = two_lines.display().to_string();
    // One byte past the 1 KiB cap; a longer read would be an unbounded one.
    let large_file = dir.path().join("large.token");
    std::fs::write(
        &large_file,
        format!("{TOKEN}{}", "A".repeat(1025 - TOKEN.len())),
    )
    .unwrap();
    let large = large_file.display().to_string();
    for (label, argv, env, expected) in [
        (
            "token and file",
            args(&["--token-file", &file, "status"]),
            vec![("PREFIXD_TOKEN", TOKEN.to_owned())],
            "not both",
        ),
        (
            "file and cookie",
            args(&["--session-cookie", "id=cookie-canary", "status"]),
            vec![("PREFIXD_TOKEN_FILE", file.clone())],
            "not both",
        ),
        (
            "unreadable",
            args(&["status"]),
            vec![("PREFIXD_TOKEN_FILE", missing.clone())],
            "cannot read the token file",
        ),
        (
            "two lines",
            args(&["status"]),
            vec![("PREFIXD_TOKEN_FILE", two.clone())],
            "one token on one line",
        ),
        (
            "over 1 KiB",
            args(&["status"]),
            vec![("PREFIXD_TOKEN_FILE", large.clone())],
            "larger than 1024 bytes",
        ),
    ] {
        let (code, _, stderr) = run(argv, env, None).await;
        assert_eq!(code, Some(2), "{label}: {stderr}");
        assert!(stderr.contains(expected), "{label}: {stderr}");
        assert!(!stderr.contains(TOKEN), "{label}: {stderr}");
        assert!(!stderr.contains("second-line-canary"), "{label}: {stderr}");
        assert!(requests.try_recv().is_err(), "{label} sent a request");
    }
    server.abort();
}

/// A blank or whitespace-only token or session cookie, from the environment or
/// a flag, is unset: no credential is sent and the 401 carries the token hint.
/// `PREFIXD_TOKEN=` beside a token file or a session cookie is no second
/// credential, so the other one is sent; the controller's rejection of it is
/// named without printing it. A whitespace-only token file stays a usage error.
#[tokio::test]
async fn cli_treats_a_blank_token_or_session_cookie_as_unset() {
    const TOKEN: &str = "prefixd_blankfilecanaryAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const COOKIE: &str = "id=blank-cookie-canary";
    const HINT: &str =
        "set PREFIXD_TOKEN or PREFIXD_TOKEN_FILE to an API token, or --session-cookie";
    type Seen = (Option<String>, Option<String>);
    let (sent, mut requests) = tokio::sync::mpsc::unbounded_channel::<Seen>();
    let app = Router::new().fallback(move |headers: HeaderMap| {
        let sent = sent.clone();
        async move {
            let header = |name: &str| {
                headers
                    .get(name)
                    .map(|value| value.to_str().unwrap().to_owned())
            };
            sent.send((header("authorization"), header("cookie")))
                .unwrap();
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "code": "authentication_required", "error": "unauthorized: authentication required" })),
            )
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("cli.token");
    std::fs::write(&file, format!("{TOKEN}\n")).unwrap();
    let file = file.display().to_string();
    let blank_file = dir.path().join("blank.token");
    std::fs::write(&blank_file, " \t\n").unwrap();
    let blank_file = blank_file.display().to_string();
    let run = |args: &[&str], env: &[(&str, &str)]| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
        command
            .arg("--api")
            .arg(&api)
            .args(args)
            .arg("status")
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .env_remove("PREFIXD_API_TOKEN")
            .envs(env.iter().copied())
            .kill_on_drop(true);
        async move {
            let output = tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
                .await
                .unwrap()
                .unwrap();
            (
                output.status.code(),
                String::from_utf8(output.stderr).unwrap(),
            )
        }
    };
    let bearer = Some(format!("Bearer {TOKEN}"));
    let cookie = Some(COOKIE.to_owned());
    // Label, flags, environment, exit code, expected stderr and the headers
    // each request carried, or `None` when no request may be sent.
    type Case<'a> = (
        &'a str,
        &'a [&'a str],
        &'a [(&'a str, &'a str)],
        i32,
        &'a str,
        Option<Seen>,
    );
    let cases: [Case; 11] = [
        (
            "empty PREFIXD_TOKEN",
            &[],
            &[("PREFIXD_TOKEN", "")],
            4,
            HINT,
            Some((None, None)),
        ),
        (
            "whitespace PREFIXD_TOKEN",
            &[],
            &[("PREFIXD_TOKEN", " \t ")],
            4,
            HINT,
            Some((None, None)),
        ),
        (
            "empty --token",
            &["--token", ""],
            &[],
            4,
            HINT,
            Some((None, None)),
        ),
        (
            "whitespace --token",
            &["--token", "  "],
            &[],
            4,
            HINT,
            Some((None, None)),
        ),
        (
            "empty PREFIXD_SESSION_COOKIE",
            &[],
            &[("PREFIXD_SESSION_COOKIE", "")],
            4,
            HINT,
            Some((None, None)),
        ),
        (
            "whitespace --session-cookie",
            &["--session-cookie", " "],
            &[],
            4,
            HINT,
            Some((None, None)),
        ),
        (
            "blank token and blank cookie",
            &[],
            &[("PREFIXD_TOKEN", " "), ("PREFIXD_SESSION_COOKIE", "")],
            4,
            HINT,
            Some((None, None)),
        ),
        (
            "token file alone",
            &[],
            &[("PREFIXD_TOKEN_FILE", &file)],
            4,
            "the API token was rejected",
            Some((bearer.clone(), None)),
        ),
        (
            "empty PREFIXD_TOKEN beside a token file",
            &[],
            &[("PREFIXD_TOKEN", ""), ("PREFIXD_TOKEN_FILE", &file)],
            4,
            "the API token was rejected",
            Some((bearer, None)),
        ),
        (
            "whitespace PREFIXD_TOKEN beside a session cookie",
            &[],
            &[("PREFIXD_TOKEN", " "), ("PREFIXD_SESSION_COOKIE", COOKIE)],
            4,
            "the session cookie was rejected",
            Some((None, cookie)),
        ),
        (
            "whitespace-only token file",
            &[],
            &[("PREFIXD_TOKEN", ""), ("PREFIXD_TOKEN_FILE", &blank_file)],
            2,
            "one token on one line",
            None,
        ),
    ];
    for (label, args, env, code, expected, headers) in cases {
        let (exit, stderr) = run(args, env).await;
        assert_eq!(exit, Some(code), "{label}: {stderr}");
        assert!(stderr.contains(expected), "{label}: {stderr}");
        assert!(
            !stderr.contains(TOKEN) && !stderr.contains(COOKIE),
            "{label}: {stderr}"
        );
        if expected != HINT {
            assert!(!stderr.contains(HINT), "{label}: {stderr}");
        }
        let mut seen = Vec::new();
        while let Ok(request) = requests.try_recv() {
            seen.push(request);
        }
        match headers {
            Some(headers) => {
                assert!(!seen.is_empty(), "{label} sent no request");
                assert!(seen.iter().all(|s| *s == headers), "{label}: {seen:?}");
            }
            None => assert!(seen.is_empty(), "{label} sent a request"),
        }
    }

    // A blank PREFIXD_TOKEN leaves the stale variable unread, so it warns.
    let (_, stderr) = run(&[], &[("PREFIXD_API_TOKEN", TOKEN), ("PREFIXD_TOKEN", "")]).await;
    assert!(
        stderr.contains("PREFIXD_API_TOKEN is set but no longer read"),
        "{stderr}"
    );
    assert!(!stderr.contains(TOKEN), "{stderr}");
    server.abort();
}

/// An unreadable mode never hides the health that loaded: `status` prints
/// `Mode: unavailable`, leaves `mode` out of the JSON, warns on stderr and
/// keeps the health request's exit code. A failed health read uses its own
/// exit code, and a failed settings read never changes it.
#[tokio::test]
async fn cli_status_survives_an_unreadable_mode() {
    let health = serde_json::json!({
        "status": "degraded", "bgp_sessions": {}, "active_mitigations": null,
        "schema": {"applied": null, "expected": 28},
        "database": "error: unavailable", "gobgp": { "status": "connected" },
        "speaker": { "backend": "rustbgpd", "scrubbers_unavailable": true,
                     "capabilities": { "rule_reader": true, "peer_observer": true } },
        "reasons": [{
            "code": "database_unavailable",
            "message": "Active mitigation count could not be read; see database and the controller log."
        }]
    });
    for (health_status, settings_status, expected) in [
        (StatusCode::OK, StatusCode::FORBIDDEN, 0),
        (StatusCode::OK, StatusCode::UNAUTHORIZED, 0),
        (StatusCode::OK, StatusCode::INTERNAL_SERVER_ERROR, 0),
        (StatusCode::UNAUTHORIZED, StatusCode::OK, 4),
        (StatusCode::FORBIDDEN, StatusCode::OK, 4),
        (StatusCode::NOT_FOUND, StatusCode::OK, 5),
        (StatusCode::BAD_REQUEST, StatusCode::OK, 6),
        (StatusCode::UNPROCESSABLE_ENTITY, StatusCode::OK, 6),
        (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::OK, 1),
    ] {
        let health = health.clone();
        let app = Router::new()
            .route(
                "/v1/health/detail",
                axum::routing::get(move || async move { (health_status, Json(health)) }),
            )
            .route(
                "/v1/config/settings",
                axum::routing::get(move || async move {
                    (
                        settings_status,
                        Json(serde_json::json!({
                            "error": "settings refused",
                            "settings": { "mode": "dry-run" }
                        })),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for format in ["table", "json"] {
            let output = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                    .args(["--api", &api, "--format", format, "status"])
                    .env("PREFIXD_TOKEN", "status-mode-test-token")
                    .env_remove("PREFIXD_TOKEN_FILE")
                    .env_remove("PREFIXD_SESSION_COOKIE")
                    .stdin(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .unwrap()
            .unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            let case = format!("{health_status}/{settings_status} {format}");
            assert_eq!(output.status.code(), Some(expected), "{case}: {stderr}");
            if !health_status.is_success() {
                continue;
            }
            assert!(
                stderr.contains("warning: cannot read the operation mode"),
                "{case}: {stderr}"
            );
            if format == "json" {
                let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                assert_eq!(json["status"], "degraded", "{case}");
                assert_eq!(json["speaker"]["scrubbers_unavailable"], true);
                assert_eq!(
                    json["schema"],
                    serde_json::json!({"applied":null,"expected":28})
                );
                assert_eq!(
                    json.get("active_mitigations"),
                    Some(&serde_json::Value::Null)
                );
                assert_eq!(json["reasons"][0]["code"], "database_unavailable");
                assert!(json.get("mode").is_none(), "{case}: {stdout}");
            } else {
                assert!(stdout.contains("Status: degraded"), "{case}: {stdout}");
                assert!(
                    stdout.contains(
                        "Reason: database_unavailable: Active mitigation count could not be read; see database and the controller log."
                    ),
                    "{case}: {stdout}"
                );
                assert!(
                    stdout.contains("Schema: applied unknown, expected 28"),
                    "{stdout}"
                );
                assert!(
                    stdout.contains("Scrubber readiness: unavailable"),
                    "{case}: {stdout}"
                );
                assert!(
                    stdout.contains("Active Mitigations: unavailable"),
                    "{case}: {stdout}"
                );
                assert!(stdout.contains("Mode: unavailable"), "{case}: {stdout}");
            }
        }
        server.abort();
    }
}

/// A settings route that never answers, or answers and then stalls its body,
/// cannot hold back `status`: the mode read is bounded, and its timeout takes
/// the `Mode: unavailable` path with the health that loaded.
#[tokio::test]
async fn cli_status_bounds_a_stalled_mode_read() {
    let health = serde_json::json!({
        "status": "healthy", "bgp_sessions": {}, "active_mitigations": 0,
        "database": "connected", "gobgp": { "status": "connected" }
    });
    for stall in ["headers", "body"] {
        let health = health.clone();
        let app = Router::new()
            .route(
                "/v1/health/detail",
                axum::routing::get(move || async move { Json(health) }),
            )
            .route(
                "/v1/config/settings",
                axum::routing::get(move || async move {
                    if stall == "headers" {
                        std::future::pending::<()>().await;
                    }
                    // Status and headers go out; the body never arrives.
                    let body = futures_util::stream::pending::<
                        Result<axum::body::Bytes, std::io::Error>,
                    >();
                    axum::response::Response::builder()
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from_stream(body))
                        .unwrap()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                .args(["--api", &api, "status"])
                .env("PREFIXD_TOKEN", "stalled-mode-test-token")
                .env_remove("PREFIXD_TOKEN_FILE")
                .env_remove("PREFIXD_SESSION_COOKIE")
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("status finishes despite the stalled mode read")
        .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(0), "{stall}: {stderr}");
        assert!(stdout.contains("Status: healthy"), "{stall}: {stdout}");
        assert!(stdout.contains("Mode: unavailable"), "{stall}: {stdout}");
        assert!(stderr.contains("no answer within 3 s"), "{stall}: {stderr}");
        server.abort();
    }
}

fn admin_status_fixture(health: serde_json::Value) -> Router {
    let settings = serde_json::json!({ "settings": { "mode": "enforced" } });
    Router::new()
        .route(
            "/v1/health/detail",
            get(move || {
                let health = health.clone();
                async move { Json(health) }
            }),
        )
        .route(
            "/v1/config/settings",
            get(move || {
                let settings = settings.clone();
                async move { Json(settings) }
            }),
        )
}

#[tokio::test]
async fn cli_status_and_peers_show_admin_state_without_changing_peer_json() {
    let health = serde_json::json!({
        "status": "healthy",
        "bgp_sessions": {
            "192.0.2.1": "established",
            "192.0.2.2": "active",
            "192.0.2.3": "established",
            "192.0.2.4": "idle"
        },
        "active_mitigations": 0,
        "database": "connected",
        "gobgp": { "status": "connected" },
        "router_sessions": {
            "status": "observed",
            "configured": 4,
            "disabled": 1,
            "established": 1,
            "admin_state": {
                "192.0.2.1": "enabled",
                "192.0.2.2": "operator_disabled",
                "192.0.2.3": "max_prefix_latched"
            },
            "down": [
                { "peer": "192.0.2.3", "state": "max_prefix_latched" },
                { "peer": "192.0.2.4", "state": "idle" }
            ]
        }
    });
    let (api, server) = serve_fixture(admin_status_fixture(health)).await;

    let (code, stdout, stderr) = run_cli(&api, &["status"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("Router sessions: 1/3 established (1 disabled)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("○ Router 192.0.2.3 is not connected (max_prefix_latched)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("● 192.0.2.1 - established (admin_state: enabled)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("○ 192.0.2.2 - active (admin_state: operator_disabled)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("○ 192.0.2.3 - established (admin_state: max_prefix_latched)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("○ 192.0.2.4 - idle (admin_state: unknown)"),
        "{stdout}"
    );

    let (code, stdout, stderr) = run_cli(&api, &["peers"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.lines().next().unwrap().contains("ADMIN STATE"),
        "{stdout}"
    );
    for (peer, state, admin_state) in [
        ("192.0.2.1", "established", "enabled"),
        ("192.0.2.2", "active", "operator_disabled"),
        ("192.0.2.3", "established", "max_prefix_latched"),
        ("192.0.2.4", "idle", "unknown"),
    ] {
        let line = stdout
            .lines()
            .find(|line| line.starts_with(peer))
            .unwrap_or_else(|| panic!("missing {peer}: {stdout}"));
        assert!(line.contains(state), "{line}");
        assert!(line.contains(admin_state), "{line}");
    }

    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "peers"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&stdout).unwrap(),
        serde_json::json!({
            "192.0.2.1": "established",
            "192.0.2.2": "active",
            "192.0.2.3": "established",
            "192.0.2.4": "idle"
        })
    );

    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "status"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        json["router_sessions"]["admin_state"],
        serde_json::json!({
            "192.0.2.1": "enabled",
            "192.0.2.2": "operator_disabled",
            "192.0.2.3": "max_prefix_latched"
        })
    );
    assert_eq!(json["bgp_sessions"]["192.0.2.4"], "idle");
    server.abort();
    let _ = server.await;

    // An older controller omits admin_state: both human views keep their old
    // shape and status JSON does not add an empty field.
    let legacy = serde_json::json!({
        "status": "healthy",
        "bgp_sessions": { "192.0.2.1": "established" },
        "active_mitigations": 0,
        "database": "connected",
        "gobgp": { "status": "connected" },
        "router_sessions": {
            "status": "observed", "configured": 1, "disabled": 0,
            "established": 1, "down": []
        }
    });
    let (api, server) = serve_fixture(admin_status_fixture(legacy)).await;
    let (code, stdout, stderr) = run_cli(&api, &["status"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("● 192.0.2.1 - established\n"), "{stdout}");
    assert!(!stdout.contains("admin_state"), "{stdout}");
    let (code, stdout, stderr) = run_cli(&api, &["peers"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stdout.contains("ADMIN STATE"), "{stdout}");
    let line = stdout
        .lines()
        .find(|line| line.starts_with("192.0.2.1"))
        .unwrap();
    assert!(line.contains("established"), "{stdout}");
    assert!(!line.contains("admin_state"), "{stdout}");
    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "status"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(json["router_sessions"].get("admin_state").is_none());
    server.abort();
    let _ = server.await;

    // A successful empty read is an empty map, distinct from an omitted one.
    let empty = serde_json::json!({
        "status": "healthy",
        "bgp_sessions": {},
        "active_mitigations": 0,
        "database": "connected",
        "gobgp": { "status": "connected" },
        "router_sessions": {
            "status": "no_peers", "configured": 0, "disabled": 0,
            "established": 0, "admin_state": {}, "down": []
        }
    });
    let (api, server) = serve_fixture(admin_status_fixture(empty)).await;
    let (code, stdout, stderr) = run_cli(&api, &["status"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("No BGP peers configured"), "{stdout}");
    assert!(stdout.contains("(none configured)"), "{stdout}");
    let (code, stdout, stderr) = run_cli(&api, &["peers"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, "No BGP peers configured.\n");
    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "status"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        json["router_sessions"]["admin_state"],
        serde_json::json!({})
    );
    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "peers"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&stdout).unwrap(),
        serde_json::json!({})
    );
    server.abort();
    let _ = server.await;

    // Unsupported and failed peer reads keep their old status lines and exit
    // behavior, and never invent an admin-state map.
    for (observation, router_status, detail, expected_line, peer_error) in [
        (
            "unsupported",
            "unknown",
            None,
            "Router session state unknown",
            "unsupported",
        ),
        (
            "error",
            "error",
            Some("RPC unavailable"),
            "Router session state unavailable",
            "RPC unavailable",
        ),
    ] {
        let health = serde_json::json!({
            "status": "degraded",
            "bgp_sessions": {},
            "active_mitigations": 0,
            "database": "connected",
            "gobgp": {"status": observation, "error": detail},
            "router_sessions": { "status": router_status, "down": [] }
        });
        let (api, server) = serve_fixture(admin_status_fixture(health)).await;
        let (code, stdout, stderr) = run_cli(&api, &["status"]).await;
        assert_eq!(code, Some(0), "{observation}: {stderr}");
        assert!(stdout.contains(expected_line), "{observation}: {stdout}");
        assert!(!stdout.contains("admin_state"), "{observation}: {stdout}");
        if let Some(detail) = detail {
            assert!(stdout.contains(detail), "{observation}: {stdout}");
        }
        let (code, stdout, stderr) = run_cli(&api, &["peers"]).await;
        assert_ne!(code, Some(0), "{observation}");
        assert!(stdout.is_empty(), "{observation}: {stdout}");
        assert!(stderr.contains(peer_error), "{observation}: {stderr}");
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn cli_status_and_peers_escape_control_characters_in_peer_fields() {
    let health = serde_json::json!({
        "status": "healthy",
        "bgp_sessions": { "192.0.2.9\u{1b}[31m\nnext": "established" },
        "active_mitigations": 0,
        "database": "connected",
        "gobgp": { "status": "connected" },
        "router_sessions": {
            "status": "observed", "configured": 1, "disabled": 1,
            "established": 0,
            "admin_state": {
                "192.0.2.9\u{1b}[31m\nnext": "operator_disabled\u{1b}[31m\nnext"
            },
            "down": []
        }
    });
    let (api, server) = serve_fixture(admin_status_fixture(health)).await;
    let escaped_peer = "192.0.2.9\\u{1b}[31m\\nnext";
    let escaped_admin = "operator_disabled\\u{1b}[31m\\nnext";

    let (code, stdout, stderr) = run_cli(&api, &["status"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(
        stdout.contains(&format!(
            "○ {escaped_peer} - established (admin_state: {escaped_admin})"
        )),
        "{stdout}"
    );
    let (code, stdout, stderr) = run_cli(&api, &["peers"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(stdout.contains(escaped_peer), "{stdout}");
    assert!(stdout.contains(escaped_admin), "{stdout}");
    server.abort();
    let _ = server.await;
}

async fn run_cli(api: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args(["--api", api])
            .args(args)
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .env_remove("PREFIXD_API_TOKEN")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("prefixdctl finishes")
    .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

async fn run_against(app: Router, args: &[&str]) -> (Option<i32>, String, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let result = run_cli(&api, args).await;
    server.abort();
    let _ = server.await;
    result
}

/// `prefixdctl` maps the response status or transport failure to its exit code.
/// The response text never chooses the code; `update check` keeps exit 1 for
/// every failure; `status` and preview/create commands use the request that
/// failed.
#[tokio::test]
async fn cli_exit_codes_follow_response_status_and_transport_failures() {
    let app = Router::new().route(
        "/v1/safelist",
        get(|| async { Json(serde_json::json!([])) }),
    );
    let (code, _, stderr) = run_against(app, &["safelist", "list"]).await;
    assert_eq!(code, Some(0), "{stderr}");

    let (code, _, stderr) = run_against(
        Router::new(),
        &["--token", "t", "--session-cookie", "c", "status"],
    )
    .await;
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("not both"), "{stderr}");

    // Port 0 is unassignable, so no parallel test can take this target.
    let (code, _, stderr) = run_cli("http://127.0.0.1:0", &["safelist", "list"]).await;
    assert_eq!(code, Some(3), "{stderr}");
    assert!(stderr.contains("request failed"), "{stderr}");

    for (status, message, expected) in [
        (StatusCode::UNAUTHORIZED, "not found", 4),
        (StatusCode::FORBIDDEN, "not found", 4),
        (StatusCode::NOT_FOUND, "authentication failed", 5),
        (StatusCode::BAD_REQUEST, "not found", 6),
        (StatusCode::UNPROCESSABLE_ENTITY, "connection refused", 6),
        (StatusCode::CONFLICT, "not found", 1),
        (StatusCode::INTERNAL_SERVER_ERROR, "401 Unauthorized", 1),
    ] {
        let app = Router::new().route(
            "/v1/safelist",
            get(move || async move { (status, Json(serde_json::json!({"error": message}))) }),
        );
        let (code, _, stderr) = run_against(app, &["safelist", "list"]).await;
        assert_eq!(code, Some(expected), "{status}: {stderr}");
        assert!(
            stderr.contains(&status.as_u16().to_string()),
            "{status}: {stderr}"
        );
    }

    let app = Router::new().route(
        "/v1/health",
        get(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "authentication failed"})),
            )
        }),
    );
    let (code, _, stderr) = run_against(app, &["update", "check"]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("controller health unavailable") && stderr.contains("404"),
        "{stderr}"
    );
    let (code, _, stderr) = run_cli("http://127.0.0.1:0", &["update", "check"]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("connection failed"), "{stderr}");

    for (preview_status, create_status, expected, calls_expected) in [
        (StatusCode::FORBIDDEN, StatusCode::OK, 4, vec!["preview"]),
        (
            StatusCode::OK,
            StatusCode::UNPROCESSABLE_ENTITY,
            6,
            vec!["preview", "create"],
        ),
    ] {
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let preview_calls = calls.clone();
        let create_calls = calls.clone();
        let app = Router::new()
            .route(
                "/v1/mitigations/preview",
                post(move || {
                    let calls = preview_calls.clone();
                    async move {
                        calls.lock().unwrap().push("preview");
                        if preview_status == StatusCode::OK {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "outcome": "admissible", "candidate": {}
                                })),
                            )
                        } else {
                            (preview_status, Json(serde_json::json!({"error": "denied"})))
                        }
                    }
                }),
            )
            .route(
                "/v1/mitigations",
                post(move || {
                    let calls = create_calls.clone();
                    async move {
                        calls.lock().unwrap().push("create");
                        (create_status, Json(serde_json::json!({"error": "refused"})))
                    }
                }),
            );
        let (code, _, stderr) = run_against(
            app,
            &[
                "mitigations",
                "create",
                "203.0.113.10",
                "--ttl-seconds",
                "30",
                "--reason",
                "test",
            ],
        )
        .await;
        assert_eq!(
            code,
            Some(expected),
            "{preview_status}/{create_status}: {stderr}"
        );
        assert_eq!(*calls.lock().unwrap(), calls_expected);
    }
}

async fn read_request(socket: &mut tokio::net::TcpStream) {
    let mut request = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = socket.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        request.extend_from_slice(&buf[..n]);
        let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let length = String::from_utf8_lossy(&request[..end])
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        if request.len() >= end + 4 + length {
            break;
        }
    }
}

#[tokio::test]
async fn cli_create_reports_nothing_sent_when_create_cannot_connect() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        drop(listener);
        read_request(&mut socket).await;
        let body = br#"{"outcome":"admissible","candidate":{}}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(reply.as_bytes()).await.unwrap();
        socket.write_all(body).await.unwrap();
        socket.flush().await.unwrap();
    });
    let (code, stdout, stderr) = run_cli(
        &api,
        &[
            "mitigations",
            "create",
            "203.0.113.10",
            "--ttl-seconds",
            "30",
            "--reason",
            "test",
        ],
    )
    .await;
    server.await.unwrap();
    assert_eq!(code, Some(3), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("cannot reach the controller, nothing was sent"),
        "{stderr}"
    );
    assert!(!stderr.contains("outcome unknown"), "{stderr}");
}

/// `-f json` prints the validated withdrawal answer on stdout for both the
/// terminal `200` and the pending `202`, while failures keep their exit codes,
/// print nothing on stdout and never echo unrelated server body fields.
#[tokio::test]
async fn cli_withdraw_prints_json_answer_and_preserves_exit_codes() {
    let id = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";
    let operation = "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f";

    fn withdraw_route(path: &str, status: StatusCode, body: serde_json::Value) -> Router {
        Router::new().route(
            path,
            post(move || {
                let body = body.clone();
                async move { (status, Json(body)) }
            }),
        )
    }

    let path = format!("/v1/mitigations/{id}/withdraw");
    let args = [
        "--format",
        "json",
        "mitigations",
        "withdraw",
        id,
        "--reason",
        "false positive",
    ];

    let done = serde_json::json!({
        "mitigation_id": id,
        "status": "withdrawn",
        "withdrawn_at": "2026-01-18T10:31:00Z"
    });
    let app = withdraw_route(&path, StatusCode::OK, done.clone());
    let (code, stdout, stderr) = run_against(app, &args).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&stdout).unwrap(),
        done,
        "{stdout}"
    );

    let pending = serde_json::json!({
        "mitigation_id": id,
        "status": "active",
        "withdrawal": "pending",
        "operation_id": operation,
        "requested_at": "2026-01-18T10:31:20Z",
        "actor": "alice",
        "reason": "alice: false positive"
    });
    let app = withdraw_route(&path, StatusCode::ACCEPTED, pending.clone());
    let (code, stdout, stderr) = run_against(
        app,
        &[
            "mitigations",
            "withdraw",
            id,
            "--reason",
            "false positive",
            "-f",
            "json",
        ],
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    let printed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(printed, pending, "{stdout}");
    assert_eq!(printed["operation_id"], operation);
    assert!(stderr.contains("withdrawal pending"), "{stderr}");

    for (status, body, exit, label) in [
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "withdrawal": "unknown",
                "code": "withdrawal_unknown",
                "error": "Withdrawal outcome unknown. Check the mitigation and audit before retrying.",
                "untrusted": "raw-server-detail"
            }),
            1,
            "withdrawal outcome unknown",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "withdrawal": "not_saved",
                "code": "storage_unavailable",
                "error": "Withdrawal not saved. No deletion was sent.",
                "untrusted": "raw-server-detail"
            }),
            1,
            "withdrawal not saved",
        ),
    ] {
        let app = withdraw_route(&path, status, body);
        let (code, stdout, stderr) = run_against(app, &args).await;
        assert_eq!(code, Some(exit), "{status}: {stderr}");
        assert!(stdout.is_empty(), "{status}: {stdout}");
        assert!(stderr.contains(&status.as_u16().to_string()), "{stderr}");
        assert!(stderr.contains(label), "{stderr}");
        assert!(!stderr.contains("raw-server-detail"), "{stderr}");
    }

    let raw_app = Router::new().route(
        &path,
        post(|| async { (StatusCode::OK, "raw-server-detail") }),
    );
    let (code, stdout, stderr) = run_against(raw_app, &args).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("withdrawal outcome unknown"), "{stderr}");
    assert!(!stderr.contains("raw-server-detail"), "{stderr}");
}

async fn serve_fixture(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (api, server)
}

fn status_fixture(mode: &str, active: serde_json::Value) -> Router {
    let health = serde_json::json!({
        "status": "healthy", "bgp_sessions": {}, "active_mitigations": active,
        "database": "connected", "gobgp": { "status": "connected" }
    });
    let settings = serde_json::json!({ "settings": { "mode": mode } });
    Router::new()
        .route(
            "/v1/health/detail",
            get(move || async move { Json(health) }),
        )
        .route(
            "/v1/config/settings",
            get(move || async move { Json(settings) }),
        )
}

/// `prefixdctl -f json mitigations get` output for the enforced fixture row,
/// byte-identical to the output before the human intent note existed.
const ENFORCED_GET_JSON: &str = r#"{
  "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
  "status": "active",
  "customer_id": null,
  "victim_ip": "203.0.113.10",
  "dst_prefix": "203.0.113.10/32",
  "vector": "udp_flood",
  "action_type": "discard",
  "rate_bps": null,
  "protocol": null,
  "dst_ports": [],
  "src_prefix": null,
  "src_ports": [],
  "fragment": null,
  "packet_length": null,
  "created_at": "2026-01-18T10:30:00Z",
  "expires_at": "2026-01-18T11:30:00Z",
  "scope_hash": "scope"
}"#;

#[tokio::test]
async fn cli_human_output_claims_stored_intent_never_delivery() {
    const ENFORCED: &str = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";
    const DRY_RUN: &str = "01936b8e-7c4d-7000-8000-000000000002";
    const INTENT: &str = "active intent; not confirmed by the router";
    const DRY: &str = "dry run; nothing sent";
    let row = |id: &str, origin_mode: &str| {
        serde_json::json!({
            "mitigation_id": id, "status": "active", "customer_id": null,
            "victim_ip": "203.0.113.10", "dst_prefix": "203.0.113.10/32",
            "vector": "udp_flood", "action_type": "discard", "rate_bps": null,
            "origin_mode": origin_mode,
            "created_at": "2026-01-18T10:30:00Z", "expires_at": "2026-01-18T11:30:00Z",
            "scope_hash": "scope"
        })
    };
    let (enforced, dry_run) = (row(ENFORCED, "enforced"), row(DRY_RUN, "dry-run"));
    let list = serde_json::json!({
        "mitigations": [enforced, dry_run], "count": 2, "next_cursor": null, "has_more": false
    });
    let dry_list = serde_json::json!({
        "mitigations": [dry_run], "count": 1, "next_cursor": null, "has_more": false
    });
    let (enforced_detail, dry_run_detail) = (enforced.clone(), dry_run.clone());
    let app = status_fixture("enforced", serde_json::json!(1))
        .route("/v1/mitigations", get(move || async move { Json(list) }))
        .route(
            &format!("/v1/mitigations/{ENFORCED}"),
            get(move || async move { Json(enforced_detail) }),
        )
        .route(
            &format!("/v1/mitigations/{DRY_RUN}"),
            get(move || async move { Json(dry_run_detail) }),
        );
    let (api, server) = serve_fixture(app).await;

    let (code, stdout, stderr) = run_cli(&api, &["status"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains(&format!("Active Mitigations: 1 ({INTENT})\n")),
        "{stdout}"
    );

    let (code, stdout, stderr) = run_cli(&api, &["mitigations", "list"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    let enforced_line = stdout.lines().find(|l| l.starts_with(ENFORCED)).unwrap();
    let dry_run_line = stdout.lines().find(|l| l.starts_with(DRY_RUN)).unwrap();
    assert!(enforced_line.contains("  active*     "), "{stdout}");
    assert!(dry_run_line.contains("  active+     "), "{stdout}");
    assert_eq!(stdout.matches(INTENT).count(), 1, "{stdout}");
    assert_eq!(stdout.matches(DRY).count(), 1, "{stdout}");
    assert!(
        stdout.contains(&format!("\n* {INTENT}\n+ {DRY}\n")),
        "{stdout}"
    );
    assert!(stdout.lines().all(|l| l.chars().count() <= 150), "{stdout}");

    let (code, stdout, stderr) = run_cli(&api, &["mitigations", "get", ENFORCED]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains(&format!("Status:         active ({INTENT})\n")),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "Export:         unavailable (this controller did not report export evidence)\n"
        ),
        "{stdout}"
    );

    let (code, stdout, stderr) = run_cli(&api, &["mitigations", "get", DRY_RUN]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains(&format!("Status:         active ({DRY})\n")),
        "{stdout}"
    );
    assert!(!stdout.contains("Export:"), "{stdout}");

    for args in [
        &["status"][..],
        &["mitigations", "list"],
        &["mitigations", "get", ENFORCED],
    ] {
        let (code, stdout, stderr) = run_cli(&api, args).await;
        assert_eq!(code, Some(0), "{args:?}: {stderr}");
        assert!(!stdout.to_lowercase().contains("sent to"), "{stdout}");
    }

    let (code, stdout, stderr) =
        run_cli(&api, &["--format", "json", "mitigations", "get", ENFORCED]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, format!("{ENFORCED_GET_JSON}\n"));

    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "mitigations", "list"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        !stdout.contains(INTENT) && !stdout.contains(DRY),
        "{stdout}"
    );
    assert!(!stdout.contains("origin_mode"), "{stdout}");
    server.abort();
    let _ = server.await;

    // A dry-run-only list prints only the dry-run footer.
    let app = status_fixture("enforced", serde_json::json!(1)).route(
        "/v1/mitigations",
        get(move || async move { Json(dry_list) }),
    );
    let (api, server) = serve_fixture(app).await;
    let (code, stdout, stderr) = run_cli(&api, &["mitigations", "list"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stdout.contains(INTENT), "{stdout}");
    assert!(stdout.contains(&format!("\n+ {DRY}\n")), "{stdout}");
    server.abort();
    let _ = server.await;

    // Dry-run mode and an unavailable count print no note.
    for (mode, active, expected) in [
        ("dry-run", serde_json::json!(1), "Active Mitigations: 1\n"),
        (
            "enforced",
            serde_json::Value::Null,
            "Active Mitigations: unavailable\n",
        ),
    ] {
        let (api, server) = serve_fixture(status_fixture(mode, active)).await;
        let (code, stdout, stderr) = run_cli(&api, &["status"]).await;
        assert_eq!(code, Some(0), "{stderr}");
        assert!(stdout.contains(expected), "{mode}: {stdout}");
        assert!(!stdout.contains(INTENT), "{mode}: {stdout}");
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn cli_mitigations_get_words_export_evidence_and_keeps_unknown_json() {
    const OBSERVED: &str = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";
    const UNKNOWN: &str = "01936b8e-7c4d-7000-8000-000000000099";
    let observed_evidence = serde_json::json!({
        "status": "observed", "historical": false,
        "observed_at": "2026-10-20T12:00:00Z",
        "peers": [
            {"peer_address": "192.0.2.10", "disposition": "committed", "reason": "",
             "explain_code": "", "detail": "", "advertised_path_id": 0},
            {"peer_address": "192.0.2.11", "disposition": "withheld",
             "reason": "export_policy\u{1b}[31m", "explain_code": "policy_denied",
             "detail": "export policy denied this route", "advertised_path_id": 0},
            {"peer_address": "2001:db8::12", "disposition": "pending",
             "reason": "not_yet_committed", "explain_code": "",
             "detail": "", "advertised_path_id": 0}
        ],
        "not_established_peers": [{"peer_address": "192.0.2.13", "state": "active"}],
        "counts": {"committed": 1, "withheld": 1, "pending": 1},
        "warning": null, "error": null,
        "future_field": {"kept": ["as", "sent"]}
    });
    let unknown_evidence = serde_json::json!({
        "status": "future_status", "historical": false, "observed_at": null,
        "peers": [], "not_established_peers": null,
        "counts": {"committed": 0, "withheld": 0, "pending": 0},
        "warning": null, "error": null, "future_field": true
    });
    let row = |id: &str, evidence: &serde_json::Value| {
        serde_json::json!({
            "mitigation_id": id, "status": "active", "customer_id": null,
            "victim_ip": "203.0.113.10", "dst_prefix": "203.0.113.10/32",
            "vector": "udp_flood", "action_type": "discard", "rate_bps": null,
            "origin_mode": "enforced",
            "created_at": "2026-01-18T10:30:00Z", "expires_at": "2026-01-18T11:30:00Z",
            "scope_hash": "scope", "export_evidence": evidence
        })
    };
    let observed_row = row(OBSERVED, &observed_evidence);
    let unknown_row = row(UNKNOWN, &unknown_evidence);
    let app = status_fixture("enforced", serde_json::json!(2))
        .route(
            &format!("/v1/mitigations/{OBSERVED}"),
            get(move || async move { Json(observed_row) }),
        )
        .route(
            &format!("/v1/mitigations/{UNKNOWN}"),
            get(move || async move { Json(unknown_row) }),
        );
    let (api, server) = serve_fixture(app).await;

    let (code, stdout, stderr) = run_cli(&api, &["mitigations", "get", OBSERVED]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains(
            "Export:         the rule is in the outgoing table (Adj-RIB-Out) of 1 of 3 Established peers, read at 2026-10-20T12:00:00Z\n"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "  Peer 192.0.2.11: withheld, reason export_policy\\u{1b}[31m, explain code policy_denied: export policy denied this route\n"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("  Peer 2001:db8::12: pending, reason not_yet_committed\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("  Peer 192.0.2.13: not Established (active); sent nothing\n"),
        "{stdout}"
    );
    assert!(!stdout.contains('\u{1b}'), "{stdout}");
    assert!(!stdout.to_lowercase().contains("install"), "{stdout}");
    assert!(!stdout.to_lowercase().contains("enforc"), "{stdout}");

    let (code, stdout, stderr) =
        run_cli(&api, &["--format", "json", "mitigations", "get", OBSERVED]).await;
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["export_evidence"], observed_evidence);

    let (code, stdout, stderr) = run_cli(&api, &["mitigations", "get", UNKNOWN]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("Export:         unrecognized export evidence status \"future_status\"\n"),
        "{stdout}"
    );
    assert!(!stdout.to_lowercase().contains("not exported"), "{stdout}");

    let (code, stdout, stderr) =
        run_cli(&api, &["--format", "json", "mitigations", "get", UNKNOWN]).await;
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["export_evidence"], unknown_evidence);

    server.abort();
    let _ = server.await;
}
