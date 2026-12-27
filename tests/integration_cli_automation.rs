#![forbid(unsafe_code)]

use axum::{
    Json, Router,
    extract::Query,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ID1: &str = "11111111-1111-4111-8111-111111111111";
const ID2: &str = "22222222-2222-4222-8222-222222222222";
const ID3: &str = "33333333-3333-4333-8333-333333333333";
const OP1: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const SENTINEL_TOKEN: &str = "prefixd_sentinel_secret_token_999999";
const SENTINEL_COOKIE_VALUE: &str = "sentinel_session_cookie_secret_888888";
const SENTINEL_COOKIE: &str = "prefixd_session=sentinel_session_cookie_secret_888888";

async fn serve(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (api, server)
}

async fn run_with_auth(
    api: &str,
    auth_args: &[&str],
    format: &str,
    args: &[&str],
) -> (Option<i32>, String, String) {
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args(["--api", api, "--format", format])
            .args(auth_args)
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
    .unwrap()
    .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

async fn run_with_token(
    api: &str,
    token: &str,
    format: &str,
    args: &[&str],
) -> (Option<i32>, String, String) {
    run_with_auth(api, &["--token", token], format, args).await
}

async fn run_with_cookie(
    api: &str,
    cookie: &str,
    format: &str,
    args: &[&str],
) -> (Option<i32>, String, String) {
    run_with_auth(api, &["--session-cookie", cookie], format, args).await
}

async fn run(api: &str, format: &str, args: &[&str]) -> (Option<i32>, String, String) {
    run_with_token(api, "cli-test-token", format, args).await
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

/// Answers one request with a truncated 200 JSON body, then closes the socket.
async fn truncated_ok_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"state\":\"pau")
            .await;
        let _ = socket.shutdown().await;
    });
    (api, server)
}

fn review_json(revision: i64, paused_events_total: u64, unprotected_total: u64) -> Value {
    json!({
        "state": "paused",
        "revision": revision,
        "paused_at": "2026-12-26T12:00:00Z",
        "paused_by": "token:noc-admin",
        "reason": "detector loop",
        "paused_events_total": paused_events_total,
        "paused_events": [
            {
                "event_id": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                "source": "fastnetmon",
                "victim_ip": "203.0.113.10",
                "vector": "udp_flood",
                "received_at": "2026-12-26T12:01:00Z"
            }
        ],
        "active_mitigations": 1,
        "expiring_soon": [
            {
                "mitigation_id": ID1,
                "victim_ip": "203.0.113.10",
                "expires_at": "2026-12-26T12:10:00Z"
            }
        ],
        "deferred_unbans": [],
        "unprotected_attacks_total": unprotected_total,
        "unprotected_attacks": [],
        "notice": "Resume does not create rules for the events listed here."
    })
}

#[tokio::test]
async fn cli_automation_status_covers_active_paused_unknown_role_and_unreachable() {
    let mode = Arc::new(AtomicUsize::new(0));
    let mode_clone = Arc::clone(&mode);
    let app = Router::new().route(
        "/v1/automation",
        get(move || {
            let mode = Arc::clone(&mode_clone);
            async move {
                match mode.load(Ordering::SeqCst) {
                    0 => (
                        StatusCode::OK,
                        Json(json!({ "state": "active", "revision": 0 })),
                    )
                        .into_response(),
                    1 => (
                        StatusCode::OK,
                        Json(json!({
                            "state": "paused",
                            "revision": 4,
                            "paused_at": "2026-12-26T12:00:00Z",
                            "paused_by": "token:noc-admin",
                            "reason": "detector noise"
                        })),
                    )
                        .into_response(),
                    2 => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({
                            "state": "unknown",
                            "code": "automation_state_unavailable"
                        })),
                    )
                        .into_response(),
                    _ => StatusCode::FORBIDDEN.into_response(),
                }
            }
        }),
    );
    let (api, server) = serve(app).await;

    let (code, stdout, stderr) = run(&api, "table", &["automation", "status"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("Automation: active (revision 0)"),
        "{stdout}"
    );

    mode.store(1, Ordering::SeqCst);
    for format in ["table", "json"] {
        let (code, stdout, stderr) = run(&api, format, &["automation", "status"]).await;
        assert_eq!(code, Some(0), "{format}: {stderr}");
        if format == "json" {
            let v: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(v["state"], "paused");
            assert_eq!(v["revision"], 4);
        } else {
            assert!(
                stdout.contains("Automation: paused (revision 4)"),
                "{stdout}"
            );
            assert!(stdout.contains("Reason:     detector noise"), "{stdout}");
        }
    }

    mode.store(2, Ordering::SeqCst);
    let (code, _, stderr) = run(&api, "table", &["automation", "status"]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("automation_state_unavailable"), "{stderr}");

    mode.store(3, Ordering::SeqCst);
    let (code, _, stderr) = run(&api, "table", &["automation", "status"]).await;
    assert_eq!(code, Some(4), "{stderr}");
    assert!(stderr.contains("Viewer"), "{stderr}");

    server.abort();
    let _ = server.await;

    let (code, _, stderr) = run("http://127.0.0.1:1", "table", &["automation", "status"]).await;
    assert_eq!(code, Some(3), "{stderr}");
}

#[tokio::test]
async fn cli_automation_pause_handles_done_already_paused_partial_refused_and_lost() {
    let app = Router::new().route(
        "/v1/automation/pause",
        post(|Json(body): Json<Value>| async move {
            match body["reason"].as_str().unwrap_or_default() {
                "done" => (
                    StatusCode::OK,
                    Json(json!({
                        "state": "paused",
                        "revision": 1,
                        "paused_at": "2026-12-26T12:00:00Z",
                        "paused_by": "token:admin",
                        "reason": "done",
                        "changed": true,
                        "durable": true,
                        "local_drain": "finished"
                    })),
                )
                    .into_response(),
                "already" => (
                    StatusCode::OK,
                    Json(json!({
                        "state": "paused",
                        "revision": 1,
                        "paused_at": "2026-12-26T11:55:00Z",
                        "paused_by": "token:other-admin",
                        "reason": "earlier reason",
                        "changed": false,
                        "durable": true,
                        "local_drain": "finished"
                    })),
                )
                    .into_response(),
                "partial-drain" => (
                    StatusCode::OK,
                    Json(json!({
                        "state": "paused",
                        "revision": 2,
                        "paused_at": "2026-12-26T12:00:00Z",
                        "paused_by": "token:admin",
                        "reason": "partial-drain",
                        "changed": true,
                        "durable": true,
                        "local_drain": "unknown"
                    })),
                )
                    .into_response(),
                "wrong-role" => StatusCode::FORBIDDEN.into_response(),
                "bad-req" => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid reason" })),
                )
                    .into_response(),
                _ => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "error": "the automation change was not confirmed"
                    })),
                )
                    .into_response(),
            }
        }),
    );
    let (api, server) = serve(app).await;

    // Done
    for format in ["table", "json"] {
        let (code, stdout, stderr) =
            run(&api, format, &["automation", "pause", "--reason", "done"]).await;
        assert_eq!(code, Some(0), "{format}: {stderr}");
        assert!(stderr.is_empty(), "{format}: {stderr}");
        if format == "json" {
            let v: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(v["changed"], true);
            assert_eq!(v["local_drain"], "finished");
        } else {
            assert!(
                stdout.contains("Automation paused (revision 1)."),
                "{stdout}"
            );
        }
    }

    // Already paused
    for format in ["table", "json"] {
        let (code, stdout, stderr) = run(
            &api,
            format,
            &["automation", "pause", "--reason", "already"],
        )
        .await;
        assert_eq!(code, Some(0), "{format}: {stderr}");
        if format == "json" {
            let v: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(v["changed"], false);
            assert_eq!(v["reason"], "earlier reason");
        } else {
            assert!(stdout.contains("already paused"), "{stdout}");
            assert!(stdout.contains("earlier reason"), "{stdout}");
        }
    }

    // Partly done: paused durably, local_drain unknown -> exit 9
    let (code, stdout, stderr) = run(
        &api,
        "table",
        &["automation", "pause", "--reason", "partial-drain"],
    )
    .await;
    assert_eq!(code, Some(9), "{stderr}");
    assert!(stdout.contains("Local drain: unknown"), "{stdout}");
    assert!(stderr.contains("warning:"), "{stderr}");

    // Wrong role -> exit 4 with Admin message
    let (code, _, stderr) = run(
        &api,
        "table",
        &["automation", "pause", "--reason", "wrong-role"],
    )
    .await;
    assert_eq!(code, Some(4), "{stderr}");
    assert!(stderr.contains("Admin"), "{stderr}");

    // Bad request -> exit 6
    let (code, _, stderr) = run(
        &api,
        "table",
        &["automation", "pause", "--reason", "bad-req"],
    )
    .await;
    assert_eq!(code, Some(6), "{stderr}");

    // 503 unconfirmed (answer lost) -> exit 1
    let (code, _, stderr) = run(
        &api,
        "table",
        &["automation", "pause", "--reason", "lost-503"],
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("automation status"), "{stderr}");

    server.abort();
    let _ = server.await;

    // Truncated 200 response body -> exit 3 (never 0)
    let (trunc_api, trunc_server) = truncated_ok_server().await;
    let (code, _, stderr) = run(
        &trunc_api,
        "table",
        &["automation", "pause", "--reason", "done"],
    )
    .await;
    assert_eq!(code, Some(3), "{stderr}");
    assert!(stderr.contains("outcome unknown"), "{stderr}");
    trunc_server.abort();
    let _ = trunc_server.await;
}

#[tokio::test]
async fn cli_automation_expected_revision_is_sent_only_when_given_and_conflict_names_who_changed_it()
 {
    let pause_bodies = Arc::new(Mutex::new(Vec::new()));
    let resume_bodies = Arc::new(Mutex::new(Vec::new()));
    let pause_capture = Arc::clone(&pause_bodies);
    let resume_capture = Arc::clone(&resume_bodies);
    let app = Router::new()
        .route(
            "/v1/automation/pause",
            post(move |Json(body): Json<Value>| {
                let pause_capture = Arc::clone(&pause_capture);
                async move {
                    pause_capture.lock().unwrap().push(body.clone());
                    if body["expected_revision"].as_i64() == Some(2) {
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({
                                "code": "conflict_automation_revision",
                                "error": "conflict: automation revision is 5, not the expected 2; read GET /v1/automation and repeat"
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "state": "paused",
                            "revision": 1,
                            "paused_at": "2026-12-26T12:00:00Z",
                            "paused_by": "token:admin",
                            "reason": "done",
                            "changed": true,
                            "durable": true,
                            "local_drain": "finished"
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/automation/resume",
            post(move |Json(body): Json<Value>| {
                let resume_capture = Arc::clone(&resume_capture);
                async move {
                    resume_capture.lock().unwrap().push(body);
                    (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "code": "conflict_automation_revision",
                            "error": "conflict: automation revision is 5, not the expected 3; read GET /v1/automation and repeat"
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/automation/review",
            get(|| async { (StatusCode::OK, Json(review_json(3, 2, 0))) }),
        )
        .route(
            "/v1/automation",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "state": "paused",
                        "revision": 5,
                        "paused_at": "2026-12-26T12:05:00Z",
                        "paused_by": "token:bob",
                        "reason": "wrong counters"
                    })),
                )
            }),
        );
    let (api, server) = serve(app).await;

    let (code, _, stderr) = run(&api, "table", &["automation", "pause", "--reason", "done"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    let (code, _, stderr) = run(
        &api,
        "table",
        &[
            "automation",
            "pause",
            "--reason",
            "wrong counters",
            "--expected-revision",
            "2",
        ],
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("409 Conflict"), "{stderr}");
    assert!(
        stderr.contains("automation revision is 5, not the expected 2"),
        "{stderr}"
    );
    assert!(
        stderr.contains("Automation is paused already by token:bob: wrong counters (revision 5)."),
        "{stderr}"
    );
    assert!(stderr.contains("prefixdctl automation status"), "{stderr}");
    assert!(!stderr.contains("outcome unknown"), "{stderr}");

    let (code, _, stderr) = run(
        &api,
        "table",
        &[
            "automation",
            "resume",
            "--yes",
            "--reason",
            "detector fixed",
            "--expected-revision",
            "3",
        ],
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains(
            "Automation was paused again meanwhile by token:bob: wrong counters (revision 5)."
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("outcome unknown"), "{stderr}");

    assert_eq!(
        *pause_bodies.lock().unwrap(),
        [
            json!({"reason": "done"}),
            json!({"reason": "wrong counters", "expected_revision": 2}),
        ]
    );
    assert_eq!(
        *resume_bodies.lock().unwrap(),
        [json!({"reason": "detector fixed", "expected_revision": 3})]
    );

    let (code, _, stderr) = run(
        &api,
        "table",
        &[
            "automation",
            "pause",
            "--reason",
            "bad",
            "--expected-revision",
            "x",
        ],
    )
    .await;
    assert_eq!(code, Some(2), "{stderr}");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_automation_resume_reviews_allows_growing_counts_and_checks_same_pause() {
    let review_calls = Arc::new(AtomicUsize::new(0));
    let post_calls = Arc::new(AtomicUsize::new(0));
    let change_on_second = Arc::new(AtomicUsize::new(0));

    let r_calls = Arc::clone(&review_calls);
    let p_calls = Arc::clone(&post_calls);
    let change_mode = Arc::clone(&change_on_second);
    let app = Router::new()
        .route(
            "/v1/automation/review",
            get(move || {
                let r_calls = Arc::clone(&r_calls);
                let change_mode = Arc::clone(&change_mode);
                async move {
                    let n = r_calls.fetch_add(1, Ordering::SeqCst);
                    let mode = change_mode.load(Ordering::SeqCst);
                    let body = match (mode, n) {
                        // Same pause (rev 3), held events grow 2 -> 5 between reads
                        (1, k) if k % 2 == 1 => review_json(3, 5, 1),
                        // Replaced by another pause (rev 3 -> rev 4)
                        (2, k) if k % 2 == 1 => review_json(4, 2, 0),
                        // Someone else resumed meanwhile (paused -> active)
                        (3, k) if k % 2 == 1 => json!({
                            "state": "active",
                            "revision": 4,
                            "paused_events_total": 0,
                            "paused_events": [],
                            "active_mitigations": 1,
                            "expiring_soon": [],
                            "deferred_unbans": [],
                            "unprotected_attacks_total": 0,
                            "unprotected_attacks": [],
                            "notice": "Resume does not create rules for the events listed here."
                        }),
                        _ => review_json(3, 2, 0),
                    };
                    (StatusCode::OK, Json(body))
                }
            }),
        )
        .route(
            "/v1/automation/resume",
            post(move |Json(body): Json<Value>| {
                let p_calls = Arc::clone(&p_calls);
                async move {
                    p_calls.fetch_add(1, Ordering::SeqCst);
                    if body["reason"].as_str() == Some("wrong-role") {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "state": "active",
                            "revision": 4,
                            "changed": true,
                            "durable": true
                        })),
                    )
                        .into_response()
                }
            }),
        );
    let (api, server) = serve(app).await;

    // Without --yes on non-TTY: shows review, exits 2, never calls POST
    let (code, stdout, stderr) = run(&api, "table", &["automation", "resume"]).await;
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stdout.contains("Held events:         2"), "{stdout}");
    assert!(stdout.contains("Resume does not create rules"), "{stdout}");
    assert_eq!(post_calls.load(Ordering::SeqCst), 0);
    assert_eq!(review_calls.load(Ordering::SeqCst), 1);

    // Without --yes with -f json: prints review JSON on stdout, exits 2, never calls POST
    review_calls.store(0, Ordering::SeqCst);
    let (code, stdout, stderr) = run(&api, "json", &["automation", "resume"]).await;
    assert_eq!(code, Some(2), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["review"]["paused_events_total"], 2);
    assert_eq!(v["review"]["revision"], 3);
    assert!(stderr.contains("--yes"), "{stderr}");
    assert_eq!(post_calls.load(Ordering::SeqCst), 0);
    assert_eq!(review_calls.load(Ordering::SeqCst), 1);

    // Held events grow on the SAME pause (rev 3): prints updated numbers in one line and resumes
    change_on_second.store(1, Ordering::SeqCst);
    for format in ["table", "json"] {
        review_calls.store(0, Ordering::SeqCst);
        let before_posts = post_calls.load(Ordering::SeqCst);
        let (code, stdout, stderr) = run(&api, format, &["automation", "resume", "--yes"]).await;
        assert_eq!(code, Some(0), "{format}: {stderr}");
        assert_eq!(post_calls.load(Ordering::SeqCst), before_posts + 1);
        if format == "json" {
            let v: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(v["review"]["paused_events_total"], 5);
            assert_eq!(v["result"]["state"], "active");
            assert!(
                stderr.contains("Updated since review: 5 held events, 1 unprotected attacks"),
                "{stderr}"
            );
        } else {
            assert!(
                stdout.contains("Updated since review: 5 held events, 1 unprotected attacks"),
                "{stdout}"
            );
            assert!(
                stdout.contains("Automation resumed (revision 4)."),
                "{stdout}"
            );
            assert!(stderr.is_empty(), "{stderr}");
        }
    }

    // Pause replaced by another pause (rev 3 -> rev 4): refused, exit 1, zero POSTs
    change_on_second.store(2, Ordering::SeqCst);
    for format in ["table", "json"] {
        review_calls.store(0, Ordering::SeqCst);
        let before_posts = post_calls.load(Ordering::SeqCst);
        let (code, stdout, stderr) = run(&api, format, &["automation", "resume", "--yes"]).await;
        assert_eq!(code, Some(1), "{format}: {stderr}");
        assert!(stderr.contains("revision 3 -> 4"), "{format}: {stderr}");
        assert_eq!(post_calls.load(Ordering::SeqCst), before_posts);
        if format == "json" {
            let v: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(v["review"]["revision"], 3);
            assert_eq!(v["updated_review"]["revision"], 4);
        }
    }

    // Someone else resumed meanwhile (paused -> active): "already active", exit 0, zero POSTs
    change_on_second.store(3, Ordering::SeqCst);
    for format in ["table", "json"] {
        review_calls.store(0, Ordering::SeqCst);
        let before_posts = post_calls.load(Ordering::SeqCst);
        let (code, stdout, stderr) = run(&api, format, &["automation", "resume", "--yes"]).await;
        assert_eq!(code, Some(0), "{format}: {stderr}");
        assert!(stderr.is_empty(), "{format}: {stderr}");
        assert_eq!(post_calls.load(Ordering::SeqCst), before_posts);
        if format == "json" {
            let v: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(v["changed"], false);
            assert_eq!(v["updated_review"]["state"], "active");
        } else {
            assert!(
                stdout.contains("Automation is already active (revision 4)."),
                "{stdout}"
            );
        }
    }

    // Unchanged review with --yes: calls review twice then POST, exits 0, no "Updated since review"
    review_calls.store(0, Ordering::SeqCst);
    change_on_second.store(0, Ordering::SeqCst);
    for format in ["table", "json"] {
        let before_posts = post_calls.load(Ordering::SeqCst);
        let (code, stdout, stderr) = run(
            &api,
            format,
            &[
                "automation",
                "resume",
                "--yes",
                "--reason",
                "detector fixed",
            ],
        )
        .await;
        assert_eq!(code, Some(0), "{format}: {stderr}");
        assert_eq!(post_calls.load(Ordering::SeqCst), before_posts + 1);
        assert!(!stdout.contains("Updated since review"), "{stdout}");
        assert!(!stderr.contains("Updated since review"), "{stderr}");
        if format == "json" {
            let v: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(v["review"]["paused_events_total"], 2);
            assert_eq!(v["result"]["state"], "active");
        } else {
            assert!(stdout.contains("Held events:         2"), "{stdout}");
            assert!(
                stdout.contains("Automation resumed (revision 4)."),
                "{stdout}"
            );
        }
    }

    // Wrong role on resume POST -> exit 4 mentioning Admin
    let (code, _, stderr) = run(
        &api,
        "table",
        &["automation", "resume", "--yes", "--reason", "wrong-role"],
    )
    .await;
    assert_eq!(code, Some(4), "{stderr}");
    assert!(stderr.contains("Admin"), "{stderr}");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_single_id_keeps_single_route_behavior() {
    let single_hits = Arc::new(AtomicUsize::new(0));
    let bulk_hits = Arc::new(AtomicUsize::new(0));
    let s = Arc::clone(&single_hits);
    let b = Arc::clone(&bulk_hits);
    let app = Router::new()
        .route(
            &format!("/v1/mitigations/{ID1}/withdraw"),
            post(move || {
                let s = Arc::clone(&s);
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::OK,
                        Json(json!({ "mitigation_id": ID1, "status": "withdrawn" })),
                    )
                }
            }),
        )
        .route(
            "/v1/mitigations/withdraw",
            post(move || {
                let b = Arc::clone(&b);
                async move {
                    b.fetch_add(1, Ordering::SeqCst);
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            }),
        );
    let (api, server) = serve(app).await;

    let (code, stdout, stderr) = run(
        &api,
        "table",
        &["mitigations", "withdraw", ID1, "--reason", "single test"],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, format!("Withdrawn mitigation {ID1}\n"));
    assert!(stderr.is_empty(), "{stderr}");
    assert_eq!(single_hits.load(Ordering::SeqCst), 1);
    assert_eq!(bulk_hits.load(Ordering::SeqCst), 0);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_bulk_covers_all_outcomes_and_one_failure_among_several() {
    let app = Router::new().route(
        "/v1/mitigations/withdraw",
        post(|Json(body): Json<Value>| async move {
            let reason = body["reason"].as_str().unwrap_or_default();
            match reason {
                "all-done" => (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": 2, "pending": 0, "failed": 0, "unknown": 0,
                        "results": [
                            { "mitigation_id": ID1, "status": "withdrawn" },
                            { "mitigation_id": ID2, "status": "withdrawn" }
                        ]
                    })),
                )
                    .into_response(),
                "one-failed" => (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": 2, "pending": 0, "failed": 1, "unknown": 0,
                        "results": [
                            { "mitigation_id": ID1, "status": "withdrawn" },
                            {
                                "mitigation_id": ID2,
                                "status": "not_saved",
                                "code": "mitigation_not_active",
                                "error": "Mitigation is already expired."
                            },
                            { "mitigation_id": ID3, "status": "withdrawn" }
                        ]
                    })),
                )
                    .into_response(),
                "one-pending" => (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": 1, "pending": 1, "failed": 0, "unknown": 0,
                        "results": [
                            { "mitigation_id": ID1, "status": "withdrawn" },
                            {
                                "mitigation_id": ID2,
                                "status": "pending",
                                "mitigation_status": "active",
                                "operation_id": OP1
                            }
                        ]
                    })),
                )
                    .into_response(),
                "one-unknown" => (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": 1, "pending": 0, "failed": 0, "unknown": 1,
                        "results": [
                            { "mitigation_id": ID1, "status": "withdrawn" },
                            {
                                "mitigation_id": ID2,
                                "status": "unknown",
                                "code": "withdrawal_unknown",
                                "error": "Commit reply lost."
                            }
                        ]
                    })),
                )
                    .into_response(),
                "omitted-item" => (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": 1, "pending": 0, "failed": 0, "unknown": 0,
                        "results": [
                            { "mitigation_id": ID1, "status": "withdrawn" }
                        ]
                    })),
                )
                    .into_response(),
                "all-refused" => (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": 0, "pending": 0, "failed": 2, "unknown": 0,
                        "results": [
                            { "mitigation_id": ID1, "status": "not_saved", "code": "mitigation_not_active", "error": "Already ended." },
                            { "mitigation_id": ID2, "status": "not_saved", "code": "not_found", "error": "Not found." }
                        ]
                    })),
                )
                    .into_response(),
                "wrong-role" => StatusCode::FORBIDDEN.into_response(),
                _ => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "withdrawal": "unknown",
                        "code": "withdrawal_unknown",
                        "error": "Database commit outcome unknown."
                    })),
                )
                    .into_response(),
            }
        }),
    );
    let (api, server) = serve(app).await;

    // All done -> 0
    for format in ["table", "json"] {
        let (code, stdout, stderr) = run(
            &api,
            format,
            &["mitigations", "withdraw", ID1, ID2, "--reason", "all-done"],
        )
        .await;
        assert_eq!(code, Some(0), "{format}: {stderr}");
        if format == "json" {
            let v: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(v["withdrawn"], 2);
            assert_eq!(v["failed"], 0);
        } else {
            assert!(
                stdout.contains(&format!("Withdrawn mitigation {ID1}")),
                "{stdout}"
            );
            assert!(
                stdout.contains(&format!("Withdrawn mitigation {ID2}")),
                "{stdout}"
            );
        }
    }

    // One failure among several -> 9 (PartialSuccess), names failed rule with reason
    for format in ["table", "json"] {
        let (code, stdout, stderr) = run(
            &api,
            format,
            &[
                "mitigations",
                "withdraw",
                ID1,
                ID2,
                ID3,
                "--reason",
                "one-failed",
            ],
        )
        .await;
        assert_eq!(code, Some(9), "{format}: {stderr}");
        assert!(stderr.contains("warning:"), "{format}: {stderr}");
        if format == "json" {
            let v: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(v["withdrawn"], 2);
            assert_eq!(v["failed"], 1);
            assert_eq!(v["results"][1]["mitigation_id"], ID2);
            assert_eq!(v["results"][1]["error"], "Mitigation is already expired.");
        } else {
            assert!(
                stdout.contains(&format!(
                    "Failed {ID2} [mitigation_not_active]: Mitigation is already expired."
                )),
                "{stdout}"
            );
        }
    }

    // One withdrawn + one pending -> 9
    let (code, stdout, _) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            ID1,
            ID2,
            "--reason",
            "one-pending",
        ],
    )
    .await;
    assert_eq!(code, Some(9), "{stdout}");
    assert!(stdout.contains(OP1), "{stdout}");

    // One unknown (lost commit reply) -> 1 (NEVER 0 or 9!)
    let (code, stdout, stderr) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            ID1,
            ID2,
            "--reason",
            "one-unknown",
        ],
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stdout.contains(&format!("Unknown outcome for {ID2}: Commit reply lost.")),
        "{stdout}"
    );

    // Omitted ID in 200 response -> 1 (answer lost, never 0!)
    let (code, stdout, _) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            ID1,
            ID2,
            "--reason",
            "omitted-item",
        ],
    )
    .await;
    assert_eq!(code, Some(1), "{stdout}");
    assert!(
        stdout.contains(&format!("Unknown outcome for {ID2}")),
        "{stdout}"
    );

    // All refused -> 6
    let (code, _, stderr) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            ID1,
            ID2,
            "--reason",
            "all-refused",
        ],
    )
    .await;
    assert_eq!(code, Some(6), "{stderr}");

    // Wrong role -> 4 mentioning Operator or Admin
    let (code, _, stderr) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            ID1,
            ID2,
            "--reason",
            "wrong-role",
        ],
    )
    .await;
    assert_eq!(code, Some(4), "{stderr}");
    assert!(stderr.contains("Operator or Admin"), "{stderr}");

    // Whole-batch 503 unknown -> 1
    let (code, _, stderr) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            ID1,
            ID2,
            "--reason",
            "batch-unknown",
        ],
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("unknown"), "{stderr}");

    server.abort();
    let _ = server.await;

    // Not reachable -> 3
    let (code, _, _) = run(
        "http://127.0.0.1:1",
        "table",
        &["mitigations", "withdraw", ID1, ID2, "--reason", "all-done"],
    )
    .await;
    assert_eq!(code, Some(3));

    // Cut-off 200 body -> 3 (never 0)
    let (trunc_api, trunc_server) = truncated_ok_server().await;
    let (code, _, stderr) = run(
        &trunc_api,
        "table",
        &["mitigations", "withdraw", ID1, ID2, "--reason", "all-done"],
    )
    .await;
    assert_eq!(code, Some(3), "{stderr}");
    trunc_server.abort();
    let _ = trunc_server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_splits_101_ids_into_20_id_batches() {
    let chunk_sizes = Arc::new(tokio::sync::Mutex::new(Vec::<usize>::new()));
    let sizes = Arc::clone(&chunk_sizes);
    let app = Router::new().route(
        "/v1/mitigations/withdraw",
        post(move |Json(body): Json<Value>| {
            let sizes = Arc::clone(&sizes);
            async move {
                let ids: Vec<String> =
                    serde_json::from_value(body["mitigation_ids"].clone()).unwrap();
                sizes.lock().await.push(ids.len());
                let fail_last = body["reason"].as_str() == Some("fail-101st") && ids.len() == 1;
                let results: Vec<Value> = ids
                    .iter()
                    .map(|id| {
                        if fail_last {
                            json!({
                                "mitigation_id": id,
                                "status": "not_saved",
                                "code": "mitigation_not_active",
                                "error": "Already expired."
                            })
                        } else {
                            json!({ "mitigation_id": id, "status": "withdrawn" })
                        }
                    })
                    .collect();
                let withdrawn = if fail_last { 0 } else { ids.len() };
                let failed = if fail_last { 1 } else { 0 };
                (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": withdrawn,
                        "pending": 0,
                        "failed": failed,
                        "unknown": 0,
                        "results": results
                    })),
                )
            }
        }),
    );
    let (api, server) = serve(app).await;

    let owned_ids: Vec<String> = (1..=101)
        .map(|i| format!("00000000-0000-4000-8000-{i:012}"))
        .collect();
    let mut args = vec!["mitigations", "withdraw"];
    args.extend(owned_ids.iter().map(String::as_str));
    args.extend(["--reason", "wave"]);

    let (code, stdout, stderr) = run(&api, "json", &args).await;
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["withdrawn"], 101);
    assert_eq!(v["results"].as_array().unwrap().len(), 101);
    assert_eq!(*chunk_sizes.lock().await, vec![20, 20, 20, 20, 20, 1]);

    // Now fail the 101st item -> exit 9 (PartialSuccess) and name the 101st ID
    chunk_sizes.lock().await.clear();
    let mut fail_args = vec!["mitigations", "withdraw"];
    fail_args.extend(owned_ids.iter().map(String::as_str));
    fail_args.extend(["--reason", "fail-101st"]);
    let (code, stdout, stderr) = run(&api, "table", &fail_args).await;
    assert_eq!(code, Some(9), "{stderr}");
    assert_eq!(*chunk_sizes.lock().await, vec![20, 20, 20, 20, 20, 1]);
    assert!(
        stdout.contains(
            "Failed 00000000-0000-4000-8000-000000000101 [mitigation_not_active]: Already expired."
        ),
        "{stdout}"
    );

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_streams_table_results_per_batch() {
    use tokio::io::AsyncBufReadExt as _;

    let batch_number = Arc::new(AtomicUsize::new(0));
    let release_second = Arc::new(tokio::sync::Notify::new());
    let b_num = Arc::clone(&batch_number);
    let release = Arc::clone(&release_second);

    let app = Router::new().route(
        "/v1/mitigations/withdraw",
        post(move |Json(body): Json<Value>| {
            let b_num = Arc::clone(&b_num);
            let release = Arc::clone(&release);
            async move {
                let n = b_num.fetch_add(1, Ordering::SeqCst);
                if n == 1 {
                    release.notified().await;
                }
                let ids: Vec<String> =
                    serde_json::from_value(body["mitigation_ids"].clone()).unwrap();
                let results: Vec<Value> = ids
                    .iter()
                    .map(|id| json!({ "mitigation_id": id, "status": "withdrawn" }))
                    .collect();
                (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": ids.len(),
                        "pending": 0,
                        "failed": 0,
                        "unknown": 0,
                        "results": results
                    })),
                )
            }
        }),
    );
    let (api, server) = serve(app).await;

    let owned_ids: Vec<String> = (1..=21)
        .map(|i| format!("00000000-0000-4000-8000-{i:012}"))
        .collect();
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
    cmd.args([
        "--api",
        &api,
        "--token",
        "cli-test-token",
        "--format",
        "table",
        "mitigations",
        "withdraw",
    ])
    .args(&owned_ids)
    .args(["--reason", "stream"])
    .env_remove("PREFIXD_TOKEN")
    .env_remove("PREFIXD_TOKEN_FILE")
    .env_remove("PREFIXD_SESSION_COOKIE")
    .env_remove("PREFIXD_API_TOKEN")
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .kill_on_drop(true);

    let mut child = cmd.spawn().unwrap();
    let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();

    // All 20 lines of batch 1 must arrive BEFORE batch 2 is allowed to answer.
    for i in 1..=20 {
        let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("batch 1 output did not stream before batch 2 finished")
            .unwrap()
            .unwrap();
        assert_eq!(
            line,
            format!("Withdrawn mitigation 00000000-0000-4000-8000-{i:012}")
        );
    }

    release_second.notify_one();

    let last_item = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        last_item,
        "Withdrawn mitigation 00000000-0000-4000-8000-000000000021"
    );
    let summary = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        summary,
        "Summary: 21 withdrawn, 0 pending, 0 failed, 0 unknown"
    );
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(0));

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_deduplicates_ids_case_insensitively() {
    let seen_batches = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<String>>::new()));
    let batches = Arc::clone(&seen_batches);
    let app = Router::new().route(
        "/v1/mitigations/withdraw",
        post(move |Json(body): Json<Value>| {
            let batches = Arc::clone(&batches);
            async move {
                let ids: Vec<String> =
                    serde_json::from_value(body["mitigation_ids"].clone()).unwrap();
                batches.lock().await.push(ids.clone());
                let results: Vec<Value> = ids
                    .iter()
                    .map(|id| json!({ "mitigation_id": id, "status": "withdrawn" }))
                    .collect();
                (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": ids.len(),
                        "pending": 0,
                        "failed": 0,
                        "unknown": 0,
                        "results": results
                    })),
                )
            }
        }),
    );
    let (api, server) = serve(app).await;

    let id1_upper = ID1.to_ascii_uppercase();
    let id2_upper = ID2.to_ascii_uppercase();

    // Mixed duplicates and case variants -> sent once each in first-seen order
    let (code, stdout, stderr) = run(
        &api,
        "json",
        &[
            "mitigations",
            "withdraw",
            ID1,
            &id1_upper,
            ID2,
            &id2_upper,
            ID1,
            "--reason",
            "dedup",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["withdrawn"], 2);
    assert_eq!(v["results"].as_array().unwrap().len(), 2);
    assert_eq!(
        *seen_batches.lock().await,
        vec![vec![ID1.to_owned(), ID2.to_owned()]]
    );

    // Same ID twice in different letter case -> sent once
    seen_batches.lock().await.clear();
    let (code, stdout, stderr) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            ID1,
            &id1_upper,
            "--reason",
            "dedup-one",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("Summary: 1 withdrawn, 0 pending, 0 failed, 0 unknown"),
        "{stdout}"
    );
    assert_eq!(*seen_batches.lock().await, vec![vec![ID1.to_owned()]]);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_automation_help_keeps_reason_descriptions() {
    for sub in ["pause", "resume"] {
        let output = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                .args(["automation", sub, "--help"])
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains("audit log") && stdout.contains("1,024 UTF-8 bytes"),
            "{sub} --help missing --reason description:\n{stdout}"
        );
    }
}

#[tokio::test]
async fn cli_mitigations_withdraw_all_active_lists_requires_yes_and_warns_when_active() {
    let post_calls = Arc::new(AtomicUsize::new(0));
    let auto_mode = Arc::new(AtomicUsize::new(0));
    let p_calls = Arc::clone(&post_calls);
    let a_mode = Arc::clone(&auto_mode);
    let app = Router::new()
        .route(
            "/v1/config/settings",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "settings": { "pop": "iad1" },
                        "loaded_at": "2026-12-26T12:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/v1/mitigations",
            get(|Query(params): Query<HashMap<String, String>>| async move {
                assert_eq!(params.get("pop").map(String::as_str), Some("iad1"));
                assert_eq!(
                    params.get("status").map(String::as_str),
                    Some("active,escalated")
                );
                let page = match params.get("cursor").map(String::as_str) {
                    None => json!({
                        "mitigations": [{
                            "mitigation_id": ID1,
                            "pop": "iad1",
                            "status": "active",
                            "victim_ip": "203.0.113.10",
                            "dst_prefix": "203.0.113.10/32",
                            "vector": "udp_flood",
                            "action_type": "discard",
                            "expires_at": "2099-12-26T12:00:00Z",
                            "created_at": "2026-12-26T11:50:00Z",
                            "origin_mode": "enforced",
                            "dst_ports": [53],
                            "scope_hash": "hash-1"
                        }],
                        "count": 1,
                        "next_cursor": "page-2",
                        "has_more": true
                    }),
                    Some("page-2") => json!({
                        "mitigations": [{
                            "mitigation_id": ID2,
                            "pop": "iad1",
                            "status": "escalated",
                            "victim_ip": "203.0.113.11",
                            "dst_prefix": "203.0.113.11/32",
                            "vector": "syn_flood",
                            "action_type": "blackhole",
                            "expires_at": "2099-12-26T12:05:00Z",
                            "created_at": "2026-12-26T11:55:00Z",
                            "origin_mode": "enforced",
                            "dst_ports": [],
                            "scope_hash": "hash-2"
                        }],
                        "count": 1,
                        "next_cursor": null,
                        "has_more": false
                    }),
                    other => panic!("unexpected cursor {other:?}"),
                };
                (StatusCode::OK, Json(page))
            }),
        )
        .route(
            "/v1/mitigations/withdraw",
            post(move |Json(body): Json<Value>| {
                let p_calls = Arc::clone(&p_calls);
                async move {
                    p_calls.fetch_add(1, Ordering::SeqCst);
                    let ids: Vec<String> =
                        serde_json::from_value(body["mitigation_ids"].clone()).unwrap();
                    assert_eq!(ids, vec![ID1, ID2]);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "withdrawn": 2, "pending": 0, "failed": 0, "unknown": 0,
                            "results": [
                                { "mitigation_id": ID1, "status": "withdrawn" },
                                { "mitigation_id": ID2, "status": "withdrawn" }
                            ]
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/automation",
            get(move || {
                let a_mode = Arc::clone(&a_mode);
                async move {
                    match a_mode.load(Ordering::SeqCst) {
                        0 => (
                            StatusCode::OK,
                            Json(json!({ "state": "active", "revision": 0 })),
                        )
                            .into_response(),
                        1 => (
                            StatusCode::OK,
                            Json(json!({ "state": "paused", "revision": 2 })),
                        )
                            .into_response(),
                        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
            }),
        );
    let (api, server) = serve(app).await;

    // Without --yes on non-TTY -> lists targets and scope line, exits 2, sends zero POSTs
    let (code, stdout, stderr) = run(
        &api,
        "table",
        &["mitigations", "withdraw", "--all-active", "--reason", "all"],
    )
    .await;
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stdout.contains(ID1) && stdout.contains(ID2), "{stdout}");
    assert!(
        stdout
            .contains("Covers active FlowSpec rules and blackholes at iad1 when the list was read"),
        "{stdout}"
    );
    assert!(
        stdout.contains("prefixdctl diversions withdraw")
            && stdout.contains("not rules added later"),
        "{stdout}"
    );
    assert!(stderr.contains("--yes"), "{stderr}");
    assert_eq!(post_calls.load(Ordering::SeqCst), 0);

    // Without --yes with -f json -> prints {"targets": [...]}, exits 2, sends zero POSTs
    let (code, stdout, stderr) = run(
        &api,
        "json",
        &["mitigations", "withdraw", "--all-active", "--reason", "all"],
    )
    .await;
    assert_eq!(code, Some(2), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    let targets = v["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0]["mitigation_id"], ID1);
    assert_eq!(targets[1]["mitigation_id"], ID2);
    assert!(stderr.contains("--yes"), "{stderr}");
    assert_eq!(post_calls.load(Ordering::SeqCst), 0);

    // With --yes and automation active -> withdraws both, exits 0, prints one-line reminder on stderr
    auto_mode.store(0, Ordering::SeqCst);
    let (code, stdout, stderr) = run(
        &api,
        "json",
        &[
            "mitigations",
            "withdraw",
            "--all-active",
            "--yes",
            "--reason",
            "all",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["withdrawn"], 2);
    assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.contains("still active"), "{stderr}");
    assert!(stderr.contains("add rules again"), "{stderr}");

    // With automation paused -> withdraws both, exits 0, no reminder on stderr
    auto_mode.store(1, Ordering::SeqCst);
    let (code, _, stderr) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            "--all-active",
            "--yes",
            "--reason",
            "all",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert_eq!(post_calls.load(Ordering::SeqCst), 2);

    // When /v1/automation cannot be read (500) -> says nothing, never blocks or changes exit code
    auto_mode.store(2, Ordering::SeqCst);
    let (code, _, stderr) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            "--all-active",
            "--yes",
            "--reason",
            "all",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert_eq!(post_calls.load(Ordering::SeqCst), 3);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_all_active_list_errors_say_nothing_withdrawn() {
    let fail_mode = Arc::new(AtomicUsize::new(0));
    let post_calls = Arc::new(AtomicUsize::new(0));
    let f_mode = Arc::clone(&fail_mode);
    let p_calls = Arc::clone(&post_calls);
    let app = Router::new()
        .route(
            "/v1/config/settings",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "settings": { "pop": "iad1" },
                        "loaded_at": "2026-12-26T12:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/v1/mitigations",
            get(move |Query(params): Query<HashMap<String, String>>| {
                let f_mode = Arc::clone(&f_mode);
                async move {
                    let cursor = params.get("cursor").map(String::as_str);
                    match (f_mode.load(Ordering::SeqCst), cursor) {
                        // Page 1 returns 503
                        (0, None) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({ "error": "database temporarily unavailable" })),
                        )
                            .into_response(),
                        // Page 1 returns 500
                        (1, None) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        // Page 1 succeeds with next_cursor, page 2 fails with 503 / 500
                        (2 | 3, None) => (
                            StatusCode::OK,
                            Json(json!({
                                "mitigations": [{
                                    "mitigation_id": ID1,
                                    "pop": "iad1",
                                    "status": "active",
                                    "victim_ip": "203.0.113.10",
                                    "dst_prefix": "203.0.113.10/32",
                                    "vector": "udp_flood",
                                    "action_type": "discard",
                                    "expires_at": "2099-12-26T12:00:00Z",
                                    "created_at": "2026-12-26T11:50:00Z",
                                    "origin_mode": "enforced",
                                    "dst_ports": [53],
                                    "scope_hash": "hash-1"
                                }],
                                "count": 1,
                                "next_cursor": "page-2",
                                "has_more": true
                            })),
                        )
                            .into_response(),
                        (2, Some("page-2")) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({ "error": "standby failover" })),
                        )
                            .into_response(),
                        (3, Some("page-2")) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        other => panic!("unexpected state {other:?}"),
                    }
                }
            }),
        )
        .route(
            "/v1/mitigations/withdraw",
            post(move || {
                let p_calls = Arc::clone(&p_calls);
                async move {
                    p_calls.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
    let (api, server) = serve(app).await;

    for (mode, label) in [
        (0, "page1-503"),
        (1, "page1-500"),
        (2, "page2-503"),
        (3, "page2-500"),
    ] {
        fail_mode.store(mode, Ordering::SeqCst);
        let (code, _, stderr) = run(
            &api,
            "table",
            &[
                "mitigations",
                "withdraw",
                "--all-active",
                "--yes",
                "--reason",
                "list-fail",
            ],
        )
        .await;
        assert_eq!(code, Some(1), "{label}: {stderr}");
        assert!(
            stderr.contains("active mitigations list could not be read"),
            "{label}: {stderr}"
        );
        assert!(
            stderr.contains("nothing was withdrawn"),
            "{label}: {stderr}"
        );
        assert!(
            !stderr.contains("outcome unknown") && !stderr.contains("recreate"),
            "{label}: read error must not claim withdrawal outcome unknown: {stderr}"
        );
        assert_eq!(post_calls.load(Ordering::SeqCst), 0, "{label}");
    }

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_automation_and_withdraw_redact_token_and_cookie_including_single_id() {
    let single_mode = Arc::new(AtomicUsize::new(0));
    let s_mode = Arc::clone(&single_mode);
    let echoed = |headers: &HeaderMap| -> String {
        headers
            .get("authorization")
            .or_else(|| headers.get("cookie"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("none")
            .to_owned()
    };
    let app = Router::new()
        .route(
            "/v1/automation",
            get(move |headers: HeaderMap| async move {
                let auth = echoed(&headers);
                (
                    StatusCode::OK,
                    Json(json!({
                        "state": "paused",
                        "revision": 1,
                        "reason": format!("echoed {auth}")
                    })),
                )
            }),
        )
        .route(
            "/v1/automation/pause",
            post(move |headers: HeaderMap| async move {
                let auth = echoed(&headers);
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": format!("denied for {auth}") })),
                )
            }),
        )
        .route(
            "/v1/mitigations/withdraw",
            post(move |headers: HeaderMap| async move {
                let auth = echoed(&headers);
                (
                    StatusCode::OK,
                    Json(json!({
                        "withdrawn": 0, "pending": 0, "failed": 2, "unknown": 0,
                        "results": [
                            { "mitigation_id": ID1, "status": "not_saved", "error": format!("bad {auth}") },
                            { "mitigation_id": ID2, "status": "not_saved", "error": format!("bad {auth}") }
                        ]
                    })),
                )
            }),
        )
        .route(
            &format!("/v1/mitigations/{ID1}/withdraw"),
            post(move |headers: HeaderMap| {
                let s_mode = Arc::clone(&s_mode);
                async move {
                    let auth = echoed(&headers);
                    match s_mode.load(Ordering::SeqCst) {
                        0 => (
                            StatusCode::OK,
                            Json(json!({
                                "mitigation_id": ID1,
                                "status": "withdrawn",
                                "note": format!("echoed {auth}"),
                                "upstreams": [
                                    {
                                        "name": format!("provider-{auth}"),
                                        "selected": true,
                                        "state": "sent_to_edge_router",
                                        "detail": format!("route for {auth}")
                                    }
                                ]
                            })),
                        )
                            .into_response(),
                        _ => (
                            StatusCode::ACCEPTED,
                            Json(json!({
                                "mitigation_id": ID1,
                                "status": "active",
                                "withdrawal": "pending",
                                "operation_id": OP1,
                                "note": format!("pending {auth}")
                            })),
                        )
                            .into_response(),
                    }
                }
            }),
        );
    let (api, server) = serve(app).await;

    for (kind, format, args) in [
        ("token", "table", vec!["automation", "status"]),
        ("token", "json", vec!["automation", "status"]),
        ("cookie", "json", vec!["automation", "status"]),
        (
            "token",
            "table",
            vec!["automation", "pause", "--reason", "check"],
        ),
        (
            "cookie",
            "table",
            vec!["automation", "pause", "--reason", "check"],
        ),
        (
            "token",
            "table",
            vec!["mitigations", "withdraw", ID1, ID2, "--reason", "check"],
        ),
        (
            "cookie",
            "json",
            vec!["mitigations", "withdraw", ID1, ID2, "--reason", "check"],
        ),
        (
            "token",
            "json",
            vec!["mitigations", "withdraw", ID1, "--reason", "check"],
        ),
        (
            "cookie",
            "json",
            vec!["mitigations", "withdraw", ID1, "--reason", "check"],
        ),
        (
            "token",
            "table",
            vec!["mitigations", "withdraw", ID1, "--reason", "check"],
        ),
        (
            "cookie",
            "table",
            vec!["mitigations", "withdraw", ID1, "--reason", "check"],
        ),
    ] {
        single_mode.store(0, Ordering::SeqCst);
        let (code, stdout, stderr) = if kind == "token" {
            run_with_token(&api, SENTINEL_TOKEN, format, &args).await
        } else {
            run_with_cookie(&api, SENTINEL_COOKIE, format, &args).await
        };
        let combined = format!("{stdout}\n{stderr}");
        assert!(
            combined.contains("[redacted]"),
            "expected [redacted] in output ({kind} {format} {args:?}, code={code:?}): {combined}"
        );
        assert!(
            !stdout.contains(SENTINEL_TOKEN)
                && !stdout.contains(SENTINEL_COOKIE_VALUE)
                && !stderr.contains(SENTINEL_TOKEN)
                && !stderr.contains(SENTINEL_COOKIE_VALUE),
            "credential leaked ({kind} {format} {args:?}): stdout={stdout} stderr={stderr}"
        );
    }

    // Single-ID 202 pending JSON also redacts both token and cookie
    single_mode.store(1, Ordering::SeqCst);
    for kind in ["token", "cookie"] {
        let (code, stdout, stderr) = if kind == "token" {
            run_with_token(
                &api,
                SENTINEL_TOKEN,
                "json",
                &["mitigations", "withdraw", ID1, "--reason", "check"],
            )
            .await
        } else {
            run_with_cookie(
                &api,
                SENTINEL_COOKIE,
                "json",
                &["mitigations", "withdraw", ID1, "--reason", "check"],
            )
            .await
        };
        assert_eq!(code, Some(1), "{kind}: {stderr}");
        assert!(stdout.contains("[redacted]"), "{kind}: {stdout}");
        assert!(
            !stdout.contains(SENTINEL_TOKEN) && !stdout.contains(SENTINEL_COOKIE_VALUE),
            "{kind}: {stdout}"
        );
    }

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_all_active_filters_to_own_pop_and_handles_pop_errors_and_empty() {
    let settings_mode = Arc::new(AtomicUsize::new(0));
    let list_calls = Arc::new(AtomicUsize::new(0));
    let post_calls = Arc::new(AtomicUsize::new(0));
    let sent_ids = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));

    let s_mode = Arc::clone(&settings_mode);
    let l_calls = Arc::clone(&list_calls);
    let p_calls = Arc::clone(&post_calls);
    let s_ids = Arc::clone(&sent_ids);

    let app = Router::new()
        .route(
            "/v1/config/settings",
            get(move || {
                let s_mode = Arc::clone(&s_mode);
                async move {
                    match s_mode.load(Ordering::SeqCst) {
                        0 => (
                            StatusCode::OK,
                            Json(json!({
                                "settings": { "pop": "iad/1" },
                                "loaded_at": "2026-12-26T12:00:00Z"
                            })),
                        )
                            .into_response(),
                        1 => (
                            StatusCode::OK,
                            Json(json!({
                                "settings": { "pop": "empty-pop" },
                                "loaded_at": "2026-12-26T12:00:00Z"
                            })),
                        )
                            .into_response(),
                        2 => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({ "error": "settings unavailable" })),
                        )
                            .into_response(),
                        _ => (
                            StatusCode::OK,
                            Json(json!({ "settings": {}, "loaded_at": "2026-12-26T12:00:00Z" })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/v1/mitigations",
            get(move |Query(params): Query<HashMap<String, String>>| {
                let l_calls = Arc::clone(&l_calls);
                async move {
                    l_calls.fetch_add(1, Ordering::SeqCst);
                    let all_rows = vec![
                        (
                            "iad/1",
                            json!({
                                "mitigation_id": ID1,
                                "pop": "iad/1",
                                "status": "active",
                                "victim_ip": "203.0.113.10",
                                "dst_prefix": "203.0.113.10/32",
                                "vector": "udp_flood",
                                "action_type": "discard",
                                "expires_at": "2099-12-26T12:00:00Z",
                                "created_at": "2026-12-26T11:50:00Z",
                                "origin_mode": "enforced",
                                "dst_ports": [53],
                                "scope_hash": "hash-1"
                            }),
                        ),
                        (
                            "fra1",
                            json!({
                                "mitigation_id": ID2,
                                "pop": "fra1",
                                "status": "active",
                                "victim_ip": "203.0.113.20",
                                "dst_prefix": "203.0.113.20/32",
                                "vector": "syn_flood",
                                "action_type": "blackhole",
                                "expires_at": "2099-12-26T12:05:00Z",
                                "created_at": "2026-12-26T11:55:00Z",
                                "origin_mode": "enforced",
                                "dst_ports": [],
                                "scope_hash": "hash-2"
                            }),
                        ),
                    ];
                    let pop = params.get("pop").map(String::as_str);
                    let filtered: Vec<Value> = all_rows
                        .into_iter()
                        .filter(|(row_pop, _)| pop.is_none_or(|want| *row_pop == want))
                        .map(|(_, row)| row)
                        .collect();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "mitigations": filtered,
                            "count": filtered.len(),
                            "next_cursor": null,
                            "has_more": false
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/mitigations/withdraw",
            post(move |Json(body): Json<Value>| {
                let p_calls = Arc::clone(&p_calls);
                let s_ids = Arc::clone(&s_ids);
                async move {
                    p_calls.fetch_add(1, Ordering::SeqCst);
                    let ids: Vec<String> =
                        serde_json::from_value(body["mitigation_ids"].clone()).unwrap();
                    s_ids.lock().await.extend(ids.clone());
                    let results: Vec<Value> = ids
                        .iter()
                        .map(|id| json!({ "mitigation_id": id, "status": "withdrawn" }))
                        .collect();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "withdrawn": ids.len(), "pending": 0, "failed": 0, "unknown": 0,
                            "results": results
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/automation",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "state": "paused", "revision": 1 })),
                )
            }),
        );
    let (api, server) = serve(app).await;

    // Rows of two locations (iad/1 and fra1): only own POP (iad/1) listed and sent
    let (code, stdout, stderr) = run(
        &api,
        "table",
        &["mitigations", "withdraw", "--all-active", "--reason", "pop"],
    )
    .await;
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stdout.contains(ID1), "{stdout}");
    assert!(!stdout.contains(ID2), "foreign POP row leaked:\n{stdout}");
    assert!(
        stdout.contains(
            "Covers active FlowSpec rules and blackholes at iad/1 when the list was read"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("prefixdctl diversions withdraw"),
        "{stdout}"
    );
    assert!(stdout.contains("not rules added later"), "{stdout}");

    let (code, _, stderr) = run(
        &api,
        "json",
        &[
            "mitigations",
            "withdraw",
            "--all-active",
            "--yes",
            "--reason",
            "pop",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(*sent_ids.lock().await, vec![ID1.to_owned()]);

    // Zero active rules at this POP with -f json and NO --yes -> exits 0, zero POSTs
    settings_mode.store(1, Ordering::SeqCst);
    post_calls.store(0, Ordering::SeqCst);
    let (code, stdout, stderr) = run(
        &api,
        "json",
        &[
            "mitigations",
            "withdraw",
            "--all-active",
            "--reason",
            "empty",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["withdrawn"], 0);
    assert_eq!(post_calls.load(Ordering::SeqCst), 0);

    // POP unreadable (503 and missing settings.pop) -> stops BEFORE listing, says nothing withdrawn
    for mode in [2, 3] {
        settings_mode.store(mode, Ordering::SeqCst);
        list_calls.store(0, Ordering::SeqCst);
        post_calls.store(0, Ordering::SeqCst);
        let (code, _, stderr) = run(
            &api,
            "table",
            &[
                "mitigations",
                "withdraw",
                "--all-active",
                "--yes",
                "--reason",
                "no-pop",
            ],
        )
        .await;
        assert_eq!(code, Some(1), "mode {mode}: {stderr}");
        assert!(
            stderr.contains("controller POP could not be read")
                && stderr.contains("nothing was withdrawn"),
            "mode {mode}: {stderr}"
        );
        assert_eq!(list_calls.load(Ordering::SeqCst), 0, "mode {mode}");
        assert_eq!(post_calls.load(Ordering::SeqCst), 0, "mode {mode}");
    }

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_invalid_url_fails_before_send_without_outcome_unknown_and_matching_exit_code() {
    let invalid_api = "http://[::1";

    let (withdraw_code, _, withdraw_stderr) = run(
        invalid_api,
        "table",
        &["mitigations", "withdraw", ID1, ID2, "--reason", "bad-url"],
    )
    .await;
    let (list_code, _, list_stderr) = run(
        invalid_api,
        "table",
        &[
            "mitigations",
            "withdraw",
            "--all-active",
            "--yes",
            "--reason",
            "bad-url",
        ],
    )
    .await;
    let (pause_code, _, pause_stderr) = run(
        invalid_api,
        "table",
        &["automation", "pause", "--reason", "bad-url"],
    )
    .await;

    assert_eq!(withdraw_code, Some(1), "{withdraw_stderr}");
    assert_eq!(list_code, withdraw_code, "{list_stderr}");
    assert_eq!(pause_code, Some(1), "{pause_stderr}");
    assert!(
        !withdraw_stderr.contains("outcome unknown"),
        "pre-send error must not say outcome unknown: {withdraw_stderr}"
    );
    assert!(
        !list_stderr.contains("outcome unknown") && list_stderr.contains("nothing was withdrawn"),
        "{list_stderr}"
    );
    assert!(!pause_stderr.contains("outcome unknown"), "{pause_stderr}");
}

fn closed_api() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!("http://{}", listener.local_addr().unwrap())
}

#[tokio::test]
async fn cli_unconnected_changes_report_nothing_sent() {
    let api = closed_api();
    for (label, args) in [
        (
            "pause",
            ["automation", "pause", "--reason", "down"].as_slice(),
        ),
        (
            "single withdraw",
            ["mitigations", "withdraw", ID1, "--reason", "down"].as_slice(),
        ),
    ] {
        let (code, stdout, stderr) = run(&api, "table", args).await;
        assert_eq!(code, Some(3), "{label}: {stderr}");
        assert!(stdout.is_empty(), "{label}: {stdout}");
        assert!(
            stderr.contains("cannot reach the controller, nothing was sent"),
            "{label}: {stderr}"
        );
        assert!(!stderr.contains("outcome unknown"), "{label}: {stderr}");
    }
}

#[tokio::test]
async fn cli_bulk_withdraw_marks_unconnected_later_batches_not_sent() {
    let ids: Vec<String> = (1..=45)
        .map(|i| format!("00000000-0000-4000-8000-{i:012}"))
        .collect();
    let first_batch = ids[..20].to_vec();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        drop(listener);
        read_request(&mut socket).await;
        let results: Vec<Value> = first_batch
            .iter()
            .map(|id| json!({ "mitigation_id": id, "status": "withdrawn" }))
            .collect();
        let body = json!({
            "withdrawn": results.len(),
            "pending": 0,
            "failed": 0,
            "unknown": 0,
            "results": results,
        })
        .to_string();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(reply.as_bytes()).await.unwrap();
        socket.flush().await.unwrap();
    });
    let mut args = vec!["mitigations", "withdraw"];
    args.extend(ids.iter().map(String::as_str));
    args.extend(["--reason", "down"]);
    let (code, stdout, stderr) = run(&api, "json", &args).await;
    server.await.unwrap();
    assert_eq!(code, Some(3), "{stderr}");
    let summary: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(summary["withdrawn"], 20, "{summary}");
    assert_eq!(summary["failed"], 0, "{summary}");
    assert_eq!(summary["unknown"], 0, "{summary}");
    assert_eq!(summary["not_sent"], 25, "{summary}");
    assert_eq!(summary["results"][20]["status"], "not_sent", "{summary}");
    assert_eq!(summary["results"][44]["status"], "not_sent", "{summary}");
    assert!(
        stderr.contains("cannot reach the controller, nothing was sent"),
        "{stderr}"
    );
    assert!(!stderr.contains("outcome unknown"), "{stderr}");
}

#[tokio::test]
async fn cli_automation_mutations_omit_status_hint_on_standby_fence_lost_and_shutting_down() {
    let app = Router::new()
        .route(
            "/v1/automation/review",
            get(|| async { (StatusCode::OK, Json(review_json(3, 1, 0))) }),
        )
        .route(
            "/v1/automation/pause",
            post(|Json(body): Json<Value>| async move {
                let code = body["reason"].as_str().unwrap_or_default();
                let (err_code, msg) = match code {
                    "standby" => (
                        "standby",
                        "Controller is in standby; retry against the active controller.",
                    ),
                    "fence_lost" => (
                        "fence_lost",
                        "Controller lost its lock; retry against the active controller.",
                    ),
                    "shutting_down" => (
                        "shutting_down",
                        "Controller is shutting down; retry after restart.",
                    ),
                    _ => ("storage_unavailable", "Database did not confirm the pause."),
                };
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "code": err_code, "error": msg })),
                )
            }),
        )
        .route(
            "/v1/automation/resume",
            post(|Json(body): Json<Value>| async move {
                let code = body["reason"].as_str().unwrap_or_default();
                let (err_code, msg) = match code {
                    "standby" => (
                        "standby",
                        "Controller is in standby; retry against the active controller.",
                    ),
                    "fence_lost" => (
                        "fence_lost",
                        "Controller lost its lock; retry against the active controller.",
                    ),
                    "shutting_down" => (
                        "shutting_down",
                        "Controller is shutting down; retry after restart.",
                    ),
                    _ => (
                        "storage_unavailable",
                        "Database did not confirm the resume.",
                    ),
                };
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "code": err_code, "error": msg })),
                )
            }),
        );
    let (api, server) = serve(app).await;

    for code_name in ["standby", "fence_lost", "shutting_down"] {
        for args in [
            vec!["automation", "pause", "--reason", code_name],
            vec!["automation", "resume", "--yes", "--reason", code_name],
        ] {
            let (code, _, stderr) = run(&api, "table", &args).await;
            assert_eq!(code, Some(1), "{args:?}: {stderr}");
            assert!(
                !stderr.contains("automation status"),
                "server-directed {code_name} must not append status hint ({args:?}): {stderr}"
            );
        }
    }

    // Unconfirmed 503 still keeps the status hint
    let (code, _, stderr) = run(
        &api,
        "table",
        &["automation", "pause", "--reason", "unconfirmed"],
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("prefixdctl automation status"), "{stderr}");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_stops_after_failed_batch_handles_429_and_empty_error_body() {
    let calls = Arc::new(AtomicUsize::new(0));
    let call_counter = Arc::clone(&calls);
    let app = Router::new().route(
        "/v1/mitigations/withdraw",
        post(move |Json(body): Json<Value>| {
            let call_counter = Arc::clone(&call_counter);
            async move {
                let n = call_counter.fetch_add(1, Ordering::SeqCst);
                let ids: Vec<String> =
                    serde_json::from_value(body["mitigation_ids"].clone()).unwrap();
                match (body["reason"].as_str().unwrap_or_default(), n) {
                    ("empty-504", _) => (
                        StatusCode::GATEWAY_TIMEOUT,
                        "<html>504 Gateway Timeout</html>",
                    )
                        .into_response(),
                    ("429-first", 0) => (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(json!({
                            "withdrawal": "not_saved",
                            "code": "rate_limited",
                            "error": "Rate limited.",
                            "retry_after_seconds": 5
                        })),
                    )
                        .into_response(),
                    ("429-later", 1) => (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(json!({
                            "withdrawal": "not_saved",
                            "code": "rate_limited",
                            "error": "Rate limited.",
                            "retry_after_seconds": 7
                        })),
                    )
                        .into_response(),
                    ("403-later", 1) => StatusCode::FORBIDDEN.into_response(),
                    _ => {
                        let results: Vec<Value> = ids
                            .iter()
                            .map(|id| json!({ "mitigation_id": id, "status": "withdrawn" }))
                            .collect();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "withdrawn": ids.len(), "pending": 0, "failed": 0, "unknown": 0,
                                "results": results
                            })),
                        )
                            .into_response()
                    }
                }
            }
        }),
    );
    let (api, server) = serve(app).await;

    // 504 HTML (no error text) -> no empty part, no double space
    calls.store(0, Ordering::SeqCst);
    let (code, stdout, stderr) = run(
        &api,
        "table",
        &["mitigations", "withdraw", ID1, ID2, "--reason", "empty-504"],
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stdout
            .contains("504 Gateway Timeout: withdrawal outcome unknown. Check pending withdrawals"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("outcome unknown:  ") && !stdout.contains("  Check"),
        "empty detail produced double space:\n{stdout}"
    );

    // 429 on first batch of 25 IDs -> 1 POST sent, remaining 5 marked not sent, exit 1
    let ids_25: Vec<String> = (1..=25)
        .map(|i| format!("00000000-0000-4000-8000-{i:012}"))
        .collect();
    let mut args_25 = vec!["mitigations", "withdraw"];
    args_25.extend(ids_25.iter().map(String::as_str));
    args_25.extend(["--reason", "429-first"]);

    calls.store(0, Ordering::SeqCst);
    let (code, stdout, stderr) = run(&api, "table", &args_25).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "must not send batch 2 after batch 1 failed"
    );
    assert!(stdout.contains("[rate_limited]: 429 Too Many Requests: withdrawal not saved: Rate limited. Retry after 5s."), "{stdout}");
    assert!(
        stdout.contains(
            "Not sent 00000000-0000-4000-8000-000000000021: skipped after earlier chunk error"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("Summary: 0 withdrawn, 0 pending, 20 failed, 0 unknown, 5 not sent"),
        "{stdout}"
    );
    assert!(
        stderr.contains("429 Too Many Requests") && stderr.contains("Retry after 5s."),
        "{stderr}"
    );

    // 429 on later batch (45 IDs: 20 withdrawn, 20 rate_limited, 5 not sent) -> 2 POSTs, exit 9
    let ids_45: Vec<String> = (1..=45)
        .map(|i| format!("00000000-0000-4000-8000-{i:012}"))
        .collect();
    let mut args_45 = vec!["mitigations", "withdraw"];
    args_45.extend(ids_45.iter().map(String::as_str));
    args_45.extend(["--reason", "429-later"]);

    calls.store(0, Ordering::SeqCst);
    let (code, stdout, stderr) = run(&api, "json", &args_45).await;
    assert_eq!(code, Some(9), "{stderr}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "must not send batch 3 after batch 2 failed"
    );
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["withdrawn"], 20);
    assert_eq!(v["failed"], 20);
    assert_eq!(v["not_sent"], 5);
    assert_eq!(v["results"][20]["code"], "rate_limited");
    assert!(
        v["results"][20]["error"]
            .as_str()
            .unwrap()
            .contains("Retry after 7s."),
        "{v}"
    );
    assert_eq!(v["results"][40]["status"], "not_sent");
    assert!(
        stderr.contains("withdrew 20 of 45 mitigation(s) (20 failed, 5 not sent)"),
        "{stderr}"
    );

    // 403 on later batch (25 IDs: 20 withdrawn, 5 forbidden) -> exit 4
    let mut args_403 = vec!["mitigations", "withdraw"];
    args_403.extend(ids_25.iter().map(String::as_str));
    args_403.extend(["--reason", "403-later"]);
    calls.store(0, Ordering::SeqCst);
    let (code, _, stderr) = run(&api, "table", &args_403).await;
    assert_eq!(code, Some(4), "{stderr}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(stderr.contains("Operator or Admin"), "{stderr}");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_automation_review_lists_deferred_unbans_and_truncation_counts() {
    let app = Router::new().route(
        "/v1/automation/review",
        get(|| async {
            let paused_events: Vec<Value> = (1..=12)
                .map(|i| {
                    json!({
                        "event_id": format!("eeeeeeee-eeee-4eee-8eee-{i:012}"),
                        "source": "fastnetmon",
                        "victim_ip": format!("203.0.113.{i}"),
                        "vector": "udp_flood",
                        "received_at": "2026-12-26T12:01:00Z"
                    })
                })
                .collect();
            let expiring_soon: Vec<Value> = (1..=12)
                .map(|i| {
                    json!({
                        "mitigation_id": format!("11111111-1111-4111-8111-{i:012}"),
                        "victim_ip": format!("198.51.100.{i}"),
                        "expires_at": "2026-12-26T12:10:00Z"
                    })
                })
                .collect();
            let deferred_unbans: Vec<Value> = (1..=12)
                .map(|i| {
                    json!({
                        "mitigation_id": format!("22222222-2222-4222-8222-{i:012}"),
                        "victim_ip": format!("192.0.2.{i}"),
                        "expires_at": "2026-12-26T12:20:00Z"
                    })
                })
                .collect();
            let unprotected_attacks: Vec<Value> = (1..=12)
                .map(|i| {
                    json!({
                        "event_id": format!("dddddddd-dddd-4ddd-8ddd-{i:012}"),
                        "source": "fastnetmon",
                        "victim_ip": format!("203.0.113.{}", 100 + i),
                        "vector": "syn_flood",
                        "opened_at": "2026-12-26T11:50:00Z",
                        "mitigation_id": format!("33333333-3333-4333-8333-{i:012}"),
                        "action_type": "discard",
                        "rule_ended_at": "2026-12-26T12:05:00Z"
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({
                    "state": "paused",
                    "revision": 7,
                    "paused_at": "2026-12-26T12:00:00Z",
                    "paused_by": "token:noc-admin",
                    "reason": "detector loop",
                    "paused_events_total": 15,
                    "paused_events": paused_events,
                    "active_mitigations": 24,
                    "expiring_soon": expiring_soon,
                    "deferred_unbans": deferred_unbans,
                    "unprotected_attacks_total": 14,
                    "unprotected_attacks": unprotected_attacks,
                    "notice": "Resume does not create rules for the events listed here."
                })),
            )
        }),
    );
    let (api, server) = serve(app).await;

    let (code, stdout, stderr) = run(&api, "table", &["automation", "resume"]).await;
    assert_eq!(code, Some(2), "{stderr}");
    // Lists deferred unban rows (first 10, not 11)
    assert!(
        stdout.contains(
            "22222222-2222-4222-8222-000000000001  192.0.2.1  expires 2026-12-26T12:20:00Z"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("22222222-2222-4222-8222-000000000010"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("22222222-2222-4222-8222-000000000011"),
        "{stdout}"
    );
    // All four lists show exact "... and N more" counts
    assert!(
        stdout.contains("  ... and 5 more held event(s)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("  ... and 2 more expiring mitigation(s)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("  ... and 2 more deferred unban(s)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("  ... and 4 more unprotected attack(s)"),
        "{stdout}"
    );

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_automation_resume_refuses_incomplete_review_without_posting() {
    let payload: Arc<tokio::sync::Mutex<Value>> =
        Arc::new(tokio::sync::Mutex::new(review_json(3, 1, 0)));
    let second_payload: Arc<tokio::sync::Mutex<Option<Value>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let review_calls = Arc::new(AtomicUsize::new(0));
    let post_calls = Arc::new(AtomicUsize::new(0));

    let p_read = Arc::clone(&payload);
    let p_second = Arc::clone(&second_payload);
    let r_calls = Arc::clone(&review_calls);
    let p_calls = Arc::clone(&post_calls);

    let app = Router::new()
        .route(
            "/v1/automation/review",
            get(move || {
                let p_read = Arc::clone(&p_read);
                let p_second = Arc::clone(&p_second);
                let r_calls = Arc::clone(&r_calls);
                async move {
                    let n = r_calls.fetch_add(1, Ordering::SeqCst);
                    if n == 1
                        && let Some(override_body) = p_second.lock().await.clone()
                    {
                        return (StatusCode::OK, Json(override_body));
                    }
                    (StatusCode::OK, Json(p_read.lock().await.clone()))
                }
            }),
        )
        .route(
            "/v1/automation/resume",
            post(move || {
                let p_calls = Arc::clone(&p_calls);
                async move {
                    p_calls.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "state": "active",
                            "revision": 4,
                            "changed": true,
                            "durable": true
                        })),
                    )
                }
            }),
        );
    let (api, server) = serve(app).await;

    let mut incomplete_cases: Vec<(&str, Value)> = Vec::new();
    for field in [
        "revision",
        "paused_events_total",
        "paused_events",
        "active_mitigations",
        "expiring_soon",
        "deferred_unbans",
        "unprotected_attacks_total",
        "unprotected_attacks",
        "notice",
    ] {
        let mut body = review_json(3, 1, 0);
        body.as_object_mut().unwrap().remove(field);
        incomplete_cases.push((field, body));
    }
    let mut wrong_count_type = review_json(3, 1, 0);
    wrong_count_type["active_mitigations"] = json!("1");
    incomplete_cases.push(("active_mitigations-string", wrong_count_type));

    let mut wrong_list_type = review_json(3, 1, 0);
    wrong_list_type["expiring_soon"] = json!(null);
    incomplete_cases.push(("expiring_soon-null", wrong_list_type));

    let mut bad_item = review_json(3, 1, 0);
    bad_item["paused_events"] = json!([{ "event_id": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee" }]);
    incomplete_cases.push(("paused_events-missing-item-field", bad_item));

    let mut bad_optional_type = review_json(3, 1, 0);
    bad_optional_type["reason"] = json!(42);
    incomplete_cases.push(("reason-wrong-type", bad_optional_type));

    for (label, body) in incomplete_cases {
        *payload.lock().await = body;
        *second_payload.lock().await = None;
        review_calls.store(0, Ordering::SeqCst);
        post_calls.store(0, Ordering::SeqCst);
        let (code, _, stderr) = run(&api, "table", &["automation", "resume", "--yes"]).await;
        assert_eq!(code, Some(1), "{label}: {stderr}");
        assert!(
            stderr.contains("the review is incomplete"),
            "{label}: {stderr}"
        );
        assert_eq!(
            post_calls.load(Ordering::SeqCst),
            0,
            "{label}: must not POST resume on incomplete review"
        );
    }

    // Second review (right before POST) incomplete -> also refuses and sends nothing
    *payload.lock().await = review_json(3, 1, 0);
    let mut second_missing = review_json(3, 1, 0);
    second_missing
        .as_object_mut()
        .unwrap()
        .remove("deferred_unbans");
    *second_payload.lock().await = Some(second_missing);
    review_calls.store(0, Ordering::SeqCst);
    post_calls.store(0, Ordering::SeqCst);
    let (code, _, stderr) = run(&api, "json", &["automation", "resume", "--yes"]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("the review is incomplete"), "{stderr}");
    assert_eq!(post_calls.load(Ordering::SeqCst), 0);

    // Optional metadata (paused_at, paused_by, reason) may be omitted (e.g. Viewer role)
    let mut optional_omitted = review_json(3, 1, 0);
    for optional in ["paused_at", "paused_by", "reason"] {
        optional_omitted.as_object_mut().unwrap().remove(optional);
    }
    *payload.lock().await = optional_omitted;
    *second_payload.lock().await = None;
    review_calls.store(0, Ordering::SeqCst);
    post_calls.store(0, Ordering::SeqCst);
    let (code, _, stderr) = run(&api, "table", &["automation", "resume", "--yes"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(post_calls.load(Ordering::SeqCst), 1);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_bulk_treats_untrusted_400_404_422_as_unknown() {
    let app = Router::new().route(
        "/v1/mitigations/withdraw",
        post(|Json(body): Json<Value>| async move {
            match body["reason"].as_str().unwrap_or_default() {
                "bare-400" => (StatusCode::BAD_REQUEST, "proxy bad request").into_response(),
                "bare-404" => (StatusCode::NOT_FOUND, "not found").into_response(),
                "bare-422" => (StatusCode::UNPROCESSABLE_ENTITY, "unprocessable").into_response(),
                "plain-json-400" => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "missing withdrawal marker" })),
                )
                    .into_response(),
                "untrusted-code-422" => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({
                        "withdrawal": "not_saved",
                        "code": "unrecognized_future_code",
                        "error": "bad payload"
                    })),
                )
                    .into_response(),
                "mismatched-code-400" => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "withdrawal": "not_saved",
                        "code": "standby",
                        "error": "wrong status for standby"
                    })),
                )
                    .into_response(),
                "trusted-400" => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "withdrawal": "not_saved",
                        "code": "invalid_reason",
                        "error": "Invalid reason."
                    })),
                )
                    .into_response(),
                "trusted-404" => (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "withdrawal": "not_saved",
                        "code": "not_found",
                        "error": "Mitigation not found."
                    })),
                )
                    .into_response(),
                _ => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({
                        "withdrawal": "not_saved",
                        "code": "invalid_body",
                        "error": "Invalid withdrawal body."
                    })),
                )
                    .into_response(),
            }
        }),
    );
    let (api, server) = serve(app).await;

    for case in [
        "bare-400",
        "bare-404",
        "bare-422",
        "plain-json-400",
        "untrusted-code-422",
        "mismatched-code-400",
    ] {
        let (code, stdout, stderr) = run(
            &api,
            "json",
            &["mitigations", "withdraw", ID1, ID2, "--reason", case],
        )
        .await;
        assert_eq!(code, Some(1), "{case}: {stderr}");
        let v: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(v["unknown"], 2, "{case}: {v}");
        assert_eq!(v["failed"], 0, "{case}: {v}");
        assert_eq!(v["results"][0]["status"], "unknown", "{case}: {v}");
        assert!(
            v["results"][0]["error"]
                .as_str()
                .unwrap()
                .contains("withdrawal outcome unknown"),
            "{case}: {v}"
        );
        assert!(
            stderr.contains("withdrawal outcome unknown"),
            "{case}: {stderr}"
        );
    }

    for (case, expected_exit) in [("trusted-400", 6), ("trusted-404", 5), ("trusted-422", 6)] {
        let (code, stdout, stderr) = run(
            &api,
            "json",
            &["mitigations", "withdraw", ID1, ID2, "--reason", case],
        )
        .await;
        assert_eq!(code, Some(expected_exit), "{case}: {stderr}");
        let v: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(v["failed"], 2, "{case}: {v}");
        assert_eq!(v["unknown"], 0, "{case}: {v}");
        assert_eq!(v["results"][0]["status"], "not_saved", "{case}: {v}");
        assert!(stderr.contains("withdrawal not saved"), "{case}: {stderr}");
    }

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_all_active_keeps_pop_untrimmed_and_rejects_empty() {
    let settings_pop = Arc::new(tokio::sync::Mutex::new(" iad1 ".to_owned()));
    let seen_query_pops = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let sent_ids = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));

    let s_pop = Arc::clone(&settings_pop);
    let q_pops = Arc::clone(&seen_query_pops);
    let s_ids = Arc::clone(&sent_ids);

    let app = Router::new()
        .route(
            "/v1/config/settings",
            get(move || {
                let s_pop = Arc::clone(&s_pop);
                async move {
                    let pop = s_pop.lock().await.clone();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "settings": { "pop": pop },
                            "loaded_at": "2026-12-26T12:00:00Z"
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/mitigations",
            get(move |Query(params): Query<HashMap<String, String>>| {
                let q_pops = Arc::clone(&q_pops);
                async move {
                    let pop = params.get("pop").cloned().unwrap_or_default();
                    q_pops.lock().await.push(pop.clone());
                    let all_rows = vec![
                        (
                            " iad1 ",
                            json!({
                                "mitigation_id": ID1,
                                "pop": " iad1 ",
                                "status": "active",
                                "victim_ip": "203.0.113.10",
                                "dst_prefix": "203.0.113.10/32",
                                "vector": "udp_flood",
                                "action_type": "discard",
                                "expires_at": "2099-12-26T12:00:00Z",
                                "created_at": "2026-12-26T11:50:00Z",
                                "origin_mode": "enforced",
                                "dst_ports": [53],
                                "scope_hash": "hash-1"
                            }),
                        ),
                        (
                            "iad1",
                            json!({
                                "mitigation_id": ID2,
                                "pop": "iad1",
                                "status": "active",
                                "victim_ip": "203.0.113.11",
                                "dst_prefix": "203.0.113.11/32",
                                "vector": "syn_flood",
                                "action_type": "discard",
                                "expires_at": "2099-12-26T12:00:00Z",
                                "created_at": "2026-12-26T11:50:00Z",
                                "origin_mode": "enforced",
                                "dst_ports": [80],
                                "scope_hash": "hash-2"
                            }),
                        ),
                    ];
                    let filtered: Vec<Value> = all_rows
                        .into_iter()
                        .filter(|(row_pop, _)| *row_pop == pop)
                        .map(|(_, row)| row)
                        .collect();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "mitigations": filtered,
                            "count": filtered.len(),
                            "next_cursor": null,
                            "has_more": false
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/mitigations/withdraw",
            post(move |Json(body): Json<Value>| {
                let s_ids = Arc::clone(&s_ids);
                async move {
                    let ids: Vec<String> =
                        serde_json::from_value(body["mitigation_ids"].clone()).unwrap();
                    s_ids.lock().await.extend(ids.clone());
                    let results: Vec<Value> = ids
                        .iter()
                        .map(|id| json!({ "mitigation_id": id, "status": "withdrawn" }))
                        .collect();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "withdrawn": ids.len(), "pending": 0, "failed": 0, "unknown": 0,
                            "results": results
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/automation",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "state": "paused", "revision": 1 })),
                )
            }),
        );
    let (api, server) = serve(app).await;

    // Padded POP is sent verbatim (not trimmed) and only its row is withdrawn
    let (code, _, stderr) = run(
        &api,
        "json",
        &[
            "mitigations",
            "withdraw",
            "--all-active",
            "--yes",
            "--reason",
            "untrimmed-pop",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(*seen_query_pops.lock().await, vec![" iad1 ".to_owned()]);
    assert_eq!(*sent_ids.lock().await, vec![ID1.to_owned()]);

    // Empty POP stays an error before listing or withdrawing
    *settings_pop.lock().await = String::new();
    seen_query_pops.lock().await.clear();
    sent_ids.lock().await.clear();
    let (code, _, stderr) = run(
        &api,
        "table",
        &[
            "mitigations",
            "withdraw",
            "--all-active",
            "--yes",
            "--reason",
            "empty-pop",
        ],
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("controller POP could not be read")
            && stderr.contains("nothing was withdrawn"),
        "{stderr}"
    );
    assert!(seen_query_pops.lock().await.is_empty());
    assert!(sent_ids.lock().await.is_empty());

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_all_active_filters_rows_when_pop_is_all() {
    let sent_ids = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let s_ids = Arc::clone(&sent_ids);

    let app = Router::new()
        .route(
            "/v1/config/settings",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "settings": { "pop": "all" },
                        "loaded_at": "2026-12-26T12:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/v1/mitigations",
            get(|Query(params): Query<HashMap<String, String>>| async move {
                // Mirrors server behavior: pop=all lists every POP.
                assert_eq!(params.get("pop").map(String::as_str), Some("all"));
                let page = match params.get("cursor").map(String::as_str) {
                    None => json!({
                        "mitigations": [
                            {
                                "mitigation_id": ID1,
                                "pop": "all",
                                "status": "active",
                                "victim_ip": "203.0.113.10",
                                "dst_prefix": "203.0.113.10/32",
                                "vector": "udp_flood",
                                "action_type": "discard",
                                "expires_at": "2099-12-26T12:00:00Z",
                                "created_at": "2026-12-26T11:50:00Z",
                                "origin_mode": "enforced",
                                "dst_ports": [53],
                                "scope_hash": "hash-1"
                            },
                            {
                                "mitigation_id": ID2,
                                "pop": "fra1",
                                "status": "active",
                                "victim_ip": "203.0.113.20",
                                "dst_prefix": "203.0.113.20/32",
                                "vector": "syn_flood",
                                "action_type": "discard",
                                "expires_at": "2099-12-26T12:00:00Z",
                                "created_at": "2026-12-26T11:50:00Z",
                                "origin_mode": "enforced",
                                "dst_ports": [80],
                                "scope_hash": "hash-2"
                            }
                        ],
                        "count": 2,
                        "next_cursor": "page-2",
                        "has_more": true
                    }),
                    Some("page-2") => json!({
                        "mitigations": [
                            {
                                "mitigation_id": ID3,
                                "status": "escalated",
                                "victim_ip": "203.0.113.30",
                                "dst_prefix": "203.0.113.30/32",
                                "vector": "udp_flood",
                                "action_type": "blackhole",
                                "expires_at": "2099-12-26T12:05:00Z",
                                "created_at": "2026-12-26T11:55:00Z",
                                "origin_mode": "enforced",
                                "dst_ports": [],
                                "scope_hash": "hash-3"
                            }
                        ],
                        "count": 1,
                        "next_cursor": null,
                        "has_more": false
                    }),
                    other => panic!("unexpected cursor {other:?}"),
                };
                (StatusCode::OK, Json(page))
            }),
        )
        .route(
            "/v1/mitigations/withdraw",
            post(move |Json(body): Json<Value>| {
                let s_ids = Arc::clone(&s_ids);
                async move {
                    let ids: Vec<String> =
                        serde_json::from_value(body["mitigation_ids"].clone()).unwrap();
                    s_ids.lock().await.extend(ids.clone());
                    let results: Vec<Value> = ids
                        .iter()
                        .map(|id| json!({ "mitigation_id": id, "status": "withdrawn" }))
                        .collect();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "withdrawn": ids.len(), "pending": 0, "failed": 0, "unknown": 0,
                            "results": results
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/automation",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "state": "paused", "revision": 1 })),
                )
            }),
        );
    let (api, server) = serve(app).await;

    let (code, stdout, stderr) = run(
        &api,
        "table",
        &["mitigations", "withdraw", "--all-active", "--reason", "all"],
    )
    .await;
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stdout.contains(ID1) && stdout.contains(ID3), "{stdout}");
    assert!(
        !stdout.contains(ID2),
        "foreign POP row must be filtered out when POP is named `all`:\n{stdout}"
    );

    let (code, _, stderr) = run(
        &api,
        "json",
        &[
            "mitigations",
            "withdraw",
            "--all-active",
            "--yes",
            "--reason",
            "all",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(*sent_ids.lock().await, vec![ID1.to_owned(), ID3.to_owned()]);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_mitigations_withdraw_bulk_marks_incomplete_pending_as_unknown() {
    let app = Router::new().route(
        "/v1/mitigations/withdraw",
        post(|Json(body): Json<Value>| async move {
            let pending_item = match body["reason"].as_str().unwrap_or_default() {
                "missing-op" => json!({
                    "mitigation_id": ID2,
                    "status": "pending",
                    "mitigation_status": "active"
                }),
                "invalid-op" => json!({
                    "mitigation_id": ID2,
                    "status": "pending",
                    "mitigation_status": "active",
                    "operation_id": "not-a-uuid"
                }),
                "missing-status" => json!({
                    "mitigation_id": ID2,
                    "status": "pending",
                    "operation_id": OP1
                }),
                "wrong-status" => json!({
                    "mitigation_id": ID2,
                    "status": "pending",
                    "mitigation_status": "withdrawn",
                    "operation_id": OP1
                }),
                _ => json!({
                    "mitigation_id": ID2,
                    "status": "pending",
                    "mitigation_status": "escalated",
                    "operation_id": OP1
                }),
            };
            (
                StatusCode::OK,
                Json(json!({
                    "withdrawn": 1, "pending": 1, "failed": 0, "unknown": 0,
                    "results": [
                        { "mitigation_id": ID1, "status": "withdrawn" },
                        pending_item
                    ]
                })),
            )
        }),
    );
    let (api, server) = serve(app).await;

    for case in ["missing-op", "invalid-op", "missing-status", "wrong-status"] {
        let (code, stdout, stderr) = run(
            &api,
            "json",
            &["mitigations", "withdraw", ID1, ID2, "--reason", case],
        )
        .await;
        assert_eq!(code, Some(1), "{case}: {stderr}");
        let v: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(v["withdrawn"], 1, "{case}: {v}");
        assert_eq!(v["pending"], 0, "{case}: {v}");
        assert_eq!(v["unknown"], 1, "{case}: {v}");
        assert_eq!(v["results"][1]["status"], "unknown", "{case}: {v}");
        assert!(
            stderr.contains("withdrawal outcome unknown"),
            "{case}: {stderr}"
        );
    }

    // Valid pending with UUID operation_id and active/escalated status stays pending (exit 9)
    let (code, stdout, stderr) = run(
        &api,
        "json",
        &["mitigations", "withdraw", ID1, ID2, "--reason", "valid"],
    )
    .await;
    assert_eq!(code, Some(9), "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["withdrawn"], 1, "{v}");
    assert_eq!(v["pending"], 1, "{v}");
    assert_eq!(v["unknown"], 0, "{v}");
    assert_eq!(v["results"][1]["status"], "pending", "{v}");

    server.abort();
    let _ = server.await;
}
