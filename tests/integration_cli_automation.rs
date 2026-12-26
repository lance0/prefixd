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
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ID1: &str = "11111111-1111-4111-8111-111111111111";
const ID2: &str = "22222222-2222-4222-8222-222222222222";
const ID3: &str = "33333333-3333-4333-8333-333333333333";
const OP1: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const SENTINEL_TOKEN: &str = "prefixd_sentinel_secret_token_999999";

async fn serve(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (api, server)
}

async fn run_with_token(
    api: &str,
    token: &str,
    format: &str,
    args: &[&str],
) -> (Option<i32>, String, String) {
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args(["--api", api, "--token", token, "--format", format])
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

async fn run(api: &str, format: &str, args: &[&str]) -> (Option<i32>, String, String) {
    run_with_token(api, "cli-test-token", format, args).await
}

/// Answers one request with a truncated 200 JSON body, then closes the socket.
async fn truncated_ok_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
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
                            "unprotected_attacks": []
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
            "/v1/mitigations",
            get(|Query(params): Query<HashMap<String, String>>| async move {
                assert_eq!(
                    params.get("status").map(String::as_str),
                    Some("active,escalated")
                );
                let page = match params.get("cursor").map(String::as_str) {
                    None => json!({
                        "mitigations": [{
                            "mitigation_id": ID1,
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

    // Without --yes on non-TTY -> lists targets, exits 2, sends zero POSTs
    let (code, stdout, stderr) = run(
        &api,
        "table",
        &["mitigations", "withdraw", "--all-active", "--reason", "all"],
    )
    .await;
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stdout.contains(ID1) && stdout.contains(ID2), "{stdout}");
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
async fn cli_automation_and_bulk_withdraw_redact_token_in_all_output() {
    let app = Router::new()
        .route(
            "/v1/automation",
            get(|headers: HeaderMap| async move {
                let auth = headers["authorization"].to_str().unwrap().to_owned();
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
            post(|headers: HeaderMap| async move {
                let auth = headers["authorization"].to_str().unwrap().to_owned();
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": format!("denied for {auth}") })),
                )
            }),
        )
        .route(
            "/v1/mitigations/withdraw",
            post(|headers: HeaderMap| async move {
                let auth = headers["authorization"].to_str().unwrap().to_owned();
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
        );
    let (api, server) = serve(app).await;

    for (format, args) in [
        ("table", vec!["automation", "status"]),
        ("json", vec!["automation", "status"]),
        ("table", vec!["automation", "pause", "--reason", "check"]),
        (
            "table",
            vec!["mitigations", "withdraw", ID1, ID2, "--reason", "check"],
        ),
        (
            "json",
            vec!["mitigations", "withdraw", ID1, ID2, "--reason", "check"],
        ),
    ] {
        let (_, stdout, stderr) = run_with_token(&api, SENTINEL_TOKEN, format, &args).await;
        assert!(
            !stdout.contains(SENTINEL_TOKEN),
            "token leaked in stdout ({format} {args:?}): {stdout}"
        );
        assert!(
            !stderr.contains(SENTINEL_TOKEN),
            "token leaked in stderr ({format} {args:?}): {stderr}"
        );
    }

    server.abort();
    let _ = server.await;
}
