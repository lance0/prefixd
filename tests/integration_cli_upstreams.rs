#![forbid(unsafe_code)]

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::time::Duration;

const ID: &str = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";
const EXPECTED: &str = "2026-12-25T12:00:00.123456Z";
const UPDATED: &str = "2026-12-25T12:00:01.000123Z";

fn mitigation(updated_at: &str, outcome: Option<&str>) -> Value {
    let mut body = json!({
        "mitigation_id": ID,
        "status": "active",
        "customer_id": "owner",
        "victim_ip": "203.0.113.10",
        "dst_prefix": "203.0.113.10/32",
        "vector": "unknown",
        "action_type": "blackhole",
        "rate_bps": null,
        "origin_mode": "enforced",
        "blackhole": {
            "next_hop": "192.0.2.66",
            "communities": ["64496:666", "65535:666"],
            "large_communities": ["64500:7:7"]
        },
        "upstreams": [
            {"name": "transit-a", "selected": true, "state": "sent_to_edge_router"},
            {
                "name": "transit-b",
                "selected": true,
                "state": "waiting_for_session",
                "warning": "The edge router session is down."
            }
        ],
        "reason": "Transit link full",
        "created_at": "2026-12-25T11:50:00Z",
        "updated_at": updated_at,
        "expires_at": "2099-12-25T12:15:00Z",
        "scope_hash": "exact-saved-rule"
    });
    if let Some(outcome) = outcome {
        body["announcement_outcome"] = json!(outcome);
    }
    body
}

async fn run(api: &str, format: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args([
                "--api",
                api,
                "--token",
                "upstreams-test-token",
                "--format",
                format,
            ])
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

#[tokio::test]
async fn cli_upstreams_sends_request_and_warns_only_when_add_is_unconfirmed() {
    for (status, outcome, warning) in [
        (StatusCode::OK, None, false),
        (StatusCode::ACCEPTED, Some("unconfirmed"), true),
    ] {
        for format in ["table", "json"] {
            let (sent, mut requests) = tokio::sync::mpsc::unbounded_channel();
            let response = mitigation(UPDATED, outcome);
            let app = Router::new().route(
                &format!("/v1/mitigations/{ID}/upstreams"),
                post(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let sent = sent.clone();
                    let response = response.clone();
                    async move {
                        sent.send((headers, body)).unwrap();
                        (status, Json(response))
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let (code, stdout, stderr) = run(
                &api,
                format,
                &[
                    "mitigations",
                    "upstreams",
                    ID,
                    "--upstream",
                    "transit-b",
                    "--upstream",
                    "transit-c",
                    "--ttl-seconds",
                    "900",
                    "--expected-updated-at",
                    EXPECTED,
                    "--reason",
                    "Transit link full",
                    "--confirm-untested-provider",
                    "transit-b",
                    "--confirm-untested-provider",
                    "transit-c",
                ],
            )
            .await;
            let (headers, body) = requests.try_recv().unwrap();
            assert_eq!(headers["authorization"], "Bearer upstreams-test-token");
            assert_eq!(
                body,
                json!({
                    "upstreams": ["transit-b", "transit-c"],
                    "ttl_seconds": 900,
                    "expected_updated_at": EXPECTED,
                    "reason": "Transit link full",
                    "confirm_untested_providers": ["transit-b", "transit-c"]
                })
            );
            assert_eq!(code, Some(0), "{status} {format}: {stderr}");
            if warning {
                assert!(
                    stderr.contains("saved")
                        && stderr.contains("automatically")
                        && !stderr.contains("before retrying"),
                    "{format}: {stderr}"
                );
            } else {
                assert!(stderr.is_empty(), "{format}: {stderr}");
            }
            if format == "json" {
                let json: Value = serde_json::from_str(&stdout).unwrap();
                assert_eq!(json, mitigation(UPDATED, outcome));
            } else {
                assert!(
                    stdout.contains(&format!("Mitigation ID:  {ID}")),
                    "{stdout}"
                );
                assert!(
                    stdout.contains(&format!("Updated:        {UPDATED}")),
                    "{stdout}"
                );
                assert!(
                    stdout.contains("Expires:        2099-12-25T12:15:00Z"),
                    "{stdout}"
                );
                assert!(
                    stdout.contains("transit-b: waiting for session"),
                    "{stdout}"
                );
                assert!(
                    stdout.contains("The edge router session is down."),
                    "{stdout}"
                );
                assert!(!stdout.contains("unconfirmed"), "{stdout}");
                assert!(!stdout.contains("Export:"), "{stdout}");
                assert!(!stdout.contains("Withdrawal:"), "{stdout}");
            }
            server.abort();
            let _ = server.await;
        }
    }

    // End-only changes send both arrays empty.
    let (sent, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let app = Router::new().route(
        &format!("/v1/mitigations/{ID}/upstreams"),
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let sent = sent.clone();
            async move {
                sent.send((headers, body)).unwrap();
                (StatusCode::OK, Json(mitigation(EXPECTED, None)))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (code, stdout, stderr) = run(
        &api,
        "json",
        &[
            "mitigations",
            "upstreams",
            ID,
            "--ttl-seconds",
            "900",
            "--expected-updated-at",
            EXPECTED,
            "--reason",
            "End later",
        ],
    )
    .await;
    let (_, body) = requests.try_recv().unwrap();
    assert_eq!(
        body,
        json!({
            "upstreams": [],
            "ttl_seconds": 900,
            "expected_updated_at": EXPECTED,
            "reason": "End later",
            "confirm_untested_providers": []
        })
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["updated_at"], EXPECTED);
    assert!(json.get("announcement_outcome").is_none());
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_upstreams_requires_a_change() {
    let (code, _, stderr) = run(
        "http://127.0.0.1:1",
        "table",
        &[
            "mitigations",
            "upstreams",
            ID,
            "--expected-updated-at",
            EXPECTED,
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr.contains("--upstream") && stderr.contains("--ttl-seconds"),
        "{stderr}"
    );
}

#[tokio::test]
async fn cli_upstreams_warns_when_the_rule_ended_before_add() {
    for reason in ["withdrawn", "expired"] {
        let mut response = mitigation(UPDATED, Some("unconfirmed"));
        if reason == "withdrawn" {
            response["status"] = json!("withdrawn");
        } else {
            response["expires_at"] = json!("2000-01-01T00:00:00Z");
        }
        let app = Router::new().route(
            &format!("/v1/mitigations/{ID}/upstreams"),
            post(move || async move { (StatusCode::ACCEPTED, Json(response)) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (code, stdout, stderr) = run(
            &api,
            "json",
            &[
                "mitigations",
                "upstreams",
                ID,
                "--upstream",
                "transit-b",
                "--expected-updated-at",
                EXPECTED,
                "--reason",
                "Transit link full",
            ],
        )
        .await;
        server.abort();
        assert_eq!(code, Some(0), "{stderr}");
        assert_eq!(
            serde_json::from_str::<Value>(&stdout).unwrap()["mitigation_id"],
            ID
        );
        assert!(
            stderr.contains(reason)
                && !stderr.contains("retry")
                && !stderr.contains("automatically"),
            "{stderr}"
        );
    }
}

#[tokio::test]
async fn cli_get_shows_updated_time_and_preserves_it_in_json() {
    let app = Router::new().route(
        &format!("/v1/mitigations/{ID}"),
        get(|| async { Json(mitigation(UPDATED, None)) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let (code, stdout, stderr) = run(&api, "table", &["mitigations", "get", ID]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains(&format!("Updated:        {UPDATED}")),
        "{stdout}"
    );
    assert!(
        stdout.contains("transit-a: sent to edge router"),
        "{stdout}"
    );

    let (code, stdout, stderr) = run(&api, "json", &["mitigations", "get", ID]).await;
    assert_eq!(code, Some(0), "{stderr}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["updated_at"], UPDATED);
    assert_eq!(json["upstreams"][1]["name"], "transit-b");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_upstreams_reports_stale_and_missing_provider_refusals() {
    for (status, message, code) in [
        (
            StatusCode::CONFLICT,
            "mitigation changed since it was read",
            1,
        ),
        (
            StatusCode::BAD_REQUEST,
            "untested_provider_confirmation_required",
            6,
        ),
    ] {
        let app = Router::new().route(
            &format!("/v1/mitigations/{ID}/upstreams"),
            post(move || {
                let body = json!({"error": message, "code": message});
                async move { (status, Json(body)) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for format in ["table", "json"] {
            let (exit, stdout, stderr) = run(
                &api,
                format,
                &[
                    "mitigations",
                    "upstreams",
                    ID,
                    "--upstream",
                    "transit-b",
                    "--expected-updated-at",
                    EXPECTED,
                    "--reason",
                    "Transit link full",
                ],
            )
            .await;
            assert_eq!(exit, Some(code), "{stderr}");
            assert!(stdout.is_empty(), "{stdout}");
            assert!(stderr.contains(&status.as_u16().to_string()), "{stderr}");
            assert!(stderr.contains(message), "{stderr}");
        }
        server.abort();
        let _ = server.await;
    }
}
