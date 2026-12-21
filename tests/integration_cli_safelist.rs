#![forbid(unsafe_code)]

use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};

const WITHDRAWN: &str = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";
const SECOND_WITHDRAWN: &str = "8a64d15b-9f4f-4a5a-9f8a-2b7e1c6d3a2e";
const WITHDRAWAL_ERROR: &str =
    "an overlapping mitigation was not confirmed withdrawn; reconciliation retries it";
const HOST_NOTE: &str = "Covered host FlowSpec rules are not withdrawn.";

fn safelist_server() -> Router {
    Router::new().route(
        "/v1/safelist",
        post(|Json(body): Json<serde_json::Value>| async move {
            let created =
                |body: serde_json::Value| (StatusCode::CREATED, Json(body)).into_response();
            let response: Response = match body["prefix"].as_str().unwrap_or_default() {
                "203.0.113.10/32" => {
                    created(serde_json::json!({ "withdrawn_mitigation_ids": [WITHDRAWN] }))
                }
                "203.0.113.20/32" => created(serde_json::json!({
                    "withdrawn_mitigation_ids": [WITHDRAWN, SECOND_WITHDRAWN],
                    "withdrawal_error": WITHDRAWAL_ERROR,
                })),
                "203.0.113.30/32" => created(serde_json::json!({})),
                // Controllers v0.20 and older answer an add with an empty body.
                "203.0.113.40/32" => StatusCode::CREATED.into_response(),
                "203.0.113.41/32" => StatusCode::NO_CONTENT.into_response(),
                "203.0.113.50/32" => (StatusCode::CREATED, "{").into_response(),
                "203.0.113.51/32" => {
                    created(serde_json::json!({ "withdrawn_mitigation_ids": ["not-a-uuid"] }))
                }
                _ => created(serde_json::json!({ "withdrawn_mitigation_ids": [] })),
            };
            response
        }),
    )
}

async fn start_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, safelist_server()).await.unwrap();
    });
    (api, server)
}

async fn run(api: &str, format: &str, prefix: &str) -> (Option<i32>, String, String) {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args([
                "--api",
                api,
                "--token",
                "safelist-test-token",
                "-f",
                format,
                "safelist",
                "add",
                prefix,
                "--reason",
                "test",
            ])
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
async fn cli_safelist_add_reports_complete_success() {
    let (api, server) = start_server().await;

    let (code, stdout, stderr) = run(&api, "table", "203.0.113.10/32").await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains(&format!("Withdrawn mitigation {WITHDRAWN}")),
        "{stdout}"
    );
    assert!(
        stdout.contains("Added 203.0.113.10/32 to safelist"),
        "{stdout}"
    );
    assert!(stdout.contains(HOST_NOTE), "{stdout}");
    assert!(stderr.is_empty(), "{stderr}");

    let (code, stdout, stderr) = run(&api, "json", "203.0.113.10/32").await;
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "withdrawn_mitigation_ids": [WITHDRAWN] })
    );
    assert!(stderr.contains(HOST_NOTE), "{stderr}");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_safelist_add_reports_partial_success() {
    let (api, server) = start_server().await;

    let (code, stdout, stderr) = run(&api, "table", "203.0.113.20/32").await;
    assert_eq!(code, Some(9), "{stderr}");
    assert!(
        stdout.contains(&format!("Withdrawn mitigation {WITHDRAWN}")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("Withdrawn mitigation {SECOND_WITHDRAWN}")),
        "{stdout}"
    );
    assert!(!stdout.contains("Added "), "{stdout}");
    assert!(
        stderr.contains(&format!("warning: {WITHDRAWAL_ERROR}")),
        "{stderr}"
    );
    assert!(stderr.contains(HOST_NOTE), "{stderr}");

    let (code, stdout, stderr) = run(&api, "json", "203.0.113.20/32").await;
    assert_eq!(code, Some(9), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "withdrawn_mitigation_ids": [WITHDRAWN, SECOND_WITHDRAWN],
            "withdrawal_error": WITHDRAWAL_ERROR,
        })
    );
    assert!(
        stderr.contains(&format!("warning: {WITHDRAWAL_ERROR}")),
        "{stderr}"
    );
    assert!(stderr.contains(HOST_NOTE), "{stderr}");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_safelist_add_treats_a_response_without_withdrawal_error_as_complete() {
    let (api, server) = start_server().await;

    let (code, stdout, stderr) = run(&api, "table", "203.0.113.30/32").await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("Added 203.0.113.30/32 to safelist"),
        "{stdout}"
    );
    assert!(stdout.contains(HOST_NOTE), "{stdout}");
    assert!(!stdout.contains("Withdrawn mitigation"), "{stdout}");
    assert!(stderr.is_empty(), "{stderr}");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_safelist_add_treats_an_empty_body_as_complete() {
    let (api, server) = start_server().await;

    for prefix in ["203.0.113.40/32", "203.0.113.41/32"] {
        let (code, stdout, stderr) = run(&api, "table", prefix).await;
        assert_eq!(code, Some(0), "{prefix}: {stderr}");
        assert!(
            stdout.contains(&format!("Added {prefix} to safelist")),
            "{prefix}: {stdout}"
        );
        assert!(stdout.contains(HOST_NOTE), "{prefix}: {stdout}");
        assert!(
            !stdout.contains("Withdrawn mitigation"),
            "{prefix}: {stdout}"
        );
        assert!(stderr.is_empty(), "{prefix}: {stderr}");

        let (code, stdout, stderr) = run(&api, "json", prefix).await;
        assert_eq!(code, Some(0), "{prefix}: {stderr}");
        assert!(stdout.is_empty(), "{prefix}: {stdout}");
        assert!(stderr.contains(HOST_NOTE), "{prefix}: {stderr}");
    }

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cli_safelist_add_says_a_malformed_body_may_follow_a_saved_entry() {
    let (api, server) = start_server().await;

    for prefix in ["203.0.113.50/32", "203.0.113.51/32"] {
        for format in ["table", "json"] {
            let (code, stdout, stderr) = run(&api, format, prefix).await;
            assert_eq!(code, Some(1), "{prefix} {format}: {stderr}");
            assert!(stdout.is_empty(), "{prefix} {format}: {stdout}");
            assert!(
                stderr.contains("parse error"),
                "{prefix} {format}: {stderr}"
            );
            assert!(
                stderr.contains("The safelist entry may be saved"),
                "{prefix} {format}: {stderr}"
            );
            assert!(
                stderr.contains("prefixdctl safelist list"),
                "{prefix} {format}: {stderr}"
            );
        }
    }

    server.abort();
    let _ = server.await;
}
