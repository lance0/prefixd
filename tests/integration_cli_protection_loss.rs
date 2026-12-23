#![forbid(unsafe_code)]

use axum::{
    Json, Router,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DIGEST: &str = "sha256:abc'def";
const UNSAFE_DIGEST: &str = "d'$(printf INJECTED)";
const SAFELIST_WITHDRAWN: &str = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";

fn impact() -> Value {
    json!({
        "ipv4": {
            "addresses_added": "18446744073709551616",
            "addresses_removed": "65536",
            "customers_added": 2,
            "customers_removed": 3
        },
        "ipv6": {
            "addresses_added": "0",
            "addresses_removed": "340282366920938463463374607431768211456",
            "customers_added": 0,
            "customers_removed": 1
        },
        "customers": [
            { "id": "cust-1", "name": "Alice" },
            { "id": "cust-2", "name": "Bob \u{1b}[31m" }
        ],
        "omitted": 4
    })
}

fn refusal_body(digest: &str) -> Value {
    json!({
        "code": "protection_loss_unconfirmed",
        "error": "protection loss requires confirmation; nothing was saved",
        "details": {
            "digest": digest,
            "reason": "customer_loss",
            "stale": false,
            "impact": impact()
        }
    })
}

fn refusal_with_reason(reason: &str, stale: bool) -> Value {
    let mut body = refusal_body(DIGEST);
    body["details"]["reason"] = json!(reason);
    body["details"]["stale"] = json!(stale);
    body
}

fn reload_success() -> Value {
    json!({
        "reloaded": ["inventory", "playbooks"],
        "protection": impact(),
        "restart_required": [],
        "observe_switches": [],
        "observe_switches_incomplete": false,
        "timestamp": "2026-12-22T12:00:00Z"
    })
}

async fn start_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (api, server)
}

async fn run_cli(api: &str, args: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String, String) {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
    command
        .args(["--api", api])
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .env_remove("PREFIXD_API")
        .env_remove("PREFIXD_API_TOKEN")
        .env_remove("PREFIXD_TOKEN")
        .env_remove("PREFIXD_TOKEN_FILE")
        .env_remove("PREFIXD_SESSION_COOKIE");
    for (name, value) in env {
        command.env(name, value);
    }
    let output = tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .unwrap()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn retry_command(stderr: &str) -> String {
    stderr
        .split_once("Confirm the exact change with:\n")
        .unwrap_or_else(|| panic!("no retry command on stderr: {stderr}"))
        .1
        .trim_end()
        .to_string()
}

async fn execute_retry_command(command: &str) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let args_file = dir.path().join("args");
    let script = dir.path().join("prefixdctl");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARGS_FILE\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new("sh")
            .arg("-c")
            .arg(command)
            .env("PATH", path)
            .env("ARGS_FILE", &args_file)
            .stdin(std::process::Stdio::null())
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read_to_string(&args_file)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn assert_human_impact(text: &str) {
    assert!(
        text.contains(
            "Protection IPv4: addresses added 18446744073709551616, removed 65536; customers added 2, removed 3"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "Protection IPv6: addresses added 0, removed 340282366920938463463374607431768211456; customers added 0, removed 1"
        ),
        "{text}"
    );
    assert!(text.contains("Alice (cust-1)"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(text.contains("Bob \\u{1b}[31m (cust-2)"), "{text}");
    assert!(text.contains("Affected customers omitted: 4"), "{text}");
}

#[tokio::test]
async fn reload_refusal_reports_impact_and_the_exact_confirming_command() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let app = Router::new().fallback(move |Json(body): Json<Value>| {
        let recorded = recorded.clone();
        async move {
            recorded.lock().unwrap().push(body);
            (StatusCode::CONFLICT, Json(refusal_body(DIGEST)))
        }
    });
    let (api, server) = start_server(app).await;

    let token = "prefixd_cli_protection_loss_secret_token";
    let (code, stdout, stderr) = run_cli(
        &api,
        &["--token", token, "--format", "table", "reload"],
        &[],
    )
    .await;
    assert_eq!(code, Some(12), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("409 Conflict"), "{stderr}");
    assert!(
        stderr.contains("Reason: the change removes all protected addresses for a customer"),
        "{stderr}"
    );
    assert_human_impact(&stderr);
    assert!(
        stderr.contains("Confirm the exact change with:"),
        "{stderr}"
    );
    assert!(
        stderr.contains("To apply the other edits instead, restore inventory.yaml and reload."),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "prefixdctl --api '{api}' reload --confirm-protection-loss 'sha256:abc'\\''def'"
        )),
        "{stderr}"
    );
    assert!(!stderr.contains(token), "{stderr}");
    assert!(!stdout.contains(token), "{stdout}");
    assert_eq!(*requests.lock().unwrap(), vec![json!({})]);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn reload_refusal_in_json_keeps_the_refusal_body_on_stdout() {
    let app =
        Router::new().fallback(|| async { (StatusCode::CONFLICT, Json(refusal_body(DIGEST))) });
    let (api, server) = start_server(app).await;

    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "reload"], &[]).await;
    assert_eq!(code, Some(12), "{stderr}");
    let refused: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(refused, refusal_body(DIGEST));
    assert_eq!(
        refused["details"]["impact"]["ipv4"]["addresses_added"],
        "18446744073709551616"
    );
    assert!(
        stderr.contains("Confirm the exact change with:"),
        "{stderr}"
    );
    assert!(
        stderr.contains("To apply the other edits instead, restore inventory.yaml and reload."),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "prefixdctl --api '{api}' --format json reload --confirm-protection-loss 'sha256:abc'\\''def'"
        )),
        "{stderr}"
    );

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn refusals_never_repeat_tokens_cookies_or_endpoint_credentials() {
    let app =
        Router::new().fallback(|| async { (StatusCode::CONFLICT, Json(refusal_body(DIGEST))) });
    let (api, server) = start_server(app).await;
    let host = api.trim_start_matches("http://");
    let with_userinfo = format!("http://operator:url-secret@{host}");
    let token_secret = "prefixd_cli_protection_loss_secret_token";
    let cookie_secret = "session=cookie-secret-value";

    for (endpoint, args, secret) in [
        (&api, vec!["--token", token_secret, "reload"], token_secret),
        (
            &api,
            vec!["--session-cookie", cookie_secret, "reload"],
            cookie_secret,
        ),
        (&with_userinfo, vec!["reload"], "url-secret"),
    ] {
        let (code, stdout, stderr) = run_cli(endpoint, &args, &[]).await;
        assert_eq!(code, Some(12), "{endpoint}: {stderr}");
        assert!(!stdout.contains(secret), "{endpoint}: {stdout}");
        assert!(!stderr.contains(secret), "{endpoint}: {stderr}");
        assert!(
            stderr.contains(&format!("prefixdctl --api '{api}' reload")),
            "{endpoint}: {stderr}"
        );
        assert!(!stderr.contains("http://operator"), "{stderr}");
    }

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn safelist_add_refusal_and_confirmed_retry_carry_the_original_arguments() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let app = Router::new().route(
        "/v1/safelist",
        post(move |Json(body): Json<Value>| {
            let recorded = recorded.clone();
            async move {
                recorded.lock().unwrap().push(body.clone());
                let confirmed = body["confirm_protection_loss"] == json!(DIGEST);
                if confirmed {
                    (
                        StatusCode::CREATED,
                        Json(json!({ "withdrawn_mitigation_ids": [SAFELIST_WITHDRAWN] })),
                    )
                        .into_response()
                } else {
                    (StatusCode::CONFLICT, Json(refusal_body(DIGEST))).into_response()
                }
            }
        }),
    );
    let (api, server) = start_server(app).await;
    for prefix in ["0.0.0.0/0", "::/0"] {
        requests.lock().unwrap().clear();
        let reason = "router 'loop' $(id)";

        let (code, stdout, stderr) = run_cli(
            &api,
            &[
                "--format", "table", "safelist", "add", prefix, "--reason", reason,
            ],
            &[],
        )
        .await;
        assert_eq!(code, Some(12), "{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
        assert_human_impact(&stderr);
        assert!(
            !stderr.contains("restore inventory.yaml"),
            "only a reload refusal names the restore path: {stderr}"
        );
        assert_eq!(
            retry_command(&stderr),
            format!(
                "prefixdctl --api '{api}' safelist add '{prefix}' --reason 'router '\\''loop'\\'' $(id)' --confirm-protection-loss 'sha256:abc'\\''def'"
            )
        );
        assert_eq!(
            *requests.lock().unwrap(),
            vec![json!({ "prefix": prefix, "reason": reason })]
        );

        let (code, stdout, stderr) = run_cli(
            &api,
            &[
                "--format",
                "table",
                "safelist",
                "add",
                prefix,
                "--reason",
                reason,
                "--confirm-protection-loss",
                DIGEST,
            ],
            &[],
        )
        .await;
        assert_eq!(code, Some(0), "{stderr}");
        assert!(
            stdout.contains(&format!("Withdrawn mitigation {SAFELIST_WITHDRAWN}")),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("Added {prefix} to safelist")),
            "{stdout}"
        );
        assert!(
            stdout.contains("Covered host FlowSpec rules are not withdrawn."),
            "{stdout}"
        );
        assert!(stderr.is_empty(), "{stderr}");
        assert_eq!(
            *requests.lock().unwrap(),
            vec![
                json!({ "prefix": prefix, "reason": reason }),
                json!({
                    "prefix": prefix,
                    "reason": reason,
                    "confirm_protection_loss": DIGEST
                })
            ]
        );
    }
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn printed_retry_commands_run_with_shell_metacharacters_intact() {
    let app = Router::new().fallback(|| async {
        (
            StatusCode::CONFLICT,
            Json(json!({
                "code": "protection_loss_unconfirmed",
                "error": "protection loss requires confirmation",
                "details": {
                    "digest": UNSAFE_DIGEST,
                    "reason": "broad safelist entry",
                    "impact": impact()
                }
            })),
        )
    });
    let (api, server) = start_server(app).await;
    // Keep the endpoint connected to the mock while giving it shell metacharacters.
    let endpoint = format!("{api}?a=1&b=2");

    let (code, _, stderr) = run_cli(&endpoint, &["--format", "json", "reload"], &[]).await;
    assert_eq!(code, Some(12), "{stderr}");
    let command = retry_command(&stderr);
    assert_eq!(
        execute_retry_command(&command).await,
        vec![
            "--api".to_string(),
            endpoint.clone(),
            "--format".to_string(),
            "json".to_string(),
            "reload".to_string(),
            "--confirm-protection-loss".to_string(),
            UNSAFE_DIGEST.to_string(),
        ]
    );

    let prefix = "203.0.113.0/24 ' $(printf PWNED) ;";
    for unsafe_reason in ["router \u{1b}[31m", "line\nbreak", "hidden\u{202e}text"] {
        let (code, stdout, stderr) = run_cli(
            &api,
            &[
                "--format",
                "json",
                "safelist",
                "add",
                "203.0.113.0/24",
                "--reason",
                unsafe_reason,
            ],
            &[],
        )
        .await;
        assert_eq!(code, Some(12), "{stderr}");
        assert!(stderr.contains("Retry command withheld"), "{stderr}");
        assert!(
            !stderr.contains(unsafe_reason) && !stderr.contains("prefixdctl --api"),
            "{stderr}"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&stdout).unwrap()["details"]["digest"],
            UNSAFE_DIGEST
        );
    }
    let reason = "router $(printf PWNED) 'loop' \"quote\"";
    let (code, _, stderr) = run_cli(
        &api,
        &[
            "--format", "json", "safelist", "add", prefix, "--reason", reason,
        ],
        &[],
    )
    .await;
    assert_eq!(code, Some(12), "{stderr}");
    let command = retry_command(&stderr);
    assert_eq!(
        execute_retry_command(&command).await,
        vec![
            "--api".to_string(),
            api.clone(),
            "--format".to_string(),
            "json".to_string(),
            "safelist".to_string(),
            "add".to_string(),
            prefix.to_string(),
            "--reason".to_string(),
            reason.to_string(),
            "--confirm-protection-loss".to_string(),
            UNSAFE_DIGEST.to_string(),
        ]
    );

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn reload_success_prints_protection_impact_and_sends_confirmation() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let app = Router::new().route(
        "/v1/config/reload",
        post(move |Json(body): Json<Value>| {
            let recorded = recorded.clone();
            async move {
                recorded.lock().unwrap().push(body);
                (StatusCode::OK, Json(reload_success()))
            }
        }),
    );
    let (api, server) = start_server(app).await;

    let (code, stdout, stderr) = run_cli(&api, &["--format", "table", "reload"], &[]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("Reloaded: inventory, playbooks"),
        "{stdout}"
    );
    assert_human_impact(&stdout);
    assert!(
        stdout.contains("Timestamp: 2026-12-22T12:00:00Z"),
        "{stdout}"
    );
    assert_eq!(*requests.lock().unwrap(), vec![json!({})]);

    let (code, stdout, stderr) = run_cli(
        &api,
        &[
            "--format",
            "json",
            "reload",
            "--confirm-protection-loss",
            DIGEST,
        ],
        &[],
    )
    .await;
    assert_eq!(code, Some(0), "{stderr}");
    let confirmed: Value = serde_json::from_str(&stdout).unwrap();
    let mut expected = reload_success();
    // The CLI omits an empty switch list from JSON output.
    expected.as_object_mut().unwrap().remove("observe_switches");
    assert_eq!(confirmed, expected);
    assert_eq!(
        *requests.lock().unwrap(),
        vec![json!({}), json!({ "confirm_protection_loss": DIGEST })]
    );

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn reload_tolerates_an_older_controller_without_protection_impact() {
    let app = Router::new().route(
        "/v1/config/reload",
        post(|| async {
            Json(json!({
                "reloaded": ["inventory"],
                "restart_required": [],
                "observe_switches": [],
                "observe_switches_incomplete": false,
                "timestamp": "2026-12-22T12:00:00Z"
            }))
        }),
    );
    let (api, server) = start_server(app).await;

    let (code, stdout, stderr) = run_cli(&api, &["--format", "table", "reload"], &[]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("Reloaded: inventory"), "{stdout}");
    assert!(!stdout.contains("Protection IPv4:"), "{stdout}");

    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "reload"], &[]).await;
    assert_eq!(code, Some(0), "{stderr}");
    let value: Value = serde_json::from_str(&stdout).unwrap();
    assert!(value.get("protection").is_none(), "{stdout}");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn reload_ignores_or_refuses_malformed_protection_loss_answers() {
    // Wrong code on 409 keeps the ordinary failure and exit code 1.
    let app = Router::new().fallback(|| async {
        (
            StatusCode::CONFLICT,
            Json(json!({
                "code": "conflict_config_revision",
                "error": "configuration file changed"
            })),
        )
    });
    let (api, server) = start_server(app).await;
    let (code, stdout, stderr) = run_cli(&api, &["--format", "table", "reload"], &[]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(!stderr.contains("Confirm the exact change"), "{stderr}");
    server.abort();
    let _ = server.await;

    // The protection-loss code with incomplete details stays an ordinary 409 failure.
    for body in [
        json!({
            "code": "protection_loss_unconfirmed",
            "error": "protection loss requires confirmation",
            "details": {
                "digest": DIGEST,
                "reason": "missing impact"
            }
        }),
        json!({
            "code": "protection_loss_unconfirmed",
            "error": "protection loss requires confirmation",
            "details": {
                "digest": "",
                "reason": "empty digest",
                "impact": impact()
            }
        }),
        json!({
            "code": "protection_loss_unconfirmed",
            "error": "protection loss requires confirmation",
            "details": {
                "digest": DIGEST,
                "reason": "missing impact field",
                "impact": {
                    "ipv4": { "addresses_added": "0" },
                    "ipv6": impact()["ipv6"].clone(),
                    "customers": [],
                    "omitted": 0
                }
            }
        }),
        json!({
            "code": "protection_loss_unconfirmed",
            "error": "protection loss requires confirmation",
            "details": {
                "digest": DIGEST,
                "reason": "whole_prefix",
                "stale": "yes",
                "impact": impact()
            }
        }),
        json!({
            "code": "protection_loss_unconfirmed",
            "error": "protection loss requires confirmation",
            "details": {
                "digest": DIGEST,
                "stale": false,
                "impact": impact()
            }
        }),
    ] {
        let app = Router::new().fallback(move || {
            let body = body.clone();
            async move { (StatusCode::CONFLICT, Json(body)) }
        });
        let (api, server) = start_server(app).await;
        for format in ["table", "json"] {
            let (code, stdout, stderr) = run_cli(&api, &["--format", format, "reload"], &[]).await;
            assert_eq!(code, Some(1), "{format}: {stderr}");
            assert!(stdout.is_empty(), "{format}: {stdout}");
            assert!(
                !stderr.contains("Confirm the exact change"),
                "{format}: {stderr}"
            );
            assert!(stderr.contains("409 Conflict"), "{format}: {stderr}");
        }
        server.abort();
        let _ = server.await;
    }

    // A 200 response whose protection impact lacks a required field is unreadable.
    let app = Router::new().route(
        "/v1/config/reload",
        post(|| async {
            Json(json!({
                "reloaded": ["inventory"],
                "protection": {
                    "ipv4": { "addresses_added": "0" },
                    "ipv6": impact()["ipv6"].clone(),
                    "customers": [],
                    "omitted": 0
                },
                "restart_required": [],
                "observe_switches": [],
                "observe_switches_incomplete": false,
                "timestamp": "2026-12-22T12:00:00Z"
            }))
        }),
    );
    let (api, server) = start_server(app).await;
    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "reload"], &[]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("parse error"), "{stderr}");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn status_prints_protection_warnings_escaping_them_and_keeps_null_json() {
    let cases = [
        (
            "warnings",
            Some(json!([
                "inventory is empty: no customer addresses are eligible for new bans",
                "bad \u{1b}[31m warning\nline"
            ])),
            vec![
                "Protection warning: inventory is empty: no customer addresses are eligible for new bans",
                "Protection warning: bad \\u{1b}[31m warning\\nline",
            ],
        ),
        ("empty", Some(json!([])), Vec::new()),
        (
            "null",
            Some(Value::Null),
            vec!["Protection warning: unknown"],
        ),
        ("omitted", None, vec!["Protection warning: unknown"]),
    ];

    for (label, field, expected_lines) in cases {
        let mut health = json!({
            "status": "healthy",
            "bgp_sessions": {},
            "active_mitigations": 0,
            "database": "connected",
            "gobgp": { "status": "connected" },
            "playbook_ttl_warnings": ["playbook test uses a TTL outside the running limits"]
        });
        if let Some(field) = &field {
            health["protection_warnings"] = field.clone();
        }
        let health_for_route = health.clone();
        let app = Router::new()
            .route(
                "/v1/health/detail",
                get(move || {
                    let health = health_for_route.clone();
                    async move { Json(health) }
                }),
            )
            .route(
                "/v1/config/settings",
                get(|| async { Json(json!({"settings": {"mode": "enforced"}})) }),
            );
        let (api, server) = start_server(app).await;

        let (code, stdout, stderr) = run_cli(&api, &["status"], &[]).await;
        assert_eq!(code, Some(0), "{label}: {stderr}");
        assert!(stderr.is_empty(), "{label}: {stderr}");
        assert!(
            stdout.contains(
                "Playbook TTL warning: playbook test uses a TTL outside the running limits"
            ),
            "{label}: {stdout}"
        );
        for line in &expected_lines {
            assert!(stdout.contains(*line), "{label}: {stdout}");
        }
        if expected_lines.is_empty() {
            assert!(!stdout.contains("Protection warning:"), "{label}: {stdout}");
        }
        assert!(!stdout.contains('\u{1b}'), "{label}: {stdout}");

        let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "status"], &[]).await;
        assert_eq!(code, Some(0), "{label}: {stderr}");
        let value: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            value.get("protection_warnings"),
            Some(field.as_ref().unwrap_or(&Value::Null)),
            "{label}: {stdout}"
        );
        assert_eq!(
            value["playbook_ttl_warnings"],
            json!(["playbook test uses a TTL outside the running limits"]),
            "{label}: {stdout}"
        );

        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn protection_loss_reasons_and_stale_flag_are_both_shown_without_override() {
    let cases = [
        (
            "whole_prefix",
            false,
            "Reason: the exemption covers a default route, a whole customer prefix or all customer assets in one address family",
        ),
        (
            "empty_inventory",
            true,
            "Reason: the previous approval no longer matches; the inventory is now empty",
        ),
        (
            "coverage_loss",
            false,
            "Reason: at least 10% of eligible addresses or customers in one address family would lose protection",
        ),
        (
            "customer_loss",
            true,
            "Reason: the previous approval no longer matches; the change removes all protected addresses for a customer",
        ),
        (
            "change_no_longer_risky",
            true,
            "Reason: the previous approval no longer matches; the proposal now falls below the review thresholds",
        ),
    ];

    for (reason, stale, expected) in cases {
        let body = refusal_with_reason(reason, stale);
        let body_for_route = body.clone();
        let app = Router::new().fallback(move || {
            let body = body_for_route.clone();
            async move { (StatusCode::CONFLICT, Json(body)) }
        });
        let (api, server) = start_server(app).await;

        let (code, stdout, stderr) = run_cli(&api, &["--format", "table", "reload"], &[]).await;
        assert_eq!(code, Some(12), "{reason}: {stderr}");
        assert!(stdout.is_empty(), "{reason}: {stdout}");
        assert!(stderr.contains(expected), "{reason}: {stderr}");
        assert!(
            stderr.contains("To apply the other edits instead, restore inventory.yaml and reload."),
            "{reason}: {stderr}"
        );

        let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "reload"], &[]).await;
        assert_eq!(code, Some(12), "{reason}: {stderr}");
        let refused: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(refused, body, "{reason}: {stdout}");
        assert_eq!(refused["details"]["reason"], json!(reason), "{reason}");
        assert!(stderr.contains(expected), "{reason}: {stderr}");

        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn protection_loss_refusal_escapes_unknown_reason_text_on_stderr() {
    let body = refusal_with_reason("custom \u{1b}[31m\nreason", false);
    let body_for_route = body.clone();
    let app = Router::new().fallback(move || {
        let body = body_for_route.clone();
        async move { (StatusCode::CONFLICT, Json(body)) }
    });
    let (api, server) = start_server(app).await;

    let (code, stdout, stderr) = run_cli(&api, &["reload"], &[]).await;
    assert_eq!(code, Some(12), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("Reason: custom \\u{1b}[31m\\nreason"),
        "{stderr}"
    );
    assert!(!stderr.contains('\u{1b}'), "{stderr}");

    let (code, stdout, stderr) = run_cli(&api, &["--format", "json", "reload"], &[]).await;
    assert_eq!(code, Some(12), "{stderr}");
    let refused: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(refused, body, "{stdout}");
    assert!(!stderr.contains('\u{1b}'), "{stderr}");

    server.abort();
    let _ = server.await;
}
