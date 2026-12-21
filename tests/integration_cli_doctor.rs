use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
use serde_json::{Value, json};
use std::time::Duration;

async fn run(app: Router, args: &[&str], exit: i32) -> String {
    output(app, args, exit).await.0
}

/// Stdout and stderr. Fails on the wrong exit code or any seeded text.
async fn output(app: Router, args: &[&str], exit: i32) -> (String, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args(["--api", &format!("http://{addr}")])
            .args(args)
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    server.abort();
    let err = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(exit), "{err}");
    assert_eq!(err.is_empty(), exit == 0);
    assert!(!err.contains("seeded_"));
    (String::from_utf8(output.stdout).unwrap(), err)
}

fn report(result: &str, rows: Value) -> Router {
    let body = json!({"schema_version":1, "pop":"test-pop", "mode":"enforced", "backend":"rustbgpd", "leased_flowspec":true, "checked_at":"2026-12-21T00:00:00Z", "result":result, "checks":rows, "ignored":"seeded_detail"});
    Router::new().route("/v1/doctor", get(move || async { Json(body) }))
}

#[tokio::test]
async fn doctor_formats_and_result_precedence() {
    let ok = report(
        "pass",
        json!([{"check":"fence","state":"pass","reason":"active"}]),
    );
    let text = run(ok.clone(), &["doctor"], 0).await;
    assert!(text.contains("STATE CHECK SUBJECT REASON"));
    assert!(text.contains("pass fence - active"));
    let json = run(ok, &["-f", "json", "doctor"], 0).await;
    assert!(!json.contains("seeded_"));
    assert_eq!(
        serde_json::from_str::<Value>(&json).unwrap()["result"],
        "pass"
    );
    let unknown = json!({"check":"export","state":"unobserved","reason":"stale"});
    let failed = json!({"check":"speaker","state":"fail","reason":"read_failed"});
    for (rows, result, exit) in [
        (json!([unknown]), "unobserved", 11),
        (json!([unknown, failed]), "fail", 10),
    ] {
        let stdout = run(report(result, rows), &["doctor", "--format", "json"], exit).await;
        assert_eq!(
            serde_json::from_str::<Value>(&stdout).unwrap()["result"],
            result
        );
    }
}

#[tokio::test]
async fn doctor_lease_rows_keep_failure_and_incomplete_exit_categories() {
    for (row, result, exit, expected) in [
        (
            json!({"check":"lease","state":"unobserved","reason":"estimate_lapsed"}),
            "unobserved",
            11,
            "unobserved lease - estimate_lapsed",
        ),
        (
            json!({"check":"lease","state":"fail","reason":"renewal_overdue"}),
            "fail",
            10,
            "fail lease - renewal_overdue",
        ),
        (
            json!({"check":"lease","state":"fail","reason":"read_failed"}),
            "fail",
            10,
            "fail lease - read_failed",
        ),
        (
            json!({"check":"lease","state":"fail","reason":"timeout"}),
            "fail",
            10,
            "fail lease - timeout",
        ),
        (
            json!({"check":"lease","state":"unobserved","reason":"unsupported"}),
            "unobserved",
            11,
            "unobserved lease - unsupported",
        ),
        (
            json!({"check":"lease","state":"fail","reason":"expired"}),
            "fail",
            10,
            "fail lease - expired",
        ),
    ] {
        let text = run(report(result, json!([row.clone()])), &["doctor"], exit).await;
        assert!(text.contains(expected), "{text}");
        let stdout = run(
            report(result, json!([row])),
            &["-f", "json", "doctor"],
            exit,
        )
        .await;
        assert_eq!(
            serde_json::from_str::<Value>(&stdout).unwrap()["result"],
            result
        );
    }
    let text = run(
        report(
            "pass",
            json!([{"check":"lease","state":"pass","reason":"live"}]),
        ),
        &["doctor"],
        0,
    )
    .await;
    assert!(text.contains("pass lease - live"), "{text}");
}

#[tokio::test]
async fn doctor_expected_peers_compare_scope_not_session_state() {
    let scope = |state, reason| json!({"check":"scope", "peer":"192.0.2.1", "family":"ipv4_flowspec", "state":state, "reason":reason});
    for (row, result, reason, exit) in [
        (scope("pass", "intended"), "pass", "intended", 0),
        (
            scope("pass", "not_configured"),
            "pass",
            "not_configured",
            10,
        ),
        (
            scope("unobserved", "scope_unread"),
            "unobserved",
            "scope_unread",
            11,
        ),
        (
            json!({"check":"peer","peer":"192.0.2.1","state":"unobserved","reason":"admin_disabled"}),
            "unobserved",
            "admin_disabled",
            10,
        ),
        (
            json!({"check":"roster","state":"unobserved","reason":"unsupported"}),
            "unobserved",
            "unsupported",
            11,
        ),
    ] {
        let stdout = run(
            report(result, json!([row])),
            &[
                "-f",
                "json",
                "doctor",
                "--expect-peer",
                "192.0.2.1=ipv4_flowspec",
            ],
            exit,
        )
        .await;
        let body: Value = serde_json::from_str(&stdout).unwrap();
        let expected = body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["check"] == "expected_peer")
            .unwrap();
        assert_eq!(expected["reason"], reason);
    }
    let text = run(
        report("pass", json!([scope("pass", "intended")])),
        &[
            "doctor",
            "--expect-peer",
            "192.0.2.1=ipv4_flowspec",
            "--expect-peer",
            "2001:db8::1=l3vpn_ipv6_flowspec",
        ],
        10,
    )
    .await;
    assert!(text.contains("fail expected_peer 2001:db8::1 l3vpn_ipv6_flowspec missing"));
    assert!(text.contains("pass expected_peer 192.0.2.1 ipv4_flowspec intended"));
}

#[tokio::test]
async fn doctor_peer_admin_state_is_additive_and_preserves_expectations() {
    let rows = json!([
        {"check":"peer","peer":"192.0.2.1","state":"pass","reason":"established","admin_state":"enabled"},
        {"check":"peer","peer":"192.0.2.2","state":"unobserved","reason":"admin_disabled","admin_state":"operator_disabled"},
        {"check":"peer","peer":"192.0.2.3","state":"fail","reason":"max_prefix_latched","admin_state":"max_prefix_latched"}
    ]);
    let app = report("fail", rows);
    let text = run(app.clone(), &["doctor"], 10).await;
    assert!(
        text.contains("pass peer 192.0.2.1 admin_state=enabled established"),
        "{text}"
    );
    assert!(
        text.contains("unobserved peer 192.0.2.2 admin_state=operator_disabled admin_disabled"),
        "{text}"
    );
    assert!(
        text.contains("fail peer 192.0.2.3 admin_state=max_prefix_latched max_prefix_latched"),
        "{text}"
    );
    let json = run(app, &["-f", "json", "doctor"], 10).await;
    let body: Value = serde_json::from_str(&json).unwrap();
    let peer = |name: &str| {
        body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["check"] == "peer" && row["peer"] == name)
            .unwrap()
    };
    assert_eq!(peer("192.0.2.1")["admin_state"], "enabled");
    assert_eq!(peer("192.0.2.2")["admin_state"], "operator_disabled");
    assert_eq!(peer("192.0.2.2")["reason"], "admin_disabled");
    assert_eq!(peer("192.0.2.3")["admin_state"], "max_prefix_latched");

    // A peer expectation still compares scope/reason, exits 10 here for the
    // disabled peer, and leaves the reported admin state readable.
    let text = run(
        report(
            "unobserved",
            json!([
                {"check":"peer","peer":"192.0.2.2","state":"unobserved","reason":"admin_disabled","admin_state":"operator_disabled"}
            ]),
        ),
        &[
            "doctor",
            "--expect-peer",
            "192.0.2.2=ipv4_flowspec",
        ],
        10,
    )
    .await;
    assert!(
        text.contains("unobserved peer 192.0.2.2 admin_state=operator_disabled admin_disabled"),
        "{text}"
    );
    assert!(
        text.contains("fail expected_peer 192.0.2.2 ipv4_flowspec admin_disabled"),
        "{text}"
    );

    // Older controllers omit admin_state; the table and JSON stay unchanged.
    let legacy = report(
        "pass",
        json!([{"check":"peer","peer":"192.0.2.1","state":"pass","reason":"established"}]),
    );
    let text = run(legacy.clone(), &["doctor"], 0).await;
    assert_eq!(text.matches("admin_state").count(), 0, "{text}");
    let json = run(legacy, &["-f", "json", "doctor"], 0).await;
    let body: Value = serde_json::from_str(&json).unwrap();
    assert!(body["checks"][0].get("admin_state").is_none());
}

#[tokio::test]
async fn doctor_rejects_unsafe_admin_state_values() {
    for rows in [
        json!([{"check":"peer","peer":"192.0.2.1","state":"pass","reason":"established","admin_state":"operator_disabled\nseeded_next"}]),
        json!([{"check":"peer","peer":"192.0.2.1","state":"pass","reason":"established","admin_state":"operator\u{1b}[31m"}]),
        json!([{"check":"scope","peer":"192.0.2.1","family":"ipv4_flowspec","state":"pass","reason":"intended","admin_state":"operator_disabled"}]),
    ] {
        assert!(
            run(report("pass", rows.clone()), &["doctor"], 1)
                .await
                .is_empty()
        );
        assert!(
            run(report("pass", rows), &["-f", "json", "doctor"], 1)
                .await
                .is_empty()
        );
    }
}

#[tokio::test]
async fn doctor_accepts_adapter_interface_names_in_roster_and_expectations() {
    let names = ["interface:wan+1", "fe80::1%uplink@1", "interface:wan=1"];
    let rows = names.map(|peer| json!({"check":"scope","peer":peer,"family":"ipv6_flowspec","state":"pass","reason":"intended"}));
    let text = run(
        report("pass", json!(rows)),
        &[
            "doctor",
            "--expect-peer",
            "interface:wan+1=ipv6_flowspec",
            "--expect-peer",
            "fe80::1%uplink@1=ipv6_flowspec",
            "--expect-peer",
            "interface:wan=1=ipv6_flowspec",
        ],
        0,
    )
    .await;
    for name in names {
        assert!(
            text.contains(&format!("pass expected_peer {name} ipv6_flowspec intended")),
            "{text}"
        );
    }
}

#[tokio::test]
async fn doctor_no_report_preserves_cli_errors() {
    for (status, code) in [
        (200, 1),
        (400, 6),
        (401, 4),
        (403, 4),
        (404, 5),
        (422, 6),
        (500, 1),
        (503, 1),
    ] {
        let app = Router::new().route(
            "/v1/doctor",
            get(move || async move { (StatusCode::from_u16(status).unwrap(), "seeded_body") }),
        );
        assert!(run(app, &["doctor"], code).await.is_empty());
    }
    assert!(
        run(report("pass", json!([])), &["doctor"], 1)
            .await
            .is_empty()
    );
    assert!(
        run(
            Router::new(),
            &["doctor", "--expect-peer", "192.0.2.1=unicast"],
            2
        )
        .await
        .is_empty()
    );
    let app = Router::new().route(
        "/v1/doctor",
        get(|| async {
            axum::body::Body::from_stream(futures_util::stream::once(async {
                Err::<String, _>(std::io::Error::other("seeded_failure"))
            }))
        }),
    );
    assert!(run(app, &["doctor"], 3).await.is_empty());
}

/// Only a bare response or a matching auth code earns the credential hint.
/// Doctor never prints the body, coded or not.
#[tokio::test]
async fn doctor_auth_hint_follows_the_error_code() {
    let hint = "no API token or session cookie was sent";
    let denied = "permission denied";
    for (status, body, shown, hidden) in [
        (401, None, hint, ""),
        (
            401,
            Some(json!({"code": "invalid_token", "error": "seeded_text"})),
            hint,
            "",
        ),
        (
            401,
            Some(json!({"code": "conflict", "error": "seeded_text"})),
            "401 Unauthorized: unknown error",
            hint,
        ),
        (
            401,
            Some(json!({"error": "seeded_text"})),
            "401 Unauthorized: unknown error",
            hint,
        ),
        (403, None, denied, ""),
        (
            403,
            Some(json!({"code": "forbidden", "error": "seeded_text"})),
            denied,
            "",
        ),
        (
            403,
            Some(json!({"code": "not_found", "error": "seeded_text"})),
            "403 Forbidden: unknown error",
            denied,
        ),
    ] {
        let app = Router::new().route(
            "/v1/doctor",
            get(move || async move {
                let status = StatusCode::from_u16(status).unwrap();
                match body {
                    Some(body) => (status, Json(body)).into_response(),
                    None => (status, "seeded_body").into_response(),
                }
            }),
        );
        let (out, err) = output(app, &["doctor"], 4).await;
        assert!(out.is_empty());
        assert!(err.contains(shown), "{status} {err}");
        assert!(hidden.is_empty() || !err.contains(hidden), "{status} {err}");
    }
}
