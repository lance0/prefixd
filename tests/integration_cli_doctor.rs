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

fn report_with(result: &str, rows: Value, watches: Option<Value>, uptime: Option<Value>) -> Router {
    let mut body = json!({"schema_version":1, "pop":"test-pop", "mode":"enforced", "backend":"rustbgpd", "leased_flowspec":true, "checked_at":"2026-12-21T00:00:00Z", "result":result, "checks":rows, "ignored":"seeded_detail"});
    if let Some(watches) = watches {
        body["detector_watches"] = watches;
    }
    if let Some(uptime) = uptime {
        body["uptime_seconds"] = uptime;
    }
    Router::new().route("/v1/doctor", get(move || async { Json(body) }))
}

/// A current controller with an explicit empty watch list.
fn report(result: &str, rows: Value) -> Router {
    report_with(result, rows, Some(json!([])), Some(json!(0)))
}

#[path = "common/cli_watch.rs"]
mod cli_watch;
use cli_watch::watch;

fn detector_check(source: &str, state: &str, reason: &str) -> Value {
    json!({
        "check": "detector_heartbeat",
        "source": source,
        "state": state,
        "reason": reason,
    })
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
async fn doctor_empty_roster_fails_and_points_to_router_guide() {
    let rows = json!([{"check":"roster","state":"fail","reason":"empty","count":0}]);
    let text = run(report("fail", rows.clone()), &["doctor"], 10).await;
    assert!(text.contains("fail roster count=0 empty"), "{text}");
    assert!(
        text.contains("No router is configured: the speaker has no BGP neighbor."),
        "{text}"
    );
    assert!(
        text.contains("docs/tutorials/quickstart.md#peer-with-a-router"),
        "{text}"
    );
    let json = run(report("fail", rows), &["-f", "json", "doctor"], 10).await;
    let body: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(body["result"], "fail");
    assert_eq!(body["checks"][0]["reason"], "empty");
    assert!(!json.contains("router-configuration"), "{json}");
}

#[tokio::test]
async fn doctor_detector_checks_cover_every_state_in_order() {
    let cases = [
        (
            watch(
                "alpha",
                60,
                Some(15),
                None,
                "waiting",
                "waiting",
                None,
                None,
            ),
            "unobserved",
            "detector_waiting",
        ),
        (
            watch(
                "bravo",
                90,
                Some(120),
                Some(12),
                "current",
                "current",
                Some(3),
                None,
            ),
            "pass",
            "detector_current",
        ),
        (
            watch(
                "charlie",
                90,
                Some(120),
                Some(12),
                "current",
                "not_monitored",
                None,
                None,
            ),
            "pass",
            "detector_current",
        ),
        (
            watch(
                "delta",
                90,
                Some(20),
                Some(5),
                "current",
                "waiting",
                None,
                None,
            ),
            "unobserved",
            "detector_traffic_waiting",
        ),
        (
            watch(
                "echo",
                60,
                Some(100),
                Some(65),
                "silent",
                "unobserved",
                None,
                None,
            ),
            "fail",
            "detector_silent",
        ),
        (
            watch(
                "foxtrot",
                60,
                Some(200),
                Some(5),
                "current",
                "stale",
                Some(130),
                None,
            ),
            "fail",
            "detector_traffic_stale",
        ),
        (
            watch(
                "hotel",
                90,
                None,
                None,
                "unknown",
                "unobserved",
                None,
                Some("standby"),
            ),
            "unobserved",
            "standby",
        ),
        (
            watch(
                "india",
                90,
                None,
                None,
                "unknown",
                "unobserved",
                None,
                Some("credential_store_unavailable"),
            ),
            "unobserved",
            "credential_store_unavailable",
        ),
        (
            watch(
                "juliet",
                90,
                None,
                None,
                "unknown",
                "unobserved",
                None,
                Some("fence_lost"),
            ),
            "unobserved",
            "fence_lost",
        ),
    ];
    let watches: Vec<Value> = cases.iter().map(|(watch, _, _)| watch.clone()).collect();
    let checks: Vec<Value> = cases
        .iter()
        .map(|(watch, state, reason)| {
            detector_check(watch["source"].as_str().unwrap(), state, reason)
        })
        .collect();
    let app = report_with(
        "fail",
        json!(checks),
        Some(json!(watches)),
        Some(json!(3600)),
    );
    let text = run(app.clone(), &["doctor"], 10).await;
    assert!(text.contains("Controller uptime: 3600s"), "{text}");
    assert!(text.contains("bravo: current, last heartbeat 12s ago, watched 120s, traffic current (age 3s), interval 90s"), "{text}");
    let mut positions = Vec::new();
    for (watch, state, reason) in &cases {
        let (state, reason) = (*state, *reason);
        let source = watch["source"].as_str().unwrap();
        let expected = format!("{state} detector_heartbeat {source} {reason}");
        let position = text
            .find(&expected)
            .unwrap_or_else(|| panic!("{expected}\n{text}"));
        positions.push(position);
    }
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
    let json = run(app, &["-f", "json", "doctor"], 10).await;
    let body: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(body["result"], "fail");
    assert_eq!(body["uptime_seconds"], json!(3600));
    let expected_watches: Vec<Value> = cases.iter().map(|(watch, _, _)| watch.clone()).collect();
    assert_eq!(body["detector_watches"], json!(expected_watches));
    let rows = body["checks"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .filter(|row| row["check"] == "detector_heartbeat")
            .count(),
        cases.len()
    );
    for (watch, state, reason) in &cases {
        let source = watch["source"].as_str().unwrap();
        let row = rows
            .iter()
            .find(|row| row["check"] == "detector_heartbeat" && row["source"] == source)
            .unwrap();
        assert_eq!(row["state"], *state);
        assert_eq!(row["reason"], *reason);
    }

    let waiting = report_with(
        "unobserved",
        json!([detector_check("alpha", "unobserved", "detector_waiting")]),
        Some(json!([watch(
            "alpha",
            60,
            Some(15),
            None,
            "waiting",
            "waiting",
            None,
            None
        )])),
        Some(json!(30)),
    );
    let text = run(waiting.clone(), &["doctor"], 11).await;
    assert!(
        text.contains("unobserved detector_heartbeat alpha detector_waiting"),
        "{text}"
    );
    let json = run(waiting, &["-f", "json", "doctor"], 11).await;
    assert_eq!(
        serde_json::from_str::<Value>(&json).unwrap()["result"],
        "unobserved"
    );

    let healthy = report_with(
        "pass",
        json!([detector_check("bravo", "pass", "detector_current")]),
        Some(json!([watch(
            "bravo",
            90,
            Some(120),
            Some(12),
            "current",
            "current",
            Some(3),
            None
        )])),
        Some(json!(30)),
    );
    let text = run(healthy, &["doctor"], 0).await;
    assert!(
        text.contains("pass detector_heartbeat bravo detector_current"),
        "{text}"
    );
}

#[tokio::test]
async fn doctor_missing_detector_watches_is_unobserved() {
    let legacy_pass = report_with(
        "pass",
        json!([{"check":"fence","state":"pass","reason":"active"}]),
        None,
        None,
    );
    let text = run(legacy_pass.clone(), &["doctor"], 11).await;
    assert!(text.contains("Controller uptime: unavailable"), "{text}");
    assert!(
        text.contains("unobserved detector_heartbeat - detector_unavailable"),
        "{text}"
    );
    let json = run(legacy_pass, &["-f", "json", "doctor"], 11).await;
    let body: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(body["result"], "unobserved");
    assert_eq!(body["detector_watches"], Value::Null);
    assert_eq!(body["uptime_seconds"], Value::Null);
    let added = body["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["check"] == "detector_heartbeat")
        .unwrap();
    assert_eq!(added["state"], "unobserved");
    assert_eq!(added["reason"], "detector_unavailable");
    assert!(added.get("source").is_none());

    // A failure still wins over the added unobserved check.
    let legacy_fail = report_with(
        "fail",
        json!([{"check":"lease","state":"fail","reason":"renewal_overdue"}]),
        None,
        None,
    );
    let json = run(legacy_fail, &["-f", "json", "doctor"], 10).await;
    let body: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(body["result"], "fail");
    assert!(body["checks"].as_array().unwrap().iter().any(|row| {
        row["check"] == "detector_heartbeat" && row["reason"] == "detector_unavailable"
    }));

    // An explicit empty list is off, not unavailable: no detector row is added.
    let off = report_with(
        "pass",
        json!([{"check":"fence","state":"pass","reason":"active"}]),
        Some(json!([])),
        Some(json!(12)),
    );
    let json = run(off, &["-f", "json", "doctor"], 0).await;
    let body: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(body["detector_watches"], json!([]));
    assert_eq!(body["uptime_seconds"], json!(12));
    assert!(
        !body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["check"] == "detector_heartbeat")
    );
}

#[tokio::test]
async fn doctor_rejects_inconsistent_detector_reports() {
    let waiting = watch(
        "alpha",
        60,
        Some(15),
        None,
        "waiting",
        "waiting",
        None,
        None,
    );
    let waiting_check = detector_check("alpha", "unobserved", "detector_waiting");
    let current = watch(
        "alpha",
        90,
        Some(120),
        Some(12),
        "current",
        "current",
        Some(3),
        None,
    );
    let current_check = detector_check("alpha", "pass", "detector_current");
    let long_source = "a".repeat(65);
    let cases = [
        (json!([waiting_check.clone()]), Some(json!([]))),
        (json!([]), Some(json!([waiting.clone()]))),
        (
            json!([detector_check("alpha", "pass", "detector_waiting")]),
            Some(json!([waiting.clone()])),
        ),
        (
            json!([detector_check("alpha", "unobserved", "detector_silent")]),
            Some(json!([waiting.clone()])),
        ),
        (
            json!([{"check":"detector_heartbeat","state":"unobserved","reason":"detector_waiting"}]),
            Some(json!([waiting.clone()])),
        ),
        (json!([waiting_check.clone()]), None),
        (
            json!([current_check.clone(), current_check.clone()]),
            Some(json!([current.clone()])),
        ),
        (
            json!([{"check":"fence","source":"alpha","state":"pass","reason":"active"}]),
            Some(json!([])),
        ),
        (
            json!([detector_check("Alpha", "pass", "detector_current")]),
            Some(json!([watch(
                "Alpha",
                90,
                Some(120),
                Some(12),
                "current",
                "current",
                Some(3),
                None
            )])),
        ),
        (
            json!([detector_check("alpha", "pass", "detector_current")]),
            Some(json!([watch(
                long_source.as_str(),
                90,
                Some(120),
                Some(12),
                "current",
                "current",
                Some(3),
                None
            )])),
        ),
        (
            json!([waiting_check.clone()]),
            Some(json!([watch(
                "alpha",
                60,
                Some(15),
                None,
                "future",
                "waiting",
                None,
                None
            )])),
        ),
        (
            json!([waiting_check.clone()]),
            Some(json!([
                waiting.clone(),
                watch("bravo", 60, Some(15), None, "current", "future", None, None),
            ])),
        ),
        (
            json!([current_check]),
            Some(json!([watch(
                "alpha",
                90,
                Some(120),
                Some(12),
                "current",
                "current",
                Some(3),
                Some("future"),
            )])),
        ),
        (json!([]), Some(json!("off"))),
    ];
    for (rows, watches) in cases {
        let app = report_with("pass", rows, watches, None);
        assert!(run(app, &["-f", "json", "doctor"], 1).await.is_empty());
    }
    let bad_result = report_with(
        "pass",
        json!([detector_check("alpha", "unobserved", "detector_waiting")]),
        Some(json!([waiting])),
        None,
    );
    assert!(run(bad_result, &["doctor"], 1).await.is_empty());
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
