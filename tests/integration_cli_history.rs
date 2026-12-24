//! `prefixdctl` listings: paging, filters, and how each one fails.
#![forbid(unsafe_code)]

use axum::{
    Json, Router,
    extract::{Query, RawQuery},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "history-test-token";
const GROUP: &str = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d";

/// Command words, API path and the key that holds the rows.
const LISTINGS: [(&str, &str, &str); 4] = [
    ("events", "/v1/events", "events"),
    ("audit", "/v1/audit", "entries"),
    ("signal-groups", "/v1/signal-groups", "groups"),
    ("mitigations", "/v1/mitigations", "mitigations"),
];

fn cli(api: &str, args: &[&str]) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
    command
        .args(["--api", api, "--token", TOKEN])
        .args(args)
        .env_remove("PREFIXD_TOKEN")
        .env_remove("PREFIXD_TOKEN_FILE")
        .env_remove("PREFIXD_SESSION_COOKIE")
        .env_remove("PREFIXD_API_TOKEN")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    api
}

/// Runs the CLI and checks that the token never appears in what it prints.
async fn run(api: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let output = tokio::time::timeout(Duration::from_secs(15), cli(api, args).output())
        .await
        .expect("prefixdctl finishes")
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stdout.contains(TOKEN), "{stdout}");
    assert!(!stderr.contains(TOKEN), "{stderr}");
    (output.status.code(), stdout, stderr)
}

#[tokio::test]
async fn inventory_coverage_reports_only_the_missing_union() {
    let inventory = json!({"customers": [
        {"prefixes": ["192.0.2.0/25", "198.51.100.0/24", "2001:db8::/33"]},
        {"prefixes": ["192.0.2.128/25", "198.51.100.0/25", "198.51.100.0/24"]}
    ]});
    let api =
        serve(Router::new().route("/v1/config/inventory", get(async move || Json(inventory))))
            .await;
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let args = ["inventory", "coverage", "--prefixes", path, "--json"];
    std::fs::write(path, "# export\n192.0.2.0/24 # two halves\n198.51.100.0/23\n2001:db8::/32\n203.0.113.0/25\n203.0.113.128/25\n203.0.113.0/25\n").unwrap();
    file.as_file()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(90))
        .unwrap();
    let (code, stdout, stderr) = run(&api, &args).await;
    assert_eq!(code, Some(1), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["file"], path);
    assert!(report["age_seconds"].as_u64().unwrap() >= 90);
    assert_eq!(
        report["uncovered"],
        json!(["198.51.101.0/24", "203.0.113.0/24", "2001:db8:8000::/33"])
    );

    std::fs::write(path, "192.0.2.0/24\n").unwrap();
    let (code, stdout, stderr) = run(&api, &args[..4]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains(path) && stdout.contains("age:") && stdout.contains("covered"));

    std::fs::write(path, "::/0\n").unwrap();
    let (code, stdout, _) = run(&api, &args).await;
    assert_eq!(code, Some(1));
    let report: Value = serde_json::from_str(&stdout).unwrap();
    let gaps = report["uncovered"].as_array().unwrap();
    assert_eq!(gaps.len(), 33);
    assert!(gaps.contains(&json!("2001:db8:8000::/33")));
    assert!(gaps.contains(&json!("8000::/1")));

    std::fs::write(path, "# empty export\n").unwrap();
    let (code, stdout, stderr) = run(&api, &args).await;
    assert_eq!(code, Some(1));
    assert!(stdout.is_empty() && stderr.contains("no announced prefixes"));

    for bad in ["bad", "192.0.2.1/24", "2001:db8::/129", "192.0.2.0/24 more"] {
        std::fs::write(path, format!("192.0.2.0/24\n# comment\n{bad}\n")).unwrap();
        let (code, stdout, stderr) = run(&api, &args).await;
        assert_eq!(code, Some(1));
        assert!(
            stdout.is_empty() && stderr.contains(&format!("{path}:3:")),
            "{stderr}"
        );
    }
}

#[tokio::test]
async fn inventory_coverage_handles_default_routes_without_enumerating_hosts() {
    let api = serve(Router::new().route(
        "/v1/config/inventory",
        get(async || Json(json!({"customers": []}))),
    ))
    .await;
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    for prefix in ["0.0.0.0/0", "::/0", "10.0.0.0/8", "203.0.113.0/24"] {
        std::fs::write(path, prefix).unwrap();
        let (code, stdout, stderr) =
            run(&api, &["inventory", "coverage", "--prefixes", path]).await;
        assert_eq!(code, Some(1), "{stderr}");
        assert_eq!(stdout.lines().last(), Some(prefix));
    }
}

/// A row that every listing can show.
fn row(id: usize) -> Value {
    let uuid = format!("01936b8e-7c4d-7000-8000-{id:012}");
    json!({
        "mitigation_id": uuid, "event_id": uuid, "audit_id": uuid, "group_id": uuid,
        "status": "active", "customer_id": null, "victim_ip": "203.0.113.10",
        "vector": "udp_flood", "action_type": "discard", "rate_bps": null,
        "created_at": "2026-01-18T10:30:00Z", "expires_at": "2026-01-18T11:30:00Z",
        "scope_hash": "scope", "withdrawal_pending": null,
        "source": "fastnetmon", "ingested_at": "2026-01-18T10:30:00Z", "action": "ban",
        "outcome": "mitigated", "timestamp": "2026-01-18T10:30:00Z", "details": {}
    })
}

fn page(key: &str, rows: &[Value], next: Option<&str>) -> Value {
    json!({ key: rows, "count": rows.len(), "next_cursor": next, "has_more": next.is_some() })
}

type Queries = Arc<Mutex<Vec<String>>>;

/// Answers each cursor ("" for none) with its scripted response, and records
/// every raw query string.
fn script(path: &str, pages: Vec<(&'static str, StatusCode, Value)>) -> (Router, Queries) {
    let queries = Queries::default();
    let log = queries.clone();
    let app = Router::new().route(
        path,
        get(
            move |RawQuery(raw): RawQuery, Query(query): Query<HashMap<String, String>>| {
                log.lock().unwrap().push(raw.unwrap_or_default());
                let cursor = query.get("cursor").map_or("", String::as_str);
                let answer = pages.iter().find(|(want, ..)| *want == cursor).map_or(
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "bad cursor"})),
                    ),
                    |(_, status, body)| (*status, Json(body.clone())),
                );
                async move { answer }
            },
        ),
    );
    (app, queries)
}

fn ids(stdout: &str) -> Vec<String> {
    serde_json::from_str::<Vec<Value>>(stdout)
        .unwrap_or_else(|error| panic!("{error}: {stdout}"))
        .iter()
        .map(|row| {
            let id = row.get("mitigation_id").or(row.get("event_id"));
            id.unwrap().as_str().unwrap().to_owned()
        })
        .collect()
}

fn id(number: usize) -> String {
    row(number)["event_id"].as_str().unwrap().to_owned()
}

#[path = "cli_history/router_check.rs"]
mod router_check;

#[tokio::test]
async fn all_reads_zero_one_and_several_pages_of_every_listing() {
    const OK: StatusCode = StatusCode::OK;
    for (command, path, key) in LISTINGS {
        let rows: Vec<Value> = (1..=4).map(row).collect();
        for (pages, expected) in [
            (vec![("", OK, page(key, &[], None))], 0),
            (vec![("", OK, page(key, &rows[..2], None))], 2),
            // The last page is exactly full: the controller says no more rows.
            (
                vec![
                    ("", OK, page(key, &rows[..2], Some("x1.a+/="))),
                    ("x1.a+/=", OK, page(key, &rows[2..], None)),
                ],
                4,
            ),
            (
                vec![
                    ("", OK, page(key, &rows[..2], Some("x1.b"))),
                    ("x1.b", OK, page(key, &rows[2..3], Some("x1.c"))),
                    ("x1.c", OK, page(key, &rows[3..], None)),
                ],
                4,
            ),
        ] {
            let requests = pages.len();
            let (app, queries) = script(path, pages);
            let api = serve(app).await;

            let args = ["-f", "json", command, "list", "--all", "--limit", "2"];
            let (code, stdout, stderr) = run(&api, &args).await;
            assert_eq!(code, Some(0), "{command}: {stderr}");
            assert!(stderr.is_empty(), "{command}: {stderr}");
            let parsed: Vec<Value> = serde_json::from_str(&stdout).unwrap();
            assert_eq!(parsed.len(), expected, "{command}: {stdout}");
            // Streaming keeps the layout of a JSON array printed in one piece.
            // A mitigation's fields are in struct order, so skip its bytes.
            if command != "mitigations" {
                let whole = serde_json::to_string_pretty(&parsed).unwrap();
                assert_eq!(stdout, format!("{whole}\n"), "{command}");
                assert_eq!(parsed, rows[..expected], "{command}");
            }
            assert_eq!(queries.lock().unwrap().len(), requests, "{command}");
            assert_eq!(queries.lock().unwrap()[0], "limit=2", "{command}");

            let (code, stdout, stderr) = run(&api, &[command, "list", "--all"]).await;
            assert_eq!(code, Some(0), "{command}: {stderr}");
            assert_eq!(queries.lock().unwrap()[requests], "limit=1000", "{command}");
            if expected == 0 {
                let noun = match command {
                    "audit" => "audit entries",
                    "signal-groups" => "signal groups",
                    other => other,
                };
                assert_eq!(stdout, format!("No {noun} found.\n"));
            } else {
                assert!(stdout.ends_with(&format!("\nCount: {expected}\n")));
                let headings = stdout.lines().filter(|line| line.contains("ACTION"));
                let expected_headings = usize::from(command != "signal-groups");
                assert_eq!(headings.count(), expected_headings, "{stdout}");
            }
        }
    }
}

#[tokio::test]
async fn one_page_reports_its_next_cursor_on_stderr_only() {
    for (command, path, key) in LISTINGS {
        let (app, queries) = script(
            path,
            vec![
                ("", StatusCode::OK, page(key, &[row(1)], Some("x1.b"))),
                ("x1.b", StatusCode::OK, page(key, &[row(2)], None)),
            ],
        );
        let api = serve(app).await;
        for format in ["table", "json"] {
            // An empty cursor is the first page, so a script needs one loop.
            let args = ["-f", format, command, "list", "--cursor", ""];
            let (code, stdout, stderr) = run(&api, &args).await;
            assert_eq!(code, Some(0), "{stderr}");
            assert_eq!(stderr, "next_cursor: x1.b\n", "{command} {format}");
            assert!(!stdout.contains("x1.b"), "{stdout}");

            let args = ["-f", format, command, "list", "--cursor", "x1.b"];
            let (code, stdout, stderr) = run(&api, &args).await;
            assert_eq!(code, Some(0), "{stderr}");
            assert!(stderr.is_empty(), "{stderr}");
            if format == "json" {
                assert_eq!(
                    serde_json::from_str::<Vec<Value>>(&stdout).unwrap().len(),
                    1
                );
            }
        }
        assert_eq!(
            queries.lock().unwrap()[..2],
            ["limit=50", "limit=50&cursor=x1.b"],
            "{command}"
        );
        let (code, _, stderr) = run(&api, &[command, "list"]).await;
        assert_eq!(code, Some(0));
        if command == "mitigations" {
            assert_notice(&stderr);
        } else {
            assert_eq!(stderr, "next_cursor: x1.b\n", "{command}");
        }
    }
}

fn assert_notice(stderr: &str) {
    assert!(
        stderr.contains("More mitigations") && stderr.contains("--all"),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1);
}

#[tokio::test]
async fn plain_mitigations_warn_only_on_stderr_without_changing_output() {
    let mut first = row(1);
    first["origin_mode"] = json!("enforced");
    let (app, _) = script(
        "/v1/mitigations",
        vec![(
            "",
            StatusCode::OK,
            page("mitigations", std::slice::from_ref(&first), Some("x1.b")),
        )],
    );
    let api = serve(app).await;
    let (code, stdout, stderr) = run(&api, &["mitigations", "list", "--limit", "1"]).await;
    assert_eq!(code, Some(0));
    assert_notice(&stderr);
    let expected = format!(
        "{}\n{}\n{}\n\n* active intent; not confirmed by the router\n\nCount: 1\n",
        "ID                                    STATUS      VICTIM_IP        VECTOR      ACTION     EXPIRES              MATCH",
        "-".repeat(120),
        "01936b8e-7c4d-7000-8000-000000000001  active*     203.0.113.10     udp_flood   discard    2026-01-18T11:30:00  any",
    );
    assert_eq!(stdout, expected);

    let args = ["-f", "json", "mitigations", "list", "--limit", "1"];
    let (code, json_stdout, stderr) = run(&api, &args).await;
    assert_eq!(code, Some(0));
    assert_notice(&stderr);
    assert_eq!(ids(&json_stdout), [id(1)]);

    for body in [
        page("mitigations", std::slice::from_ref(&first), None),
        json!({"mitigations":[first], "count":1}),
    ] {
        let (app, _) = script("/v1/mitigations", vec![("", StatusCode::OK, body)]);
        let api = serve(app).await;
        for (flags, want) in [(&args[2..], &stdout), (&args[..], &json_stdout)] {
            let (code, out, err) = run(&api, flags).await;
            assert_eq!(code, Some(0));
            assert_eq!(&out, want);
            assert!(err.is_empty(), "{err}");
        }
    }

    // A zero limit still reads as an empty list there.
    let empty = json!({ "mitigations": [], "count": 0, "next_cursor": null, "has_more": true });
    let (app, _) = script("/v1/mitigations", vec![("", StatusCode::OK, empty)]);
    let api = serve(app).await;
    let (code, stdout, stderr) = run(&api, &["mitigations", "list", "--limit", "0"]).await;
    assert_eq!(code, Some(0));
    assert_notice(&stderr);
    assert_eq!(stdout, "No mitigations found.\n");
    let (code, stdout, stderr) =
        run(&api, &["-f", "json", "mitigations", "list", "--limit", "0"]).await;
    assert_eq!(code, Some(0));
    assert_notice(&stderr);
    assert_eq!(stdout, "[]\n");
}

#[tokio::test]
async fn a_failed_later_page_exits_nonzero_and_says_the_output_is_incomplete() {
    for (command, path, key) in LISTINGS {
        for (status, body, exit) in [
            (StatusCode::UNAUTHORIZED, Value::Null, 4),
            (StatusCode::FORBIDDEN, Value::Null, 4),
            (StatusCode::NOT_FOUND, Value::Null, 5),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"code": "storage_unavailable", "error": "storage\u{1b}[2J unavailable"}),
                1,
            ),
        ] {
            let (app, _) = script(
                path,
                vec![
                    ("", StatusCode::OK, page(key, &[row(1)], Some("x1.b"))),
                    ("x1.b", status, body.clone()),
                ],
            );
            let api = serve(app).await;
            for format in ["table", "json"] {
                let args = ["-f", format, command, "list", "--all"];
                let (code, stdout, stderr) = run(&api, &args).await;
                assert_eq!(code, Some(exit), "{command} {format}: {stderr}");
                assert!(
                    stderr.starts_with(&format!(
                        "error: output is incomplete after 1 rows: {}",
                        status.as_u16()
                    )),
                    "{stderr}"
                );
                assert!(stderr.ends_with("; to continue, use --cursor x1.b\n"));
                assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
                assert!(stdout.contains(&id(1)) || command == "audit", "{stdout}");
                assert!(!stdout.contains("Count:"), "{stdout}");
                if format == "json" {
                    assert!(serde_json::from_str::<Value>(&stdout).is_err(), "{stdout}");
                }
            }
        }
    }
}

#[tokio::test]
async fn first_page_failures_match_the_other_commands() {
    for (command, path, _) in LISTINGS {
        for (status, exit) in [(401, 4), (403, 4), (404, 5), (503, 1), (400, 6)] {
            let status = StatusCode::from_u16(status).unwrap();
            let body = json!({ "error": "this controller is a standby" });
            let refuse = move || async move { (status, Json(body)) };
            let app = Router::new()
                .route(path, get(refuse.clone()))
                .route("/v1/safelist", get(refuse));
            let api = serve(app).await;
            let expected = run(&api, &["safelist", "list"]).await;
            assert_eq!(expected.0, Some(exit), "{expected:?}");
            for extra in [&[][..], &["--all"]] {
                let args = [&[command, "list"][..], extra].concat();
                assert_eq!(run(&api, &args).await, expected, "{args:?}");
            }
        }
    }
}

#[tokio::test]
async fn a_repeated_cursor_stops_the_listing() {
    for (command, path, key) in LISTINGS {
        let (app, queries) = script(
            path,
            vec![
                ("", StatusCode::OK, page(key, &[row(1)], Some("x1.b"))),
                ("x1.b", StatusCode::OK, page(key, &[row(2)], Some("x1.c"))),
                ("x1.c", StatusCode::OK, page(key, &[row(3)], Some("x1.b"))),
            ],
        );
        let api = serve(app).await;
        let (code, stdout, stderr) = run(&api, &["-f", "json", command, "list", "--all"]).await;
        assert_eq!(code, Some(1), "{stderr}");
        assert_eq!(
            stderr,
            "error: output is incomplete after 2 rows: the controller repeated a cursor; \
             to continue, use --cursor x1.c\n"
        );
        assert!(serde_json::from_str::<Value>(&stdout).is_err(), "{stdout}");
        assert_eq!(queries.lock().unwrap().len(), 3);
    }
}

#[tokio::test]
async fn a_cursor_that_returns_itself_stops_a_script_loop() {
    let (app, _) = script(
        "/v1/events",
        vec![(
            "x1.b",
            StatusCode::OK,
            page("events", &[row(1)], Some("x1.b")),
        )],
    );
    let api = serve(app).await;
    let (code, _, stderr) = run(&api, &["events", "list", "--cursor", "x1.b"]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("repeated a cursor"), "{stderr}");
}

#[tokio::test]
async fn an_unsound_page_is_refused_before_it_is_printed() {
    for (command, path, key) in LISTINGS {
        let other = if key == "groups" { "events" } else { "groups" };
        let unsound = [
            json!({ key: [row(2)], "count": 2, "next_cursor": null, "has_more": false }),
            json!({ key: [row(2)], "count": 0, "next_cursor": null, "has_more": false }),
            json!({ key: [row(2)], "next_cursor": null, "has_more": false }),
            json!({ other: [row(2)], "count": 1, "next_cursor": null, "has_more": false }),
            json!({ "rows": [row(2)], "count": 1, "next_cursor": null, "has_more": false }),
            json!({ key: [row(2)], "count": 1, "has_more": false }),
            json!({ key: [row(2)], "count": 1, "next_cursor": null }),
            json!({ key: [row(2)], "count": 1, "next_cursor": null, "has_more": true }),
            json!({ key: [row(2)], "count": 1, "next_cursor": "", "has_more": true }),
            json!({ key: [row(2)], "count": 1, "next_cursor": "x1.c", "has_more": false }),
            json!({ key: [], "count": 0, "next_cursor": "x1.c", "has_more": true }),
        ];
        for body in unsound {
            let (app, _) = script(
                path,
                vec![
                    ("", StatusCode::OK, page(key, &[row(1)], Some("x1.b"))),
                    ("x1.b", StatusCode::OK, body.clone()),
                ],
            );
            let api = serve(app).await;
            let args = ["-f", "json", command, "list", "--all"];
            let (code, stdout, stderr) = run(&api, &args).await;
            assert_eq!(code, Some(1), "{command} {body}: {stderr}");
            assert!(
                stderr.starts_with("error: output is incomplete after 1 rows: "),
                "{command} {body}: {stderr}"
            );
            assert!(stderr.ends_with("; to continue, use --cursor x1.b\n"));
            assert!(serde_json::from_str::<Value>(&stdout).is_err(), "{stdout}");
            assert!(!stdout.contains(&id(2)), "{command} {body}: {stdout}");

            // As the first page it prints nothing at all.
            let args = [command, "list", "--cursor", "x1.b"];
            let (code, stdout, stderr) = run(&api, &args).await;
            assert_eq!((code, stdout.as_str()), (Some(1), ""), "{body}: {stderr}");
        }
    }
}

#[tokio::test]
async fn a_zero_limit_is_refused_when_paging() {
    // A zero limit has no last row to continue from.
    let (code, stdout, stderr) =
        run("http://127.0.0.1:1", &["events", "list", "--limit", "0"]).await;
    assert_eq!((code, stdout.as_str()), (Some(1), ""));
    assert_eq!(stderr, "error: --limit must be at least 1\n");
}

/// Rows are numbered by age and a cursor names the last one read, as the
/// controller's keyset cursors do.
#[tokio::test]
async fn rows_that_change_between_pages_are_neither_repeated_nor_skipped() {
    let store = Arc::new(Mutex::new(vec![6_usize, 5, 4, 3, 2, 1]));
    let app = Router::new().route(
        "/v1/events",
        get(move |Query(query): Query<HashMap<String, String>>| {
            let mut store = store.lock().unwrap();
            let limit: usize = query["limit"].parse().unwrap();
            let before = query
                .get("cursor")
                .map_or(usize::MAX, |cursor| cursor[3..].parse().unwrap());
            let mut left: Vec<usize> = store.iter().copied().filter(|n| *n < before).collect();
            let more = left.len() > limit;
            left.truncate(limit);
            if before == usize::MAX {
                store.insert(0, 7); // newer than the page being read
                store.retain(|n| *n != 5 && *n != 3); // one read, one not
            }
            let next = more.then(|| format!("e1.{}", left.last().unwrap()));
            let rows: Vec<Value> = left.into_iter().map(row).collect();
            let body = page("events", &rows, next.as_deref());
            async move { Json(body) }
        }),
    );
    let api = serve(app).await;
    let args = ["-f", "json", "events", "list", "--all", "--limit", "2"];
    let (code, stdout, stderr) = run(&api, &args).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(ids(&stdout), [6, 5, 4, 2, 1].map(id));
}

#[tokio::test]
async fn filters_are_encoded_and_repeated_on_every_page() {
    let cases: [(&str, &str, &str, &[&str], &str); 4] = [
        (
            "events",
            "/v1/events",
            "events",
            &[
                "--source",
                "a&limit=9 é",
                "--vector",
                "udp_flood",
                "--outcome",
                "mitigated,safelisted",
                "--mitigation-id",
                "00000000-0000-0000-0000-000000000001",
                "--search",
                "203.0.113.",
                "--start",
                "2026-01-18T00:00:00+02:00",
                "--end",
                "2026-01-19T00:00:00Z",
            ],
            "source=a%26limit%3D9%20%C3%A9&vector=udp_flood&outcome=mitigated%2Csafelisted\
             &mitigation_id=00000000-0000-0000-0000-000000000001\
             &q=203.0.113.&start=2026-01-18T00%3A00%3A00%2B02%3A00&end=2026-01-19T00%3A00%3A00Z",
        ),
        (
            "audit",
            "/v1/audit",
            "entries",
            &[
                "--action",
                "create",
                "--actor-type",
                "operator",
                "--actor-id",
                "token:a",
                "--operation-id",
                "00000000-0000-0000-0000-000000000001",
                "--victim-ip",
                "192.0.2.0/24",
                "--search",
                "%_",
                "--target-type",
                "a#b",
                "--target-id",
                "c?d",
                "--start",
                "x",
                "--end",
                "y",
            ],
            "action=create&actor_type=operator&actor_id=token%3Aa&operation_id=00000000-0000-0000-0000-000000000001\
             &victim_ip=192.0.2.0%2F24&q=%25_&target_type=a%23b&target_id=c%3Fd&start=x&end=y",
        ),
        (
            "signal-groups",
            "/v1/signal-groups",
            "groups",
            &["-s", "open", "-v", "a+b", "--start", "x", "--end", "y"],
            "status=open&vector=a%2Bb&start=x&end=y",
        ),
        (
            "mitigations",
            "/v1/mitigations",
            "mitigations",
            &["-s", "active,withdrawing", "-c", "a&b"],
            "status=active%2Cwithdrawing&customer_id=a%26b",
        ),
    ];
    for (command, path, key, flags, expected) in cases {
        let (app, queries) = script(
            path,
            vec![
                ("", StatusCode::OK, page(key, &[row(1)], Some("x1.b"))),
                ("x1.b", StatusCode::OK, page(key, &[row(2)], None)),
            ],
        );
        let api = serve(app).await;
        let args = [&[command, "list", "--all", "-l", "1"][..], flags].concat();
        let (code, _, stderr) = run(&api, &args).await;
        assert_eq!(code, Some(0), "{stderr}");
        assert_eq!(
            *queries.lock().unwrap(),
            [
                format!("limit=1&{expected}"),
                format!("limit=1&{expected}&cursor=x1.b")
            ]
        );
    }
}

fn hostile_group() -> Value {
    let hostile = "x\u{1b}]0;owned\u{7}\u{9b}2J\r\nfake\u{202e}";
    json!({
        "group_id": GROUP, "victim_ip": hostile, "vector": hostile, "status": hostile,
        "created_at": hostile, "window_expires_at": hostile, "derived_confidence": 0.9,
        "source_count": 1, "corroboration_met": true, "playbook_name": hostile,
        "mitigation_id": null,
        "events": [{
            "group_id": GROUP, "event_id": hostile, "source_weight": 1.0,
            "is_corroborating": false, "source": hostile, "confidence": 0.9,
            "ingested_at": hostile
        }]
    })
}

#[tokio::test]
async fn tables_escape_terminal_control_text() {
    let hostile = "x\u{1b}]0;owned\u{7}\u{9b}2J\r\nfake\u{202e}";
    let mut bad = row(1);
    for (field, value) in bad.as_object_mut().unwrap() {
        if value.is_string() && field != "scope_hash" {
            *value = json!(hostile);
        }
    }
    bad["details"] = json!({ "reason": hostile });
    for field in [
        "actor_id",
        "target_type",
        "target_id",
        "outcome_reason",
        "src_prefix",
        "fragment",
    ] {
        bad[field] = json!(hostile);
    }
    for (command, path, key) in LISTINGS {
        let (app, _) = script(
            path,
            vec![(
                "",
                StatusCode::OK,
                page(key, &[bad.clone()], Some("x1.\u{1b}[2J")),
            )],
        );
        let api = serve(app).await;
        let (code, stdout, stderr) = run(&api, &[command, "list", "--cursor", ""]).await;
        assert_eq!(code, Some(0), "{stderr}");
        assert!(stdout.contains("x\\u{1b}]0;owned"), "{stdout}");
        // Header, rule, row, blank line and count: the text adds no line.
        assert_eq!(stdout.lines().count(), 5, "{command}: {stdout:?}");
        for text in [&stdout, &stderr] {
            let mut unsafe_chars = text
                .chars()
                .filter(|c| *c != '\n' && prefixd::observability::is_unsafe_display_char(*c));
            assert_eq!(unsafe_chars.next(), None, "{command}: {text:?}");
        }
    }

    let show = format!("/v1/signal-groups/{GROUP}");
    let app = Router::new().route(&show, get(|| async { Json(hostile_group()) }));
    let api = serve(app).await;
    let (code, stdout, stderr) = run(&api, &["signal-groups", "show", GROUP]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout.lines().count(), 15, "{stdout:?}");
    let safe = |c: char| c == '\n' || !prefixd::observability::is_unsafe_display_char(c);
    assert!(stdout.chars().all(safe), "{stdout:?}");
}

#[tokio::test]
async fn signal_groups_show_prints_the_group_and_its_events() {
    let mut group = hostile_group();
    group["victim_ip"] = json!("203.0.113.10");
    group["events"][0]["source"] = json!("fastnetmon");
    let answer = group.clone();
    let app = Router::new().route(
        "/v1/signal-groups/{id}",
        get(
            move |axum::extract::Path(id): axum::extract::Path<String>| async move {
                let response: Response = match id == GROUP {
                    true => Json(answer).into_response(),
                    false => StatusCode::NOT_FOUND.into_response(),
                };
                response
            },
        ),
    );
    let api = serve(app).await;

    let (code, stdout, stderr) = run(&api, &["-f", "json", "signal-groups", "show", GROUP]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(serde_json::from_str::<Value>(&stdout).unwrap(), group);

    let (code, stdout, stderr) = run(&api, &["signal-groups", "show", GROUP]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains(&format!("Signal group ID: {GROUP}\n")));
    assert!(stdout.contains("Victim IP:       203.0.113.10\n"));
    assert!(stdout.contains("Mitigation ID:   -\n"), "{stdout}");
    assert!(stdout.contains("  fastnetmon       primary        0.9         1.0\n"));

    let (code, stdout, stderr) = run(&api, &["signal-groups", "show", &id(9)]).await;
    assert_eq!((code, stdout.as_str()), (Some(5), ""), "{stderr}");
    let (code, ..) = run(&api, &["signal-groups", "show", "not-an-id"]).await;
    assert_eq!(code, Some(2));
}

/// Later pages wait until the reader is gone. A process another test is starting
/// can keep the read end open a moment longer, so the second page may still be
/// written; `held` makes that happen. The listing must then stop at a later page.
#[tokio::test]
async fn a_closed_pipe_ends_the_listing_quietly() {
    use std::os::fd::AsFd;
    use tokio::io::AsyncReadExt;
    for (command, path, key) in LISTINGS {
        for (format, held) in [
            ("table", false),
            ("json", false),
            ("table", true),
            ("json", true),
        ] {
            let closed = Arc::new(tokio::sync::Notify::new());
            let gate = closed.clone();
            let third = Arc::new(tokio::sync::Notify::new());
            let asked = third.clone();
            let app = Router::new().route(
                path,
                get(
                    move |Query(query): Query<HashMap<String, String>>| async move {
                        if let Some(cursor) = query.get("cursor") {
                            if cursor != "x1.b" {
                                asked.notify_one();
                            }
                            gate.notified().await;
                            // Let the next page through too.
                            gate.notify_one();
                            // A new cursor each time: a repeated one is an error.
                            return Json(page(key, &[row(2)], Some(&format!("{cursor}c"))));
                        }
                        Json(page(key, &[row(1)], Some("x1.b")))
                    },
                ),
            );
            let api = serve(app).await;
            let mut child = cli(&api, &["-f", format, command, "list", "--all"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdout = child.stdout.take().unwrap();
            stdout.read_exact(&mut [0]).await.unwrap();
            let copy = held.then(|| stdout.as_fd().try_clone_to_owned().unwrap());
            drop(stdout);
            closed.notify_one();
            if copy.is_some() {
                tokio::time::timeout(Duration::from_secs(15), third.notified())
                    .await
                    .expect("the second page is written while the copy is open");
            }
            drop(copy);
            let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
                .await
                .expect("prefixdctl finishes")
                .unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(0), "{command}: {stderr}");
            assert!(stderr.is_empty(), "{command}: {stderr}");
        }
    }
}

/// Every write to `/dev/full` fails, so stderr can report nothing.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_unwritable_stderr_never_hides_a_failure() {
    for (command, path, key) in LISTINGS {
        let (app, _) = script(
            path,
            vec![
                ("", StatusCode::OK, page(key, &[row(1)], Some("x1.b"))),
                ("x1.b", StatusCode::UNAUTHORIZED, Value::Null),
            ],
        );
        let api = serve(app).await;
        if command == "mitigations" {
            let full = std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap();
            let status = cli(&api, &[command, "list"])
                .stdout(Stdio::null())
                .stderr(full)
                .status();
            let status = tokio::time::timeout(Duration::from_secs(15), status)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(status.code(), Some(0), "the notice is advisory");
        }
        // A lost next_cursor would look like the last page. A failed later
        // page keeps its own exit code instead of panicking.
        for (flags, exit) in [(&["--cursor", ""][..], 1), (&["--all"], 4)] {
            let full = std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap();
            let args = [&[command, "list"][..], flags].concat();
            let status = cli(&api, &args).stdout(Stdio::null()).stderr(full).status();
            let status = tokio::time::timeout(Duration::from_secs(15), status)
                .await
                .expect("prefixdctl finishes")
                .unwrap();
            assert_eq!(status.code(), Some(exit), "{command} {flags:?}");
        }
    }
}

/// A server that echoes the credential cannot make the CLI print it.
#[tokio::test]
async fn errors_never_print_an_echoed_credential() {
    const SESSION: &str = "0123456789abcdef-session";
    let cookie = format!("theme=dark; id={SESSION}");
    let echo =
        json!({ "code": "unauthorized", "error": format!("bad {TOKEN}, {SESSION}, {cookie}") });
    for (command, path, key) in LISTINGS {
        let (app, _) = script(
            path,
            vec![
                ("", StatusCode::OK, page(key, &[row(1)], Some("x1.b"))),
                ("x1.b", StatusCode::UNAUTHORIZED, echo.clone()),
            ],
        );
        let refusal = echo.clone();
        let app = app.route(
            "/v1/safelist",
            get(move || async move { (StatusCode::UNAUTHORIZED, Json(refusal)) }),
        );
        let api = serve(app).await;
        for args in [&[command, "list", "--all"][..], &["safelist", "list"]] {
            for (flag, credential, hidden) in [
                ("--token", TOKEN, TOKEN),
                ("--session-cookie", cookie.as_str(), SESSION),
            ] {
                let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                    .args(["--api", &api, flag, credential])
                    .args(args)
                    .env_clear()
                    .stdin(Stdio::null())
                    .kill_on_drop(true)
                    .output();
                let output = tokio::time::timeout(Duration::from_secs(15), output)
                    .await
                    .expect("prefixdctl finishes")
                    .unwrap();
                let stderr = String::from_utf8(output.stderr).unwrap();
                assert_eq!(output.status.code(), Some(4), "{args:?}: {stderr}");
                assert!(!stderr.contains(hidden), "{args:?} {flag}: {stderr}");
                assert!(stderr.contains("bad ") && stderr.contains("[redacted]"));
            }
        }
    }
}

const PREVIEW: &str = "/v1/events/preview";

fn preview_report(policy: Value) -> Value {
    let mut report = json!({
        "notice": "Policy and current checks only. Ingest checks again.",
        "pop": "pop1", "mode": "enforced", "read_at": "2026-12-21T08:00:00Z",
        "playbooks_version": "0123456789abcdef",
        "inventory": {"status": "owned", "customer_id": "cust_example", "service_id": null},
        "policy": {
            "kind": "draft", "status": "selected", "code": null,
            "attempts": [{"vector": "udp_flood", "fallback_reason": null, "selected": 2, "entries": [
                {"playbook": "big\u{1b}[31m", "result": "failed", "failure": "min_bps_below", "shadowed_by": null},
                {"playbook": "small", "result": "selected", "failure": null, "shadowed_by": null},
                {"playbook": "rest", "result": "shadowed", "failure": null, "shadowed_by": 2}
            ]}],
            "rules": [{
                "selection": {}, "action_type": "police", "rate_bps": 5_000_000,
                "match_criteria": {"dst_prefix": "203.0.113.10/32", "protocol": 17, "dst_ports": [53]},
                "ttl_seconds": 120, "unban_hold_seconds": 30, "check": "passed", "code": null
            }],
            "omitted_dst_ports": [9999], "correlation_enabled": true,
            "corroborating_only": false,
            "thresholds": {"min_sources": 2, "confidence_threshold": 0.5}
        },
        "not_checked": ["quotas", "existing_rules", "router"]
    });
    for (key, value) in policy.as_object().unwrap() {
        report["policy"][key] = value.clone();
    }
    report
}

type Requests = Arc<Mutex<Vec<(String, String)>>>;

/// Answers every route the same way and records each request's path and raw body.
async fn preview_controller(status: StatusCode, body: String) -> (String, Requests) {
    let requests = Requests::default();
    let log = requests.clone();
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let (log, body) = (log.clone(), body.clone());
        async move {
            let path = format!("{} {}", request.method(), request.uri());
            let sent = axum::body::to_bytes(request.into_body(), 1 << 20)
                .await
                .unwrap();
            log.lock()
                .unwrap()
                .push((path, String::from_utf8(sent.to_vec()).unwrap()));
            (status, [("content-type", "application/json")], body)
        }
    });
    (serve(app).await, requests)
}

#[tokio::test]
async fn preview_sends_the_request_as_written_and_reports_the_verdict() {
    const OK: StatusCode = StatusCode::OK;
    // The duplicate key and large integer must reach the controller unchanged.
    let request = r#"{"event":{"source":"a","source":"b","bps":9007199254740993},"policy":{"kind":"draft","playbooks":[]}}"#;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("request.json");
    std::fs::write(&file, request).unwrap();
    let file = file.to_str().unwrap();
    let rule = |check: &str, code: Value| {
        let mut rule = preview_report(json!({}))["policy"]["rules"][0].clone();
        rule["check"] = json!(check);
        rule["code"] = code;
        json!({"rules": [rule]})
    };
    let none = json!({"status": "no_match", "code": "no_playbook", "rules": []});
    let refused = json!({"error": "validation failed", "code": "validation_failed", "details":
        {"errors": ["playbooks[0].match.vector: invalid type or value", "bad\u{1b}[31m",
        "after the next restart (prefixd.yaml): playbook \"rtbh\" blackhole step ttl_seconds 450 exceeds blackhole.max_ttl_seconds 300"]}});
    let mut incomplete = preview_report(json!({}));
    incomplete.as_object_mut().unwrap().remove("not_checked");
    for (status, body, exit, expected) in [
        (OK, preview_report(json!({})), 0, ""),
        (
            OK,
            preview_report(rule("refused", json!("safelisted"))),
            1,
            "at least one rule is refused (safelisted)",
        ),
        (
            OK,
            preview_report(none),
            1,
            "no playbook matches the sample (no_playbook)",
        ),
        (
            OK,
            preview_report(json!({"status": "not_reached", "code": "not_owned", "rules": []})),
            1,
            "the sample is refused (not_owned)",
        ),
        (
            OK,
            preview_report(json!({"rules": []})),
            1,
            "listed no rule",
        ),
        (
            OK,
            preview_report(json!({"kind": "loaded"})),
            1,
            "tested other playbooks",
        ),
        (
            OK,
            preview_report(json!({"status": "maybe"})),
            1,
            "parse error",
        ),
        (OK, incomplete, 1, "parse error"),
        (
            StatusCode::BAD_REQUEST,
            refused,
            6,
            "validation failed\n  playbooks[0].match.vector: invalid type or value\n  bad\\u{1b}[31m\n  after the next restart (prefixd.yaml): playbook \"rtbh\" blackhole step ttl_seconds 450 exceeds blackhole.max_ttl_seconds 300",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "unavailable", "code": "unavailable"}),
            1,
            "503",
        ),
        (
            StatusCode::FORBIDDEN,
            json!({"error": "forbidden", "code": "forbidden"}),
            4,
            "403",
        ),
    ] {
        let (api, requests) = preview_controller(status, body.to_string()).await;
        for format in ["table", "json"] {
            let args = ["-f", format, "events", "preview", "--file", file];
            let (code, stdout, stderr) = run(&api, &args).await;
            assert_eq!(code, Some(exit), "{expected}: {stderr}");
            assert!(stderr.contains(expected), "{expected}: {stderr}");
            assert_eq!(stderr.is_empty(), exit == 0, "{stderr}");
            let printed = status == OK
                && !["parse", "tested"]
                    .iter()
                    .any(|word| expected.contains(word));
            assert_eq!(!stdout.is_empty(), printed, "{expected}: {stdout}");
            if printed && format == "json" {
                assert_eq!(serde_json::from_str::<Value>(&stdout).unwrap(), body);
            } else if printed {
                assert!(
                    stdout.starts_with(
                        "Policy and current checks only. Ingest checks again.\n\
                     Nothing was saved, and nothing was sent to the speaker or a router.\n"
                    ),
                    "{stdout}"
                );
                assert!(!stdout.contains('\u{1b}'), "{stdout}");
            }
        }
        let expected = ("POST ".to_owned() + PREVIEW, request.to_owned());
        assert_eq!(*requests.lock().unwrap(), vec![expected; 2]);
    }
}

#[tokio::test]
async fn preview_text_shows_the_match_the_rules_and_what_was_not_checked() {
    let (api, requests) =
        preview_controller(StatusCode::OK, preview_report(json!({})).to_string()).await;
    let mut child = cli(&api, &["events", "preview", "--file", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let request = br#"{"policy":{"kind":"draft"}}"#;
    tokio::io::AsyncWriteExt::write_all(&mut stdin, request)
        .await
        .unwrap();
    drop(stdin);
    let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "Tested:       draft playbooks, version 0123456789ab\n",
        "Inventory:    owned, customer cust_example, service -\n",
        "Correlation:  not checked; needs 2 source(s) and confidence 0.5\n",
        "  1. big\\u{1b}[31m  failed: min_bps_below\n",
        "  2. small  selected\n",
        "  3. rest  shadowed by 2\n",
        "  1. police 203.0.113.10/32 udp dst 53 to 5000000 bps, TTL 120 s, unban hold 30 s: passed\n",
        "Ports left out: 9999\n",
        "Not checked: quotas, existing rules, router\n",
    ] {
        assert!(text.contains(expected), "{expected}\n---\n{text}");
    }
    // This report has no `disallowed_dst_ports`, like one from an older controller.
    assert!(!text.contains("not allowed"), "{text}");
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn preview_text_names_the_inventory_for_ports_it_does_not_allow() {
    const LIST: &str = "\nPorts not allowed for UDP by this service's inventory: 80, 123\n";
    const REFUSED: &str = "\nThis service's inventory allows none of the sample's destination ports for UDP.\n\
        prefixd refuses such a ban. It never makes a rule for all ports instead.\n";
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("request.json");
    std::fs::write(&file, r#"{"policy":{"kind":"draft"}}"#).unwrap();
    let args = ["events", "preview", "--file", file.to_str().unwrap()];
    for (mut policy, exit, refused) in [
        (json!({}), 0, false),
        (
            json!({"status": "refused", "code": "no_allowed_ports", "rules": []}),
            1,
            true,
        ),
        (
            json!({"status": "refused", "code": "too_many_ports", "rules": []}),
            1,
            false,
        ),
    ] {
        policy["disallowed_dst_ports"] = json!([80, 123]);
        policy["disallowed_protocol"] = json!("udp");
        let body = preview_report(policy).to_string();
        let (api, _) = preview_controller(StatusCode::OK, body).await;
        let (code, stdout, stderr) = run(&api, &args).await;
        assert_eq!(code, Some(exit), "{stderr}");
        assert!(stdout.contains(LIST), "{stdout}");
        assert!(stdout.contains("\nPorts left out: 9999\n"), "{stdout}");
        assert_eq!(stdout.contains(REFUSED), refused, "{stdout}");
    }
    // An older controller names neither the ports nor the protocol.
    let old = preview_report(json!({"status": "refused", "code": "no_allowed_ports", "rules": []}));
    let (api, _) = preview_controller(StatusCode::OK, old.to_string()).await;
    let (code, stdout, stderr) = run(&api, &args).await;
    assert_eq!(code, Some(1), "{stderr}");
    let expected = "\nThis service's inventory allows none of the sample's destination ports.\n";
    assert!(stdout.contains(expected), "{stdout}");
}

#[tokio::test]
async fn preview_refuses_an_unusable_file_without_a_request() {
    let (api, requests) = preview_controller(StatusCode::OK, String::new()).await;
    let dir = tempfile::tempdir().unwrap();
    for (name, content, expected) in [
        ("missing", None, "cannot read"),
        ("broken", Some("{".to_owned()), "is not a JSON request"),
        (
            "large",
            Some(" ".repeat(1024 * 1024 + 1)),
            "larger than 1 MiB",
        ),
    ] {
        let file = dir.path().join(name);
        if let Some(content) = content {
            std::fs::write(&file, content).unwrap();
        }
        let args = ["events", "preview", "--file", file.to_str().unwrap()];
        let (code, stdout, stderr) = run(&api, &args).await;
        assert_eq!((code, stdout.as_str()), (Some(1), ""), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
    }
    assert!(requests.lock().unwrap().is_empty());
}
