//! The endpoint on the mock and on PostgreSQL: both stores must give one answer.
use super::*;
use crate::clock::ManualClock;
use crate::config::{AuthMode, Inventory, Playbooks, Settings};
use crate::db::turn_tests::{lock_waiter, postgres};
use crate::db::{MockRepository, Repository, RepositoryTrait};
use crate::domain::{AccessWriter, OperatorRole, TokenScope};
use axum::{Router, body::Body, http::Request};
use jiff::SignedDuration;
use serde_json::{Value, json};
use tower::ServiceExt;

const G: i64 = 1_000_000_000;

fn at(seconds: i64) -> Timestamp {
    jiff::Timestamp::from_second(1_800_000_000 + seconds).unwrap()
}

/// 30 seconds into the last step of the hour that starts at `at(0)`.
fn now() -> Timestamp {
    at(59 * 60 + 30)
}

fn app(repo: Arc<dyn RepositoryTrait>, mode: AuthMode, clock: &Arc<ManualClock>) -> Router {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../../../configs/prefixd.yaml")).unwrap();
    settings.bgp.mode = crate::config::BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.http.auth.mode = mode;
    if mode == AuthMode::Mtls {
        settings.http.tls = Some(crate::config::TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
            ca_path: Some("ca.pem".into()),
        });
    }
    let state = AppState::new(
        settings,
        Inventory::new(vec![]),
        Playbooks { playbooks: vec![] },
        repo,
        Arc::new(crate::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
    .with_clock(clock.clone())
    .unwrap();
    crate::api::create_test_router(state)
}

async fn send(app: &Router, request: axum::http::request::Builder) -> (u16, Value) {
    let request = request.body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20).await;
    let body = serde_json::from_slice(&body.unwrap()).unwrap_or(Value::Null);
    (status, body)
}

async fn read(app: &Router, query: &str) -> (u16, Value) {
    send(app, Request::get(format!("/v1/events/rates{query}"))).await
}

fn event(source: &str, victim: &str, vector: &str, at: Timestamp) -> AttackEvent {
    let input = json!({"timestamp": at, "source": source, "victim_ip": victim, "vector": vector});
    AttackEvent {
        ingested_at: at,
        ..AttackEvent::from_input(serde_json::from_value(input).unwrap())
    }
}

fn ban(source: &str, victim: &str, vector: &str, second: i64, bps: Option<i64>) -> AttackEvent {
    AttackEvent {
        bps,
        ..event(source, victim, vector, at(second))
    }
}

fn unban(source: &str, victim: &str, vector: &str, second: i64) -> AttackEvent {
    AttackEvent {
        action: "unban".into(),
        // A detector may repeat the size. It is not a report.
        bps: Some(99 * G),
        ..event(source, victim, vector, at(second))
    }
}

/// Everything the store has to get right, on victims of their own.
fn events() -> Vec<AttackEvent> {
    const MINUTE: i64 = 60;
    const NOTE: &str = "198.51.100.10";
    let first = -14 * MINUTE;
    let mut late = ban("b", NOTE, "udp_flood", 25 * MINUTE + 5, Some(70 * G));
    late.event_timestamp = at(5 * MINUTE);
    let pps = |pps, event| AttackEvent {
        pps: Some(pps),
        ..event
    };
    let mut events = vec![
        // Six reports in one step count once, as the highest of them.
        pps(400, ban("a", NOTE, "udp_flood", 5 * MINUTE, Some(30 * G))),
        pps(
            1_000,
            ban("a", NOTE, "udp_flood", 5 * MINUTE + 20, Some(80 * G)),
        ),
        ban("a", NOTE, "udp_flood", 5 * MINUTE + 59, Some(20 * G)),
        ban(
            "b",
            NOTE,
            "udp_amplification",
            5 * MINUTE + 30,
            Some(60 * G),
        ),
        pps(500, ban("a", NOTE, "udp_flood", 7 * MINUTE, Some(50 * G))),
        unban("b", NOTE, "unknown", 8 * MINUTE),
        late,
        ban("c", "2001:DB8:0::10", "syn_flood", 5 * MINUTE, Some(20 * G)),
        ban(
            "c",
            "198.51.100.0/24",
            "syn_flood",
            5 * MINUTE,
            Some(19 * G),
        ),
        // An unban and a lower report in the step of the first one.
        unban("c", "198.51.100.0/24", "syn_flood", 5 * MINUTE + 20),
        ban(
            "c",
            "198.51.100.0/24",
            "syn_flood",
            5 * MINUTE + 40,
            Some(5 * G),
        ),
        unban("c", "198.51.100.0/24", "syn_flood", 12 * MINUTE),
        // The first and the last instant that count, and their neighbors.
        ban("c", "192.0.2.1", "syn_flood", first, Some(18 * G)),
        ban("c", "192.0.2.2", "syn_flood", first - 1, Some(90 * G)),
        ban(
            "c",
            "192.0.2.3",
            "syn_flood",
            59 * MINUTE + 29,
            Some(17 * G),
        ),
        ban(
            "c",
            "192.0.2.4",
            "syn_flood",
            59 * MINUTE + 30,
            Some(90 * G),
        ),
        // Stored before the clock stepped back.
        ban("c", "192.0.2.5", "syn_flood", 80 * MINUTE, Some(90 * G)),
        ban("c", "192.0.2.6", "icmp_flood", 30 * MINUTE, Some(0)),
        pps(7, ban("c", "192.0.2.7", "ack_flood", 30 * MINUTE, None)),
        // Without a rate it says nothing.
        ban("c", "192.0.2.8", "ack_flood", 30 * MINUTE, None),
        // An unban without a ban.
        unban("c", "192.0.2.9", "syn_flood", 30 * MINUTE),
    ];
    let more = |n| {
        ban(
            "d",
            &format!("203.0.113.{n}"),
            "unknown",
            40 * MINUTE,
            Some(n * G),
        )
    };
    events.extend((1..=4).map(more));
    events
}

async fn answers(repo: Arc<dyn RepositoryTrait>) -> Vec<Value> {
    for event in events() {
        repo.insert_event(&event).await.unwrap();
    }
    let app = app(repo, AuthMode::None, &Arc::new(ManualClock::new(now())));
    let mut answers = Vec::new();
    for window in ["15m", "30m", "60m"] {
        let (status, answer) = read(&app, &format!("?window={window}")).await;
        assert_eq!(status, 200, "{answer}");
        answers.push(answer);
    }
    assert_eq!(read(&app, "").await.1, answers[0], "15 minutes by default");
    answers
}

#[tokio::test]
async fn postgres_and_the_mock_give_the_same_answer() {
    let (_container, pool) = postgres().await;
    let stored = answers(Arc::new(Repository::new(pool))).await;
    assert_eq!(stored, answers(Arc::new(MockRepository::new())).await);

    let hour = &stored[2];
    assert_eq!(hour["generated_at"], json!(now()));
    assert_eq!(hour["start"], json!(at(0)));
    assert_eq!(hour["end"], json!(at(3_600)));
    assert_eq!(
        (&hour["step_seconds"], &hour["window_seconds"]),
        (&json!(60), &json!(3_600))
    );
    let series: Vec<_> = (hour["series"].as_array().unwrap().iter())
        .map(|s| {
            (
                s["victim_ip"].as_str().unwrap(),
                s["vector"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        series,
        [
            ("198.51.100.10", "udp_flood"),
            ("2001:db8::10", "syn_flood"),
            ("198.51.100.0/24", "syn_flood"),
            ("192.0.2.1", "syn_flood"),
            ("192.0.2.3", "syn_flood"),
            ("203.0.113.4", "unknown"),
            ("203.0.113.3", "unknown"),
            ("203.0.113.2", "unknown"),
        ]
    );
    assert_eq!(
        (&hour["series_count"], &hour["has_more"]),
        (&json!(11), &json!(true))
    );
    assert_eq!(
        hour["other"]["series"], 3,
        "bps 0, only pps and 203.0.113.1"
    );
    let bps = |value: &Value, step: usize| value["bps"][step].as_i64().map(|bps| bps / G);
    let note = &hour["series"][0];
    let steps = [4, 5, 6, 7, 8, 21, 22, 24, 25, 39, 40];
    assert_eq!(
        steps.map(|step| bps(note, step)),
        [
            None,
            Some(80),
            Some(80),
            Some(60),
            Some(50),
            Some(50),
            None,
            None,
            Some(70),
            Some(70),
            None
        ]
    );
    assert_eq!(
        (&note["pps"][5], &note["pps"][7], &note["pps"][25]),
        (&json!(1_000), &json!(500), &Value::Null)
    );
    assert_eq!(
        note["last_report_at"],
        json!(at(25 * 60 + 5)),
        "when it arrived"
    );
    // A step keeps only its highest report, and that one repeats. The size in an
    // unban is not a report.
    let prefix = &hour["series"][2];
    assert_eq!([11, 12].map(|step| bps(prefix, step)), [Some(19), None]);
    let edges = [&hour["series"][3], &hour["series"][4]].map(|s| [0, 1, 58, 59].map(|k| bps(s, k)));
    assert_eq!(
        edges,
        [[Some(18), None, None, None], [None, None, None, Some(17)]]
    );
    let other = &hour["other"];
    assert_eq!(
        (&other["bps"][29], &other["bps"][30]),
        (&Value::Null, &json!(0))
    );
    assert_eq!(
        (&other["pps"][30], &other["pps"][45]),
        (&json!(7), &Value::Null)
    );
    assert_eq!(bps(other, 40), Some(1));
    for metric in ["bps", "pps"] {
        for step in 0..60 {
            let parts: Vec<i64> = (hour["series"].as_array().unwrap().iter())
                .chain([other])
                .filter_map(|part| part[metric][step].as_i64())
                .collect();
            let sum = (!parts.is_empty()).then(|| parts.iter().sum::<i64>());
            assert_eq!(hour["total"][metric][step].as_i64(), sum, "{metric} {step}");
        }
    }
    // The step that contains 59:30 ends at 59:45. Minute 40 counts until 55:00.
    let quarter = &stored[0];
    assert_eq!(quarter["start"], json!(at(2_685)));
    assert_eq!(quarter["step_seconds"], 15);
    let held = [0, 40, 41].map(|step| bps(&quarter["total"], step));
    assert_eq!(held, [Some(10), Some(10), None]);
    assert_eq!(stored[1]["start"], json!(at(1_800)));
    assert_eq!(stored[1]["step_seconds"], 30);
}

#[tokio::test]
async fn every_auth_mode_and_only_the_three_windows() {
    let clock = Arc::new(ManualClock::new(now()));
    for mode in [AuthMode::None, AuthMode::Mtls] {
        let app = app(Arc::new(MockRepository::new()), mode, &clock);
        assert_eq!(read(&app, "").await.0, 200, "{mode:?}");
    }
    let repo = Arc::new(MockRepository::new());
    let detector = repo.mint_token_for_test("detector", TokenScope::Ingest, Some("a"));
    let operator = repo.mint_token_for_test("operator", TokenScope::Operator, None);
    use argon2::PasswordHasher;
    let hash = argon2::Argon2::default()
        .hash_password_with_salt(b"viewer-password", b"rates-viewer-salt")
        .unwrap()
        .to_string();
    let by = &AccessWriter::LocalCli;
    let viewer = OperatorRole::Viewer;
    repo.create_operator("viewer", &hash, viewer, None, by)
        .await
        .unwrap();
    let app = app(repo, AuthMode::Credentials, &clock);
    let login = Request::post("/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"username":"viewer","password":"viewer-password"}"#,
        ))
        .unwrap();
    let login = app.clone().oneshot(login).await.unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    let get = |query: &str| Request::get(format!("/v1/events/rates{query}"));
    let bearer = |token: &str| get("").header("authorization", format!("Bearer {token}"));
    assert_eq!(send(&app, get("")).await.0, 401);
    assert_eq!(send(&app, bearer("prefixd_unknown")).await.0, 401);
    assert_eq!(send(&app, bearer(&detector)).await.0, 403);
    assert_eq!(send(&app, bearer(&operator)).await.0, 200);
    for (window, status) in [
        ("", 200),
        ("?window=15m", 200),
        ("?window=30m", 200),
        ("?window=60m", 200),
        ("?window=", 400),
        ("?window=1h", 400),
        ("?window=15M", 400),
        ("?window=900", 400),
        ("?window=15m&window=60m", 400),
    ] {
        let (found, body) = send(&app, get(window).header("cookie", cookie)).await;
        assert_eq!(found, status, "{window} {body}");
        if status == 400 {
            assert!(body["code"].is_string(), "{body}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn one_answer_serves_its_window_for_five_seconds() {
    let repo = Arc::new(MockRepository::new());
    let clock = Arc::new(ManualClock::new(now()));
    let app = app(repo.clone(), AuthMode::None, &clock);
    let read = async |query| read(&app, query).await.1;
    let first = read("?window=60m").await;
    assert_eq!(first["series_count"], 0);
    let report = ban("a", "192.0.2.1", "syn_flood", 59 * 60, Some(G));
    repo.insert_event(&report).await.unwrap();
    clock.advance(SignedDuration::from_secs(1));
    tokio::time::advance(Duration::from_millis(4_999)).await;
    assert_eq!(read("?window=60m").await, first);
    assert_eq!(
        read("?window=30m").await["series_count"],
        1,
        "its own answer"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    let next = read("?window=60m").await;
    assert_eq!(next["series_count"], 1);
    assert_eq!(
        next["generated_at"],
        json!(now() + SignedDuration::from_secs(1))
    );
}

/// 20 readers and a database that does not answer: one read, one limit, no
/// stored failure. The locked table lets the statement start and never finish.
#[tokio::test]
async fn readers_that_wait_share_one_read_and_its_failure() {
    let (_container, pool) = postgres().await;
    let repo = Arc::new(Repository::new(pool.clone()));
    let report = ban("a", "192.0.2.1", "syn_flood", 59 * 60, Some(G));
    repo.insert_event(&report).await.unwrap();
    let clock = Arc::new(ManualClock::new(now()));
    let app = app(repo, AuthMode::None, &clock);
    let request = |query: &'static str| {
        let app = app.clone();
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let (status, body) = read(&app, query).await;
            (status, body, started.elapsed())
        })
    };
    let lock = async || {
        let mut held = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE events IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *held)
            .await
            .unwrap();
        held
    };
    let reads = async || -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE wait_event_type = 'Lock' AND query LIKE 'SELECT source, victim_ip%'
               AND datname = current_database()",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    // An answer that is too old must not come back when the next read fails.
    assert_eq!(request("").await.unwrap().0, 200);
    tokio::time::sleep(FRESH).await;
    let held = lock().await;
    let started = std::time::Instant::now();
    let mut requests = vec![request("")];
    lock_waiter(&pool, "SELECT source, victim_ip%").await;
    requests.extend((1..20).map(|_| request("")));
    // Every one of them has asked for the answer once these queries return.
    // At most one: a blocked backend can briefly report no wait event.
    for _ in 0..20 {
        assert!(reads().await <= 1, "more than one read");
    }
    for request in requests {
        let (status, body, waited) = request.await.unwrap();
        assert_eq!(status, 503, "{body}");
        assert_eq!(body["code"], "storage_unavailable");
        assert!(waited < Duration::from_secs(4), "{waited:?}");
    }
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "one read's limit"
    );
    println!("20 readers failed after {:?}", started.elapsed());
    assert_eq!(reads().await, 0);
    held.rollback().await.unwrap();
    let (status, body, _) = request("").await.unwrap();
    assert_eq!(
        (status, &body["series_count"]),
        (200, &json!(1)),
        "no failure is kept"
    );

    // The reader leaves, and those that wait for its read still get the answer.
    let held = lock().await;
    let first = request("?window=30m");
    lock_waiter(&pool, "SELECT source, victim_ip%").await;
    let others: Vec<_> = (0..5).map(|_| request("?window=30m")).collect();
    for _ in 0..5 {
        assert!(reads().await <= 1, "more than one read");
    }
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    held.rollback().await.unwrap();
    for other in others {
        assert_eq!(other.await.unwrap().0, 200);
    }
}
