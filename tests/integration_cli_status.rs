use axum::{Json, Router, routing::get};
use serde_json::{Value, json};
use std::time::Duration;

fn health(extra: Value) -> Value {
    let mut body = json!({
        "status": "healthy",
        "bgp_sessions": {},
        "active_mitigations": 0,
        "database": "connected",
        "gobgp": { "status": "connected" },
    });
    for (key, value) in extra.as_object().unwrap() {
        body[key.as_str()] = value.clone();
    }
    body
}

#[path = "common/cli_watch.rs"]
mod cli_watch;
use cli_watch::watch;

async fn run(body: Value, format: &str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let settings = json!({ "settings": { "mode": "enforced" } });
    let app = Router::new()
        .route(
            "/v1/health/detail",
            get(move || {
                let body = body.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/v1/config/settings",
            get(move || {
                let settings = settings.clone();
                async move { Json(settings) }
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args([
                "--api",
                &format!("http://{addr}"),
                "--format",
                format,
                "status",
            ])
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .env_remove("PREFIXD_API_TOKEN")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    server.abort();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
async fn status_shows_detector_watches_in_human_and_json() {
    let rows = vec![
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
        watch(
            "golf",
            60,
            Some(200),
            Some(5),
            "current",
            "stale",
            None,
            None,
        ),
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
        watch(
            "juliet",
            90,
            None,
            None,
            "unknown",
            "not_monitored",
            None,
            Some("fence_lost"),
        ),
    ];
    let body = health(json!({
        "uptime_seconds": 43200,
        "detector_watches": rows.clone(),
    }));
    let text = run(body.clone(), "table").await;
    assert!(text.contains("Status: healthy"), "{text}");
    assert!(text.contains("Controller uptime: 43200s"), "{text}");
    assert!(text.contains("Detector watches:"), "{text}");
    for expected in [
        "  alpha: waiting, no heartbeat yet, watched 15s, traffic waiting (no progress yet), interval 60s",
        "  bravo: current, last heartbeat 12s ago, watched 120s, traffic current (age 3s), interval 90s",
        "  charlie: current, last heartbeat 12s ago, watched 120s, traffic not monitored, interval 90s",
        "  delta: current, last heartbeat 5s ago, watched 20s, traffic waiting (no progress yet), interval 90s",
        "  echo: silent, last heartbeat 65s ago, watched 100s, traffic unobserved, interval 60s",
        "  foxtrot: current, last heartbeat 5s ago, watched 200s, traffic stale (age 130s), interval 60s",
        "  golf: current, last heartbeat 5s ago, watched 200s, traffic stale (no progress reported), interval 60s",
        "  hotel: unknown (standby), no heartbeat since reset, traffic unobserved, interval 90s",
        "  india: unknown (credential store unavailable), no heartbeat since reset, traffic unobserved, interval 90s",
        "  juliet: unknown (fence lost), no heartbeat since reset, traffic not monitored, interval 90s",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    let json = run(body, "json").await;
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["status"], "healthy");
    assert_eq!(parsed["uptime_seconds"], json!(43200));
    assert_eq!(parsed["detector_watches"], json!(rows));
}

#[tokio::test]
async fn status_marks_legacy_detector_watches_unavailable() {
    let legacy = health(json!({}));
    let text = run(legacy.clone(), "table").await;
    assert!(text.contains("Controller uptime: unavailable"), "{text}");
    assert!(text.contains("Detector watches: not available"), "{text}");
    assert!(!text.contains("Detector watches: off"), "{text}");
    assert!(!text.contains("traffic current"), "{text}");
    let json = run(legacy, "json").await;
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["detector_watches"], Value::Null);
    assert_eq!(parsed["uptime_seconds"], Value::Null);

    let off = health(json!({
        "uptime_seconds": 0,
        "detector_watches": [],
    }));
    let text = run(off.clone(), "table").await;
    assert!(text.contains("Controller uptime: 0s"), "{text}");
    assert!(text.contains("Detector watches: off"), "{text}");
    assert!(!text.contains("Detector watches: not available"), "{text}");
    let json = run(off, "json").await;
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["detector_watches"], json!([]));
    assert_eq!(parsed["uptime_seconds"], json!(0));

    // An unreadable additive field stays unavailable instead of failing status.
    let malformed = health(json!({
        "uptime_seconds": "soon",
        "detector_watches": [{
            "source": "fastnetmon",
            "interval_seconds": 90,
            "watch_elapsed_seconds": 10,
            "last_heartbeat_age_seconds": 5,
            "liveness": "future_state",
            "traffic": "current",
            "traffic_age_seconds": 1,
            "reset_reason": null
        }],
    }));
    let text = run(malformed.clone(), "table").await;
    assert!(text.contains("Detector watches: not available"), "{text}");
    let json = run(malformed, "json").await;
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["status"], "healthy");
    assert_eq!(parsed["detector_watches"], Value::Null);
    assert_eq!(parsed["uptime_seconds"], Value::Null);
}

#[tokio::test]
async fn status_escapes_detector_source_in_human_output() {
    let source = "fast\u{1b}[31m\nseeded_source";
    let body = health(json!({
        "uptime_seconds": 60,
        "detector_watches": [watch(
            source,
            60,
            Some(10),
            Some(1),
            "current",
            "not_monitored",
            None,
            None,
        )],
    }));
    let text = run(body.clone(), "table").await;
    assert!(
        text.contains(
            "fast\\u{1b}[31m\\nseeded_source: current, last heartbeat 1s ago, \
             watched 10s, traffic not monitored, interval 60s"
        ),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'), "{text:?}");
    let json = run(body, "json").await;
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["detector_watches"][0]["source"], source);
}
