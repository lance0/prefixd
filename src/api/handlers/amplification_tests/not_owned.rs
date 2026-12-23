use super::*;
use crate::alerting::{AlertEventType, AlertingService};
use crate::db::MockPause;
use crate::observability::metrics::METRICS_TEST_LOCK;
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

fn with_destinations(urls: &[String]) -> Fixture {
    fixture(OperationMode::Enforced, |settings, _| {
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.alerting.events = vec![AlertEventType::NotOwned];
        settings.alerting.destinations = urls
            .iter()
            .map(|url| serde_json::from_value(json!({"type":"generic", "url":url})).unwrap())
            .collect();
    })
}

async fn warnings(f: &Fixture) -> usize {
    f.state
        .alerting
        .read()
        .await
        .lock_notified()
        .iter()
        .filter(|a| a.event_type == AlertEventType::NotOwned)
        .count()
}

#[tokio::test]
async fn not_owned_requires_confirmed_storage_and_a_new_id_even_after_restart() {
    let _lock = METRICS_TEST_LOCK.lock().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = with_destinations(&[format!("http://{}", listener.local_addr().unwrap())]);
    let mut input = event("gap", "udp_flood", None);
    input.victim_ip = "198.51.100.10".into();
    f.repo.fail_event_outcomes.store(true, SeqCst);
    ban(&f, input.clone()).await.unwrap();
    assert_eq!(warnings(&f).await, 0);
    f.repo.fail_event_outcomes.store(false, SeqCst);
    let pause = Arc::new(MockPause::default());
    *f.repo.before_event_outcome.lock().unwrap() = Some(pause.clone());
    let retry = ban(&f, input.clone());
    tokio::pin!(retry);
    tokio::select! {
        () = pause.entered.notified() => (),
        result = &mut retry => panic!("returned before outcome write: {result:?}"),
        () = tokio::time::sleep(Duration::from_secs(2)) => panic!("outcome write not reached"),
    }
    assert_eq!(warnings(&f).await, 0);
    pause.release.notify_one();
    retry.await.unwrap();
    assert_eq!(warnings(&f).await, 1);
    // Start with an empty warning window so the throttle cannot hide a duplicate.
    let fresh = AlertingService::new(f.state.alerting.read().await.config().clone());
    f.state.alerting.write().await.value = fresh;
    assert!(matches!(
        ban(&f, input.clone()).await,
        Err(PrefixdError::DuplicateEvent { .. })
    ));
    assert_eq!(warnings(&f).await, 0);
    input.event_id = Some("new-gap".into());
    ban(&f, input).await.unwrap();
    assert_eq!(warnings(&f).await, 1);
    assert!(rows(&f).await.is_empty());
}

#[tokio::test]
async fn not_owned_single_batch_and_signal_adapters_share_the_warning_window() {
    let _lock = METRICS_TEST_LOCK.lock().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = with_destinations(&[format!("http://{}", listener.local_addr().unwrap())]);
    f.state.correlation_config.write().await.webhook_adapters = vec![
        serde_json::from_value(json!({"name":"gap", "enabled":true, "auth":{"type":"none"},
            "fields":{"victim_ip":"$.ip", "vector":"$.vector", "source_id":"$.id"}}))
        .unwrap(),
    ];
    let report = |id: &str, ip: &str| {
        json!({"source":"sample", "event_id":id,
        "timestamp":jiff::Timestamp::now(), "victim_ip":ip, "vector":"udp_flood"})
    };
    let ip = "198.51.100.1";
    let mut host: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/fastnetmon/outgoing-host-ban.json"
    ))
    .unwrap();
    host["ip"] = json!(ip);
    host["attack_details"]["attack_detection_threshold_direction"] = json!("incoming");
    let manager = json!({"version":"4", "status":"firing", "groupLabels":{}, "commonLabels":{},
        "commonAnnotations":{}, "externalURL":"https://alertmanager.example.com", "alerts":[{
            "status":"firing", "fingerprint":"gap", "startsAt":"2026-11-16T00:00:00Z",
            "labels":{"victim_ip":ip,"vector":"udp_flood","severity":"critical"}, "annotations":{}}]});
    for (path, body, status, count) in [
        ("/v1/events", report("single", ip), StatusCode::ACCEPTED, 1),
        (
            "/v1/events/batch",
            json!({"events":[report("same", "198.51.100.2"), report("other", "192.0.2.1")]}),
            StatusCode::ACCEPTED,
            2,
        ),
        ("/v1/signals/fastnetmon", host, StatusCode::ACCEPTED, 3),
        ("/v1/signals/alertmanager", manager, StatusCode::OK, 4),
        (
            "/v1/signals/webhook/gap",
            json!({"id":"gap", "ip":ip, "vector":"udp_flood"}),
            StatusCode::OK,
            5,
        ),
    ] {
        let reply = super::preview::post(&f, path, body, status).await;
        assert_eq!(warnings(&f).await, count, "{path}: {reply}");
    }
    assert!(rows(&f).await.is_empty());
    assert_eq!(f.speaker.announced_count().await, 0);
}

#[tokio::test]
async fn not_owned_slow_and_failed_delivery_block_neither_the_response_nor_a_rule() {
    let _lock = METRICS_TEST_LOCK.lock().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().fallback(
        move |uri: axum::http::Uri, axum::Json(body): axum::Json<Value>| {
            let tx = tx.clone();
            async move {
                tx.send((uri.path().to_owned(), body)).unwrap();
                match uri.path() {
                    "/slow" => std::future::pending().await,
                    "/fail" => StatusCode::BAD_REQUEST,
                    _ => StatusCode::OK,
                }
            }
        },
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let f = with_destinations(&["slow", "fail", "ok"].map(|path| format!("http://{addr}/{path}")));
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut missing = event("missing", "udp_flood", None);
        missing.victim_ip = "198.51.100.1".into();
        assert!(ban(&f, missing).await.unwrap().mitigation_id.is_none());
        let mut paths = Vec::new();
        for _ in 0..3 {
            let (path, body) = rx.recv().await.unwrap();
            assert_eq!(body["event_type"], "event.not_owned");
            paths.push(path);
        }
        paths.sort();
        assert_eq!(paths, ["/fail", "/ok", "/slow"]);
        ban(&f, event("covered", "udp_flood", None)).await.unwrap();
        assert_eq!(f.speaker.announced_count().await, 1);
        assert_eq!(warnings(&f).await, 1);
    })
    .await
    .expect("delivery waited on a stalled destination");
    server.abort();
}
