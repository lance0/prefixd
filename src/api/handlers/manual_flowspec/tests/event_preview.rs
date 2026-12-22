use super::*;
use crate::domain::EventOutcomeRecord;
use crate::ws::WsMessage;
use axum::http::Request;
use tokio::sync::broadcast::{Receiver, error::TryRecvError};
use uuid::Uuid;

const PATH: &str = "/v1/events/preview";

fn sample() -> Value {
    json!({"event":{"source":"sample","victim_ip":"203.0.113.10","vector":"udp_flood"},"policy":{"kind":"loaded"}})
}

fn request(body: impl Into<Body>) -> Request<Body> {
    Request::post(PATH)
        .header("content-type", "application/json")
        .body(body.into())
        .unwrap()
}

async fn configuration(f: &Fixture) -> Value {
    let s = &f.state;
    let books = s.playbooks.read().await;
    let correlation = s.correlation_config.read().await;
    json!({
        "settings":s.settings,
        "playbooks":&books.value,
        "inventory":&*s.inventory.read().await,
        "correlation":&correlation.value,
        "alerting":s.alerting.read().await.config(),
        "inventory_loaded_at":*s.inventory_loaded_at.read().await,
        "playbooks_loaded_at":*s.playbooks_loaded_at.read().await,
        "correlation_loaded_at":*s.correlation_loaded_at.read().await,
        "alerting_loaded_at":*s.alerting_loaded_at.read().await,
    })
}

struct Watch {
    fixture: Fixture,
    app: axum::Router,
    feed: Receiver<WsMessage>,
    config: Value,
}

impl Watch {
    async fn new() -> Self {
        let f = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        f.state.playbooks.write().await.value = serde_json::from_value(json!({"playbooks":[{
            "name":"udp", "match":{"vector":"udp_flood"},
            "steps":[{"action":"police","rate_bps":5000000,"ttl_seconds":120}]
        }]}))
        .unwrap();
        let inventory: Inventory =
            crate::config::parse_yaml(include_str!("../../../../../configs/inventory.yaml"))
                .unwrap();
        *f.state.inventory.write().await = Inventory::new(inventory.customers);
        f.record_audit_baseline().await;
        Self {
            app: crate::api::create_test_router(f.state.clone()),
            feed: f.state.ws_broadcast.subscribe(),
            config: configuration(&f).await,
            fixture: f,
        }
    }

    async fn clean(&mut self) {
        let f = &self.fixture;
        assert_eq!(f.repo.write_attempts(), 0, "repository write");
        assert_eq!(f.speaker.calls.load(SeqCst), 0, "speaker RPC");
        assert_eq!(
            f.speaker.registrations.load(SeqCst),
            0,
            "scope registration"
        );
        assert!(
            f.state.alerting.read().await.lock_notified().is_empty(),
            "alert sent"
        );
        assert!(
            matches!(self.feed.try_recv(), Err(TryRecvError::Empty)),
            "WebSocket broadcast"
        );
        assert_eq!(self.config, configuration(f).await, "configuration changed");
        assert_eq!(f.state.event_preview_slots.available_permits(), 2);
        f.assert_no_mutations().await;
    }
}

#[tokio::test]
async fn preview_never_changes_state() {
    let mut watch = Watch::new().await;
    let mut refused = sample();
    refused["event"]["top_dst_ports"] = json!([80]);
    let mut no_match = sample();
    no_match["event"]["vector"] = json!("syn_flood");
    for (input, status) in [
        (sample(), "selected"),
        (no_match, "no_match"),
        (refused, "refused"),
    ] {
        let response = watch
            .app
            .clone()
            .oneshot(request(input.to_string()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["policy"]["status"],
            status
        );
        watch.clean().await;
    }
    for policy in [
        Value::Null,
        json!({"kind":"draft"}),
        json!({"kind":"loaded","playbooks":[]}),
        json!({"kind":"other"}),
    ] {
        let body = json!({"event":sample()["event"],"policy":policy});
        let r = watch
            .app
            .clone()
            .oneshot(request(body.to_string()))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        watch.clean().await;
    }
    for input in [
        "{",
        r#"{"event":{"vector":"udp_flood","source":"a","source":"b","victim_ip":"203.0.113.10"},"policy":{"kind":"loaded"}}"#,
    ] {
        let r = watch.app.clone().oneshot(request(input)).await.unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        watch.clean().await;
    }
}

#[tokio::test(start_paused = true)]
async fn preview_limits_are_separate_from_ingest_and_operator_requests() {
    let mut settings = Fixture::settings();
    settings.http.rate_limit.burst = 1;
    settings.http.rate_limit.events_per_second = 1;
    let f = Fixture::new(settings, FlowSpecMatchSupport::ALL);
    let app = crate::api::create_test_router(f.state.clone());
    let oversized = request(" ".repeat(1024 * 1024 + 1));
    assert_eq!(
        app.clone().oneshot(oversized).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let limited = app
        .clone()
        .oneshot(request(sample().to_string()))
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers()["retry-after"], "1");
    for path in ["/v1/events", "/v1/mitigations"] {
        let invalid = Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from("{"))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(invalid).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_timeout_overload_and_epoch_change() {
    let mut watch = Watch::new().await;
    let state = watch.fixture.state.clone();
    let pending = || Box::pin(watch.app.clone().oneshot(request(sample().to_string())));
    let lock = state.playbooks.write().await;
    let mut first = pending();
    let mut second = pending();
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut second).is_pending());
    assert_eq!(state.event_preview_slots.available_permits(), 0);
    let mut third = pending();
    let std::task::Poll::Ready(Ok(busy)) = futures_util::poll!(&mut third) else {
        panic!("third preview queued")
    };
    assert_eq!(busy.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(busy.headers()["retry-after"], "1");
    drop(first);
    assert_eq!(state.event_preview_slots.available_permits(), 1);
    tokio::time::advance(std::time::Duration::from_secs(5)).await;
    assert_eq!(
        second.await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(state.event_preview_slots.available_permits(), 2);
    let mut reading = pending();
    assert!(futures_util::poll!(&mut reading).is_pending());
    state.fence.set(false);
    assert_eq!(
        pending().await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    state.fence.set(true);
    drop(lock);
    assert_eq!(
        reading.await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(pending().await.unwrap().status(), StatusCode::OK);
    watch.clean().await;
}

#[tokio::test]
#[should_panic(expected = "repository write")]
async fn detects_failed_write() {
    let mut w = Watch::new().await;
    let repo = &w.fixture.repo;
    repo.fail_event_outcomes.store(true, SeqCst);
    assert!(
        repo.record_event_outcome(Uuid::nil(), &EventOutcomeRecord::default(), None)
            .await
            .is_err()
    );
    w.clean().await;
}

#[tokio::test]
#[should_panic(expected = "repository write")]
async fn detects_failed_paused_ban() {
    let mut w = Watch::new().await;
    let mut input = sample()["event"].clone();
    input["timestamp"] = json!(chrono::Utc::now());
    let mut event = crate::domain::AttackEvent::from_input(serde_json::from_value(input).unwrap());
    event.ban_admission_pop = Some(w.fixture.state.settings.pop.clone());
    let repo = &w.fixture.repo;
    assert!(repo.store_paused_ban(&event, false, None).await.is_err());
    w.clean().await;
}

#[tokio::test]
#[should_panic(expected = "speaker RPC")]
async fn detects_rpc() {
    let mut w = Watch::new().await;
    let _ = w.fixture.speaker.rpc::<()>();
    w.clean().await;
}

#[tokio::test]
#[should_panic(expected = "scope registration")]
async fn detects_registration() {
    let mut w = Watch::new().await;
    w.fixture.speaker.register_scope(None).unwrap();
    w.clean().await;
}

#[tokio::test]
#[should_panic(expected = "configuration changed")]
async fn detects_config_change() {
    let mut w = Watch::new().await;
    w.fixture.state.playbooks.write().await.playbooks.clear();
    w.clean().await;
}

#[tokio::test]
#[should_panic(expected = "alert sent")]
async fn detects_alert() {
    let mut w = Watch::new().await;
    w.fixture
        .state
        .alerting
        .read()
        .await
        .clone()
        .notify(crate::alerting::Alert::test_alert());
    w.clean().await;
}

#[tokio::test]
#[should_panic(expected = "WebSocket broadcast")]
async fn detects_broadcast() {
    let mut w = Watch::new().await;
    w.fixture
        .state
        .ws_broadcast
        .send(WsMessage::ResyncRequired {})
        .unwrap();
    w.clean().await;
}
