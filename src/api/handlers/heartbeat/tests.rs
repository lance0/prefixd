use super::*;
use crate::config::{BgpMode, Inventory, Playbooks, Settings};
use crate::correlation::SourceConfig;
use crate::db::MockRepository;
use crate::domain::TokenScope;
use axum::Router;
use axum::body::Body;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tokio::time::advance;
use tower::ServiceExt;

struct Fixture {
    state: Arc<AppState>,
    repo: Arc<MockRepository>,
    app: Router,
    tokens: Vec<String>,
}

impl Fixture {
    fn new(count: usize) -> Self {
        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../../../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        let repo = Arc::new(MockRepository::new());
        let mut tokens = Vec::new();
        for index in 0..count {
            let name = format!("feed-{index}");
            tokens.push(repo.mint_token_for_test(&name, TokenScope::Ingest, Some(&name)));
            settings.correlation.sources.insert(
                name,
                SourceConfig {
                    heartbeat_interval_seconds: Some(60),
                    heartbeat_traffic: Some(true),
                    ..Default::default()
                },
            );
        }
        let state = AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo.clone(),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let app = crate::api::create_test_router(state.clone());
        Self {
            state,
            repo,
            app,
            tokens,
        }
    }

    async fn send(&self, token: &str, body: &'static str) -> StatusCode {
        let request = axum::http::Request::post("/v1/detectors/heartbeat")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        self.app.clone().oneshot(request).await.unwrap().status()
    }

    fn rows(&self) -> serde_json::Value {
        serde_json::to_value(self.state.detector_watches.snapshot(&self.state.fence).1).unwrap()
    }
}

#[tokio::test(start_paused = true)]
async fn heartbeat_identity_is_a_detector_not_an_admin() {
    let f = Fixture::new(1);
    let admin = f
        .repo
        .mint_token_for_test("operator", TokenScope::Admin, None);
    assert_eq!(f.send(&admin, "{}").await, StatusCode::FORBIDDEN);
    assert_eq!(f.rows()[0]["liveness"], "waiting");
}

#[tokio::test(start_paused = true)]
async fn heartbeat_one_lookup_per_attempt_and_no_lifecycle_wait() {
    for count in [3, 50] {
        let f = Fixture::new(count);
        let _guard = f.state.mitigation_lock.lock().await;
        let turn = f.state.fence.begin_turn().unwrap();
        let gap = Duration::from_millis(30_000 / count as u64);
        for _ in 0..2 {
            for token in &f.tokens {
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(1), f.send(token, "{}"))
                        .await
                        .unwrap(),
                    StatusCode::NO_CONTENT
                );
                advance(gap).await;
            }
            f.state.detector_watches.probe(&f.state, &turn).await;
        }
        assert_eq!(f.repo.token_reads.load(Relaxed), 2 * count);
    }
}

#[tokio::test(start_paused = true)]
async fn heartbeat_only_real_lookup_outage_resets_all_and_probe_restarts_wait() {
    let f = Fixture::new(2);
    let watches = &f.state.detector_watches;
    let fence = &f.state.fence;
    let turn = fence.begin_turn().unwrap();
    let ticket = watches.begin(fence, &turn).unwrap();
    f.repo.fail_token_touches.store(true, Relaxed);
    for token in &f.tokens {
        assert_eq!(
            f.send(token, r#"{"traffic_age_seconds":1}"#).await,
            StatusCode::NO_CONTENT
        );
    }
    tokio::task::yield_now().await;
    let unknown = crate::auth::token::generate().unwrap().0;
    assert_eq!(f.send(&unknown, "{}").await, StatusCode::UNAUTHORIZED);
    assert_eq!(f.rows()[1]["traffic_age_seconds"], 1);
    f.repo.fail_token_reads.store(true, Relaxed);
    assert_eq!(
        f.send(&f.tokens[0], "{}").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    for row in f.rows().as_array().unwrap() {
        assert_eq!(row["reset_reason"], "credential_store_unavailable");
        assert!(row["last_heartbeat_age_seconds"].is_null());
        assert!(row["traffic_age_seconds"].is_null());
    }
    watches.probe(&f.state, &turn).await;
    advance(Duration::from_secs(100)).await;
    f.repo.fail_token_reads.store(false, Relaxed);
    assert_eq!(
        f.send(&f.tokens[1], "{}").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(f.repo.token_reads.load(Relaxed), 5);
    watches.probe(&f.state, &turn).await;
    assert_eq!(f.repo.token_reads.load(Relaxed), 6);
    assert_eq!(
        watches.accept(fence, ticket, "feed-0", None),
        Err(Refusal::Unavailable)
    );
    assert_eq!(f.rows()[0]["watch_elapsed_seconds"], 0);
    assert_eq!(f.rows()[1]["liveness"], "waiting");
    advance(Duration::from_secs(60)).await;
    assert_eq!(f.rows()[1]["liveness"], "silent");
}

/// The sender disconnects before the answer. A store that misses the limit is
/// still an outage, also if it would answer later. A healthy one is not.
#[tokio::test(start_paused = true)]
async fn heartbeat_slow_lookup_counts_after_a_disconnect() {
    let millis = Duration::from_millis;
    for (delay, reset) in [
        (millis(999), None),
        (millis(2500), Some("credential_store_unavailable")),
    ] {
        let f = Fixture::new(1);
        assert_eq!(f.send(&f.tokens[0], "{}").await, StatusCode::NO_CONTENT);
        *f.repo.lookup_delay.lock().unwrap() = delay;
        {
            let request = f.send(&f.tokens[0], "{}");
            tokio::pin!(request);
            assert!(futures_util::poll!(&mut request).is_pending());
            tokio::task::yield_now().await;
        }
        assert_eq!(f.repo.token_reads.load(Relaxed), 2);
        tokio::time::sleep(LOOKUP_LIMIT - millis(1)).await;
        tokio::task::yield_now().await;
        assert!(f.rows()[0]["reset_reason"].is_null(), "{delay:?}");
        tokio::time::sleep(millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(f.rows()[0]["reset_reason"].as_str(), reset, "{delay:?}");
        let has_beat = !f.rows()[0]["last_heartbeat_age_seconds"].is_null();
        assert_eq!(has_beat, reset.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn heartbeat_takeover_during_auth_discards_late_receipt() {
    let f = Fixture::new(1);
    let token = &f.tokens[0];
    assert_eq!(f.send(token, "{}").await, StatusCode::NO_CONTENT);
    *f.repo.lookup_delay.lock().unwrap() = Duration::from_millis(900);
    let pending = f.send(token, "{}");
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    tokio::task::yield_now().await;
    assert_eq!(f.repo.token_reads.load(Relaxed), 2);
    f.state.fence.set(false);
    assert_eq!(f.rows()[0]["reset_reason"], "standby");
    f.state.fence.set(true);
    assert_eq!(pending.await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(f.rows()[0]["watch_elapsed_seconds"], 0);
    assert_eq!(f.rows()[0]["liveness"], "waiting");
}

#[tokio::test(start_paused = true)]
async fn heartbeat_traffic_toggle_keeps_liveness_but_starts_new_grace() {
    let f = Fixture::new(1);
    let watches = &f.state.detector_watches;
    let fence = &f.state.fence;
    let turn = fence.begin_turn().unwrap();
    let old = watches.begin(fence, &turn).unwrap();
    watches.accept(fence, old, "feed-0", Some(Some(0))).unwrap();
    advance(Duration::from_secs(55)).await;
    let mut config = f.state.settings.correlation.clone();
    config.sources.get_mut("feed-0").unwrap().heartbeat_traffic = Some(false);
    watches.configure(fence, &config);
    let rows = f.rows();
    assert_eq!(rows[0]["traffic"], "not_monitored");
    assert!(rows[0]["traffic_age_seconds"].is_null());
    assert_eq!(rows[0]["last_heartbeat_age_seconds"], 55);
    watches.configure(fence, &f.state.settings.correlation);
    assert_eq!(
        watches.accept(fence, old, "feed-0", Some(Some(1))),
        Err(Refusal::Unavailable)
    );
    let new = watches.begin(fence, &turn).unwrap();
    advance(Duration::from_secs(10)).await;
    watches.accept(fence, new, "feed-0", None).unwrap();
    assert_eq!(f.rows()[0]["traffic"], "waiting");
    advance(Duration::from_secs(50)).await;
    assert_eq!(f.rows()[0]["traffic"], "stale");
}

#[tokio::test(start_paused = true)]
async fn heartbeat_traffic_ages_independently_of_liveness_and_saturates() {
    let f = Fixture::new(2);
    let token = &f.tokens[0];
    assert_eq!(
        f.send(token, r#"{"traffic_age_seconds":12}"#).await,
        StatusCode::NO_CONTENT
    );
    advance(Duration::from_secs(59)).await;
    for token in &f.tokens {
        assert_eq!(
            f.send(token, r#"{"traffic_age_seconds":null}"#).await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(f.rows()[0]["traffic"], "waiting");
    advance(Duration::from_secs(1)).await;
    assert_eq!(f.send(token, "{}").await, StatusCode::NO_CONTENT);
    let rows = f.rows();
    assert_eq!(rows[0]["traffic_age_seconds"], 72);
    assert!(rows[1]["traffic_age_seconds"].is_null());
    for row in rows.as_array().unwrap() {
        assert_eq!(row["traffic"], "stale");
        assert_eq!(row["liveness"], "current");
    }
    advance(Duration::from_secs(1)).await;
    assert_eq!(
        f.send(token, r#"{"traffic_age_seconds":18446744073709551615}"#)
            .await,
        StatusCode::NO_CONTENT
    );
    advance(Duration::from_secs(60)).await;
    assert_eq!(f.rows()[0]["traffic_age_seconds"], u64::MAX);
    assert_eq!(f.rows()[0]["traffic"], "unobserved");
    assert_eq!(f.rows()[0]["liveness"], "silent");
}

impl Fixture {
    fn assert_counts(&self, live: [usize; 4], traffic: [usize; 4]) {
        let text = self.state.fence.with_observation_epoch(|epoch| {
            crate::observability::metrics::gather_controller_metrics(&self.state, epoch)
        });
        let actual = text
            .lines()
            .filter(|line| line.starts_with("prefixd_detector_"))
            .collect::<Vec<_>>();
        if self.state.fence.epoch().is_err() {
            assert!(actual.is_empty(), "{actual:?}");
            return;
        }
        assert_eq!(actual.len(), 8, "{actual:?}");
        for (metric, labels, counts) in [
            ("watches", ["waiting", "current", "silent", "unknown"], live),
            (
                "traffic",
                ["waiting", "current", "stale", "unobserved"],
                traffic,
            ),
        ] {
            for (label, count) in labels.into_iter().zip(counts) {
                let expected = format!("prefixd_detector_{metric}{{state=\"{label}\"}} {count}");
                assert!(
                    actual.contains(&expected.as_str()),
                    "{expected} missing from {actual:?}"
                );
            }
        }
    }

    async fn inspect(&self, epoch: Option<u64>) -> crate::doctor::DoctorReport {
        crate::doctor::observe(
            &self.state,
            epoch,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
    }
}

#[tokio::test(start_paused = true)]
async fn heartbeat_metrics_bound_labels_across_churn_and_ownership_changes() {
    let f = Fixture::new(100);
    let state = &f.state;
    let watches = &state.detector_watches;
    let fence = &state.fence;
    f.assert_counts([100, 0, 0, 0], [100, 0, 0, 0]);
    let mut config = state.settings.correlation.clone();
    config
        .sources
        .retain(|name, _| matches!(name.as_str(), "feed-0" | "feed-1" | "feed-2" | "feed-3"));
    config.sources.get_mut("feed-3").unwrap().heartbeat_traffic = None;
    watches.configure(fence, &config);
    let ticket = watches.begin(fence, &fence.begin_turn().unwrap()).unwrap();
    advance(Duration::from_secs(30)).await;
    watches
        .accept(fence, ticket, "feed-0", Some(Some(1)))
        .unwrap();
    watches.accept(fence, ticket, "feed-1", None).unwrap();
    watches.accept(fence, ticket, "feed-3", None).unwrap();
    advance(Duration::from_micros(29_999_999)).await;
    f.assert_counts([1, 3, 0, 0], [2, 1, 0, 0]);
    advance(Duration::from_micros(1)).await;
    f.assert_counts([0, 3, 1, 0], [0, 1, 1, 1]);
    advance(Duration::from_micros(1)).await;
    f.assert_counts([0, 3, 1, 0], [0, 1, 1, 1]);
    watches.outage(fence, ticket);
    f.assert_counts([0, 0, 0, 4], [0, 0, 0, 3]);
    fence.set(false);
    f.assert_counts([0; 4], [0; 4]);
    advance(Duration::from_secs(600)).await;
    fence.set(true);
    f.assert_counts([4, 0, 0, 0], [3, 0, 0, 0]);
    config.sources.clear();
    watches.configure(fence, &config);
    f.assert_counts([0; 4], [0; 4]);
    assert_eq!(f.repo.token_reads.load(Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn heartbeat_doctor_reports_quiet_silent_waiting_stale_and_unknown_sources() {
    use crate::doctor::DoctorState::*;
    let f = Fixture::new(4);
    let fence = &f.state.fence;
    let epoch = fence.epoch().ok();
    let watches = &f.state.detector_watches;
    let reasons = |report: crate::doctor::DoctorReport| {
        let rows = report.detector_watches.unwrap();
        let checks = report
            .checks
            .into_iter()
            .filter(|row| row.check == "detector_heartbeat")
            .collect::<Vec<_>>();
        assert_eq!(checks.len(), 4);
        assert_eq!(rows.len(), 4);
        for (i, (row, check)) in rows.iter().zip(&checks).enumerate() {
            assert_eq!(row.source, format!("feed-{i}"));
            assert_eq!(check.source.as_ref(), Some(&row.source));
            if row.reset_reason.is_some() {
                assert!(
                    row.last_heartbeat_age_seconds.is_none() && row.traffic_age_seconds.is_none()
                );
                assert!(check.observed_at.is_none());
            }
        }
        checks
            .into_iter()
            .map(|row| (row.state, row.reason))
            .collect::<Vec<_>>()
    };
    let mut config = f.state.settings.correlation.clone();
    config.sources.get_mut("feed-3").unwrap().heartbeat_traffic = None;
    watches.configure(fence, &config);
    let ticket = watches.begin(fence, &fence.begin_turn().unwrap()).unwrap();
    advance(Duration::from_secs(30)).await;
    watches
        .accept(fence, ticket, "feed-0", Some(Some(1)))
        .unwrap();
    watches.accept(fence, ticket, "feed-1", None).unwrap();
    watches.accept(fence, ticket, "feed-3", None).unwrap();
    let passing = (Pass, "detector_current".to_string());
    assert_eq!(
        reasons(f.inspect(epoch).await),
        [
            passing.clone(),
            (Unobserved, "detector_traffic_waiting".into()),
            (Unobserved, "detector_waiting".into()),
            passing.clone(),
        ]
    );
    advance(Duration::from_secs(30)).await;
    assert_eq!(
        reasons(f.inspect(epoch).await),
        [
            passing.clone(),
            (Fail, "detector_traffic_stale".into()),
            (Fail, "detector_silent".into()),
            passing,
        ]
    );
    watches.outage(fence, ticket);
    assert_eq!(
        reasons(f.inspect(epoch).await),
        vec![(Unobserved, "credential_store_unavailable".into()); 4]
    );
    fence.set(false);
    assert_eq!(
        reasons(f.inspect(None).await),
        vec![(Unobserved, "standby".into()); 4]
    );
    fence.set(true);
    let new = watches.begin(fence, &fence.begin_turn().unwrap()).unwrap();
    watches.accept(fence, new, "feed-0", Some(Some(0))).unwrap();
    assert_eq!(
        reasons(f.inspect(epoch).await),
        vec![(Unobserved, "fence_lost".into()); 4]
    );
    let fresh = reasons(f.inspect(fence.epoch().ok()).await);
    assert_eq!(fresh[0].0, Pass);
    assert_eq!(fresh[1].1, "detector_waiting");
}
