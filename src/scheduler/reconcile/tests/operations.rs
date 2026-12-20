use super::*;
use crate::observability::metrics::gather_controller_metrics;
use crate::scheduler::run_withdrawal_observer;
use tokio::time::advance;

pub(super) fn scrape(state: &AppState) -> String {
    state
        .fence
        .with_observation_epoch(|epoch| gather_controller_metrics(state, epoch))
}

fn has(text: &str, sample: &str) {
    assert!(text.lines().any(|line| line == sample), "missing {sample}");
}

pub(super) fn scheduler(state: Arc<AppState>) -> ReconciliationLoop {
    ReconciliationLoop::new(
        state.repo.clone(),
        state.announcer.clone(),
        30,
        state.is_dry_run(),
        state.fence.clone(),
    )
    .with_app_state(state)
}

#[tokio::test(start_paused = true)]
async fn withdrawal_samples_are_independent_keep_last_good_and_reset_on_takeover() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let state = action_state(repo.clone(), Arc::new(WriteOnly::default()));
    let guard = state.mitigation_lock.lock().await;
    state.fence.set(false);
    let mut observer = tokio_test::task::spawn(run_withdrawal_observer(state.clone()));
    let mut tick = || assert!(observer.poll().is_pending());
    tick();
    advance(Duration::from_secs(90)).await;
    tick();
    let standby = scrape(&state);
    has(&standby, "prefixd_controller_fence_active 0");
    assert!(!standby.contains("prefixd_operational_active_seconds"));
    assert!(!standby.contains("prefixd_withdrawal_sample_success"));
    state.fence.set(true);
    tick();
    advance(Duration::from_millis(1)).await;
    tick();
    let empty = scrape(&state);
    has(&empty, "prefixd_controller_fence_active 1");
    has(&empty, "prefixd_withdrawals_pending 0");
    has(&empty, "prefixd_withdrawal_sample_success 1");
    assert_eq!(state.fence.active_duration(), Duration::from_millis(1));
    let mut request = WithdrawalRequest::new(
        &expired_mitigation("192.0.2.1"),
        false,
        "operator",
        "test",
        "private-marker".into(),
        false,
    )
    .unwrap();
    request.requested_at -= chrono::TimeDelta::seconds(121);
    repo.insert_withdrawal_for_test(request.clone());
    advance(Duration::from_secs(15)).await;
    tick();
    let turn = state.fence.begin_turn().unwrap();
    crate::scheduler::operations::reconciliation(&state, &turn, true);
    let before = scrape(&state);
    has(&before, "prefixd_withdrawals_pending 1");
    assert!(!before.contains("prefixd_withdrawal_oldest_age_seconds"));
    advance(Duration::from_secs(60)).await;
    tick();
    // A later completion between sample and scrape must not hide a valid age.
    crate::scheduler::operations::reconciliation(&state, &turn, false);
    let good = scrape(&state);
    has(&good, "prefixd_withdrawals_pending 1");
    assert!(
        good.lines()
            .find_map(|line| line.strip_prefix("prefixd_withdrawal_oldest_age_seconds "))
            .unwrap()
            .parse::<f64>()
            .unwrap()
            >= 120.0
    );
    assert!(!good.contains("private-marker"));
    let last_good = good
        .lines()
        .find(|line| line.starts_with("prefixd_withdrawal_last_success_timestamp_seconds "))
        .unwrap();
    request.target_id = Some(uuid::Uuid::new_v4());
    repo.insert_withdrawal_for_test(request);
    advance(Duration::from_secs(15)).await;
    tick();
    let failed = scrape(&state);
    has(&failed, "prefixd_withdrawal_sample_success 0");
    has(&failed, "prefixd_withdrawals_pending 1");
    has(&failed, last_good);
    drop(guard);
    state.fence.set(false);
    state.fence.set(true);
    assert!(!scrape(&state).contains("prefixd_withdrawals_pending"));
    has(&scrape(&state), "prefixd_operational_active_seconds 0");
    tick();
    advance(Duration::from_millis(1)).await;
    tick();
    let failed = scrape(&state);
    has(&failed, "prefixd_withdrawal_sample_success 0");
    assert!(!failed.contains("prefixd_withdrawals_pending"));
    assert!(!failed.contains("prefixd_withdrawal_last_success_timestamp_seconds"));
    state.trigger_shutdown();
    assert!(observer.poll().is_ready());
}

#[tokio::test(start_paused = true)]
async fn drain_disables_observations_without_releasing_the_fence() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let state = action_state(Arc::new(MockRepository::new()), action_speaker(0));
    let initial = scrape(&state);
    has(&initial, "prefixd_operational_monitoring_enabled 1");
    has(&initial, "prefixd_controller_draining 0");
    state.trigger_shutdown();
    advance(Duration::from_secs(180)).await;
    let drained = scrape(&state);
    has(&drained, "prefixd_operational_monitoring_enabled 0");
    has(&drained, "prefixd_controller_draining 1");
    has(&drained, "prefixd_controller_fence_active 1");
}

#[tokio::test]
async fn peer_scrape_retains_one_complete_observation_during_replacement() {
    use crate::bgp::SessionState::{Established, Idle};
    use crate::scheduler::operations::speaker;
    use prometheus::core::Collector;
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let state = action_state(Arc::new(MockRepository::new()), action_speaker(0));
    let turn = state.fence.begin_turn().unwrap();
    let peer = |name: &str, state| PeerStatus {
        name: name.into(),
        address: "192.0.2.1".into(),
        state,
        ..PeerStatus::default()
    };
    speaker(
        &state,
        &turn,
        Some(&Ok(vec![
            peer("old", Established),
            peer("kept", Established),
        ])),
    );
    let in_flight = state.observations.current(Some(turn.epoch()));
    speaker(&state, &turn, Some(&Ok(vec![peer("kept", Idle)])));
    let now = scrape(&state);
    has(
        &now,
        r#"prefixd_bgp_session_up{backend="mock",peer="kept"} 0"#,
    );
    assert!(!now.contains("peer=\"old\""));
    has(&now, "prefixd_speaker_observation_consecutive_failures 0");
    let old = in_flight.peers.unwrap().collect();
    assert_eq!(old[0].get_metric().len(), 2);
    assert!(
        old[0]
            .get_metric()
            .iter()
            .all(|m| m.get_gauge().value() == 1.0)
    );
    speaker(&state, &turn, None);
    let unsupported = scrape(&state);
    has(&unsupported, "prefixd_speaker_observation_supported 0");
    has(
        &unsupported,
        r#"prefixd_bgp_session_up{backend="mock",peer="kept"} 0"#,
    );
    speaker(&state, &turn, Some(&Ok(vec![])));
    assert!(!scrape(&state).contains("prefixd_bgp_session_up{"));
    speaker(&state, &turn, Some(&Ok(vec![peer("kept", Established)])));
    state.fence.set(false);
    state.fence.set(true);
    assert!(!scrape(&state).contains("prefixd_bgp_session_up{"));
}

#[tokio::test(start_paused = true)]
async fn future_withdrawals_warn_at_most_once_per_five_minutes() {
    let logs = CapturedLogs::default();
    let _capture = capture(tracing_subscriber::fmt().with_writer(logs.clone()).finish());
    let repo = Arc::new(MockRepository::new());
    let state = action_state(repo.clone(), Arc::new(WriteOnly::default()));
    let mut request = WithdrawalRequest::new(
        &expired_mitigation("192.0.2.1"),
        false,
        "operator",
        "test",
        "private".into(),
        false,
    )
    .unwrap();
    request.requested_at += chrono::TimeDelta::hours(1);
    repo.insert_withdrawal_for_test(request);
    let mut observer = tokio_test::task::spawn(run_withdrawal_observer(state.clone()));
    assert!(observer.poll().is_pending());
    for (millis, expected) in [(1, 1), (285_000, 1), (15_000, 2)] {
        advance(Duration::from_millis(millis)).await;
        assert!(observer.poll().is_pending());
        assert_eq!(
            logs.text().matches("ahead of the database clock").count(),
            expected
        );
    }
}

#[tokio::test(start_paused = true)]
async fn observation_failures_measure_distinct_completions_and_not_scrapes() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = action_speaker(5);
    let state = action_state(Arc::new(MockRepository::new()), speaker.clone());
    let scheduler = scheduler(state.clone());
    assert!(!scrape(&state).contains("prefixd_reconciliation_last_completed_timestamp_seconds"));
    for (elapsed, count, span) in [
        (0, 1, 0),
        (59, 2, 59),
        (1, 3, 60),
        (120, 4, 180),
        (130, 5, 310),
    ] {
        advance(Duration::from_secs(elapsed)).await;
        scheduler.record_run().await;
        let text = scrape(&state);
        has(&text, "prefixd_observation_freshness_seconds 120");
        has(&text, "prefixd_speaker_observation_supported 1");
        has(
            &text,
            &format!("prefixd_speaker_observation_consecutive_failures {count}"),
        );
        has(
            &scrape(&state),
            &format!("prefixd_speaker_observation_failure_span_seconds {span}"),
        );
        has(&text, "prefixd_reconciliation_consecutive_failures 0");
    }
    speaker.mode.store(4, SeqCst);
    for _ in 0..3 {
        advance(Duration::from_secs(130)).await;
        scheduler.record_run().await;
    }
    let text = scrape(&state);
    has(&text, "prefixd_speaker_observation_consecutive_failures 0");
    has(&text, "prefixd_reconciliation_consecutive_failures 3");
    has(&text, "prefixd_reconciliation_failure_span_seconds 260");
    state.fence.set(false);
    state.fence.set(true);
    let text = scrape(&state);
    assert!(!text.contains("prefixd_reconciliation_consecutive_failures"));
    assert!(!text.contains("prefixd_speaker_observation_supported"));
    scheduler.record_run().await;
    has(
        &scrape(&state),
        "prefixd_reconciliation_consecutive_failures 1",
    );
}

struct Probe {
    repo: Arc<MockRepository>,
    calls: AtomicUsize,
    inner: MockAnnouncer,
}

impl FlowSpecAnnouncer for Probe {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        Some(self)
    }
    fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(&self.inner)
    }
}

#[async_trait::async_trait]
impl FlowSpecWriter for Probe {
    async fn announce(&self, _: &FlowSpecRule, _: AddAuth<'_>) -> Result<()> {
        panic!("unexpected announcement")
    }
    async fn withdraw(&self, _: &FlowSpecRule, _: &Turn) -> Result<()> {
        panic!("unexpected withdrawal")
    }
}

#[async_trait::async_trait]
impl PeerObserver for Probe {
    async fn session_status(&self) -> Result<Vec<PeerStatus>> {
        self.calls.fetch_add(1, SeqCst);
        // All mutation stages have finished. Only the export read will fail.
        self.repo.fail_active_reads.store(true, SeqCst);
        self.inner.session_status().await
    }
}

#[tokio::test]
async fn empty_and_idle_are_successes_and_export_inventory_is_not_a_pass_failure() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    for peers in [
        vec![],
        vec![PeerStatus {
            name: "test".into(),
            address: "192.0.2.1".into(),
            state: crate::bgp::SessionState::Idle,
            ..PeerStatus::default()
        }],
    ] {
        let repo = Arc::new(MockRepository::new());
        let probe = Arc::new(Probe {
            repo: repo.clone(),
            calls: AtomicUsize::new(0),
            inner: MockAnnouncer::with_peers(peers),
        });
        let state = action_state(repo, probe.clone());
        scheduler(state.clone()).record_run().await;
        let text = scrape(&state);
        has(&text, "prefixd_speaker_observation_supported 1");
        has(&text, "prefixd_speaker_observation_consecutive_failures 0");
        assert!(text.contains("prefixd_speaker_observation_last_completed_timestamp_seconds"));
        has(&text, "prefixd_reconciliation_consecutive_failures 0");
        has(&text, "prefixd_flowspec_export_read_errors 1");
        assert_eq!(probe.calls.load(SeqCst), 1);
    }
}

#[tokio::test]
async fn unsupported_dry_run_is_not_a_successful_empty_observation() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let mut state = action_state(
        Arc::new(MockRepository::new()),
        Arc::new(WriteOnly::default()),
    );
    let settings = &mut Arc::get_mut(&mut state).unwrap().settings;
    settings.mode = crate::config::OperationMode::DryRun;
    settings.timers.reconciliation_interval_seconds = 90;
    scheduler(state.clone()).record_run().await;
    let text = scrape(&state);
    has(&text, "prefixd_operational_monitoring_enabled 0");
    has(&text, "prefixd_observation_freshness_seconds 270");
    has(&text, "prefixd_speaker_observation_supported 0");
    assert!(!text.contains("prefixd_speaker_observation_consecutive_failures"));
}
