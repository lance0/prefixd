//! Detector incidents (ADR 047), on controlled time. A scenario that writes
//! runs on the in-memory store and on PostgreSQL.
use super::incident_evaluator_tests::{
    alerting, healthy_snapshot, held_sink, notified_since, set_snapshot, speaker_degraded, webhook,
};
use super::*;
use crate::alerting::{Alert, AlertEventType};
use crate::config::{AuthMode, BgpMode, Inventory, OperationMode, Playbooks, Settings};
use crate::correlation::{CorrelationConfig, SourceConfig};
use crate::db::postgres_server::EVENT_WAIT;
use crate::db::{MockRepository, RepositoryTrait};
use crate::domain::detector::Refusal;
use std::sync::atomic::Ordering::SeqCst;

const SEC: Duration = Duration::from_secs(1);
const MICRO: Duration = Duration::from_micros(1);
const HOLD: Duration = Duration::from_secs(60);

type Watched = (&'static str, u64, bool);

/// A controller of one POP with its evaluator, stepped by hand.
struct Rig {
    state: Arc<AppState>,
    turn: Turn,
    evaluator: IncidentEvaluator,
    stop: watch::Receiver<bool>,
    _stop: watch::Sender<bool>,
}

fn watches(sources: &[Watched]) -> CorrelationConfig {
    let mut config = CorrelationConfig::default();
    for (name, interval, traffic) in sources {
        config.sources.insert(
            (*name).into(),
            SourceConfig {
                heartbeat_interval_seconds: Some(*interval),
                heartbeat_traffic: traffic.then_some(true),
                ..Default::default()
            },
        );
    }
    config
}

fn controller(repo: Arc<dyn RepositoryTrait>, pop: &str, sources: &[Watched]) -> Arc<AppState> {
    controller_with(repo, pop, sources, |_| {})
}

fn controller_with(
    repo: Arc<dyn RepositoryTrait>,
    pop: &str,
    sources: &[Watched],
    change: impl FnOnce(&mut Settings),
) -> Arc<AppState> {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
    settings.pop = pop.into();
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.mode = OperationMode::Enforced;
    settings.http.auth.mode = AuthMode::Credentials;
    settings.correlation = watches(sources);
    change(&mut settings);
    AppState::new(
        settings,
        Inventory::new(vec![]),
        Playbooks { playbooks: vec![] },
        repo,
        Arc::new(crate::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
}

impl Rig {
    fn new(state: Arc<AppState>) -> Self {
        let (sender, stop) = watch::channel(false);
        Self {
            turn: state.fence.begin_turn().unwrap(),
            state,
            evaluator: IncidentEvaluator::default(),
            stop,
            _stop: sender,
        }
    }

    fn beat(&self, source: &str, age: Option<Option<u64>>) {
        let watches = &self.state.detector_watches;
        let ticket = watches.begin(&self.state.fence, &self.turn).unwrap();
        watches
            .accept(&self.state.fence, ticket, source, age)
            .unwrap();
    }

    fn configure(&self, sources: &[Watched]) {
        self.state
            .detector_watches
            .configure(&self.state.fence, &watches(sources));
    }

    async fn try_step(&mut self, snapshot: Snapshot) -> crate::error::Result<bool> {
        set_snapshot(&self.state, &self.turn, snapshot);
        self.evaluator
            .step(&self.state, &self.turn, &self.stop)
            .await
    }

    /// One evaluator step with every other input healthy.
    async fn step(&mut self) -> bool {
        self.try_step(healthy_snapshot(&self.state)).await.unwrap()
    }

    /// `ticks` checks five seconds apart; `beating` sources check in first.
    async fn run(&mut self, ticks: u32, beating: &[(&str, Option<Option<u64>>)]) {
        for _ in 0..ticks {
            pass(5 * SEC).await;
            for (source, age) in beating {
                self.beat(source, *age);
            }
            self.step().await;
        }
    }

    async fn open(&self) -> Option<OperationsIncident> {
        let pop = &self.state.settings.pop;
        self.state.repo.open_operations_incident(pop).await.unwrap()
    }

    async fn causes(&self) -> Vec<String> {
        self.open().await.map(|row| row.causes).unwrap_or_default()
    }

    /// Every alert so far, after the queue has drained.
    async fn alerts(&self) -> Vec<Alert> {
        let service = Arc::clone(&*self.state.alerting.read().await);
        let alerts = notified_since(&service, 0, self.evaluator.queued).await;
        assert_eq!(alerts.len(), self.evaluator.queued);
        alerts
    }
}

/// Move the monotonic clock, also in a test that otherwise runs in real time
/// because it waits for PostgreSQL.
async fn pass(duration: Duration) {
    let is_paused = {
        let before = Instant::now();
        std::thread::sleep(MICRO);
        Instant::now() == before
    };
    if is_paused {
        tokio::time::advance(duration).await;
    } else {
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::time::resume();
    }
}

fn mock() -> Arc<MockRepository> {
    Arc::new(MockRepository::new())
}

/// Stop one of two sources: one incident by its interval plus one check, one
/// alert however long it lasts and whoever joins, one recovery after the hold.
async fn silent_source_scenario(repo: Arc<dyn RepositoryTrait>) {
    let sources = [("fastnetmon", 90, false), ("watchdog", 60, false)];
    let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
    let mut other = Rig::new(controller(repo.clone(), "pop-b", &sources));
    let both = [("fastnetmon", None), ("watchdog", None)];
    for (source, _) in both {
        rig.beat(source, None);
        other.beat(source, None);
    }
    for tick in 1..=18 {
        rig.run(1, &both[1..]).await;
        assert_eq!(rig.open().await.is_some(), tick == 18, "tick {tick}");
        for (source, _) in both {
            other.beat(source, None);
        }
        other.step().await;
    }
    let opened = rig.open().await.unwrap();
    assert_eq!(opened.causes, [CAUSE_DETECTOR_SILENT]);
    // The other source goes silent too: other members, same cause, no alert.
    rig.run(20, &[]).await;
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].event_type, AlertEventType::OperationsDegraded);
    assert_eq!(alerts[0].causes, [CAUSE_DETECTOR_SILENT]);
    assert_eq!(
        alerts[0].message,
        "Operations degraded at pop-a: detector heartbeat missing. fastnetmon missed its 90 s \
         heartbeat; check process, path and token"
    );
    assert_eq!(rig.open().await, Some(opened.clone()));

    // One recovered source does not clear for the other.
    rig.run(20, &both[..1]).await;
    assert_eq!(rig.open().await, Some(opened.clone()));
    rig.run(12, &both).await;
    assert_eq!(rig.open().await, Some(opened.clone()), "inside the hold");
    rig.run(1, &both).await;
    assert!(rig.open().await.is_none());
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[1].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(alerts[1].message, "Operations recovered at pop-a");
    let id = opened.incident_id.to_string();
    assert!(
        alerts
            .iter()
            .all(|alert| alert.incident_id == Some(id.clone()))
    );

    // The same source names at another POP are other watches.
    assert!(other.open().await.is_none());
    assert_eq!(other.alerts().await.len(), 0);
}

#[tokio::test(start_paused = true)]
async fn silent_source_opens_one_incident_in_memory() {
    silent_source_scenario(mock()).await;
}

#[cfg(feature = "test-utils")]
#[tokio::test]
async fn silent_source_opens_one_incident_in_postgres() {
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    silent_source_scenario(Arc::new(crate::db::Repository::new(pool))).await;
}

/// ADR 047: the recovery floor is not the whole hold for slower controllers.
#[tokio::test(start_paused = true)]
async fn detector_recovery_waits_two_long_reconciliation_intervals() {
    let mut rig = Rig::new(controller_with(
        mock(),
        "pop-a",
        &[("feed", 60, false)],
        |s| {
            s.timers.reconciliation_interval_seconds = 45;
        },
    ));
    rig.beat("feed", None);
    rig.run(12, &[]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    rig.beat("feed", None);
    rig.step().await;
    let beats = [("feed", None)];
    rig.run(12, &beats).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT], "60 seconds");
    rig.run(5, &beats).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT], "85 seconds");
    rig.run(1, &beats).await;
    assert!(rig.open().await.is_none(), "90 seconds");
}

/// The next controller adopts the row without an alert. It does not know which
/// source failed, so waiting or a beat from another source clears nothing.
async fn takeover_scenario(repo: Arc<dyn RepositoryTrait>) {
    let sources = [("fastnetmon", 90, true), ("watchdog", 90, false)];
    let mut old = Rig::new(controller(repo.clone(), "pop-a", &sources));
    old.beat("watchdog", None);
    old.beat("fastnetmon", Some(Some(0)));
    old.run(18, &[("watchdog", None), ("fastnetmon", None)])
        .await;
    assert_eq!(old.causes().await, [CAUSE_DETECTOR_TRAFFIC_STALE]);
    assert_eq!(
        old.alerts().await[0].message,
        "Operations degraded at pop-a: detector traffic counters not advancing. Heartbeat \
         received from fastnetmon; no counter progress for 90 s; check the flow export to the \
         detector"
    );
    let opened = old.open().await;

    let state = controller(repo.clone(), "pop-a", &sources);
    state.fence.set(false);
    pass(300 * SEC).await;
    state.fence.set(true);
    old.state.fence.set(false);
    // Its inputs are old by now, so it tries to write and is refused.
    let late = old.try_step(healthy_snapshot(&old.state)).await;
    assert!(matches!(late, Err(PrefixdError::FenceLost)), "{late:?}");
    assert_eq!(old.evaluator.queued, 1, "a standby changed the incident");

    let mut new = Rig::new(state);
    // The wait before the takeover is no silence, and waiting is no recovery.
    new.run(17, &[]).await;
    assert_eq!(new.open().await, opened);
    // Neither beat says that it owed counter progress.
    new.run(20, &[("watchdog", None), ("fastnetmon", None)])
        .await;
    assert_eq!(new.open().await, opened);
    assert_eq!(new.alerts().await.len(), 0, "the takeover sent an alert");
    // The liveness-only watch owes no counters, so it holds nothing open.
    new.run(12, &[("fastnetmon", Some(Some(3)))]).await;
    assert_eq!(new.open().await, opened, "inside the hold");
    new.run(1, &[("fastnetmon", Some(Some(3)))]).await;
    assert!(new.open().await.is_none());
    let alerts = new.alerts().await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(
        alerts[0].incident_id,
        opened.map(|row| row.incident_id.to_string())
    );
    assert_eq!(
        alerts[0].message,
        "Operations recovered at pop-a. The failed detector is not known"
    );
}

#[tokio::test(start_paused = true)]
async fn takeover_with_a_stale_traffic_cause_needs_fresh_progress_in_memory() {
    takeover_scenario(mock()).await;
}

#[cfg(feature = "test-utils")]
#[tokio::test]
async fn takeover_with_a_stale_traffic_cause_needs_fresh_progress_in_postgres() {
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    takeover_scenario(Arc::new(crate::db::Repository::new(pool))).await;
}

/// After a takeover a silent cause waits for every watch, also for one that
/// has not checked in yet.
#[tokio::test(start_paused = true)]
async fn takeover_with_a_silent_cause_needs_every_watch() {
    let repo = mock();
    let causes = [CAUSE_DETECTOR_SILENT.to_string()];
    repo.record_operations_degraded("pop-a", &causes, None, None, None)
        .await
        .unwrap();
    let sources = [("fastnetmon", 600, false), ("watchdog", 60, false)];
    let mut rig = Rig::new(controller(repo, "pop-a", &sources));
    rig.run(60, &[("watchdog", None)]).await;
    assert_eq!(rig.causes().await, causes, "a waiting watch was healthy");
    rig.run(13, &[("watchdog", None), ("fastnetmon", None)])
        .await;
    assert!(rig.open().await.is_none());
}

/// The previous owner's COMMIT lands after this controller's first check. Its
/// row does not name the source either, so every watch must check in.
#[tokio::test(start_paused = true)]
async fn a_late_row_of_the_previous_owner_needs_every_watch() {
    let repo = mock();
    let sources = [("fastnetmon", 600, false), ("watchdog", 60, false)];
    let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
    rig.run(2, &[("watchdog", None)]).await;
    let causes = [CAUSE_DETECTOR_SILENT.to_string()];
    repo.record_operations_degraded("pop-a", &causes, None, None, None)
        .await
        .unwrap();
    rig.run(60, &[("watchdog", None)]).await;
    assert_eq!(rig.causes().await, causes, "a waiting watch was healthy");
    rig.run(13, &[("watchdog", None), ("fastnetmon", None)])
        .await;
    assert!(rig.open().await.is_none());
}

/// No false incident without a full interval, and the threshold is exact.
#[tokio::test(start_paused = true)]
async fn a_source_that_never_connects_opens_exactly_at_its_interval() {
    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 90, false)]));
    assert!(!rig.step().await, "waiting is no clean check");
    pass(90 * SEC - MICRO).await;
    rig.step().await;
    assert!(rig.open().await.is_none());
    pass(MICRO).await;
    rig.step().await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
}

/// Recovery ends exactly after the hold. A beat that came too late restarts it
/// even if both checks around it saw a current source.
#[tokio::test(start_paused = true)]
async fn a_late_beat_between_two_checks_restarts_the_hold() {
    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 60, true)]));
    rig.run(12, &[]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    rig.beat("fastnetmon", Some(Some(0)));
    rig.step().await;
    pass(60 * SEC - MICRO).await;
    rig.step().await;
    pass(2 * MICRO).await;
    rig.beat("fastnetmon", Some(Some(0)));
    rig.step().await;
    assert!(rig.open().await.is_some(), "the gap counted as healthy");
    pass(30 * SEC).await;
    rig.beat("fastnetmon", Some(Some(0)));
    pass(HOLD - 30 * SEC - MICRO).await;
    rig.step().await;
    assert!(rig.open().await.is_some(), "resolved before the hold");
    pass(MICRO).await;
    rig.step().await;
    assert!(rig.open().await.is_none());
}

/// The same for counters: the beats go on, but progress paused too long.
#[tokio::test(start_paused = true)]
async fn late_counter_progress_between_two_checks_restarts_the_hold() {
    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 60, true)]));
    rig.run(12, &[("fastnetmon", Some(None))]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_TRAFFIC_STALE]);
    pass(SEC).await;
    rig.beat("fastnetmon", Some(Some(0)));
    rig.step().await;
    pass(30 * SEC).await;
    rig.beat("fastnetmon", None);
    pass(30 * SEC - MICRO).await;
    rig.step().await;
    pass(2 * MICRO).await;
    rig.beat("fastnetmon", Some(Some(0)));
    rig.step().await;
    assert!(rig.open().await.is_some(), "the gap counted as progress");
    rig.run(12, &[("fastnetmon", Some(Some(0)))]).await;
    assert!(rig.open().await.is_none());
}

/// A blind token store discards every receipt. That breaks a hold, clears
/// nothing and opens nothing, and then every watch must check in again.
#[tokio::test(start_paused = true)]
async fn a_blind_period_breaks_the_hold_and_forgets_who_failed() {
    let repo = mock();
    let sources = [("fastnetmon", 60, false), ("watchdog", 300, false)];
    let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
    rig.beat("watchdog", None);
    rig.run(12, &[]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    rig.run(11, &[("fastnetmon", None)]).await;
    let watches = &rig.state.detector_watches;
    let ticket = watches.begin(&rig.state.fence, &rig.turn).unwrap();
    watches.outage(&rig.state.fence, ticket);
    repo.fail_token_reads.store(true, SeqCst);
    for _ in 0..100 {
        pass(5 * SEC).await;
        rig.state
            .detector_watches
            .probe(&rig.state, &rig.turn)
            .await;
        assert!(!rig.step().await, "a blind check is not clean");
    }
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    repo.fail_token_reads.store(false, SeqCst);
    rig.state
        .detector_watches
        .probe(&rig.state, &rig.turn)
        .await;
    rig.run(20, &[("fastnetmon", None)]).await;
    assert!(rig.open().await.is_some(), "watchdog has not checked in");
    rig.run(13, &[("fastnetmon", None), ("watchdog", None)])
        .await;
    assert!(rig.open().await.is_none());
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 2);
    // Every check of the incident has checked in again.
    assert_eq!(alerts[1].message, "Operations recovered at pop-a");
}

/// Without an incident a blind period opens none, and the wait starts over
/// when the store answers.
#[tokio::test(start_paused = true)]
async fn a_blind_period_opens_no_incident() {
    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 60, false)]));
    rig.run(11, &[]).await;
    let watches = &rig.state.detector_watches;
    let ticket = watches.begin(&rig.state.fence, &rig.turn).unwrap();
    watches.outage(&rig.state.fence, ticket);
    rig.run(50, &[]).await;
    assert!(rig.open().await.is_none());
    rig.state
        .detector_watches
        .probe(&rig.state, &rig.turn)
        .await;
    rig.run(11, &[]).await;
    assert!(rig.open().await.is_none());
    rig.run(1, &[]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    assert_eq!(rig.alerts().await.len(), 1);
}

/// Removing a check ends the wait for that source after a full hold, and the
/// alert says that the detector's recovery is not confirmed. Restoring it
/// needs a fresh beat.
#[tokio::test(start_paused = true)]
async fn a_removed_check_is_no_recovery_of_the_detector() {
    let both = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    let mut rig = Rig::new(controller(mock(), "pop-a", &both));
    let watchdog = [("watchdog", None)];
    rig.beat("watchdog", None);
    rig.run(12, &watchdog).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    rig.configure(&both[1..]);
    rig.run(12, &watchdog).await;
    assert!(rig.open().await.is_some(), "cleared at once");
    // Restored for one check: it waits again, so the hold breaks.
    rig.configure(&both);
    rig.run(1, &watchdog).await;
    rig.configure(&both[1..]);
    rig.run(12, &watchdog).await;
    assert!(rig.open().await.is_some(), "the restored watch was healthy");
    rig.run(1, &watchdog).await;
    assert!(rig.open().await.is_none());
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 2);
    assert_eq!(
        alerts[1].message,
        "Operations recovered at pop-a. A detector check was removed, so recovery of that \
         detector is not confirmed"
    );

    // A source that came back itself is a recovery without that sentence.
    rig.configure(&both);
    rig.run(12, &watchdog).await;
    rig.run(13, &[("fastnetmon", None), ("watchdog", None)])
        .await;
    assert_eq!(
        rig.alerts().await[3].message,
        "Operations recovered at pop-a"
    );
}

/// Counters stop, the source goes silent, comes back without progress and
/// then with it. Each fault clears only on its own evidence.
#[tokio::test(start_paused = true)]
async fn a_stale_cause_survives_silence_and_beats_without_progress() {
    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 60, true)]));
    let stale = CAUSE_DETECTOR_TRAFFIC_STALE;
    let silent = CAUSE_DETECTOR_SILENT;
    rig.run(12, &[("fastnetmon", Some(None))]).await;
    assert_eq!(rig.causes().await, [stale]);
    rig.run(12, &[]).await;
    assert_eq!(rig.causes().await, [silent, stale]);
    rig.run(30, &[]).await;
    assert_eq!(rig.causes().await, [silent, stale]);
    rig.run(13, &[("fastnetmon", None)]).await;
    assert_eq!(rig.causes().await, [stale]);
    rig.run(13, &[("fastnetmon", Some(Some(4)))]).await;
    assert!(rig.open().await.is_none());
    assert_eq!(rig.alerts().await.len(), 4);
}

/// Silence reports no new counter fault, and turning counters off retires only
/// that check.
#[tokio::test(start_paused = true)]
async fn silence_opens_no_counter_fault_and_counters_can_be_turned_off() {
    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 60, true)]));
    rig.beat("fastnetmon", Some(Some(0)));
    rig.run(40, &[]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    rig.run(1, &[("fastnetmon", None)]).await;
    assert_eq!(rig.causes().await.len(), 2);
    rig.configure(&[("fastnetmon", 60, false)]);
    rig.run(13, &[("fastnetmon", None)]).await;
    assert!(rig.open().await.is_none());
}

/// A detector cause shares the POP's incident with a speaker cause.
#[tokio::test(start_paused = true)]
async fn detector_and_speaker_causes_share_one_incident() {
    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 60, false)]));
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    let id = rig.open().await.unwrap().incident_id;
    pass(60 * SEC).await;
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    let row = rig.open().await.unwrap();
    assert_eq!(row.incident_id, id);
    assert_eq!(
        row.causes,
        [CAUSE_DETECTOR_SILENT, CAUSE_SPEAKER_OBSERVATION]
    );
    rig.run(14, &[]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    assert_eq!(rig.alerts().await.len(), 3);
}

/// Pause and a jump of the wall clock change nothing. Dry run records nothing.
#[tokio::test(start_paused = true)]
async fn pause_and_clock_jumps_do_not_matter_and_dry_run_only_displays() {
    let clock = Arc::new(crate::clock::ManualClock::new(jiff::Timestamp::now()));
    let state = controller(mock(), "pop-a", &[("fastnetmon", 60, false)]);
    let mut rig = Rig::new(state.with_clock(clock.clone()).unwrap());
    for tick in 1..=12 {
        pass(5 * SEC).await;
        clock.advance(jiff::SignedDuration::from_hours(if tick % 2 == 0 {
            30
        } else {
            -30
        }));
        let paused = Snapshot {
            automation: Some(AutomationSample {
                revision: 1,
                paused: true,
            }),
            ..healthy_snapshot(&rig.state)
        };
        rig.try_step(paused).await.unwrap();
        assert_eq!(rig.open().await.is_some(), tick == 12, "tick {tick}");
    }

    let dry_run = |settings: &mut Settings| settings.mode = OperationMode::DryRun;
    let mut rig = Rig::new(controller_with(
        mock(),
        "pop-a",
        &[("fastnetmon", 60, false)],
        dry_run,
    ));
    rig.run(20, &[]).await;
    assert!(rig.open().await.is_none());
    let (_, rows) = rig.state.detector_watches.snapshot(&rig.state.fence);
    assert_eq!(rows[0].liveness, WatchLiveness::Silent);
}

/// The incident store fails while a source goes silent and while it recovers.
/// Each transition commits and alerts once, later, and a failed read still
/// counts a silent check against the hold.
#[tokio::test(start_paused = true)]
async fn a_failing_incident_store_loses_and_repeats_no_transition() {
    let repo = mock();
    let mut rig = Rig::new(controller(
        repo.clone(),
        "pop-a",
        &[("fastnetmon", 60, false)],
    ));
    rig.run(11, &[]).await;
    repo.fail_operations_writes.store(true, SeqCst);
    for _ in 0..5 {
        pass(5 * SEC).await;
        assert!(rig.try_step(healthy_snapshot(&rig.state)).await.is_err());
    }
    assert!(rig.open().await.is_none());
    assert_eq!(rig.alerts().await.len(), 0, "alerted before the commit");
    repo.fail_operations_writes.store(false, SeqCst);
    rig.run(1, &[]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    assert_eq!(rig.alerts().await.len(), 1);

    rig.run(11, &[("fastnetmon", None)]).await;
    // 60 s later the row is read again. That read fails and the source is
    // silent, so the hold starts over.
    pass(60 * SEC).await;
    repo.fail_operations_reads.store(true, SeqCst);
    assert!(rig.try_step(healthy_snapshot(&rig.state)).await.is_err());
    repo.fail_operations_reads.store(false, SeqCst);
    rig.run(12, &[("fastnetmon", None)]).await;
    assert!(rig.open().await.is_some());
    rig.run(1, &[("fastnetmon", None)]).await;
    assert!(rig.open().await.is_none());
    assert_eq!(rig.alerts().await.len(), 2);
}

/// The running evaluator, the HTTP receiver and real tokens: revoke one of two
/// tokens, then restore it. A configuration reload that holds the alerting
/// lock and a destination that never answers delay no transition.
#[tokio::test(start_paused = true)]
async fn a_revoked_token_opens_one_incident_through_the_running_evaluator() {
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;

    let repo = mock();
    let mint = |name: &str, source: &str| {
        repo.mint_token_for_test(name, crate::domain::TokenScope::Ingest, Some(source))
    };
    let mut token = mint("fnm", "fastnetmon");
    let other = mint("dog", "watchdog");
    let (url, _accepted) = held_sink().await;
    let sources = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    let state = controller_with(repo.clone(), "pop-a", &sources, |settings| {
        settings.alerting = alerting(vec![webhook(url, true)]);
    });
    let service = Arc::clone(&*state.alerting.read().await);
    let app = crate::api::create_test_router(state.clone());
    let turn = state.fence.begin_turn().unwrap();
    let send = |token: String| {
        let request = Request::post("/v1/detectors/heartbeat")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let app = app.clone();
        async move { app.oneshot(request).await.unwrap().status() }
    };
    let reload = state.alerting.write().await;
    let runner = tokio::spawn(run_incident_evaluator(state.clone()));
    let mut opened_at = None;
    let mut resolved_at = None;
    // The last accepted beat of the revoked token is the one of second 0.
    for second in 0..240u64 {
        if second == 1 {
            crate::auth::token::revoke(&*repo, "fnm", "admin", jiff::Timestamp::now())
                .await
                .unwrap();
        }
        if second == 100 {
            token = mint("fnm-new", "fastnetmon");
        }
        if second % 10 == 0 {
            set_snapshot(&state, &turn, healthy_snapshot(&state));
            assert_eq!(send(other.clone()).await, StatusCode::NO_CONTENT);
            let expected = if (1..100).contains(&second) {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::NO_CONTENT
            };
            assert_eq!(send(token.clone()).await, expected);
        }
        tokio::time::advance(SEC).await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        let is_open = repo
            .open_operations_incident("pop-a")
            .await
            .unwrap()
            .is_some();
        if is_open && opened_at.is_none() {
            opened_at = Some(second + 1);
        }
        if !is_open && opened_at.is_some() && resolved_at.is_none() {
            resolved_at = Some(second + 1);
        }
    }
    let opened_at = opened_at.expect("no incident opened");
    assert!((60..=65).contains(&opened_at), "opened at {opened_at} s");
    let resolved_at = resolved_at.expect("the incident never resolved");
    assert!((160..=170).contains(&resolved_at), "at {resolved_at} s");
    assert!(
        service.lock_notified().is_empty(),
        "notified under the lock"
    );
    drop(reload);
    let alerts = tokio::time::timeout(EVENT_WAIT, notified_since(&service, 0, 2))
        .await
        .unwrap();
    let events: Vec<_> = alerts.iter().map(|alert| alert.event_type).collect();
    assert_eq!(
        events,
        [
            AlertEventType::OperationsDegraded,
            AlertEventType::OperationsRecovered
        ]
    );
    assert!(alerts[0].message.contains(". fastnetmon missed its 60 s"));
    assert_eq!(repo.operations_incident_count("pop-a"), 1);

    // A loss and regain of the fence starts a full wait, and the ticket of the
    // old tenure credits nothing.
    let old = state.detector_watches.begin(&state.fence, &turn).unwrap();
    state.fence.set(false);
    state.fence.set(true);
    let turn = state.fence.begin_turn().unwrap();
    set_snapshot(&state, &turn, healthy_snapshot(&state));
    assert_eq!(
        state
            .detector_watches
            .accept(&state.fence, old, "fastnetmon", None),
        Err(Refusal::Unavailable)
    );
    for _ in 0..55 {
        tokio::time::advance(SEC).await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(repo.operations_incident_count("pop-a"), 1);
    state.trigger_shutdown();
    runner.await.unwrap();
}

/// A longer interval makes an old beat, or old progress, look current. Only a
/// newer one ends the fault.
#[tokio::test(start_paused = true)]
async fn a_longer_interval_is_no_recovery() {
    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 60, false)]));
    rig.beat("fastnetmon", None);
    rig.run(12, &[]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
    rig.configure(&[("fastnetmon", 600, false)]);
    rig.run(1, &[]).await;
    rig.configure(&[("fastnetmon", 700, false)]);
    rig.run(20, &[]).await;
    assert!(rig.open().await.is_some(), "the old beat ended the silence");
    rig.run(1, &[("fastnetmon", None)]).await;
    rig.run(11, &[]).await;
    assert!(rig.open().await.is_some(), "resolved before the hold");
    rig.run(1, &[]).await;
    assert!(rig.open().await.is_none());

    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 60, true)]));
    rig.beat("fastnetmon", Some(Some(0)));
    rig.run(12, &[("fastnetmon", None)]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_TRAFFIC_STALE]);
    rig.configure(&[("fastnetmon", 600, true)]);
    // The sender goes on reporting the progress of second 0.
    for age in (65..=165).step_by(5) {
        rig.run(1, &[("fastnetmon", Some(Some(age)))]).await;
    }
    assert!(rig.open().await.is_some(), "old progress ended the fault");
    rig.run(1, &[("fastnetmon", Some(Some(2)))]).await;
    rig.run(11, &[("fastnetmon", None)]).await;
    assert!(rig.open().await.is_some(), "resolved before the hold");
    rig.run(1, &[]).await;
    assert!(rig.open().await.is_none());
}

/// Every reload applies the settings again. Progress from before one that
/// changed no interval is as good as any other.
#[tokio::test(start_paused = true)]
async fn an_unrelated_reload_does_not_delay_a_traffic_recovery() {
    let sources = [("fastnetmon", 90, true)];
    let mut rig = Rig::new(controller(mock(), "pop-a", &sources));
    rig.beat("fastnetmon", Some(Some(0)));
    rig.run(18, &[("fastnetmon", None)]).await;
    assert_eq!(rig.causes().await, [CAUSE_DETECTOR_TRAFFIC_STALE]);
    rig.run(3, &[("fastnetmon", None)]).await;
    rig.configure(&sources);
    // Reported 5 seconds after the reload, made 5 seconds before it.
    rig.run(1, &[("fastnetmon", Some(Some(10)))]).await;
    rig.run(11, &[("fastnetmon", None)]).await;
    assert!(rig.open().await.is_some(), "resolved before the hold");
    rig.run(1, &[("fastnetmon", None)]).await;
    assert!(
        rig.open().await.is_none(),
        "the reload delayed the recovery"
    );
}

/// While the failed source is not known, a check removed during the fault may
/// have been the failed one.
#[tokio::test(start_paused = true)]
async fn a_check_removed_while_the_source_is_unknown_is_no_recovery() {
    let both = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    let watchdog = [("watchdog", None)];
    const REMOVED: &str =
        ". A detector check was removed, so recovery of that detector is not confirmed";

    // The store failed after the incident opened.
    let mut rig = Rig::new(controller(mock(), "pop-a", &both));
    rig.run(12, &watchdog).await;
    let watches = &rig.state.detector_watches;
    let ticket = watches.begin(&rig.state.fence, &rig.turn).unwrap();
    watches.outage(&rig.state.fence, ticket);
    watches.probe(&rig.state, &rig.turn).await;
    rig.run(1, &watchdog).await;
    rig.configure(&both[1..]);
    rig.run(13, &watchdog).await;
    assert!(rig.open().await.is_none());
    assert_eq!(
        rig.alerts().await[1].message,
        format!("Operations recovered at pop-a{REMOVED}")
    );

    // The healthy check went before the store failed, so it was not the one.
    let mut rig = Rig::new(controller(mock(), "pop-a", &both));
    rig.run(12, &watchdog).await;
    rig.configure(&both[..1]);
    rig.run(1, &[]).await;
    let watches = &rig.state.detector_watches;
    let ticket = watches.begin(&rig.state.fence, &rig.turn).unwrap();
    watches.outage(&rig.state.fence, ticket);
    watches.probe(&rig.state, &rig.turn).await;
    rig.run(14, &[("fastnetmon", None)]).await;
    assert_eq!(
        rig.alerts().await[1].message,
        "Operations recovered at pop-a"
    );

    // A takeover, with the check removed before it or after it.
    for is_removed_before in [true, false] {
        let repo = mock();
        let causes = [CAUSE_DETECTOR_SILENT.to_string()];
        repo.record_operations_degraded("pop-a", &causes, None, None, None)
            .await
            .unwrap();
        let sources = &both[usize::from(is_removed_before)..];
        let mut rig = Rig::new(controller(repo, "pop-a", sources));
        rig.run(1, &watchdog).await;
        rig.configure(&both[1..]);
        rig.run(13, &watchdog).await;
        assert!(rig.open().await.is_none());
        let removed = if is_removed_before { "" } else { REMOVED };
        assert_eq!(
            rig.alerts().await[0].message,
            format!("Operations recovered at pop-a. The failed detector is not known{removed}")
        );
        // The next incident has nothing to do with it.
        rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
        assert_eq!(rig.causes().await, [CAUSE_SPEAKER_OBSERVATION]);
        rig.run(13, &watchdog).await;
        assert_eq!(
            rig.alerts().await[2].message,
            "Operations recovered at pop-a"
        );
    }
}

/// A removed check clears its cause while a speaker fault keeps the incident
/// open. The final recovery still says so, unless the check is back and healthy.
#[tokio::test(start_paused = true)]
async fn a_restored_check_ends_the_doubt_about_its_detector() {
    let both = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    for is_restored in [true, false] {
        let mut rig = Rig::new(controller(mock(), "pop-a", &both));
        rig.run(12, &[("watchdog", None)]).await;
        rig.configure(&both[1..]);
        for tick in 0..20 {
            pass(5 * SEC).await;
            rig.beat("watchdog", None);
            if tick == 15 {
                assert_eq!(rig.causes().await, [CAUSE_SPEAKER_OBSERVATION]);
                if is_restored {
                    rig.configure(&both);
                }
            }
            if tick >= 15 && is_restored {
                rig.beat("fastnetmon", None);
            }
            rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
        }
        let sources = [("watchdog", None), ("fastnetmon", None)];
        let beating = &sources[..1 + usize::from(is_restored)];
        rig.run(13, beating).await;
        assert!(rig.open().await.is_none());
        let alerts = rig.alerts().await;
        let message = &alerts.last().unwrap().message;
        assert_eq!(message.contains("was removed"), !is_restored, "{message}");
    }
}

/// The write that clears one of two causes commits, but its answer is lost.
/// The recovered cause does not return, and the other one clears later.
#[tokio::test(start_paused = true)]
async fn a_lost_answer_does_not_bring_a_recovered_cause_back() {
    let repo = mock();
    let mut rig = Rig::new(controller(
        repo.clone(),
        "pop-a",
        &[("fastnetmon", 60, false)],
    ));
    rig.run(11, &[]).await;
    pass(5 * SEC).await;
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    let opened = rig.open().await.unwrap();
    assert_eq!(opened.causes.len(), 2);
    for _ in 0..12 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    }
    assert_eq!(rig.causes().await, opened.causes, "inside the hold");
    let speaker = [CAUSE_SPEAKER_OBSERVATION.to_string()];
    repo.fail_operations_writes.store(true, SeqCst);
    pass(5 * SEC).await;
    rig.beat("fastnetmon", None);
    let lost = rig.try_step(speaker_degraded(&rig.state)).await;
    assert!(lost.is_err());
    repo.fail_operations_writes.store(false, SeqCst);
    let expected = Some((opened.incident_id, opened.causes.as_slice()));
    repo.record_operations_degraded("pop-a", &speaker, expected, None, None)
        .await
        .unwrap();
    for _ in 0..3 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
        assert_eq!(rig.causes().await, speaker, "the cause came back");
    }
    assert_eq!(rig.alerts().await.len(), 1);
    rig.run(13, &[("fastnetmon", None)]).await;
    assert!(rig.open().await.is_none());
}

/// The resolve commits, but its answer is lost, and a speaker fault opens the
/// next incident in the same step. Nothing about the old detectors is in it.
#[tokio::test(start_paused = true)]
async fn a_new_incident_inherits_nothing_from_a_lost_resolve() {
    let both = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    let sources = [("watchdog", None), ("fastnetmon", None)];
    for is_adopted in [false, true] {
        let repo = mock();
        let causes = [CAUSE_DETECTOR_SILENT.to_string()];
        if is_adopted {
            repo.record_operations_degraded("pop-a", &causes, None, None, None)
                .await
                .unwrap();
        }
        let mut rig = Rig::new(controller(repo.clone(), "pop-a", &both));
        if !is_adopted {
            rig.run(12, &sources[..1]).await;
            rig.configure(&both[1..]);
        }
        let beating = &sources[..1 + usize::from(is_adopted)];
        rig.run(12, beating).await;
        let old = rig.open().await.unwrap().incident_id;
        repo.fail_operations_writes.store(true, SeqCst);
        pass(5 * SEC).await;
        for (source, _) in beating {
            rig.beat(source, None);
        }
        assert!(rig.try_step(healthy_snapshot(&rig.state)).await.is_err());
        repo.fail_operations_writes.store(false, SeqCst);
        repo.resolve_operations_incident("pop-a", old, &causes, None, None)
            .await
            .unwrap()
            .expect("the old incident was open");
        rig.configure(&both[1..]);
        rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
        let new = rig.open().await.unwrap();
        assert_ne!(new.incident_id, old);
        assert_eq!(new.causes, [CAUSE_SPEAKER_OBSERVATION]);
        rig.run(13, &sources[..1]).await;
        assert!(rig.open().await.is_none());
        assert_eq!(
            rig.alerts().await.last().unwrap().message,
            "Operations recovered at pop-a",
            "adopted: {is_adopted}"
        );
    }
}

/// Another row replaces the adopted one. A check that was gone before says
/// nothing about the new incident.
#[tokio::test(start_paused = true)]
async fn a_replaced_row_forgets_the_checks_of_the_old_one() {
    let repo = mock();
    let causes = [CAUSE_DETECTOR_SILENT.to_string()];
    let open = || repo.record_operations_degraded("pop-a", &causes, None, None, None);
    let old = open().await.unwrap().incident.incident_id;
    let both = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    let mut rig = Rig::new(controller(repo.clone(), "pop-a", &both));
    rig.run(1, &[("watchdog", None)]).await;
    rig.configure(&both[1..]);
    repo.resolve_operations_incident("pop-a", old, &causes, None, None)
        .await
        .unwrap()
        .expect("the old incident was open");
    open().await.unwrap();
    rig.run(14, &[("watchdog", None)]).await;
    assert!(rig.open().await.is_none());
    assert_eq!(
        rig.alerts().await.last().unwrap().message,
        "Operations recovered at pop-a. The failed detector is not known"
    );
}

/// A store slower than a beat's limit stays an outage. The probe does not end
/// it, and the dead source opens its incident once the store is quick again.
#[tokio::test(start_paused = true)]
async fn a_store_that_stays_slow_stays_an_outage() {
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;

    let repo = mock();
    let scope = crate::domain::TokenScope::Ingest;
    let token = repo.mint_token_for_test("dog", scope, Some("watchdog"));
    let sources = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
    let app = crate::api::create_test_router(rig.state.clone());
    let beat = || {
        let request = Request::post("/v1/detectors/heartbeat")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let app = app.clone();
        async move { app.oneshot(request).await.unwrap().status() }
    };
    *repo.lookup_delay.lock().unwrap() = Duration::from_millis(1500);
    for _ in 0..40 {
        assert_eq!(beat().await, StatusCode::SERVICE_UNAVAILABLE);
        pass(5 * SEC).await;
        let state = rig.state.clone();
        state.detector_watches.probe(&state, &rig.turn).await;
        let (_, rows) = state.detector_watches.snapshot(&state.fence);
        for row in rows {
            let reason = row.reset_reason.map(|reason| reason.as_str());
            assert_eq!(reason, Some("credential_store_unavailable"));
        }
        let clean = rig.step().await;
        rig.evaluator.publish_step(&state, &rig.turn, &Ok(clean));
        let health = state.observations.current(Some(rig.turn.epoch()));
        assert!(!clean && health.detectors_waiting_at.is_none());
    }
    assert!(rig.open().await.is_none());

    *repo.lookup_delay.lock().unwrap() = Duration::ZERO;
    let state = rig.state.clone();
    state.detector_watches.probe(&state, &rig.turn).await;
    for tick in 1..=12 {
        pass(5 * SEC).await;
        assert_eq!(beat().await, StatusCode::NO_CONTENT);
        rig.step().await;
        assert_eq!(rig.open().await.is_some(), tick == 12, "tick {tick}");
    }
    let message = &rig.alerts().await[0].message;
    assert!(
        message.contains(". fastnetmon missed its 60 s"),
        "{message}"
    );
}

/// Health names a waiting detector only if nothing else is missing.
#[tokio::test(start_paused = true)]
async fn health_names_a_waiting_detector_as_the_only_reason() {
    use axum::http::{Request, header};
    use tower::ServiceExt;

    let repo = mock();
    let admin = repo.mint_token_for_test("operator", crate::domain::TokenScope::Admin, None);
    let mut rig = Rig::new(controller(
        repo.clone(),
        "pop-a",
        &[("fastnetmon", 600, true)],
    ));
    let app = crate::api::create_test_router(rig.state.clone());
    let watches = &rig.state.detector_watches;
    let unread = |state: &AppState| Snapshot {
        sample_success: Some(false),
        ..healthy_snapshot(state)
    };
    for (case, expected) in [
        ("waiting", ("unknown", "detector_waiting")),
        ("and an unread input", ("unknown", "not_confirmed")),
        ("a beat without counters", ("unknown", "detector_waiting")),
        ("healthy", ("ok", "")),
        ("blind", ("unknown", "not_confirmed")),
        ("waiting again", ("unknown", "detector_waiting")),
        ("a failed step", ("unknown", "not_confirmed")),
        ("waiting still", ("unknown", "detector_waiting")),
        ("no further step", ("unknown", "not_confirmed")),
    ] {
        let mut snapshot = healthy_snapshot(&rig.state);
        match case {
            "and an unread input" => snapshot = unread(&rig.state),
            "a beat without counters" => rig.beat("fastnetmon", None),
            "healthy" => {
                pass(SEC).await;
                rig.beat("fastnetmon", Some(Some(0)));
            }
            "blind" => {
                let ticket = watches.begin(&rig.state.fence, &rig.turn).unwrap();
                watches.outage(&rig.state.fence, ticket);
            }
            "a failed step" => pass(60 * SEC).await,
            "waiting again" => watches.probe(&rig.state, &rig.turn).await,
            _ => {}
        }
        if case == "no further step" {
            pass(16 * SEC).await;
        } else {
            let is_failing = case == "a failed step";
            repo.fail_operations_reads.store(is_failing, SeqCst);
            set_snapshot(&rig.state, &rig.turn, snapshot);
            let result = rig.evaluator.step(&rig.state, &rig.turn, &rig.stop).await;
            repo.fail_operations_reads.store(false, SeqCst);
            assert_eq!(result.is_err(), is_failing, "{case}");
            assert_eq!(matches!(result, Ok(true)), case == "healthy", "{case}");
            rig.evaluator.publish_step(&rig.state, &rig.turn, &result);
        }
        let request = Request::get("/v1/health/detail")
            .header(header::AUTHORIZATION, format!("Bearer {admin}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let answer = app.clone().oneshot(request).await.unwrap();
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .unwrap();
        let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let operations = &health["operations"];
        assert_eq!(operations["status"], expected.0, "{case}: {health}");
        assert_eq!(
            operations["reason"].as_str().unwrap_or_default(),
            expected.1,
            "{case}"
        );
    }
}

/// Senders that disconnect while `api_tokens` is locked: the slow store is an
/// outage, not a silent detector. With a healthy store a disconnect is nothing.
#[cfg(feature = "test-utils")]
#[tokio::test]
async fn a_slow_token_store_opens_no_incident_over_http() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let repo = Arc::new(crate::db::Repository::new(pool.clone()));
    let sources = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    let mut tokens = Vec::new();
    for (source, _, _) in sources {
        let request = crate::auth::token::NewToken {
            name: source.into(),
            scope: crate::domain::TokenScope::Ingest,
            source: Some(source.into()),
            pop: None,
            expires_at: None,
        };
        let now = jiff::Timestamp::now();
        let writer = crate::domain::AccessWriter::LocalCli;
        let (_, secret) = crate::auth::token::create(&*repo, request, "test", &writer, now)
            .await
            .unwrap();
        tokens.push(secret);
    }
    let mut rig = Rig::new(controller(repo, "pop-a", &sources));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = crate::api::create_test_router(rig.state.clone());
    let server = tokio::spawn(crate::api::bounded_server(listener).serve(app.into_make_service()));
    let send = async |token: &str| {
        let mut client = TcpStream::connect(address).await.unwrap();
        let request = format!(
            "POST /v1/detectors/heartbeat HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        client
    };
    let is_blind = |state: &AppState| {
        let (_, rows) = state.detector_watches.snapshot(&state.fence);
        rows.iter().all(|row| row.reset_reason.is_some())
    };
    for _ in 0..5 {
        drop(send(&tokens[0]).await);
    }
    let mut client = send(&tokens[1]).await;
    let mut status = [0; 12];
    client.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"HTTP/1.1 204");
    // Longer than the lookup limit, so a lookup left behind would show.
    tokio::time::sleep(2 * SEC).await;
    assert!(!is_blind(&rig.state), "a disconnect was an outage");

    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE api_tokens IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let client = send(&tokens[0]).await;
    crate::db::turn_tests::lock_waiter(&pool, "%FROM api_tokens%").await;
    drop(client);
    tokio::time::timeout(EVENT_WAIT, async {
        while !is_blind(&rig.state) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the outage was not recorded");
    lock.rollback().await.unwrap();
    pass(70 * SEC).await;
    rig.step().await;
    assert!(rig.open().await.is_none(), "a slow store looked silent");
    server.abort();
}
