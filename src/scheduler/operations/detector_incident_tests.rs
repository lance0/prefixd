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

    async fn open_all(&self) -> Vec<OperationsIncident> {
        let pop = &self.state.settings.pop;
        self.state
            .repo
            .open_operations_incidents(pop)
            .await
            .unwrap()
    }

    async fn open(&self) -> Option<OperationsIncident> {
        let open = self.open_all().await;
        assert!(
            open.len() <= 1,
            "expected at most one open incident, found {open:?}"
        );
        open.into_iter().next()
    }

    async fn open_kind(&self, kind: OperationsIncidentKind) -> Option<OperationsIncident> {
        self.open_all()
            .await
            .into_iter()
            .find(|row| row.kind == kind)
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
    assert_eq!(
        alerts[1].message,
        "Operations recovered at pop-a: detector heartbeat missing"
    );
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
        "Operations recovered at pop-a: detector traffic counters not advancing. The failed detector is not known"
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
    repo.record_operations_degraded(
        "pop-a",
        OperationsIncidentKind::Detector,
        &causes,
        None,
        None,
        None,
    )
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
    repo.record_operations_degraded(
        "pop-a",
        OperationsIncidentKind::Detector,
        &causes,
        None,
        None,
        None,
    )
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
    assert_eq!(
        alerts[1].message,
        "Operations recovered at pop-a: detector heartbeat missing"
    );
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
        "Operations recovered at pop-a: detector heartbeat missing. A detector check was removed, \
         so recovery of that detector is not confirmed"
    );

    // A source that came back itself is a recovery without that sentence.
    rig.configure(&both);
    rig.run(12, &watchdog).await;
    rig.run(13, &[("fastnetmon", None), ("watchdog", None)])
        .await;
    assert_eq!(
        rig.alerts().await[3].message,
        "Operations recovered at pop-a: detector heartbeat missing"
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

/// Speaker and detector causes open separate incidents per class: recovering
/// the speaker resolves the controller incident while the detector incident
/// stays open.
#[tokio::test(start_paused = true)]
async fn detector_and_speaker_causes_open_separate_incidents() {
    let mut rig = Rig::new(controller(mock(), "pop-a", &[("fastnetmon", 60, false)]));
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    let ctrl = rig
        .open_kind(OperationsIncidentKind::Controller)
        .await
        .unwrap();
    pass(60 * SEC).await;
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    let rows = rig.open_all().await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].incident_id, ctrl.incident_id);
    assert_eq!(rows[0].kind, OperationsIncidentKind::Controller);
    assert_eq!(rows[0].causes, [CAUSE_SPEAKER_OBSERVATION]);
    assert_ne!(rows[1].incident_id, ctrl.incident_id);
    assert_eq!(rows[1].kind, OperationsIncidentKind::Detector);
    assert_eq!(rows[1].causes, [CAUSE_DETECTOR_SILENT]);
    rig.run(14, &[]).await;
    assert!(
        rig.open_kind(OperationsIncidentKind::Controller)
            .await
            .is_none()
    );
    let remaining = rig
        .open_kind(OperationsIncidentKind::Detector)
        .await
        .unwrap();
    assert_eq!(remaining.incident_id, rows[1].incident_id);
    assert_eq!(remaining.causes, [CAUSE_DETECTOR_SILENT]);
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 3);
    assert_eq!(alerts[2].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(
        alerts[2].incident_id.as_deref(),
        Some(ctrl.incident_id.to_string().as_str())
    );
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
        let is_open = !repo
            .open_operations_incidents("pop-a")
            .await
            .unwrap()
            .is_empty();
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
        format!("Operations recovered at pop-a: detector heartbeat missing{REMOVED}")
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
        "Operations recovered at pop-a: detector heartbeat missing"
    );

    // A takeover, with the check removed before it or after it.
    for is_removed_before in [true, false] {
        let repo = mock();
        let causes = [CAUSE_DETECTOR_SILENT.to_string()];
        repo.record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Detector,
            &causes,
            None,
            None,
            None,
        )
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
            format!(
                "Operations recovered at pop-a: detector heartbeat missing. The failed detector is not known{removed}"
            )
        );
        // The next detector incident has nothing to do with the adopted one.
        rig.run(12, &[]).await;
        assert_eq!(rig.causes().await, [CAUSE_DETECTOR_SILENT]);
        rig.run(13, &watchdog).await;
        assert_eq!(
            rig.alerts().await[2].message,
            "Operations recovered at pop-a: detector heartbeat missing"
        );
    }
}

/// A removed check clears its cause while another detector cause keeps the
/// detector incident open. The final recovery still says so, unless the check
/// is back and healthy.
#[tokio::test(start_paused = true)]
async fn a_restored_check_ends_the_doubt_about_its_detector() {
    let both = [("fastnetmon", 60, false), ("watchdog", 60, true)];
    for is_restored in [true, false] {
        let mut rig = Rig::new(controller(mock(), "pop-a", &both));
        rig.beat("watchdog", Some(Some(0)));
        rig.beat("fastnetmon", None);
        rig.step().await;
        rig.run(12, &[("watchdog", None)]).await;
        assert_eq!(
            rig.causes().await,
            [CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE]
        );
        rig.configure(&both[1..]);
        for tick in 0..20 {
            pass(5 * SEC).await;
            rig.beat("watchdog", None);
            if tick == 15 {
                assert_eq!(rig.causes().await, [CAUSE_DETECTOR_TRAFFIC_STALE]);
                if is_restored {
                    rig.configure(&both);
                }
            }
            if tick >= 15 && is_restored {
                rig.beat("fastnetmon", None);
            }
            rig.step().await;
        }
        let sources = [("watchdog", Some(Some(1))), ("fastnetmon", None)];
        let beating = &sources[..1 + usize::from(is_restored)];
        rig.run(13, beating).await;
        assert!(rig.open().await.is_none());
        let alerts = rig.alerts().await;
        let message = &alerts.last().unwrap().message;
        assert_eq!(message.contains("was removed"), !is_restored, "{message}");
    }
}

/// The write that clears one of two detector causes commits, but its answer is
/// lost. The recovered cause does not return, and the other one clears later.
#[tokio::test(start_paused = true)]
async fn a_lost_answer_does_not_bring_a_recovered_cause_back() {
    let repo = mock();
    let mut rig = Rig::new(controller(
        repo.clone(),
        "pop-a",
        &[("fastnetmon", 60, false), ("watchdog", 60, true)],
    ));
    rig.beat("fastnetmon", None);
    rig.beat("watchdog", Some(Some(0)));
    rig.step().await;
    rig.run(12, &[("watchdog", None)]).await;
    let opened = rig.open().await.unwrap();
    assert_eq!(
        opened.causes,
        [CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE]
    );
    for _ in 0..12 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        rig.beat("watchdog", None);
        rig.step().await;
    }
    assert_eq!(rig.causes().await, opened.causes, "inside the hold");
    let stale_only = [CAUSE_DETECTOR_TRAFFIC_STALE.to_string()];
    repo.fail_operations_writes.store(true, SeqCst);
    pass(5 * SEC).await;
    rig.beat("fastnetmon", None);
    rig.beat("watchdog", None);
    let lost = rig.try_step(healthy_snapshot(&rig.state)).await;
    assert!(lost.is_err());
    repo.fail_operations_writes.store(false, SeqCst);
    let expected = Some((opened.incident_id, opened.causes.as_slice()));
    repo.record_operations_degraded(
        "pop-a",
        OperationsIncidentKind::Detector,
        &stale_only,
        expected,
        None,
        None,
    )
    .await
    .unwrap();
    for _ in 0..3 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        rig.beat("watchdog", None);
        rig.step().await;
        assert_eq!(rig.causes().await, stale_only, "the cause came back");
    }
    assert_eq!(rig.alerts().await.len(), 1);
    rig.run(13, &[("fastnetmon", None), ("watchdog", Some(Some(1)))])
        .await;
    assert!(rig.open().await.is_none());
}

/// The resolve commits, but its answer is lost, and a detector goes silent
/// before the next step. Nothing about the old incident's retired or unknown
/// detectors leaks into the new detector incident.
#[tokio::test(start_paused = true)]
async fn a_new_incident_inherits_nothing_from_a_lost_resolve() {
    let both = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    let sources = [("watchdog", None), ("fastnetmon", None)];
    for is_adopted in [false, true] {
        let repo = mock();
        let causes = [CAUSE_DETECTOR_SILENT.to_string()];
        if is_adopted {
            repo.record_operations_degraded(
                "pop-a",
                OperationsIncidentKind::Detector,
                &causes,
                None,
                None,
                None,
            )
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
        repo.resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Detector,
            old,
            &causes,
            None,
            None,
        )
        .await
        .unwrap()
        .expect("the old incident was open");
        rig.configure(&both[1..]);
        // Let watchdog go silent before the next step so `detector_silent`
        // stays active across `read_state` -> `adopt_slot` -> `judge_detectors`
        // and only `adopt_slot` can reset `retired` and `is_source_unknown`.
        pass(60 * SEC).await;
        rig.step().await;
        let new = rig.open().await.unwrap();
        assert_ne!(new.incident_id, old);
        assert_eq!(new.kind, OperationsIncidentKind::Detector);
        assert_eq!(new.causes, [CAUSE_DETECTOR_SILENT]);
        rig.run(13, &sources[..1]).await;
        assert!(rig.open().await.is_none());
        assert_eq!(
            rig.alerts().await.last().unwrap().message,
            "Operations recovered at pop-a: detector heartbeat missing",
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
    let open = || {
        repo.record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Detector,
            &causes,
            None,
            None,
            None,
        )
    };
    let old = open().await.unwrap().incident.incident_id;
    let both = [("fastnetmon", 60, false), ("watchdog", 60, false)];
    let mut rig = Rig::new(controller(repo.clone(), "pop-a", &both));
    rig.run(1, &[("watchdog", None)]).await;
    rig.configure(&both[1..]);
    repo.resolve_operations_incident(
        "pop-a",
        OperationsIncidentKind::Detector,
        old,
        &causes,
        None,
        None,
    )
    .await
    .unwrap()
    .expect("the old incident was open");
    open().await.unwrap();
    rig.run(14, &[("watchdog", None)]).await;
    assert!(rig.open().await.is_none());
    assert_eq!(
        rig.alerts().await.last().unwrap().message,
        "Operations recovered at pop-a: detector heartbeat missing. The failed detector is not known"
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

/// Detector silence while a controller incident is open pages on its own, and
/// a controller fault while a detector incident is open pages on its own.
/// Recovering one class resolves only that class's page.
async fn separate_class_incidents_scenario(repo: Arc<dyn RepositoryTrait>) {
    let sources = [("fastnetmon", 60, false)];
    let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
    rig.beat("fastnetmon", None);
    assert!(rig.step().await);

    // Direction 1: controller degrades first, then detector goes silent.
    let mut ctrl_bad = speaker_degraded(&rig.state);
    rig.try_step(ctrl_bad.clone()).await.unwrap();
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 1, "controller incident opened");
    let ctrl_id = alerts[0].incident_id.clone().expect("controller id");
    assert_eq!(alerts[0].event_type, AlertEventType::OperationsDegraded);
    assert_eq!(alerts[0].causes, [CAUSE_SPEAKER_OBSERVATION]);

    pass(60 * SEC).await;
    ctrl_bad = speaker_degraded(&rig.state);
    rig.try_step(ctrl_bad.clone()).await.unwrap();
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 2, "detector silence opened its own page");
    let det_id = alerts[1].incident_id.clone().expect("detector id");
    assert_ne!(det_id, ctrl_id, "detector must not reuse controller page");
    assert_eq!(alerts[1].event_type, AlertEventType::OperationsDegraded);
    assert_eq!(alerts[1].causes, [CAUSE_DETECTOR_SILENT]);

    // Controller recovers while detector stays silent: only controller closes.
    rig.step().await;
    pass(HOLD).await;
    rig.step().await;
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 3, "controller recovery sent");
    assert_eq!(alerts[2].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(alerts[2].incident_id.as_deref(), Some(ctrl_id.as_str()));

    // Detector recovers independently.
    rig.beat("fastnetmon", None);
    rig.step().await;
    for _ in 0..12 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        rig.step().await;
    }
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 4, "detector recovery sent");
    assert_eq!(alerts[3].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(alerts[3].incident_id.as_deref(), Some(det_id.as_str()));

    // Direction 2: detector goes silent first, then controller degrades.
    pass(60 * SEC).await;
    rig.step().await;
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 5, "second detector incident opened");
    let det_id_2 = alerts[4].incident_id.clone().expect("detector id 2");
    assert_eq!(alerts[4].event_type, AlertEventType::OperationsDegraded);
    assert_eq!(alerts[4].causes, [CAUSE_DETECTOR_SILENT]);

    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 6, "controller fault opened its own page");
    let ctrl_id_2 = alerts[5].incident_id.clone().expect("controller id 2");
    assert_ne!(
        ctrl_id_2, det_id_2,
        "controller must not reuse detector page"
    );
    assert_eq!(alerts[5].event_type, AlertEventType::OperationsDegraded);
    assert_eq!(alerts[5].causes, [CAUSE_SPEAKER_OBSERVATION]);

    // Detector recovers while controller stays degraded: only detector closes.
    rig.beat("fastnetmon", None);
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    for _ in 0..12 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    }
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 7, "detector recovery closed only detector");
    assert_eq!(alerts[6].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(alerts[6].incident_id.as_deref(), Some(det_id_2.as_str()));

    // Controller recovers independently while detector keeps beating.
    rig.step().await;
    for _ in 0..12 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        rig.step().await;
    }
    let alerts = rig.alerts().await;
    assert_eq!(
        alerts.len(),
        8,
        "controller recovery closed only controller"
    );
    assert_eq!(alerts[7].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(alerts[7].incident_id.as_deref(), Some(ctrl_id_2.as_str()));
}

#[tokio::test(start_paused = true)]
async fn separate_class_incidents_page_independently_in_memory() {
    separate_class_incidents_scenario(mock()).await;
}

#[cfg(feature = "test-utils")]
#[tokio::test]
async fn separate_class_incidents_page_independently_in_postgres() {
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    separate_class_incidents_scenario(Arc::new(crate::db::Repository::new(pool))).await;
}

/// Recovery holds are independent across classes: a detector flap or token-store
/// blind period never resets a controller recovery hold, and a controller fault
/// never resets a detector recovery hold.
#[tokio::test(start_paused = true)]
async fn independent_recovery_holds_across_classes() {
    let sources = [("fastnetmon", 60, false)];
    let mut rig = Rig::new(controller(mock(), "pop-a", &sources));
    rig.beat("fastnetmon", None);
    rig.step().await;

    // Open both classes.
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    pass(60 * SEC).await;
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    assert_eq!(rig.open_all().await.len(), 2);

    // Controller turns healthy at t0; detector stays silent and token store goes
    // blind midway. Controller still resolves after exactly 60 s.
    rig.step().await;
    pass(30 * SEC).await;
    let ticket = rig
        .state
        .detector_watches
        .begin(&rig.state.fence, &rig.turn)
        .unwrap();
    rig.state.detector_watches.outage(&rig.state.fence, ticket);
    rig.step().await;
    assert!(
        rig.open_kind(OperationsIncidentKind::Controller)
            .await
            .is_some()
    );
    pass(30 * SEC).await;
    rig.step().await;
    assert!(
        rig.open_kind(OperationsIncidentKind::Controller)
            .await
            .is_none(),
        "detector blind period delayed controller recovery past 60 s"
    );
    assert!(
        rig.open_kind(OperationsIncidentKind::Detector)
            .await
            .is_some()
    );

    // Clear token-store blindness, then recover detector while controller faults
    // midway: detector still resolves after 60 s of healthy beats.
    rig.state
        .detector_watches
        .probe(&rig.state, &rig.turn)
        .await;
    rig.beat("fastnetmon", None);
    rig.step().await;
    for tick in 0..12 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        if tick == 6 {
            rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
        } else {
            rig.step().await;
        }
    }
    assert!(
        rig.open_kind(OperationsIncidentKind::Detector)
            .await
            .is_none(),
        "controller fault delayed detector recovery past 60 s"
    );
    assert!(
        rig.open_kind(OperationsIncidentKind::Controller)
            .await
            .is_some()
    );
}

/// Takeover with both classes open adopts both in one query with zero alerts;
/// `is_source_unknown` stays isolated to the detector recovery message and
/// never leaks into controller recovery text.
async fn dual_takeover_scenario(repo: Arc<dyn RepositoryTrait>) {
    let sources = [("fastnetmon", 60, false)];
    let mut old = Rig::new(controller(repo.clone(), "pop-a", &sources));
    old.beat("fastnetmon", None);
    old.step().await;
    old.try_step(speaker_degraded(&old.state)).await.unwrap();
    pass(60 * SEC).await;
    old.try_step(speaker_degraded(&old.state)).await.unwrap();
    let before = old.open_all().await;
    assert_eq!(before.len(), 2);
    let ctrl_id = before[0].incident_id.to_string();
    let det_id = before[1].incident_id.to_string();
    assert_eq!(before[0].kind, OperationsIncidentKind::Controller);
    assert_eq!(before[1].kind, OperationsIncidentKind::Detector);

    let next_state = controller(repo.clone(), "pop-a", &sources);
    next_state.fence.set(false);
    pass(10 * SEC).await;
    next_state.fence.set(true);
    old.state.fence.set(false);

    let mut next = Rig::new(next_state);
    // First step adopts both open rows without sending any alert.
    next.step().await;
    assert_eq!(next.alerts().await.len(), 0, "takeover must not page twice");

    // Controller recovers first: no detector caveat in its recovery text.
    pass(HOLD).await;
    next.step().await;
    assert!(
        next.open_kind(OperationsIncidentKind::Controller)
            .await
            .is_none()
    );
    assert!(
        next.open_kind(OperationsIncidentKind::Detector)
            .await
            .is_some()
    );
    let alerts = next.alerts().await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(alerts[0].incident_id.as_deref(), Some(ctrl_id.as_str()));
    assert_eq!(
        alerts[0].incident_kind,
        Some(OperationsIncidentKind::Controller)
    );
    assert_eq!(
        alerts[0].message,
        "Operations recovered at pop-a: speaker session state unreadable"
    );

    // Detector recovers next: carries the adopted unknown-source caveat.
    next.beat("fastnetmon", None);
    next.step().await;
    for _ in 0..12 {
        pass(5 * SEC).await;
        next.beat("fastnetmon", None);
        next.step().await;
    }
    assert!(next.open_all().await.is_empty());
    let alerts = next.alerts().await;
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[1].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(alerts[1].incident_id.as_deref(), Some(det_id.as_str()));
    assert_eq!(
        alerts[1].incident_kind,
        Some(OperationsIncidentKind::Detector)
    );
    assert_eq!(
        alerts[1].message,
        "Operations recovered at pop-a: detector heartbeat missing. The failed detector is not known"
    );
}

#[tokio::test(start_paused = true)]
async fn takeover_with_both_classes_open_isolates_caveat_in_memory() {
    dual_takeover_scenario(mock()).await;
}

#[cfg(feature = "test-utils")]
#[tokio::test]
async fn takeover_with_both_classes_open_isolates_caveat_in_postgres() {
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    dual_takeover_scenario(Arc::new(crate::db::Repository::new(pool))).await;
}

/// Lost commit reply on an open write adopts the committed row without paging
/// twice and still delivers the recovery alert; a non-fence failure on one
/// class does not block the sibling class and withholds `incidents_evaluated_at`.
#[tokio::test(start_paused = true)]
async fn lost_commit_reply_and_single_class_write_failure_isolate_classes() {
    let repo = mock();
    let sources = [("fastnetmon", 60, false)];
    let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
    rig.beat("fastnetmon", None);
    assert!(rig.step().await);

    // Fail ONLY controller writes while both classes degrade: detector still
    // opens its row and alerts, while controller retries next step.
    *repo.fail_operations_write_kind.lock().unwrap() = Some(OperationsIncidentKind::Controller);
    pass(60 * SEC).await;
    let res = rig.try_step(speaker_degraded(&rig.state)).await;
    assert!(res.is_err(), "controller write failure must fail the step");
    rig.evaluator.publish_step(&rig.state, &rig.turn, &res);
    assert!(
        rig.state
            .observations
            .current(Some(rig.turn.epoch()))
            .incidents_evaluated_at
            .is_none(),
        "failed class write must withhold incidents_evaluated_at"
    );
    let det = rig
        .open_kind(OperationsIncidentKind::Detector)
        .await
        .expect("detector row opened despite controller write failure");
    assert!(
        rig.open_kind(OperationsIncidentKind::Controller)
            .await
            .is_none()
    );
    assert_eq!(rig.alerts().await.len(), 1);
    assert_eq!(
        rig.alerts().await[0].incident_id.as_deref(),
        Some(det.incident_id.to_string().as_str())
    );
    *repo.fail_operations_write_kind.lock().unwrap() = None;

    // Now controller's open write commits, but its reply is lost.
    repo.lose_operations_upsert_ack.store(true, SeqCst);
    pass(5 * SEC).await;
    assert!(rig.try_step(speaker_degraded(&rig.state)).await.is_err());
    let ctrl = rig
        .open_kind(OperationsIncidentKind::Controller)
        .await
        .expect("controller open committed despite lost ack");
    // No degraded alert for the lost ack; next step adopts it without paging.
    assert_eq!(rig.alerts().await.len(), 1);
    pass(5 * SEC).await;
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    assert_eq!(
        rig.alerts().await.len(),
        1,
        "adopted row must not page twice"
    );

    // When controller recovers, it still delivers `operations.recovered`.
    rig.step().await;
    pass(HOLD).await;
    rig.step().await;
    assert!(
        rig.open_kind(OperationsIncidentKind::Controller)
            .await
            .is_none()
    );
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 2, "recovery alert must still arrive");
    assert_eq!(alerts[1].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(
        alerts[1].incident_id.as_deref(),
        Some(ctrl.incident_id.to_string().as_str())
    );
}

/// Synchronized flapping of both classes stays bounded by each class's
/// confirmation and recovery holds: a brief healthy window shorter than the
/// recovery hold resolves neither class, a full healthy hold resolves the
/// detector cleanly, and a subsequent silence opens a fresh detector incident
/// with a distinct key.
#[tokio::test(start_paused = true)]
async fn synchronized_flapping_of_both_classes_is_bounded_by_holds() {
    let sources = [("fastnetmon", 60, false)];
    // Use a 60 s reconciliation interval so recovery_hold = 120 s (> 60 s
    // detector heartbeat interval), letting a single beat produce a genuine
    // 60 s healthy flap shorter than the recovery hold before silence returns.
    let mut rig = Rig::new(controller_with(mock(), "pop-a", &sources, |s| {
        s.timers.reconciliation_interval_seconds = 60;
    }));
    rig.beat("fastnetmon", None);
    rig.step().await;

    // Phase 1 (60 s): both classes open.
    for _ in 0..12 {
        pass(5 * SEC).await;
        rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    }
    assert_eq!(rig.open_all().await.len(), 2);

    // Phase 2: fastnetmon beats once (healthy for 60 s < 120 s recovery hold)
    // and then lapses into silence again at +60 s, while controller alternates
    // healthy and degraded every 5 s. Neither class may resolve during the flap.
    pass(5 * SEC).await;
    rig.beat("fastnetmon", None);
    rig.step().await;
    for tick in 0..14 {
        pass(5 * SEC).await;
        if tick % 2 == 0 {
            rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
        } else {
            rig.step().await;
        }
    }
    let alerts = rig.alerts().await;
    let ctrl_alerts: Vec<_> = alerts
        .iter()
        .filter(|a| a.incident_kind == Some(OperationsIncidentKind::Controller))
        .collect();
    let det_alerts: Vec<_> = alerts
        .iter()
        .filter(|a| a.incident_kind == Some(OperationsIncidentKind::Detector))
        .collect();
    assert_eq!(
        ctrl_alerts.len(),
        1,
        "controller flapping must stay inside hold: {ctrl_alerts:?}"
    );
    assert_eq!(
        det_alerts.len(),
        1,
        "detector healthy window shorter than recovery hold must not resolve: {det_alerts:?}"
    );

    // Phase 3 (125 s): detector beats continuously past its 120 s recovery hold
    // and resolves, while controller keeps flapping and stays open.
    for tick in 0..25 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        if tick % 2 == 0 {
            rig.step().await;
        } else {
            rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
        }
    }
    assert!(
        rig.open_kind(OperationsIncidentKind::Detector)
            .await
            .is_none()
    );
    assert!(
        rig.open_kind(OperationsIncidentKind::Controller)
            .await
            .is_some()
    );

    // Phase 4 (65 s): detector goes genuinely silent a second time after
    // recovery, opening a new detector incident with a distinct incident_id.
    for tick in 0..13 {
        pass(5 * SEC).await;
        if tick % 2 == 0 {
            rig.step().await;
        } else {
            rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
        }
    }
    let alerts = rig.alerts().await;
    let ctrl_alerts: Vec<_> = alerts
        .iter()
        .filter(|a| a.incident_kind == Some(OperationsIncidentKind::Controller))
        .collect();
    let det_alerts: Vec<_> = alerts
        .iter()
        .filter(|a| a.incident_kind == Some(OperationsIncidentKind::Detector))
        .collect();
    assert_eq!(
        ctrl_alerts.len(),
        1,
        "controller flapping must stay inside hold: {ctrl_alerts:?}"
    );
    assert_eq!(
        det_alerts.len(),
        3,
        "detector opens, resolves once, then opens a fresh incident on the second silence: {det_alerts:?}"
    );
    assert_eq!(det_alerts[0].event_type, AlertEventType::OperationsDegraded);
    assert_eq!(
        det_alerts[1].event_type,
        AlertEventType::OperationsRecovered
    );
    assert_eq!(det_alerts[2].event_type, AlertEventType::OperationsDegraded);
    assert_eq!(det_alerts[0].incident_id, det_alerts[1].incident_id);
    assert_ne!(det_alerts[2].incident_id, det_alerts[0].incident_id);
    assert_ne!(ctrl_alerts[0].incident_id, det_alerts[0].incident_id);
    assert_ne!(ctrl_alerts[0].incident_id, det_alerts[2].incident_id);
}

/// Standby evaluates nothing, writes nothing, sends no alerts, and health
/// detail reports `not_evaluated` with an empty `incidents` list.
#[tokio::test(start_paused = true)]
async fn standby_evaluates_writes_and_alerts_nothing_for_both_classes() {
    use axum::http::{Request, header};
    use tower::ServiceExt;

    let repo = mock();
    let state = controller(repo.clone(), "pop-a", &[("fastnetmon", 60, false)]);
    let mut rig = Rig::new(state.clone());
    rig.beat("fastnetmon", None);
    rig.step().await;
    // Publish degraded snapshot while active, then lose fence before stepping:
    // the evaluator refuses to write with FenceLost and writes nothing.
    set_snapshot(&state, &rig.turn, speaker_degraded(&state));
    state.fence.set(false);
    pass(70 * SEC).await;
    let res = rig.evaluator.step(&state, &rig.turn, &rig.stop).await;
    assert!(
        matches!(res, Ok(false) | Err(PrefixdError::FenceLost)),
        "{res:?}"
    );
    assert!(
        repo.open_operations_incidents("pop-a")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(rig.alerts().await.len(), 0);

    let admin = repo.mint_token_for_test("admin", crate::domain::TokenScope::Admin, None);
    let app = crate::api::create_test_router(state);
    let response = app
        .oneshot(
            Request::get("/v1/health/detail")
                .header(header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(health["operations"]["status"], "not_evaluated");
    assert_eq!(health["operations"]["incidents"], serde_json::json!([]));
}

/// A watch reset (outage) or removed watch during a slow controller write
/// prevents the detector class from opening an incident on stale evidence read
/// before the controller write.
#[tokio::test(start_paused = true)]
async fn reset_or_removed_watch_during_slow_controller_write_opens_no_detector_page() {
    for remove_watch in [false, true] {
        let repo = mock();
        let sources = [("fastnetmon", 60, false)];
        let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
        rig.beat("fastnetmon", None);
        assert!(rig.step().await);

        // Let fastnetmon go overdue so both controller and detector would open
        // in the next step if detector acted on pre-write evidence.
        pass(60 * SEC).await;
        let state_for_hook = Arc::clone(&rig.state);
        let turn_for_hook = rig.state.fence.begin_turn().unwrap();
        *repo.on_operations_write.lock().unwrap() = Some((
            OperationsIncidentKind::Controller,
            Box::new(move || {
                if remove_watch {
                    state_for_hook
                        .detector_watches
                        .configure(&state_for_hook.fence, &watches(&[]));
                } else {
                    let watches = &state_for_hook.detector_watches;
                    let ticket = watches
                        .begin(&state_for_hook.fence, &turn_for_hook)
                        .unwrap();
                    watches.outage(&state_for_hook.fence, ticket);
                }
            }),
        ));

        rig.try_step(speaker_degraded(&rig.state)).await.unwrap();

        let ctrl = rig
            .open_kind(OperationsIncidentKind::Controller)
            .await
            .expect("controller incident must open");
        assert_eq!(ctrl.causes, [CAUSE_SPEAKER_OBSERVATION]);
        assert!(
            rig.open_kind(OperationsIncidentKind::Detector)
                .await
                .is_none(),
            "detector must not open from evidence predating controller write (remove_watch={remove_watch})"
        );
        let alerts = rig.alerts().await;
        assert_eq!(alerts.len(), 1, "only controller alert should be queued");
        assert_eq!(
            alerts[0].incident_kind,
            Some(OperationsIncidentKind::Controller)
        );
    }
}

/// Both classes open in the same single step and resolve together in the same
/// single step, emitting ordered alerts and WebSocket frames with distinct
/// incident IDs and class-specific recovery messages.
async fn both_classes_change_in_one_tick_scenario(repo: Arc<dyn RepositoryTrait>) {
    let sources = [("fastnetmon", 60, false)];
    let mut rig = Rig::new(controller(repo, "pop-a", &sources));
    let mut ws = rig.state.ws_broadcast.subscribe();
    rig.beat("fastnetmon", None);
    assert!(rig.step().await);

    // Open both classes in ONE step.
    pass(60 * SEC).await;
    let clean = rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    assert!(!clean);
    let open = rig.open_all().await;
    assert_eq!(open.len(), 2);
    assert_eq!(open[0].kind, OperationsIncidentKind::Controller);
    assert_eq!(open[1].kind, OperationsIncidentKind::Detector);
    assert_ne!(open[0].incident_id, open[1].incident_id);

    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 2);
    assert_eq!(
        alerts[0].incident_kind,
        Some(OperationsIncidentKind::Controller)
    );
    assert_eq!(
        alerts[1].incident_kind,
        Some(OperationsIncidentKind::Detector)
    );
    assert_eq!(alerts[0].event_type, AlertEventType::OperationsDegraded);
    assert_eq!(alerts[1].event_type, AlertEventType::OperationsDegraded);

    let mut opened_ws_kinds = Vec::new();
    while let Ok(msg) = ws.try_recv() {
        if let crate::ws::WsMessage::OperationsIncident { incident } = msg {
            assert_eq!(incident.status, "open");
            opened_ws_kinds.push(incident.kind);
        }
    }
    assert_eq!(
        opened_ws_kinds,
        [
            OperationsIncidentKind::Controller,
            OperationsIncidentKind::Detector
        ]
    );

    // Hold both classes healthy together for 60 s so both resolve in ONE step.
    rig.beat("fastnetmon", None);
    rig.step().await;
    assert_eq!(rig.open_all().await.len(), 2);
    for tick in 0..12 {
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        rig.step().await;
        if tick < 11 {
            assert_eq!(rig.open_all().await.len(), 2, "inside hold at tick {tick}");
        } else {
            assert!(
                rig.open_all().await.is_empty(),
                "both classes resolved together in the final step"
            );
        }
    }
    assert!(rig.open_all().await.is_empty());
    let alerts = rig.alerts().await;
    assert_eq!(alerts.len(), 4);
    assert_eq!(alerts[2].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(
        alerts[2].incident_kind,
        Some(OperationsIncidentKind::Controller)
    );
    assert_eq!(
        alerts[2].incident_id.as_deref(),
        Some(open[0].incident_id.to_string().as_str())
    );
    assert_eq!(
        alerts[2].message,
        "Operations recovered at pop-a: speaker session state unreadable"
    );
    assert_eq!(alerts[3].event_type, AlertEventType::OperationsRecovered);
    assert_eq!(
        alerts[3].incident_kind,
        Some(OperationsIncidentKind::Detector)
    );
    assert_eq!(
        alerts[3].incident_id.as_deref(),
        Some(open[1].incident_id.to_string().as_str())
    );
    assert_eq!(
        alerts[3].message,
        "Operations recovered at pop-a: detector heartbeat missing"
    );
}

#[tokio::test(start_paused = true)]
async fn both_classes_change_in_one_tick_in_memory() {
    both_classes_change_in_one_tick_scenario(mock()).await;
}

#[cfg(feature = "test-utils")]
#[tokio::test]
async fn both_classes_change_in_one_tick_in_postgres() {
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    both_classes_change_in_one_tick_scenario(Arc::new(crate::db::Repository::new(pool))).await;
}

/// A stop signal or fence loss between the controller write and the detector
/// write preserves the committed first write and its alert while skipping the
/// second write cleanly.
#[tokio::test(start_paused = true)]
async fn stop_between_the_two_writes_preserves_first_and_skips_second() {
    // Subcase 1: runner `stop` fires after controller commits, before detector writes.
    {
        let repo = mock();
        let sources = [("fastnetmon", 60, false)];
        let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
        rig.beat("fastnetmon", None);
        assert!(rig.step().await);

        pass(60 * SEC).await;
        let stop_tx = rig._stop.clone();
        *repo.on_operations_write.lock().unwrap() = Some((
            OperationsIncidentKind::Controller,
            Box::new(move || {
                stop_tx.send_replace(true);
            }),
        ));

        let res = rig.try_step(speaker_degraded(&rig.state)).await;
        assert!(
            matches!(res, Err(PrefixdError::ShuttingDown)),
            "expected ShuttingDown on detector write after stop: {res:?}"
        );
        assert!(
            rig.open_kind(OperationsIncidentKind::Controller)
                .await
                .is_some(),
            "committed controller row must stand"
        );
        assert!(
            rig.open_kind(OperationsIncidentKind::Detector)
                .await
                .is_none(),
            "detector write must not commit after stop"
        );
        let alerts = rig.alerts().await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts[0].incident_kind,
            Some(OperationsIncidentKind::Controller)
        );
    }

    // Subcase 2: fence drops after controller commits; next owner adopts
    // controller without double-paging and opens detector on its own cadence.
    {
        let repo = mock();
        let sources = [("fastnetmon", 60, false)];
        let mut old = Rig::new(controller(repo.clone(), "pop-a", &sources));
        old.beat("fastnetmon", None);
        assert!(old.step().await);

        pass(60 * SEC).await;
        let fence = old.state.fence.clone();
        *repo.on_operations_write.lock().unwrap() = Some((
            OperationsIncidentKind::Controller,
            Box::new(move || {
                fence.set(false);
            }),
        ));

        let res = old.try_step(speaker_degraded(&old.state)).await;
        // Detector watch evidence returns None when fence is lost, so detector
        // performs no write; the step never publishes ok for the lost turn.
        assert!(matches!(res, Ok(false) | Err(PrefixdError::FenceLost)));
        let ctrl = repo
            .open_operations_incidents("pop-a")
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.kind == OperationsIncidentKind::Controller)
            .expect("committed controller row must stand");
        assert!(
            repo.open_operations_incidents("pop-a")
                .await
                .unwrap()
                .iter()
                .all(|r| r.kind != OperationsIncidentKind::Detector),
            "detector must not write after fence loss"
        );
        assert_eq!(old.alerts().await.len(), 1);

        // Next owner takes over: adopts controller without paging twice.
        let mut next = Rig::new(controller(repo.clone(), "pop-a", &sources));
        next.try_step(speaker_degraded(&next.state)).await.unwrap();
        assert_eq!(
            next.alerts().await.len(),
            0,
            "takeover must adopt committed controller row without double-paging"
        );
        assert_eq!(
            next.open_kind(OperationsIncidentKind::Controller)
                .await
                .unwrap()
                .incident_id,
            ctrl.incident_id
        );
    }
}

/// A stale row in one class (mutated or resolved outside the evaluator) does
/// not block the sibling class from writing and alerting in the same step.
#[tokio::test(start_paused = true)]
async fn stale_row_in_one_class_while_other_writes() {
    for external_resolve in [false, true] {
        let repo = mock();
        let sources = [("fastnetmon", 60, false)];
        let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
        rig.beat("fastnetmon", None);
        assert!(rig.step().await);

        // Beat fastnetmon at t=5 s, then open controller at t=60 s so
        // `last_reread` is refreshed at t=60 s while fastnetmon becomes
        // overdue at t=65 s (without triggering the 60 s reread).
        pass(5 * SEC).await;
        rig.beat("fastnetmon", None);
        pass(55 * SEC).await;
        rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
        let ctrl = rig
            .open_kind(OperationsIncidentKind::Controller)
            .await
            .unwrap();
        assert_eq!(rig.alerts().await.len(), 1);

        // External writer changes or closes the controller row behind the
        // evaluator's back.
        if external_resolve {
            repo.resolve_operations_incident(
                "pop-a",
                OperationsIncidentKind::Controller,
                ctrl.incident_id,
                &ctrl.causes,
                None,
                None,
            )
            .await
            .unwrap()
            .expect("controller row was open");
        } else {
            let extra = vec![
                CAUSE_SPEAKER_OBSERVATION.to_string(),
                CAUSE_WITHDRAWAL_PENDING.to_string(),
            ];
            let updated = repo
                .record_operations_degraded(
                    "pop-a",
                    OperationsIncidentKind::Controller,
                    &extra,
                    Some((ctrl.incident_id, ctrl.causes.as_slice())),
                    None,
                    None,
                )
                .await
                .unwrap();
            assert!(updated.updated);
        }

        // At t=65 s both classes attempt a write: controller tries to add
        // reconciliation_failing (hitting stale), while detector opens
        // detector_silent cleanly in the same step.
        pass(5 * SEC).await;
        let mut both_ctrl_bad = speaker_degraded(&rig.state);
        both_ctrl_bad.reconciliation = Some(Stream {
            completed: rig.state.clock.now().as_second(),
            failures: 5,
            failure_start: Instant::now() - Duration::from_secs(120),
            observed: Instant::now(),
        });
        rig.try_step(both_ctrl_bad).await.unwrap();

        let det = rig
            .open_kind(OperationsIncidentKind::Detector)
            .await
            .expect("detector must open despite stale controller row");
        assert_eq!(det.causes, [CAUSE_DETECTOR_SILENT]);

        let alerts = rig.alerts().await;
        assert_eq!(
            alerts.len(),
            2,
            "stale controller must send no alert; detector must send its open alert (external_resolve={external_resolve})"
        );
        assert_eq!(
            alerts[1].incident_kind,
            Some(OperationsIncidentKind::Detector)
        );
        assert_eq!(
            alerts[1].incident_id.as_deref(),
            Some(det.incident_id.to_string().as_str())
        );

        if external_resolve {
            assert!(
                rig.open_kind(OperationsIncidentKind::Controller)
                    .await
                    .is_none(),
                "stale closed controller row waits for next step reread"
            );
            assert!(rig.evaluator.controller.last_reread.is_none());
        } else {
            let adopted = rig
                .open_kind(OperationsIncidentKind::Controller)
                .await
                .unwrap();
            assert_eq!(
                adopted.causes,
                [CAUSE_SPEAKER_OBSERVATION, CAUSE_WITHDRAWAL_PENDING]
            );
            assert_eq!(
                rig.evaluator.controller.recorded_causes,
                [CAUSE_SPEAKER_OBSERVATION, CAUSE_WITHDRAWAL_PENDING]
            );
        }
    }
}

/// When both classes fail their write in the same step, both slots are marked
/// unconfirmed and logged with their class, and both recover on the next step.
#[tokio::test(start_paused = true)]
async fn both_writes_fail_in_one_step_marks_both_unconfirmed() {
    let repo = mock();
    let sources = [("fastnetmon", 60, false)];
    let mut rig = Rig::new(controller(repo.clone(), "pop-a", &sources));
    rig.beat("fastnetmon", None);
    assert!(rig.step().await);

    pass(60 * SEC).await;
    repo.fail_operations_writes.store(true, SeqCst);
    let logs = crate::test_support::CapturedLogs::default();
    let guard = crate::test_support::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let res = rig.try_step(speaker_degraded(&rig.state)).await;
    drop(guard);
    assert!(res.is_err());
    assert!(rig.evaluator.write_error_logged);
    let text = logs.text();
    for kind in ["kind=controller", "kind=detector"] {
        let lines = text
            .lines()
            .filter(|line| line.contains("operations incident write failed") && line.contains(kind))
            .count();
        assert_eq!(lines, 1, "{kind}: {text}");
    }
    assert!(rig.evaluator.controller.last_reread.is_none());
    assert!(rig.evaluator.detector.last_reread.is_none());
    assert!(rig.open_all().await.is_empty());
    assert_eq!(rig.alerts().await.len(), 0);

    // Once the store recovers, both classes open cleanly in the next step.
    repo.fail_operations_writes.store(false, SeqCst);
    pass(5 * SEC).await;
    rig.try_step(speaker_degraded(&rig.state)).await.unwrap();
    assert_eq!(rig.open_all().await.len(), 2);
    assert_eq!(rig.alerts().await.len(), 2);
}

/// Upgrading from schema 40 through migration 041 and starting the evaluator:
/// - a pre-upgrade mixed open row resolves its controller incident with the
///   original incident_id once controller inputs stay healthy through the hold;
/// - the detector that remains silent on that POP opens a new detector incident
///   after one heartbeat interval;
/// - a pre-upgrade detector-only open row on another POP resolves with its
///   original incident_id once its detector recovers through the hold.
#[cfg(feature = "test-utils")]
#[tokio::test]
async fn migration_041_upgrade_resolves_original_ids_and_reopens_silent_detector() {
    let (_container, url) = crate::db::postgres_server::own_container().await;
    let setup = sqlx::PgPool::connect(&url)
        .await
        .expect("connect to unmigrated test database");

    let history = &crate::db::migrate::MIGRATIONS[..40];
    assert_eq!(history.last().unwrap().0, 40);
    for (_, _, sql) in history {
        sqlx::raw_sql(*sql)
            .execute(&setup)
            .await
            .expect("apply pre-041 migration");
    }
    for (version, name, _) in history {
        sqlx::query("INSERT INTO schema_migrations (version, name) VALUES ($1, $2)")
            .bind(version)
            .bind(name)
            .execute(&setup)
            .await
            .expect("record pre-041 migration");
    }

    let mixed_id = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0041);
    let det_id = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0042);
    sqlx::query(
        "INSERT INTO operations_incidents (incident_id, pop, causes, opened_at, updated_at, resolved_at)
         VALUES
           ($1, 'pop-mix', ARRAY['detector_silent', 'speaker_observation'],
            now() - interval '20 minutes', now() - interval '10 minutes', NULL),
           ($2, 'pop-det', ARRAY['detector_silent'],
            now() - interval '20 minutes', now() - interval '10 minutes', NULL)",
    )
    .bind(mixed_id)
    .bind(det_id)
    .execute(&setup)
    .await
    .expect("seed schema 40 open rows");
    setup.close().await;

    let pool = crate::db::init_postgres_pool(&url)
        .await
        .expect("migrate schema 40 to 41");
    let repo: Arc<dyn RepositoryTrait> = Arc::new(crate::db::Repository::new(pool));

    let sources = [("fastnetmon", 90, false)];
    let mut mix = Rig::new(controller(repo.clone(), "pop-mix", &sources));
    let mut det = Rig::new(controller(repo.clone(), "pop-det", &sources));

    // First steps adopt the migrated rows without alerting.
    mix.step().await;
    det.step().await;
    assert!(mix.alerts().await.is_empty());
    assert!(det.alerts().await.is_empty());

    // pop-det's detector resumes beating while pop-mix's detector stays silent.
    det.beat("fastnetmon", None);
    det.step().await;

    // Inside the 60 s recovery hold both adopted incidents remain open, and
    // pop-mix has not yet reached its 90 s heartbeat interval.
    pass(50 * SEC).await;
    mix.step().await;
    det.beat("fastnetmon", None);
    det.step().await;
    assert_eq!(
        mix.open_kind(OperationsIncidentKind::Controller)
            .await
            .expect("mixed controller row still in hold")
            .incident_id,
        mixed_id
    );
    assert!(
        mix.open_kind(OperationsIncidentKind::Detector)
            .await
            .is_none()
    );
    assert_eq!(
        det.open_kind(OperationsIncidentKind::Detector)
            .await
            .expect("detector-only row still in hold")
            .incident_id,
        det_id
    );

    // At 60 s both adopted incidents resolve with their ORIGINAL incident IDs.
    pass(10 * SEC).await;
    mix.step().await;
    det.beat("fastnetmon", None);
    det.step().await;

    assert!(
        mix.open_kind(OperationsIncidentKind::Controller)
            .await
            .is_none(),
        "narrowed controller incident must resolve after healthy hold"
    );
    assert!(
        mix.open_kind(OperationsIncidentKind::Detector)
            .await
            .is_none(),
        "silent detector must not open before one heartbeat interval"
    );
    let mix_alerts = mix.alerts().await;
    assert_eq!(mix_alerts.len(), 1);
    assert_eq!(
        mix_alerts[0].event_type,
        AlertEventType::OperationsRecovered
    );
    assert_eq!(
        mix_alerts[0].incident_id.as_deref(),
        Some(mixed_id.to_string().as_str())
    );
    assert_eq!(
        mix_alerts[0].incident_kind,
        Some(OperationsIncidentKind::Controller)
    );
    assert_eq!(mix_alerts[0].causes, [CAUSE_SPEAKER_OBSERVATION]);
    assert_eq!(
        mix_alerts[0].message,
        "Operations recovered at pop-mix: speaker session state unreadable"
    );

    assert!(
        det.open_all().await.is_empty(),
        "detector-only row must resolve after healthy hold"
    );
    let det_alerts = det.alerts().await;
    assert_eq!(det_alerts.len(), 1);
    assert_eq!(
        det_alerts[0].event_type,
        AlertEventType::OperationsRecovered
    );
    assert_eq!(
        det_alerts[0].incident_id.as_deref(),
        Some(det_id.to_string().as_str())
    );
    assert_eq!(
        det_alerts[0].incident_kind,
        Some(OperationsIncidentKind::Detector)
    );
    assert_eq!(det_alerts[0].causes, [CAUSE_DETECTOR_SILENT]);
    assert_eq!(
        det_alerts[0].message,
        "Operations recovered at pop-det: detector heartbeat missing. The failed detector is not known"
    );

    // Before one full 90 s heartbeat interval, pop-mix still has no detector incident.
    pass(20 * SEC).await;
    mix.step().await;
    assert!(
        mix.open_kind(OperationsIncidentKind::Detector)
            .await
            .is_none()
    );

    // After one full 90 s heartbeat interval with no beat, pop-mix opens a new
    // detector incident with a distinct incident_id.
    pass(10 * SEC).await;
    mix.step().await;
    let new_det = mix
        .open_kind(OperationsIncidentKind::Detector)
        .await
        .expect("silent detector must open a new detector incident after one heartbeat interval");
    assert_ne!(new_det.incident_id, mixed_id);
    assert_eq!(new_det.causes, [CAUSE_DETECTOR_SILENT]);
    let mix_alerts = mix.alerts().await;
    assert_eq!(mix_alerts.len(), 2);
    assert_eq!(mix_alerts[1].event_type, AlertEventType::OperationsDegraded);
    assert_eq!(
        mix_alerts[1].incident_id.as_deref(),
        Some(new_det.incident_id.to_string().as_str())
    );
    assert_eq!(
        mix_alerts[1].incident_kind,
        Some(OperationsIncidentKind::Detector)
    );
    assert_eq!(mix_alerts[1].causes, [CAUSE_DETECTOR_SILENT]);
}
