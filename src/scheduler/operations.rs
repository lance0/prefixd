//! Observation only. Neither reconciliation nor a scrape waits for the backlog read.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use uuid::Uuid;

use crate::domain::detector::{Evidence, WatchEvidence};
use crate::domain::{
    CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE, CAUSE_RECONCILIATION_FAILING,
    CAUSE_ROUTER_SESSION_DOWN, CAUSE_SPEAKER_OBSERVATION, CAUSE_WITHDRAWAL_PENDING,
    ControllerIncidentWrite, ControllerOperationsCommit, ControllerOperationsCommitResult,
    DetectorNews, OperationsIncident, OperationsIncidentKind, OperationsIncidentTransition,
    RouterSessionNews, RouterSessionPeer, WatchLiveness, WatchTraffic,
};
use crate::error::PrefixdError;
use crate::{bgp::PeerStatus, fence::Turn, state::AppState};

mod router_sessions;
use router_sessions::{PeerSessionsSample, RouterSessionTracker};

const DETECTOR_CAUSES: [&str; 2] = [CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE];

#[derive(Clone, Copy)]
pub(crate) struct Stream {
    pub completed: i64,
    pub failures: u64,
    observed: Instant,
    failure_start: Instant,
}

impl Stream {
    fn next(previous: Option<Self>, success: bool, timestamp: i64) -> Self {
        let observed = Instant::now();
        let continuing = previous.filter(|last| !success && last.failures > 0);
        Self {
            completed: timestamp,
            failures: continuing.map_or(u64::from(!success), |last| last.failures + 1),
            failure_start: continuing.map_or(observed, |last| last.failure_start),
            observed,
        }
    }

    pub fn failure_span(&self) -> f64 {
        self.observed
            .duration_since(self.failure_start)
            .as_secs_f64()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum SpeakerSample {
    Unsupported(i64),
    Observed(Stream),
}

#[derive(Clone, Copy)]
pub(crate) struct BacklogSample {
    pub timestamp: i64,
    pub pending: i64,
    pub oldest_seconds: Option<f64>,
}

#[derive(Clone, Copy)]
pub(crate) struct AutomationSample {
    revision: i64,
    pub paused: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct QuotaSample {
    pub timestamp: i64,
    pub usage: crate::db::QuotaUsage,
}

#[derive(Clone)]
pub(crate) struct TokenExpirySample {
    pub timestamp: i64,
    pub counts: prometheus::GaugeVec,
}

impl From<&crate::domain::AutomationControl> for AutomationSample {
    fn from(control: &crate::domain::AutomationControl) -> Self {
        Self {
            revision: control.revision,
            paused: control.paused,
        }
    }
}

#[derive(Default, Clone)]
pub(crate) struct Snapshot {
    epoch: u64,
    pub speaker: Option<SpeakerSample>,
    pub reconciliation: Option<Stream>,
    pub sample_success: Option<bool>,
    pub backlog: Option<BacklogSample>,
    /// `None` until read, and again after a failed read: never "not paused".
    pub automation: Option<AutomationSample>,
    /// The newest revision published in this tenure. A failed read does not
    /// lower it, so a late older reply cannot replace a newer state.
    automation_revision: i64,
    /// Latest quota read result, including a failed read (`false`). The last
    /// successful sample stays here for its retained values and timestamp.
    pub quota_read_ok: Option<bool>,
    pub quota: Option<QuotaSample>,
    pub token_expiry_ok: Option<bool>,
    pub token_expiry: Option<TokenExpirySample>,
    pub peers: Option<prometheus::GaugeVec>,
    /// Monotonic counter incremented on every `operations::speaker` call in
    /// this epoch so the evaluator distinguishes fresh reads from repeated
    /// five-second ticks over the same snapshot.
    peer_sessions_sequence: u64,
    pub(crate) peer_sessions: Option<PeerSessionsSample>,
    /// Open attacks by coverage; `None` until read and after a failed read. One
    /// coverage is missing if only its attacks could not be read.
    pub attacks: Option<Vec<(crate::domain::AttackCoverage, usize)>>,
    /// Bans without a final answer that the last successful pass saw while no
    /// ban was running.
    pub unanswered_attacks: Arc<std::collections::HashSet<Uuid>>,
    /// When the incident evaluator last finished a clean step in this epoch:
    /// it evaluated, succeeded, and no degradation was inside its
    /// confirmation hold. `None` after any other step.
    pub incidents_evaluated_at: Option<Instant>,
    /// When it last finished a step that would have been clean, had no
    /// detector watch still waited. `None` after any other step.
    pub detectors_waiting_at: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Observations(Mutex<Snapshot>);

impl Observations {
    // The caller holds the fence read lock through the scrape. Never expose a
    // previous owner's samples, even before the first tick after a takeover.
    pub fn current(&self, epoch: Option<u64>) -> Snapshot {
        let snapshot = self.0.lock().unwrap();
        if Some(snapshot.epoch) == epoch {
            snapshot.clone()
        } else {
            Snapshot::default()
        }
    }
}

/// Publish a completed first pass and the evaluator's last result, as the
/// scheduler would, for health tests.
#[cfg(test)]
pub(crate) fn seed_incident_evaluation(state: &AppState, evaluated: bool) {
    let turn = state.fence.begin_turn().unwrap();
    publish(state, &turn, |snapshot, now| {
        snapshot.reconciliation = Some(Stream::next(None, true, now));
        snapshot.incidents_evaluated_at = evaluated.then(Instant::now);
    });
}

pub(crate) fn freshness(state: &AppState) -> Duration {
    Duration::from_secs(
        (3 * u64::from(state.settings.timers.reconciliation_interval_seconds)).max(120),
    )
}

pub(super) fn publish(state: &AppState, turn: &Turn, update: impl FnOnce(&mut Snapshot, i64)) {
    let (fence, epoch) = turn.held();
    if !std::ptr::eq(fence, state.fence.as_ref()) || state.is_shutting_down() {
        return;
    }
    fence.with_observation_epoch(|current| {
        if current == Some(epoch) {
            let mut snapshot = state.observations.0.lock().unwrap();
            if snapshot.epoch != epoch {
                *snapshot = Snapshot {
                    epoch,
                    ..Default::default()
                };
            }
            update(&mut snapshot, state.clock.now().as_second());
        }
    });
}

pub(super) fn speaker(
    state: &AppState,
    turn: &Turn,
    result: Option<&crate::error::Result<Vec<PeerStatus>>>,
) {
    // Build a new, unregistered family before publication. A scrape can retain
    // the previous vector without blocking the scheduler or seeing later edits.
    let mut peers = match result {
        Some(Ok(peers)) if peers.is_empty() => None,
        Some(Ok(peers)) => Some(crate::observability::metrics::peer_metrics(
            state.announcer.backend(),
            peers,
        )),
        Some(Err(error)) => {
            tracing::warn!(%error, "failed to fetch BGP session status for metrics");
            None
        }
        None => None,
    };
    let sample_peers = match result {
        Some(Ok(peers)) => Some(Arc::new(peers.clone())),
        _ => None,
    };
    let observed = Instant::now();
    publish(state, turn, |snapshot, now| {
        let last = match snapshot.speaker {
            Some(SpeakerSample::Observed(last)) => Some(last),
            _ => None,
        };
        snapshot.speaker = Some(match result {
            None => SpeakerSample::Unsupported(now),
            Some(read) => SpeakerSample::Observed(Stream::next(last, read.is_ok(), now)),
        });
        snapshot.peer_sessions_sequence = snapshot.peer_sessions_sequence.wrapping_add(1);
        let sequence = snapshot.peer_sessions_sequence;
        snapshot.peer_sessions = Some(match (result, sample_peers) {
            (None, _) => PeerSessionsSample::Unsupported { sequence },
            (Some(Err(_)), _) => PeerSessionsSample::Failed { sequence },
            (Some(Ok(_)), Some(peers)) => PeerSessionsSample::Observed {
                sequence,
                observed,
                peers,
            },
            (Some(Ok(_)), None) => unreachable!("Ok always carries peers"),
        });
        if matches!(result, Some(Ok(_))) {
            // Empty success retires all peers. Drop the previous family after unlocking.
            std::mem::swap(&mut snapshot.peers, &mut peers);
        }
    });
}

pub(super) fn reconciliation(state: &AppState, turn: &Turn, success: bool) {
    publish(state, turn, |snapshot, now| {
        snapshot.reconciliation = Some(Stream::next(snapshot.reconciliation, success, now));
    });
}

/// Publish this POP's pause state; `None` after a failed read (ADR 039). A read
/// that started before a pause or resume cannot replace the newer state.
pub(crate) fn automation(state: &AppState, turn: &Turn, read: Option<AutomationSample>) {
    publish(state, turn, |snapshot, _| {
        if let Some(read) = read {
            if read.revision < snapshot.automation_revision {
                return;
            }
            snapshot.automation_revision = read.revision;
        }
        snapshot.automation = read;
    });
}

async fn sample(state: &AppState, turn: &Turn, last_warning: &mut Option<Instant>) {
    // A read already in flight when the first pass finishes can still see
    // pre-pass rows. Test before starting SQL, not when publishing its result.
    let after_first_pass = {
        let snapshot = state.observations.0.lock().unwrap();
        snapshot.epoch == turn.epoch() && snapshot.reconciliation.is_some()
    };
    let read = async {
        let target = state
            .verified_speaker_binding()?
            .map(|binding| binding.target_id());
        state
            .repo
            .withdrawal_backlog(&state.settings.pop, target)
            .await
    };
    let sample = tokio::time::timeout(Duration::from_secs(3), read)
        .await
        .ok()
        .and_then(Result::ok);
    if sample.is_some_and(|backlog| backlog.clock_skew)
        && last_warning.is_none_or(|last| last.elapsed() >= Duration::from_secs(300))
    {
        *last_warning = Some(Instant::now());
        tracing::warn!("pending withdrawal timestamp is ahead of the database clock");
    }
    publish(state, turn, |snapshot, now| {
        snapshot.sample_success = Some(sample.is_some());
        if let Some(backlog) = sample {
            snapshot.backlog = Some(BacklogSample {
                timestamp: now,
                pending: backlog.pending,
                oldest_seconds: after_first_pass.then_some(backlog.oldest_seconds),
            });
        }
    });
}

pub(crate) async fn sample_quota(state: &AppState, turn: &Turn) {
    let deadline = Instant::now() + Duration::from_secs(3);
    let read = async {
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        repo.active_quota_usage(&state.settings.pop).await
    };
    let sample = match tokio::time::timeout_at(deadline, read).await {
        Ok(Ok(usage)) => Some(usage),
        Ok(Err(error)) => {
            tracing::warn!(%error, "active quota usage sample failed");
            None
        }
        Err(_) => {
            tracing::warn!("active quota usage sample timed out");
            None
        }
    };
    publish(state, turn, |snapshot, now| {
        snapshot.quota_read_ok = Some(sample.is_some());
        if let Some(usage) = sample {
            snapshot.quota = Some(QuotaSample {
                timestamp: now,
                usage,
            });
        }
    });
}

pub(crate) async fn sample_automation(state: &AppState, turn: &Turn) {
    let deadline = Instant::now() + Duration::from_secs(3);
    let read = async {
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        repo.automation_control(&state.settings.pop).await
    };
    let sample = match tokio::time::timeout_at(deadline, read).await {
        Ok(Ok(control)) => Some(AutomationSample::from(&control)),
        Ok(Err(error)) => {
            tracing::warn!(%error, "automation pause state sample failed");
            None
        }
        Err(_) => {
            tracing::warn!("automation pause state sample timed out");
            None
        }
    };
    automation(state, turn, sample);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConditionSignal {
    Healthy,
    Degraded,
    Unknown,
}

impl IncidentSignals {
    /// Every supported input was read and none confirms a degradation. A
    /// detector watch can still wait.
    fn is_quiet(&self) -> bool {
        self.complete
            && [
                self.withdrawal,
                self.speaker,
                self.reconciliation,
                self.router_session,
                self.detector_silent.signal,
                self.detector_traffic.signal,
            ]
            .iter()
            .all(|signal| *signal != ConditionSignal::Degraded)
    }
}

/// A detector cause as one step sees it.
#[derive(Clone, Copy)]
pub(crate) struct DetectorSignal {
    pub signal: ConditionSignal,
    /// The last break of a healthy run, also one between two steps.
    pub broken_at: Option<Instant>,
}

impl DetectorSignal {
    const UNKNOWN: Self = Self {
        signal: ConditionSignal::Unknown,
        broken_at: None,
    };
}

/// A watch's state for one detector cause and when its healthy run began at
/// the earliest. `None` if the watch does not check for that cause.
fn watch_signal(watch: &WatchEvidence, cause: &str) -> Option<(ConditionSignal, Instant)> {
    if cause == CAUSE_DETECTOR_SILENT {
        let signal = match watch.detail.liveness {
            // A longer interval makes an old beat current again. That is no
            // recovery: the source has not checked in since it was overdue.
            WatchLiveness::Current if !watch.is_live_confirmed => ConditionSignal::Unknown,
            WatchLiveness::Current => ConditionSignal::Healthy,
            WatchLiveness::Silent => ConditionSignal::Degraded,
            WatchLiveness::Waiting | WatchLiveness::Unknown => ConditionSignal::Unknown,
        };
        return Some((signal, watch.live_since));
    }
    let signal = match watch.detail.traffic {
        WatchTraffic::NotMonitored => return None,
        WatchTraffic::Current if !watch.is_traffic_confirmed => ConditionSignal::Unknown,
        WatchTraffic::Current => ConditionSignal::Healthy,
        WatchTraffic::Stale => ConditionSignal::Degraded,
        WatchTraffic::Waiting | WatchTraffic::Unobserved => ConditionSignal::Unknown,
    };
    Some((signal, watch.traffic_since))
}

pub(crate) struct IncidentSignals {
    pub first_pass: bool,
    /// Every supported input was read. A failed, stale or unconfirmed read
    /// makes evidence incomplete; an unsupported speaker capability does not.
    pub complete: bool,
    /// A readable detector watch has no evidence yet.
    pub detector_waiting: bool,
    pub withdrawal: ConditionSignal,
    pub speaker: ConditionSignal,
    pub reconciliation: ConditionSignal,
    pub router_session: ConditionSignal,
    /// True when the last confirmed-down router peer just cleared after its
    /// full recovery or retirement hold on fresh samples.
    pub router_session_hold_satisfied: bool,
    pub detector_silent: DetectorSignal,
    pub detector_traffic: DetectorSignal,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum IncidentAction {
    None,
    Upsert(Vec<String>),
    Resolve(Uuid),
}

/// The watches of one detector cause.
#[derive(Default)]
struct Checks {
    /// The sources that failed. `None` when they are not known: the cause came
    /// from the durable row, or all receipts were discarded since. Every watch
    /// must then show fresh evidence.
    failed: Option<BTreeSet<String>>,
    /// The watches of the last step, or all since `failed` became unknown. One
    /// that disappears then may have been the failed one.
    seen: BTreeSet<String>,
}

/// Durable and in-memory state for one incident class (`controller` or `detector`).
#[derive(Default)]
struct ClassSlot {
    active: BTreeMap<String, Option<Instant>>,
    /// Recovered causes that stay active until the write that clears them commits.
    staged: Vec<String>,
    recorded_causes: Vec<String>,
    recorded_detail: Option<String>,
    incident_id: Option<Uuid>,
    /// `None` until the first read, and again after any failed write for this
    /// class: an unknown COMMIT outcome means the durable row must be read again.
    last_reread: Option<Instant>,
    last_busy_warning: Option<Instant>,
}

impl ClassSlot {
    fn note_upsert(&mut self, transition: OperationsIncidentTransition, causes: Vec<String>) {
        for cause in self.staged.drain(..) {
            self.active.remove(&cause);
        }
        self.incident_id = Some(transition.incident.incident_id);
        self.recorded_causes = causes;
        self.recorded_detail = transition.incident.detail;
    }

    fn note_resolved(&mut self) {
        self.staged.clear();
        self.incident_id = None;
        self.recorded_causes.clear();
        self.recorded_detail = None;
        self.active.clear();
    }

    /// A write that did not commit, or whose outcome is unknown, clears
    /// nothing. Its recovered causes stay active and need a fresh recovery
    /// hold, and the next step reads the durable row again.
    fn note_unconfirmed(&mut self) {
        self.last_reread = None;
        for cause in self.staged.drain(..) {
            if let Some(healthy_since) = self.active.get_mut(&cause) {
                *healthy_since = None;
            }
        }
    }
}

/// In-memory confirmation timers for one active fence epoch. Each class
/// (`controller`, `detector`) owns an independent durable row and recovery
/// timers; a new controller requires fresh positive evidence before clearing
/// an adopted cause.
#[derive(Default)]
pub(crate) struct IncidentEvaluator {
    withdrawal_since: Option<Instant>,
    controller: ClassSlot,
    detector: ClassSlot,
    router_sessions: RouterSessionTracker,
    last_cleanup: Option<Instant>,
    /// Committed transitions waiting for the alerting lock, in commit order.
    alerts: Option<AlertQueue>,
    checks: BTreeMap<&'static str, Checks>,
    /// Checks removed while their cause waited for them, for detector recovery
    /// text. One that is restored and healthy leaves again.
    retired: BTreeSet<(&'static str, String)>,
    /// A detector cause of the open detector incident came from the durable row.
    is_source_unknown: bool,
    watches_reset_at: Option<Instant>,
    /// Whether only waiting detector watches kept the last step from being clean.
    is_only_waiting: bool,
    /// Whether `step` already logged per-class write failure(s) for this step.
    write_error_logged: bool,
    #[cfg(test)]
    queued: usize,
}

impl IncidentEvaluator {
    fn slot(&self, kind: OperationsIncidentKind) -> &ClassSlot {
        match kind {
            OperationsIncidentKind::Controller => &self.controller,
            OperationsIncidentKind::Detector => &self.detector,
        }
    }

    fn slot_mut(&mut self, kind: OperationsIncidentKind) -> &mut ClassSlot {
        match kind {
            OperationsIncidentKind::Controller => &mut self.controller,
            OperationsIncidentKind::Detector => &mut self.detector,
        }
    }

    /// Match one class slot to its durable row. Its causes join `active`
    /// without recovery evidence, so clearing one needs a fresh hold in this
    /// epoch. Without a row, nothing is recorded: active causes are written again.
    pub(crate) fn adopt_slot(
        &mut self,
        kind: OperationsIncidentKind,
        open: Option<OperationsIncident>,
    ) {
        if kind == OperationsIncidentKind::Detector {
            if self.detector.incident_id != open.as_ref().map(|open| open.incident_id) {
                // What is known about the detectors belongs to the old incident.
                // Nothing failed yet in the next one, which is not `None`, unknown.
                self.retired.clear();
                self.is_source_unknown = false;
                for cause in DETECTOR_CAUSES {
                    let checks = self.checks.entry(cause).or_default();
                    checks.failed = Some(BTreeSet::new());
                    checks.seen.clear();
                }
            }
            if let Some(open) = &open {
                let ours = self.detector.incident_id == Some(open.incident_id);
                for cause in DETECTOR_CAUSES {
                    let is_in = |causes: &[String]| causes.iter().any(|known| known == cause);
                    if is_in(&open.causes) && !(ours && is_in(&self.detector.recorded_causes)) {
                        self.checks.entry(cause).or_default().failed = None;
                        self.is_source_unknown = true;
                    }
                }
            }
        }
        if kind == OperationsIncidentKind::Controller
            && self.controller.incident_id != open.as_ref().map(|open| open.incident_id)
        {
            self.router_sessions.clear_episode_outcomes();
        }
        let slot = self.slot_mut(kind);
        match open {
            Some(open) => {
                // Causes already active keep the recovery timers this
                // controller observed in this epoch, also after a stale upsert.
                for cause in &open.causes {
                    slot.active.entry(cause.clone()).or_insert(None);
                }
                slot.recorded_causes = open.causes;
                slot.recorded_detail = open.detail;
                slot.incident_id = Some(open.incident_id);
            }
            None => {
                slot.recorded_causes.clear();
                slot.recorded_detail = None;
                slot.incident_id = None;
            }
        }
    }

    /// Match memory to all open durable rows for the POP (at most one per class).
    pub(crate) fn adopt(&mut self, open: Vec<OperationsIncident>) {
        let mut controller = None;
        let mut detector = None;
        for row in open {
            match row.kind {
                OperationsIncidentKind::Controller => controller = Some(row),
                OperationsIncidentKind::Detector => detector = Some(row),
            }
        }
        self.adopt_slot(OperationsIncidentKind::Controller, controller);
        self.adopt_slot(OperationsIncidentKind::Detector, detector);
    }

    /// Apply one step's signals to the confirmation and recovery timers. A
    /// signal that is not healthy restarts a cause's recovery hold.
    fn observe(&mut self, signals: &IncidentSignals, now: Instant) {
        if signals.withdrawal == ConditionSignal::Degraded {
            self.withdrawal_since.get_or_insert(now);
        } else {
            self.withdrawal_since = None;
        }
        for slot in [&mut self.controller, &mut self.detector] {
            for (cause, healthy_since) in &mut slot.active {
                if signal_for(signals, cause) != ConditionSignal::Healthy {
                    *healthy_since = None;
                }
            }
        }
    }

    /// Judge both detector causes on one read of the watches. Any overdue
    /// watch confirms a cause. Only fresh evidence from the affected sources,
    /// or the removal of their checks, can clear it.
    fn judge_detectors(&mut self, evidence: Option<&Evidence>, signals: &mut IncidentSignals) {
        if self.detector.active.is_empty() {
            self.retired.clear();
            self.is_source_unknown = false;
        }
        let Some(evidence) = evidence else {
            signals.complete = false;
            return;
        };
        signals.complete &= !evidence.blind;
        let is_reset = evidence.reset_at != self.watches_reset_at;
        self.watches_reset_at = evidence.reset_at;
        [signals.detector_silent, signals.detector_traffic] = DETECTOR_CAUSES.map(|cause| {
            let is_active = self.detector.active.contains_key(cause);
            let checks = self.checks.entry(cause).or_default();
            if !is_active {
                checks.failed = Some(BTreeSet::new());
            } else if is_reset {
                checks.failed = None;
            }
            let watches: BTreeMap<_, _> = evidence
                .watches
                .iter()
                .filter_map(|watch| Some((&watch.detail.source, watch_signal(watch, cause)?)))
                .collect();
            for (source, (signal, _)) in &watches {
                match signal {
                    ConditionSignal::Degraded => {
                        if let Some(failed) = &mut checks.failed {
                            failed.insert((*source).clone());
                        }
                    }
                    ConditionSignal::Healthy => {
                        self.retired.remove(&(cause, (*source).clone()));
                    }
                    ConditionSignal::Unknown => signals.detector_waiting = true,
                }
            }
            if is_active {
                let awaited = checks.failed.as_ref().unwrap_or(&checks.seen);
                self.retired.extend(
                    awaited
                        .iter()
                        .filter(|source| !watches.contains_key(source))
                        .map(|source| (cause, source.clone())),
                );
            }
            if checks.failed.is_some() {
                checks.seen.clear();
            }
            checks
                .seen
                .extend(watches.keys().map(|source| (*source).clone()));
            let needed: Vec<_> = watches
                .iter()
                .filter(|(source, _)| {
                    let failed = checks.failed.as_ref();
                    failed.is_none_or(|failed| failed.contains(**source))
                })
                .map(|(_, judged)| *judged)
                .collect();
            let mut all = watches.values().map(|(signal, _)| signal);
            let mut awaited = needed.iter().map(|(signal, _)| signal);
            let signal = if all.any(|signal| *signal == ConditionSignal::Degraded) {
                ConditionSignal::Degraded
            } else if evidence.blind || awaited.any(|signal| *signal == ConditionSignal::Unknown) {
                ConditionSignal::Unknown
            } else {
                ConditionSignal::Healthy
            };
            DetectorSignal {
                signal,
                broken_at: needed
                    .iter()
                    .map(|(_, since)| *since)
                    .chain(evidence.reset_at)
                    .max(),
            }
        });
    }

    /// Whether a degradation is still inside its confirmation hold.
    fn holding(&self) -> bool {
        (self.withdrawal_since.is_some()
            && !self
                .controller
                .active
                .contains_key(CAUSE_WITHDRAWAL_PENDING))
            || (self.router_sessions.confirming_down()
                && !self
                    .controller
                    .active
                    .contains_key(CAUSE_ROUTER_SESSION_DOWN))
    }

    pub(crate) fn decide_kind(
        &mut self,
        kind: OperationsIncidentKind,
        signals: &IncidentSignals,
        now: Instant,
        recovery_hold: Duration,
    ) -> IncidentAction {
        self.slot_mut(kind).staged.clear();
        if !signals.first_pass {
            return IncidentAction::None;
        }
        let mut confirmed = Vec::new();
        match kind {
            OperationsIncidentKind::Controller => {
                if signals.withdrawal == ConditionSignal::Degraded {
                    let since = *self.withdrawal_since.get_or_insert(now);
                    if now.duration_since(since) >= Duration::from_secs(30) {
                        confirmed.push(CAUSE_WITHDRAWAL_PENDING.to_string());
                    }
                } else {
                    self.withdrawal_since = None;
                }
                if signals.speaker == ConditionSignal::Degraded {
                    confirmed.push(CAUSE_SPEAKER_OBSERVATION.to_string());
                }
                if signals.reconciliation == ConditionSignal::Degraded {
                    confirmed.push(CAUSE_RECONCILIATION_FAILING.to_string());
                }
                if signals.router_session == ConditionSignal::Degraded {
                    confirmed.push(CAUSE_ROUTER_SESSION_DOWN.to_string());
                }
            }
            OperationsIncidentKind::Detector => {
                for cause in DETECTOR_CAUSES {
                    // The watch's own interval was the confirmation hold.
                    if signal_for(signals, cause) == ConditionSignal::Degraded {
                        confirmed.push(cause.to_string());
                    }
                }
            }
        }
        let slot = self.slot_mut(kind);
        // A cause that the durable row does not have needs a degradation right
        // now. Without one it recovered, or the write that cleared it landed
        // and only its answer was lost. An unknown cause neither opens nor
        // clears an incident, so it is dropped here and must be confirmed again
        // before it can open one. That can delay a reopen by one confirmation
        // hold, for example when inputs were unreadable during a database outage.
        slot.active.retain(|cause, _| {
            slot.recorded_causes.contains(cause)
                || signal_for(signals, cause) == ConditionSignal::Degraded
        });
        let keys: Vec<String> = slot.active.keys().cloned().collect();
        let mut recovered = Vec::new();
        for cause in keys {
            let signal = signal_for(signals, &cause);
            let Some(healthy_since) = slot.active.get_mut(&cause) else {
                continue;
            };
            if signal == ConditionSignal::Healthy {
                if cause == CAUSE_ROUTER_SESSION_DOWN && signals.router_session_hold_satisfied {
                    // Each affected peer already completed the full hold on fresh samples.
                    recovered.push(cause);
                    continue;
                }
                let mut since = healthy_since.unwrap_or(now);
                if let Some(broken_at) = broken_at(signals, &cause) {
                    since = since.max(broken_at);
                }
                *healthy_since = Some(since);
                if now.duration_since(since) >= recovery_hold {
                    recovered.push(cause);
                }
            } else {
                *healthy_since = None;
            }
        }
        for cause in confirmed {
            slot.active
                .entry(cause)
                .and_modify(|healthy_since| *healthy_since = None)
                .or_insert(None);
        }
        let causes: Vec<String> = slot
            .active
            .keys()
            .filter(|cause| !recovered.contains(cause))
            .cloned()
            .collect();
        let Some(incident_id) = slot.incident_id else {
            return if causes.is_empty() {
                IncidentAction::None
            } else {
                IncidentAction::Upsert(causes)
            };
        };
        // A recovered cause stays active until its write commits.
        slot.staged = recovered;
        if causes.is_empty() {
            IncidentAction::Resolve(incident_id)
        } else if causes != slot.recorded_causes {
            IncidentAction::Upsert(causes)
        } else {
            IncidentAction::None
        }
    }

    /// Read open incidents and (when bound to a speaker target) persisted
    /// router peers under one short deadline. `stop` abandons it.
    async fn read_state(
        state: &AppState,
        target_id: Option<Uuid>,
        stop: &watch::Receiver<bool>,
    ) -> crate::error::Result<(Vec<OperationsIncident>, Option<Vec<RouterSessionPeer>>)> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let read = async {
            let repo = state.repo.clone().for_bounded_reads(deadline)?;
            let open = repo.open_operations_incidents(&state.settings.pop).await?;
            let peers = match target_id {
                Some(target_id) => Some(
                    repo.router_session_peers(&state.settings.pop, target_id)
                        .await?,
                ),
                None => None,
            };
            Ok((open, peers))
        };
        let mut stop = stop.clone();
        tokio::select! {
            biased;
            _ = stop.wait_for(|stop| *stop) => Err(PrefixdError::ShuttingDown),
            read = tokio::time::timeout_at(deadline, read) => {
                read.map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
            }
        }
    }

    pub(super) async fn step(
        &mut self,
        state: &AppState,
        turn: &Turn,
        stop: &watch::Receiver<bool>,
    ) -> crate::error::Result<bool> {
        self.is_only_waiting = false;
        self.write_error_logged = false;
        if state.is_dry_run() || state.is_shutting_down() {
            return Ok(false);
        }
        let target_id = state
            .verified_speaker_binding()?
            .map(|binding| binding.target_id());
        let (_, epoch) = turn.held();
        let snapshot = state.observations.current(Some(epoch));
        let mut signals = signals_for(state, &snapshot);
        if !signals.first_pass {
            return Ok(false);
        }
        let freshness = freshness(state);
        let effective_peer_sample = effective_peer_sample(&snapshot);
        let now = Instant::now();
        // Memory can go stale: a previous owner's late COMMIT can open, rewrite
        // or resolve a row, and so can an ambiguous COMMIT of our own.
        let needs_reread = OperationsIncidentKind::ALL.iter().any(|&kind| {
            self.slot(kind)
                .last_reread
                .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(60))
        }) || (target_id.is_some() && !self.router_sessions.is_loaded());
        let mut reread = Ok(());
        if needs_reread {
            reread = Self::read_state(state, target_id, stop)
                .await
                .map(|(open, peers)| {
                    self.adopt(open);
                    if let Some(peers) = peers {
                        let has_open_router_cause = self
                            .controller
                            .recorded_causes
                            .iter()
                            .any(|cause| cause == CAUSE_ROUTER_SESSION_DOWN);
                        self.router_sessions
                            .adopt_peers(peers, has_open_router_cause);
                    }
                    self.controller.last_reread = Some(now);
                    self.detector.last_reread = Some(now);
                });
        }
        if let Err(error) = reread {
            // Write nothing, but this step's evidence still counts: an
            // unhealthy signal restarts its recovery hold.
            let evidence = state.detector_watches.evidence(&state.fence, epoch);
            let now = Instant::now();
            self.judge_detectors(evidence.as_ref(), &mut signals);
            self.router_sessions
                .observe_unwritten(effective_peer_sample.as_ref(), freshness, now);
            self.observe(&signals, now);
            return Err(error);
        }
        let recovery_hold = Duration::from_secs(
            (2 * u64::from(state.settings.timers.reconciliation_interval_seconds)).max(60),
        );
        let pop = &state.settings.pop;
        let mut write_error: Option<PrefixdError> = None;
        for kind in OperationsIncidentKind::ALL {
            if kind == OperationsIncidentKind::Controller {
                let step_now = Instant::now();
                let mut router_eval = self.router_sessions.evaluate(
                    pop,
                    target_id,
                    effective_peer_sample.as_ref(),
                    freshness,
                    recovery_hold,
                    step_now,
                );
                signals.router_session = router_eval.signal;
                signals.router_session_hold_satisfied = router_eval.hold_satisfied;
                signals.complete &= router_eval.read_complete;
                let action = self.decide_kind(kind, &signals, step_now, recovery_hold);
                let had_recorded_router_cause = self
                    .controller
                    .recorded_causes
                    .iter()
                    .any(|cause| cause == CAUSE_ROUTER_SESSION_DOWN);
                let router_cleared = had_recorded_router_cause
                    && match &action {
                        IncidentAction::Resolve(_) => true,
                        IncidentAction::Upsert(causes) => !causes
                            .iter()
                            .any(|cause| cause == CAUSE_ROUTER_SESSION_DOWN),
                        IncidentAction::None => false,
                    };
                if router_cleared && router_eval.cleared_detail.is_none() {
                    router_eval.news.untracked_clearance = true;
                    router_eval.cleared_detail =
                        Some(crate::domain::format_router_sessions_cleared_untracked(pop));
                }
                let detail_only_update = matches!(action, IncidentAction::None)
                    && self.controller.incident_id.is_some()
                    && had_recorded_router_cause
                    && router_eval.open_detail.is_some()
                    && router_eval.open_detail != self.controller.recorded_detail;
                let peer_changes = target_id
                    .map(|_| &router_eval.changes)
                    .filter(|changes| !changes.is_empty());
                let written = if matches!(action, IncidentAction::None)
                    && !detail_only_update
                    && peer_changes.is_none()
                {
                    let router_remains = self
                        .controller
                        .active
                        .contains_key(CAUSE_ROUTER_SESSION_DOWN);
                    self.router_sessions.apply(router_eval, router_remains);
                    Ok(())
                } else {
                    let expected = self
                        .controller
                        .incident_id
                        .map(|id| (id, self.controller.recorded_causes.as_slice()));
                    let recorded_causes = self.controller.recorded_causes.clone();
                    let incident_write = match &action {
                        IncidentAction::None if detail_only_update => {
                            ControllerIncidentWrite::Upsert {
                                causes: &recorded_causes,
                                detail: router_eval.open_detail.as_deref(),
                                expected,
                            }
                        }
                        IncidentAction::None => ControllerIncidentWrite::None,
                        IncidentAction::Upsert(causes) => {
                            let detail = causes
                                .iter()
                                .any(|cause| cause == CAUSE_ROUTER_SESSION_DOWN)
                                .then_some(router_eval.open_detail.as_deref())
                                .flatten();
                            ControllerIncidentWrite::Upsert {
                                causes,
                                detail,
                                expected,
                            }
                        }
                        IncidentAction::Resolve(incident_id) => ControllerIncidentWrite::Resolve {
                            incident_id: *incident_id,
                            causes: &recorded_causes,
                            detail: router_eval.cleared_detail.as_deref(),
                        },
                    };
                    let commit = ControllerOperationsCommit {
                        peer_changes,
                        incident: incident_write,
                    };
                    state
                        .repo
                        .commit_controller_operations(pop, &commit, Some(turn.held()), Some(stop))
                        .await
                        .map(|result| match result {
                            ControllerOperationsCommitResult::PeersOnly => {
                                let router_remains = self
                                    .controller
                                    .active
                                    .contains_key(CAUSE_ROUTER_SESSION_DOWN);
                                self.router_sessions.apply(router_eval, router_remains);
                            }
                            ControllerOperationsCommitResult::Upsert(transition) => {
                                if transition.stale {
                                    self.controller.note_unconfirmed();
                                    self.router_sessions.mark_unloaded();
                                    if transition.incident.is_open() {
                                        self.adopt_slot(kind, Some(transition.incident));
                                    }
                                    return;
                                }
                                if transition.opened || transition.updated {
                                    broadcast_incident(state, &transition.incident, "open");
                                    self.alert(
                                        state,
                                        &transition.incident,
                                        &DetectorNews::default(),
                                        &router_eval.news,
                                    );
                                } else if transition.detail_updated {
                                    broadcast_incident(state, &transition.incident, "open");
                                }
                                let router_remains = transition
                                    .incident
                                    .causes
                                    .iter()
                                    .any(|cause| cause == CAUSE_ROUTER_SESSION_DOWN);
                                let causes = transition.incident.causes.clone();
                                self.controller.note_upsert(transition, causes);
                                self.router_sessions.apply(router_eval, router_remains);
                            }
                            ControllerOperationsCommitResult::Resolved(Some(incident)) => {
                                broadcast_incident(state, &incident, "resolved");
                                self.alert(
                                    state,
                                    &incident,
                                    &DetectorNews::default(),
                                    &router_eval.news,
                                );
                                self.controller.note_resolved();
                                self.router_sessions.apply(router_eval, false);
                            }
                            ControllerOperationsCommitResult::Resolved(None) => {
                                self.controller.note_unconfirmed();
                                self.router_sessions.mark_unloaded();
                            }
                        })
                };
                if let Err(error) = written {
                    self.controller.note_unconfirmed();
                    self.router_sessions.mark_unloaded();
                    if matches!(
                        error,
                        PrefixdError::Standby
                            | PrefixdError::FenceLost
                            | PrefixdError::ShuttingDown
                    ) {
                        self.write_error_logged = false;
                        return Err(error);
                    }
                    if should_warn(&error, &mut self.controller.last_busy_warning) {
                        tracing::warn!(%error, kind = %kind, "operations incident write failed");
                    }
                    self.write_error_logged = true;
                    write_error.get_or_insert(error);
                }
                continue;
            }
            // Read the watches right before the detector class acts (after
            // any controller write finishes), so a reset or removed watch
            // during a slow controller write cannot open a detector page
            // from an older read.
            let detector_evidence = state.detector_watches.evidence(&state.fence, epoch);
            self.judge_detectors(detector_evidence.as_ref(), &mut signals);
            // Taken after the database waits above, which must not count as health.
            let step_now = Instant::now();
            let action = self.decide_kind(kind, &signals, step_now, recovery_hold);
            let written = match action {
                IncidentAction::None => Ok(()),
                IncidentAction::Upsert(causes) => {
                    let expected = self
                        .slot(kind)
                        .incident_id
                        .map(|id| (id, self.slot(kind).recorded_causes.as_slice()));
                    state
                        .repo
                        .record_operations_degraded(
                            pop,
                            kind,
                            &causes,
                            expected,
                            Some(turn.held()),
                            Some(stop),
                        )
                        .await
                        .map(|transition| {
                            if transition.stale {
                                // Someone else changed or closed this class's
                                // episode. Adopt an open one now; its causes
                                // need recovery evidence before removal. A
                                // closed one is re-read next step, which takes
                                // the no-row branch of `decide_kind`.
                                self.slot_mut(kind).note_unconfirmed();
                                if transition.incident.is_open() {
                                    self.adopt_slot(kind, Some(transition.incident));
                                    self.slot_mut(kind).last_reread = Some(step_now);
                                }
                                return;
                            }
                            if transition.opened || transition.updated {
                                broadcast_incident(state, &transition.incident, "open");
                                let news = self.detector_news(detector_evidence.as_ref());
                                self.alert(
                                    state,
                                    &transition.incident,
                                    &news,
                                    &RouterSessionNews::default(),
                                );
                            }
                            self.slot_mut(kind).note_upsert(transition, causes);
                        })
                }
                IncidentAction::Resolve(incident_id) => {
                    let recorded = self.slot(kind).recorded_causes.clone();
                    state
                        .repo
                        .resolve_operations_incident(
                            pop,
                            kind,
                            incident_id,
                            &recorded,
                            Some(turn.held()),
                            Some(stop),
                        )
                        .await
                        .map(|resolved| match resolved {
                            Some(incident) => {
                                broadcast_incident(state, &incident, "resolved");
                                let news = self.detector_news(detector_evidence.as_ref());
                                self.alert(state, &incident, &news, &RouterSessionNews::default());
                                self.slot_mut(kind).note_resolved();
                            }
                            // The row is gone or changed: read it again before acting.
                            None => self.slot_mut(kind).note_unconfirmed(),
                        })
                }
            };
            if let Err(error) = written {
                let slot = self.slot_mut(kind);
                slot.note_unconfirmed();
                if matches!(
                    error,
                    PrefixdError::Standby | PrefixdError::FenceLost | PrefixdError::ShuttingDown
                ) {
                    self.write_error_logged = false;
                    return Err(error);
                }
                if should_warn(&error, &mut slot.last_busy_warning) {
                    tracing::warn!(%error, kind = %kind, "operations incident write failed");
                }
                self.write_error_logged = true;
                write_error.get_or_insert(error);
            }
        }
        if let Some(error) = write_error {
            return Err(error);
        }
        let now = Instant::now();
        if self
            .last_cleanup
            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(3600))
        {
            self.last_cleanup = Some(now);
            let cutoff = state.clock.now() - jiff::SignedDuration::from_hours(24 * 30);
            if let Err(error) = state
                .repo
                .delete_resolved_operations_incidents(
                    pop,
                    cutoff,
                    100,
                    Some(turn.held()),
                    Some(stop),
                )
                .await
            {
                tracing::warn!(%error, "operations incident retention cleanup failed");
            }
        }
        self.is_only_waiting = signals.is_quiet() && signals.detector_waiting;
        Ok(signals.is_quiet() && !signals.detector_waiting)
    }

    /// An evaluator for one fence tenure that queues its alerts on `alerts`,
    /// the runner's queue, so alerts stay in commit order across tenures.
    pub(crate) fn new(alerts: AlertQueue) -> Self {
        Self {
            alerts: Some(alerts),
            ..Self::default()
        }
    }

    /// The overdue sources of the step that made a transition, never a later
    /// read of the watches.
    fn detector_news(&self, evidence: Option<&Evidence>) -> DetectorNews {
        let overdue = |cause| {
            evidence
                .into_iter()
                .flat_map(|evidence| &evidence.watches)
                .filter(|watch| {
                    watch_signal(watch, cause)
                        .is_some_and(|(signal, _)| signal == ConditionSignal::Degraded)
                })
                .map(|watch| (watch.detail.source.clone(), watch.detail.interval_seconds))
                .collect()
        };
        DetectorNews {
            silent: overdue(CAUSE_DETECTOR_SILENT),
            stale: overdue(CAUSE_DETECTOR_TRAFFIC_STALE),
            is_check_removed: !self.retired.is_empty(),
            is_source_unknown: self.is_source_unknown,
        }
    }

    /// Queue a committed transition for the alert destinations that opted in.
    /// The step never waits: the send does not block. An evaluator built
    /// without a queue starts its own on first use.
    fn alert(
        &mut self,
        state: &AppState,
        incident: &OperationsIncident,
        news: &DetectorNews,
        router_sessions: &RouterSessionNews,
    ) {
        let sender = self.alerts.get_or_insert_with(|| alert_queue(state));
        let _ = sender.send(crate::alerting::Alert::operations_incident(
            incident,
            news,
            router_sessions,
        ));
        #[cfg(test)]
        {
            self.queued += 1;
        }
    }

    /// Publish a step's outcome for health. Health may say `ok` only after a
    /// clean step with no degradation inside its confirmation hold.
    fn publish_step(&self, state: &AppState, turn: &Turn, result: &crate::error::Result<bool>) {
        let clean = matches!(result, Ok(true)) && !self.holding();
        let waiting = self.is_only_waiting;
        publish(state, turn, |snapshot, _| {
            snapshot.incidents_evaluated_at = clean.then(Instant::now);
            snapshot.detectors_waiting_at = waiting.then(Instant::now);
        });
    }
}

fn broadcast_incident(state: &AppState, incident: &OperationsIncident, status: &str) {
    let _ = state
        .ws_broadcast
        .send(crate::ws::WsMessage::OperationsIncident {
            incident: crate::ws::OperationsIncidentEvent {
                incident_id: incident.incident_id,
                pop: incident.pop.clone(),
                kind: incident.kind,
                status: status.into(),
                causes: incident.causes.clone(),
                detail: incident.detail.clone(),
                opened_at: incident.opened_at,
                updated_at: incident.updated_at,
                resolved_at: incident.resolved_at,
            },
        });
}

/// Pair `snapshot.speaker` with `snapshot.peer_sessions` so a synthetic
/// snapshot that marks `speaker` failed or unsupported never presents a stale
/// peer inventory as observed.
fn effective_peer_sample(snapshot: &Snapshot) -> Option<PeerSessionsSample> {
    match snapshot.speaker {
        None => None,
        Some(SpeakerSample::Unsupported(_)) => Some(match &snapshot.peer_sessions {
            Some(PeerSessionsSample::Unsupported { sequence }) => PeerSessionsSample::Unsupported {
                sequence: *sequence,
            },
            _ => PeerSessionsSample::Unsupported {
                sequence: snapshot.peer_sessions_sequence,
            },
        }),
        Some(SpeakerSample::Observed(stream)) if stream.failures > 0 => {
            Some(match &snapshot.peer_sessions {
                Some(PeerSessionsSample::Failed { sequence }) => PeerSessionsSample::Failed {
                    sequence: *sequence,
                },
                _ => PeerSessionsSample::Failed {
                    sequence: snapshot.peer_sessions_sequence,
                },
            })
        }
        Some(SpeakerSample::Observed(_)) => snapshot.peer_sessions.clone(),
    }
}

fn signals_for(state: &AppState, snapshot: &Snapshot) -> IncidentSignals {
    let first_pass = snapshot.reconciliation.is_some();
    let freshness = freshness(state);
    let now_unix = state.clock.now().as_second();
    let withdrawal_read = snapshot.sample_success == Some(true)
        && snapshot.backlog.is_some_and(|backlog| {
            now_unix.saturating_sub(backlog.timestamp) <= 60 && backlog.oldest_seconds.is_some()
        });
    let withdrawal = if snapshot.sample_success == Some(true) {
        match snapshot.backlog {
            Some(backlog) if now_unix.saturating_sub(backlog.timestamp) <= 60 => {
                match backlog.oldest_seconds {
                    // The dashboard banner names the backlog age at this
                    // same threshold (controller-health-banner.tsx).
                    Some(age) if age >= 120.0 => ConditionSignal::Degraded,
                    Some(age) if age < 60.0 => ConditionSignal::Healthy,
                    _ => ConditionSignal::Unknown,
                }
            }
            _ => ConditionSignal::Unknown,
        }
    } else {
        ConditionSignal::Unknown
    };
    let speaker = match snapshot.speaker {
        Some(SpeakerSample::Observed(stream)) => {
            let stalled = stream.observed.elapsed() > freshness;
            let failing = stream.failures >= 2 && stream.failure_span() >= 60.0;
            if failing || stalled {
                ConditionSignal::Degraded
            } else if stream.failures == 0 {
                ConditionSignal::Healthy
            } else {
                ConditionSignal::Unknown
            }
        }
        Some(SpeakerSample::Unsupported(_)) => ConditionSignal::Unknown,
        None if state.fence.active_duration() >= freshness => ConditionSignal::Degraded,
        None => ConditionSignal::Unknown,
    };
    let reconciliation = match snapshot.reconciliation {
        Some(stream) if stream.failures >= 3 && stream.failure_span() >= 60.0 => {
            ConditionSignal::Degraded
        }
        Some(stream) if stream.failures == 0 && stream.observed.elapsed() <= freshness => {
            ConditionSignal::Healthy
        }
        _ => ConditionSignal::Unknown,
    };
    // A confirmed degradation is read evidence too; it opens an incident.
    let speaker_read = speaker != ConditionSignal::Unknown
        || matches!(snapshot.speaker, Some(SpeakerSample::Unsupported(_)));
    IncidentSignals {
        first_pass,
        complete: withdrawal_read && speaker_read && reconciliation != ConditionSignal::Unknown,
        detector_waiting: false,
        withdrawal,
        speaker,
        reconciliation,
        router_session: ConditionSignal::Unknown,
        router_session_hold_satisfied: false,
        // `judge_detectors` fills these in from the watches.
        detector_silent: DetectorSignal::UNKNOWN,
        detector_traffic: DetectorSignal::UNKNOWN,
    }
}

/// A cause this version does not know never reads healthy.
fn signal_for(signals: &IncidentSignals, cause: &str) -> ConditionSignal {
    match cause {
        CAUSE_WITHDRAWAL_PENDING => signals.withdrawal,
        CAUSE_SPEAKER_OBSERVATION => signals.speaker,
        CAUSE_RECONCILIATION_FAILING => signals.reconciliation,
        CAUSE_ROUTER_SESSION_DOWN => signals.router_session,
        CAUSE_DETECTOR_SILENT => signals.detector_silent.signal,
        CAUSE_DETECTOR_TRAFFIC_STALE => signals.detector_traffic.signal,
        _ => ConditionSignal::Unknown,
    }
}

fn broken_at(signals: &IncidentSignals, cause: &str) -> Option<Instant> {
    match cause {
        CAUSE_DETECTOR_SILENT => signals.detector_silent.broken_at,
        CAUSE_DETECTOR_TRAFFIC_STALE => signals.detector_traffic.broken_at,
        _ => None,
    }
}

/// The active controller evaluates incidents every 5 seconds from the same
/// observation snapshot; the interval only bounds detection latency and takes
/// no lifecycle lock or database queue slot.
/// The queue operational alerts wait in for the alerting lock.
pub(crate) type AlertQueue = mpsc::UnboundedSender<crate::alerting::Alert>;

/// Start the one worker that calls `notify` in queue order, so a stale
/// degraded alert never reaches a provider after its recovery. Only the worker
/// waits for the alerting lock a configuration reload can hold. Delivery is at
/// most once; nothing replays an alert lost to a crash or a failed delivery.
/// The worker drains the queue and exits once every sender is dropped.
// ponytail: unbounded, but the evaluator queues at most two transitions every 5 s.
fn alert_queue(state: &AppState) -> AlertQueue {
    let (sender, mut queue) = mpsc::unbounded_channel();
    let alerting = Arc::clone(&state.alerting);
    tokio::spawn(async move {
        while let Some(alert) = queue.recv().await {
            alerting.read().await.notify(alert);
        }
    });
    sender
}

fn should_warn(error: &PrefixdError, last_busy_warning: &mut Option<Instant>) -> bool {
    // Either the pool timer or the bounded-read deadline can win checkout.
    if !matches!(
        error,
        PrefixdError::Database(sqlx::Error::PoolTimedOut) | PrefixdError::DatabaseBudgetExceeded
    ) {
        return true;
    }
    if last_busy_warning.is_some_and(|last| last.elapsed() < Duration::from_secs(60)) {
        return false;
    }
    *last_busy_warning = Some(Instant::now());
    true
}

pub async fn run_incident_evaluator(state: Arc<AppState>) {
    // One queue for the life of the runner: an old tenure's alerts still
    // waiting for the alerting lock reach it before the next tenure's.
    let alerts = alert_queue(&state);
    let mut shutdown = state.subscribe_shutdown();
    let mut fence = state.fence.subscribe();
    let mut last_busy_warning: Option<Instant> = None;
    while !state.is_shutting_down() {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            ready = fence.wait_for(|active| *active) => if ready.is_err() { return; },
        }
        let Ok(turn) = state.fence.begin_turn() else {
            continue;
        };
        let mut evaluator = IncidentEvaluator::new(alerts.clone());
        let mut ticks = tokio::time::interval(Duration::from_secs(5));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let lost = turn.lost();
        tokio::pin!(lost);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.recv() => return,
                _ = &mut lost => break,
                _ = ticks.tick() => {}
            }
            let (stop_tx, stop) = watch::channel(false);
            let (result, stopped) = {
                let work = async {
                    state.detector_watches.probe(&state, &turn).await;
                    evaluator.step(&state, &turn, &stop).await
                };
                tokio::pin!(work);
                // Shutdown or fence loss abandons preparation. A COMMIT already
                // sent still finishes; the repository refuses to send one after
                // `stop`. Check both flags on every wake, before polling the work.
                let mut stopped = false;
                let result = loop {
                    tokio::select! {
                        biased;
                        _ = std::future::poll_fn(|_| {
                            if !stopped && (state.is_shutting_down() || turn.ensure().is_err()) {
                                std::task::Poll::Ready(())
                            } else {
                                std::task::Poll::Pending
                            }
                        }) => { stopped = true; stop_tx.send_replace(true); }
                        _ = shutdown.recv(), if !stopped => { stopped = true; stop_tx.send_replace(true); }
                        _ = &mut lost, if !stopped => { stopped = true; stop_tx.send_replace(true); }
                        result = &mut work => break result,
                    }
                };
                (result, stopped)
            };
            if stopped {
                if state.is_shutting_down() {
                    return;
                }
                break;
            }
            evaluator.publish_step(&state, &turn, &result);
            if let Err(error) = result {
                if !evaluator.write_error_logged && should_warn(&error, &mut last_busy_warning) {
                    tracing::warn!(%error, "operations incident evaluation failed");
                }
                if matches!(error, PrefixdError::Standby | PrefixdError::FenceLost) {
                    break;
                }
            }
        }
    }
}

async fn observe_token_expiry(state: &AppState, turn: &Turn) {
    let mut ticks = tokio::time::interval(Duration::from_secs(60));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let now = state.clock.now();
        let deadline = Instant::now() + Duration::from_secs(3);
        let read = async {
            let repo = state.repo.clone().for_bounded_reads(deadline)?;
            repo.api_token_expiry_counts(&state.settings.pop, now).await
        };
        let counts = match tokio::time::timeout_at(deadline, read).await {
            Ok(Ok(counts)) => Some(crate::observability::metrics::token_expiry_metrics(counts)),
            Ok(Err(_)) | Err(_) => {
                tracing::warn!("API token expiry sample failed or timed out");
                None
            }
        };
        publish(state, turn, |snapshot, _| {
            snapshot.token_expiry_ok = Some(counts.is_some());
            if let Some(counts) = counts {
                snapshot.token_expiry = Some(TokenExpirySample {
                    timestamp: now.as_second(),
                    counts,
                });
            }
        });
    }
}

/// Start both observation intervals immediately on acquisition, without overlap
/// between successive reads of the same kind.
/// Fence changes cancel in-flight work, including a coalesced loss and regain.
pub async fn run_withdrawal_observer(state: Arc<AppState>) {
    let mut shutdown = state.subscribe_shutdown();
    let mut fence = state.fence.subscribe();
    while !state.is_shutting_down() {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            ready = fence.wait_for(|active| *active) => if ready.is_err() { return; },
        }
        let Ok(turn) = state.fence.begin_turn() else {
            continue;
        };
        let mut ticks = tokio::time::interval(Duration::from_secs(15));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_warning = None;
        // Keep the minute timer independent of the 15-second reads. Neither
        // stream can delay the other, and both are dropped on tenure loss.
        let credentials = state.settings.http.auth.mode == crate::config::AuthMode::Credentials;
        let expiry = observe_token_expiry(&state, &turn);
        let lost = turn.lost();
        tokio::pin!(lost, expiry);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.recv() => return,
                _ = &mut lost => break,
                _ = &mut expiry, if credentials => break,
                _ = async {
                    ticks.tick().await;
                    tokio::join!(
                        sample(&state, &turn, &mut last_warning),
                        sample_automation(&state, &turn),
                        sample_quota(&state, &turn),
                    );
                } => {}
            }
        }
    }
}

#[cfg(test)]
mod detector_incident_tests;
#[cfg(test)]
mod router_session_tests;

#[cfg(test)]
pub(super) mod incident_evaluator_tests {
    use super::*;
    use crate::db::RepositoryTrait;
    use crate::db::postgres_server::EVENT_WAIT;
    use crate::domain::OperationsIncident;
    use jiff::Timestamp;

    #[tokio::test(start_paused = true)]
    async fn deadline_cause_incident_reread() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        repo.stall_operations_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (_sender, stop) = watch::channel(false);
        assert!(matches!(
            IncidentEvaluator::read_state(&state, None, &stop).await,
            Err(PrefixdError::DatabaseBudgetExceeded)
        ));
    }

    #[cfg(feature = "test-utils")]
    #[tokio::test]
    async fn incident_reread_preserves_an_earlier_pool_timeout() {
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(1))
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap();
        let _held = pool.acquire().await.unwrap();
        let (mut state, _) = incident_state(crate::config::OperationMode::Enforced);
        Arc::get_mut(&mut state).unwrap().repo = Arc::new(crate::db::Repository::new(pool));
        let (_sender, stop) = watch::channel(false);
        tokio::time::pause();
        assert!(matches!(
            IncidentEvaluator::read_state(&state, None, &stop).await,
            Err(PrefixdError::Database(sqlx::Error::PoolTimedOut))
        ));
        tokio::time::resume();
    }

    #[tokio::test(start_paused = true)]
    async fn busy_warnings_share_one_window_across_checkout_timers() {
        let pool = PrefixdError::Database(sqlx::Error::PoolTimedOut);
        let client = PrefixdError::DatabaseBudgetExceeded;
        let mut last = None;
        assert!(should_warn(&pool, &mut last));
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(!should_warn(&client, &mut last));
        assert!(should_warn(
            &PrefixdError::Database(sqlx::Error::PoolClosed),
            &mut last
        ));
        tokio::time::advance(Duration::from_secs(55)).await;
        assert!(should_warn(&client, &mut last));
        assert!(!should_warn(&pool, &mut last));
    }

    /// No detector is watched.
    const NO_WATCH: DetectorSignal = DetectorSignal {
        signal: ConditionSignal::Healthy,
        broken_at: None,
    };

    fn signals(
        withdrawal: ConditionSignal,
        speaker: ConditionSignal,
        reconciliation: ConditionSignal,
    ) -> IncidentSignals {
        IncidentSignals {
            first_pass: true,
            complete: true,
            detector_waiting: false,
            withdrawal,
            speaker,
            reconciliation,
            router_session: ConditionSignal::Healthy,
            router_session_hold_satisfied: false,
            detector_silent: NO_WATCH,
            detector_traffic: NO_WATCH,
        }
    }

    fn transition(id: Uuid, causes: Vec<String>) -> OperationsIncidentTransition {
        OperationsIncidentTransition {
            incident: OperationsIncident {
                incident_id: id,
                pop: "pop-a".into(),
                kind: OperationsIncidentKind::Controller,
                causes,
                detail: None,
                opened_at: Timestamp::now(),
                updated_at: Timestamp::now(),
                resolved_at: None,
            },
            opened: true,
            updated: false,
            detail_updated: false,
            stale: false,
        }
    }

    async fn open_controller(repo: &dyn RepositoryTrait, pop: &str) -> Option<OperationsIncident> {
        repo.open_operations_incidents(pop)
            .await
            .unwrap()
            .into_iter()
            .find(|row| row.kind == OperationsIncidentKind::Controller)
    }

    #[test]
    fn withdrawal_opens_after_hold_and_recovers_after_hysteresis() {
        let mut evaluator = IncidentEvaluator::default();
        let t0 = Instant::now();
        let hold = Duration::from_secs(60);
        let degraded = signals(
            ConditionSignal::Degraded,
            ConditionSignal::Unknown,
            ConditionSignal::Unknown,
        );
        assert_eq!(
            evaluator.decide_kind(OperationsIncidentKind::Controller, &degraded, t0, hold),
            IncidentAction::None
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &degraded,
                t0 + Duration::from_secs(29),
                hold,
            ),
            IncidentAction::None
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &degraded,
                t0 + Duration::from_secs(30),
                hold,
            ),
            IncidentAction::Upsert(vec![CAUSE_WITHDRAWAL_PENDING.into()])
        );
        let id = Uuid::new_v4();
        evaluator.controller.note_upsert(
            transition(id, vec![CAUSE_WITHDRAWAL_PENDING.into()]),
            vec![CAUSE_WITHDRAWAL_PENDING.into()],
        );
        let healthy = signals(
            ConditionSignal::Healthy,
            ConditionSignal::Unknown,
            ConditionSignal::Unknown,
        );
        let t1 = t0 + Duration::from_secs(31);
        assert_eq!(
            evaluator.decide_kind(OperationsIncidentKind::Controller, &healthy, t1, hold),
            IncidentAction::None
        );
        let unknown = signals(
            ConditionSignal::Unknown,
            ConditionSignal::Unknown,
            ConditionSignal::Unknown,
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &unknown,
                t1 + Duration::from_secs(59),
                hold,
            ),
            IncidentAction::None
        );
        let t2 = t1 + Duration::from_secs(60);
        assert_eq!(
            evaluator.decide_kind(OperationsIncidentKind::Controller, &healthy, t2, hold),
            IncidentAction::None
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &healthy,
                t2 + Duration::from_secs(59),
                hold,
            ),
            IncidentAction::None
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &healthy,
                t2 + Duration::from_secs(60),
                hold,
            ),
            IncidentAction::Resolve(id)
        );
    }

    #[test]
    fn joined_cause_updates_row_and_unknown_never_clears_it() {
        let mut evaluator = IncidentEvaluator::default();
        let t0 = Instant::now();
        let hold = Duration::from_secs(60);
        let speaker = signals(
            ConditionSignal::Unknown,
            ConditionSignal::Degraded,
            ConditionSignal::Unknown,
        );
        assert_eq!(
            evaluator.decide_kind(OperationsIncidentKind::Controller, &speaker, t0, hold),
            IncidentAction::Upsert(vec![CAUSE_SPEAKER_OBSERVATION.into()])
        );
        let id = Uuid::new_v4();
        evaluator.controller.note_upsert(
            transition(id, vec![CAUSE_SPEAKER_OBSERVATION.into()]),
            vec![CAUSE_SPEAKER_OBSERVATION.into()],
        );
        let both = signals(
            ConditionSignal::Degraded,
            ConditionSignal::Unknown,
            ConditionSignal::Unknown,
        );
        assert_eq!(
            evaluator.decide_kind(OperationsIncidentKind::Controller, &both, t0, hold),
            IncidentAction::None
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &both,
                t0 + Duration::from_secs(30),
                hold,
            ),
            IncidentAction::Upsert(vec![
                CAUSE_SPEAKER_OBSERVATION.into(),
                CAUSE_WITHDRAWAL_PENDING.into()
            ])
        );
        evaluator.controller.note_upsert(
            transition(
                id,
                vec![
                    CAUSE_SPEAKER_OBSERVATION.into(),
                    CAUSE_WITHDRAWAL_PENDING.into(),
                ],
            ),
            vec![
                CAUSE_SPEAKER_OBSERVATION.into(),
                CAUSE_WITHDRAWAL_PENDING.into(),
            ],
        );
        let unknown = signals(
            ConditionSignal::Unknown,
            ConditionSignal::Unknown,
            ConditionSignal::Unknown,
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &unknown,
                t0 + Duration::from_secs(200),
                hold,
            ),
            IncidentAction::None
        );
        let speaker_healthy = signals(
            ConditionSignal::Unknown,
            ConditionSignal::Healthy,
            ConditionSignal::Unknown,
        );
        let clean = t0 + Duration::from_secs(300);
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &speaker_healthy,
                clean,
                hold,
            ),
            IncidentAction::None
        );
        let after_hold = clean + Duration::from_secs(60);
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &speaker_healthy,
                after_hold,
                hold,
            ),
            IncidentAction::Upsert(vec![CAUSE_WITHDRAWAL_PENDING.into()])
        );
        evaluator.controller.note_upsert(
            transition(id, vec![CAUSE_WITHDRAWAL_PENDING.into()]),
            vec![CAUSE_WITHDRAWAL_PENDING.into()],
        );
        let all_healthy = signals(
            ConditionSignal::Healthy,
            ConditionSignal::Healthy,
            ConditionSignal::Healthy,
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &all_healthy,
                after_hold,
                hold,
            ),
            IncidentAction::None
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &all_healthy,
                after_hold + Duration::from_secs(60),
                hold,
            ),
            IncidentAction::Resolve(id)
        );
    }

    #[test]
    fn failover_adopts_open_row_and_requires_fresh_timers() {
        let mut evaluator = IncidentEvaluator::default();
        let id = Uuid::new_v4();
        evaluator.adopt(vec![OperationsIncident {
            incident_id: id,
            pop: "pop-a".into(),
            kind: OperationsIncidentKind::Controller,
            causes: vec![CAUSE_RECONCILIATION_FAILING.into()],
            detail: None,
            opened_at: Timestamp::now(),
            updated_at: Timestamp::now(),
            resolved_at: None,
        }]);
        let t0 = Instant::now();
        let hold = Duration::from_secs(60);
        let healthy = signals(
            ConditionSignal::Healthy,
            ConditionSignal::Healthy,
            ConditionSignal::Healthy,
        );
        assert_eq!(
            evaluator.decide_kind(OperationsIncidentKind::Controller, &healthy, t0, hold),
            IncidentAction::None
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &healthy,
                t0 + Duration::from_secs(59),
                hold,
            ),
            IncidentAction::None
        );
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &healthy,
                t0 + Duration::from_secs(60),
                hold,
            ),
            IncidentAction::Resolve(id)
        );
    }

    #[test]
    fn before_first_pass_no_incident_opens() {
        let mut evaluator = IncidentEvaluator::default();
        let mut input = signals(
            ConditionSignal::Degraded,
            ConditionSignal::Degraded,
            ConditionSignal::Degraded,
        );
        input.first_pass = false;
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &input,
                Instant::now(),
                Duration::from_secs(60),
            ),
            IncidentAction::None
        );
    }

    fn incident_state(
        mode: crate::config::OperationMode,
    ) -> (Arc<AppState>, Arc<crate::db::MockRepository>) {
        incident_state_with(mode, Default::default())
    }

    fn incident_state_with(
        mode: crate::config::OperationMode,
        alerting: crate::alerting::AlertingConfig,
    ) -> (Arc<AppState>, Arc<crate::db::MockRepository>) {
        let repo = Arc::new(crate::db::MockRepository::new());
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.alerting = alerting;
        settings.pop = "test".into();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.mode = mode;
        let state = AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            repo.clone(),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        (state, repo)
    }

    fn stream(failures: u64) -> Stream {
        Stream {
            completed: 0,
            failures,
            observed: Instant::now(),
            failure_start: Instant::now(),
        }
    }

    /// Every input fresh and successful: every signal is healthy.
    pub(super) fn healthy_snapshot(state: &AppState) -> Snapshot {
        Snapshot {
            speaker: Some(SpeakerSample::Observed(stream(0))),
            peer_sessions_sequence: 1,
            peer_sessions: Some(PeerSessionsSample::Observed {
                sequence: 1,
                observed: Instant::now(),
                peers: Arc::new(Vec::new()),
            }),
            reconciliation: Some(stream(0)),
            sample_success: Some(true),
            backlog: Some(BacklogSample {
                timestamp: state.clock.now().as_second(),
                pending: 0,
                oldest_seconds: Some(0.0),
            }),
            ..Default::default()
        }
    }

    pub(in crate::scheduler) fn set_snapshot(state: &AppState, turn: &Turn, value: Snapshot) {
        publish(state, turn, |snapshot, _| {
            *snapshot = Snapshot {
                epoch: snapshot.epoch,
                ..value
            };
        });
    }

    #[tokio::test(start_paused = true)]
    async fn signals_for_never_calls_missing_or_stale_evidence_healthy() {
        let (state, _) = incident_state(crate::config::OperationMode::Enforced);
        let baseline = signals_for(&state, &healthy_snapshot(&state));
        assert_eq!(baseline.withdrawal, ConditionSignal::Healthy);
        assert_eq!(baseline.speaker, ConditionSignal::Healthy);
        assert_eq!(baseline.reconciliation, ConditionSignal::Healthy);

        let failed_sample = Snapshot {
            sample_success: Some(false),
            ..healthy_snapshot(&state)
        };
        assert_eq!(
            signals_for(&state, &failed_sample).withdrawal,
            ConditionSignal::Unknown
        );

        let mut stale_backlog = healthy_snapshot(&state);
        stale_backlog.backlog.as_mut().unwrap().timestamp -= 61;
        assert_eq!(
            signals_for(&state, &stale_backlog).withdrawal,
            ConditionSignal::Unknown
        );

        let unsupported = Snapshot {
            speaker: Some(SpeakerSample::Unsupported(0)),
            ..healthy_snapshot(&state)
        };
        assert_eq!(
            signals_for(&state, &unsupported).speaker,
            ConditionSignal::Unknown
        );

        let one_failure = Snapshot {
            speaker: Some(SpeakerSample::Observed(stream(1))),
            ..healthy_snapshot(&state)
        };
        assert_eq!(
            signals_for(&state, &one_failure).speaker,
            ConditionSignal::Unknown
        );

        let stale = healthy_snapshot(&state);
        tokio::time::advance(freshness(&state) + Duration::from_secs(1)).await;
        let stale = Snapshot {
            speaker: None,
            ..stale
        };
        assert_eq!(
            signals_for(&state, &stale).reconciliation,
            ConditionSignal::Unknown
        );
    }

    #[tokio::test]
    async fn step_writes_nothing_in_dry_run_after_fence_loss_or_before_first_pass() {
        let degraded = |state: &AppState| Snapshot {
            speaker: Some(SpeakerSample::Observed(Stream {
                failures: 5,
                failure_start: Instant::now() - Duration::from_secs(120),
                ..stream(5)
            })),
            ..healthy_snapshot(state)
        };

        // Control: the same evidence opens an incident when enforced and active.
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        set_snapshot(&state, &turn, degraded(&state));
        let (_tx, stop) = watch::channel(false);
        assert!(
            !IncidentEvaluator::default()
                .step(&state, &turn, &stop)
                .await
                .unwrap(),
            "a confirmed degradation is never a clean step"
        );
        assert!(open_controller(&*repo, "test").await.is_some());
        // Control: healthy evidence after the first pass is a clean step.
        let (state, _) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        assert!(
            IncidentEvaluator::default()
                .step(&state, &turn, &stop)
                .await
                .unwrap(),
            "an enforced step after the first pass evaluates"
        );

        let (state, repo) = incident_state(crate::config::OperationMode::DryRun);
        let turn = state.fence.begin_turn().unwrap();
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        assert!(
            !IncidentEvaluator::default()
                .step(&state, &turn, &stop)
                .await
                .unwrap(),
            "a dry-run step evaluates nothing, even with healthy evidence"
        );
        set_snapshot(&state, &turn, degraded(&state));
        assert!(
            !IncidentEvaluator::default()
                .step(&state, &turn, &stop)
                .await
                .unwrap(),
            "a dry-run step evaluates nothing"
        );
        assert!(open_controller(&*repo, "test").await.is_none());

        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        set_snapshot(&state, &turn, degraded(&state));
        state.fence.set(false);
        state.fence.set(true);
        let lost = IncidentEvaluator::default()
            .step(&state, &turn, &stop)
            .await;
        assert!(matches!(lost, Err(PrefixdError::FenceLost)), "{lost:?}");
        assert!(open_controller(&*repo, "test").await.is_none());

        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        set_snapshot(
            &state,
            &turn,
            Snapshot {
                reconciliation: None,
                ..degraded(&state)
            },
        );
        assert!(
            !IncidentEvaluator::default()
                .step(&state, &turn, &stop)
                .await
                .unwrap(),
            "a step before the first pass evaluates nothing"
        );
        assert!(open_controller(&*repo, "test").await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_resolve_keeps_the_cause_through_a_later_unknown_sample() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        let open = repo
            .record_operations_degraded(
                "test",
                OperationsIncidentKind::Controller,
                &[CAUSE_SPEAKER_OBSERVATION.into()],
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .incident;
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        tokio::time::advance(Duration::from_secs(60)).await;
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        repo.fail_operations_writes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(evaluator.step(&state, &turn, &stop).await.is_err());
        repo.fail_operations_writes
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // The speaker is now unknown: nothing may clear its cause.
        set_snapshot(
            &state,
            &turn,
            Snapshot {
                speaker: Some(SpeakerSample::Observed(stream(1))),
                ..healthy_snapshot(&state)
            },
        );
        tokio::time::advance(Duration::from_secs(5)).await;
        evaluator.step(&state, &turn, &stop).await.unwrap();
        let still = open_controller(&*repo, "test").await;
        assert_eq!(still.map(|row| row.incident_id), Some(open.incident_id));
    }

    #[tokio::test(start_paused = true)]
    async fn late_previous_owner_row_is_adopted_and_resolved() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        // The previous owner's COMMIT lands after this controller initialized.
        let late = repo
            .record_operations_degraded(
                "test",
                OperationsIncidentKind::Controller,
                &[CAUSE_SPEAKER_OBSERVATION.into()],
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .incident;
        for _ in 0..30 {
            tokio::time::advance(Duration::from_secs(5)).await;
            set_snapshot(&state, &turn, healthy_snapshot(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
        }
        assert!(
            open_controller(&*repo, "test").await.is_none(),
            "incident {} stayed open",
            late.incident_id
        );
    }

    pub(in crate::scheduler) fn speaker_degraded(state: &AppState) -> Snapshot {
        Snapshot {
            speaker: Some(SpeakerSample::Observed(Stream {
                failure_start: Instant::now() - Duration::from_secs(120),
                ..stream(5)
            })),
            ..healthy_snapshot(state)
        }
    }

    /// An ambiguous COMMIT of our own resolve, or a previous owner's late
    /// COMMIT, closes the row while the speaker is still failing.
    #[tokio::test(start_paused = true)]
    async fn row_closed_outside_the_evaluator_reopens_while_the_cause_persists() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        set_snapshot(&state, &turn, speaker_degraded(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        let first = open_controller(&*repo, "test").await.unwrap();
        repo.resolve_operations_incident(
            "test",
            OperationsIncidentKind::Controller,
            first.incident_id,
            &first.causes,
            None,
            None,
        )
        .await
        .unwrap();
        for _ in 0..30 {
            tokio::time::advance(Duration::from_secs(5)).await;
            set_snapshot(&state, &turn, speaker_degraded(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
        }
        let reopened = open_controller(&*repo, "test").await;
        assert!(
            reopened.is_some_and(|row| row.causes == [CAUSE_SPEAKER_OBSERVATION]),
            "the speaker is still failing but no incident is open"
        );
    }

    /// A previous owner's late COMMIT rewrites the causes of the adopted row.
    #[tokio::test(start_paused = true)]
    async fn rewritten_causes_on_the_open_row_are_corrected() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        set_snapshot(&state, &turn, speaker_degraded(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        // The previous owner knew this episode and commits its own causes.
        let ours = open_controller(&*repo, "test").await.unwrap();
        let rewritten = repo
            .record_operations_degraded(
                "test",
                OperationsIncidentKind::Controller,
                &[CAUSE_RECONCILIATION_FAILING.into()],
                Some((ours.incident_id, ours.causes.as_slice())),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(rewritten.updated);
        for _ in 0..30 {
            tokio::time::advance(Duration::from_secs(5)).await;
            set_snapshot(&state, &turn, speaker_degraded(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
        }
        let row = open_controller(&*repo, "test").await.unwrap();
        assert_eq!(row.causes, [CAUSE_SPEAKER_OBSERVATION]);
    }

    /// The evaluator loop publishes through `publish_step`: `ok` waits for
    /// an evaluated, clean step outside the withdrawal confirmation hold.
    #[tokio::test]
    async fn health_ok_waits_for_an_evaluated_step_outside_the_withdrawal_hold() {
        let (state, _) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        let evaluated = || {
            state
                .observations
                .current(Some(turn.epoch()))
                .incidents_evaluated_at
                .is_some()
        };
        let mut evaluator = IncidentEvaluator::default();
        let t0 = Instant::now();
        let hold = Duration::from_secs(60);
        let degraded = signals(
            ConditionSignal::Degraded,
            ConditionSignal::Unknown,
            ConditionSignal::Unknown,
        );
        assert!(!evaluator.holding());
        assert_eq!(
            evaluator.decide_kind(OperationsIncidentKind::Controller, &degraded, t0, hold),
            IncidentAction::None
        );
        assert!(evaluator.holding());
        evaluator.publish_step(&state, &turn, &Ok(true));
        assert!(!evaluated(), "ok during the confirmation hold");
        assert_eq!(
            evaluator.decide_kind(
                OperationsIncidentKind::Controller,
                &degraded,
                t0 + Duration::from_secs(30),
                hold,
            ),
            IncidentAction::Upsert(vec![CAUSE_WITHDRAWAL_PENDING.into()])
        );
        assert!(!evaluator.holding());
        evaluator.publish_step(&state, &turn, &Ok(true));
        assert!(evaluated());
        evaluator.publish_step(&state, &turn, &Ok(false));
        assert!(!evaluated(), "nothing was evaluated");
        evaluator.publish_step(&state, &turn, &Err(PrefixdError::Standby));
        assert!(!evaluated());
    }

    /// A previous owner's late COMMIT adds a cause to our open row. Our next
    /// write must adopt it, not overwrite it with no recovery evidence.
    #[tokio::test(start_paused = true)]
    async fn late_cause_on_our_row_is_adopted_before_any_write() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        set_snapshot(&state, &turn, speaker_degraded(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        let ours = open_controller(&*repo, "test").await.unwrap();
        repo.record_operations_degraded(
            "test",
            OperationsIncidentKind::Controller,
            &[
                CAUSE_SPEAKER_OBSERVATION.into(),
                CAUSE_WITHDRAWAL_PENDING.into(),
            ],
            Some((ours.incident_id, ours.causes.as_slice())),
            None,
            None,
        )
        .await
        .unwrap();
        // Reconciliation now fails too: a new cause to write.
        let both = |state: &AppState| Snapshot {
            reconciliation: Some(Stream {
                failure_start: Instant::now() - Duration::from_secs(120),
                ..stream(3)
            }),
            ..speaker_degraded(state)
        };
        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(5)).await;
            set_snapshot(&state, &turn, both(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
        }
        let row = open_controller(&*repo, "test").await.unwrap();
        assert_eq!(row.incident_id, ours.incident_id);
        assert_eq!(
            row.causes,
            [
                CAUSE_RECONCILIATION_FAILING,
                CAUSE_SPEAKER_OBSERVATION,
                CAUSE_WITHDRAWAL_PENDING
            ]
        );
    }

    /// Evidence the evaluator could not read never lets health say `ok`; a
    /// speaker without peer observation is a known state and does.
    #[tokio::test]
    async fn step_reports_ok_only_when_every_supported_input_was_read() {
        let (state, _) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        let mut step = async |snapshot: Snapshot| {
            set_snapshot(&state, &turn, snapshot);
            evaluator.step(&state, &turn, &stop).await.unwrap()
        };
        assert!(step(healthy_snapshot(&state)).await);
        let unsupported = Snapshot {
            speaker: Some(SpeakerSample::Unsupported(0)),
            ..healthy_snapshot(&state)
        };
        assert!(step(unsupported).await, "an unsupported speaker is known");
        let failed_sample = Snapshot {
            sample_success: Some(false),
            ..healthy_snapshot(&state)
        };
        assert!(
            !step(failed_sample).await,
            "a failed sample is not evidence"
        );
        let one_failure = Snapshot {
            speaker: Some(SpeakerSample::Observed(stream(1))),
            ..healthy_snapshot(&state)
        };
        assert!(!step(one_failure).await, "a speaker read failed");
        let mut stale_backlog = healthy_snapshot(&state);
        stale_backlog.backlog.as_mut().unwrap().timestamp -= 61;
        assert!(!step(stale_backlog).await, "a stale sample is not evidence");
        let reconciliation_failed = Snapshot {
            reconciliation: Some(stream(1)),
            ..healthy_snapshot(&state)
        };
        assert!(!step(reconciliation_failed).await);
    }

    /// Our resolve finds the row already closed while every signal is
    /// healthy. The evaluator must not open a new incident.
    #[tokio::test(start_paused = true)]
    async fn resolve_of_an_already_closed_row_never_reopens_on_healthy_evidence() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        let open = repo
            .record_operations_degraded(
                "test",
                OperationsIncidentKind::Controller,
                &[CAUSE_SPEAKER_OBSERVATION.into()],
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .incident;
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        // Adopt at t0 with the speaker unknown, so the recovery hold ends
        // between re-reads (t0 + 65 s, re-reads at t0 and t0 + 60 s).
        let unknown = |state: &AppState| Snapshot {
            speaker: Some(SpeakerSample::Observed(stream(1))),
            ..healthy_snapshot(state)
        };
        set_snapshot(&state, &turn, unknown(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        for _ in 0..12 {
            tokio::time::advance(Duration::from_secs(5)).await;
            set_snapshot(&state, &turn, healthy_snapshot(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
        }
        // A late COMMIT closes the row before our resolve at t0 + 65 s.
        repo.resolve_operations_incident(
            "test",
            OperationsIncidentKind::Controller,
            open.incident_id,
            &open.causes,
            None,
            None,
        )
        .await
        .unwrap();
        for _ in 0..30 {
            tokio::time::advance(Duration::from_secs(5)).await;
            set_snapshot(&state, &turn, healthy_snapshot(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
        }
        assert_eq!(
            repo.operations_incident_count("test"),
            1,
            "a new incident opened on healthy evidence"
        );
    }

    /// Our resolve COMMIT lands but its acknowledgement is lost.
    #[tokio::test(start_paused = true)]
    async fn ambiguous_resolve_that_landed_never_reopens_on_healthy_evidence() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        repo.record_operations_degraded(
            "test",
            OperationsIncidentKind::Controller,
            &[CAUSE_SPEAKER_OBSERVATION.into()],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        tokio::time::advance(Duration::from_secs(60)).await;
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        repo.lose_operations_resolve_ack
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(evaluator.step(&state, &turn, &stop).await.is_err());
        assert!(open_controller(&*repo, "test").await.is_none());
        for _ in 0..30 {
            tokio::time::advance(Duration::from_secs(5)).await;
            set_snapshot(&state, &turn, healthy_snapshot(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
        }
        assert_eq!(
            repo.operations_incident_count("test"),
            1,
            "a new incident opened on healthy evidence"
        );
    }

    /// A confirmed degradation is never a clean step, even when memory still
    /// matches a row someone else closed.
    #[tokio::test(start_paused = true)]
    async fn confirmed_degradation_is_never_a_clean_step() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        set_snapshot(&state, &turn, speaker_degraded(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        let open = open_controller(&*repo, "test").await.unwrap();
        repo.resolve_operations_incident(
            "test",
            OperationsIncidentKind::Controller,
            open.incident_id,
            &open.causes,
            None,
            None,
        )
        .await
        .unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        set_snapshot(&state, &turn, speaker_degraded(&state));
        let result = evaluator.step(&state, &turn, &stop).await;
        assert!(!matches!(result, Ok(true)), "{result:?}");
    }

    /// A failed re-read still applies the step's signals to the timers: an
    /// unknown sample restarts the recovery hold.
    #[tokio::test(start_paused = true)]
    async fn failed_reread_still_resets_recovery_timers() {
        let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
        let turn = state.fence.begin_turn().unwrap();
        repo.record_operations_degraded(
            "test",
            OperationsIncidentKind::Controller,
            &[CAUSE_SPEAKER_OBSERVATION.into()],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        for _ in 0..11 {
            tokio::time::advance(Duration::from_secs(5)).await;
            set_snapshot(&state, &turn, healthy_snapshot(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
        }
        // t0 + 60 s: the speaker is unknown and the re-read fails.
        tokio::time::advance(Duration::from_secs(5)).await;
        set_snapshot(
            &state,
            &turn,
            Snapshot {
                speaker: Some(SpeakerSample::Observed(stream(1))),
                ..healthy_snapshot(&state)
            },
        );
        repo.fail_operations_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(evaluator.step(&state, &turn, &stop).await.is_err());
        repo.fail_operations_reads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // t0 + 65 s: healthy again. The hold restarts; nothing resolves yet.
        tokio::time::advance(Duration::from_secs(5)).await;
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        evaluator.step(&state, &turn, &stop).await.unwrap();
        assert!(
            open_controller(&*repo, "test").await.is_some(),
            "resolved without a fresh recovery hold"
        );
    }

    /// Staggered recovery: the speaker recovers while reconciliation is still
    /// inside its hold, and the adopted episode closed externally between
    /// re-reads. The partial upsert must not open a new incident unless the
    /// remaining cause reads degraded.
    #[tokio::test(start_paused = true)]
    async fn partial_recovery_after_an_external_close_opens_only_on_degraded_evidence() {
        for degraded in [false, true] {
            let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
            let turn = state.fence.begin_turn().unwrap();
            let open = repo
                .record_operations_degraded(
                    "test",
                    OperationsIncidentKind::Controller,
                    &[
                        CAUSE_RECONCILIATION_FAILING.into(),
                        CAUSE_SPEAKER_OBSERVATION.into(),
                    ],
                    None,
                    None,
                    None,
                )
                .await
                .unwrap()
                .incident;
            let (_tx, stop) = watch::channel(false);
            let mut evaluator = IncidentEvaluator::default();
            let unknown_reconciliation = |state: &AppState, speaker: Stream| Snapshot {
                speaker: Some(SpeakerSample::Observed(speaker)),
                reconciliation: Some(stream(1)),
                ..healthy_snapshot(state)
            };
            // t0: adopt; both causes unknown. The speaker is healthy from t0 + 5 s.
            set_snapshot(&state, &turn, unknown_reconciliation(&state, stream(1)));
            evaluator.step(&state, &turn, &stop).await.unwrap();
            for _ in 0..12 {
                tokio::time::advance(Duration::from_secs(5)).await;
                set_snapshot(&state, &turn, unknown_reconciliation(&state, stream(0)));
                evaluator.step(&state, &turn, &stop).await.unwrap();
            }
            // After the t0 + 60 s re-read, a late COMMIT closes the episode.
            repo.resolve_operations_incident(
                "test",
                OperationsIncidentKind::Controller,
                open.incident_id,
                &open.causes,
                None,
                None,
            )
            .await
            .unwrap();
            for _ in 0..30 {
                tokio::time::advance(Duration::from_secs(5)).await;
                let snapshot = if degraded {
                    Snapshot {
                        reconciliation: Some(Stream {
                            failure_start: Instant::now() - Duration::from_secs(120),
                            ..stream(3)
                        }),
                        ..healthy_snapshot(&state)
                    }
                } else {
                    unknown_reconciliation(&state, stream(0))
                };
                set_snapshot(&state, &turn, snapshot);
                let _ = evaluator.step(&state, &turn, &stop).await;
            }
            let reopened = open_controller(&*repo, "test").await;
            if degraded {
                assert_eq!(
                    reopened.map(|row| row.causes),
                    Some(vec![CAUSE_RECONCILIATION_FAILING.to_string()]),
                    "a degraded cause must reopen"
                );
            } else {
                assert_eq!(
                    repo.operations_incident_count("test"),
                    1,
                    "a new incident opened without degraded evidence"
                );
            }
        }
    }

    type Sink = tokio::sync::mpsc::UnboundedReceiver<(String, serde_json::Value)>;

    /// A webhook receiver that reports each request's path and JSON body
    /// before it answers.
    async fn alert_sink() -> (String, Sink) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri, body: String| {
            let tx = tx.clone();
            async move {
                let body = serde_json::from_str(&body).unwrap_or_default();
                let _ = tx.send((uri.path().to_string(), body));
                axum::http::StatusCode::OK
            }
        });
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{address}"), rx)
    }

    /// A receiver that accepts each connection, reports it and never answers.
    pub(super) async fn held_sink() -> (String, tokio::sync::mpsc::UnboundedReceiver<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                let _ = tx.send(());
                held.push(socket);
            }
        });
        (format!("http://{address}"), rx)
    }

    pub(super) fn webhook(url: String, operations: bool) -> crate::alerting::DestinationConfig {
        serde_json::from_value(serde_json::json!({
            "type": "generic",
            "url": url,
            "operations": operations,
        }))
        .unwrap()
    }

    pub(super) fn alerting(
        destinations: Vec<crate::alerting::DestinationConfig>,
    ) -> crate::alerting::AlertingConfig {
        crate::alerting::AlertingConfig {
            destinations,
            events: vec![],
        }
    }

    /// One step while the alerting lock is held, as a configuration reload
    /// holds it. The step must finish anyway. Returns the alerts the step
    /// queued, in the order `notify` received them after the lock was freed.
    async fn step_counting_handoffs(
        evaluator: &mut IncidentEvaluator,
        state: &AppState,
        turn: &Turn,
        stop: &watch::Receiver<bool>,
    ) -> (crate::error::Result<bool>, Vec<crate::alerting::Alert>) {
        let service = Arc::clone(&*state.alerting.read().await);
        let (notified, queued) = (service.lock_notified().len(), evaluator.queued);
        let reload = state.alerting.write().await;
        let result = tokio::time::timeout(EVENT_WAIT, evaluator.step(state, turn, stop))
            .await
            .expect("the evaluator step waited for alerting");
        drop(reload);
        let handed_off = notified_since(&service, notified, evaluator.queued - queued).await;
        (result, handed_off)
    }

    /// The `count` alerts `notify` received after the first `from`.
    pub(super) async fn notified_since(
        service: &crate::alerting::AlertingService,
        from: usize,
        count: usize,
    ) -> Vec<crate::alerting::Alert> {
        tokio::time::timeout(EVENT_WAIT, async {
            while service.lock_notified().len() < from + count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a queued alert never reached notify");
        service.lock_notified()[from..].to_vec()
    }

    async fn delivered(sink: &mut Sink, limit: Duration) -> (String, serde_json::Value) {
        tokio::time::timeout(limit, sink.recv())
            .await
            .expect("no alert was delivered")
            .expect("alert sink closed")
    }

    /// Wait until no delivery task holds the alerting service, so a missing
    /// delivery is final rather than late.
    async fn deliveries_finished(state: &AppState) {
        let service = Arc::clone(&*state.alerting.read().await);
        tokio::time::timeout(EVENT_WAIT, async {
            while Arc::strong_count(&service) > 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("an alert delivery did not finish");
    }

    async fn pass_recovery_hold() {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::time::resume();
    }

    fn speaker_and_reconciliation_degraded(state: &AppState) -> Snapshot {
        Snapshot {
            reconciliation: Some(Stream {
                failure_start: Instant::now() - Duration::from_secs(120),
                ..stream(5)
            }),
            ..speaker_degraded(state)
        }
    }

    /// Open, a joining cause and resolve each send one alert after commit, to
    /// the opted-in destination only, all with the incident's ID. An
    /// unchanged step sends nothing.
    #[tokio::test]
    async fn committed_transitions_alert_only_opted_in_destinations() {
        let (url, mut sink) = alert_sink().await;
        let (state, repo) = incident_state_with(
            crate::config::OperationMode::Enforced,
            alerting(vec![
                webhook(format!("{url}/wildcard"), false),
                webhook(format!("{url}/opted"), true),
            ]),
        );
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();

        set_snapshot(&state, &turn, speaker_degraded(&state));
        let (result, handed_off) =
            step_counting_handoffs(&mut evaluator, &state, &turn, &stop).await;
        result.unwrap();
        assert_eq!(handed_off.len(), 1, "open");
        let (path, opened) = delivered(&mut sink, EVENT_WAIT).await;
        assert_eq!(path, "/opted");
        assert_eq!(opened["event_type"], "operations.degraded");
        assert_eq!(opened["severity"], "warning");
        assert_eq!(
            opened["causes"],
            serde_json::json!([CAUSE_SPEAKER_OBSERVATION])
        );
        let id = opened["incident_id"].as_str().unwrap().to_string();
        assert_eq!(opened["incident_kind"], "controller");
        let open = open_controller(&*repo, "test").await.unwrap();
        assert_eq!(id, open.incident_id.to_string());

        set_snapshot(&state, &turn, speaker_degraded(&state));
        let (result, handed_off) =
            step_counting_handoffs(&mut evaluator, &state, &turn, &stop).await;
        result.unwrap();
        assert_eq!(handed_off.len(), 0, "unchanged causes");

        set_snapshot(&state, &turn, speaker_and_reconciliation_degraded(&state));
        let (result, handed_off) =
            step_counting_handoffs(&mut evaluator, &state, &turn, &stop).await;
        result.unwrap();
        assert_eq!(handed_off.len(), 1, "joining cause");
        let (path, changed) = delivered(&mut sink, EVENT_WAIT).await;
        assert_eq!(path, "/opted");
        assert_eq!(changed["event_type"], "operations.degraded");
        assert_eq!(changed["incident_id"], id.as_str());
        assert_eq!(
            changed["causes"],
            serde_json::json!([CAUSE_RECONCILIATION_FAILING, CAUSE_SPEAKER_OBSERVATION])
        );

        set_snapshot(&state, &turn, healthy_snapshot(&state));
        let (result, handed_off) =
            step_counting_handoffs(&mut evaluator, &state, &turn, &stop).await;
        result.unwrap();
        assert_eq!(handed_off.len(), 0, "recovery hold started");
        pass_recovery_hold().await;
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        let (result, handed_off) =
            step_counting_handoffs(&mut evaluator, &state, &turn, &stop).await;
        result.unwrap();
        assert_eq!(handed_off.len(), 1, "resolve");
        let (path, recovered) = delivered(&mut sink, EVENT_WAIT).await;
        assert_eq!(path, "/opted");
        assert_eq!(recovered["event_type"], "operations.recovered");
        assert_eq!(recovered["severity"], "info");
        assert_eq!(recovered["incident_id"], id.as_str());
        assert!(recovered["resolved_at"].is_string());
        assert!(open_controller(&*repo, "test").await.is_none());

        deliveries_finished(&state).await;
        assert!(
            sink.try_recv().is_err(),
            "an unexpected alert was delivered"
        );
    }

    /// After failover the new controller adopts the open row: it sends no
    /// degraded alert for it, then one recovered alert with its ID.
    #[tokio::test]
    async fn adopted_incident_sends_no_degraded_and_one_recovered() {
        let (url, mut sink) = alert_sink().await;
        let (state, repo) = incident_state_with(
            crate::config::OperationMode::Enforced,
            alerting(vec![webhook(url, true)]),
        );
        let previous = repo
            .record_operations_degraded(
                "test",
                OperationsIncidentKind::Controller,
                &[CAUSE_SPEAKER_OBSERVATION.into()],
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .incident;
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        set_snapshot(&state, &turn, speaker_degraded(&state));
        let (result, handed_off) =
            step_counting_handoffs(&mut evaluator, &state, &turn, &stop).await;
        result.unwrap();
        assert_eq!(handed_off.len(), 0, "an adopted incident was alerted again");

        set_snapshot(&state, &turn, healthy_snapshot(&state));
        let (result, handed_off) =
            step_counting_handoffs(&mut evaluator, &state, &turn, &stop).await;
        result.unwrap();
        assert_eq!(handed_off.len(), 0);
        pass_recovery_hold().await;
        set_snapshot(&state, &turn, healthy_snapshot(&state));
        let (result, handed_off) =
            step_counting_handoffs(&mut evaluator, &state, &turn, &stop).await;
        result.unwrap();
        assert_eq!(handed_off.len(), 1);
        let (_, recovered) = delivered(&mut sink, EVENT_WAIT).await;
        assert_eq!(recovered["event_type"], "operations.recovered");
        assert_eq!(recovered["incident_id"], previous.incident_id.to_string());
        deliveries_finished(&state).await;
        assert!(
            sink.try_recv().is_err(),
            "an unexpected alert was delivered"
        );
    }

    /// Dry run and a controller that lost its fence commit nothing, so they
    /// alert nothing.
    #[tokio::test]
    async fn dry_run_and_standby_send_no_operations_alert() {
        let (url, _sink) = alert_sink().await;
        let (state, repo) = incident_state_with(
            crate::config::OperationMode::DryRun,
            alerting(vec![webhook(url.clone(), true)]),
        );
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        set_snapshot(&state, &turn, speaker_degraded(&state));
        let (result, handed_off) =
            step_counting_handoffs(&mut IncidentEvaluator::default(), &state, &turn, &stop).await;
        result.unwrap();
        assert_eq!(handed_off.len(), 0, "dry run");
        assert!(open_controller(&*repo, "test").await.is_none());

        let (state, repo) = incident_state_with(
            crate::config::OperationMode::Enforced,
            alerting(vec![webhook(url, true)]),
        );
        let turn = state.fence.begin_turn().unwrap();
        set_snapshot(&state, &turn, speaker_degraded(&state));
        state.fence.set(false);
        let (result, handed_off) =
            step_counting_handoffs(&mut IncidentEvaluator::default(), &state, &turn, &stop).await;
        assert!(matches!(result, Err(PrefixdError::FenceLost)), "{result:?}");
        assert_eq!(handed_off.len(), 0, "standby");
        assert!(open_controller(&*repo, "test").await.is_none());
    }

    /// A destination that holds its connection does not delay the step, a
    /// later step, or another destination's delivery.
    #[tokio::test]
    async fn held_destination_never_delays_the_evaluator_or_another_destination() {
        let (held_url, mut accepted) = held_sink().await;
        let (url, mut sink) = alert_sink().await;
        let (state, _repo) = incident_state_with(
            crate::config::OperationMode::Enforced,
            alerting(vec![webhook(held_url, true), webhook(url, true)]),
        );
        let turn = state.fence.begin_turn().unwrap();
        let (_tx, stop) = watch::channel(false);
        let mut evaluator = IncidentEvaluator::default();
        for snapshot in [
            speaker_degraded(&state),
            speaker_and_reconciliation_degraded(&state),
        ] {
            set_snapshot(&state, &turn, snapshot);
            tokio::time::timeout(Duration::from_secs(5), evaluator.step(&state, &turn, &stop))
                .await
                .expect("the step waited for a held destination")
                .unwrap();
            tokio::time::timeout(EVENT_WAIT, accepted.recv())
                .await
                .expect("the held destination was not attempted")
                .unwrap();
            // Delivery must beat the held destination's ten-second HTTP timeout.
            let (_, body) = delivered(&mut sink, Duration::from_secs(5)).await;
            assert_eq!(body["event_type"], "operations.degraded");
        }
    }

    /// Transitions queued behind a held reload lock reach `notify` in commit
    /// order once it is released. The steps run on a worker thread, where
    /// a task spawned per transition would be polled newest first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn queued_transitions_reach_alerting_in_commit_order() {
        tokio::spawn(async {
            let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
            let service = Arc::clone(&*state.alerting.read().await);
            let turn = state.fence.begin_turn().unwrap();
            let (_tx, stop) = watch::channel(false);
            let mut evaluator = IncidentEvaluator::default();
            let reload = state.alerting.write().await;

            set_snapshot(&state, &turn, speaker_degraded(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
            set_snapshot(&state, &turn, speaker_and_reconciliation_degraded(&state));
            evaluator.step(&state, &turn, &stop).await.unwrap();
            // Both causes have been healthy for longer than the recovery hold.
            set_snapshot(&state, &turn, healthy_snapshot(&state));
            for healthy_since in evaluator.controller.active.values_mut() {
                *healthy_since = Some(Instant::now() - Duration::from_secs(61));
            }
            evaluator.step(&state, &turn, &stop).await.unwrap();
            assert!(open_controller(&*repo, "test").await.is_none());
            assert_eq!(evaluator.queued, 3);
            assert!(
                service.lock_notified().is_empty(),
                "notify ran under the reload lock"
            );
            drop(reload);

            let notified = notified_since(&service, 0, 3).await;
            let shape: Vec<_> = notified
                .iter()
                .map(|alert| (alert.event_type, alert.causes.clone()))
                .collect();
            assert_eq!(
                shape,
                vec![
                    (
                        crate::alerting::AlertEventType::OperationsDegraded,
                        vec![CAUSE_SPEAKER_OBSERVATION.to_string()],
                    ),
                    (
                        crate::alerting::AlertEventType::OperationsDegraded,
                        vec![
                            CAUSE_RECONCILIATION_FAILING.to_string(),
                            CAUSE_SPEAKER_OBSERVATION.to_string(),
                        ],
                    ),
                    (
                        crate::alerting::AlertEventType::OperationsRecovered,
                        vec![
                            CAUSE_RECONCILIATION_FAILING.to_string(),
                            CAUSE_SPEAKER_OBSERVATION.to_string(),
                        ],
                    ),
                ]
            );
            assert!(
                notified
                    .iter()
                    .all(|alert| alert.incident_id == notified[0].incident_id)
            );
        })
        .await
        .unwrap();
    }

    /// A fence loss replaces the evaluator while a reload holds the alerting
    /// lock. The old tenure's degraded alert still reaches alerting before
    /// the new tenure's recovery, because both tenures share one queue.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn alerts_stay_in_order_across_fence_tenures() {
        tokio::spawn(async {
            let (state, repo) = incident_state(crate::config::OperationMode::Enforced);
            let service = Arc::clone(&*state.alerting.read().await);
            let alerts = alert_queue(&state);
            let (_tx, stop) = watch::channel(false);
            let reload = state.alerting.write().await;

            let turn = state.fence.begin_turn().unwrap();
            let mut old = IncidentEvaluator::new(alerts.clone());
            set_snapshot(&state, &turn, speaker_degraded(&state));
            old.step(&state, &turn, &stop).await.unwrap();
            drop(old);
            drop(turn);
            state.fence.set(false);
            state.fence.set(true);

            let turn = state.fence.begin_turn().unwrap();
            let mut new = IncidentEvaluator::new(alerts.clone());
            set_snapshot(&state, &turn, healthy_snapshot(&state));
            new.step(&state, &turn, &stop).await.unwrap();
            for healthy_since in new.controller.active.values_mut() {
                *healthy_since = Some(Instant::now() - Duration::from_secs(61));
            }
            set_snapshot(&state, &turn, healthy_snapshot(&state));
            new.step(&state, &turn, &stop).await.unwrap();
            assert!(open_controller(&*repo, "test").await.is_none());
            assert_eq!(new.queued, 1);
            assert!(
                service.lock_notified().is_empty(),
                "notify ran under the reload lock"
            );
            drop(reload);

            let notified = notified_since(&service, 0, 2).await;
            let events: Vec<_> = notified.iter().map(|alert| alert.event_type).collect();
            assert_eq!(
                events,
                vec![
                    crate::alerting::AlertEventType::OperationsDegraded,
                    crate::alerting::AlertEventType::OperationsRecovered,
                ]
            );
            assert_eq!(notified[0].incident_id, notified[1].incident_id);
        })
        .await
        .unwrap();
    }
}
