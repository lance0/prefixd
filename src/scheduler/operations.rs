//! Observation only. Neither reconciliation nor a scrape waits for the backlog read.
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::{Instant, MissedTickBehavior};

use crate::{bgp::PeerStatus, fence::Turn, state::AppState};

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
    pub peers: Option<prometheus::GaugeVec>,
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

pub(crate) fn freshness(state: &AppState) -> Duration {
    Duration::from_secs(
        (3 * u64::from(state.settings.timers.reconciliation_interval_seconds)).max(120),
    )
}

fn publish(state: &AppState, turn: &Turn, update: impl FnOnce(&mut Snapshot, i64)) {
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
            update(&mut snapshot, state.clock.now().timestamp());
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
    publish(state, turn, |snapshot, now| {
        let last = match snapshot.speaker {
            Some(SpeakerSample::Observed(last)) => Some(last),
            _ => None,
        };
        snapshot.speaker = Some(match result {
            None => SpeakerSample::Unsupported(now),
            Some(read) => SpeakerSample::Observed(Stream::next(last, read.is_ok(), now)),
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

/// One non-overlapping read every 15 seconds, including immediately on acquisition.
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
        let lost = turn.lost();
        tokio::pin!(lost);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.recv() => return,
                _ = &mut lost => break,
                _ = async {
                    ticks.tick().await;
                    tokio::join!(
                        sample(&state, &turn, &mut last_warning),
                        sample_automation(&state, &turn),
                    );
                } => {}
            }
        }
    }
}
