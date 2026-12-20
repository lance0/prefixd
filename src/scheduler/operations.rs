//! Observation only. Neither reconciliation nor a scrape waits for the backlog read.
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::{Instant, MissedTickBehavior};

use crate::{db::WithdrawalBacklog, fence::Turn, state::AppState};

#[derive(Clone, Copy)]
pub(crate) struct Stream {
    pub completed: i64,
    pub last_success: Option<i64>,
    pub failures: u64,
    observed: Instant,
    failure_start: Instant,
}

impl Stream {
    fn next(previous: Option<Self>, success: bool, timestamp: i64, freshness: Duration) -> Self {
        let observed = Instant::now();
        let continuing = previous.filter(|last| {
            !success && last.failures > 0 && observed.duration_since(last.observed) <= freshness
        });
        Self {
            completed: timestamp,
            last_success: if success {
                Some(timestamp)
            } else {
                previous.and_then(|last| last.last_success)
            },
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

#[derive(Default, Clone, Copy)]
pub(crate) struct Snapshot {
    epoch: u64,
    pub speaker: Option<SpeakerSample>,
    pub reconciliation: Option<Stream>,
    pub sample_success: Option<bool>,
    pub backlog: Option<(i64, WithdrawalBacklog)>,
}

#[derive(Default)]
pub(crate) struct Observations(Mutex<Snapshot>);

impl Observations {
    // The caller holds the fence read lock through the scrape. Never expose a
    // previous owner's samples, even before the first tick after a takeover.
    pub fn current(&self, epoch: Option<u64>) -> Snapshot {
        let snapshot = self.0.lock().unwrap();
        if Some(snapshot.epoch) == epoch {
            *snapshot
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

pub(super) fn speaker(state: &AppState, turn: &Turn, result: Option<bool>) {
    publish(state, turn, |snapshot, now| {
        let last = match snapshot.speaker {
            Some(SpeakerSample::Observed(last)) => Some(last),
            _ => None,
        };
        snapshot.speaker = Some(match result {
            None => SpeakerSample::Unsupported(now),
            Some(ok) => SpeakerSample::Observed(Stream::next(last, ok, now, freshness(state))),
        });
    });
}

pub(super) fn reconciliation(state: &AppState, turn: &Turn, success: bool) {
    publish(state, turn, |snapshot, now| {
        snapshot.reconciliation = Some(Stream::next(
            snapshot.reconciliation,
            success,
            now,
            freshness(state),
        ));
    });
}

async fn sample(state: &AppState, turn: &Turn) {
    let read = async {
        let target = state
            .verified_speaker_binding()?
            .map(|binding| binding.target_id());
        state
            .repo
            .withdrawal_backlog(&state.settings.pop, target)
            .await
    };
    let result = tokio::time::timeout(Duration::from_secs(3), read).await;
    publish(state, turn, |snapshot, now| {
        let sample = result.ok().and_then(Result::ok);
        snapshot.sample_success = Some(sample.is_some());
        if let Some(backlog) = sample {
            snapshot.backlog = Some((now, backlog));
        }
    });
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
        let lost = turn.lost();
        tokio::pin!(lost);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.recv() => return,
                _ = &mut lost => break,
                _ = async {
                    ticks.tick().await;
                    sample(&state, &turn).await;
                } => {}
            }
        }
    }
}
