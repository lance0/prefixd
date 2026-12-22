//! Observe mode (ADR 044): one queue and one worker that record what observing
//! playbooks would have done. A ban or unban only adds a job, without waiting,
//! while it holds the lifecycle lock. Nothing here can create, extend, refuse or
//! delay a real rule.
use super::super::*;
use super::judge::judge;
use crate::config::Playbooks;
use crate::correlation::ConfidenceTriple;
use crate::db::RepositoryTrait;
use crate::domain::{ObservationScope, ObservedUnban};
use crate::observability::metrics;
use tokio::sync::mpsc;
use tokio::time::{Duration, Instant};

const QUEUE: usize = 256;
/// An older ban is not compared with live state that has moved on.
pub(super) const MAX_AGE: Duration = Duration::from_secs(10);
/// Scores of a signal group that one job may hold.
const MAX_SCORES: usize = 1_000;
/// One attempt, with its COMMIT. An attempt given up on still holds the POP's
/// write lock until PostgreSQL finishes it, so the next one waits its turn.
const WRITE_LIMIT: Duration = Duration::from_secs(6);
const RETRY_AFTER: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_secs(1),
    Duration::from_secs(4),
];
const PRUNE_EVERY: Duration = Duration::from_secs(60);

pub(crate) struct Observer {
    /// Its own small pool in production, so no real work shares a connection.
    pub(super) repo: Arc<dyn RepositoryTrait>,
    pub(super) lists: tokio::sync::Semaphore,
    jobs: mpsc::Sender<Job>,
    queued: tokio::sync::Mutex<mpsc::Receiver<Job>>,
    /// The loaded list, copied only when it changes.
    playbooks: std::sync::Mutex<Option<Arc<Playbooks>>>,
}

struct Job {
    turn: Turn,
    queued: Instant,
    work: Work,
}

enum Work {
    Ban(Box<ObservedBan>),
    Unban(ObservedUnban),
}

/// What a ban read for its own decision, collected while it runs.
pub(in crate::api::handlers) struct Observing {
    /// Every playbook, from the read that gave the ban its enforced ones.
    pub playbooks: Arc<Playbooks>,
    pub context: Option<crate::config::IpContext>,
    /// `None` when the ban ended before it read its signal group.
    pub evidence: Option<Evidence>,
    /// Live rules as they were before this ban extended any of them.
    pub before: Vec<OwnerTimes>,
}

/// The raw scores, so each playbook applies its own decay at the same instant.
pub(in crate::api::handlers) struct Evidence {
    /// Empty in a job when the group had more than [`MAX_SCORES`].
    pub scores: Arc<Vec<ConfidenceTriple>>,
    pub sources: i32,
    pub at: DateTime<Utc>,
}

pub(in crate::api::handlers) struct OwnerTimes {
    pub(super) mitigation_id: Uuid,
    pub(super) expires_at: DateTime<Utc>,
    pub(super) unban_hold_until: Option<DateTime<Utc>>,
}

impl OwnerTimes {
    pub fn of(rule: &Mitigation) -> Self {
        Self {
            mitigation_id: rule.mitigation_id,
            expires_at: rule.expires_at,
            unban_hold_until: rule.unban_hold_until,
        }
    }
}

/// A ban whose local decision is final.
pub(in crate::api::handlers) struct ObservedBan {
    pub observing: Observing,
    pub policy: Arc<BanPolicy>,
    pub event: AttackEvent,
    pub decided_at: DateTime<Utc>,
    pub outcome: EventOutcome,
    pub mitigation_ids: Vec<Uuid>,
}

/// Policy never reads the detector's raw payload, which can be large.
pub(in crate::api::handlers) fn without_payload(event: &AttackEvent) -> AttackEvent {
    AttackEvent {
        event_id: event.event_id,
        external_event_id: event.external_event_id.clone(),
        source: event.source.clone(),
        event_timestamp: event.event_timestamp,
        ingested_at: event.ingested_at,
        victim_ip: event.victim_ip.clone(),
        vector: event.vector.clone(),
        protocol: event.protocol,
        bps: event.bps,
        pps: event.pps,
        top_dst_ports_json: event.top_dst_ports_json.clone(),
        top_src_ports_json: event.top_src_ports_json.clone(),
        confidence: event.confidence,
        action: event.action.clone(),
        raw_details: None,
        outcome: Default::default(),
        ban_admission_pop: None,
    }
}

fn dropped(reason: &str) {
    metrics::OBSERVATIONS_DROPPED
        .with_label_values(&[reason])
        .inc();
}

impl Observer {
    pub(crate) fn new(repo: Arc<dyn RepositoryTrait>) -> Self {
        let (jobs, queued) = mpsc::channel(QUEUE);
        Self {
            repo,
            lists: tokio::sync::Semaphore::new(2),
            jobs,
            queued: queued.into(),
            playbooks: Default::default(),
        }
    }

    /// The whole list, shared, or `None` when no playbook observes.
    pub(in crate::api::handlers) fn playbooks(&self, loaded: &Playbooks) -> Option<Arc<Playbooks>> {
        loaded.observing().next()?;
        let mut shared = self.playbooks.lock().unwrap();
        let same = |shared: &&mut Arc<Playbooks>| shared.playbooks == loaded.playbooks;
        if let Some(shared) = shared.as_mut().filter(same) {
            return Some(shared.clone());
        }
        Some(shared.insert(Arc::new(loaded.clone())).clone())
    }

    /// The caller holds the lifecycle lock. `ban` runs only when there is room.
    pub(in crate::api::handlers) fn queue_ban(
        &self,
        turn: Turn,
        ban: impl FnOnce() -> ObservedBan,
    ) {
        self.queue(turn, || {
            let mut ban = Box::new(ban());
            if let Some(evidence) = &mut ban.observing.evidence
                && evidence.scores.len() > MAX_SCORES
            {
                evidence.scores = Default::default();
            }
            Work::Ban(ban)
        });
    }

    /// The caller holds the lifecycle lock, and the unban is committed.
    pub(in crate::api::handlers) fn queue_unban(&self, unban: ObservedUnban, turn: Turn) {
        self.queue(turn, || Work::Unban(unban));
    }

    fn queue(&self, turn: Turn, work: impl FnOnce() -> Work) {
        // Never waits: the real decision has the lifecycle lock.
        let Ok(slot) = self.jobs.try_reserve() else {
            return dropped("queue_full");
        };
        slot.send(Job {
            turn,
            queued: Instant::now(),
            work: work(),
        });
        metrics::OBSERVATION_QUEUE.inc();
    }
}

/// Record the queued bans and unbans in order, and remove old records. The queue
/// is lost when the process ends.
pub async fn run_observer(state: Arc<AppState>) {
    let mut shutdown = state.subscribe_shutdown();
    let mut jobs = state.observer.queued.lock().await;
    let mut kept = None;
    let mut prune_at = Instant::now();
    while !state.is_shutting_down() {
        tokio::select! {
            _ = shutdown.recv() => return,
            // Not biased: neither a backlog of old rows nor of jobs holds up the other.
            _ = tokio::time::sleep_until(prune_at) => {
                let more = prune(&state).await;
                // Count again, in case an operator removed rows.
                kept = None;
                prune_at = Instant::now() + if more { Duration::ZERO } else { PRUNE_EVERY };
            }
            Some(job) = jobs.recv() => handle(&state, job, &mut kept).await,
        }
    }
}

/// Handle what is queued now, for tests that need no worker.
#[cfg(test)]
pub(in crate::api::handlers) async fn drain(state: &Arc<AppState>) {
    let mut jobs = state.observer.queued.lock().await;
    let mut kept = None;
    while let Ok(job) = jobs.try_recv() {
        handle(state, job, &mut kept).await;
    }
}

/// One batch of rows past their age. Whether another may be left.
pub(in crate::api::handlers) async fn prune(state: &AppState) -> bool {
    let Ok(turn) = state.fence.begin_turn() else {
        return false;
    };
    let cutoff = state.clock.now() - chrono::Duration::days(crate::domain::OBSERVED_RULE_DAYS);
    let work =
        state
            .observer
            .repo
            .prune_observed_rules(&state.settings.pop, cutoff, Some(turn.held()));
    match tokio::time::timeout(WRITE_LIMIT, work).await {
        Ok(Ok(removed)) => return removed > 0,
        Ok(Err(PrefixdError::Standby | PrefixdError::FenceLost)) => {}
        Ok(Err(error)) => tracing::warn!(%error, "old observed rules were not removed"),
        Err(_) => tracing::warn!("removing old observed rules timed out"),
    }
    false
}

/// `kept` is the POP's row count and the fence epoch it was counted in.
async fn handle(state: &Arc<AppState>, job: Job, kept: &mut Option<(u64, i64)>) {
    metrics::OBSERVATION_QUEUE.dec();
    let Job { turn, queued, work } = job;
    let repo = &state.observer.repo;
    let done = match work {
        Work::Unban(unban) => {
            write(&turn, || {
                repo.mark_observed_unban(&unban, Some(turn.held()))
            })
            .await
        }
        Work::Ban(ban) => record(state, *ban, &turn, queued, kept).await,
    };
    if let Err(reason) = done {
        dropped(reason);
    }
}

async fn record(
    state: &Arc<AppState>,
    ban: ObservedBan,
    turn: &Turn,
    queued: Instant,
    kept: &mut Option<(u64, i64)>,
) -> Result<(), &'static str> {
    turn.ensure().map_err(|_| "stale_turn")?;
    let repo = &state.observer.repo;
    // A stale job reads nothing: its rows say so.
    let live = if queued.elapsed() > MAX_AGE {
        None
    } else {
        let checked_at = state.clock.now();
        let context = ban.observing.context.as_ref();
        let scope = ObservationScope {
            pop: &state.settings.pop,
            victim_ip: &ban.event.victim_ip,
            customer_id: context.map(|context| context.customer_id.as_str()),
            event_id: ban.event.event_id,
        };
        match repo.observation_snapshot(scope).await {
            Ok(snapshot) => Some((snapshot, checked_at)),
            Err(error) => {
                tracing::warn!(%error, "live state for an observation could not be read");
                return Err("failed");
            }
        }
    };
    // Judged once: a retry below stores the same rows under the same IDs.
    let judged = {
        let state = state.clone();
        tokio::task::spawn_blocking(move || judge(&state, &ban, live)).await
    };
    let rows = judged.map_err(|error| {
        tracing::error!(%error, "an observation could not be judged");
        "failed"
    })?;
    if rows.is_empty() {
        return Ok(());
    }
    let epoch = turn.epoch();
    let mut known = kept.take().filter(|(of, _)| *of == epoch).map(|(_, n)| n);
    // Only the first attempt may rely on the count.
    let stored = write(turn, || {
        repo.insert_observed_rules(&rows, known.take(), Some(turn.held()))
    });
    *kept = Some((epoch, stored.await?));
    for row in &rows {
        metrics::OBSERVED_RULES
            .with_label_values(&[row.result.as_str()])
            .inc();
    }
    Ok(())
}

/// Try one transaction up to four times.
async fn write<T, F>(turn: &Turn, mut attempt: impl FnMut() -> F) -> Result<T, &'static str>
where
    F: Future<Output = crate::error::Result<T>>,
{
    let mut waits = RETRY_AFTER.into_iter();
    loop {
        turn.ensure().map_err(|_| "stale_turn")?;
        let error = match tokio::time::timeout(WRITE_LIMIT, attempt()).await {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(PrefixdError::Standby | PrefixdError::FenceLost)) => return Err("stale_turn"),
            Ok(Err(error)) => error.to_string(),
            Err(_) => "timed out".into(),
        };
        let Some(wait) = waits.next() else {
            tracing::warn!(%error, "an observation was not recorded; real rules are unaffected");
            return Err("failed");
        };
        tokio::time::sleep(wait).await;
    }
}
