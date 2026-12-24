//! Renewal must keep running even when the speaker never answers.
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

use crate::AppState;
use crate::domain::{
    AttackEvent, Mitigation, RenewalBatch, RenewalPolicy, RenewalRule, RenewalWindows,
    WithdrawalRequest, renewal_candidates,
};
use crate::error::{PrefixdError, Result};
use crate::fence::Turn;
use crate::observability::metrics;
use crate::ws::WsMessage;
use uuid::Uuid;

#[cfg(test)]
tokio::task_local! {
    pub(crate) static LOCK_HELD: std::cell::Cell<Option<Duration>>;
    pub(crate) static SELECTION_TIME: std::cell::Cell<Option<Duration>>;
    pub(crate) static AFTER_SELECTION: Arc<crate::db::MockPause>;
}

#[cfg(test)]
struct LockTimer(std::time::Instant);

#[cfg(test)]
impl Drop for LockTimer {
    fn drop(&mut self) {
        let _ = LOCK_HELD.try_with(|held| held.set(Some(self.0.elapsed())));
    }
}

pub async fn run_attack_renewals(state: Arc<AppState>) {
    let mut shutdown = state.subscribe_shutdown();
    let mut fence = state.fence.subscribe();
    let mut failed = false;
    while !state.is_shutting_down() {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            ready = fence.wait_for(|active| *active) => if ready.is_err() { return; },
        }
        let Ok(turn) = state.fence.begin_turn() else {
            continue;
        };
        let result = renew_due(&state, &turn).await;
        if state.is_shutting_down() {
            return;
        }
        if turn.ensure().is_err() {
            continue;
        }
        match &result {
            Err(error) if !failed => tracing::warn!(%error, "open attack renewal failed"),
            Ok(_) if failed => tracing::info!("open attack renewal recovered"),
            _ => {}
        }
        failed = result.is_err();
        tokio::select! {
            _ = shutdown.recv() => return,
            _ = turn.lost() => {},
            _ = tokio::time::sleep(Duration::from_secs(1)) => {},
        }
    }
}

pub(crate) async fn renew_due(state: &AppState, turn: &Turn) -> Result<usize> {
    match attempt(state, turn).await {
        Ok(n) => Ok(n),
        Err(PrefixdError::AutomationPaused) => Ok(0),
        Err(error) => {
            metrics::ATTACK_RENEWAL_FAILURES.inc();
            Err(error)
        }
    }
}

struct Inputs {
    now: jiff::Timestamp,
    bans: Vec<AttackEvent>,
    active: Vec<Mitigation>,
    pending: Vec<WithdrawalRequest>,
    safelist: Vec<crate::db::SafelistEntry>,
}

impl Inputs {
    async fn read(
        state: &AppState,
        deadline: Instant,
        selected: Option<&[Uuid]>,
    ) -> Result<Option<Self>> {
        let settings = &state.settings;
        let sources: Vec<_> = {
            let config = state.correlation_config.read().await;
            config
                .sources
                .keys()
                .filter(|s| config.reports_end(s))
                .cloned()
                .collect()
        };
        if sources.is_empty() {
            return Ok(None);
        }
        let windows = RenewalWindows::new(
            &*state.playbooks.read().await,
            settings.guardrails.max_ports,
            sources,
        );
        if windows.police.is_empty() && windows.discard.is_none() {
            return Ok(None);
        }
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        let (now, mut bans) = repo
            .renewal_bans(settings, state.clock.now(), &windows, selected)
            .await?;
        if bans.is_empty() {
            return Ok(None);
        }
        if let Some(ids) = selected {
            // A selected ban can also link a sibling outside this turn.
            for ban in &mut bans {
                ban.outcome
                    .outcome_mitigation_ids
                    .retain(|id| ids.binary_search(id).is_ok());
            }
        }
        let pop = Some(settings.pop.as_str());
        // Ownership conflicts include non-candidates and pending deletes.
        let (pending, active, safelist, control) = tokio::try_join!(
            repo.pending_withdrawals(pop),
            repo.active_mitigation_inventory(pop),
            repo.list_safelist(),
            repo.automation_control(&settings.pop)
        )?;
        if control.paused {
            return Ok(None);
        }
        Ok(Some(Self {
            now,
            bans,
            active,
            pending,
            safelist,
        }))
    }

    async fn candidates(&self, state: &AppState) -> Result<Vec<RenewalRule<'_>>> {
        let policy = RenewalPolicy::read(state).await;
        renewal_candidates(
            state,
            &policy,
            self.now,
            &self.bans,
            &self.active,
            &self.pending,
            &self.safelist,
        )
    }
}

async fn select_ids(state: &AppState, deadline: Instant) -> Result<Vec<Uuid>> {
    let Some(inputs) = Inputs::read(state, deadline, None).await? else {
        return Ok(Vec::new());
    };
    let mut ids: Vec<_> = inputs
        .candidates(state)
        .await?
        .into_iter()
        .map(|r| r.rule.mitigation_id)
        .collect();
    ids.sort_unstable();
    Ok(ids)
}

async fn attempt(state: &AppState, turn: &Turn) -> Result<usize> {
    turn.ensure_for(&state.fence)?;
    let mut shutdown = state.subscribe_shutdown();
    if state.is_shutting_down() {
        return Ok(0);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let lost = turn.lost();
    tokio::pin!(lost);
    #[cfg(test)]
    let started = std::time::Instant::now();
    let ids = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(0),
        _ = &mut lost => return Ok(0),
        ids = tokio::time::timeout_at(deadline, select_ids(state, deadline)) =>
            ids.map_err(|_| PrefixdError::DatabaseBudgetExceeded)??,
    };
    #[cfg(test)]
    let _ = SELECTION_TIME.try_with(|time| time.set(Some(started.elapsed())));
    if ids.is_empty() {
        return Ok(0);
    }
    #[cfg(test)]
    if let Ok(pause) = AFTER_SELECTION.try_with(Arc::clone) {
        pause.entered.notify_one();
        pause.release.notified().await;
    }
    // Poll the same lock future after warning: dropping it forfeits our place.
    let queued = Instant::now();
    let lock = state.mitigation_lock.lock();
    tokio::pin!(lock);
    let mut warned = false;
    let _guard = loop {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return Ok(0),
            _ = &mut lost => return Ok(0),
            guard = &mut lock => break guard,
            _ = tokio::time::sleep(Duration::from_secs(10)), if !warned => {
                warned = true;
                tracing::warn!("open attack renewal waiting for lifecycle lock for ten seconds");
            }
        }
    };
    #[cfg(test)]
    let _timer = LockTimer(std::time::Instant::now());
    let start = Instant::now();
    let deadline = start + Duration::from_millis(crate::domain::RENEWAL_ATTEMPT_MS as u64);
    // After a missed check interval, include rules that became due in the queue.
    let selected = (start - queued <= Duration::from_secs(1)).then_some(ids.as_slice());
    tokio::time::timeout_at(
        deadline,
        renew_locked(state, turn, start, deadline, selected),
    )
    .await
    .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded))
}

async fn renew_locked(
    state: &AppState,
    turn: &Turn,
    start: Instant,
    deadline: Instant,
    selected: Option<&[Uuid]>,
) -> Result<usize> {
    turn.ensure_for(&state.fence)?;
    if let Some(binding) = state.verified_speaker_binding()?
        && let Some(lease) = &state.lease
        && binding.owner() != lease.owner()
    {
        return Err(crate::domain::binding_mismatch());
    }
    let Some(inputs) = Inputs::read(state, deadline, selected).await? else {
        return Ok(0);
    };
    let rules = inputs.candidates(state).await?;
    let mut total = 0;
    for (index, chunk) in rules.chunks(100).enumerate() {
        if index != 0 && start.elapsed() >= Duration::from_millis(500) {
            break;
        }
        let batch = RenewalBatch {
            state,
            turn,
            deadline,
            rules: chunk,
        };
        batch.ensure()?;
        let committed = state.repo.renew_rules(&batch).await?;
        publish(state, turn, &committed);
        total += committed.len();
    }
    if total < rules.len() {
        tracing::debug!(
            selected = rules.len(),
            renewed = total,
            "not all renewal candidates were extended"
        );
    }
    Ok(total)
}

fn publish(state: &AppState, turn: &Turn, committed: &[Mitigation]) {
    // No await between acknowledgement and publication. A lost COMMIT reply
    // raises nothing; the next successful leased inventory read can do that.
    if committed.is_empty() {
        return;
    }
    metrics::ATTACK_RULES_RENEWED.inc_by(committed.len() as f64);
    if let Some(lease) = &state.lease {
        for m in committed {
            lease.observe_leased_write(m);
        }
    }
    if state.ws_broadcast.receiver_count() != 0 {
        for m in committed {
            if turn.ensure().is_err() {
                break;
            }
            let _ = state.ws_broadcast.send(WsMessage::MitigationUpdated {
                mitigation: m.into(),
            });
        }
    }
}
