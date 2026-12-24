//! Renewal must keep running even when the speaker never answers.
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

use crate::AppState;
use crate::domain::{RenewalBatch, RenewalPolicy, renewal_candidates, renewal_window};
use crate::error::{PrefixdError, Result};
use crate::fence::Turn;
use crate::observability::metrics;
use crate::ws::WsMessage;

#[cfg(test)]
tokio::task_local! {
    pub(crate) static LOCK_HELD: std::cell::Cell<Option<Duration>>;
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
        Ok(n) => {
            if n != 0 {
                metrics::ATTACK_RULES_RENEWED.inc_by(n as f64);
            }
            Ok(n)
        }
        Err(PrefixdError::AutomationPaused) => Ok(0),
        Err(error) => {
            metrics::ATTACK_RENEWAL_FAILURES.inc();
            Err(error)
        }
    }
}

async fn probe(state: &AppState, deadline: Instant) -> Result<bool> {
    {
        let sources = state.correlation_config.read().await;
        if !sources.sources.keys().any(|s| sources.reports_end(s)) {
            return Ok(false);
        }
    }
    let Some(window) = renewal_window(&*state.playbooks.read().await) else {
        return Ok(false);
    };
    state
        .repo
        .clone()
        .for_bounded_reads(deadline)?
        .has_due_renewal(&state.settings, state.clock.now(), window)
        .await
}

async fn attempt(state: &AppState, turn: &Turn) -> Result<usize> {
    turn.ensure_for(&state.fence)?;
    let mut shutdown = state.subscribe_shutdown();
    if state.is_shutting_down() {
        return Ok(0);
    }
    // Only the hint is timed here. Preserve our place in the fair queue
    // even if a speaker mutation takes longer than the database budget.
    let deadline = Instant::now() + Duration::from_secs(1);
    let lost = turn.lost();
    tokio::pin!(lost);
    tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(0),
        _ = &mut lost => return Ok(0),
        hint = tokio::time::timeout_at(deadline, probe(state, deadline)) => {
            if !hint.map_err(|_| PrefixdError::DatabaseBudgetExceeded)?? {
                return Ok(0);
            }
        }
    }
    let _guard = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(0),
        _ = &mut lost => return Ok(0),
        guard = state.mitigation_lock.lock() => guard,
    };
    #[cfg(test)]
    let _timer = LockTimer(std::time::Instant::now());
    let deadline = Instant::now() + Duration::from_millis(crate::domain::RENEWAL_ATTEMPT_MS as u64);
    tokio::time::timeout_at(deadline, renew_locked(state, turn, deadline))
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded))
}

async fn renew_locked(state: &AppState, turn: &Turn, deadline: Instant) -> Result<usize> {
    turn.ensure_for(&state.fence)?;
    if let Some(binding) = state.verified_speaker_binding()?
        && let Some(lease) = &state.lease
        && binding.owner() != lease.owner()
    {
        return Err(crate::domain::binding_mismatch());
    }
    let settings = &state.settings;
    let Some(window) = renewal_window(&*state.playbooks.read().await) else {
        return Ok(0);
    };
    let repo = state.repo.clone().for_bounded_reads(deadline)?;
    let (now, bans) = repo
        .renewal_bans(settings, state.clock.now(), window)
        .await?;
    if bans.is_empty() {
        return Ok(0);
    }
    let pop = Some(settings.pop.as_str());
    let pending = repo.pending_withdrawals(pop).await?;
    let active = repo.active_mitigation_inventory(pop).await?;
    let safelist = repo.list_safelist().await?;
    let rules = {
        let policy = RenewalPolicy::read(state).await;
        renewal_candidates(state, &policy, now, &bans, &active, &pending, &safelist)?
    };
    if rules.is_empty() {
        return Ok(0);
    }
    let batch = RenewalBatch {
        state,
        turn,
        deadline,
        sampled_at: now,
        rules,
    };
    batch.ensure()?;
    let committed = state.repo.renew_rules(&batch).await?;
    // No await between acknowledgement and publication. A lost COMMIT reply
    // raises nothing; the next successful leased inventory read can do that.
    if let Some(lease) = &state.lease {
        for m in &committed {
            lease.observe_leased_write(m);
        }
    }
    if committed.len() < batch.rules.len() {
        tracing::debug!(
            selected = batch.rules.len(),
            renewed = committed.len(),
            "renewal candidates changed before the decision"
        );
    }
    if state.ws_broadcast.receiver_count() != 0 {
        for m in &committed {
            if turn.ensure().is_err() {
                break;
            }
            let _ = state.ws_broadcast.send(WsMessage::MitigationUpdated {
                mitigation: m.into(),
            });
        }
    }
    Ok(committed.len())
}
