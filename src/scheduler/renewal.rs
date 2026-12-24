//! One renewal batch follows expiry, including on ticks with nothing to expire.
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

pub(crate) async fn renew_due(state: &AppState, turn: &Turn) -> Result<usize> {
    let deadline = Instant::now() + Duration::from_millis(crate::domain::RENEWAL_ATTEMPT_MS as u64);
    let result = tokio::time::timeout_at(deadline, attempt(state, turn, deadline))
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded));
    match result {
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

async fn attempt(state: &AppState, turn: &Turn, deadline: Instant) -> Result<usize> {
    turn.ensure_for(&state.fence)?;
    {
        let sources = state.correlation_config.read().await;
        if !sources.sources.keys().any(|s| sources.reports_end(s)) {
            return Ok(0);
        }
    }
    let window = {
        let books = state.playbooks.read().await;
        let Some(window) = renewal_window(&books) else {
            return Ok(0);
        };
        window
    };
    let settings = &state.settings;
    let repo = state.repo.clone().for_bounded_reads(deadline)?;
    // The first read can be stale. The write vetoes a rule with any new
    // successful link. The next tick starts over without a cursor or cache.
    let (now, bans) = repo
        .renewal_bans(settings, state.clock.now(), window)
        .await?;
    if bans.is_empty() {
        return Ok(0);
    }
    let _guard = state.mitigation_lock.lock().await;
    #[cfg(test)]
    let _timer = LockTimer(std::time::Instant::now());
    turn.ensure_for(&state.fence)?;
    if let Some(binding) = state.verified_speaker_binding()?
        && let Some(lease) = &state.lease
        && binding.owner() != lease.owner()
    {
        return Err(crate::domain::binding_mismatch());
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
