//! The open-attack pass (ADR 045): every five seconds it stores the ends that no
//! decision stored, counts the open attacks and sends `attack.unprotected`. It
//! changes no rule and calls no speaker.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, MissedTickBehavior};

use super::operations::publish;
use crate::alerting::UnprotectedWindow;
use crate::config::Settings;
use crate::correlation::CorrelationConfig;
use crate::domain::{AttackCoverage, AttackEnd, AttackPolicy, AttackRow};
use crate::error::{PrefixdError, Result};
use crate::{fence::Turn, state::AppState};

const PERIOD: Duration = Duration::from_secs(5);
/// Bounds the read, and so how long it can hold up a ban or an unban.
const READ_TIMEOUT: Duration = Duration::from_millis(800);

async fn read(state: &AppState) -> Result<Vec<AttackRow>> {
    let deadline = Instant::now() + READ_TIMEOUT;
    let read = async {
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        repo.attacks(&state.settings.pop, None, state.clock.now())
            .await
    };
    tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded))
}

/// This POP's open attacks. Attacks whose mode, setting or maximum age ended
/// them are left out, and their end is stored. A failed write changes nothing:
/// the next pass repeats it.
pub async fn open_attacks(state: &AppState, turn: &Turn) -> Result<Vec<AttackRow>> {
    let (policy, mut rows) = {
        // A ban holds this lock until its answer is written, so an attack
        // without one here has no ban that still runs.
        let _lifecycle = state.mitigation_lock.lock().await;
        let correlation = state.correlation_config.read().await;
        let policy = AttackPolicy::new(&state.settings, &correlation);
        (policy, read(state).await?)
    };
    let now = state.clock.now();
    let mut ends = Vec::new();
    rows.retain(|row| match policy.due_end(row, now) {
        Some(end) => {
            ends.push(end);
            false
        }
        None => true,
    });
    if let Err(error) = state.repo.end_attacks(&ends, Some(turn.held())).await {
        tracing::warn!(%error, attacks = ends.len(), "the end of open attacks was not stored; the next pass repeats it");
    }
    Ok(rows)
}

/// Whether a source reports the end of its attacks under one of the two only.
pub(crate) fn reports_end_changes(
    settings: &Settings,
    old: &CorrelationConfig,
    new: &CorrelationConfig,
) -> bool {
    AttackPolicy::new(settings, old).sources != AttackPolicy::new(settings, new).sources
}

/// Before `reports_end` changes from `old` to `new`, end the attacks of every
/// source that does not have it in both. The caller holds the lifecycle lock and
/// refuses the change on an error, or a later change could revive an attack.
pub(crate) async fn end_attacks_of_changed_sources(
    state: &AppState,
    turn: &Turn,
    old: &CorrelationConfig,
    new: &CorrelationConfig,
) -> Result<()> {
    if !reports_end_changes(&state.settings, old, new) {
        return Ok(());
    }
    let policy = AttackPolicy::new(&state.settings, old);
    let sources = AttackPolicy::new(&state.settings, new).sources;
    let now = state.clock.now();
    let ends: Vec<_> = read(state)
        .await?
        .into_iter()
        .filter(|row| !(policy.sources.contains(&row.source) && sources.contains(&row.source)))
        .map(|row| (row.event_id, AttackEnd::Setting, now))
        .collect();
    state.repo.end_attacks(&ends, Some(turn.held())).await
}

async fn pass(state: &AppState, turn: &Turn, window: &mut UnprotectedWindow) {
    let rows = match open_attacks(state, turn).await {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(%error, "open attacks could not be read");
            // Neither zero nor the previous count, and no alert.
            publish(state, turn, |snapshot, _| snapshot.attacks = None);
            return;
        }
    };
    let mut counts = AttackCoverage::ALL.map(|coverage| (coverage, 0));
    for (coverage, count) in &mut counts {
        *count = rows
            .iter()
            .filter(|row| row.coverage() == *coverage)
            .count();
    }
    let unanswered = rows
        .iter()
        .filter(|row| !row.answered())
        .map(|row| row.event_id)
        .collect();
    publish(state, turn, |snapshot, _| {
        snapshot.attacks = Some(counts);
        snapshot.unanswered_attacks = Arc::new(unanswered);
    });

    let mut customers: HashMap<_, Vec<_>> = HashMap::new();
    {
        let inventory = state.inventory.read().await;
        for row in rows.into_iter().filter(AttackRow::needs_attention) {
            let customer = crate::domain::parse_flowspec_destination(&row.victim_ip)
                .ok()
                .and_then(|destination| {
                    crate::policy::resolve_inventory(&inventory, &destination, &row.victim_ip).ok()
                })
                .and_then(|(context, _)| context)
                .map(|context| context.customer_id);
            customers.entry(customer).or_default().push(row);
        }
    }
    let alerting = state.alerting.read().await.value.clone();
    if turn.ensure().is_ok() {
        window.notify(
            &alerting,
            &state.settings.pop,
            state.is_dry_run(),
            customers,
            state.clock.now(),
        );
    }
}

/// Runs only while this controller holds the fence. The alert state lives for
/// one tenure: a new one alerts once more for each customer.
pub async fn run_open_attacks(state: Arc<AppState>) {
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
        let mut window = UnprotectedWindow::default();
        let mut ticks = tokio::time::interval(PERIOD);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let lost = turn.lost();
        tokio::pin!(lost);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.recv() => return,
                _ = &mut lost => break,
                _ = async {
                    ticks.tick().await;
                    pass(&state, &turn, &mut window).await;
                } => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
