//! The open-attack pass (ADR 045): every five seconds it counts the open
//! attacks, warns about ending or missing rules and stores the ends that no decision
//! stored. It changes no rule and calls no speaker.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use tokio::time::{Instant, MissedTickBehavior};

mod diverted;
mod ending;
use super::operations::publish;
use crate::alerting::UnprotectedWindow;
use crate::correlation::CorrelationConfig;
use crate::domain::{
    AttackCoverage, AttackEnd, AttackEnding, AttackPolicy, AttackRow, AttackScope,
};
use crate::error::{PrefixdError, Result};
use crate::{fence::Turn, state::AppState};
use ending::AttackWindow;
pub(crate) use ending::{for_rule, rule_outlook};

#[cfg(test)]
tokio::task_local! {
    pub(crate) static BEFORE_OUTLOOK: Arc<crate::db::MockPause>;
}

const PERIOD: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a setting change waits for its ends, COMMIT included.
const STORE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a pass waits for a running ban.
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounds the read under the lifecycle lock, and so how long it can hold up a
/// ban or an unban.
const LOCKED_READ_TIMEOUT: Duration = Duration::from_millis(800);

async fn read(state: &AppState, scope: AttackScope<'_>, limit: Duration) -> Result<Vec<AttackRow>> {
    let deadline = Instant::now() + limit;
    let read = async {
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        repo.attacks(&state.settings.pop, scope, state.clock.now())
            .await
    };
    tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded))
}

/// The attacks that `events` opened, or with `None` every open one within its
/// maximum age, and then the policy that judges them. In this order a ban of a
/// source that was just turned on is never judged by the policy before it.
pub(crate) async fn read_attacks(
    state: &AppState,
    events: Option<&[uuid::Uuid]>,
) -> Result<(Vec<AttackRow>, AttackPolicy)> {
    let scope = events.map_or_else(
        || AttackScope::OpenAfter(opened_after(state)),
        AttackScope::Events,
    );
    let rows = read(state, scope, READ_TIMEOUT).await?;
    Ok((rows, policy(state).await))
}

/// What was received before this time has reached its maximum age.
fn opened_after(state: &AppState) -> Timestamp {
    state.clock.now() - AttackPolicy::max_age(&state.settings)
}

async fn policy(state: &AppState) -> AttackPolicy {
    AttackPolicy::new(&state.settings, &*state.correlation_config.read().await)
}

/// This POP's open attacks, and the ends that its mode and settings reached and
/// no transaction has stored.
struct Open {
    rows: Vec<AttackRow>,
    ends: Vec<AttackEnding>,
    /// `rows` lacks the attacks without an answer: a ban may still be writing one.
    unanswered_left_out: bool,
}

async fn open_attacks(state: &AppState) -> Result<Open> {
    let (mut rows, policy) = loop {
        let sources = policy(state).await.sources;
        let (rows, policy) = read_attacks(state, None).await?;
        // A source turned on during the read had its earlier attacks ended first.
        // These rows may still show them open.
        if policy.sources == sources {
            break (rows, policy);
        }
    };
    let unanswered: Vec<_> = (rows.iter())
        .filter(|row| !row.answered())
        .map(|row| row.event_id)
        .collect();
    let mut unanswered_left_out = false;
    if !unanswered.is_empty() {
        rows.retain(AttackRow::answered);
        // A ban holds this lock until its answer is written, so an attack
        // without one here has no ban that still runs.
        let again = async {
            let _lifecycle = tokio::time::timeout(LOCK_TIMEOUT, state.mitigation_lock.lock())
                .await
                .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?;
            read(state, AttackScope::Events(&unanswered), LOCKED_READ_TIMEOUT).await
        };
        match again.await {
            Ok(again) => rows.extend(again.into_iter().filter(|row| row.ended_at.is_none())),
            Err(error) => {
                tracing::warn!(%error, count = unanswered.len(), "open attacks without an answer could not be read; whether they are unknown is not known yet");
                unanswered_left_out = true;
            }
        }
    }
    let now = state.clock.now();
    let mut ends = Vec::new();
    rows.retain(|row| match policy.due_end(row, now) {
        Some(end) => {
            ends.push(end);
            false
        }
        None => true,
    });
    Ok(Open {
        rows,
        ends,
        unanswered_left_out,
    })
}

/// The sources that report the end of their attacks under `new` but not `old`.
pub(crate) fn sources_turned_on(
    state: &AppState,
    old: &CorrelationConfig,
    new: &CorrelationConfig,
) -> HashSet<String> {
    let old = AttackPolicy::new(&state.settings, old).sources;
    let mut new = AttackPolicy::new(&state.settings, new).sources;
    new.retain(|source| !old.contains(source));
    new
}

/// Before these sources are turned on, end what is still open from the last time
/// they were on. The caller refuses the change on an error, or it would revive
/// these attacks. The sources are off, so the ends are right even if the change
/// does not follow. Call it without the lifecycle lock and the configuration: bans
/// need both. `off_at` is a time at which the caller held the configuration and saw
/// them off: another change can turn them on meanwhile, and later attacks are new.
pub(crate) async fn end_attacks_of_sources(
    state: &AppState,
    turn: &Turn,
    sources: &HashSet<String>,
    off_at: Timestamp,
) -> Result<()> {
    let sources: Vec<_> = sources.iter().cloned().collect();
    let scope = AttackScope::OpenOf(opened_after(state), &sources);
    let rows = read(state, scope, READ_TIMEOUT).await?;
    let now = state.clock.now();
    let ends: Vec<_> = rows
        .into_iter()
        .filter(|row| row.ingested_at <= off_at)
        .map(|row| (row.event_id, AttackEnd::Setting, now))
        .collect();
    // An unknown COMMIT refuses the change too: the next try finds the ends.
    let store = state.repo.end_attacks(&ends, Some(turn.held()));
    tokio::time::timeout(STORE_TIMEOUT, store)
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded))
}

/// Warn for blackholes with transit providers before they end. Neither the open
/// attacks nor their read matter here.
async fn warn_provider_endings(state: &AppState, turn: &Turn, window: &mut AttackWindow) {
    let alerting = state.alerting.read().await.value.clone();
    if !alerting.has_any_recipient(&crate::alerting::AlertEventType::AttackEnding) {
        return;
    }
    let warnings = match ending::provider_warnings(state).await {
        Ok(warnings) => warnings,
        Err(error) => {
            tracing::warn!(%error, "ends of blackholes with providers unavailable; skipping their warnings");
            return;
        }
    };
    if turn.ensure().is_ok() {
        window.provider_ending.notify(
            &alerting,
            &state.settings.pop,
            false,
            warnings.due,
            &warnings.live,
        );
    }
}

/// Count and alert. Returns the ends to store.
async fn pass(state: &AppState, turn: &Turn, window: &mut AttackWindow) -> Vec<AttackEnding> {
    warn_provider_endings(state, turn, window).await;
    let Open {
        rows,
        ends,
        unanswered_left_out,
    } = match open_attacks(state).await {
        Ok(read) => read,
        Err(error) => {
            tracing::warn!(%error, "open attacks could not be read");
            // Neither zero nor the previous count, and no alert.
            publish(state, turn, |snapshot, _| snapshot.attacks = None);
            return Vec::new();
        }
    };
    let counts = (AttackCoverage::ALL.into_iter())
        // Neither zero nor a count that has bans still running.
        .filter(|coverage| !(unanswered_left_out && *coverage == AttackCoverage::Unknown))
        .map(|coverage| {
            let count = rows.iter().filter(|row| row.coverage() == coverage).count();
            (coverage, count)
        })
        .collect();
    let unanswered = rows
        .iter()
        .filter(|row| !row.answered())
        .map(|row| row.event_id)
        .collect();
    publish(state, turn, |snapshot, _| {
        snapshot.attacks = Some(counts);
        if !unanswered_left_out {
            snapshot.unanswered_attacks = Arc::new(unanswered);
        }
    });

    if unanswered_left_out || turn.ensure().is_err() {
        return ends;
    }
    let alerting = state.alerting.read().await.value.clone();
    use crate::alerting::AlertEventType;
    let endings = alerting.has_any_recipient(&AlertEventType::AttackEnding);
    let unprotected = alerting.has_any_recipient(&AlertEventType::AttackUnprotected);
    if !endings && !unprotected {
        return ends;
    }
    let warnings = if endings {
        match ending::warnings(state, &rows).await {
            Ok(warnings) => Some(warnings),
            Err(error) => {
                tracing::warn!(%error, "open attack rule deadlines unavailable; skipping ending warnings");
                None
            }
        }
    } else {
        None
    };
    let mut customers: HashMap<_, Vec<_>> = HashMap::new();
    let mut diverted = None;
    if unprotected {
        let rows: Vec<_> = (rows.into_iter())
            .filter(AttackRow::needs_attention)
            .collect();
        diverted = match diverted::read(state, turn, &rows).await {
            Ok(diverted) => Some(diverted),
            Err(error) => {
                tracing::warn!(%error, "scrubber diversions could not be read; open attacks alert as if there were none");
                None
            }
        };
        let inventory = state.inventory.read().await;
        for row in rows {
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
    if turn.ensure().is_ok() {
        window.unprotected.notify(
            &alerting,
            &state.settings.pop,
            state.is_dry_run(),
            customers,
            diverted,
        );
        if let Some(warnings) = warnings {
            window.ending.notify(
                &alerting,
                &state.settings.pop,
                state.is_dry_run(),
                warnings.due,
                &warnings.live,
            );
        }
    }
    ends
}

/// Every read applies these ends already, so a failed or unknown write loses
/// nothing: the next one repeats it.
async fn store_ends(state: &AppState, turn: &Turn, ends: Vec<AttackEnding>) -> Result<()> {
    state.repo.end_attacks(&ends, Some(turn.held())).await?;
    let max_age = AttackPolicy::max_age(&state.settings);
    let now = state.clock.now();
    (state.repo)
        .end_aged_attacks(&state.settings.pop, max_age, now, Some(turn.held()))
        .await
}

/// Runs only while this controller holds the fence. The alert state lives for
/// one tenure: a new one alerts once more for each customer.
pub async fn run_open_attacks(state: Arc<AppState>) {
    let mut shutdown = state.subscribe_shutdown();
    let mut fence = state.fence.subscribe();
    // No pass waits for this write. While its COMMIT is stuck, no other starts,
    // so it holds one connection at most.
    let mut storing: Option<tokio::task::JoinHandle<()>> = None;
    while !state.is_shutting_down() {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            ready = fence.wait_for(|active| *active) => if ready.is_err() { return; },
        }
        let Ok(turn) = state.fence.begin_turn() else {
            continue;
        };
        let mut window = AttackWindow::default();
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
                    let ends = pass(&state, &turn, &mut window).await;
                    if storing.as_ref().is_none_or(|write| write.is_finished()) {
                        let (state, turn) = (state.clone(), turn.clone());
                        storing = Some(tokio::spawn(async move {
                            if let Err(error) = store_ends(&state, &turn, ends).await {
                                tracing::warn!(%error, "ends of open attacks were not stored; a later pass repeats it");
                            }
                        }));
                    }
                } => {}
            }
        }
    }
}

#[cfg(all(test, feature = "test-utils"))]
mod tests;
