use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;

use crate::alerting::AlertingService;
use crate::bgp::{AddAuth, FlowSpecAnnouncer, RetryPolicy};
use crate::correlation::CorrelationEngine;
use crate::db::RepositoryTrait;
use crate::domain::{
    ActionType, FlowSpecRule, LocalRoute, Mitigation, MitigationRoute, ObservedRow, SessionRead,
    WithdrawalRequest, ownership_key,
};
use crate::fence::Turn;
use crate::state::{AppState, ConfigVersion};
use crate::ws::WsMessage;
use tokio::sync::RwLock;

/// Time allowed for all route-kind export reads in one reconciliation pass.
const EXPORT_OBSERVATION_BUDGET: Duration = Duration::from_secs(10);
/// Fixed expiry tick beside the normal reconciliation interval.
const EXPIRY_TICK_INTERVAL: Duration = Duration::from_secs(1);
/// Short limit for one due-expiry read; the bounded repository transaction
/// sets a shorter PostgreSQL statement deadline inside it.
const EXPIRY_READ_BUDGET: Duration = Duration::from_millis(800);

struct ExpiryTick {
    pause_ticks: bool,
    failure: Option<anyhow::Error>,
}

struct PassExpiry<'a> {
    turn: &'a Turn,
    failed_attempts: &'a mut HashSet<(uuid::Uuid, jiff::Timestamp)>,
    paused: bool,
    failure: Option<anyhow::Error>,
    completed_blackholes: HashSet<uuid::Uuid>,
    last_check: tokio::time::Instant,
    sessions: Option<SessionRead<'a>>,
}

impl<'a> PassExpiry<'a> {
    fn new(
        turn: &'a Turn,
        failed_attempts: &'a mut HashSet<(uuid::Uuid, jiff::Timestamp)>,
    ) -> Self {
        Self {
            turn,
            failed_attempts,
            paused: false,
            failure: None,
            completed_blackholes: HashSet::new(),
            last_check: tokio::time::Instant::now(),
            sessions: None,
        }
    }
}

enum ExpiryRun<'a> {
    FullPass {
        failed_attempts: Option<&'a mut HashSet<(uuid::Uuid, jiff::Timestamp)>>,
    },
    Tick {
        failed_attempts: &'a mut HashSet<(uuid::Uuid, jiff::Timestamp)>,
        completed_blackholes: &'a mut HashSet<uuid::Uuid>,
    },
}

struct ExpiryRunOutcome {
    failure: Option<anyhow::Error>,
    pause_ticks: bool,
}

struct ExpiryBatch<'a> {
    candidates: Vec<(uuid::Uuid, Option<WithdrawalRequest>)>,
    failure: Option<anyhow::Error>,
    sessions: Option<&'a SessionRead<'a>>,
}

mod exports;
use exports::ObservedBlackhole;
mod late_add;

/// Audit reason for a local blackhole route withdrawn because its row is already terminal.
pub const ORPHANED_AFTER_DOWNTIME: &str = "orphaned after controller downtime";

fn wire_action(rule: &FlowSpecRule) -> crate::error::Result<u64> {
    let [action] = rule.actions.as_slice() else {
        return Err(crate::error::PrefixdError::BgpAnnouncementFailed(
            "exactly one FlowSpec action is required".into(),
        ));
    };
    action
        .extended_community()
        .map_err(|error| crate::error::PrefixdError::BgpAnnouncementFailed(error.to_string()))
}

fn wire_route_targets(rule: &FlowSpecRule) -> crate::error::Result<Vec<u64>> {
    let invalid = |message: &str| crate::error::PrefixdError::BgpAnnouncementFailed(message.into());
    if rule.nlri.scope.is_none() && !rule.route_targets.is_empty() {
        return Err(invalid("global FlowSpec rule has VPN route targets"));
    }
    if rule.nlri.scope.is_some() && rule.route_targets.is_empty() {
        return Err(invalid("VPN FlowSpec rule has no route targets"));
    }
    let mut targets = rule
        .route_targets
        .iter()
        .map(|target| {
            crate::domain::route_target_bytes(target).map_err(|error| invalid(&error.to_string()))
        })
        .collect::<crate::error::Result<Vec<_>>>()?;
    targets.sort_unstable();
    Ok(targets)
}

/// Keys blocked by pending deletions of either kind; unreadable intent fails the caller.
fn pending_ownership_keys(
    requests: &[crate::domain::WithdrawalRequest],
) -> crate::error::Result<std::collections::HashSet<String>> {
    requests
        .iter()
        .map(crate::domain::WithdrawalRequest::ownership_key)
        .collect()
}

#[derive(Default)]
struct RepairFailures {
    last: Option<crate::error::PrefixdError>,
    forced: bool,
}

impl RepairFailures {
    fn record(
        &mut self,
        turn: &Turn,
        forced: bool,
        error: crate::error::PrefixdError,
    ) -> crate::error::Result<()> {
        turn.ensure()?;
        if matches!(
            error,
            crate::error::PrefixdError::Standby | crate::error::PrefixdError::FenceLost
        ) {
            return Err(error);
        }
        // A lost renewal drops protection, so a failed forced row keeps the
        // re-add open. Re-adding a route the speaker already holds changes
        // nothing there, and a lasting error keeps failing every pass. Only a
        // definitive ownership refusal means resending healthy leased rules
        // would not help; an unspecified refusal stays pending.
        self.forced |= forced
            && !matches!(
                error,
                crate::error::PrefixdError::InjectionOwnerMismatch {
                    reason: crate::error::InjectionRefusalReason::OwnerMismatch
                        | crate::error::InjectionRefusalReason::KeyUnowned,
                    ..
                }
            );
        self.last = Some(error);
        Ok(())
    }
}

fn blocked_by_pending(
    pending: &[WithdrawalRequest],
    row: &Mitigation,
    key: &str,
) -> crate::error::Result<bool> {
    Ok(pending_ownership_keys(pending)?.contains(key)
        || pending.iter().any(|r| r.mitigation_id == row.mitigation_id))
}

pub struct ReconciliationLoop {
    repo: Arc<dyn RepositoryTrait>,
    announcer: Arc<dyn FlowSpecAnnouncer>,
    interval: Duration,
    dry_run: bool,
    /// Every mutating stage takes its turn from this fence. With application
    /// state it is that state's fence.
    fence: Arc<crate::fence::ControllerFence>,
    ws_broadcast: Option<broadcast::Sender<WsMessage>>,
    alerting: Option<Arc<RwLock<ConfigVersion<Arc<AlertingService>>>>>,
    /// Shared application state — used by the ADR 022 confidence-decay
    /// refresh path to read the current correlation config + playbooks
    /// on each tick (so hot-reloads propagate without restart). Optional
    /// so test harnesses can construct the loop standalone.
    state: Option<Arc<AppState>>,
    /// Explicit repository proof for standalone fixtures; real speakers cannot be unbound.
    speaker_binding: Option<crate::domain::VerifiedSpeakerBinding>,
    /// The controller's injection lease (ADR 027); leased adds and full re-adds use it.
    lease: Option<Arc<crate::domain::LeaseKeeper>>,
    /// Set of source labels we last set on
    /// `CORROBORATOR_CACHE_SIZE`. Used to zero-out gauges when a
    /// source's cache drains to empty between ticks (Prometheus would
    /// otherwise keep the last non-zero value forever).
    last_cache_sources: tokio::sync::Mutex<std::collections::HashSet<String>>,
    /// Rotate export reads so the fixed pass budget cannot always cut off the same rows.
    export_cursor: std::sync::atomic::AtomicUsize,
    late_adds: tokio::sync::Mutex<late_add::History>,
    /// Observed export walk costs, for paths then FlowSpec rules. Process
    /// memory only.
    export_walk_costs: [std::sync::Mutex<exports::WalkCost>; 2],
    /// Lifecycle clock for expiry and hold decisions (ADR 036 §8). When shared
    /// application state is wired, its clock wins.
    clock: Arc<dyn crate::clock::Clock>,
}

impl ReconciliationLoop {
    pub fn new(
        repo: Arc<dyn RepositoryTrait>,
        announcer: Arc<dyn FlowSpecAnnouncer>,
        interval_seconds: u32,
        dry_run: bool,
        fence: Arc<crate::fence::ControllerFence>,
    ) -> Self {
        Self {
            late_adds: Default::default(),
            repo,
            announcer,
            interval: Duration::from_secs(interval_seconds as u64),
            dry_run,
            fence,
            ws_broadcast: None,
            alerting: None,
            state: None,
            speaker_binding: None,
            lease: None,
            last_cache_sources: tokio::sync::Mutex::new(std::collections::HashSet::new()),
            export_cursor: std::sync::atomic::AtomicUsize::new(0),
            export_walk_costs: std::array::from_fn(|_| {
                std::sync::Mutex::new(exports::WalkCost::default())
            }),
            clock: Arc::new(crate::clock::SystemClock),
        }
    }

    /// Install a clock for standalone fixtures. With application state, its
    /// clock is always used instead.
    pub fn with_clock(mut self, clock: Arc<dyn crate::clock::Clock>) -> Self {
        self.clock = clock;
        self
    }

    fn clock(&self) -> Arc<dyn crate::clock::Clock> {
        self.state
            .as_ref()
            .map_or_else(|| self.clock.clone(), |state| state.clock.clone())
    }

    /// Standalone fixtures; with application state, its lease is used.
    pub fn with_lease(mut self, lease: Arc<crate::domain::LeaseKeeper>) -> Self {
        self.lease = Some(lease);
        self
    }

    fn lease(&self) -> Option<&crate::domain::LeaseKeeper> {
        self.lease
            .as_deref()
            .or_else(|| self.state.as_ref().and_then(|state| state.lease.as_deref()))
    }

    /// A successful active-intent read is the evidence of the leased routes'
    /// TTLs, so it bounds renewal to the latest leased `expires_at` it saw, or
    /// to the read itself when it saw none. It runs first in every pass, before
    /// an expiry backlog can delay it, and on a timer in standby, which can
    /// read the database while another controller holds the fence.
    ///
    /// Fail-closed: a failed read, like any unreadable inventory, never
    /// refreshes the bound, so the previous one stands and renewal stops at it.
    async fn observe_leased_intent(&self) -> anyhow::Result<()> {
        let Some(lease) = self.lease() else {
            return Ok(());
        };
        // Sample before the inventory read: a deferral committed while it is
        // in flight invalidates this snapshot and publishes its lower bound.
        let generation = lease.intent_generation();
        let rows = self
            .pass_repo()?
            .active_mitigation_inventory(self.owning_pop())
            .await?;
        // Publish only a complete, current read, including zero. An unreadable
        // database must not erase evidence needed to alert on lost renewal,
        // and a pre-deferral snapshot must not restore the old deadline.
        if !lease.observe_intent_expiry_if(
            generation,
            crate::domain::leased_expiry(&rows, lease.owner()),
        ) {
            return Ok(());
        }
        if let Some(pop) = self.owning_pop() {
            let count = rows
                .iter()
                .filter(|row| row.pop == pop && crate::domain::leased_by(row, lease.owner()))
                .count();
            crate::observability::metrics::LEASED_MITIGATIONS_ACTIVE
                .with_label_values(&[pop])
                .set(count as f64);
        }
        Ok(())
    }

    /// Wire the shared `AppState` for paths that need live access to the
    /// correlation config or playbooks (currently: ADR 022 confidence
    /// decay refresh). Without this, decay refresh is a no-op and
    /// `derived_confidence` is only updated on event ingest.
    pub fn with_app_state(mut self, state: Arc<AppState>) -> Self {
        self.fence = state.fence.clone();
        self.state = Some(state);
        self
    }

    pub fn with_speaker_binding(mut self, binding: crate::domain::VerifiedSpeakerBinding) -> Self {
        self.speaker_binding = Some(binding);
        self
    }

    fn verified_speaker_binding(
        &self,
    ) -> crate::error::Result<Option<&crate::domain::VerifiedSpeakerBinding>> {
        if let Some(state) = &self.state {
            if !Arc::ptr_eq(&self.announcer, &state.announcer)
                || !Arc::ptr_eq(&self.repo, &state.repo)
            {
                return Err(crate::domain::binding_mismatch());
            }
            return state.verified_speaker_binding();
        }
        match &self.speaker_binding {
            Some(binding) => {
                binding.validate_backend(self.announcer.backend())?;
                Ok(Some(binding))
            }
            None if self.announcer.backend() == "mock" => Ok(None),
            None => Err(crate::domain::binding_mismatch()),
        }
    }

    fn owning_pop(&self) -> Option<&str> {
        self.state
            .as_ref()
            .map(|state| state.settings.pop.as_str())
            .or_else(|| {
                self.speaker_binding
                    .as_ref()
                    .map(crate::domain::VerifiedSpeakerBinding::pop)
            })
    }

    /// Set the WebSocket broadcast sender for real-time notifications
    pub fn with_ws_broadcast(mut self, sender: broadcast::Sender<WsMessage>) -> Self {
        self.ws_broadcast = Some(sender);
        self
    }

    pub fn with_alerting(
        mut self,
        alerting: Arc<RwLock<ConfigVersion<Arc<AlertingService>>>>,
    ) -> Self {
        self.alerting = Some(alerting);
        self
    }

    pub async fn run(&self, mut shutdown: broadcast::Receiver<()>) {
        tracing::info!(
            interval_secs = self.interval.as_secs(),
            dry_run = self.dry_run,
            "starting reconciliation loop"
        );
        let mut fence = self.state.as_ref().map(|state| state.fence.subscribe());
        loop {
            // Standby mutates nothing and only reads leased intent, so its
            // unfenced renewal follows the TTL bound; on taking the fence,
            // reconcile at once.
            if let Some(fence) = fence.as_mut() {
                if !*fence.borrow() {
                    let mut reads = tokio::time::interval(self.interval);
                    reads.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        // Taking the fence or shutting down cancels a stalled read.
                        let read = async {
                            reads.tick().await;
                            self.observe_leased_intent().await
                        };
                        tokio::select! {
                            biased;
                            closed = async { fence.wait_for(|active| *active).await.is_err() } => {
                                if closed {
                                    return;
                                }
                                break;
                            }
                            _ = shutdown.recv() => {
                                tracing::info!("reconciliation loop shutting down");
                                return;
                            }
                            result = read => {
                                if let Err(error) = result {
                                    tracing::warn!(%error, "standby leased-intent read failed");
                                }
                            }
                        }
                    }
                }
            }
            let mut failed_expiry_attempts = HashSet::<(uuid::Uuid, jiff::Timestamp)>::new();
            let mut expiry_paused = self
                .record_run_with(Some(&mut failed_expiry_attempts))
                .await;
            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + self.interval,
                self.interval,
            );
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut expiry = tokio::time::interval(EXPIRY_TICK_INTERVAL);
            expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    // A fence change restarts the cycle: standby waits, a regained fence reconciles at once.
                    _ = async {
                        match fence.as_mut() {
                            Some(fence) => {
                                let _ = fence.changed().await;
                            }
                            None => std::future::pending().await,
                        }
                    } => break,
                    _ = shutdown.recv() => {
                        tracing::info!("reconciliation loop shutting down");
                        return;
                    }
                    _ = interval.tick() => {
                        failed_expiry_attempts.clear();
                        expiry_paused = self
                            .record_run_with(Some(&mut failed_expiry_attempts))
                            .await;
                    }
                    // A lost lease is re-added at once, not on the next poll.
                    _ = async {
                        match self.lease() {
                            Some(lease) => lease.readd_requested().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        failed_expiry_attempts.clear();
                        expiry_paused = self
                            .record_run_with(Some(&mut failed_expiry_attempts))
                            .await;
                    }
                    // Ready pass, lease, fence and shutdown branches go before this
                    // branch; a long expiry run cannot skip the next normal pass.
                    _ = expiry.tick() => {
                        if expiry_paused {
                            continue;
                        }
                        match self.expire_due_now(&mut failed_expiry_attempts).await {
                            Ok(tick) => {
                                if tick.pause_ticks {
                                    expiry_paused = true;
                                }
                            }
                            // The fence branch above consumes a lost/regained fence.
                            Err(error)
                                if !self.fence.is_active()
                                    || matches!(
                                        error.downcast_ref::<crate::error::PrefixdError>(),
                                        Some(
                                            crate::error::PrefixdError::Standby
                                                | crate::error::PrefixdError::FenceLost
                                        )
                                    ) => {}
                            Err(error) => {
                                expiry_paused = true;
                                tracing::warn!(%error, "on-time expiry check failed; skipping expiry ticks until the next reconciliation pass");
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    async fn record_run(&self) {
        self.record_run_with(None).await;
    }

    async fn record_run_with(
        &self,
        failed_expiry_attempts: Option<&mut HashSet<(uuid::Uuid, jiff::Timestamp)>>,
    ) -> bool {
        let Ok(turn) = self.fence.begin_turn() else {
            return false;
        };
        let mut local_failed_attempts = HashSet::new();
        let failed_attempts = match failed_expiry_attempts {
            Some(failed_attempts) => failed_attempts,
            None => &mut local_failed_attempts,
        };
        let mut pass_expiry = PassExpiry::new(&turn, failed_attempts);
        pass_expiry.sessions = self.session_read();
        let result = self.reconcile_in(&turn, &mut pass_expiry).await;
        let paused = pass_expiry.paused;
        if let Some(state) = &self.state {
            super::operations::reconciliation(state, &turn, result.is_ok());
        }
        let status = match result {
            Ok(()) => "success",
            Err(e) => {
                tracing::error!(error = %e, "reconciliation failed");
                "error"
            }
        };
        crate::observability::metrics::RECONCILIATION_RUNS
            .with_label_values(&[status])
            .inc();
        paused
    }

    /// Run one reconciliation cycle (for testing)
    pub async fn reconcile(&self) -> anyhow::Result<()> {
        let turn = self.fence.begin_turn()?;
        let mut failed_attempts = HashSet::new();
        let mut pass_expiry = PassExpiry::new(&turn, &mut failed_attempts);
        pass_expiry.sessions = self.session_read();
        self.reconcile_in(&turn, &mut pass_expiry).await
    }

    async fn expire_between_repairs(&self, pass_expiry: &mut PassExpiry<'_>) -> anyhow::Result<()> {
        pass_expiry.turn.ensure()?;
        if pass_expiry.paused {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now.saturating_duration_since(pass_expiry.last_check) < EXPIRY_TICK_INTERVAL {
            return Ok(());
        }
        pass_expiry.last_check = now;
        let turn = pass_expiry.turn;
        match self
            .expire_due_now_in(
                turn,
                pass_expiry.failed_attempts,
                &mut pass_expiry.completed_blackholes,
                pass_expiry.sessions.as_ref(),
            )
            .await
        {
            Ok(tick) => {
                if tick.pause_ticks {
                    pass_expiry.paused = true;
                }
                if let Some(error) = tick.failure {
                    pass_expiry.failure = Some(error);
                }
            }
            Err(error) => {
                if matches!(
                    error.downcast_ref::<crate::error::PrefixdError>(),
                    Some(
                        crate::error::PrefixdError::Standby | crate::error::PrefixdError::FenceLost
                    )
                ) {
                    return Err(error);
                }
                tracing::warn!(
                    %error,
                    "expiry check during repairs failed; skipping expiry checks until the next reconciliation pass"
                );
                pass_expiry.paused = true;
            }
        }
        Ok(())
    }

    async fn expire_mitigations_in_pass(
        &self,
        pass_expiry: &mut PassExpiry<'_>,
    ) -> anyhow::Result<()> {
        let turn = pass_expiry.turn;
        let result = self
            .expire_mitigations_with(
                turn,
                Some(&mut *pass_expiry.failed_attempts),
                pass_expiry.sessions.as_ref(),
            )
            .await;
        if result.is_err() {
            pass_expiry.paused = true;
        }
        result
    }

    async fn reconcile_in(
        &self,
        turn: &Turn,
        pass_expiry: &mut PassExpiry<'_>,
    ) -> anyhow::Result<()> {
        let export_epoch = self.state.as_ref().map(|_| turn.epoch());
        self.verified_speaker_binding()?;
        let mut failure = None;
        // One requested full leased re-add covers both route kinds; taken
        // before the reads, so a loss signalled meanwhile is not dropped.
        let lease = self.lease();
        let readd = lease.is_some_and(crate::domain::LeaseKeeper::take_readd);
        let (mut flowspec_readd_failed, mut blackhole_readd_failed) = (readd, readd);
        let mut blackhole_readd = readd;
        let mut blackholes = None;
        let mut unknowns = None;
        // Each stage is independent; a speaker failure must not stop expiry or health updates.
        // Losing the fence ends the pass so no later stage can select with a new turn.
        macro_rules! run_stage {
            ($stage:literal, $future:expr) => {{
                let result: anyhow::Result<()> = match turn.ensure() {
                    Ok(()) => $future.await,
                    Err(error) => Err(error.into()),
                };
                if let Err(error) = result {
                    tracing::warn!(stage = $stage, error = %error, "reconciliation stage failed");
                    if matches!(
                        error.downcast_ref::<crate::error::PrefixdError>(),
                        Some(
                            crate::error::PrefixdError::Standby
                                | crate::error::PrefixdError::FenceLost
                        )
                    ) {
                        if (flowspec_readd_failed || blackhole_readd_failed)
                            && let Some(lease) = lease.as_ref()
                        {
                            lease.retry_readd();
                        }
                        return Err(error);
                    }
                    failure = Some(error);
                }
            }};
        }
        run_stage!("leased intent", self.observe_leased_intent());
        run_stage!("withdrawals", self.expire_mitigations_in_pass(pass_expiry));
        run_stage!("signal groups", async {
            self.pass_repo()?
                .expire_signal_groups()
                .await
                .map_err(Into::into)
        });
        run_stage!("corroborator cache", self.sweep_corroborator_cache());
        run_stage!("confidence", self.refresh_decayed_confidence());
        run_stage!(
            "announcements",
            self.sync_announcements_with(
                turn,
                readd,
                &mut flowspec_readd_failed,
                &mut unknowns,
                Some(pass_expiry),
            )
        );
        run_stage!(
            "blackholes",
            self.sync_blackholes_with(
                turn,
                &mut blackhole_readd,
                &mut blackhole_readd_failed,
                &mut blackholes,
                Some(pass_expiry),
            )
        );
        // A partial re-add stays pending, so the next pass re-adds everything again.
        if (flowspec_readd_failed || blackhole_readd_failed)
            && let Some(lease) = lease
        {
            lease.retry_readd();
        }
        let sessions = match self.announcer.peer_observer() {
            Some(observer) => Some(observer.session_status().await),
            None => None,
        };
        if let Some(state) = &self.state {
            super::operations::speaker(state, turn, sessions.as_ref());
        }
        let flowspec = match self.flowspec_export_candidates().await {
            Ok(rules) => Some(rules),
            Err(error) => {
                tracing::warn!(%error, "FlowSpec export inventory failed; retaining previous evidence");
                None
            }
        };
        // A failed candidate lookup is not a pass over an empty set. Mark it
        // before the other family's walk can spend the observation budget.
        if let (Some(state), Some(epoch)) = (&self.state, export_epoch) {
            state.fence.with_observation_epoch(|current| {
                if current != Some(epoch) {
                    return;
                }
                if blackholes.is_none() && self.announcer.export_observer().is_some() {
                    state
                        .export_evidence
                        .inventory_failed(epoch, "Blackhole export inventory unavailable".into());
                }
                if flowspec.is_none() {
                    state
                        .flowspec_export_evidence
                        .inventory_failed(epoch, "FlowSpec export inventory unavailable".into());
                }
            });
        }
        if let Some(rows) = blackholes.as_mut() {
            rows.retain(|row| !pass_expiry.completed_blackholes.contains(&row.id));
        }
        self.observe_exports(blackholes, flowspec, sessions.as_ref(), export_epoch)
            .await;
        if let Some(snapshot) = unknowns {
            self.report_late_adds(turn, snapshot).await;
        }
        match failure {
            Some(error) => Err(error),
            None => match pass_expiry.failure.take() {
                Some(error) => Err(error),
                None => Ok(()),
            },
        }
    }

    /// One budget per inventory read or maintenance transaction. Never wrap
    /// a stage: it can also send speaker requests and commit durable changes.
    fn pass_repo(&self) -> crate::error::Result<Arc<dyn RepositoryTrait>> {
        self.repo
            .clone()
            .for_lifecycle(crate::db::DbBudget::new(None, Duration::ZERO))
    }

    /// One allowance per acquired lifecycle guard, not per stage or query.
    fn candidate_repo(&self, turn: &Turn) -> crate::error::Result<Arc<dyn RepositoryTrait>> {
        turn.ensure()?;
        self.repo
            .clone()
            .for_lifecycle(crate::db::DbBudget::new(None, Duration::from_secs(1)))
    }

    /// The peer sessions for the withdrawals of one pass or tick.
    fn session_read(&self) -> Option<SessionRead<'_>> {
        (self.state.as_ref()).map(|state| SessionRead::new(&state.settings.blackhole))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "One row with its reason, turn and the sessions of the pass"
    )]
    async fn withdraw_unsafe_rule(
        &self,
        repo: &dyn RepositoryTrait,
        row: &Mitigation,
        actor: &str,
        reason: String,
        turn: &Turn,
        sessions: Option<&SessionRead<'_>>,
    ) -> crate::error::Result<()> {
        turn.ensure()?;
        let binding = self.verified_speaker_binding()?;
        let clock = self.clock();
        let request = WithdrawalRequest::new(
            row,
            false,
            "system",
            actor,
            reason,
            !row.is_dry_run_origin(),
        )?;
        let request = crate::domain::persist_withdrawal_at(
            repo,
            request,
            Some(row),
            binding,
            clock.now(),
            Some(turn.held()),
        )
        .await?;
        // After a lost commit reply the saved request can have another actor.
        let safelisted = request.withdrawn_metric_reason() == "safelisted";
        if safelisted {
            tracing::warn!(
                mitigation_id = %row.mitigation_id,
                operation_id = %request.operation_id,
                actor = %request.actor,
                "mitigation destination safelisted after admission; withdrawing"
            );
        }
        let withdrawn = crate::domain::finish_withdrawal_request(
            repo,
            self.announcer.as_ref(),
            false,
            &request,
            binding,
            RetryPolicy::Durable,
            clock.as_ref(),
            turn,
            sessions,
        )
        .await?;
        turn.ensure()?;
        if safelisted {
            crate::observability::metrics::MITIGATIONS_WITHDRAWN
                .with_label_values(&[withdrawn.action_type.as_str(), &withdrawn.pop, "safelisted"])
                .inc();
        }
        self.notify_withdrawn(&withdrawn, &request, turn).await;
        turn.ensure()
    }

    fn expiry_request(&self, current: &Mitigation) -> crate::error::Result<WithdrawalRequest> {
        if current.deferred_by.is_some() {
            return crate::domain::deferred_withdrawal_request(current, !self.dry_run);
        }
        WithdrawalRequest::new(
            current,
            true,
            "system",
            "scheduler",
            "TTL expired".into(),
            !self.dry_run && !current.is_dry_run_origin(),
        )
    }

    #[cfg(test)]
    pub(crate) async fn expire_mitigations(&self) -> anyhow::Result<()> {
        let turn = self.fence.begin_turn()?;
        self.expire_mitigations_with(&turn, None, self.session_read().as_ref())
            .await
    }

    async fn expire_mitigations_with(
        &self,
        turn: &Turn,
        failed_attempts: Option<&mut HashSet<(uuid::Uuid, jiff::Timestamp)>>,
        sessions: Option<&SessionRead<'_>>,
    ) -> anyhow::Result<()> {
        let binding = self.verified_speaker_binding()?;
        let now = self.clock().now();
        let pop = self.owning_pop();
        let pending = self.pass_repo()?.pending_withdrawals(pop).await?;
        turn.ensure()?;
        let mut candidates: Vec<_> = pending
            .into_iter()
            .map(|request| (request.mitigation_id, Some(request)))
            .collect();
        let mut failure = None;
        match self
            .pass_repo()?
            .expired_mitigation_inventory(pop, now)
            .await
        {
            Ok(expired) => {
                for mitigation in expired {
                    if pop.is_none_or(|pop| mitigation.pop == pop)
                        && !candidates
                            .iter()
                            .any(|(id, _)| *id == mitigation.mitigation_id)
                    {
                        candidates.push((mitigation.mitigation_id, None));
                    }
                }
            }
            Err(error) => failure = Some(error.into()),
        }
        turn.ensure()?;
        let outcome = self
            .expire_candidates(
                turn,
                binding,
                pop,
                now,
                ExpiryBatch {
                    candidates,
                    failure,
                    sessions,
                },
                ExpiryRun::FullPass { failed_attempts },
            )
            .await?;
        match outcome.failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// The tick between two passes, for tests elsewhere.
    #[cfg(all(test, feature = "test-utils"))]
    pub(crate) async fn expiry_tick(&self) -> anyhow::Result<()> {
        let tick = self.expire_due_now(&mut HashSet::new()).await?;
        tick.failure.map_or(Ok(()), Err)
    }

    /// One fixed expiry tick: read every due row of this POP with a bounded read.
    async fn expire_due_now(
        &self,
        failed_attempts: &mut HashSet<(uuid::Uuid, jiff::Timestamp)>,
    ) -> anyhow::Result<ExpiryTick> {
        let turn = self.fence.begin_turn()?;
        let mut completed_blackholes = HashSet::new();
        self.expire_due_now_in(
            &turn,
            failed_attempts,
            &mut completed_blackholes,
            self.session_read().as_ref(),
        )
        .await
    }

    async fn expire_due_now_in(
        &self,
        turn: &Turn,
        failed_attempts: &mut HashSet<(uuid::Uuid, jiff::Timestamp)>,
        completed_blackholes: &mut HashSet<uuid::Uuid>,
        sessions: Option<&SessionRead<'_>>,
    ) -> anyhow::Result<ExpiryTick> {
        let binding = self.verified_speaker_binding()?;
        let pop = self.owning_pop();
        let now = self.clock().now();
        let deadline = tokio::time::Instant::now() + EXPIRY_READ_BUDGET;
        let repo = self.repo.clone().for_bounded_reads(deadline)?;
        let due_result = tokio::time::timeout_at(deadline, repo.due_mitigations(pop, now)).await;
        turn.ensure()?;
        let due = due_result.map_err(|_| anyhow::anyhow!("due-expiry read timed out"))??;
        if due.is_empty() {
            return Ok(ExpiryTick {
                pause_ticks: false,
                failure: None,
            });
        }
        let candidates: Vec<_> = due
            .into_iter()
            .filter(|mitigation| {
                !failed_attempts.contains(&(mitigation.mitigation_id, mitigation.expires_at))
            })
            .map(|mitigation| (mitigation.mitigation_id, None))
            .collect();
        turn.ensure()?;
        if candidates.is_empty() {
            return Ok(ExpiryTick {
                pause_ticks: false,
                failure: None,
            });
        }
        let outcome = self
            .expire_candidates(
                turn,
                binding,
                pop,
                now,
                ExpiryBatch {
                    candidates,
                    failure: None,
                    sessions,
                },
                ExpiryRun::Tick {
                    failed_attempts,
                    completed_blackholes,
                },
            )
            .await?;
        Ok(ExpiryTick {
            pause_ticks: outcome.pause_ticks,
            failure: outcome.failure,
        })
    }

    /// Shared per-row withdrawal path for full-pass expiry and on-time ticks.
    async fn expire_candidates(
        &self,
        turn: &Turn,
        binding: Option<&crate::domain::VerifiedSpeakerBinding>,
        pop: Option<&str>,
        now: jiff::Timestamp,
        batch: ExpiryBatch<'_>,
        mode: ExpiryRun<'_>,
    ) -> anyhow::Result<ExpiryRunOutcome> {
        let ExpiryBatch {
            candidates,
            failure,
            sessions,
        } = batch;
        let mut failure = failure;
        let (is_tick, mut tick_failed, mut completed_blackholes) = match mode {
            ExpiryRun::FullPass { failed_attempts } => (false, failed_attempts, None),
            ExpiryRun::Tick {
                failed_attempts,
                completed_blackholes,
            } => (true, Some(failed_attempts), Some(completed_blackholes)),
        };
        let mut pause_ticks = false;
        for (id, request) in candidates {
            let _guard = match &self.state {
                Some(state) => Some(state.mitigation_lock.lock().await),
                None => None,
            };
            // A stale pass stops here and before each persisted request.
            let repo = self.candidate_repo(turn)?;
            let current = match repo.get_mitigation(id).await {
                Ok(Some(mitigation))
                    if mitigation.is_active() && pop.is_none_or(|pop| mitigation.pop == pop) =>
                {
                    mitigation
                }
                Ok(_) => continue,
                Err(error) => {
                    turn.ensure()?;
                    if matches!(
                        error,
                        crate::error::PrefixdError::Standby | crate::error::PrefixdError::FenceLost
                    ) {
                        return Err(error.into());
                    }
                    if is_tick {
                        return Err(error.into());
                    }
                    failure = Some(error.into());
                    continue;
                }
            };
            if is_tick {
                if let Some(failed) = tick_failed.as_deref_mut() {
                    if failed.contains(&(current.mitigation_id, current.expires_at)) {
                        continue;
                    }
                    if current.expires_at > now {
                        continue;
                    }
                }
            }
            let request = match request {
                Some(request) => request,
                None => {
                    if current.expires_at > now {
                        continue;
                    }
                    let candidate = match self.expiry_request(&current) {
                        Ok(request) => request,
                        Err(error) => {
                            turn.ensure()?;
                            if let Some(failed) = tick_failed.as_deref_mut() {
                                failed.insert((current.mitigation_id, current.expires_at));
                            }
                            if is_tick {
                                tracing::warn!(
                                    mitigation_id = %current.mitigation_id,
                                    error = %error,
                                    "expiry tick: withdrawal request save failed; skipping row until the next pass"
                                );
                            } else {
                                failure = Some(error.into());
                            }
                            continue;
                        }
                    };
                    let sent_operation_id = candidate.operation_id;
                    let sent_requested_micros = candidate.requested_at.as_microsecond();
                    match crate::domain::persist_withdrawal_at(
                        repo.as_ref(),
                        candidate,
                        Some(&current),
                        binding,
                        now,
                        Some(turn.held()),
                    )
                    .await
                    {
                        Ok(stored) => {
                            // A deferred unban reuses its operation ID and the
                            // detector unban route can save that request after
                            // the hold deadline. Compare the request time
                            // (PostgreSQL stores microseconds) too.
                            let other_request = is_tick
                                && (stored.operation_id != sent_operation_id
                                    || stored.requested_at.as_microsecond()
                                        != sent_requested_micros);
                            if other_request {
                                continue;
                            }
                            stored
                        }
                        Err(
                            error @ (crate::error::PrefixdError::Standby
                            | crate::error::PrefixdError::FenceLost),
                        ) => {
                            return Err(error.into());
                        }
                        Err(error) => {
                            turn.ensure()?;
                            if let Some(failed) = tick_failed.as_deref_mut() {
                                failed.insert((current.mitigation_id, current.expires_at));
                            }
                            if is_tick {
                                tracing::warn!(
                                    mitigation_id = %current.mitigation_id,
                                    error = %error,
                                    "expiry tick: withdrawal request save failed; skipping row until the next pass"
                                );
                            } else {
                                failure = Some(error.into());
                            }
                            continue;
                        }
                    }
                }
            };
            let mitigation = match crate::domain::finish_withdrawal_request(
                repo.as_ref(),
                self.announcer.as_ref(),
                self.dry_run,
                &request,
                binding,
                RetryPolicy::Durable,
                self.clock().as_ref(),
                turn,
                sessions,
            )
            .await
            {
                Ok(mitigation) => mitigation,
                Err(
                    error @ (crate::error::PrefixdError::Standby
                    | crate::error::PrefixdError::FenceLost),
                ) => return Err(error.into()),
                Err(error) => {
                    turn.ensure()?;
                    tracing::warn!(mitigation_id = %request.mitigation_id, operation_id = %request.operation_id, error = %error, "withdrawal completion not confirmed");
                    failure = Some(error.into());
                    if is_tick {
                        pause_ticks = true;
                        break;
                    }
                    continue;
                }
            };
            // The completion stands; the controller that took over announces it.
            turn.ensure()?;
            if mitigation.action_type == ActionType::Blackhole
                && let Some(completed) = completed_blackholes.as_deref_mut()
            {
                completed.insert(mitigation.mitigation_id);
            }
            let message = if request.is_expiry() {
                crate::observability::metrics::MITIGATIONS_EXPIRED
                    .with_label_values(&[&mitigation.action_type.to_string(), &mitigation.pop])
                    .inc();
                WsMessage::MitigationExpired {
                    mitigation_id: mitigation.mitigation_id.to_string(),
                }
            } else {
                crate::observability::metrics::MITIGATIONS_WITHDRAWN
                    .with_label_values(&[
                        mitigation.action_type.to_string().as_str(),
                        mitigation.pop.as_str(),
                        request.withdrawn_metric_reason(),
                    ])
                    .inc();
                WsMessage::MitigationWithdrawn {
                    mitigation_id: mitigation.mitigation_id.to_string(),
                }
            };
            if let Some(tx) = &self.ws_broadcast {
                let _ = tx.send(message);
            }
            if let Some(alerting) = &self.alerting {
                let alert = crate::alerting::Alert::mitigation_ended(&mitigation, &request);
                let alerting = alerting.read().await;
                turn.ensure()?;
                alerting.notify(alert);
            }
        }
        turn.ensure()?;
        Ok(ExpiryRunOutcome {
            failure,
            pause_ticks,
        })
    }

    async fn sweep_corroborator_cache(&self) -> anyhow::Result<()> {
        // Clean expired rows from the corroborating_signals cache. The
        // repository splits the delete into unattached (per-source) vs
        // attached: only true cache misses (ingested, never matched any
        // group, timed out) charge `CORROBORATOR_EXPIRED_TOTAL{source}`.
        // Attached rows are GC'd silently — their audit trail already
        // lives on signal_group_events.
        //
        // After the sweep we also refresh `CORROBORATOR_CACHE_SIZE{source}`
        // so operators can alert on caches growing without bound.
        let now = jiff::Timestamp::now();
        let stats = self
            .pass_repo()?
            .delete_expired_corroborating_signals(now)
            .await?;
        let unattached_total = stats.unattached_total();
        let total = unattached_total + stats.attached_expired;
        if total == crate::db::EXPIRY_BATCH as u64 {
            tracing::info!(
                unattached_expired = unattached_total,
                attached_expired = stats.attached_expired,
                "swept full batch of expired corroborating signals from cache"
            );
        }
        for (source, count) in &stats.unattached_expired {
            crate::observability::metrics::CORROBORATOR_EXPIRED_TOTAL
                .with_label_values(&[source.as_str()])
                .inc_by(*count as f64);
        }

        // Refresh the cache_size gauge: zero out previous values for
        // sources that no longer have rows, then set per-source counts.
        let by_source = self
            .pass_repo()?
            .count_cached_corroborators_by_source(now)
            .await?;
        let live_sources: std::collections::HashSet<String> =
            by_source.iter().map(|(s, _)| s.clone()).collect();
        let mut last = self.last_cache_sources.lock().await;
        for stale in last.difference(&live_sources) {
            crate::observability::metrics::CORROBORATOR_CACHE_SIZE
                .with_label_values(&[stale.as_str()])
                .set(0.0);
        }
        for (source, count) in &by_source {
            crate::observability::metrics::CORROBORATOR_CACHE_SIZE
                .with_label_values(&[source.as_str()])
                .set(*count as f64);
        }
        *last = live_sources;
        Ok(())
    }

    /// ADR 022: re-compute and persist `derived_confidence` on every open
    /// signal group using the configured exponential half-life. Skipped
    /// when correlation config / playbooks aren't wired (e.g. in tests)
    /// or when decay is disabled (`half_life_seconds == 0`).
    ///
    /// Enforces one-shot `corroboration_met` semantics: a group whose
    /// flag is already true is never flipped back to false by decay,
    /// even if its decayed confidence drops below threshold. Decay only
    /// affects the stored value.
    async fn refresh_decayed_confidence(&self) -> anyhow::Result<()> {
        let Some(state) = self.state.as_ref() else {
            return Ok(());
        };

        let cfg = state.correlation_config.read().await.clone();
        if cfg.confidence_decay_half_life_seconds == 0 {
            return Ok(());
        }

        let groups = self.pass_repo()?.list_open_signal_groups().await?;
        if groups.is_empty() {
            crate::observability::metrics::SIGNAL_GROUP_DECAY_REFRESHES_TOTAL.inc();
            return Ok(());
        }

        let playbooks = state.playbooks.read().await.clone();
        let now = jiff::Timestamp::now();

        for group in groups {
            let events = self
                .pass_repo()?
                .list_signal_group_events(group.group_id)
                .await?;
            if events.is_empty() {
                continue;
            }

            let resolved_playbook = group
                .playbook_name
                .as_deref()
                .and_then(|name| playbooks.enforced_named(name));
            let override_ = resolved_playbook.and_then(|p| p.correlation.as_ref());
            let half_life = cfg.effective_decay_half_life(override_);
            if half_life == 0 {
                continue;
            }

            let triples: Vec<crate::correlation::ConfidenceTriple> = events
                .iter()
                .map(|e| (e.confidence, e.source_weight, e.ingested_at))
                .collect();
            let new_derived =
                CorrelationEngine::compute_derived_confidence_decayed(&triples, now, half_life);

            // Skip rewrite when nothing meaningful changed (avoids
            // churning the row + WAL on idle groups).
            if (new_derived - group.derived_confidence).abs() < 0.0005 {
                continue;
            }

            let mut updated = group;
            updated.derived_confidence = new_derived;
            // corroboration_met is sticky once true (ADR 022); the field
            // is left as-is. source_count is unaffected by decay.
            self.repo.update_signal_group(&updated, None).await?;
        }

        crate::observability::metrics::SIGNAL_GROUP_DECAY_REFRESHES_TOTAL.inc();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn sync_announcements(&self) -> anyhow::Result<()> {
        let turn = self.fence.begin_turn()?;
        self.sync_announcements_with(&turn, false, &mut false, &mut None, None)
            .await
    }

    /// FlowSpec desired set against the local rule view. `readd` re-adds every
    /// leased rule even when present; `readd_failed` reports whether it completed.
    async fn sync_announcements_with(
        &self,
        turn: &Turn,
        readd: bool,
        readd_failed: &mut bool,
        unknowns: &mut Option<late_add::Snapshot>,
        mut expiry: Option<&mut PassExpiry<'_>>,
    ) -> anyhow::Result<()> {
        use crate::observability::metrics::{LEASE_READDS, RECONCILIATION_REPAIRS};
        use std::collections::{HashMap, HashSet};

        let binding = self.verified_speaker_binding()?;
        let mut snapshot = binding
            .filter(|_| !self.dry_run && matches!(self.announcer.backend(), "rustbgpd" | "mock"))
            .map(late_add::Snapshot::new);
        // An unreadable withdrawal ledger cannot safely authorize a repair.
        let pop = self.owning_pop();
        let pending = self.pass_repo()?.pending_withdrawals(pop).await?;
        turn.ensure()?;
        let pending_keys = pending_ownership_keys(&pending)?;
        let mut active = self.pass_repo()?.active_mitigation_inventory(pop).await?;
        turn.ensure()?;
        active.retain(|mitigation| {
            mitigation.is_active() && pop.is_none_or(|pop| mitigation.pop == pop)
        });
        // Pending and expired siblings still make ownership ambiguous.
        let mut owner_counts = HashMap::<String, usize>::new();
        for mitigation in &active {
            *owner_counts
                .entry(MitigationRoute::of(mitigation).ownership_key())
                .or_default() += 1;
        }
        active.retain(|mitigation| {
            mitigation.is_active() && pop.is_none_or(|pop| mitigation.pop == pop)
        });

        {
            use std::collections::HashMap;
            let mut counts: HashMap<(String, String), f64> = HashMap::new();
            // A scoped loop always reports its POP, including zero; an
            // unscoped loop reports each mitigation POP it saw.
            let mut by_pop: HashMap<&str, f64> = pop.map(|pop| (pop, 0.0)).into_iter().collect();
            let mut flowspec_families = [0.0; 4];
            for m in &active {
                if m.action_type != ActionType::Blackhole {
                    let nlri = crate::domain::FlowSpecNlri::from(&m.match_criteria);
                    let family = match (nlri.scope.is_some(), nlri.ip_version()) {
                        (false, crate::domain::IpVersion::V4) => 0,
                        (false, crate::domain::IpVersion::V6) => 1,
                        (true, crate::domain::IpVersion::V4) => 2,
                        (true, crate::domain::IpVersion::V6) => 3,
                    };
                    flowspec_families[family] += 1.0;
                }
                *counts
                    .entry((m.action_type.to_string(), m.pop.clone()))
                    .or_default() += 1.0;
                *by_pop.entry(m.pop.as_str()).or_default() += 1.0;
            }
            crate::observability::metrics::RECONCILIATION_ACTIVE_COUNT.reset();
            for (pop, count) in &by_pop {
                crate::observability::metrics::RECONCILIATION_ACTIVE_COUNT
                    .with_label_values(&[pop])
                    .set(*count);
            }
            // Desired active intent, including simulations; this is not installed-state evidence.
            crate::observability::metrics::FLOWSPEC_ACTIVE_BY_FAMILY.reset();
            for (family, count) in [
                "ipv4_flowspec",
                "ipv6_flowspec",
                "l3vpn_ipv4_flowspec",
                "l3vpn_ipv6_flowspec",
            ]
            .into_iter()
            .zip(flowspec_families)
            {
                crate::observability::metrics::FLOWSPEC_ACTIVE_BY_FAMILY
                    .with_label_values(&[family])
                    .set(count);
            }
            crate::observability::metrics::MITIGATIONS_ACTIVE.reset();
            for ((action_type, pop), count) in &counts {
                crate::observability::metrics::MITIGATIONS_ACTIVE
                    .with_label_values(&[action_type, pop])
                    .set(*count);
            }
        }

        let now = self.clock().now();
        // Simulations are never desired speaker state, even after a mode switch.
        // Blackholes reconcile in their own stage against their own read.
        active.retain(|mitigation| {
            mitigation.action_type != ActionType::Blackhole
                && !mitigation.is_dry_run_origin()
                && mitigation.expires_at > now
                && !pending_keys.contains(&MitigationRoute::of(mitigation).ownership_key())
        });

        let Some(reader) = self.announcer.reader() else {
            tracing::debug!(
                backend = self.announcer.backend(),
                "rule observation unsupported; repair skipped"
            );
            *readd_failed = false;
            return Ok(());
        };
        let announced = reader.list_active().await?;
        turn.ensure()?;
        // Our live rule while no generation is held is renewed by nothing, such
        // as an add whose reply was lost: re-add to learn the generation.
        let readd = readd
            || self.lease().is_some_and(|lease| {
                lease.generation().is_none()
                    && announced.iter().any(|rule| rule.owner == lease.owner())
            });
        *readd_failed = readd;
        let mut announced_actions = HashMap::new();
        // Complete validation precedes every repair, including unknown local rows.
        for rule in &announced {
            let action = wire_action(rule)?;
            let targets = wire_route_targets(rule)?;
            anyhow::ensure!(
                announced_actions
                    .insert(rule.nlri_hash(), (rule, action, targets))
                    .is_none(),
                "speaker inventory has multiple local rules for one NLRI"
            );
        }

        // Upsert only uniquely owned missing or differing-attribute intent.
        let mut failures = RepairFailures::default();
        for candidate in &active {
            if let Some(pass_expiry) = expiry.as_mut() {
                self.expire_between_repairs(pass_expiry).await?;
            }
            let forced = readd && !candidate.action_params.injection_owner.is_empty();
            let mut fail = |error| failures.record(turn, forced, error);
            // A non-FlowSpec row fails its own repair; other rows still repair.
            let candidate_rule = match self.build_flowspec_rule(candidate) {
                Ok(rule) => rule,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            let key = ownership_key(&candidate_rule);
            let nlri_hash = candidate_rule.nlri_hash();
            let destination_prefix = candidate_rule
                .nlri
                .dst_prefix
                .parse::<ipnet::IpNet>()
                .ok()
                .filter(|prefix| prefix.prefix_len() < prefix.max_prefix_len());
            if owner_counts[&key] != 1 {
                tracing::warn!(mitigation_id = %candidate.mitigation_id,
                    "announcement repair blocked by multiple active owners");
                fail(crate::error::PrefixdError::conflict(
                    crate::error::ConflictCause::ActiveMitigation,
                    "FlowSpec rule has multiple active owners",
                ))?;
                continue;
            }
            let action = match wire_action(&candidate_rule) {
                Ok(action) => action,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            let targets = match wire_route_targets(&candidate_rule) {
                Ok(targets) => targets,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            let source_only = candidate_rule.nlri.dst_prefix.is_empty();

            if let Some((observed, observed_action, observed_targets)) =
                announced_actions.get(&nlri_hash)
            {
                match self
                    .announcer
                    .matches_nlri(&candidate_rule.nlri, &observed.nlri)
                {
                    Ok(true) => {}
                    Ok(false) => {
                        fail(crate::error::PrefixdError::conflict(
                            crate::error::ConflictCause::ActiveMitigation,
                            "observed FlowSpec match differs from the saved backend match",
                        ))?;
                        continue;
                    }
                    Err(error) => {
                        fail(error)?;
                        continue;
                    }
                }
                // Another owner's rule, or an unowned one where ours is leased, is never touched.
                if observed.owner != candidate_rule.owner {
                    fail(crate::error::PrefixdError::InjectionOwnerMismatch {
                        reason: if observed.owner.is_empty() {
                            crate::error::InjectionRefusalReason::KeyUnowned
                        } else {
                            crate::error::InjectionRefusalReason::OwnerMismatch
                        },
                        message: format!(
                            "FlowSpec rule for {} has a different injection owner",
                            candidate_rule.nlri.dst_prefix
                        ),
                    })?;
                    continue;
                }
                if !forced
                    && observed_action == &action
                    && observed_targets == &targets
                    && destination_prefix.is_none()
                    && !source_only
                {
                    continue;
                }
            }
            let _guard = match &self.state {
                Some(state) => Some(state.mitigation_lock.lock().await),
                None => None,
            };
            let repo = self.candidate_repo(turn)?;
            // Read pending withdrawals before the mitigation. If a completion
            // commits between the two reads, seeing the pending row first blocks
            // the add; if it was already complete, the later mitigation read sees
            // its terminal state.
            let pending = match repo.pending_withdrawals(pop).await {
                Ok(pending) => pending,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            let mitigation = match repo.get_mitigation(candidate.mitigation_id).await {
                Ok(Some(mitigation))
                    if mitigation.mitigation_id == candidate.mitigation_id
                        && mitigation.pop == candidate.pop
                        && mitigation.is_active()
                        && mitigation.expires_at > self.clock().now()
                        && pop.is_none_or(|pop| mitigation.pop == pop) =>
                {
                    mitigation
                }
                Ok(_) => continue,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            let rule = match self.build_flowspec_rule(&mitigation) {
                Ok(rule) => rule,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            if rule.nlri_hash() != nlri_hash {
                continue;
            }
            match self
                .announcer
                .matches_nlri(&candidate_rule.nlri, &rule.nlri)
            {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            }
            match blocked_by_pending(&pending, &mitigation, &key) {
                Ok(true) => continue,
                Ok(false) => turn.ensure()?,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            }
            let action = match wire_action(&rule) {
                Ok(action) => action,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            self.verified_speaker_binding()?;
            if mitigation.expires_at <= self.clock().now() {
                continue;
            }
            if source_only {
                let Some(state) = &self.state else {
                    fail(crate::error::PrefixdError::conflict(
                        crate::error::ConflictCause::SourceScope,
                        "source-only repair requires current scope and source protection policy",
                    ))?;
                    continue;
                };
                let Some(source) = rule.nlri.src_prefix.as_deref() else {
                    fail(crate::error::PrefixdError::InvalidRequest(
                        "source-only repair requires a source prefix".into(),
                    ))?;
                    continue;
                };
                let safelisted = match repo.is_safelisted(source).await {
                    Ok(safelisted) => safelisted,
                    Err(error) => {
                        fail(error)?;
                        continue;
                    }
                };
                let remaining = mitigation.expires_at - self.clock().now();
                let minimum = state.settings.timers.min_ttl_seconds;
                // Admission's minimum TTL does not shorten an already-running rule.
                let ttl_seconds = u32::try_from((remaining.as_millis() + 999) / 1000)
                    .unwrap_or(u32::MAX)
                    .max(minimum);
                let intent = crate::domain::MitigationIntent {
                    event_id: mitigation.last_event_id,
                    customer_id: mitigation.customer_id.clone(),
                    service_id: mitigation.service_id.clone(),
                    pop: mitigation.pop.clone(),
                    match_criteria: mitigation.match_criteria.clone(),
                    action_type: mitigation.action_type,
                    action_params: mitigation.action_params.clone(),
                    ttl_seconds,
                    reason: mitigation.reason.clone(),

                    unban_hold_seconds: 0,
                };
                let validation = if safelisted {
                    Err(crate::error::PrefixdError::InvalidRequest(
                        "source prefix is safelisted".into(),
                    ))
                } else {
                    match crate::guardrails::validate_source_only(state, &intent).await {
                        Ok(()) => crate::guardrails::Guardrails::with_timers(
                            state.settings.guardrails.clone(),
                            state.settings.quotas.clone(),
                            &state.settings.timers,
                        )
                        .validate_rule(&intent, false),
                        Err(error) => Err(error),
                    }
                };
                if let Err(error) = validation {
                    if !matches!(
                        error,
                        crate::error::PrefixdError::InvalidRequest(_)
                            | crate::error::PrefixdError::GuardrailViolation(_)
                    ) {
                        fail(error)?;
                        continue;
                    }
                    if self.dry_run {
                        continue;
                    }
                    if let Err(error) = self
                        .withdraw_unsafe_rule(
                            repo.as_ref(),
                            &mitigation,
                            "source-safety-recheck",
                            format!("source-only rule no longer passes source protection: {error}"),
                            turn,
                            None,
                        )
                        .await
                    {
                        fail(error)?;
                    }
                    continue;
                }
            }
            // Hosts keep their existing admission policy. Non-host rules need
            // fresh whole-prefix ownership and overlap safety, even when the
            // speaker already has the desired action. The lifecycle mutex
            // serializes safelist insertion and inventory replacement.
            if let Some(destination) = destination_prefix {
                let safelisted = match repo.is_safelisted(&destination.to_string()).await {
                    Ok(safelisted) => safelisted,
                    Err(error) => {
                        fail(error)?;
                        continue;
                    }
                };
                let ownership_lost = if safelisted {
                    false
                } else if let Some(state) = &self.state {
                    // Invalid inventory is not a definite loss of ownership:
                    // keep the rule and report the repair error.
                    let owner = match state.inventory.read().await.lookup_prefix(&destination) {
                        Ok(owner) => owner,
                        Err(error) => {
                            fail(error)?;
                            continue;
                        }
                    };
                    owner.is_none_or(|owner| {
                        mitigation.customer_id.as_deref() != Some(owner.customer_id.as_str())
                    })
                } else {
                    fail(crate::error::PrefixdError::conflict(
                        crate::error::ConflictCause::OwnershipChanged,
                        "destination prefix repair requires current customer inventory",
                    ))?;
                    continue;
                };
                if safelisted || ownership_lost {
                    if self.dry_run {
                        continue;
                    }
                    let (actor, reason) = if safelisted {
                        (
                            crate::domain::SAFELIST_RECHECK_ACTOR,
                            crate::domain::SAFELISTED_AFTER_ADMISSION,
                        )
                    } else {
                        (
                            "inventory-recheck",
                            "destination prefix ownership changed after admission",
                        )
                    };
                    if let Err(error) = self
                        .withdraw_unsafe_rule(
                            repo.as_ref(),
                            &mitigation,
                            actor,
                            reason.into(),
                            turn,
                            None,
                        )
                        .await
                    {
                        tracing::error!(mitigation_id = %mitigation.mitigation_id, error = %error, "failed to withdraw destination prefix after safety recheck");
                        fail(error)?;
                    }
                    continue;
                }
            }
            // The rechecks above read the database. The speaker checks both again
            // before each attempt; an expired rule is left to expiry.
            turn.ensure()?;
            if mitigation.expires_at <= self.clock().now() {
                continue;
            }
            let targets = match wire_route_targets(&rule) {
                Ok(targets) => targets,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            let observed = announced_actions
                .get(&nlri_hash)
                .map(|(_, action, targets)| (action, targets));
            // A forced re-add of a rule this pass did not read back as wanted,
            // as after a speaker restart, is still a repair.
            let held = observed == Some((&action, &targets));
            if forced || !held {
                let (reason, attempts) = if held {
                    ("lease re-add", &LEASE_READDS)
                } else if observed.is_some() {
                    ("action_drift", &RECONCILIATION_REPAIRS)
                } else {
                    ("missing", &RECONCILIATION_REPAIRS)
                };
                if held {
                    tracing::info!(mitigation_id = %mitigation.mitigation_id,
                        nlri_hash = %rule.nlri_hash(), reason, "re-adding leased FlowSpec rule");
                } else {
                    tracing::warn!(mitigation_id = %mitigation.mitigation_id,
                        nlri_hash = %rule.nlri_hash(), reason, "repairing local announcement");
                }

                if !self.dry_run {
                    let start = std::time::Instant::now();
                    let clock = self.clock();
                    let announced = match self.announcer.match_support().require(&rule.nlri) {
                        Ok(()) => {
                            crate::domain::announce_flowspec(
                                self.announcer.as_ref(),
                                &rule,
                                self.lease(),
                                RetryPolicy::Durable,
                                AddAuth::new(turn, mitigation.expires_at, clock.as_ref()),
                            )
                            .await
                        }
                        Err(error) => Err(error),
                    };
                    if let Err(e) = announced {
                        turn.ensure()?;
                        attempts.with_label_values(&["error"]).inc();
                        tracing::error!(
                            mitigation_id = %mitigation.mitigation_id,
                            error = %e,
                            "failed to re-announce"
                        );
                        fail(e)?;
                    } else {
                        let backend =
                            crate::observability::metrics::backend_label(self.announcer.backend());
                        attempts.with_label_values(&["success"]).inc();
                        crate::observability::metrics::ANNOUNCEMENTS_TOTAL
                            .with_label_values(&[backend, "announced"])
                            .inc();
                        crate::observability::metrics::ANNOUNCEMENTS_LATENCY
                            .with_label_values(&[backend])
                            .observe(start.elapsed().as_secs_f64());
                    }
                }
            }
        }

        turn.ensure()?;
        *readd_failed = failures.forced;
        // Alert on unknown routes (routes in BGP not tracked by us), including
        // another injection owner's rule at a desired key.
        let desired_hashes: HashSet<_> = active
            .iter()
            .filter_map(|m| self.build_flowspec_rule(m).ok())
            .map(|rule| (rule.nlri_hash(), rule.owner))
            .collect();

        let mut unknown = 0.0;
        for rule in announced {
            let identity = (rule.nlri_hash(), rule.owner.clone());
            if !desired_hashes.contains(&identity) {
                let hash = identity.0;
                unknown += 1.0;
                tracing::warn!(
                    nlri_hash = %hash,
                    dst_prefix = %rule.nlri.dst_prefix,
                    routing_scope = ?rule.nlri.scope,
                    route_targets = ?rule.route_targets,
                    "unknown route in BGP RIB"
                );
                if let Some(batch) = &mut snapshot
                    && rule.owner == batch.owner
                {
                    let key = ownership_key(&rule);
                    if !owner_counts.contains_key(&key) && !pending_keys.contains(&key) {
                        batch.rules.insert(hash, rule);
                    }
                }
            }
        }
        *unknowns = snapshot;
        crate::observability::metrics::UNKNOWN_LOCAL_ROUTES
            .with_label_values(&["flowspec"])
            .set(unknown);

        match failures.last {
            Some(error) => Err(error.into()),
            None => Ok(()),
        }
    }

    /// Blackhole desired set against retained local intent (ADR 027 §5). It is a
    /// separate stage, so a failed blackhole read never stops FlowSpec repair or
    /// the reverse. Unknown and unrecognized routes are reported, never touched.
    /// `readd` re-adds every leased route even when present; `readd_failed`
    /// reports whether it completed.
    /// `observe` receives the active enforced blackholes once they are known.
    async fn sync_blackholes_with(
        &self,
        turn: &Turn,
        readd: &mut bool,
        readd_failed: &mut bool,
        observe: &mut Option<Vec<ObservedBlackhole>>,
        mut expiry: Option<&mut PassExpiry<'_>>,
    ) -> anyhow::Result<()> {
        use crate::observability::metrics::{LEASE_READDS, RECONCILIATION_REPAIRS};
        use std::collections::{HashMap, HashSet};

        self.verified_speaker_binding()?;
        let pop = self.owning_pop();
        let pending = self.pass_repo()?.pending_withdrawals(pop).await?;
        turn.ensure()?;
        let pending_keys = pending_ownership_keys(&pending)?;
        // The ledger: every enforced-origin row of this POP and pending blackhole deletions.
        let mut owned: HashSet<String> = pending
            .iter()
            .filter(|request| request.rule_kind == ActionType::Blackhole.as_str())
            .map(|request| request.nlri_hash.clone())
            .collect();
        let mut owner_counts = HashMap::<String, usize>::new();
        let mut desired = Vec::new();
        let now = self.clock().now();
        let active_inventory = self.pass_repo()?.active_mitigation_inventory(pop).await?;
        turn.ensure()?;
        for mitigation in active_inventory {
            if mitigation.action_type != ActionType::Blackhole
                || mitigation.is_dry_run_origin()
                || pop.is_some_and(|pop| mitigation.pop != pop)
            {
                continue;
            }
            let key = MitigationRoute::of(&mitigation).ownership_key();
            owned.insert(key.clone());
            *owner_counts.entry(key.clone()).or_default() += 1;
            if mitigation.is_active() && mitigation.expires_at > now && !pending_keys.contains(&key)
            {
                desired.push((key, mitigation));
            }
        }
        // A row without a usable frozen route fails its own repair below.
        *observe = Some(
            desired
                .iter()
                .filter_map(|(_, mitigation)| {
                    crate::domain::blackhole_rule(mitigation)
                        .ok()
                        .map(|rule| ObservedBlackhole {
                            id: mitigation.mitigation_id,
                            prefix: rule.prefix,
                            row: Some(ObservedRow {
                                updated_at: mitigation.updated_at,
                                upstreams: mitigation.upstreams.clone(),
                                local: LocalRoute::Unread,
                            }),
                        })
                })
                .collect(),
        );
        let enabled = self
            .state
            .as_ref()
            .is_some_and(|state| state.settings.blackhole.enabled);
        let Some(speaker) = self.announcer.blackhole() else {
            anyhow::ensure!(
                desired.is_empty(),
                "blackhole intent needs a blackhole-capable speaker"
            );
            // Nothing leased to re-add, so no re-add stays pending.
            *readd_failed = false;
            return Ok(());
        };
        if owned.is_empty() && !enabled {
            *readd_failed = false;
            return Ok(());
        }
        let lease = self.lease();
        let our_owner = lease.map_or("", crate::domain::LeaseKeeper::owner);
        // A failed or partial read is an error: no repair and no unknown-route verdicts.
        let inventory = speaker.list_blackholes().await?;
        turn.ensure()?;
        for row in observe.iter_mut().flatten() {
            let wanted = (desired.iter())
                .find(|(_, mitigation)| mitigation.mitigation_id == row.id)
                .and_then(|(_, mitigation)| {
                    crate::domain::blackhole_rule(mitigation).ok()?.route().ok()
                });
            let at_prefix = |route: &crate::bgp::BlackholeRoute| route.prefix() == row.prefix;
            let local = if wanted.is_some_and(|wanted| inventory.routes.contains(&wanted)) {
                LocalRoute::Same
            } else if inventory
                .routes
                .iter()
                .chain((inventory.expired.iter()).filter(|route| route.owner() != our_owner))
                .any(at_prefix)
                || (inventory.unrecognized.iter()).any(|other| other.prefix == row.prefix)
            {
                LocalRoute::Different
            } else {
                LocalRoute::Missing
            };
            if let Some(row) = &mut row.row {
                row.local = local;
            }
        }
        // Our row with no time left is lost intent: re-add everything leased.
        if !our_owner.is_empty()
            && inventory
                .expired
                .iter()
                .any(|route| route.owner() == our_owner)
        {
            tracing::warn!(
                owner = our_owner,
                "speaker reports an expired injection lease; re-adding all active leased intent"
            );
            *readd = true;
        }
        // Our live row while no generation is held is renewed by nothing, such
        // as an add whose reply was lost: re-add to learn the generation.
        if lease.is_some_and(|lease| lease.generation().is_none())
            && inventory
                .routes
                .iter()
                .any(|route| route.owner() == our_owner)
        {
            *readd = true;
        }
        *readd_failed = *readd;
        let identity =
            |prefix: &ipnet::IpNet| crate::domain::blackhole_identity(&prefix.to_string());
        let mut failures = RepairFailures::default();
        let mut complete = true;
        let mut unknown = 0.0;
        let mut orphan_read_timed_out = false;
        for route in &inventory.routes {
            if orphan_read_timed_out {
                continue;
            }
            // Another owner's row is reported, never modified, even at a key we hold.
            let ours = route.owner().is_empty() || route.owner() == our_owner;
            if ours && owned.contains(&identity(&route.prefix())) {
                continue;
            }
            if !ours {
                unknown += 1.0;
                tracing::warn!(prefix = %route.prefix(), owner = route.owner(),
                    "blackhole route of another injection owner; left untouched");
                continue;
            }
            match self.withdraw_orphan(speaker, route, pop, turn).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(prefix = %route.prefix(), error = %error, "orphan check, deletion or audit failed");
                    let timed_out = matches!(error, crate::error::PrefixdError::BgpReadTimeout(_));
                    failures.record(turn, false, error)?;
                    complete = false;
                    if timed_out {
                        orphan_read_timed_out = true;
                    }
                    continue;
                }
            }
            unknown += 1.0;
            tracing::warn!(prefix = %route.prefix(), "unknown blackhole route in local RIB; left untouched");
        }
        for row in &inventory.unrecognized {
            unknown += 1.0;
            tracing::warn!(prefix = %row.prefix, reason = row.reason,
                "unrecognized local unicast route; left untouched");
        }
        turn.ensure()?;
        if complete {
            crate::observability::metrics::UNKNOWN_LOCAL_ROUTES
                .with_label_values(&["blackhole"])
                .set(unknown);
        }

        for (key, candidate) in &desired {
            if let Some(pass_expiry) = expiry.as_mut() {
                self.expire_between_repairs(pass_expiry).await?;
            }
            let forced = *readd
                && candidate
                    .action_params
                    .blackhole
                    .as_ref()
                    .is_some_and(|rule| !rule.owner.is_empty());
            let mut fail = |error| failures.record(turn, forced, error);
            // A row without a usable frozen route fails its own repair; others continue.
            let (rule, wanted) = match crate::domain::blackhole_rule(candidate)
                .and_then(|rule| Ok((rule.route()?, rule)))
            {
                Ok((route, rule)) => (rule, route),
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            if owner_counts[key] != 1 {
                fail(crate::error::PrefixdError::conflict(
                    crate::error::ConflictCause::ActiveMitigation,
                    "blackhole route has multiple active owners",
                ))?;
                continue;
            }
            // An unrecognized row may hold the same key; it is never overwritten.
            if inventory
                .unrecognized
                .iter()
                .any(|row| row.prefix == rule.prefix)
            {
                fail(crate::error::PrefixdError::conflict(
                    crate::error::ConflictCause::UntrackedRoute,
                    format!(
                        "unrecognized local route at desired blackhole {}",
                        rule.prefix
                    ),
                ))?;
                continue;
            }
            // A present route is withdrawn once its victim is safelisted, for
            // entries seeded from configuration or written to the database
            // directly. A failed lookup takes no action. A full leased re-add
            // treats every leased route as missing.

            let present = !forced && inventory.routes.contains(&wanted);
            if present {
                match self
                    .pass_repo()?
                    .is_safelisted(&rule.prefix.addr().to_string())
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        fail(error)?;
                        continue;
                    }
                }
            }
            let _guard = match &self.state {
                Some(state) => Some(state.mitigation_lock.lock().await),
                None => None,
            };
            let repo = self.candidate_repo(turn)?;
            // Read pending withdrawals before the mitigation. If a completion
            // commits between the two reads, seeing the pending row first blocks
            // the add; if it was already complete, the later mitigation read sees
            // its terminal state.
            let pending = match repo.pending_withdrawals(pop).await {
                Ok(pending) => pending,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            let mitigation = match repo.get_mitigation(candidate.mitigation_id).await {
                Ok(Some(mitigation))
                    if mitigation.pop == candidate.pop
                        && mitigation.is_active()
                        && mitigation.expires_at > self.clock().now()
                        && !mitigation.is_dry_run_origin()
                        && pop.is_none_or(|pop| mitigation.pop == pop) =>
                {
                    mitigation
                }
                Ok(_) => continue,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            // The frozen route, never the current configuration.
            if crate::domain::blackhole_rule(&mitigation).ok().as_ref() != Some(&rule) {
                continue;
            }
            match blocked_by_pending(&pending, &mitigation, key) {
                Ok(true) => continue,
                Ok(false) => turn.ensure()?,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            }
            self.verified_speaker_binding()?;
            // As for FlowSpec: forced, but not read back as wanted, is a repair.
            let held = inventory.routes.contains(&wanted);
            let (reason, attempts) = if held {
                ("lease re-add", &LEASE_READDS)
            } else if inventory
                .routes
                .iter()
                .any(|route| route.prefix() == rule.prefix)
            {
                ("drift", &RECONCILIATION_REPAIRS)
            } else {
                ("missing", &RECONCILIATION_REPAIRS)
            };
            let log_repair = || {
                if held {
                    tracing::info!(mitigation_id = %mitigation.mitigation_id, prefix = %rule.prefix,
                        reason, "re-adding leased blackhole route");
                } else {
                    tracing::warn!(mitigation_id = %mitigation.mitigation_id, prefix = %rule.prefix,
                        reason, "repairing local blackhole route");
                }
            };
            if self.dry_run {
                // Match the pre-budget dry-run path: report the repair without
                // counting an attempt or sending a route.
                if !present {
                    log_repair();
                }
                continue;
            }
            // The pre-lock filter is not authority to delete: the entry may have gone away.
            let protected = match repo.is_safelisted(&rule.prefix.addr().to_string()).await {
                Ok(value) => value,
                Err(error) => {
                    fail(error)?;
                    continue;
                }
            };
            turn.ensure()?;
            if protected {
                match self
                    .withdraw_unsafe_rule(
                        repo.as_ref(),
                        &mitigation,
                        crate::domain::SAFELIST_RECHECK_ACTOR,
                        crate::domain::SAFELISTED_AFTER_ADMISSION.into(),
                        turn,
                        expiry.as_ref().and_then(|pass| pass.sessions.as_ref()),
                    )
                    .await
                {
                    Ok(()) => {
                        if let Some(pass_expiry) = expiry.as_mut() {
                            pass_expiry
                                .completed_blackholes
                                .insert(mitigation.mitigation_id);
                        }
                    }
                    Err(error) => {
                        tracing::error!(mitigation_id = %mitigation.mitigation_id, error = %error, "failed to withdraw safelisted blackhole route");
                        fail(error)?;
                    }
                }
                continue;
            }
            if present {
                continue;
            }
            log_repair();
            match crate::domain::add_checked_blackhole(
                repo.as_ref(),
                self.announcer.as_ref(),
                &mitigation,
                &rule,
                &wanted,
                lease,
                RetryPolicy::Durable,
                self.clock().as_ref(),
                turn,
            )
            .await
            {
                Ok(Some(outcome)) => {
                    turn.ensure()?;
                    attempts.with_label_values(&["success"]).inc();
                    // As at admission (ADR 027 §5): an unleased replace overwrote
                    // a different local route at the prefix. Leased adds refuse
                    // another owner's route, so their replace is our own.
                    if rule.owner.is_empty() && outcome == crate::bgp::AddOutcome::Replaced {
                        crate::observability::metrics::BLACKHOLE_REPLACED
                            .with_label_values(&[&mitigation.pop])
                            .inc();
                        tracing::error!(mitigation_id = %mitigation.mitigation_id, prefix = %rule.prefix,
                            "blackhole repair replaced a different local route at the prefix");
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    turn.ensure()?;
                    attempts.with_label_values(&["error"]).inc();
                    tracing::error!(mitigation_id = %mitigation.mitigation_id, error = %error,
                        "failed to re-announce blackhole route");
                    fail(error)?;
                }
            }
        }
        // A partial re-add stays pending, so the next pass re-adds everything again.
        turn.ensure()?;
        *readd_failed = failures.forced;
        match failures.last {
            Some(error) => Err(error.into()),
            None => Ok(()),
        }
    }

    async fn notify_withdrawn(
        &self,
        withdrawn: &Mitigation,
        request: &WithdrawalRequest,
        turn: &Turn,
    ) {
        if turn.ensure().is_err() {
            return;
        }
        if let Some(tx) = &self.ws_broadcast {
            let _ = tx.send(WsMessage::MitigationWithdrawn {
                mitigation_id: withdrawn.mitigation_id.to_string(),
            });
        }
        if let Some(alerting) = &self.alerting {
            let alerting = alerting.read().await;
            if turn.ensure().is_ok() {
                alerting.notify(crate::alerting::Alert::mitigation_ended(withdrawn, request));
            }
        }
    }

    /// Withdraws a local route that prefixd left behind (ADR 027): it exactly
    /// matches the frozen, unleased route of a terminal, enforced-origin
    /// blackhole row of this POP, and no live row or pending withdrawal holds its
    /// key. For example, an enforced blackhole withdrawn locally while the
    /// controller ran in dry-run. Overdue live rows are not orphans:
    /// `expire_mitigations` withdraws them through the immutable path first.
    /// Returns false, sending nothing, for every other route.
    async fn withdraw_orphan(
        &self,
        speaker: &dyn crate::bgp::BlackholeSpeaker,
        route: &crate::bgp::BlackholeRoute,
        pop: Option<&str>,
        turn: &Turn,
    ) -> crate::error::Result<bool> {
        if self.dry_run {
            return Ok(false);
        }
        let _guard = match &self.state {
            Some(state) => Some(state.mitigation_lock.lock().await),
            None => None,
        };
        let repo = self.candidate_repo(turn)?;
        // Fresh ledger checks under the lifecycle mutex.
        let key = crate::domain::blackhole_identity(&route.prefix().to_string());
        let pending = repo.pending_withdrawals(pop).await?;
        if pending_ownership_keys(&pending)?.contains(&key)
            || repo
                .active_mitigation_inventory(pop)
                .await?
                .iter()
                .any(|live| MitigationRoute::of(live).ownership_key() == key)
        {
            return Ok(false);
        }
        // ponytail: the newest 100 rows for the victim; an older match is only reported.
        let history = repo
            .list_mitigations_by_ip(&route.prefix().addr().to_string(), 100)
            .await?;
        let Some(row) = history.into_iter().find(|row| {
            pop.is_none_or(|pop| row.pop == pop) && crate::domain::is_terminal_leftover(row, route)
        }) else {
            return Ok(false);
        };
        self.verified_speaker_binding()?;
        turn.ensure()?;
        match speaker.read_blackhole_bounded(route).await? {
            crate::bgp::BlackholeRouteRead::Same => {}
            crate::bgp::BlackholeRouteRead::Absent => return Ok(true),
            crate::bgp::BlackholeRouteRead::Changed
            | crate::bgp::BlackholeRouteRead::Foreign
            | crate::bgp::BlackholeRouteRead::Expired
            | crate::bgp::BlackholeRouteRead::Ambiguous => return Ok(false),
        }
        self.verified_speaker_binding()?;
        turn.ensure()?;
        let deleted = speaker
            .withdraw_blackhole(&route.prefix(), route.owner(), turn)
            .await;
        turn.ensure()?;
        deleted?;
        tracing::warn!(mitigation_id = %row.mitigation_id, prefix = %route.prefix(),
            "withdrew blackhole route orphaned after controller downtime");
        let communities: Vec<String> = route
            .communities()
            .iter()
            .map(|community| format!("{}:{}", community >> 16, community & 0xFFFF))
            .collect();
        let large_communities = crate::domain::public_large_communities(
            route.large_communities(),
            row.upstreams.as_ref(),
        );
        let audit = crate::observability::AuditEntry::new(
            crate::observability::ActorType::System,
            Some("reconciler".into()),
            "withdraw",
            Some("mitigation"),
            Some(row.mitigation_id.to_string()),
            serde_json::json!({
                "reason": ORPHANED_AFTER_DOWNTIME,
                // No withdrawal request exists; this cleanup is not one.
                "operation_id": serde_json::Value::Null,
                "pop": row.pop,
                "prefix": route.prefix().to_string(),
                "next_hop": route.next_hop().to_string(),
                "owner": route.owner(),
                "communities": communities,
                "large_communities": large_communities,
            }),
        );
        repo.insert_speaker_audit(&audit, row.mitigation_id, turn.held()).await.inspect_err(|error| {
            tracing::error!(mitigation_id = %row.mitigation_id, %error, "orphan delete accepted but audit not confirmed");
        })?;
        turn.ensure()?;
        Ok(true)
    }

    async fn flowspec_export_candidates(
        &self,
    ) -> crate::error::Result<Vec<(uuid::Uuid, crate::domain::FlowSpecNlri)>> {
        // Dry-run cannot establish that rules from an earlier enforced run are absent.
        if self.announcer.flowspec_export_observer().is_none() {
            return Ok(vec![]);
        }
        let pop = self.owning_pop();
        self.pass_repo()?
            .active_mitigation_inventory(pop)
            .await?
            .into_iter()
            .filter(|mitigation| {
                mitigation.action_type != ActionType::Blackhole
                    && mitigation.is_active()
                    && !mitigation.is_dry_run_origin()
                    && mitigation.expires_at > self.clock().now()
                    && pop.is_none_or(|pop| mitigation.pop == pop)
            })
            .map(|mitigation| {
                self.build_flowspec_rule(&mitigation)
                    .map(|rule| (mitigation.mitigation_id, rule.nlri))
            })
            .collect()
    }

    #[cfg(test)]
    async fn observe_blackhole_exports(
        &self,
        blackholes: Option<Vec<(uuid::Uuid, ipnet::IpNet)>>,
        sessions: Option<&crate::error::Result<Vec<crate::bgp::PeerStatus>>>,
        epoch: Option<u64>,
    ) {
        let blackholes = blackholes.map(|rows| rows.into_iter().map(Into::into).collect());
        self.observe_exports(blackholes, None, sessions, epoch)
            .await;
    }

    fn build_flowspec_rule(
        &self,
        m: &crate::domain::Mitigation,
    ) -> crate::error::Result<FlowSpecRule> {
        crate::domain::mitigation_rule(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Clock;
    use crate::{
        bgp::{
            BlackholeSpeaker, ExportObserver, FaultyBlackholes, FlowSpecReader, FlowSpecWriter,
            MockAnnouncer, PeerObserver, PeerStatus,
        },
        db::{MockRepository, postgres_server::EVENT_WAIT},
        domain::{
            ActionParams, ActionType, AttackVector, FlowSpecAction, MatchCriteria, Mitigation,
            MitigationIntent, MitigationStatus, execute_withdrawal, request_withdrawal,
        },
        error::{PrefixdError, Result},
        test_support::{CapturedLogs, capture},
    };
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    // Reconciliation resets process-global Prometheus gauges.
    use crate::observability::metrics::METRICS_TEST_LOCK as RECONCILIATION_TEST_LOCK;

    struct FailingWithdrawal {
        inner: MockAnnouncer,
        mode: AtomicUsize,
        announcements: AtomicUsize,
        inventories: AtomicUsize,
    }

    impl FlowSpecAnnouncer for FailingWithdrawal {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn reader(&self) -> Option<&dyn FlowSpecReader> {
            Some(self)
        }
        fn peer_observer(&self) -> Option<&dyn PeerObserver> {
            Some(self)
        }
        fn match_support(&self) -> crate::bgp::FlowSpecMatchSupport {
            self.inner.match_support()
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for FailingWithdrawal {
        fn register_scope(&self, scope: Option<&crate::domain::VpnFlowSpecIdentity>) -> Result<()> {
            self.inner.register_scope(scope)
        }
        async fn announce(&self, rule: &FlowSpecRule, auth: crate::bgp::AddAuth<'_>) -> Result<()> {
            self.announcements.fetch_add(1, SeqCst);
            if self.mode.load(SeqCst) == 3 && rule.nlri.dst_prefix == "192.0.2.1/32" {
                return Err(PrefixdError::BgpAnnouncementFailed(
                    "temporary repair failure".into(),
                ));
            }
            self.inner.announce(rule, auth).await?;
            if self.mode.load(SeqCst) == 6 && rule.nlri.dst_prefix == "192.0.2.1/32" {
                return Err(PrefixdError::BgpAnnouncementFailed(
                    "accepted repair with lost acknowledgement".into(),
                ));
            }
            Ok(())
        }
        async fn withdraw(&self, rule: &FlowSpecRule, turn: &crate::fence::Turn) -> Result<()> {
            let mode = self.mode.load(SeqCst);
            if (rule.nlri.dst_prefix == "192.0.2.1/32" && mode != 0) || matches!(mode, 11 | 12) {
                if matches!(mode, 2 | 12) {
                    self.inner.withdraw(rule, turn).await?;
                }
                return Err(PrefixdError::BgpWithdrawalFailed(
                    "temporary failure".into(),
                ));
            }
            self.inner.withdraw(rule, turn).await
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecReader for FailingWithdrawal {
        async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
            self.inventories.fetch_add(1, SeqCst);
            if self.mode.load(SeqCst) == 4 {
                return Err(PrefixdError::BgpAnnouncementFailed(
                    "inventory unavailable".into(),
                ));
            }
            let mut rules = self.inner.list_active().await?;
            match self.mode.load(SeqCst) {
                7 => rules.push(rules[0].clone()),
                8..=10 => {
                    let mut unsupported = rules[0].clone();
                    unsupported.nlri.dst_prefix = "192.0.2.254/32".into();
                    unsupported.actions = match self.mode.load(SeqCst) {
                        8 => vec![],
                        9 => vec![FlowSpecAction::police(16_777_217)],
                        _ => vec![FlowSpecAction::discard(), FlowSpecAction::police(8)],
                    };
                    rules.push(unsupported);
                }
                _ => {}
            }
            Ok(rules)
        }
    }
    #[async_trait::async_trait]
    impl PeerObserver for FailingWithdrawal {
        async fn session_status(&self) -> Result<Vec<PeerStatus>> {
            if self.mode.load(SeqCst) == 5 {
                return Err(PrefixdError::BgpAnnouncementFailed(
                    "peers unavailable".into(),
                ));
            }
            self.inner.session_status().await
        }
    }

    fn expired_mitigation(ip: &str) -> Mitigation {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "test".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("{ip}/32"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 30,
                reason: "test".into(),

                unban_hold_seconds: 0,
            },
            ip.into(),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        mitigation.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        mitigation
    }

    /// A timed-out delete leaves its withdrawal pending, so the repair pass must
    /// not re-announce that key: the intent is durable and reconciliation owns it.
    #[tokio::test(start_paused = true)]
    async fn a_timed_out_withdrawal_stays_pending_and_blocks_re_announcement() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(crate::bgp::MuteFlowSpec::default());
        let mut mitigation = expired_mitigation("192.0.2.9");
        mitigation.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
        repo.insert_mitigation(&mitigation).await.unwrap();
        let request = request_withdrawal(
            repo.as_ref(),
            &mitigation,
            false,
            "operator",
            "alice",
            "investigated".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let error = execute_withdrawal(
            repo.as_ref(),
            speaker.as_ref(),
            false,
            &request,
            None,
            RetryPolicy::Bounded,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, PrefixdError::BgpWithdrawalFailed(_)));
        assert_eq!(speaker.deletes.load(SeqCst), 1, "one bounded attempt");
        let pending = repo
            .pending_withdrawal(request.operation_id, "test")
            .await
            .unwrap()
            .expect("a timed-out delete stays pending");
        assert_eq!(pending.actor, "alice");
        assert_eq!(pending.reason, "investigated");
        assert_eq!(pending.mitigation_updated_at, request.mitigation_updated_at);

        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        reconciler.sync_announcements().await.unwrap();
        assert_eq!(
            speaker.adds.load(SeqCst),
            0,
            "a pending withdrawal blocks re-announcement"
        );
        assert!(
            repo.get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );

        // The speaker answers again: reconciliation completes the original
        // operation, never a fresh one.
        let answering = Arc::new(MockAnnouncer::new());
        let alerts = AlertingService::new(Default::default());
        ReconciliationLoop::new(
            repo.clone(),
            answering.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_alerting(Arc::new(RwLock::new(ConfigVersion::new(
            alerts.clone(),
            String::new(),
            None,
        ))))
        .expire_mitigations()
        .await
        .unwrap();
        let finished = repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(finished.status, MitigationStatus::Withdrawn);
        assert_eq!(finished.reason, "investigated");
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        let audit = repo
            .list_audit(&crate::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let [entry] = audit
            .iter()
            .filter(|entry| {
                entry.target_id.as_deref() == Some(&mitigation.mitigation_id.to_string())
            })
            .collect::<Vec<_>>()
            .try_into()
            .expect("one completion audit");
        assert_eq!(entry.action, "withdraw");
        assert!(matches!(
            entry.actor_type,
            crate::observability::ActorType::Operator
        ));
        assert_eq!(entry.actor_id.as_deref(), Some("alice"));
        assert_eq!(entry.details["reason"], "investigated");
        let delivered = alerts.lock_notified();
        assert_eq!(delivered.len(), 1);
        let alert = &delivered[0];
        assert_eq!(alert.mitigation_id, entry.target_id);
        assert_eq!(alert.actor_type.as_deref(), Some(entry.actor_type.as_str()));
        assert_eq!(alert.actor_id, entry.actor_id);
        assert_eq!(
            entry.details["operation_id"],
            request.operation_id.to_string()
        );
    }

    // Deliberately implements no observation traits: writing alone is sufficient.
    #[derive(Default)]
    struct WriteOnly {
        announcements: AtomicUsize,
        withdrawals: AtomicUsize,
    }

    impl FlowSpecAnnouncer for WriteOnly {
        fn backend(&self) -> &'static str {
            "mock"
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for WriteOnly {
        async fn announce(&self, _: &FlowSpecRule, _auth: crate::bgp::AddAuth<'_>) -> Result<()> {
            self.announcements.fetch_add(1, SeqCst);
            Ok(())
        }
        async fn withdraw(&self, _: &FlowSpecRule, _turn: &crate::fence::Turn) -> Result<()> {
            self.withdrawals.fetch_add(1, SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn write_only_speaker_skips_repairs_but_finishes_cleanup_and_updates_counts() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(WriteOnly::default());
        let selected: &dyn FlowSpecAnnouncer = speaker.as_ref();
        assert!(!selected.capabilities().rule_reader);
        assert!(!selected.capabilities().peer_observer);
        let expired = expired_mitigation("192.0.2.1");
        let mut active = expired_mitigation("192.0.2.2");
        active.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
        let mut pending = expired_mitigation("192.0.2.3");
        pending.expires_at = active.expires_at;
        for mitigation in [&expired, &active, &pending] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        request_withdrawal(
            repo.as_ref(),
            &pending,
            false,
            "operator",
            "test",
            "cleanup".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        for _ in 0..2 {
            reconciler.reconcile().await.unwrap();
        }
        assert_eq!(speaker.announcements.load(SeqCst), 0);
        assert_eq!(speaker.withdrawals.load(SeqCst), 2);
        assert_eq!(
            repo.get_mitigation(expired.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
        assert_eq!(
            repo.get_mitigation(pending.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Withdrawn
        );
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert_eq!(
            crate::observability::metrics::MITIGATIONS_ACTIVE
                .with_label_values(&["discard", "test"])
                .get(),
            1.0
        );
        assert_eq!(
            crate::observability::metrics::RECONCILIATION_ACTIVE_COUNT
                .with_label_values(&["test"])
                .get(),
            1.0
        );
    }

    #[tokio::test]
    async fn expired_pending_withdrawal_is_queued_once_and_keeps_its_intent() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(true);
        let mitigation = expired_mitigation("192.0.2.1");
        repo.insert_mitigation(&mitigation).await.unwrap();
        let request = request_withdrawal(
            repo.as_ref(),
            &mitigation,
            false,
            "operator",
            "alice",
            "investigated".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        assert!(reconciler.expire_mitigations().await.is_err());
        assert_eq!(
            speaker.deletes.load(SeqCst),
            1,
            "an expired rule with its own pending withdrawal is retried once per pass"
        );
        let pending = repo.pending_withdrawals(None).await.unwrap();
        let [retained] = pending.as_slice() else {
            panic!("one pending withdrawal")
        };
        assert_eq!(retained.operation_id, request.operation_id);
        assert_eq!(retained.reason, "investigated");
        assert_eq!(retained.actor, "alice");
    }

    #[tokio::test]
    async fn supported_reader_failure_is_an_error_without_repairs_and_cleanup_continues() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FailingWithdrawal {
            inner: MockAnnouncer::new(),
            mode: AtomicUsize::new(4),
            announcements: AtomicUsize::new(0),
            inventories: AtomicUsize::new(0),
        });
        let expired = expired_mitigation("192.0.2.2");
        let mut active = expired_mitigation("192.0.2.3");
        active.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
        for mitigation in [&expired, &active] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(
            repo.get_mitigation(expired.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
        assert_eq!(speaker.announcements.load(SeqCst), 0);
        let errors =
            crate::observability::metrics::RECONCILIATION_RUNS.with_label_values(&["error"]);
        let before = errors.get();
        let (shutdown, rx) = broadcast::channel(1);
        shutdown.send(()).unwrap();
        reconciler.run(rx).await;
        assert_eq!(errors.get(), before + 1.0);
        assert_eq!(speaker.inventories.load(SeqCst), 2);
        assert_eq!(speaker.announcements.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn supported_peer_failure_preserves_last_successful_metric() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let speaker = Arc::new(FailingWithdrawal {
            inner: MockAnnouncer::with_peers(vec![PeerStatus {
                name: "failed-peer-observation".into(),
                address: "192.0.2.254".into(),
                state: crate::bgp::SessionState::Established,
                ..PeerStatus::default()
            }]),
            mode: AtomicUsize::new(0),
            announcements: AtomicUsize::new(0),
            inventories: AtomicUsize::new(0),
        });
        let state = action_state(Arc::new(MockRepository::new()), speaker.clone());
        let reconciler = operations::scheduler(state.clone());
        reconciler.record_run().await;
        speaker.mode.store(5, SeqCst);
        reconciler.record_run().await;
        let text = operations::scrape(&state);
        assert!(text.contains(
            r#"prefixd_bgp_session_up{backend="mock",peer="failed-peer-observation"} 1"#
        ));
        assert!(text.contains("prefixd_speaker_observation_consecutive_failures 1"));
    }

    #[tokio::test]
    async fn pending_creation_is_excluded_from_gauges_and_fresh_repair_checks() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        struct PendingDuringInventory {
            repo: Arc<MockRepository>,
            id: uuid::Uuid,
            inner: MockAnnouncer,
        }
        impl FlowSpecAnnouncer for PendingDuringInventory {
            fn backend(&self) -> &'static str {
                "mock"
            }
            fn reader(&self) -> Option<&dyn FlowSpecReader> {
                Some(self)
            }
            fn peer_observer(&self) -> Option<&dyn PeerObserver> {
                Some(self)
            }
        }

        #[async_trait::async_trait]
        impl FlowSpecWriter for PendingDuringInventory {
            async fn announce(
                &self,
                rule: &FlowSpecRule,
                auth: crate::bgp::AddAuth<'_>,
            ) -> Result<()> {
                self.inner.announce(rule, auth).await
            }
            async fn withdraw(&self, rule: &FlowSpecRule, turn: &crate::fence::Turn) -> Result<()> {
                self.inner.withdraw(rule, turn).await
            }
        }
        #[async_trait::async_trait]
        impl FlowSpecReader for PendingDuringInventory {
            async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
                let mut mitigation = self.repo.get_mitigation(self.id).await?.unwrap();
                mitigation.status = MitigationStatus::Pending;
                self.repo.update_mitigation(&mitigation).await?;
                self.inner.list_active().await
            }
        }
        #[async_trait::async_trait]
        impl PeerObserver for PendingDuringInventory {
            async fn session_status(&self) -> Result<Vec<PeerStatus>> {
                self.inner.session_status().await
            }
        }
        let repo = Arc::new(MockRepository::new());
        let mut active = expired_mitigation("192.0.2.1");
        active.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
        let mut pending = expired_mitigation("192.0.2.2");
        pending.expires_at = active.expires_at;
        pending.status = MitigationStatus::Pending;
        let mut escalated = expired_mitigation("192.0.2.3");
        escalated.expires_at = active.expires_at;
        escalated.status = MitigationStatus::Escalated;
        for mitigation in [&active, &pending, &escalated] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let speaker = Arc::new(PendingDuringInventory {
            repo: repo.clone(),
            id: active.mitigation_id,
            inner: MockAnnouncer::new(),
        });
        let reconciler = ReconciliationLoop::new(
            repo,
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        reconciler.sync_announcements().await.unwrap();
        assert_eq!(
            crate::observability::metrics::MITIGATIONS_ACTIVE
                .with_label_values(&["discard", "test"])
                .get(),
            2.0
        );
        assert_eq!(
            speaker
                .inner
                .list_active()
                .await
                .unwrap()
                .iter()
                .map(|rule| rule.nlri_hash())
                .collect::<Vec<_>>(),
            vec![
                reconciler
                    .build_flowspec_rule(&escalated)
                    .unwrap()
                    .nlri_hash()
            ]
        );
        reconciler.sync_announcements().await.unwrap();
        assert_eq!(
            crate::observability::metrics::MITIGATIONS_ACTIVE
                .with_label_values(&["discard", "test"])
                .get(),
            1.0
        );
    }

    #[tokio::test]
    async fn repair_refuses_unencodable_components_before_any_rpc() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let mut mitigation = expired_mitigation("192.0.2.30");
        mitigation.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
        mitigation.match_criteria.dst_ports.clear();
        mitigation.match_criteria.src_ports = vec![123];
        mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
        // The control speaker encodes source ports; the other has not opted in.
        for supported in [false, true] {
            let repo = Arc::new(MockRepository::new());
            repo.insert_mitigation(&mitigation).await.unwrap();
            let speaker = Arc::new(if supported {
                MockAnnouncer::new()
            } else {
                MockAnnouncer::without_match_support()
            });
            let reconciler = ReconciliationLoop::new(
                repo,
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            );
            let result = reconciler.sync_announcements().await;
            assert_eq!(result.is_ok(), supported, "{result:?}");
            assert_eq!(speaker.announced_count().await, usize::from(supported));
        }
    }

    #[tokio::test]
    async fn converged_inventory_skips_lifecycle_reads_but_repairs_recheck() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        for suffix in 1..=10 {
            let mut mitigation = expired_mitigation(&format!("192.0.2.{suffix}"));
            mitigation.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
            repo.insert_mitigation(&mitigation).await.unwrap();
            speaker
                .announce(
                    &reconciler.build_flowspec_rule(&mitigation).unwrap(),
                    crate::fence::fixture::auth(),
                )
                .await
                .unwrap();
        }
        reconciler.sync_announcements().await.unwrap();
        assert_eq!(repo.lifecycle_read_counts(), (0, 1));
        let missing = speaker.list_active().await.unwrap().pop().unwrap();
        speaker
            .withdraw(&missing, crate::fence::fixture::turn())
            .await
            .unwrap();
        reconciler.sync_announcements().await.unwrap();
        assert_eq!(repo.lifecycle_read_counts(), (1, 3));
        assert_eq!(speaker.list_active().await.unwrap().len(), 10);
    }

    #[tokio::test]
    async fn legacy_canonical_owners_expire_after_the_last_live_owner() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        let first = expired_mitigation("192.0.2.10");
        let mut second = first.clone();
        second.mitigation_id = uuid::Uuid::new_v4();
        second.scope_hash = "legacy noncanonical hash".into();
        second.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
        for mitigation in [&first, &second] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        speaker
            .announce(
                &reconciler.build_flowspec_rule(&first).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.list_active().await.unwrap().len(), 1);
        assert!(
            repo.get_mitigation(first.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
        second.expires_at = first.expires_at;
        repo.update_mitigation(&second).await.unwrap();
        reconciler.reconcile().await.unwrap();
        for mitigation in [&first, &second] {
            assert_eq!(
                repo.get_mitigation(mitigation.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                MitigationStatus::Expired
            );
        }
        assert!(speaker.list_active().await.unwrap().is_empty());
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn expiry_retries_failed_withdrawals_without_false_events_or_reannouncement() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        // Cover rejection before removal and an ambiguous reply after removal.
        for failure_mode in [1, 2] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FailingWithdrawal {
                inner: MockAnnouncer::new(),
                mode: AtomicUsize::new(failure_mode),
                announcements: AtomicUsize::new(0),
                inventories: AtomicUsize::new(0),
            });
            let first = expired_mitigation("192.0.2.1");
            let second = expired_mitigation("192.0.2.2");
            let mut unrelated = expired_mitigation("192.0.2.3");
            unrelated.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
            repo.insert_mitigation(&unrelated).await.unwrap();
            let mut group = CorrelationEngine::create_group("192.0.2.8", "udp_flood", 60);
            group.window_expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
            repo.insert_signal_group(&group, None).await.unwrap();
            let now = jiff::Timestamp::now();
            repo.insert_corroborating_signal(&crate::correlation::CorroboratingSignal {
                signal_id: uuid::Uuid::new_v4(),
                source: "expired-test".into(),
                vector: None,
                customer_id: None,
                pop: Some("test".into()),
                service_id: None,
                interface: None,
                confidence: Some(0.5),
                weight: 1.0,
                ingested_at: now - jiff::SignedDuration::from_mins(2),
                expires_at: now - jiff::SignedDuration::from_secs(1),
                raw_details: None,
                attached_group_ids: vec![],
            })
            .await
            .unwrap();
            let (tx, mut rx) = broadcast::channel(8);
            let reconciler = ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            )
            .with_ws_broadcast(tx);
            for mitigation in [&first, &second] {
                repo.insert_mitigation(mitigation).await.unwrap();
                speaker
                    .inner
                    .announce(
                        &reconciler.build_flowspec_rule(mitigation).unwrap(),
                        crate::fence::fixture::auth(),
                    )
                    .await
                    .unwrap();
            }
            assert!(reconciler.reconcile().await.is_err());
            assert_eq!(
                repo.get_mitigation(first.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                MitigationStatus::Active
            );
            assert_eq!(
                repo.get_mitigation(second.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                MitigationStatus::Expired
            );
            assert!(
                matches!(rx.try_recv().unwrap(), WsMessage::MitigationExpired { mitigation_id } if mitigation_id == second.mitigation_id.to_string())
            );
            assert!(rx.try_recv().is_err());
            assert_eq!(
                repo.get_signal_group(group.group_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                crate::correlation::SignalGroupStatus::Expired
            );
            assert_eq!(
                repo.delete_expired_corroborating_signals(now)
                    .await
                    .unwrap()
                    .unattached_total(),
                0
            );
            assert_eq!(
                crate::observability::metrics::MITIGATIONS_ACTIVE
                    .with_label_values(&["discard", "test"])
                    .get(),
                2.0
            );
            assert_eq!(speaker.announcements.load(SeqCst), 1);
            assert_eq!(
                speaker.inner.announced_count().await,
                1 + usize::from(failure_mode == 1)
            );

            speaker.mode.store(0, SeqCst);
            reconciler.reconcile().await.unwrap();
            assert_eq!(
                repo.get_mitigation(first.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                MitigationStatus::Expired
            );
            assert_eq!(speaker.list_active().await.unwrap().len(), 1);
            assert!(
                matches!(rx.try_recv().unwrap(), WsMessage::MitigationExpired { mitigation_id } if mitigation_id == first.mitigation_id.to_string())
            );
            assert!(rx.try_recv().is_err());
            assert_eq!(speaker.announcements.load(SeqCst), 1);
        }
    }
    #[tokio::test]
    async fn failed_repair_returns_error_but_other_repairs_progress() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FailingWithdrawal {
            inner: MockAnnouncer::with_peers(vec![PeerStatus {
                name: "failed-repair-peer".into(),
                address: "192.0.2.254".into(),
                state: crate::bgp::SessionState::Idle,
                ..PeerStatus::default()
            }]),
            mode: AtomicUsize::new(3),
            announcements: AtomicUsize::new(0),
            inventories: AtomicUsize::new(0),
        });
        let state = action_state(repo.clone(), speaker.clone());
        let reconciler = operations::scheduler(state.clone());
        // The mock lists newest first: force the failing repair before the healthy one.
        for ip in ["192.0.2.2", "192.0.2.1"] {
            let mut mitigation = expired_mitigation(ip);
            mitigation.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(300);
            repo.insert_mitigation(&mitigation).await.unwrap();
        }
        let metrics = &crate::observability::metrics::RECONCILIATION_REPAIRS;
        let failures = metrics.with_label_values(&["error"]).get();
        let successes = metrics.with_label_values(&["success"]).get();
        assert!(reconciler.reconcile().await.is_err());
        assert!(
            operations::scrape(&state)
                .contains(r#"prefixd_bgp_session_up{backend="mock",peer="failed-repair-peer"} 0"#)
        );
        assert_eq!(speaker.announcements.load(SeqCst), 2);
        let actual = speaker.list_active().await.unwrap();
        assert_eq!(actual.len(), 1);
        assert_eq!(actual[0].nlri.dst_prefix, "192.0.2.2/32");
        assert_eq!(metrics.with_label_values(&["error"]).get(), failures + 1.0);
        assert_eq!(
            metrics.with_label_values(&["success"]).get(),
            successes + 1.0
        );
        speaker.mode.store(0, SeqCst);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.list_active().await.unwrap().len(), 2);
        assert_eq!(speaker.announcements.load(SeqCst), 3);
    }

    fn action_mitigation(prefix: &str, action: FlowSpecAction) -> Mitigation {
        let mut mitigation = expired_mitigation(prefix.split('/').next().unwrap());
        mitigation.match_criteria.dst_prefix = prefix.into();
        mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
        mitigation.action_type = action.action_type;
        mitigation.action_params.rate_bps = action.rate_bps;
        mitigation.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(5);
        mitigation
    }

    fn action_speaker(mode: usize) -> Arc<FailingWithdrawal> {
        Arc::new(FailingWithdrawal {
            inner: MockAnnouncer::new(),
            mode: AtomicUsize::new(mode),
            announcements: AtomicUsize::new(0),
            inventories: AtomicUsize::new(0),
        })
    }

    fn action_state(
        repo: Arc<MockRepository>,
        speaker: Arc<dyn FlowSpecAnnouncer>,
    ) -> Arc<AppState> {
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.pop = "test".into();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.mode = crate::config::OperationMode::Enforced;
        AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            repo,
            speaker,
            ".".into(),
        )
        .unwrap()
    }

    async fn destination_prefix_state(
        repo: Arc<MockRepository>,
        speaker: Arc<dyn FlowSpecAnnouncer>,
        prefixes: &[&str],
    ) -> Arc<AppState> {
        // Keep default /32 and /128 admission bounds: the unaffected CIDR in
        // repair tests proves saved intent survives tighter startup bounds.
        let state = action_state(repo, speaker);
        *state.inventory.write().await =
            crate::config::Inventory::new(vec![crate::config::Customer {
                customer_id: "prefix-owner".into(),
                name: "Prefix owner".into(),
                prefixes: prefixes.iter().map(|prefix| (*prefix).into()).collect(),
                services: vec![],
            }]);
        state
    }

    fn destination_prefix_mitigation(prefix: &str) -> Mitigation {
        let mut mitigation = action_mitigation(prefix, FlowSpecAction::discard());
        mitigation.victim_ip = prefix.into();
        mitigation.customer_id = Some("prefix-owner".into());
        mitigation
    }

    #[tokio::test]
    async fn destination_prefix_repair_rechecks_safety_after_observation() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for (destination, protected, unaffected) in [
            ("203.0.112.0/22", "203.0.113.10/32", "203.0.116.0/22"),
            ("2001:db8::/64", "2001:db8::abcd/128", "2001:db8:0:1::/64"),
        ] {
            for present in [false, true] {
                for change in ["safelist", "ownership", "lookup_failure"] {
                    let repo = Arc::new(MockRepository::new());
                    let inner = action_speaker(0);
                    let speaker = Arc::new(PausedActionInventory {
                        inner: inner.clone(),
                        observed: Default::default(),
                        release: Default::default(),
                    });
                    let affected = destination_prefix_mitigation(destination);
                    let control = destination_prefix_mitigation(unaffected);
                    for mitigation in [&affected, &control] {
                        repo.insert_mitigation(mitigation).await.unwrap();
                    }
                    if present {
                        inner
                            .inner
                            .announce(
                                &crate::domain::mitigation_rule(&affected).unwrap(),
                                crate::fence::fixture::auth(),
                            )
                            .await
                            .unwrap();
                    }
                    let mut unknown = crate::domain::mitigation_rule(&affected).unwrap();
                    unknown.nlri.dst_ports = vec![123];
                    inner
                        .inner
                        .announce(&unknown, crate::fence::fixture::auth())
                        .await
                        .unwrap();
                    let state = destination_prefix_state(
                        repo.clone(),
                        speaker.clone(),
                        &[destination, unaffected],
                    )
                    .await;
                    let reconciler = ReconciliationLoop::new(
                        repo.clone(),
                        speaker.clone(),
                        30,
                        false,
                        crate::fence::fixture::fence(),
                    )
                    .with_app_state(state.clone());
                    let mut pass = Box::pin(reconciler.sync_announcements());
                    assert!(futures_util::poll!(&mut pass).is_pending());
                    speaker.observed.notified().await;
                    let guard = state.mitigation_lock.lock().await;
                    match change {
                        "safelist" => repo.insert_safelist(protected, "test", None).await.unwrap(),
                        "ownership" => {
                            let mut inventory = state.inventory.write().await;
                            inventory.customers[0].prefixes = vec![unaffected.into()];
                        }
                        _ => repo.fail_safelist.store(true, SeqCst),
                    }
                    speaker.release.notify_one();
                    drop(guard);
                    let result = pass.await;
                    if change == "lookup_failure" {
                        assert!(result.is_err());
                        assert_eq!(status(&repo, &affected).await, MitigationStatus::Active);
                        assert_eq!(inner.announcements.load(SeqCst), 0);
                        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
                    } else {
                        result.unwrap();
                        assert_eq!(status(&repo, &affected).await, MitigationStatus::Withdrawn);
                        assert_eq!(status(&repo, &control).await, MitigationStatus::Active);
                        assert_eq!(inner.announcements.load(SeqCst), 1);
                    }
                    let retained = inner.inner.list_active().await.unwrap();
                    assert!(
                        retained
                            .iter()
                            .any(|rule| rule.nlri_hash() == unknown.nlri_hash())
                    );
                    if change != "lookup_failure" {
                        assert!(retained.iter().all(|rule| {
                            rule.nlri_hash()
                                != crate::domain::mitigation_rule(&affected)
                                    .unwrap()
                                    .nlri_hash()
                        }));
                        assert_eq!(retained.len(), 2, "the unknown rule and control remain");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn invalid_unrelated_inventory_keeps_destination_prefix() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = action_speaker(0);
        let affected = destination_prefix_mitigation("203.0.112.0/22");
        repo.insert_mitigation(&affected).await.unwrap();
        let rule = crate::domain::mitigation_rule(&affected).unwrap();
        speaker
            .inner
            .announce(&rule, crate::fence::fixture::auth())
            .await
            .unwrap();
        let state =
            destination_prefix_state(repo.clone(), speaker.clone(), &["203.0.112.0/22"]).await;
        state
            .inventory
            .write()
            .await
            .customers
            .push(crate::config::Customer {
                customer_id: "unrelated".into(),
                name: "Unrelated".into(),
                prefixes: vec!["198.51.100.0/33".into()],
                services: vec![],
            });
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(state);
        let error = reconciler.sync_announcements().await.unwrap_err();
        assert!(error.to_string().contains("198.51.100.0/33"), "{error}");
        assert_eq!(status(&repo, &affected).await, MitigationStatus::Active);
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        let retained = speaker.inner.list_active().await.unwrap();
        assert!(retained.iter().any(|r| r.nlri_hash() == rule.nlri_hash()));
    }

    #[tokio::test]
    async fn destination_prefix_safety_withdrawal_retries_immutable_intent() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for failure in [11, 12] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(failure);
            let mut affected = destination_prefix_mitigation("203.0.112.0/22");
            affected.match_criteria.src_prefix = Some("198.51.100.0/24".into());
            affected.scope_hash = affected.match_criteria.compute_scope_hash();
            repo.insert_mitigation(&affected).await.unwrap();
            let rule = crate::domain::mitigation_rule(&affected).unwrap();
            speaker
                .inner
                .announce(&rule, crate::fence::fixture::auth())
                .await
                .unwrap();
            let state =
                destination_prefix_state(repo.clone(), speaker.clone(), &["203.0.112.0/22"]).await;
            let reconciler = ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            )
            .with_app_state(state);
            repo.insert_safelist("203.0.113.10", "test", None)
                .await
                .unwrap();
            assert!(reconciler.sync_announcements().await.is_err());
            let pending = repo.pending_withdrawals(None).await.unwrap();
            let [request] = pending.as_slice() else {
                panic!("one pending withdrawal")
            };
            assert_eq!(request.rule_kind, "flowspec");
            assert_eq!(request.reason, crate::domain::SAFELISTED_AFTER_ADMISSION);
            assert_eq!(
                serde_json::to_value(request.flowspec_rule().unwrap()).unwrap(),
                serde_json::to_value(&rule).unwrap()
            );
            // Removing the protection cannot turn pending deletion into an add.
            repo.remove_safelist("203.0.113.10").await.unwrap();
            reconciler.sync_announcements().await.unwrap();
            assert_eq!(speaker.announcements.load(SeqCst), 0);
            assert!(reconciler.expire_mitigations().await.is_err());
            let retained = repo.pending_withdrawals(None).await.unwrap();
            assert_eq!(retained[0].operation_id, request.operation_id);
            assert_eq!(retained[0].rule_json, request.rule_json);
            assert_eq!(retained[0].actor, "safelist-recheck");
            speaker.mode.store(0, SeqCst);
            reconciler.expire_mitigations().await.unwrap();
            reconciler.sync_announcements().await.unwrap();
            assert_eq!(status(&repo, &affected).await, MitigationStatus::Withdrawn);
            assert!(speaker.inner.list_active().await.unwrap().is_empty());
            assert_eq!(speaker.announcements.load(SeqCst), 0);
        }
    }

    fn scoped_mitigation(
        prefix: &str,
        family: crate::domain::VpnFlowSpecFamily,
        name: &str,
        rd: &str,
    ) -> Mitigation {
        let mut mitigation = action_mitigation(prefix, FlowSpecAction::discard());
        mitigation.match_criteria.scope = Some(
            crate::domain::VpnScopeSnapshot::new(
                name,
                crate::domain::VpnFlowSpecIdentity::new(family, rd).unwrap(),
                &["64500:777".into()],
            )
            .unwrap(),
        );
        mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
        mitigation
    }

    #[tokio::test]
    async fn route_target_drift_repairs_only_the_saved_rd_and_preserves_global() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for (prefix, family) in [
            ("192.0.2.1/32", crate::domain::VpnFlowSpecFamily::Ipv4),
            ("2001:db8::1/128", crate::domain::VpnFlowSpecFamily::Ipv6),
        ] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(0);
            let global = action_mitigation(prefix, FlowSpecAction::discard());
            let a = scoped_mitigation(prefix, family, "A", "64500:40");
            let b = scoped_mitigation(prefix, family, "B", "64500:41");
            for mitigation in [&global, &a, &b] {
                repo.insert_mitigation(mitigation).await.unwrap();
                let mut rule = crate::domain::mitigation_rule(mitigation).unwrap();
                if mitigation.mitigation_id == a.mitigation_id {
                    rule.route_targets = vec!["64500:888".into()];
                }
                speaker
                    .inner
                    .announce(&rule, crate::fence::fixture::auth())
                    .await
                    .unwrap();
            }
            let reconciler = ReconciliationLoop::new(
                repo,
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            );
            reconciler.sync_announcements().await.unwrap();
            assert_eq!(speaker.announcements.load(SeqCst), 1);
            let inventory = speaker.inner.list_active().await.unwrap();
            assert_eq!(inventory.len(), 3);
            for mitigation in [&global, &a, &b] {
                let expected = crate::domain::mitigation_rule(mitigation).unwrap();
                let observed = inventory
                    .iter()
                    .find(|rule| rule.nlri_hash() == expected.nlri_hash())
                    .unwrap();
                assert_eq!(observed.route_targets, expected.route_targets);
            }
            let label = match family {
                crate::domain::VpnFlowSpecFamily::Ipv4 => "l3vpn_ipv4_flowspec",
                crate::domain::VpnFlowSpecFamily::Ipv6 => "l3vpn_ipv6_flowspec",
            };
            assert_eq!(
                crate::observability::metrics::FLOWSPEC_ACTIVE_BY_FAMILY
                    .with_label_values(&[label])
                    .get(),
                2.0
            );
            reconciler.sync_announcements().await.unwrap();
            assert_eq!(speaker.announcements.load(SeqCst), 1);
        }
    }

    fn source_only_state(
        repo: Arc<MockRepository>,
        speaker: Arc<dyn FlowSpecAnnouncer>,
        family: crate::domain::VpnFlowSpecFamily,
    ) -> Arc<AppState> {
        let mut state = action_state(repo, speaker);
        let settings = &mut Arc::get_mut(&mut state).unwrap().settings;
        settings.guardrails.allow_src_prefix_match = true;
        // In the file, but no longer stored: the control rules must stay.
        settings.safelist.prefixes = vec!["203.0.113.0/24".into(), "2001:db8:2::/64".into()];
        for (name, rd) in [("A", "64500:40"), ("B", "64500:41")] {
            settings.bgp.vpn_scopes.insert(name.into(), serde_json::from_value(serde_json::json!({
                "family": family, "rd": rd, "route_targets": ["64500:777"], "allow_source_only": true,
            })).unwrap());
        }
        state
    }

    fn source_only_mitigation(state: &AppState, name: &str, source: &str) -> Mitigation {
        let mut mitigation = action_mitigation("192.0.2.1/32", FlowSpecAction::discard());
        mitigation.match_criteria.dst_prefix.clear();
        mitigation.match_criteria.src_prefix = Some(source.into());
        mitigation.match_criteria.scope = state.settings.bgp.resolve_scope(name).unwrap();
        mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
        mitigation.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(50);
        mitigation
    }

    #[tokio::test]
    async fn source_only_repair_rechecks_source_protection_after_observation() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for (family, source, control_source) in [
            (
                crate::domain::VpnFlowSpecFamily::Ipv4,
                "198.51.100.0/24",
                "203.0.113.0/24",
            ),
            (
                crate::domain::VpnFlowSpecFamily::Ipv6,
                "2001:db8:1::/64",
                "2001:db8:2::/64",
            ),
        ] {
            for present in [false, true] {
                for change in ["safelist", "own", "lookup_failure"] {
                    let repo = Arc::new(MockRepository::new());
                    let inner = action_speaker(0);
                    let speaker = Arc::new(PausedActionInventory {
                        inner: inner.clone(),
                        observed: Default::default(),
                        release: Default::default(),
                    });
                    let state = source_only_state(repo.clone(), speaker.clone(), family);
                    let affected = source_only_mitigation(&state, "A", source);
                    let control = source_only_mitigation(&state, "B", control_source);
                    for mitigation in [&affected, &control] {
                        repo.insert_mitigation(mitigation).await.unwrap();
                    }
                    if present {
                        inner
                            .inner
                            .announce(
                                &crate::domain::mitigation_rule(&affected).unwrap(),
                                crate::fence::fixture::auth(),
                            )
                            .await
                            .unwrap();
                    }
                    inner
                        .inner
                        .announce(
                            &crate::domain::mitigation_rule(&control).unwrap(),
                            crate::fence::fixture::auth(),
                        )
                        .await
                        .unwrap();
                    let reconciler = ReconciliationLoop::new(
                        repo.clone(),
                        speaker.clone(),
                        30,
                        false,
                        crate::fence::fixture::fence(),
                    )
                    .with_app_state(state.clone());
                    let mut pass = Box::pin(reconciler.sync_announcements());
                    assert!(futures_util::poll!(&mut pass).is_pending());
                    speaker.observed.notified().await;
                    let guard = state.mitigation_lock.lock().await;
                    match change {
                        "safelist" => repo.insert_safelist(source, "test", None).await.unwrap(),
                        "own" => {
                            *state.inventory.write().await =
                                crate::config::Inventory::new(vec![crate::config::Customer {
                                    customer_id: "own".into(),
                                    name: "Own space".into(),
                                    prefixes: vec![source.into()],
                                    services: vec![],
                                }]);
                        }
                        _ => repo.fail_safelist.store(true, SeqCst),
                    }
                    speaker.release.notify_one();
                    drop(guard);
                    let result = pass.await;
                    if change == "lookup_failure" {
                        assert!(result.is_err());
                        assert_eq!(status(&repo, &affected).await, MitigationStatus::Active);
                    } else {
                        result.unwrap();
                        assert_eq!(status(&repo, &affected).await, MitigationStatus::Withdrawn);
                    }
                    assert_eq!(inner.announcements.load(SeqCst), 0);
                    assert_eq!(status(&repo, &control).await, MitigationStatus::Active);
                    let inventory = inner.inner.list_active().await.unwrap();
                    assert!(inventory.iter().any(|rule| {
                        rule.nlri_hash()
                            == crate::domain::mitigation_rule(&control)
                                .unwrap()
                                .nlri_hash()
                    }));
                    if change != "lookup_failure" {
                        assert!(inventory.iter().all(|rule| {
                            rule.nlri_hash()
                                != crate::domain::mitigation_rule(&affected)
                                    .unwrap()
                                    .nlri_hash()
                        }));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn source_only_safety_withdrawal_retries_the_original_scoped_intent() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for failure in [11, 12] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(failure);
            let state = source_only_state(
                repo.clone(),
                speaker.clone(),
                crate::domain::VpnFlowSpecFamily::Ipv4,
            );
            let affected = source_only_mitigation(&state, "A", "198.51.100.0/24");
            repo.insert_mitigation(&affected).await.unwrap();
            let rule = crate::domain::mitigation_rule(&affected).unwrap();
            speaker
                .inner
                .announce(&rule, crate::fence::fixture::auth())
                .await
                .unwrap();
            repo.insert_safelist("198.51.100.10", "test", None)
                .await
                .unwrap();
            let reconciler = ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            )
            .with_app_state(state);
            assert!(reconciler.sync_announcements().await.is_err());
            let pending = repo.pending_withdrawals(None).await.unwrap();
            let [request] = pending.as_slice() else {
                panic!("one pending source withdrawal")
            };
            assert_eq!(request.actor, "source-safety-recheck");
            assert_eq!(
                serde_json::to_value(request.flowspec_rule().unwrap()).unwrap(),
                serde_json::to_value(&rule).unwrap()
            );
            repo.remove_safelist("198.51.100.10").await.unwrap();
            reconciler.sync_announcements().await.unwrap();
            assert_eq!(speaker.announcements.load(SeqCst), 0);
            assert!(reconciler.expire_mitigations().await.is_err());
            let retained = repo.pending_withdrawals(None).await.unwrap();
            assert_eq!(retained[0].operation_id, request.operation_id);
            assert_eq!(retained[0].rule_json, request.rule_json);
            speaker.mode.store(0, SeqCst);
            reconciler.expire_mitigations().await.unwrap();
            assert_eq!(status(&repo, &affected).await, MitigationStatus::Withdrawn);
            assert!(speaker.inner.list_active().await.unwrap().is_empty());
            assert_eq!(speaker.announcements.load(SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn source_only_safety_recheck_in_dry_run_sends_no_mutation() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = action_speaker(0);
        let state = source_only_state(
            repo.clone(),
            speaker.clone(),
            crate::domain::VpnFlowSpecFamily::Ipv4,
        );
        let affected = source_only_mitigation(&state, "A", "198.51.100.0/24");
        repo.insert_mitigation(&affected).await.unwrap();
        speaker
            .inner
            .announce(
                &crate::domain::mitigation_rule(&affected).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        repo.insert_safelist("198.51.100.10", "test", None)
            .await
            .unwrap();
        ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            true,
            crate::fence::fixture::fence(),
        )
        .with_app_state(state)
        .sync_announcements()
        .await
        .unwrap();
        assert_eq!(status(&repo, &affected).await, MitigationStatus::Active);
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert_eq!(speaker.announcements.load(SeqCst), 0);
        assert_eq!(speaker.inner.list_active().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn source_only_recovery_requires_policy_and_expiry_keeps_other_rd() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = action_speaker(0);
        let state = source_only_state(
            repo.clone(),
            speaker.clone(),
            crate::domain::VpnFlowSpecFamily::Ipv4,
        );
        let affected = source_only_mitigation(&state, "A", "198.51.100.0/24");
        let control = source_only_mitigation(&state, "B", "198.51.100.0/24");
        for mitigation in [&affected, &control] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let standalone = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        assert!(
            standalone
                .sync_announcements()
                .await
                .unwrap_err()
                .to_string()
                .contains("requires current scope")
        );
        assert_eq!(speaker.announcements.load(SeqCst), 0);
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(state.clone());
        reconciler.sync_announcements().await.unwrap();
        assert_eq!(speaker.announcements.load(SeqCst), 2);
        let mut expired = affected.clone();
        expired.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        repo.update_mitigation(&expired).await.unwrap();
        reconciler.expire_mitigations().await.unwrap();
        assert_eq!(status(&repo, &expired).await, MitigationStatus::Expired);
        assert_eq!(status(&repo, &control).await, MitigationStatus::Active);
        let inventory = speaker.inner.list_active().await.unwrap();
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].nlri.scope.as_ref().unwrap().rd(), "64500:41");
    }

    #[tokio::test]
    async fn action_drift_repairs_both_families_once_and_preserves_unknown_rules() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for (wanted, observed) in [
            (FlowSpecAction::discard(), FlowSpecAction::police(7)),
            (FlowSpecAction::police(1), FlowSpecAction::discard()),
            (FlowSpecAction::police(9), FlowSpecAction::police(8)),
            (
                FlowSpecAction::police(16_777_218),
                FlowSpecAction::police(16_777_216),
            ),
        ] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(0);
            let reconciler = ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            );
            let mut expected = Vec::new();
            for prefix in ["192.0.2.1/32", "2001:0DB8:0:0:0:0:0:1/128"] {
                let mut mitigation = action_mitigation(prefix, wanted.clone());
                mitigation.match_criteria.dst_ports = vec![53, 443];
                repo.insert_mitigation(&mitigation).await.unwrap();
                let rule = reconciler.build_flowspec_rule(&mitigation).unwrap();
                let mut drifted = rule.clone();
                if prefix.contains(':') {
                    drifted.nlri.dst_prefix = "2001:db8::1/128".into();
                }
                drifted.actions = vec![observed.clone()];
                speaker
                    .inner
                    .announce(&drifted, crate::fence::fixture::auth())
                    .await
                    .unwrap();
                let mut unknown = rule.clone();
                unknown.nlri.dst_ports = vec![54];
                unknown.actions = vec![FlowSpecAction::police(7)];
                speaker
                    .inner
                    .announce(&unknown, crate::fence::fixture::auth())
                    .await
                    .unwrap();
                expected.extend([rule, unknown]);
            }
            let success = crate::observability::metrics::RECONCILIATION_REPAIRS
                .with_label_values(&["success"]);
            let announced = crate::observability::metrics::ANNOUNCEMENTS_TOTAL
                .with_label_values(&["mock", "announced"]);
            let before = (success.get(), announced.get());
            reconciler.sync_announcements().await.unwrap();
            assert_eq!(speaker.announcements.load(SeqCst), 2);
            assert_eq!(
                (success.get(), announced.get()),
                (before.0 + 2.0, before.1 + 2.0)
            );
            assert_eq!(repo.lifecycle_read_counts(), (2, 3));
            for _ in 0..2 {
                reconciler.sync_announcements().await.unwrap();
                let actual = speaker.inner.list_active().await.unwrap();
                assert_eq!(actual.len(), expected.len());
                for rule in &expected {
                    let found = actual
                        .iter()
                        .find(|row| row.nlri_hash() == rule.nlri_hash())
                        .unwrap();
                    assert_eq!(wire_action(found).unwrap(), wire_action(rule).unwrap());
                }
            }
            assert_eq!(repo.lifecycle_read_counts(), (2, 5));
            assert_eq!(speaker.announcements.load(SeqCst), 2);
            assert_eq!(
                (success.get(), announced.get()),
                (before.0 + 2.0, before.1 + 2.0)
            );
        }
    }

    #[tokio::test]
    async fn observed_port_order_alias_fails_before_convergence_or_repair() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for observed_action in [FlowSpecAction::discard(), FlowSpecAction::police(7)] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(0);
            let reconciler = ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            );
            let mut expected = Vec::new();
            for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
                let mut owner = action_mitigation(prefix, FlowSpecAction::discard());
                owner.match_criteria.dst_ports = vec![443, 53];
                repo.insert_mitigation(&owner).await.unwrap();
                let mut alias = reconciler.build_flowspec_rule(&owner).unwrap();
                alias.nlri.dst_ports.reverse();
                alias.actions = vec![observed_action.clone()];
                speaker
                    .inner
                    .announce(&alias, crate::fence::fixture::auth())
                    .await
                    .unwrap();
                expected.push(alias);
            }
            let successes = crate::observability::metrics::RECONCILIATION_REPAIRS
                .with_label_values(&["success"]);
            let errors =
                crate::observability::metrics::RECONCILIATION_REPAIRS.with_label_values(&["error"]);
            let announcements = crate::observability::metrics::ANNOUNCEMENTS_TOTAL
                .with_label_values(&["mock", "announced"]);
            let before = (successes.get(), errors.get(), announcements.get());
            for _ in 0..2 {
                assert!(reconciler.sync_announcements().await.is_err());
                assert_eq!(speaker.announcements.load(SeqCst), 0);
                let actual = speaker.inner.list_active().await.unwrap();
                assert_eq!(actual.len(), expected.len());
                for rule in &expected {
                    let found = actual
                        .iter()
                        .find(|row| row.nlri_hash() == rule.nlri_hash())
                        .unwrap();
                    assert_eq!(found.nlri.dst_ports, rule.nlri.dst_ports);
                    assert_eq!(wire_action(found).unwrap(), wire_action(rule).unwrap());
                }
                assert_eq!((successes.get(), errors.get(), announcements.get()), before);
            }
        }
    }

    #[tokio::test]
    async fn source_prefix_delete_failure_preserves_frozen_intent_and_siblings() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for failure in [1, 2] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(failure);
            let reconciler = ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            );
            let mut owner = action_mitigation("192.0.2.1/32", FlowSpecAction::discard());
            owner.match_criteria.src_prefix = Some("198.51.100.0/24".into());
            owner.scope_hash = owner.match_criteria.compute_scope_hash();
            let mut sibling = owner.clone();
            sibling.mitigation_id = uuid::Uuid::new_v4();
            sibling.match_criteria.src_prefix = Some("198.51.100.0/25".into());
            sibling.scope_hash = sibling.match_criteria.compute_scope_hash();
            for mitigation in [&owner, &sibling] {
                repo.insert_mitigation(mitigation).await.unwrap();
                speaker
                    .inner
                    .announce(
                        &crate::domain::mitigation_rule(mitigation).unwrap(),
                        crate::fence::fixture::auth(),
                    )
                    .await
                    .unwrap();
            }
            let request = request_withdrawal(
                repo.as_ref(),
                &owner,
                false,
                "operator",
                "alice",
                "source attack ended".into(),
                true,
                None,
            )
            .await
            .unwrap();
            assert!(
                execute_withdrawal(
                    repo.as_ref(),
                    speaker.as_ref(),
                    false,
                    &request,
                    None,
                    RetryPolicy::Durable,
                    crate::fence::fixture::turn()
                )
                .await
                .is_err()
            );
            for _ in 0..2 {
                assert!(reconciler.reconcile().await.is_err());
                assert_eq!(speaker.announcements.load(SeqCst), 0);
                let pending = repo.pending_withdrawals(None).await.unwrap();
                assert_eq!(pending.len(), 1);
                let retained = &pending[0];
                assert_eq!(
                    (
                        retained.operation_id,
                        retained.actor.as_str(),
                        retained.reason.as_str(),
                        retained.rule_json.as_str()
                    ),
                    (
                        request.operation_id,
                        "alice",
                        "source attack ended",
                        request.rule_json.as_str()
                    )
                );
                assert_eq!(
                    retained.flowspec_rule().unwrap().nlri.src_prefix,
                    owner.match_criteria.src_prefix
                );
                let actual = speaker.inner.list_active().await.unwrap();
                assert_eq!(actual.len(), if failure == 1 { 2 } else { 1 });
                assert!(actual.iter().any(|rule| {
                    rule.nlri_hash()
                        == crate::domain::mitigation_rule(&sibling)
                            .unwrap()
                            .nlri_hash()
                }));
            }
            speaker.mode.store(0, SeqCst);
            execute_withdrawal(
                repo.as_ref(),
                speaker.as_ref(),
                false,
                &request,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn(),
            )
            .await
            .unwrap();
            assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
            assert_eq!(speaker.inner.list_active().await.unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn source_prefix_siblings_do_not_hide_missing_rules_or_get_deleted() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = action_speaker(0);
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        let mut expected = Vec::new();
        for (destination, source, sibling) in [
            ("192.0.2.1/32", "198.51.100.0/24", "198.51.100.0/25"),
            ("2001:db8::1/128", "2001:db8:1::/48", "2001:db8:1::/64"),
        ] {
            let mut owner = action_mitigation(destination, FlowSpecAction::discard());
            owner.match_criteria.src_prefix = Some(source.into());
            owner.scope_hash = owner.match_criteria.compute_scope_hash();
            repo.insert_mitigation(&owner).await.unwrap();
            let desired = reconciler.build_flowspec_rule(&owner).unwrap();
            for source in [None, Some(sibling)] {
                let mut unknown = desired.clone();
                unknown.nlri.src_prefix = source.map(str::to_owned);
                unknown.actions = vec![FlowSpecAction::police(7)];
                speaker
                    .inner
                    .announce(&unknown, crate::fence::fixture::auth())
                    .await
                    .unwrap();
                expected.push(unknown);
            }
            expected.push(desired);
        }
        for _ in 0..3 {
            reconciler.sync_announcements().await.unwrap();
            assert_eq!(speaker.announcements.load(SeqCst), 2);
            let actual = speaker.inner.list_active().await.unwrap();
            assert_eq!(actual.len(), expected.len());
            for rule in &expected {
                let found = actual
                    .iter()
                    .find(|found| found.nlri_hash() == rule.nlri_hash())
                    .unwrap();
                assert_eq!(wire_action(found).unwrap(), wire_action(rule).unwrap());
            }
        }
    }

    #[tokio::test]
    async fn distinct_duplicate_term_nlri_does_not_hide_missing_intent_or_block_quiet_polls() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for (wanted_ports, unknown_ports) in [(vec![53], vec![53, 53]), (vec![53, 53], vec![53])] {
            for unknown_action in [FlowSpecAction::discard(), FlowSpecAction::police(7)] {
                let repo = Arc::new(MockRepository::new());
                let speaker = action_speaker(0);
                let reconciler = ReconciliationLoop::new(
                    repo.clone(),
                    speaker.clone(),
                    30,
                    false,
                    crate::fence::fixture::fence(),
                );
                let mut expected = Vec::new();
                for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
                    let mut owner = action_mitigation(prefix, FlowSpecAction::discard());
                    owner.match_criteria.dst_ports = wanted_ports.clone();
                    repo.insert_mitigation(&owner).await.unwrap();
                    let desired = reconciler.build_flowspec_rule(&owner).unwrap();
                    let mut unknown = desired.clone();
                    unknown.nlri.dst_ports = unknown_ports.clone();
                    unknown.actions = vec![unknown_action.clone()];
                    assert_eq!(ownership_key(&desired), ownership_key(&unknown));
                    assert_ne!(desired.nlri_hash(), unknown.nlri_hash());
                    speaker
                        .inner
                        .announce(&unknown, crate::fence::fixture::auth())
                        .await
                        .unwrap();
                    expected.extend([desired, unknown]);
                }
                for _ in 0..3 {
                    reconciler.sync_announcements().await.unwrap();
                    assert_eq!(speaker.announcements.load(SeqCst), 2);
                    let actual = speaker.inner.list_active().await.unwrap();
                    assert_eq!(actual.len(), expected.len());
                    for rule in &expected {
                        let found = actual
                            .iter()
                            .find(|row| row.nlri_hash() == rule.nlri_hash())
                            .unwrap();
                        assert_eq!(wire_action(found).unwrap(), wire_action(rule).unwrap());
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn ambiguous_or_invalid_desired_key_leaves_independent_repairs_available() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for sibling in ["active", "escalated", "expired", "invalid"] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(0);
            let reconciler = ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            );
            let mut blocked = action_mitigation("2001:db8::1/128", FlowSpecAction::discard());
            if sibling == "invalid" {
                blocked.action_type = ActionType::Police;
                blocked.action_params.rate_bps = Some(0);
            } else {
                let mut other = blocked.clone();
                other.mitigation_id = uuid::Uuid::new_v4();
                other.match_criteria.dst_prefix = "2001:0DB8:0:0:0:0:0:1/128".into();
                other.match_criteria.dst_ports = vec![53, 53];
                other.scope_hash = "legacy duplicate owner".into();
                if sibling == "escalated" {
                    other.status = MitigationStatus::Escalated;
                }
                if sibling == "expired" {
                    other.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
                }
                repo.insert_mitigation(&other).await.unwrap();
            }
            repo.insert_mitigation(&blocked).await.unwrap();
            let healthy = action_mitigation("192.0.2.2/32", FlowSpecAction::police(9));
            repo.insert_mitigation(&healthy).await.unwrap();
            let mut observed = reconciler.build_flowspec_rule(&blocked).unwrap();
            observed.actions = vec![FlowSpecAction::police(7)];
            speaker
                .inner
                .announce(&observed, crate::fence::fixture::auth())
                .await
                .unwrap();
            assert!(reconciler.sync_announcements().await.is_err(), "{sibling}");
            assert_eq!(speaker.announcements.load(SeqCst), 1, "{sibling}");
            let actual = speaker.inner.list_active().await.unwrap();
            assert_eq!(actual.len(), 2);
            let unchanged = actual
                .iter()
                .find(|row| ownership_key(row) == ownership_key(&observed))
                .unwrap();
            assert_eq!(
                wire_action(unchanged).unwrap(),
                wire_action(&observed).unwrap()
            );
        }
    }

    #[tokio::test]
    async fn action_drift_uses_only_its_pop_and_dry_run_sends_no_rpc() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = action_speaker(0);
        let local = action_mitigation("192.0.2.1/32", FlowSpecAction::police(9));
        let mut foreign = local.clone();
        foreign.mitigation_id = uuid::Uuid::new_v4();
        foreign.pop = "another-target".into();
        foreign.action_params.rate_bps = Some(0);
        for owner in [&local, &foreign] {
            repo.insert_mitigation(owner).await.unwrap();
        }
        let state = action_state(repo.clone(), speaker.clone());
        let mut observed = crate::domain::mitigation_rule(&local).unwrap();
        observed.actions = vec![FlowSpecAction::discard()];
        speaker
            .inner
            .announce(&observed, crate::fence::fixture::auth())
            .await
            .unwrap();
        let success =
            crate::observability::metrics::RECONCILIATION_REPAIRS.with_label_values(&["success"]);
        let before = success.get();
        ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            true,
            crate::fence::fixture::fence(),
        )
        .with_app_state(state.clone())
        .sync_announcements()
        .await
        .unwrap();
        assert_eq!(speaker.announcements.load(SeqCst), 0);
        assert_eq!(success.get(), before);
        let active_count = |pop: &str| {
            crate::observability::metrics::RECONCILIATION_ACTIVE_COUNT
                .with_label_values(&[pop])
                .get()
        };
        assert_eq!(active_count(&state.settings.pop), 1.0);
        assert_eq!(active_count("another-target"), 0.0);
        assert_eq!(active_count("local"), 0.0);
        ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(state)
        .sync_announcements()
        .await
        .unwrap();
        assert_eq!(speaker.announcements.load(SeqCst), 1);
        assert_eq!(
            wire_action(&speaker.inner.list_active().await.unwrap()[0]).unwrap(),
            wire_action(&crate::domain::mitigation_rule(&local).unwrap()).unwrap()
        );
        assert_eq!(
            repo.get_mitigation(foreign.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .action_params
                .rate_bps,
            Some(0)
        );
    }

    fn mark_mitigation(prefix: &str, dscp: u8, owner: &str) -> Mitigation {
        let mut mitigation = scoped_mitigation(
            prefix,
            crate::domain::VpnFlowSpecFamily::Ipv4,
            "A",
            "64500:40",
        );
        mitigation.action_type = ActionType::Mark;
        mitigation.action_params.dscp = Some(dscp);
        mitigation.action_params.rate_bps = None;
        mitigation.action_params.injection_owner = owner.into();
        mitigation
    }

    #[tokio::test]
    async fn stored_out_of_range_dscp_fails_before_repair_or_replay_without_writing() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for dscp in [64, 255] {
            for case in ["missing", "drift", "replay"] {
                let repo = Arc::new(MockRepository::new());
                let speaker = action_speaker(0);
                let owner = if case == "replay" {
                    "prefixd.owner"
                } else {
                    ""
                };
                let mitigation = mark_mitigation("192.0.2.1/32", dscp, owner);
                let rule = crate::domain::mitigation_rule(&mitigation).unwrap();
                assert_eq!(rule.actions[0].dscp, Some(dscp));
                assert!(wire_action(&rule).is_err());
                let key_hash = rule.nlri_hash();
                repo.insert_mitigation(&mitigation).await.unwrap();
                if case != "missing" {
                    let mut observed = rule.clone();
                    observed.actions = vec![FlowSpecAction::mark(63)];
                    if case == "replay" {
                        speaker
                            .inner
                            .announce_leased(&observed, 60, crate::fence::fixture::auth())
                            .await
                            .unwrap();
                    } else {
                        speaker
                            .inner
                            .announce(&observed, crate::fence::fixture::auth())
                            .await
                            .unwrap();
                    }
                }
                let reconciler = ReconciliationLoop::new(
                    repo.clone(),
                    speaker.clone(),
                    30,
                    false,
                    crate::fence::fixture::fence(),
                );
                let error = if case == "replay" {
                    let mut readd_failed = false;
                    let error = reconciler
                        .sync_announcements_with(
                            crate::fence::fixture::turn(),
                            true,
                            &mut readd_failed,
                            &mut None,
                            None,
                        )
                        .await
                        .unwrap_err();
                    assert!(readd_failed, "{case} dscp {dscp}");
                    error
                } else {
                    reconciler.sync_announcements().await.unwrap_err()
                };
                assert!(
                    error.to_string().contains(&format!("DSCP {dscp}")),
                    "{case} dscp {dscp}: {error}"
                );
                assert_eq!(speaker.announcements.load(SeqCst), 0, "{case} dscp {dscp}");
                let stored = repo
                    .get_mitigation(mitigation.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(stored.action_params.dscp, Some(dscp));
                assert_eq!(stored.action_params.rate_bps, None);
                assert_eq!(stored.action_params.injection_owner, owner);
                assert_eq!(stored.status, crate::domain::MitigationStatus::Active);
                assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
                let observed = speaker.inner.list_active().await.unwrap();
                if case == "missing" {
                    assert!(observed.is_empty());
                } else {
                    assert_eq!(observed.len(), 1, "{case} dscp {dscp}");
                    assert_eq!(observed[0].nlri_hash(), key_hash);
                    assert_eq!(observed[0].actions[0].dscp, Some(63));
                    if case == "replay" {
                        assert_eq!(observed[0].owner, owner);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn entire_observed_action_inventory_is_validated_before_any_repair() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for mode in [4, 7, 8, 9, 10] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(mode);
            let owner = action_mitigation("192.0.2.1/32", FlowSpecAction::discard());
            repo.insert_mitigation(&owner).await.unwrap();
            let mut drifted = crate::domain::mitigation_rule(&owner).unwrap();
            drifted.actions = vec![FlowSpecAction::police(7)];
            speaker
                .inner
                .announce(&drifted, crate::fence::fixture::auth())
                .await
                .unwrap();
            let reconciler = ReconciliationLoop::new(
                repo,
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            );
            let repairs = &crate::observability::metrics::RECONCILIATION_REPAIRS;
            let before = (
                repairs.with_label_values(&["success"]).get(),
                repairs.with_label_values(&["error"]).get(),
            );
            assert!(
                reconciler.sync_announcements().await.is_err(),
                "mode={mode}"
            );
            assert_eq!(speaker.announcements.load(SeqCst), 0, "mode={mode}");
            assert_eq!(
                (
                    repairs.with_label_values(&["success"]).get(),
                    repairs.with_label_values(&["error"]).get()
                ),
                before
            );
        }
    }

    #[tokio::test]
    async fn pending_cleanup_blocks_drift_even_with_a_historical_invalid_action() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for malformed in [false, true] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(0);
            let owner = action_mitigation("192.0.2.1/32", FlowSpecAction::discard());
            repo.insert_mitigation(&owner).await.unwrap();
            let mut historical = owner.clone();
            historical.action_type = ActionType::Police;
            historical.action_params.rate_bps = Some(0);
            let mut pending = crate::domain::WithdrawalRequest::new(
                &historical,
                false,
                "operator",
                "test",
                "cleanup".into(),
                true,
            )
            .unwrap();
            if malformed {
                pending.rule_json = "{".into();
            }
            repo.begin_withdrawal(&pending, None).await.unwrap();
            let mut observed = crate::domain::mitigation_rule(&owner).unwrap();
            observed.actions = vec![FlowSpecAction::police(7)];
            speaker
                .inner
                .announce(&observed, crate::fence::fixture::auth())
                .await
                .unwrap();
            let reconciler = ReconciliationLoop::new(
                repo,
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            );
            assert_eq!(reconciler.sync_announcements().await.is_err(), malformed);
            assert_eq!(speaker.announcements.load(SeqCst), 0);
            assert_eq!(
                speaker.inner.list_active().await.unwrap()[0].actions[0].rate_bps,
                Some(7)
            );
        }
    }

    #[tokio::test]
    async fn failed_and_uncertain_action_repairs_retry_only_when_still_drifted() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for mode in [3, 6] {
            let repo = Arc::new(MockRepository::new());
            let speaker = action_speaker(mode);
            for prefix in ["192.0.2.2/32", "192.0.2.1/32"] {
                let owner = action_mitigation(prefix, FlowSpecAction::police(9));
                repo.insert_mitigation(&owner).await.unwrap();
                let mut drifted = crate::domain::mitigation_rule(&owner).unwrap();
                drifted.actions = vec![FlowSpecAction::discard()];
                speaker
                    .inner
                    .announce(&drifted, crate::fence::fixture::auth())
                    .await
                    .unwrap();
            }
            let reconciler = ReconciliationLoop::new(
                repo,
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            );
            let metrics = &crate::observability::metrics::RECONCILIATION_REPAIRS;
            let before = (
                metrics.with_label_values(&["success"]).get(),
                metrics.with_label_values(&["error"]).get(),
            );
            assert!(reconciler.sync_announcements().await.is_err());
            assert_eq!(speaker.announcements.load(SeqCst), 2);
            assert_eq!(
                metrics.with_label_values(&["success"]).get(),
                before.0 + 1.0
            );
            assert_eq!(metrics.with_label_values(&["error"]).get(), before.1 + 1.0);
            speaker.mode.store(0, SeqCst);
            reconciler.sync_announcements().await.unwrap();
            reconciler.sync_announcements().await.unwrap();
            assert_eq!(
                speaker.announcements.load(SeqCst),
                if mode == 3 { 3 } else { 2 }
            );
            for rule in speaker.inner.list_active().await.unwrap() {
                assert_eq!(rule.actions[0].rate_bps, Some(9));
            }
        }
    }

    struct PausedActionInventory {
        inner: Arc<FailingWithdrawal>,
        observed: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }
    impl FlowSpecAnnouncer for PausedActionInventory {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn match_support(&self) -> crate::bgp::FlowSpecMatchSupport {
            self.inner.match_support()
        }
        fn reader(&self) -> Option<&dyn FlowSpecReader> {
            Some(self)
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecWriter for PausedActionInventory {
        fn register_scope(&self, scope: Option<&crate::domain::VpnFlowSpecIdentity>) -> Result<()> {
            self.inner.register_scope(scope)
        }
        async fn announce(&self, rule: &FlowSpecRule, auth: crate::bgp::AddAuth<'_>) -> Result<()> {
            self.inner.announce(rule, auth).await
        }
        async fn withdraw(&self, rule: &FlowSpecRule, turn: &crate::fence::Turn) -> Result<()> {
            self.inner.withdraw(rule, turn).await
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecReader for PausedActionInventory {
        async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
            let snapshot = self.inner.list_active().await?;
            self.observed.notify_one();
            self.release.notified().await;
            Ok(snapshot)
        }
    }

    #[tokio::test]
    async fn action_repair_rechecks_lifecycle_and_uses_the_current_payload() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for change in [
            "withdrawn",
            "pending",
            "expired",
            "foreign",
            "key",
            "duplicate_term",
            "port_order",
            "replacement",
            "action",
            "converged",
            "invalid",
            "cleanup",
        ] {
            let repo = Arc::new(MockRepository::new());
            let inner = action_speaker(0);
            let speaker = Arc::new(PausedActionInventory {
                inner: inner.clone(),
                observed: Default::default(),
                release: Default::default(),
            });
            let mut owner = action_mitigation("192.0.2.1/32", FlowSpecAction::discard());
            owner.match_criteria.dst_ports = vec![443, 53];
            repo.insert_mitigation(&owner).await.unwrap();
            let mut observed = crate::domain::mitigation_rule(&owner).unwrap();
            observed.actions = vec![FlowSpecAction::police(1)];
            inner
                .inner
                .announce(&observed, crate::fence::fixture::auth())
                .await
                .unwrap();
            let state = action_state(repo.clone(), speaker.clone());
            let reconciler = ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            )
            .with_app_state(state.clone());
            let mut repair = Box::pin(reconciler.sync_announcements());
            assert!(futures_util::poll!(&mut repair).is_pending());
            tokio::time::timeout(EVENT_WAIT, speaker.observed.notified())
                .await
                .unwrap();
            let guard = state.mitigation_lock.lock().await;
            match change {
                "withdrawn" | "replacement" => {
                    owner.status = MitigationStatus::Withdrawn;
                    inner
                        .inner
                        .withdraw(&observed, crate::fence::fixture::turn())
                        .await
                        .unwrap();
                }
                "pending" => owner.status = MitigationStatus::Pending,
                "expired" => {
                    owner.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1)
                }
                "foreign" => owner.pop = "another-target".into(),
                "key" => owner.match_criteria.dst_prefix = "192.0.2.3/32".into(),
                "duplicate_term" => owner.match_criteria.dst_ports.push(53),
                "port_order" => owner.match_criteria.dst_ports.reverse(),
                "action" | "converged" | "invalid" => {
                    owner.action_type = ActionType::Police;
                    owner.action_params.rate_bps = Some(match change {
                        "action" => 9,
                        "converged" => 1,
                        _ => 0,
                    });
                }
                "cleanup" => {
                    request_withdrawal(
                        repo.as_ref(),
                        &owner,
                        false,
                        "operator",
                        "test",
                        "test".into(),
                        true,
                        None,
                    )
                    .await
                    .unwrap();
                }
                _ => unreachable!(),
            }
            repo.update_mitigation(&owner).await.unwrap();
            if change == "replacement" {
                let replacement = action_mitigation("192.0.2.1/32", FlowSpecAction::police(7));
                repo.insert_mitigation(&replacement).await.unwrap();
                inner
                    .inner
                    .announce(
                        &crate::domain::mitigation_rule(&replacement).unwrap(),
                        crate::fence::fixture::auth(),
                    )
                    .await
                    .unwrap();
            }
            speaker.release.notify_one();
            // Explicit polling reaches the held lifecycle lock without scheduler timing.
            assert!(
                futures_util::poll!(&mut repair).is_pending(),
                "repair must wait for lifecycle lock: {change}"
            );
            assert_eq!(
                inner.announcements.load(SeqCst),
                0,
                "repair must wait for lifecycle lock: {change}"
            );
            drop(guard);
            let result = tokio::time::timeout(EVENT_WAIT, repair).await.unwrap();
            assert_eq!(result.is_err(), change == "invalid", "{change}");
            assert_eq!(
                inner.announcements.load(SeqCst),
                usize::from(change == "action"),
                "{change}"
            );
            if change == "action" || change == "replacement" {
                assert_eq!(
                    inner.inner.list_active().await.unwrap()[0].actions[0].rate_bps,
                    Some(if change == "action" { 9 } else { 7 })
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn startup_runs_once_then_waits_for_the_interval() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let speaker = Arc::new(FailingWithdrawal {
            inner: MockAnnouncer::new(),
            mode: AtomicUsize::new(0),
            announcements: AtomicUsize::new(0),
            inventories: AtomicUsize::new(0),
        });
        let reconciler = ReconciliationLoop::new(
            Arc::new(MockRepository::new()),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        let (shutdown, rx) = broadcast::channel(1);
        let task = tokio::spawn(async move { reconciler.run(rx).await });
        tokio::task::yield_now().await;
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        tokio::time::advance(Duration::from_secs(29)).await;
        tokio::task::yield_now().await;
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(speaker.inventories.load(SeqCst), 2);
        shutdown.send(()).unwrap();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn standby_loop_runs_nothing_and_a_regained_fence_reconciles_at_once() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FailingWithdrawal {
            inner: MockAnnouncer::new(),
            mode: AtomicUsize::new(0),
            announcements: AtomicUsize::new(0),
            inventories: AtomicUsize::new(0),
        });
        let fence = Arc::new(crate::fence::ControllerFence::new(false));
        let state = action_state(repo.clone(), speaker.clone())
            .with_fence(fence.clone())
            .unwrap();
        let reconciler = ReconciliationLoop::new(
            repo,
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(state);
        let (shutdown, rx) = broadcast::channel(1);
        let task = tokio::spawn(async move { reconciler.run(rx).await });
        let settle = || async {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        };
        let runs = || speaker.inventories.load(SeqCst);
        tokio::time::advance(Duration::from_secs(90)).await;
        settle().await;
        assert_eq!(runs(), 0, "standby reconciled");
        fence.set(true);
        settle().await;
        assert_eq!(runs(), 1, "acquiring the fence reconciles at once");
        tokio::time::advance(Duration::from_secs(30)).await;
        settle().await;
        assert_eq!(runs(), 2);
        fence.set(false);
        settle().await;
        tokio::time::advance(Duration::from_secs(90)).await;
        settle().await;
        assert_eq!(runs(), 2, "lost fence stops the schedule");
        fence.set(true);
        settle().await;
        assert_eq!(runs(), 3, "a regained fence reconciles at once");
        shutdown.send(()).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn blackhole_rows_without_a_frozen_route_fail_closed_without_rpc() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FailingWithdrawal {
            inner: MockAnnouncer::new(),
            mode: AtomicUsize::new(0),
            announcements: AtomicUsize::new(0),
            inventories: AtomicUsize::new(0),
        });
        let blackhole = |ip| {
            let mut mitigation = expired_mitigation(ip);
            mitigation.action_type = ActionType::Blackhole;
            mitigation.match_criteria.protocol = None;
            mitigation.match_criteria.dst_ports.clear();
            mitigation.scope_hash = mitigation
                .match_criteria
                .scope_hash_for(ActionType::Blackhole);
            mitigation
        };
        let expired = blackhole("192.0.2.1");
        let mut live = blackhole("192.0.2.2");
        live.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
        let mut flowspec = expired_mitigation("192.0.2.3");
        flowspec.expires_at = live.expires_at;
        for mitigation in [&expired, &live, &flowspec] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        );
        // Rows without a frozen route fail their own expiry and repair; FlowSpec still repairs.
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.announcements.load(SeqCst), 1);
        let announced = speaker.inner.list_active().await.unwrap();
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].nlri.dst_prefix, "192.0.2.3/32");
        assert!(
            repo.get_mitigation(expired.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert!(reconciler.build_flowspec_rule(&live).is_err());
        let coerced = FlowSpecRule::new(
            crate::domain::FlowSpecNlri::from(&live.match_criteria),
            FlowSpecAction {
                dscp: None,
                action_type: ActionType::Blackhole,
                rate_bps: None,
            },
        );
        assert!(wire_action(&coerced).is_err());

        // Unreadable pending intent (a FlowSpec rule labelled blackhole) blocks repair before any RPC.
        let mut request = crate::domain::WithdrawalRequest::new(
            &flowspec,
            false,
            "operator",
            "test",
            "test".into(),
            true,
        )
        .unwrap();
        request.rule_kind = "blackhole".into();
        repo.begin_withdrawal(&request, None).await.unwrap();
        speaker
            .inner
            .withdraw(&announced[0], crate::fence::fixture::turn())
            .await
            .unwrap();
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.announcements.load(SeqCst), 1);
        assert_eq!(speaker.inner.announced_count().await, 0);
        assert!(
            repo.get_mitigation(flowspec.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
    }

    fn blackhole_config(next_hop: &str, community: &str) -> crate::config::BlackholeConfig {
        crate::config::BlackholeConfig {
            enabled: true,
            next_hop_ipv4: Some(next_hop.parse().unwrap()),
            next_hop_ipv6: Some("2001:db8:ffff::66".parse().unwrap()),
            communities: vec![community.into()],
            ..Default::default()
        }
    }

    /// Enforced, live blackhole intent frozen with next hop 192.0.2.66 and 64512:1.
    fn blackhole_row(ip: &str) -> Mitigation {
        let address: std::net::IpAddr = ip.parse().unwrap();
        let prefix = ipnet::IpNet::from(address);
        let rule = crate::domain::BlackholeRule::from_config(
            &blackhole_config("192.0.2.66", "64512:1"),
            prefix,
        )
        .unwrap();
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "test".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.to_string(),
                    ..Default::default()
                },
                action_type: ActionType::Blackhole,
                action_params: ActionParams {
                    blackhole: Some(rule),
                    ..Default::default()
                },
                ttl_seconds: 600,
                reason: "test".into(),

                unban_hold_seconds: 0,
            },
            ip.into(),
            AttackVector::Unknown,
        );
        mitigation.activate();
        mitigation.origin_mode = Some(crate::config::OperationMode::Enforced);
        mitigation
    }

    fn frozen(mitigation: &Mitigation) -> crate::bgp::BlackholeRoute {
        crate::domain::blackhole_rule(mitigation)
            .unwrap()
            .route()
            .unwrap()
    }

    /// A POP-scoped loop whose current configuration is `config`.
    fn blackhole_reconciler(
        repo: Arc<dyn RepositoryTrait>,
        speaker: Arc<dyn FlowSpecAnnouncer>,
        config: crate::config::BlackholeConfig,
        dry_run: bool,
    ) -> ReconciliationLoop {
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.pop = "test".into();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.mode = crate::config::OperationMode::Enforced;
        settings.blackhole = config;
        let state = AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        ReconciliationLoop::new(repo, speaker, 30, dry_run, crate::fence::fixture::fence())
            .with_app_state(state)
    }

    fn live_config() -> crate::config::BlackholeConfig {
        blackhole_config("192.0.2.66", "64512:1")
    }

    async fn status(repo: &MockRepository, mitigation: &Mitigation) -> MitigationStatus {
        repo.get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status
    }

    async fn seed_terminal_orphan(
        repo: &MockRepository,
        speaker: &FaultyBlackholes,
        ip: &str,
    ) -> Mitigation {
        let mut orphan = blackhole_row(ip);
        orphan.status = MitigationStatus::Withdrawn;
        repo.insert_mitigation(&orphan).await.unwrap();
        speaker
            .inner
            .announce_blackhole(&frozen(&orphan), crate::fence::fixture::auth())
            .await
            .unwrap();
        orphan
    }

    async fn audits_for(
        repo: &MockRepository,
        mitigation: &Mitigation,
    ) -> Vec<crate::observability::AuditEntry> {
        let id = mitigation.mitigation_id.to_string();
        repo.list_audit(&crate::db::ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.target_id.as_deref() == Some(id.as_str()))
        .collect()
    }

    /// A TTL extended after the expired read, but before the lifecycle lock
    /// is free, is seen on the fresh row: nothing is withdrawn.
    #[tokio::test]
    async fn expiry_rechecks_an_extension_under_the_lifecycle_lock() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        let mut extended = expired_mitigation("192.0.2.71");
        repo.insert_mitigation(&extended).await.unwrap();
        speaker
            .announce(
                &crate::domain::mitigation_rule(&extended).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        let state = action_state(repo.clone(), speaker.clone());
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(state.clone());
        let guard = state.mitigation_lock.lock().await;
        let mut expiry = Box::pin(reconciler.expire_mitigations());
        assert!(futures_util::poll!(&mut expiry).is_pending());
        extended.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(5);
        repo.update_mitigation(&extended).await.unwrap();
        drop(guard);
        expiry.await.unwrap();
        assert_eq!(status(&repo, &extended).await, MitigationStatus::Active);
        assert_eq!(speaker.list_active().await.unwrap().len(), 1);
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    }

    /// A pending request whose row has left the active set is skipped: no
    /// speaker deletion, no error, and the immutable intent stays pending.
    #[tokio::test]
    async fn expiry_skips_a_pending_request_whose_row_is_no_longer_active() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        let mitigation = action_mitigation("192.0.2.72/32", FlowSpecAction::discard());
        repo.insert_mitigation(&mitigation).await.unwrap();
        speaker
            .announce(
                &crate::domain::mitigation_rule(&mitigation).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        let request = request_withdrawal(
            repo.as_ref(),
            &mitigation,
            false,
            "operator",
            "alice",
            "test".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let mut left = mitigation.clone();
        left.status = MitigationStatus::Withdrawn;
        repo.update_mitigation(&left).await.unwrap();
        let state = action_state(repo.clone(), speaker.clone());
        ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(state)
        .expire_mitigations()
        .await
        .unwrap();
        assert_eq!(speaker.list_active().await.unwrap().len(), 1);
        let pending = repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].operation_id, request.operation_id);
    }

    /// A retried withdrawal counts under its requester: detector unban, safelist or operator.
    #[tokio::test]
    async fn retried_withdrawals_count_under_their_requester() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let counter = |reason| {
            crate::observability::metrics::MITIGATIONS_WITHDRAWN
                .with_label_values(&["discard", "test", reason])
                .get()
        };
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        let state = action_state(repo.clone(), speaker.clone());
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_alerting(state.alerting.clone())
        .with_app_state(state.clone());
        let alerts = Arc::clone(&*state.alerting.read().await);
        for (prefix, actor_type, actor, reason, other) in [
            (
                "192.0.2.73/32",
                "detector",
                "a",
                "detector_unban",
                "operator",
            ),
            (
                "192.0.2.74/32",
                "operator",
                "a",
                "operator",
                "detector_unban",
            ),
            // A safelist withdrawal left to reconciliation keeps its reason.
            (
                "192.0.2.75/32",
                "system",
                crate::domain::SAFELIST_RECHECK_ACTOR,
                "safelisted",
                "operator",
            ),
        ] {
            let mitigation = action_mitigation(prefix, FlowSpecAction::discard());
            repo.insert_mitigation(&mitigation).await.unwrap();
            speaker
                .announce(
                    &crate::domain::mitigation_rule(&mitigation).unwrap(),
                    crate::fence::fixture::auth(),
                )
                .await
                .unwrap();
            request_withdrawal(
                repo.as_ref(),
                &mitigation,
                false,
                actor_type,
                actor,
                "test".into(),
                true,
                None,
            )
            .await
            .unwrap();
            let (before, untouched) = (counter(reason), counter(other));
            reconciler.expire_mitigations().await.unwrap();
            assert_eq!(
                status(&repo, &mitigation).await,
                MitigationStatus::Withdrawn
            );
            assert_eq!(counter(reason), before + 1.0, "{actor_type}");
            assert_eq!(counter(other), untouched, "{actor_type}");
            let audit = audits_for(&repo, &mitigation).await;
            let alert = alerts.lock_notified().pop().unwrap();
            assert_eq!(
                alert.actor_type.as_deref(),
                Some(audit[0].actor_type.as_str())
            );
            assert_eq!(alert.actor_id, audit[0].actor_id);
        }
        // A recheck that finds another actor's saved request, after a lost commit
        // reply, reports that request and not its own reason. An operator or a
        // detector may have the recheck's name.
        let recheck = crate::domain::SAFELIST_RECHECK_ACTOR;
        let mut reported = Vec::new();
        for (prefix, actor_type, saved, source, caller) in [
            (
                "192.0.2.76/32",
                "system",
                recheck,
                None,
                "inventory-recheck",
            ),
            (
                "192.0.2.77/32",
                "system",
                "inventory-recheck",
                None,
                recheck,
            ),
            ("192.0.2.78/32", "operator", recheck, None, recheck),
            ("192.0.2.79/32", "detector", recheck, Some(recheck), recheck),
        ] {
            let mitigation = action_mitigation(prefix, FlowSpecAction::discard());
            repo.insert_mitigation(&mitigation).await.unwrap();
            let mitigation = repo
                .get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap();
            let mut request =
                WithdrawalRequest::new(&mitigation, false, actor_type, saved, "test".into(), true)
                    .unwrap();
            request.detector_source = source.map(Into::into);
            repo.begin_withdrawal(&request, None).await.unwrap();
            let logs = CapturedLogs::default();
            let _capture = capture(
                tracing_subscriber::fmt()
                    .with_writer(logs.clone())
                    .with_ansi(false)
                    .finish(),
            );
            let before = counter("safelisted");
            let turn = reconciler.fence.begin_turn().unwrap();
            reconciler
                .withdraw_unsafe_rule(
                    repo.as_ref(),
                    &mitigation,
                    caller,
                    "test".into(),
                    &turn,
                    None,
                )
                .await
                .unwrap();
            let warned = logs
                .text()
                .contains("destination safelisted after admission");
            reported.push((prefix, counter("safelisted") - before, warned));
            let audit = audits_for(&repo, &mitigation).await;
            let alert = alerts.lock_notified().pop().unwrap();
            assert_eq!(
                alert.actor_type.as_deref(),
                Some(audit[0].actor_type.as_str())
            );
            assert_eq!(alert.actor_id, audit[0].actor_id);
        }
        assert_eq!(
            reported,
            [
                ("192.0.2.76/32", 1.0, true),
                ("192.0.2.77/32", 0.0, false),
                ("192.0.2.78/32", 0.0, false),
                ("192.0.2.79/32", 0.0, false),
            ]
        );
    }

    #[tokio::test]
    async fn blackhole_ambiguous_delete_stays_pending_and_is_never_reannounced() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        // Rejection before removal, and removal with a lost reply.
        for fault in [1, 2] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let reconciler =
                blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
            let withdrawn = blackhole_row("192.0.2.1");
            let mut expired = blackhole_row("192.0.2.2");
            expired.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
            for mitigation in [&withdrawn, &expired] {
                repo.insert_mitigation(mitigation).await.unwrap();
                speaker
                    .inner
                    .announce_blackhole(&frozen(mitigation), crate::fence::fixture::auth())
                    .await
                    .unwrap();
            }
            speaker.withdraw_fault.store(fault, SeqCst);
            let request = request_withdrawal(
                repo.as_ref(),
                &withdrawn,
                false,
                "operator",
                "alice",
                "attack over".into(),
                true,
                None,
            )
            .await
            .unwrap();
            assert_eq!(request.rule_kind, "blackhole");
            assert!(
                execute_withdrawal(
                    repo.as_ref(),
                    speaker.as_ref(),
                    false,
                    &request,
                    None,
                    RetryPolicy::Durable,
                    crate::fence::fixture::turn()
                )
                .await
                .is_err()
            );
            for _ in 0..2 {
                // Operator retry and TTL expiry both fail; the missing route is never re-added.
                assert!(reconciler.reconcile().await.is_err(), "fault={fault}");
                assert_eq!(speaker.adds.load(SeqCst), 0, "fault={fault}");
                for mitigation in [&withdrawn, &expired] {
                    assert!(status(&repo, mitigation).await.is_active());
                }
                let pending = repo.pending_withdrawals(None).await.unwrap();
                assert_eq!(pending.len(), 2);
                let kept = pending
                    .iter()
                    .find(|pending| pending.mitigation_id == withdrawn.mitigation_id)
                    .unwrap();
                assert_eq!(
                    (
                        kept.operation_id,
                        kept.actor.as_str(),
                        kept.reason.as_str(),
                        kept.rule_kind.as_str(),
                        kept.rule_json.as_str()
                    ),
                    (
                        request.operation_id,
                        "alice",
                        "attack over",
                        "blackhole",
                        request.rule_json.as_str()
                    )
                );
            }
            assert_eq!(speaker.routes().await.len(), if fault == 1 { 2 } else { 0 });
            speaker.withdraw_fault.store(0, SeqCst);
            reconciler.reconcile().await.unwrap();
            assert_eq!(status(&repo, &withdrawn).await, MitigationStatus::Withdrawn);
            assert_eq!(status(&repo, &expired).await, MitigationStatus::Expired);
            assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
            assert!(speaker.routes().await.is_empty());
            assert_eq!(speaker.adds.load(SeqCst), 0);
        }
    }

    struct SlowExportSpeaker {
        enabled: std::sync::atomic::AtomicBool,
        read_time: Duration,
        completed: std::sync::Mutex<Vec<ipnet::IpNet>>,
    }

    impl FlowSpecAnnouncer for SlowExportSpeaker {
        fn backend(&self) -> &'static str {
            "mock"
        }

        fn export_observer(&self) -> Option<&dyn crate::bgp::ExportObserver> {
            self.enabled.load(SeqCst).then_some(self)
        }
        fn flowspec_export_observer(&self) -> Option<&dyn crate::bgp::ExportObserver> {
            self.enabled.load(SeqCst).then_some(self)
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for SlowExportSpeaker {
        async fn announce(&self, _: &FlowSpecRule, _auth: crate::bgp::AddAuth<'_>) -> Result<()> {
            panic!("export observation must not announce")
        }

        async fn withdraw(&self, _: &FlowSpecRule, _turn: &crate::fence::Turn) -> Result<()> {
            panic!("export observation must not withdraw")
        }
    }

    #[async_trait::async_trait]
    impl crate::bgp::ExportObserver for SlowExportSpeaker {
        async fn flowspec_exports(
            &self,
            nlri: &crate::domain::FlowSpecNlri,
        ) -> Result<Option<Vec<crate::bgp::PeerExport>>> {
            self.blackhole_exports(&nlri.dst_prefix.parse().unwrap())
                .await
        }
        async fn blackhole_exports(
            &self,
            prefix: &ipnet::IpNet,
        ) -> Result<Option<Vec<crate::bgp::PeerExport>>> {
            tokio::time::sleep(self.read_time).await;
            // Record only completed reads: timeout may poll a future once even
            // when the pass deadline has already elapsed.
            self.completed.lock().unwrap().push(*prefix);
            Ok(Some(vec![crate::bgp::PeerExport {
                peer_address: "192.0.2.10".into(),
                disposition: crate::bgp::ExportDisposition::Committed,
                reason: String::new(),
                explain_code: String::new(),
                detail: String::new(),
                advertised_path_id: 0,
            }]))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn blackhole_export_reads_rotate_under_the_pass_budget() {
        use crate::domain::ExportObservation;
        use crate::observability::metrics::{
            BLACKHOLE_EXPORT_PEERS, BLACKHOLE_EXPORT_READ_ERRORS, BLACKHOLE_UNEXPORTED,
        };
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let speaker = Arc::new(SlowExportSpeaker {
            enabled: std::sync::atomic::AtomicBool::new(true),
            read_time: Duration::from_secs(6),
            completed: std::sync::Mutex::new(vec![]),
        });
        let reconciler = blackhole_reconciler(
            Arc::new(MockRepository::new()),
            speaker.clone(),
            live_config(),
            false,
        );
        let store = &reconciler.state.as_ref().unwrap().export_evidence;
        let candidates: Vec<_> = [
            "192.0.2.1/32",
            "192.0.2.2/32",
            "2001:db8::1/128",
            "2001:db8::2/128",
        ]
        .into_iter()
        .enumerate()
        .map(|(index, prefix)| {
            (
                uuid::Uuid::from_u128(index as u128 + 1),
                prefix.parse::<ipnet::IpNet>().unwrap(),
            )
        })
        .collect();

        // Only the first six-second read fits in each ten-second pass. Four
        // candidates also catch a cursor that advances past the timed-out read.
        for (pass, candidate) in candidates.iter().enumerate() {
            let mut unordered = candidates.clone();
            unordered.rotate_left((pass + 2) % candidates.len());
            if pass % 2 == 0 {
                unordered.reverse();
            }
            let started = tokio::time::Instant::now();
            reconciler
                .observe_blackhole_exports(Some(unordered), None, Some(0))
                .await;
            assert!(started.elapsed() >= EXPORT_OBSERVATION_BUDGET);
            // Tokio timers round wakeups to millisecond boundaries.
            assert!(started.elapsed() <= EXPORT_OBSERVATION_BUDGET + Duration::from_millis(1));
            let observed: Vec<_> = candidates
                .iter()
                .filter(|(id, _)| {
                    store.get(*id, Some(0)).unwrap().status == ExportObservation::Observed
                })
                .copied()
                .collect();
            assert_eq!(observed, vec![*candidate], "pass {pass}");
            let summary = store.summary(Some(0));
            assert_eq!((summary.blackholes, summary.errors), (4, 3));
            assert_eq!(summary.counts.committed, 1);
        }
        let expected: Vec<_> = candidates.iter().map(|(_, prefix)| *prefix).collect();
        assert_eq!(*speaker.completed.lock().unwrap(), expected);

        // Unknown inventory and unsupported observation retain the complete
        // snapshot and cursor; an authoritative empty inventory clears it.
        let previous = store.summary(Some(0));
        let previous_rows: Vec<_> = candidates
            .iter()
            .map(|(id, _)| store.get(*id, Some(0)))
            .collect();
        reconciler
            .observe_blackhole_exports(None, None, Some(0))
            .await;
        assert_eq!(reconciler.export_cursor.load(SeqCst), candidates.len());
        speaker.enabled.store(false, SeqCst);
        reconciler
            .observe_blackhole_exports(Some(candidates.clone()), None, Some(0))
            .await;
        assert_eq!(reconciler.export_cursor.load(SeqCst), candidates.len());
        reconciler
            .observe_blackhole_exports(Some(vec![]), None, Some(0))
            .await;
        assert_eq!(reconciler.export_cursor.load(SeqCst), candidates.len());
        assert_eq!(store.summary(Some(0)), previous);
        assert_eq!(
            candidates
                .iter()
                .map(|(id, _)| store.get(*id, Some(0)))
                .collect::<Vec<_>>(),
            previous_rows
        );
        assert_eq!(BLACKHOLE_EXPORT_READ_ERRORS.get(), 3.0);
        assert_eq!(
            BLACKHOLE_EXPORT_PEERS
                .with_label_values(&["committed"])
                .get(),
            1.0
        );
        speaker.enabled.store(true, SeqCst);
        reconciler
            .observe_blackhole_exports(Some(vec![]), None, Some(0))
            .await;
        assert_eq!(store.summary(Some(0)).blackholes, 0);
        assert_eq!(reconciler.export_cursor.load(SeqCst), candidates.len());
        assert!(
            candidates
                .iter()
                .all(|(id, _)| store.get(*id, Some(0)).is_none())
        );
        assert_eq!(BLACKHOLE_EXPORT_READ_ERRORS.get(), 0.0);
        for disposition in crate::bgp::ExportDisposition::ALL {
            assert_eq!(
                BLACKHOLE_EXPORT_PEERS
                    .with_label_values(&[disposition.as_str()])
                    .get(),
                0.0
            );
        }
        for reason in crate::domain::UNEXPORTED_REASONS {
            assert_eq!(BLACKHOLE_UNEXPORTED.with_label_values(&[reason]).get(), 0.0);
        }
        assert_eq!(*speaker.completed.lock().unwrap(), expected);
        reconciler
            .observe_blackhole_exports(Some(candidates.clone()), None, Some(0))
            .await;
        assert_eq!(
            speaker.completed.lock().unwrap().last(),
            Some(&candidates[0].1)
        );
        assert_eq!(speaker.completed.lock().unwrap().len(), 5);
    }

    /// A rule the pass budget cuts off carries its cause structurally, so
    /// doctor reports it unobserved instead of parsing error text as a failure.
    #[tokio::test(start_paused = true)]
    async fn doctor_budget_cutoff_export_row_has_a_structured_cause() {
        use crate::domain::{ExportObservation, FlowSpecNlri};
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let speaker = Arc::new(SlowExportSpeaker {
            enabled: std::sync::atomic::AtomicBool::new(true),
            read_time: Duration::from_secs(6),
            completed: std::sync::Mutex::new(vec![]),
        });
        let reconciler = blackhole_reconciler(
            Arc::new(MockRepository::new()),
            speaker.clone(),
            live_config(),
            false,
        );
        let candidates: Vec<_> = [1u128, 2]
            .into_iter()
            .map(|n| {
                (
                    uuid::Uuid::from_u128(n),
                    FlowSpecNlri {
                        dst_prefix: format!("192.0.2.{n}/32"),
                        ..Default::default()
                    },
                )
            })
            .collect();
        let started = tokio::time::Instant::now();
        reconciler
            .observe_exports(None, Some(candidates.clone()), None, Some(0))
            .await;
        assert!(started.elapsed() >= EXPORT_OBSERVATION_BUDGET);
        assert!(started.elapsed() <= EXPORT_OBSERVATION_BUDGET + Duration::from_millis(1));
        let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
        let observed = store.get(candidates[0].0, Some(0)).unwrap();
        assert_eq!(observed.status, ExportObservation::Observed);
        assert!(!observed.budget_exhausted());
        let cut_off = store.get(candidates[1].0, Some(0)).unwrap();
        assert_eq!(cut_off.status, ExportObservation::Error);
        assert!(cut_off.budget_exhausted());
        assert!(cut_off.error.is_some());
        assert_eq!(
            *speaker.completed.lock().unwrap(),
            vec![candidates[0].1.dst_prefix.parse().unwrap()]
        );
    }

    /// With K reads per budget, the head moves K places per pass, so every
    /// one of N blackholes is read within ceil(N/K) passes.
    #[tokio::test(start_paused = true)]
    async fn blackhole_export_rotation_advances_by_the_reads_in_each_pass() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        // Two four-second reads fit in each ten-second pass; the third is cut off.
        let speaker = Arc::new(SlowExportSpeaker {
            enabled: std::sync::atomic::AtomicBool::new(true),
            read_time: Duration::from_secs(4),
            completed: std::sync::Mutex::new(vec![]),
        });
        let reconciler = blackhole_reconciler(
            Arc::new(MockRepository::new()),
            speaker.clone(),
            live_config(),
            false,
        );
        let candidates: Vec<_> = (1..=5u8)
            .map(|host| {
                (
                    uuid::Uuid::from_u128(host.into()),
                    format!("192.0.2.{host}/32")
                        .parse::<ipnet::IpNet>()
                        .unwrap(),
                )
            })
            .collect();
        for _ in 0..candidates.len().div_ceil(2) {
            reconciler
                .observe_blackhole_exports(Some(candidates.clone()), None, Some(0))
                .await;
        }
        let mut read = speaker.completed.lock().unwrap().clone();
        assert_eq!(read.len(), 6);
        read.sort();
        read.dedup();
        assert_eq!(
            read,
            candidates
                .iter()
                .map(|(_, prefix)| *prefix)
                .collect::<Vec<_>>(),
            "every blackhole is read within ceil(N/K) passes"
        );
        assert_eq!(reconciler.export_cursor.load(SeqCst), 6);
    }

    /// After loss and regain, a failed refresh keeps the previous owner's rows
    /// in health as historical, but the export gauges never count them as
    /// current: no committed peers and no unexported alert from old evidence.
    #[tokio::test]
    async fn historical_export_evidence_is_not_published_as_current_metrics() {
        use crate::bgp::{ExportDisposition, PeerExport};
        use crate::observability::metrics::{
            BLACKHOLE_EXPORT_PEERS, BLACKHOLE_EXPORT_READ_ERRORS, BLACKHOLE_UNEXPORTED,
        };
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let speaker = Arc::new(MockAnnouncer::new());
        let reconciler = blackhole_reconciler(
            Arc::new(MockRepository::new()),
            speaker.clone(),
            live_config(),
            false,
        );
        let state = reconciler.state.clone().unwrap();
        let export = |disposition, reason: &str| {
            Ok(vec![PeerExport {
                peer_address: "192.0.2.10".into(),
                disposition,
                reason: reason.into(),
                explain_code: String::new(),
                detail: String::new(),
                advertised_path_id: 0,
            }])
        };
        let committed = (uuid::Uuid::from_u128(1), "192.0.2.1/32".parse().unwrap());
        let withheld = (uuid::Uuid::from_u128(2), "192.0.2.2/32".parse().unwrap());
        let candidates = vec![committed, withheld];
        let gauges = || {
            (
                ExportDisposition::ALL.map(|disposition| {
                    BLACKHOLE_EXPORT_PEERS
                        .with_label_values(&[disposition.as_str()])
                        .get()
                }),
                crate::domain::UNEXPORTED_REASONS
                    .iter()
                    .map(|reason| BLACKHOLE_UNEXPORTED.with_label_values(&[reason]).get())
                    .sum::<f64>(),
                BLACKHOLE_EXPORT_READ_ERRORS.get(),
            )
        };
        speaker.set_exports(committed.1, export(ExportDisposition::Committed, ""));
        speaker.set_exports(
            withheld.1,
            export(ExportDisposition::Withheld, "export_policy"),
        );
        reconciler
            .observe_blackhole_exports(Some(candidates.clone()), None, Some(0))
            .await;
        assert_eq!(gauges(), ([1.0, 1.0, 0.0], 1.0, 0.0));

        state.fence.set(false);
        state.fence.set(true);
        for (_, prefix) in &candidates {
            speaker.set_exports(*prefix, Err("speaker unavailable".into()));
        }
        reconciler
            .observe_blackhole_exports(Some(candidates.clone()), None, Some(1))
            .await;
        let summary = state
            .fence
            .with_observation_epoch(|epoch| state.export_evidence.summary(epoch));
        assert!(summary.historical);
        assert_eq!(summary.counts.committed, 1, "health keeps historical rows");
        assert_eq!(summary.unexported.len(), 1);
        assert_eq!(
            gauges(),
            ([0.0, 0.0, 0.0], 0.0, 2.0),
            "historical rows are read errors, not current export"
        );

        // A fresh complete read is current again.
        speaker.set_exports(
            withheld.1,
            export(ExportDisposition::Withheld, "export_policy"),
        );
        reconciler
            .observe_blackhole_exports(Some(candidates.clone()), None, Some(1))
            .await;
        assert_eq!(gauges(), ([0.0, 1.0, 0.0], 1.0, 1.0));
    }

    struct PausedExportPrerequisite {
        inner: MockAnnouncer,
        inventory: bool,
        paused: std::sync::atomic::AtomicBool,
        started: tokio::sync::Notify,
        proceed: tokio::sync::Notify,
        export_reads: AtomicUsize,
    }

    impl FlowSpecAnnouncer for PausedExportPrerequisite {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn blackhole(&self) -> Option<&dyn BlackholeSpeaker> {
            Some(self)
        }
        fn peer_observer(&self) -> Option<&dyn PeerObserver> {
            Some(self)
        }
        fn export_observer(&self) -> Option<&dyn ExportObserver> {
            Some(self)
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for PausedExportPrerequisite {
        async fn announce(&self, _: &FlowSpecRule, _auth: crate::bgp::AddAuth<'_>) -> Result<()> {
            panic!("the seeded route needs no mutation")
        }
        async fn withdraw(&self, _: &FlowSpecRule, _turn: &crate::fence::Turn) -> Result<()> {
            panic!("the seeded route needs no mutation")
        }
    }

    #[async_trait::async_trait]
    impl BlackholeSpeaker for PausedExportPrerequisite {
        async fn announce_blackhole(
            &self,
            _: &crate::bgp::BlackholeRoute,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> Result<crate::bgp::AddOutcome> {
            panic!("the seeded route needs no mutation")
        }
        async fn announce_leased_blackhole(
            &self,
            _: &crate::bgp::BlackholeRoute,
            _: u32,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> Result<(crate::bgp::LeaseGeneration, crate::bgp::AddOutcome)> {
            panic!("the seeded route needs no mutation")
        }
        async fn withdraw_blackhole(
            &self,
            _: &ipnet::IpNet,
            _: &str,
            _turn: &crate::fence::Turn,
        ) -> Result<()> {
            panic!("the seeded route needs no mutation")
        }
        async fn list_blackholes(&self) -> Result<crate::bgp::BlackholeInventory> {
            let snapshot = self.inner.list_blackholes().await?;
            if self.inventory && self.paused.load(SeqCst) {
                self.started.notify_one();
                self.proceed.notified().await;
            }
            Ok(snapshot)
        }
        async fn read_blackhole(
            &self,
            route: &crate::bgp::BlackholeRoute,
        ) -> Result<crate::bgp::BlackholeRouteRead> {
            self.inner.read_blackhole(route).await
        }
    }

    #[async_trait::async_trait]
    impl PeerObserver for PausedExportPrerequisite {
        async fn session_status(&self) -> Result<Vec<PeerStatus>> {
            let mut snapshot = self.inner.session_status().await?;
            if !self.inventory && self.paused.load(SeqCst) {
                snapshot[0].state = crate::bgp::SessionState::Active;
                self.started.notify_one();
                self.proceed.notified().await;
            }
            Ok(snapshot)
        }
    }

    #[async_trait::async_trait]
    impl ExportObserver for PausedExportPrerequisite {
        async fn blackhole_exports(
            &self,
            prefix: &ipnet::IpNet,
        ) -> Result<Option<Vec<crate::bgp::PeerExport>>> {
            self.export_reads.fetch_add(1, SeqCst);
            self.inner.blackhole_exports(prefix).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn export_prerequisites_crossing_fence_loss_keep_the_previous_snapshot() {
        use crate::domain::{BlackholeExportEvidence, ExportObservation};
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for inventory in [false, true] {
            let repo = Arc::new(MockRepository::new());
            let peer = PeerStatus {
                name: "192.0.2.10".into(),
                address: "192.0.2.10".into(),
                state: crate::bgp::SessionState::Established,
                ..PeerStatus::default()
            };
            let speaker = Arc::new(PausedExportPrerequisite {
                inner: MockAnnouncer::with_peers(vec![peer.clone()]),
                inventory,
                paused: std::sync::atomic::AtomicBool::new(true),
                started: tokio::sync::Notify::new(),
                proceed: tokio::sync::Notify::new(),
                export_reads: AtomicUsize::new(0),
            });
            let mitigation = blackhole_row("192.0.2.1");
            repo.insert_mitigation(&mitigation).await.unwrap();
            let route = frozen(&mitigation);
            speaker
                .inner
                .announce_blackhole(&route, crate::fence::fixture::auth())
                .await
                .unwrap();
            let reconciler = Arc::new(blackhole_reconciler(
                repo,
                speaker.clone(),
                live_config(),
                false,
            ));
            let state = reconciler.state.clone().unwrap();
            let old_time = jiff::Timestamp::from_second(0).unwrap();
            let original = BlackholeExportEvidence::from_read(
                &speaker.inner.blackhole_exports(&route.prefix()).await,
                Some(&[peer]),
                old_time,
            );
            state.export_evidence.replace(
                old_time,
                0,
                [(
                    mitigation.mitigation_id,
                    (route.prefix().to_string(), original.clone()),
                )]
                .into(),
            );
            let pass = tokio::spawn({
                let reconciler = reconciler.clone();
                async move { reconciler.reconcile().await }
            });
            speaker.started.notified().await;
            state.fence.set(false);
            state.fence.set(true);
            speaker.paused.store(false, SeqCst);
            speaker.proceed.notify_one();
            let result = pass.await.unwrap();
            if inventory {
                // Inventory belongs to the fenced repair stage. Peer observation
                // runs after that stage and only invalidates export evidence.
                assert!(matches!(
                    result.unwrap_err().downcast_ref::<PrefixdError>(),
                    Some(PrefixdError::FenceLost)
                ));
            } else {
                result.unwrap();
            }

            let retained = state.fence.with_observation_epoch(|epoch| {
                state
                    .export_evidence
                    .get(mitigation.mitigation_id, epoch)
                    .unwrap()
            });
            assert!(retained.historical, "inventory={inventory}");
            assert_eq!(retained.observed_at, Some(old_time));
            assert_eq!(retained.peers, original.peers);
            assert_eq!(
                retained.not_established_peers,
                original.not_established_peers
            );
            assert_eq!(
                speaker.export_reads.load(SeqCst),
                0,
                "stale prerequisites start no export read"
            );
            assert_eq!(reconciler.export_cursor.load(SeqCst), 0);
            assert!(state.observations.current(Some(1)).speaker.is_none());

            reconciler.reconcile().await.unwrap();
            let current = state.fence.with_observation_epoch(|epoch| {
                state
                    .export_evidence
                    .get(mitigation.mitigation_id, epoch)
                    .unwrap()
            });
            assert!(!current.historical);
            assert_eq!(current.status, ExportObservation::Observed);
            assert_ne!(current.observed_at, Some(old_time));
            assert_eq!(current.counts.committed, 1);
            assert_eq!(current.not_established_peers, Some(vec![]));
            assert_eq!(speaker.export_reads.load(SeqCst), 1);
        }
    }

    struct PausedExportRead {
        started: tokio::sync::Notify,
        proceed: tokio::sync::Notify,
    }

    impl FlowSpecAnnouncer for PausedExportRead {
        fn backend(&self) -> &'static str {
            "mock"
        }

        fn export_observer(&self) -> Option<&dyn crate::bgp::ExportObserver> {
            Some(self)
        }
        fn flowspec_export_observer(&self) -> Option<&dyn crate::bgp::ExportObserver> {
            Some(self)
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for PausedExportRead {
        async fn announce(&self, _: &FlowSpecRule, _auth: crate::bgp::AddAuth<'_>) -> Result<()> {
            panic!("export observation must not announce")
        }

        async fn withdraw(&self, _: &FlowSpecRule, _turn: &crate::fence::Turn) -> Result<()> {
            panic!("export observation must not withdraw")
        }
    }

    #[async_trait::async_trait]
    impl crate::bgp::ExportObserver for PausedExportRead {
        async fn flowspec_exports(
            &self,
            nlri: &crate::domain::FlowSpecNlri,
        ) -> Result<Option<Vec<crate::bgp::PeerExport>>> {
            self.blackhole_exports(&nlri.dst_prefix.parse().unwrap())
                .await
        }
        async fn blackhole_exports(
            &self,
            _: &ipnet::IpNet,
        ) -> Result<Option<Vec<crate::bgp::PeerExport>>> {
            self.started.notify_one();
            self.proceed.notified().await;
            Ok(Some(vec![crate::bgp::PeerExport {
                peer_address: "192.0.2.10".into(),
                disposition: crate::bgp::ExportDisposition::Committed,
                reason: String::new(),
                explain_code: String::new(),
                detail: String::new(),
                advertised_path_id: 0,
            }]))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn export_read_crossing_fence_loss_cannot_publish_current_evidence() {
        use crate::domain::{BlackholeExportEvidence, ExportObservation};
        use crate::observability::metrics::BLACKHOLE_EXPORT_PEERS;
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for regain_in_flight in [false, true] {
            let speaker = Arc::new(PausedExportRead {
                started: tokio::sync::Notify::new(),
                proceed: tokio::sync::Notify::new(),
            });
            let reconciler = Arc::new(blackhole_reconciler(
                Arc::new(MockRepository::new()),
                speaker.clone(),
                live_config(),
                false,
            ));
            let state = reconciler.state.clone().unwrap();
            let id = uuid::Uuid::new_v4();
            let prefix: ipnet::IpNet = "192.0.2.1/32".parse().unwrap();
            let old_time = jiff::Timestamp::from_second(0).unwrap();
            let old = BlackholeExportEvidence::from_read(&Ok(Some(vec![])), None, old_time);
            state
                .export_evidence
                .replace(old_time, 0, [(id, (prefix.to_string(), old))].into());
            BLACKHOLE_EXPORT_PEERS
                .with_label_values(&["committed"])
                .set(12.0);
            let pass = tokio::spawn({
                let reconciler = reconciler.clone();
                async move {
                    reconciler
                        .observe_blackhole_exports(Some(vec![(id, prefix)]), None, Some(0))
                        .await
                }
            });
            speaker.started.notified().await;
            state.fence.set(false);
            if regain_in_flight {
                state.fence.set(true);
            }
            speaker.proceed.notify_one();
            pass.await.unwrap();
            let retained = state
                .fence
                .with_observation_epoch(|epoch| state.export_evidence.get(id, epoch).unwrap());
            assert!(retained.historical, "regain_in_flight={regain_in_flight}");
            assert_eq!(
                retained.observed_at,
                Some(old_time),
                "crossing pass was discarded"
            );
            assert_eq!(retained.counts.committed, 0);
            assert_eq!(
                BLACKHOLE_EXPORT_PEERS
                    .with_label_values(&["committed"])
                    .get(),
                12.0
            );

            state.fence.set(true);
            speaker.proceed.notify_one();
            reconciler
                .observe_blackhole_exports(Some(vec![(id, prefix)]), None, Some(1))
                .await;
            let current = state
                .fence
                .with_observation_epoch(|epoch| state.export_evidence.get(id, epoch).unwrap());
            assert!(!current.historical);
            assert_eq!(current.status, ExportObservation::Observed);
            assert_eq!(current.counts.committed, 1);
        }
    }

    /// A stalled export read spends the pass's budget and no more: expiry has
    /// run, the lifecycle mutex is free during the stall, the pass returns,
    /// and every unread blackhole is an error (unknown export), keeping its
    /// last complete read's warning, never empty or committed.
    #[tokio::test(start_paused = true)]
    async fn stalled_export_read_is_cut_off_by_the_budget() {
        use crate::bgp::{ExportDisposition, PeerExport};
        use crate::domain::ExportObservation;
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let reconciler = Arc::new(blackhole_reconciler(
            repo.clone(),
            speaker.clone(),
            live_config(),
            false,
        ));
        let rows = [blackhole_row("192.0.2.1"), blackhole_row("192.0.2.2")];
        for mitigation in &rows {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let export = |disposition, reason: &str| {
            Ok(vec![PeerExport {
                peer_address: "192.0.2.10".into(),
                disposition,
                reason: reason.into(),
                explain_code: String::new(),
                detail: String::new(),
                advertised_path_id: 0,
            }])
        };
        speaker.inner.set_exports(
            frozen(&rows[0]).prefix(),
            export(ExportDisposition::Withheld, "export_policy"),
        );
        speaker.inner.set_exports(
            frozen(&rows[1]).prefix(),
            export(ExportDisposition::Committed, ""),
        );
        reconciler.reconcile().await.unwrap();
        let state = reconciler.state.clone().unwrap();
        assert_eq!(state.export_evidence.summary(Some(0)).unexported.len(), 1);

        let expired = expired_mitigation("192.0.2.9");
        repo.insert_mitigation(&expired).await.unwrap();
        speaker.inner.stall_exports.store(true, SeqCst);
        let pass = tokio::spawn({
            let reconciler = reconciler.clone();
            async move { reconciler.reconcile().await }
        });
        tokio::time::sleep(EXPORT_OBSERVATION_BUDGET / 2).await;
        assert!(!pass.is_finished(), "the read is stalled");
        assert!(
            state.mitigation_lock.try_lock().is_ok(),
            "no lifecycle lock is held while reading"
        );
        assert_eq!(status(&repo, &expired).await, MitigationStatus::Expired);
        let started = tokio::time::Instant::now();
        tokio::time::timeout(EXPORT_OBSERVATION_BUDGET * 6, pass)
            .await
            .expect("the budget ends a stalled read")
            .unwrap()
            .unwrap();
        assert!(started.elapsed() <= EXPORT_OBSERVATION_BUDGET);

        let evidence = |mitigation: &Mitigation| {
            state
                .export_evidence
                .get(mitigation.mitigation_id, Some(0))
                .unwrap()
        };
        for row in &rows {
            let evidence = evidence(row);
            assert_eq!(evidence.status, ExportObservation::Error);
            assert_eq!(evidence.peers.len(), 1);
            assert_eq!(evidence.counts.committed, 0);
        }
        assert_eq!(evidence(&rows[0]).warning.unwrap().reason, "export_policy");
        assert_eq!(evidence(&rows[1]).warning, None);
        let summary = state.export_evidence.summary(Some(0));
        assert_eq!((summary.blackholes, summary.errors), (2, 2));
        assert_eq!(summary.unexported.len(), 1);
        assert!(summary.unexported[0].retained);
    }

    /// One export read per active enforced blackhole per pass, never a write;
    /// bounded metrics by disposition and reason; a read error is unknown,
    /// not an empty export; dry-run blackholes are not read.
    #[tokio::test]
    async fn blackhole_export_observation_is_read_only_bounded_and_per_pass() {
        use crate::bgp::{ExportDisposition, PeerExport};
        use crate::domain::ExportObservation;
        use crate::observability::metrics::{
            BLACKHOLE_EXPORT_PEERS, BLACKHOLE_EXPORT_READ_ERRORS, BLACKHOLE_UNEXPORTED,
        };
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        let rows = [
            blackhole_row("192.0.2.1"),
            blackhole_row("192.0.2.2"),
            blackhole_row("192.0.2.3"),
        ];
        let mut simulated = blackhole_row("192.0.2.4");
        simulated.origin_mode = Some(crate::config::OperationMode::DryRun);
        for mitigation in rows.iter().chain([&simulated]) {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let export = |disposition, reason: &str| PeerExport {
            peer_address: "192.0.2.10".into(),
            disposition,
            reason: reason.into(),
            explain_code: String::new(),
            detail: String::new(),
            advertised_path_id: 0,
        };
        let prefix = |mitigation: &Mitigation| frozen(mitigation).prefix();
        speaker.inner.set_exports(
            prefix(&rows[0]),
            Ok(vec![export(ExportDisposition::Committed, "")]),
        );
        speaker.inner.set_exports(
            prefix(&rows[1]),
            Ok(vec![export(ExportDisposition::Withheld, "export_policy")]),
        );
        speaker
            .inner
            .set_exports(prefix(&rows[2]), Err("speaker unavailable".into()));
        let label = |reason| BLACKHOLE_UNEXPORTED.with_label_values(&[reason]).get();

        reconciler.reconcile().await.unwrap();
        let adds = speaker.adds.load(SeqCst);
        assert_eq!(adds, 3, "repairs, not observation, add the missing routes");
        let store = &reconciler.state.as_ref().unwrap().export_evidence;
        let evidence =
            |mitigation: &Mitigation| store.get(mitigation.mitigation_id, Some(0)).unwrap();
        assert_eq!(evidence(&rows[0]).counts.committed, 1);
        assert_eq!(evidence(&rows[0]).warning, None);
        assert_eq!(evidence(&rows[1]).warning.unwrap().reason, "export_policy");
        assert_eq!(evidence(&rows[2]).status, ExportObservation::Error);
        assert!(evidence(&rows[2]).peers.is_empty());
        assert_eq!(evidence(&rows[2]).warning, None);
        // The complete export roster supplies membership without a peer observer.
        assert_eq!(evidence(&rows[0]).not_established_peers, Some(vec![]));
        assert!(
            store.get(simulated.mitigation_id, Some(0)).is_none(),
            "dry-run origin"
        );
        assert_eq!(store.summary(Some(0)).blackholes, 3);
        assert_eq!(label("export_policy"), 1.0);
        assert_eq!(label("no_established_peer"), 0.0);
        assert_eq!(BLACKHOLE_EXPORT_READ_ERRORS.get(), 1.0);
        for (disposition, expected) in [("committed", 1.0), ("withheld", 1.0), ("pending", 0.0)] {
            assert_eq!(
                BLACKHOLE_EXPORT_PEERS
                    .with_label_values(&[disposition])
                    .get(),
                expected
            );
        }

        // The next pass replaces the snapshot and resets the reason series.
        // A speaker-restart selection hold is its own reason, never committed,
        // and drives no repair: the speaker holds the route.
        speaker.inner.set_exports(
            prefix(&rows[1]),
            Ok(vec![export(
                ExportDisposition::Pending,
                "selection_deferred",
            )]),
        );
        reconciler.reconcile().await.unwrap();
        assert_eq!(label("export_policy"), 0.0);
        assert_eq!(label("selection_deferred"), 1.0);
        assert_eq!(label("pending"), 0.0);
        assert_eq!(evidence(&rows[1]).counts.committed, 0);
        assert_eq!(speaker.adds.load(SeqCst), adds, "observation never writes");
        assert_eq!(speaker.deletes.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn blackhole_failed_read_repairs_nothing_and_families_stay_independent() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        let missing = blackhole_row("192.0.2.1");
        let mut expired = blackhole_row("192.0.2.2");
        expired.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let flowspec = action_mitigation("192.0.2.3/32", FlowSpecAction::discard());
        for mitigation in [&missing, &expired, &flowspec] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        speaker
            .inner
            .announce_blackhole(&frozen(&expired), crate::fence::fixture::auth())
            .await
            .unwrap();
        speaker
            .unrecognized
            .lock()
            .unwrap()
            .push(crate::bgp::UnrecognizedRoute {
                prefix: "198.51.100.1/32".parse().unwrap(),
                reason: "nonzero path_id",
            });
        let unknown =
            crate::observability::metrics::UNKNOWN_LOCAL_ROUTES.with_label_values(&["blackhole"]);
        unknown.set(7.0);
        speaker.fail_reads.store(true, SeqCst);
        assert!(reconciler.reconcile().await.is_err());
        // No repair and no unknown-route verdict from a failed read.
        assert_eq!(speaker.adds.load(SeqCst), 0);
        assert_eq!(unknown.get(), 7.0);
        // FlowSpec repair and blackhole expiry cleanup continue.
        assert_eq!(speaker.inner.announced_count().await, 1);
        assert_eq!(status(&repo, &expired).await, MitigationStatus::Expired);
        assert!(speaker.routes().await.is_empty());

        // The reverse: a failed FlowSpec read leaves blackhole repair running.
        speaker.fail_reads.store(false, SeqCst);
        speaker.fail_flowspec_reads.store(true, SeqCst);
        speaker
            .inner
            .withdraw(
                &crate::domain::mitigation_rule(&flowspec).unwrap(),
                crate::fence::fixture::turn(),
            )
            .await
            .unwrap();
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.adds.load(SeqCst), 1);
        assert_eq!(speaker.routes().await, [frozen(&missing)]);
        assert_eq!(speaker.inner.announced_count().await, 0);
        assert_eq!(unknown.get(), 1.0);
    }

    #[tokio::test]
    async fn blackhole_unknown_unrecognized_and_foreign_pop_routes_are_untouched() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        let desired = blackhole_row("192.0.2.1");
        // An unrecognized row holds this desired key, so it is reported, not overwritten.
        let blocked = blackhole_row("192.0.2.2");
        let foreign = |ip| {
            let mut mitigation = blackhole_row(ip);
            mitigation.pop = "another-target".into();
            mitigation
        };
        let foreign_missing = foreign("192.0.2.3");
        let foreign_present = foreign("192.0.2.4");
        let mut foreign_expired = foreign("192.0.2.5");
        foreign_expired.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        for mitigation in [
            &desired,
            &blocked,
            &foreign_missing,
            &foreign_present,
            &foreign_expired,
        ] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let unknown_route = crate::bgp::BlackholeRoute::new(
            "198.51.100.1/32".parse().unwrap(),
            "192.0.2.99".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap();
        for route in [
            frozen(&foreign_present),
            frozen(&foreign_expired),
            unknown_route.clone(),
        ] {
            speaker
                .inner
                .announce_blackhole(&route, crate::fence::fixture::auth())
                .await
                .unwrap();
        }
        let unrecognized = [
            crate::bgp::UnrecognizedRoute {
                prefix: "192.0.2.2/32".parse().unwrap(),
                reason: "unexpected path attributes",
            },
            crate::bgp::UnrecognizedRoute {
                prefix: "198.51.100.2/32".parse().unwrap(),
                reason: "nonzero path_id",
            },
        ];
        *speaker.unrecognized.lock().unwrap() = unrecognized.to_vec();
        for _ in 0..2 {
            assert!(reconciler.reconcile().await.is_err());
            assert_eq!(speaker.adds.load(SeqCst), 1);
            assert_eq!(speaker.deletes.load(SeqCst), 0);
            let routes = speaker.routes().await;
            assert_eq!(routes.len(), 4);
            for route in [
                frozen(&desired),
                frozen(&foreign_present),
                frozen(&foreign_expired),
                unknown_route.clone(),
            ] {
                assert!(routes.contains(&route));
            }
            assert_eq!(*speaker.unrecognized.lock().unwrap(), unrecognized);
            assert!(status(&repo, &foreign_expired).await.is_active());
            // Other POPs' routes and the unknown route, plus both unrecognized rows.
            assert_eq!(
                crate::observability::metrics::UNKNOWN_LOCAL_ROUTES
                    .with_label_values(&["blackhole"])
                    .get(),
                5.0
            );
        }
    }

    /// A live row that expired while the controller was down is withdrawn through
    /// the immutable path on the first reconcile of a fresh loop.
    #[tokio::test]
    async fn overdue_blackhole_is_withdrawn_on_the_first_reconcile_after_a_restart() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let mut overdue = blackhole_row("192.0.2.1");
        overdue.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(2);
        repo.insert_mitigation(&overdue).await.unwrap();
        speaker
            .inner
            .announce_blackhole(&frozen(&overdue), crate::fence::fixture::auth())
            .await
            .unwrap();
        // A fresh loop, as after a restart.
        blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false)
            .reconcile()
            .await
            .unwrap();
        assert_eq!(status(&repo, &overdue).await, MitigationStatus::Expired);
        assert!(speaker.routes().await.is_empty());
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        assert_eq!(speaker.adds.load(SeqCst), 0);
    }

    /// Only a route that exactly matches a terminal, enforced-origin row of this
    /// POP, with no live owner, is withdrawn; everything else is only reported.
    #[tokio::test]
    async fn terminal_row_orphan_is_withdrawn_and_other_routes_are_only_reported() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let terminal = |ip, status| {
            let mut mitigation = blackhole_row(ip);
            mitigation.status = status;
            mitigation
        };
        // Withdrawn locally while the controller ran in dry-run; the route stayed.
        let orphan = terminal("192.0.2.1", MitigationStatus::Withdrawn);
        // The present route differs from the frozen one (another next hop).
        let drifted = terminal("192.0.2.2", MitigationStatus::Expired);
        // A simulation was never sent, so it cannot own a route.
        let mut simulated = terminal("192.0.2.3", MitigationStatus::Expired);
        simulated.origin_mode = Some(crate::config::OperationMode::DryRun);
        // Another POP's terminal row is not this controller's.
        let mut foreign = terminal("192.0.2.4", MitigationStatus::Withdrawn);
        foreign.pop = "another-target".into();
        // A live owner of the same route keeps it.
        let replaced = terminal("192.0.2.5", MitigationStatus::Withdrawn);
        let live = blackhole_row("192.0.2.5");
        for mitigation in [&orphan, &drifted, &simulated, &foreign, &replaced, &live] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let other_next_hop = crate::bgp::BlackholeRoute::new(
            "192.0.2.2/32".parse().unwrap(),
            "192.0.2.99".parse().unwrap(),
            frozen(&drifted).communities().to_vec(),
            vec![],
        )
        .unwrap();
        let no_ledger_row = crate::bgp::BlackholeRoute::new(
            "198.51.100.1/32".parse().unwrap(),
            "192.0.2.66".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap();
        for route in [
            frozen(&orphan),
            other_next_hop.clone(),
            frozen(&simulated),
            frozen(&foreign),
            frozen(&live),
            no_ledger_row.clone(),
        ] {
            speaker
                .inner
                .announce_blackhole(&route, crate::fence::fixture::auth())
                .await
                .unwrap();
        }
        let all = speaker.routes().await;
        let unknown =
            crate::observability::metrics::UNKNOWN_LOCAL_ROUTES.with_label_values(&["blackhole"]);

        // A failed read does nothing.
        speaker.fail_reads.store(true, SeqCst);
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.key_reads.load(SeqCst), 0);
        speaker.fail_reads.store(false, SeqCst);
        // Dry-run reports and sends nothing.
        blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), true)
            .reconcile()
            .await
            .unwrap();
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert_eq!(speaker.key_reads.load(SeqCst), 0);
        assert_eq!(speaker.routes().await, all);
        assert_eq!(unknown.get(), 5.0);

        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
        assert_eq!(
            speaker.key_read_prefixes.lock().unwrap().as_slice(),
            ["192.0.2.1/32"]
        );
        let remaining = speaker.routes().await;
        assert!(!remaining.contains(&frozen(&orphan)));
        assert_eq!(remaining.len(), all.len() - 1);
        assert_eq!(unknown.get(), 4.0);
        assert_eq!(speaker.adds.load(SeqCst), 0);
        // The row stays terminal; the deletion is audited with its reason.
        assert_eq!(status(&repo, &orphan).await, MitigationStatus::Withdrawn);
        let audit = repo
            .list_audit(&crate::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let orphan_id = orphan.mitigation_id.to_string();
        let orphan_audit = audit
            .iter()
            .find(|entry| {
                entry.action == "withdraw" && entry.target_id.as_deref() == Some(orphan_id.as_str())
            })
            .expect("the orphan deletion is audited");
        assert_eq!(orphan_audit.details["reason"], ORPHANED_AFTER_DOWNTIME);
        assert!(orphan_audit.details["operation_id"].is_null());
        assert_eq!(orphan_audit.details["pop"], "test");
        assert_eq!(orphan_audit.details["prefix"], "192.0.2.1/32");
        assert_eq!(orphan_audit.details["next_hop"], "192.0.2.66");
        assert_eq!(orphan_audit.details["owner"], "");
        assert_eq!(
            orphan_audit.details["communities"],
            serde_json::json!(["64512:1", "65535:666"])
        );
        assert_eq!(
            orphan_audit.details["large_communities"],
            serde_json::json!([])
        );
        // Converged: a second pass sends nothing more.
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
    }

    /// A late add can bring back the communities a route had before a change.
    #[tokio::test]
    async fn orphan_cleanup_deletes_a_route_with_earlier_large_communities() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        const LOCAL: [u32; 3] = [64500, 1, 1];
        const MARKER: [u32; 3] = [64500, 900, 1];
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let mut routes = Vec::new();
        for (ip, earlier) in [
            (
                "192.0.2.1",
                vec![vec![crate::domain::LargeCommunity(LOCAL)]],
            ),
            // Control: this row never had the route found on the speaker.
            ("192.0.2.2", vec![]),
        ] {
            let mut row = blackhole_row(ip);
            row.status = MitigationStatus::Withdrawn;
            let rule = row.action_params.blackhole.as_mut().unwrap();
            rule.large_communities = vec![LOCAL];
            let leftover = rule.route().unwrap();
            rule.large_communities.push(MARKER);
            row.upstreams = Some(crate::domain::UpstreamIntent {
                providers: vec![crate::domain::UpstreamProvider {
                    name: "transit-a".into(),
                    marker: crate::domain::LargeCommunity(MARKER),
                }],
                earlier_large_communities: earlier,
                withdrawn_not_established: vec![],
            });
            repo.insert_mitigation(&row).await.unwrap();
            speaker
                .inner
                .announce_blackhole(&leftover, crate::fence::fixture::auth())
                .await
                .unwrap();
            routes.push((row, leftover));
        }
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.routes().await, [routes[1].1.clone()]);
        assert_eq!(speaker.deletes.load(SeqCst), 1);

        // The final route, marker included, is deleted too. The audit log is an
        // API answer, so its entry leaves the marker out.
        let (row, _) = &routes[1];
        speaker
            .inner
            .announce_blackhole(&frozen(row), crate::fence::fixture::auth())
            .await
            .unwrap();
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.routes().await, []);
        let audits = audits_for(&repo, row).await;
        assert_eq!(audits.len(), 1);
        assert_eq!(
            audits[0].details["large_communities"],
            serde_json::json!(["64500:1:1"])
        );
    }

    #[tokio::test]
    async fn operator_withdrawal_during_orphan_walk_deletes_and_audits_once() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let admitted = blackhole_row("192.0.2.5");
        let mut older = admitted.clone();
        older.mitigation_id = uuid::Uuid::new_v4();
        older.status = MitigationStatus::Withdrawn;
        older.created_at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(2);
        older.updated_at = older.created_at;
        repo.insert_mitigation(&older).await.unwrap();
        let fence = crate::fence::fixture::fence();
        let clock = Arc::new(crate::clock::ManualClock::new(jiff::Timestamp::now()));
        let state =
            blackhole_expiry_state(repo.clone(), speaker.clone(), clock.clone(), fence.clone());
        let reconciler = Arc::new(
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence.clone())
                .with_app_state(state.clone()),
        );
        speaker.block_blackhole_read.store(true, SeqCst);
        let hook_repo = repo.clone();
        let hook_speaker = speaker.clone();
        let hook_admitted = admitted.clone();
        speaker.before_blackhole_read.set(move || {
            futures_util::FutureExt::now_or_never(hook_repo.insert_mitigation(&hook_admitted))
                .expect("mock insert")
                .unwrap();
            futures_util::FutureExt::now_or_never(
                hook_speaker
                    .inner
                    .announce_blackhole(&frozen(&hook_admitted), crate::fence::fixture::auth()),
            )
            .expect("mock announce")
            .unwrap();
        });
        let pass = tokio::spawn({
            let reconciler = reconciler.clone();
            async move {
                let turn = crate::fence::fixture::turn();
                let mut readd = false;
                let mut readd_failed = false;
                let mut observe = None;
                let mut failed = HashSet::new();
                let mut pass_expiry = PassExpiry::new(turn, &mut failed);
                reconciler
                    .sync_blackholes_with(
                        turn,
                        &mut readd,
                        &mut readd_failed,
                        &mut observe,
                        Some(&mut pass_expiry),
                    )
                    .await
            }
        });
        speaker.blackhole_read_entered.notified().await;
        let request = request_withdrawal(
            repo.as_ref(),
            &admitted,
            false,
            "operator",
            "alice",
            "operator note".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let turn = state.fence.begin_turn().unwrap();
        execute_withdrawal(
            repo.as_ref(),
            speaker.as_ref(),
            false,
            &request,
            None,
            RetryPolicy::Durable,
            &turn,
        )
        .await
        .unwrap();
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        speaker.release_blackhole_read.notify_one();
        assert!(pass.await.unwrap().is_ok());
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        assert_eq!(
            speaker.blackhole_delete_prefixes.lock().unwrap().as_slice(),
            ["192.0.2.5/32"]
        );
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
        assert_eq!(
            speaker.key_read_prefixes.lock().unwrap().as_slice(),
            ["192.0.2.5/32"]
        );
        let audits = audits_for(&repo, &admitted).await;
        assert_eq!(audits.len(), 1, "{audits:?}");
        assert_eq!(audits[0].details["reason"], "operator note");
        assert!(audits_for(&repo, &older).await.is_empty());
    }

    #[tokio::test]
    async fn expiry_during_orphan_walk_deletes_and_audits_once() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let mut admitted = blackhole_row("192.0.2.5");
        admitted.created_at = start - jiff::SignedDuration::from_secs(30);
        admitted.updated_at = admitted.created_at;
        admitted.expires_at = start - jiff::SignedDuration::from_secs(1);
        let mut older = admitted.clone();
        older.mitigation_id = uuid::Uuid::new_v4();
        older.status = MitigationStatus::Withdrawn;
        older.created_at = start - jiff::SignedDuration::from_hours(2);
        older.updated_at = older.created_at;
        repo.insert_mitigation(&older).await.unwrap();
        let fence = crate::fence::fixture::fence();
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state =
            blackhole_expiry_state(repo.clone(), speaker.clone(), clock.clone(), fence.clone());
        let reconciler = Arc::new(
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence.clone())
                .with_app_state(state.clone()),
        );
        speaker.block_blackhole_read.store(true, SeqCst);
        let hook_repo = repo.clone();
        let hook_speaker = speaker.clone();
        let hook_admitted = admitted.clone();
        speaker.before_blackhole_read.set(move || {
            futures_util::FutureExt::now_or_never(hook_repo.insert_mitigation(&hook_admitted))
                .expect("mock insert")
                .unwrap();
            futures_util::FutureExt::now_or_never(
                hook_speaker
                    .inner
                    .announce_blackhole(&frozen(&hook_admitted), crate::fence::fixture::auth()),
            )
            .expect("mock announce")
            .unwrap();
        });
        let pass = tokio::spawn({
            let reconciler = reconciler.clone();
            async move {
                let turn = crate::fence::fixture::turn();
                let mut readd = false;
                let mut readd_failed = false;
                let mut observe = None;
                let mut failed = HashSet::new();
                let mut pass_expiry = PassExpiry::new(turn, &mut failed);
                reconciler
                    .sync_blackholes_with(
                        turn,
                        &mut readd,
                        &mut readd_failed,
                        &mut observe,
                        Some(&mut pass_expiry),
                    )
                    .await
            }
        });
        speaker.blackhole_read_entered.notified().await;
        let mut failed = HashSet::new();
        reconciler
            .clone()
            .expire_due_now(&mut failed)
            .await
            .unwrap();
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        speaker.release_blackhole_read.notify_one();
        assert!(pass.await.unwrap().is_ok());
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        assert_eq!(
            speaker.blackhole_delete_prefixes.lock().unwrap().as_slice(),
            ["192.0.2.5/32"]
        );
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
        assert_eq!(status(&repo, &admitted).await, MitigationStatus::Expired);
        let audits = audits_for(&repo, &admitted).await;
        assert_eq!(audits.len(), 1, "{audits:?}");
        assert_eq!(audits[0].details["reason"], "TTL expired");
        assert!(audits_for(&repo, &older).await.is_empty());
    }

    #[tokio::test]
    async fn orphan_cleanup_reads_each_eligible_key_once() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let live = blackhole_row("192.0.2.10");
        repo.insert_mitigation(&live).await.unwrap();
        speaker
            .inner
            .announce_blackhole(&frozen(&live), crate::fence::fixture::auth())
            .await
            .unwrap();
        let first = seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await;
        let second = seed_terminal_orphan(&repo, &speaker, "192.0.2.2").await;
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 2);
        assert_eq!(
            speaker.key_read_prefixes.lock().unwrap().as_slice(),
            ["192.0.2.1/32", "192.0.2.2/32"]
        );
        assert_eq!(speaker.deletes.load(SeqCst), 2);
        assert_eq!(audits_for(&repo, &first).await.len(), 1);
        assert_eq!(audits_for(&repo, &second).await.len(), 1);
        assert!(audits_for(&repo, &live).await.is_empty());
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 2);
        assert_eq!(speaker.deletes.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn orphan_cleanup_leaves_a_changed_same_owner_path_alone() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let orphan = seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await;
        let original = frozen(&orphan);
        let changed = crate::bgp::BlackholeRoute::new(
            original.prefix(),
            "192.0.2.99".parse().unwrap(),
            original.communities().to_vec(),
            original.large_communities().to_vec(),
        )
        .unwrap();
        // Change the RIB after the complete inventory snapshot, independently
        // of the keyed read.
        speaker.block_blackhole_read.store(true, SeqCst);
        let reconciler = Arc::new(blackhole_reconciler(
            repo.clone(),
            speaker.clone(),
            live_config(),
            false,
        ));
        let task = tokio::spawn({
            let reconciler = reconciler.clone();
            async move { reconciler.reconcile().await }
        });
        tokio::time::timeout(EVENT_WAIT, speaker.blackhole_read_entered.notified())
            .await
            .expect("the inventory snapshot is ready");
        speaker
            .inner
            .announce_blackhole(&changed, crate::fence::fixture::auth())
            .await
            .unwrap();
        speaker.release_blackhole_read.notify_one();
        task.await.unwrap().unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert!(audits_for(&repo, &orphan).await.is_empty());
        assert_eq!(speaker.routes().await, [changed]);
    }

    #[tokio::test]
    async fn orphan_cleanup_leaves_a_foreign_owner_path_alone() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let orphan = seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await;
        let foreign = frozen(&orphan).with_owner("other-owner");
        let hook_speaker = speaker.clone();
        let hook_original = frozen(&orphan);
        let hook_foreign = foreign.clone();
        speaker.before_key_read.set(move || {
            futures_util::FutureExt::now_or_never(hook_speaker.inner.withdraw_blackhole(
                &hook_original.prefix(),
                "",
                crate::fence::fixture::turn(),
            ))
            .expect("mock withdraw")
            .unwrap();
            futures_util::FutureExt::now_or_never(hook_speaker.inner.announce_leased_blackhole(
                &hook_foreign,
                60,
                crate::fence::fixture::auth(),
            ))
            .expect("mock leased announce")
            .unwrap();
        });
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert!(audits_for(&repo, &orphan).await.is_empty());
        assert_eq!(speaker.routes().await, [foreign]);
    }

    #[tokio::test]
    async fn orphan_cleanup_leaves_a_missing_path_without_mutation() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let orphan = seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await;
        let hook_speaker = speaker.clone();
        let hook_original = frozen(&orphan);
        speaker.before_key_read.set(move || {
            futures_util::FutureExt::now_or_never(hook_speaker.inner.withdraw_blackhole(
                &hook_original.prefix(),
                "",
                crate::fence::fixture::turn(),
            ))
            .expect("mock withdraw")
            .unwrap();
        });
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert!(audits_for(&repo, &orphan).await.is_empty());
        assert!(speaker.routes().await.is_empty());
    }

    #[tokio::test]
    async fn orphan_cleanup_leaves_expired_and_ambiguous_key_reads_alone() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for expired in [true, false] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let orphan = seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await;
            if expired {
                let hook_speaker = speaker.clone();
                let hook_route = frozen(&orphan);
                speaker.before_key_read.set(move || {
                    hook_speaker
                        .expired
                        .lock()
                        .unwrap()
                        .push(hook_route.clone());
                });
            } else {
                *speaker.key_read_result.lock().unwrap() =
                    Some(crate::bgp::BlackholeRouteRead::Ambiguous);
            }
            let reconciler =
                blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
            reconciler.reconcile().await.unwrap();
            assert_eq!(speaker.key_reads.load(SeqCst), 1);
            assert_eq!(speaker.deletes.load(SeqCst), 0);
            assert!(audits_for(&repo, &orphan).await.is_empty());
            assert_eq!(speaker.routes().await, [frozen(&orphan)]);
        }
    }

    #[tokio::test]
    async fn orphan_key_read_failure_leaves_route_for_the_next_pass() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let first = seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await;
        let second = seed_terminal_orphan(&repo, &speaker, "192.0.2.2").await;
        speaker
            .key_read_error_prefixes
            .lock()
            .unwrap()
            .push("192.0.2.1/32".into());
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.key_reads.load(SeqCst), 2);
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        assert!(audits_for(&repo, &first).await.is_empty());
        assert_eq!(audits_for(&repo, &second).await.len(), 1);
        assert_eq!(speaker.routes().await, [frozen(&first)]);
        speaker.key_read_error_prefixes.lock().unwrap().clear();
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 3);
        assert_eq!(speaker.deletes.load(SeqCst), 2);
        let audits = audits_for(&repo, &first).await;
        assert_eq!(audits.len(), 1, "{audits:?}");
        assert_eq!(audits[0].details["reason"], ORPHANED_AFTER_DOWNTIME);
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_key_read_timeout_leaves_route_for_the_next_pass() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let orphan = seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await;
        speaker
            .key_read_page_delays
            .lock()
            .unwrap()
            .extend([Duration::from_secs(2), Duration::from_secs(2)]);
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        let started = tokio::time::Instant::now();
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert!(audits_for(&repo, &orphan).await.is_empty());
        assert_eq!(speaker.routes().await, [frozen(&orphan)]);
        speaker.key_read_page_delays.lock().unwrap().clear();
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 2);
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        assert_eq!(audits_for(&repo, &orphan).await.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_key_read_timeout_skips_remaining_candidates_but_repairs_the_rest() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let orphans = [
            seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await,
            seed_terminal_orphan(&repo, &speaker, "192.0.2.2").await,
            seed_terminal_orphan(&repo, &speaker, "192.0.2.3").await,
        ];
        let active = blackhole_row("192.0.2.50");
        repo.insert_mitigation(&active).await.unwrap();
        speaker
            .key_read_page_delays
            .lock()
            .unwrap()
            .extend([Duration::from_secs(2), Duration::from_secs(2)]);
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        let started = tokio::time::Instant::now();
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert_eq!(speaker.all_adds(), 1);
        for orphan in &orphans {
            assert!(audits_for(&repo, orphan).await.is_empty());
            assert!(speaker.routes().await.contains(&frozen(orphan)));
        }
        speaker.key_read_page_delays.lock().unwrap().clear();
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 4);
        assert_eq!(speaker.deletes.load(SeqCst), 3);
        for orphan in &orphans {
            let audits = audits_for(&repo, orphan).await;
            assert_eq!(audits.len(), 1, "{audits:?}");
            assert_eq!(audits[0].details["reason"], ORPHANED_AFTER_DOWNTIME);
        }
    }

    #[tokio::test]
    async fn fence_flap_during_orphan_key_read_does_not_delete() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let orphan = seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await;
        let fence = Arc::new(crate::fence::ControllerFence::new(true));
        let clock = Arc::new(crate::clock::ManualClock::new(jiff::Timestamp::now()));
        let state =
            blackhole_expiry_state(repo.clone(), speaker.clone(), clock.clone(), fence.clone());
        let reconciler = Arc::new(
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence.clone())
                .with_app_state(state),
        );
        let hook_fence = fence.clone();
        speaker.before_key_read.set(move || {
            hook_fence.set(false);
            hook_fence.set(true);
        });
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.key_reads.load(SeqCst), 1);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert_eq!(speaker.delete_attempts.load(SeqCst), 0);
        assert!(audits_for(&repo, &orphan).await.is_empty());
        assert_eq!(speaker.routes().await, [frozen(&orphan)]);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 2);
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        assert_eq!(audits_for(&repo, &orphan).await.len(), 1);
    }

    #[tokio::test]
    async fn pending_withdrawal_blocks_orphan_cleanup_before_key_read() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let orphan = seed_terminal_orphan(&repo, &speaker, "192.0.2.1").await;
        let request =
            WithdrawalRequest::new(&orphan, false, "operator", "alice", "test".into(), true)
                .unwrap();
        assert_eq!(
            repo.active_mitigation_inventory(Some("test"))
                .await
                .unwrap()
                .len(),
            0
        );
        // Record the pending request after the initial ledger read, with no
        // active row, so only the fresh pending check can block the key read.
        let hook_repo = repo.clone();
        speaker.before_blackhole_read.set(move || {
            hook_repo.insert_withdrawal_for_test(request);
        });
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 0);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert!(audits_for(&repo, &orphan).await.is_empty());
        assert_eq!(
            repo.pending_withdrawals(Some("test")).await.unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn orphan_cleanup_skips_other_pop_and_keeps_a_live_replacement() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let mut other = blackhole_row("192.0.2.1");
        other.status = MitigationStatus::Withdrawn;
        other.pop = "other-pop".into();
        repo.insert_mitigation(&other).await.unwrap();
        speaker
            .inner
            .announce_blackhole(&frozen(&other), crate::fence::fixture::auth())
            .await
            .unwrap();
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 0);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert!(audits_for(&repo, &other).await.is_empty());

        let mut terminal = blackhole_row("192.0.2.2");
        terminal.status = MitigationStatus::Withdrawn;
        repo.insert_mitigation(&terminal).await.unwrap();
        speaker
            .inner
            .announce_blackhole(&frozen(&terminal), crate::fence::fixture::auth())
            .await
            .unwrap();
        let live = blackhole_row("192.0.2.2");
        assert_eq!(frozen(&live), frozen(&terminal));
        // Commit the live replacement after the initial ledger read, so only
        // the fresh ownership check under the lifecycle mutex can see it.
        let hook_repo = repo.clone();
        speaker.before_blackhole_read.set(move || {
            futures_util::FutureExt::now_or_never(hook_repo.insert_mitigation(&live))
                .expect("mock insert")
                .unwrap();
        });
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.key_reads.load(SeqCst), 0);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert!(audits_for(&repo, &terminal).await.is_empty());
        assert_eq!(speaker.routes().await, [frozen(&other), frozen(&terminal)]);
    }

    #[tokio::test]
    async fn safelisted_blackhole_is_withdrawn_rather_than_repaired() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let (tx, mut rx) = broadcast::channel(8);
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false)
            .with_ws_broadcast(tx);
        let victim = blackhole_row("192.0.2.1");
        // Negative control: an unsafelisted victim in the same pass is repaired.
        let other = blackhole_row("192.0.2.9");
        for mitigation in [&victim, &other] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        repo.insert_safelist("192.0.2.0/30", "admin", None)
            .await
            .unwrap();
        for _ in 0..2 {
            reconciler.reconcile().await.unwrap();
            assert_eq!(speaker.adds.load(SeqCst), 1);
            assert_eq!(speaker.routes().await, [frozen(&other)]);
        }
        assert_eq!(status(&repo, &victim).await, MitigationStatus::Withdrawn);
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert!(matches!(
            rx.try_recv().unwrap(),
            WsMessage::MitigationWithdrawn { mitigation_id } if mitigation_id == victim.mitigation_id.to_string()
        ));
        let audit = repo
            .list_audit(&crate::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let entry = audit
            .iter()
            .find(|entry| entry.target_id.as_deref() == Some(&victim.mitigation_id.to_string()))
            .unwrap();
        assert_eq!(entry.action, "withdraw");
        assert!(matches!(
            entry.actor_type,
            crate::observability::ActorType::System
        ));
        assert_eq!(
            entry.details["reason"],
            crate::domain::SAFELISTED_AFTER_ADMISSION
        );
    }

    #[tokio::test]
    async fn blackhole_safelist_lookup_failure_sends_nothing() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        let missing = blackhole_row("192.0.2.1");
        repo.insert_mitigation(&missing).await.unwrap();
        let errors =
            crate::observability::metrics::RECONCILIATION_REPAIRS.with_label_values(&["error"]);
        let before = errors.get();
        repo.fail_safelist.store(true, SeqCst);
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.adds.load(SeqCst), 0);
        assert!(speaker.routes().await.is_empty());
        assert!(status(&repo, &missing).await.is_active());
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert_eq!(errors.get(), before);
        // Negative control: once the lookup works, the same row is repaired.
        repo.fail_safelist.store(false, SeqCst);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.routes().await, [frozen(&missing)]);
    }

    #[tokio::test]
    async fn present_blackhole_safelisted_in_the_database_converges_to_withdrawn() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        let covered = blackhole_row("192.0.2.1");
        let outside = blackhole_row("192.0.2.9");
        for mitigation in [&covered, &outside] {
            repo.insert_mitigation(mitigation).await.unwrap();
            speaker
                .inner
                .announce_blackhole(&frozen(mitigation), crate::fence::fixture::auth())
                .await
                .unwrap();
        }
        // Written straight to the database, as config seeding does; no API call.
        repo.insert_safelist("192.0.2.0/30", "config", None)
            .await
            .unwrap();
        // A failed safelist lookup takes no action.
        repo.fail_safelist.store(true, SeqCst);
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert!(status(&repo, &covered).await.is_active());
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        // Dry-run reports and sends nothing.
        repo.fail_safelist.store(false, SeqCst);
        blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), true)
            .reconcile()
            .await
            .unwrap();
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert!(status(&repo, &covered).await.is_active());
        // The next enforced pass withdraws only the covered route, once.
        for _ in 0..2 {
            reconciler.reconcile().await.unwrap();
            assert_eq!(speaker.deletes.load(SeqCst), 1);
            assert_eq!(speaker.adds.load(SeqCst), 0);
            assert_eq!(speaker.routes().await, [frozen(&outside)]);
        }
        assert_eq!(status(&repo, &covered).await, MitigationStatus::Withdrawn);
        assert!(status(&repo, &outside).await.is_active());
        let audit = repo
            .list_audit(&crate::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let entry = audit
            .iter()
            .find(|entry| entry.target_id.as_deref() == Some(&covered.mitigation_id.to_string()))
            .unwrap();
        assert_eq!(
            entry.details["reason"],
            crate::domain::SAFELISTED_AFTER_ADMISSION
        );
    }

    #[tokio::test]
    async fn blackhole_repair_and_withdrawal_use_the_frozen_route_after_config_change() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        // The configuration changed after both rows were admitted.
        let changed = blackhole_config("192.0.2.77", "64512:2");
        let missing = blackhole_row("192.0.2.1");
        let drifted = blackhole_row("192.0.2.2");
        for mitigation in [&missing, &drifted] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let current =
            crate::domain::BlackholeRule::from_config(&changed, "192.0.2.2/32".parse().unwrap())
                .unwrap()
                .route()
                .unwrap();
        speaker
            .inner
            .announce_blackhole(&current, crate::fence::fixture::auth())
            .await
            .unwrap();
        // Dry-run reports and sends nothing.
        blackhole_reconciler(repo.clone(), speaker.clone(), changed.clone(), true)
            .reconcile()
            .await
            .unwrap();
        assert_eq!(speaker.adds.load(SeqCst), 0);
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), changed, false);
        for _ in 0..2 {
            reconciler.reconcile().await.unwrap();
            assert_eq!(speaker.adds.load(SeqCst), 2);
            let routes = speaker.routes().await;
            assert_eq!(routes.len(), 2);
            for mitigation in [&missing, &drifted] {
                assert!(routes.contains(&frozen(mitigation)));
                assert_eq!(frozen(mitigation).next_hop().to_string(), "192.0.2.66");
            }
        }
        let request = request_withdrawal(
            repo.as_ref(),
            &missing,
            false,
            "operator",
            "alice",
            "test".into(),
            true,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            serde_json::from_str::<crate::domain::BlackholeRule>(&request.rule_json).unwrap(),
            crate::domain::blackhole_rule(&missing).unwrap()
        );
    }

    #[tokio::test]
    async fn pending_blackhole_withdrawal_does_not_block_flowspec_admission_or_repair() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let blackhole = blackhole_row("192.0.2.1");
        repo.insert_mitigation(&blackhole).await.unwrap();
        speaker
            .inner
            .announce_blackhole(&frozen(&blackhole), crate::fence::fixture::auth())
            .await
            .unwrap();
        speaker.withdraw_fault.store(1, SeqCst);
        let request = request_withdrawal(
            repo.as_ref(),
            &blackhole,
            false,
            "operator",
            "alice",
            "test".into(),
            true,
            None,
        )
        .await
        .unwrap();
        assert!(
            execute_withdrawal(
                repo.as_ref(),
                speaker.as_ref(),
                false,
                &request,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn()
            )
            .await
            .is_err()
        );
        // A FlowSpec rule on the same host is a separate, unblocked identity.
        let flowspec = action_mitigation("192.0.2.1/32", FlowSpecAction::discard());
        repo.insert_mitigation(&flowspec).await.unwrap();
        let owner = |mitigation: &Mitigation| {
            let route = MitigationRoute::of(mitigation);
            let scope = mitigation.scope_hash.clone();
            let repo = repo.clone();
            async move {
                crate::domain::find_mitigation_owner(repo.as_ref(), "test", &route, &scope).await
            }
        };
        assert_eq!(
            owner(&flowspec)
                .await
                .unwrap()
                .map(|found| found.mitigation_id),
            Some(flowspec.mitigation_id)
        );
        let candidate = action_mitigation("192.0.2.7/32", FlowSpecAction::discard());
        assert!(owner(&candidate).await.unwrap().is_none());
        // The blackhole itself still reports its pending withdrawal.
        let error = owner(&blackhole).await.unwrap_err();
        assert!(matches!(error, PrefixdError::PendingWithdrawal { .. }));
        assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
        assert_eq!(
            error.to_string(),
            "conflict: blackhole route has a pending withdrawal"
        );
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        reconciler.sync_announcements().await.unwrap();
        assert_eq!(speaker.inner.announced_count().await, 1);
        assert_eq!(speaker.adds.load(SeqCst), 0);
    }

    const LEASE_OWNER: &str = "prefixd.test.0123456789abcdef";

    /// Live leased blackhole intent recorded under `LEASE_OWNER`.
    fn leased_row(ip: &str) -> Mitigation {
        let mut mitigation = blackhole_row(ip);
        mitigation.action_params.blackhole.as_mut().unwrap().owner = LEASE_OWNER.into();
        mitigation
    }

    fn leased_reconciler(
        repo: Arc<MockRepository>,
        speaker: Arc<FaultyBlackholes>,
        lease: Arc<crate::domain::LeaseKeeper>,
    ) -> ReconciliationLoop {
        let config = crate::config::BlackholeConfig {
            leased: true,
            ..live_config()
        };
        blackhole_reconciler(repo, speaker, config, false).with_lease(lease)
    }

    #[tokio::test]
    async fn leased_alert_count_retains_failed_reads_and_clears_after_complete_empty_read() {
        use crate::observability::metrics::LEASED_MITIGATIONS_ACTIVE;
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler =
            leased_reconciler(repo.clone(), Arc::new(FaultyBlackholes::default()), lease);
        LEASED_MITIGATIONS_ACTIVE.reset();
        repo.fail_active_reads.store(true, SeqCst);
        assert!(reconciler.observe_leased_intent().await.is_err());
        assert!(
            !crate::observability::gather_metrics().contains("prefixd_leased_mitigations_active{")
        );
        repo.fail_active_reads.store(false, SeqCst);
        let rule = leased_rule_row("192.0.2.10/32");
        let blackhole = leased_row("192.0.2.1");
        let unleased = action_mitigation("192.0.2.11/32", FlowSpecAction::discard());
        let mut pending = leased_rule_row("192.0.2.12/32");
        pending.status = MitigationStatus::Pending;
        let mut dry_run = leased_rule_row("192.0.2.13/32");
        dry_run.origin_mode = Some(crate::config::OperationMode::DryRun);
        let mut foreign_owner = leased_rule_row("192.0.2.14/32");
        foreign_owner.action_params.injection_owner = "another-owner".into();
        let mut foreign_pop = leased_rule_row("192.0.2.15/32");
        foreign_pop.pop = "another-pop".into();
        for row in [
            &rule,
            &blackhole,
            &unleased,
            &pending,
            &dry_run,
            &foreign_owner,
            &foreign_pop,
        ] {
            repo.insert_mitigation(row).await.unwrap();
        }
        reconciler.observe_leased_intent().await.unwrap();
        let count = LEASED_MITIGATIONS_ACTIVE.with_label_values(&["test"]);
        assert_eq!(count.get(), 2.0);
        repo.fail_active_reads.store(true, SeqCst);
        assert!(reconciler.observe_leased_intent().await.is_err());
        assert_eq!(
            count.get(),
            2.0,
            "unknown inventory retains the last complete count"
        );
        repo.fail_active_reads.store(false, SeqCst);
        for mut row in [rule, blackhole] {
            row.withdraw(None);
            repo.update_mitigation(&row).await.unwrap();
        }
        reconciler.observe_leased_intent().await.unwrap();
        assert_eq!(
            count.get(),
            0.0,
            "unleased, foreign and simulated rows never count"
        );
    }

    /// A successful active-intent read bounds renewal to the latest leased
    /// TTL. Leased FlowSpec and leased blackholes share the bound; an unleased
    /// row with a longer TTL, or a row still pending, does not extend it.
    #[tokio::test]
    async fn a_leased_intent_read_bounds_renewal_to_the_latest_leased_ttl() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        // An empty leased set bounds renewal to the read itself.
        let before = jiff::Timestamp::now();
        reconciler.reconcile().await.unwrap();
        let read_at = lease.health().renew_until.expect("the read was successful");
        assert!(read_at >= before && read_at <= jiff::Timestamp::now());
        // Only committed leased intent counts, whichever route kind holds it.
        let mut rule = leased_rule_row("192.0.2.10/32");
        rule.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
        let mut blackhole = leased_row("192.0.2.1");
        blackhole.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(20);
        let mut unleased = action_mitigation("192.0.2.11/32", FlowSpecAction::discard());
        unleased.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(2);
        let mut pending = leased_rule_row("192.0.2.12/32");
        pending.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(3);
        pending.status = MitigationStatus::Pending;
        for mitigation in [&rule, &blackhole, &unleased, &pending] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        reconciler.reconcile().await.unwrap();
        assert_eq!(lease.health().renew_until, Some(blackhole.expires_at));
    }

    /// A database outage past every leased TTL: reconciliation fails, renewal
    /// continues through `expires_at` plus one lease, then stops at the bound
    /// with no failed renewal recorded. Fail-closed: the unreadable inventory
    /// never refreshes the bound.
    #[tokio::test(start_paused = true)]
    async fn a_database_outage_stops_renewal_one_lease_after_the_leased_ttl() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        let mut row = leased_row("192.0.2.1");
        row.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(120);
        repo.insert_mitigation(&row).await.unwrap();
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_adds.load(SeqCst), 1);
        lease.renew_once(speaker.as_ref()).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);

        repo.fail_active_reads.store(true, SeqCst);
        let mut last_renewed = 0;
        for elapsed in (20..=300).step_by(20) {
            tokio::time::advance(Duration::from_secs(20)).await;
            assert!(reconciler.reconcile().await.is_err());
            let before = speaker.renewals.load(SeqCst);
            lease.renew_once(speaker.as_ref()).await;
            if speaker.renewals.load(SeqCst) > before {
                last_renewed = elapsed;
            }
        }
        // The cutoff is expires_at (120 s) plus one lease (60 s); the last
        // renewal is sent only if its 20 s deadline ends by then.
        assert!((140..=160).contains(&last_renewed), "{last_renewed}");
        let health = lease.health();
        assert_eq!(health.renewal_stopped, Some("ttl_bound"));
        assert_eq!(health.last_renewal_result, Some("success"));
        assert_eq!(health.renew_until, Some(row.expires_at));
        assert_eq!(health.state, crate::domain::LeaseState::EstimateLapsed);
    }

    /// An outage inside the latest leased TTL keeps renewing, including for a
    /// shorter leased row whose own TTL passes meanwhile (the bound is
    /// owner-wide). When reads return, the expired row is withdrawn, never
    /// re-added even by a full re-add, and the row inside its TTL keeps
    /// renewing.
    #[tokio::test(start_paused = true)]
    async fn recovery_from_an_outage_withdraws_expired_rows_and_keeps_live_ones() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        let mut long = leased_row("192.0.2.1");
        long.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(600);
        let mut short = leased_row("192.0.2.2");
        short.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(60);
        for mitigation in [&long, &short] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_adds.load(SeqCst), 2);

        repo.fail_active_reads.store(true, SeqCst);
        for step in 1..=10 {
            tokio::time::advance(Duration::from_secs(20)).await;
            assert!(reconciler.reconcile().await.is_err());
            lease.renew_once(speaker.as_ref()).await;
            assert_eq!(speaker.renewals.load(SeqCst), step);
        }
        assert_eq!(lease.health().renewal_stopped, None);
        // The paused test clock leaves the wall clock behind: expire the short
        // row as 200 s of outage would have.
        let mut expired = repo
            .get_mitigation(short.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        expired.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        repo.update_mitigation(&expired).await.unwrap();

        repo.fail_active_reads.store(false, SeqCst);
        // As a refused renewal would after a lapse: re-add every active row.
        lease.request_readd();
        reconciler.reconcile().await.unwrap();
        assert!(
            !repo
                .get_mitigation(short.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
        assert_eq!(
            speaker.leased_adds.load(SeqCst),
            3,
            "only the live row is re-added"
        );
        let routes = speaker.routes().await;
        let prefixes: Vec<_> = routes
            .iter()
            .map(|route| route.prefix().to_string())
            .collect();
        assert_eq!(prefixes, ["192.0.2.1/32"]);
        lease.renew_once(speaker.as_ref()).await;
        assert_eq!(speaker.renewals.load(SeqCst), 11);
        let health = lease.health();
        assert_eq!(health.renewal_stopped, None);
        assert_eq!(health.renew_until, Some(long.expires_at));
        assert_eq!(health.state, crate::domain::LeaseState::Live);
    }

    /// A standby mutates nothing but reads leased intent on the interval, so
    /// its unfenced renewal follows the same TTL bound as the active
    /// controller. One that cannot read stops at its own bound and reports
    /// `standby`, never `expired`, since the active controller may keep the
    /// lease live.
    #[tokio::test(start_paused = true)]
    async fn standby_reads_leased_intent_and_reports_standby_at_its_bound() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let fence = Arc::new(crate::fence::ControllerFence::new(false));
        let state = action_state(repo.clone(), speaker.clone())
            .with_fence(fence.clone())
            .unwrap();
        let lease =
            Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60).with_fence(fence));
        lease.take_readd();
        lease.observe_add(crate::bgp::LeaseGeneration {
            incarnation: 1,
            sequence: 1,
        });
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(state)
        .with_lease(lease.clone());
        let mut row = leased_row("192.0.2.1");
        row.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(10);
        repo.insert_mitigation(&row).await.unwrap();
        let (shutdown, rx) = broadcast::channel(1);
        let task = tokio::spawn(async move { reconciler.run(rx).await });
        let settle = || async {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        };
        settle().await;
        assert_eq!(lease.health().renew_until, Some(row.expires_at));
        let mut later = leased_row("192.0.2.2");
        later.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(300);
        repo.insert_mitigation(&later).await.unwrap();
        tokio::time::advance(Duration::from_secs(30)).await;
        settle().await;
        assert_eq!(lease.health().renew_until, Some(later.expires_at));
        assert_eq!(speaker.leased_adds.load(SeqCst), 0, "standby adds nothing");
        assert_eq!(lease.health().state, crate::domain::LeaseState::Live);

        repo.fail_active_reads.store(true, SeqCst);
        tokio::time::advance(Duration::from_secs(600)).await;
        settle().await;
        let health = lease.health();
        assert_eq!(health.renewal_stopped, Some("ttl_bound"));
        assert_eq!(health.state, crate::domain::LeaseState::Standby);
        shutdown.send(()).unwrap();
        task.await.unwrap();
    }

    /// ADR 036: the active controller lowers a row's expiry, and the database
    /// goes away. A standby that read since then stops at the hold. One that
    /// did not keeps the expiry it last read, so the original TTL and its
    /// margin still bound its renewal, and nothing later does.
    #[tokio::test(start_paused = true)]
    async fn a_standby_that_missed_a_deferral_is_bounded_by_the_original_ttl() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for read_before_outage in [false, true] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let fence = Arc::new(crate::fence::ControllerFence::new(false));
            let state = action_state(repo.clone(), speaker.clone())
                .with_fence(fence.clone())
                .unwrap();
            let lease = Arc::new(
                crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60)
                    .with_reconcile_interval(30)
                    .with_fence(fence),
            );
            let reconciler = ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            )
            .with_app_state(state)
            .with_lease(lease.clone());
            let start = jiff::Timestamp::now();
            let mut row = leased_rule_row("192.0.2.10/32");
            let original = start + jiff::SignedDuration::from_secs(600);
            let hold = start + jiff::SignedDuration::from_secs(300);
            row.expires_at = original;
            row.unban_hold_requested_until = Some(hold);
            // The active controller added the rule; the standby adopted its lease.
            let rule = crate::domain::mitigation_rule(&row).unwrap();
            lease.take_readd();
            lease.observe_add(
                speaker
                    .announce_leased(&rule, 60, crate::fence::fixture::auth())
                    .await
                    .unwrap(),
            );
            let ban = crate::domain::AttackEvent::from_input(
                serde_json::from_value(serde_json::json!({
                    "event_id": "b1", "timestamp": start, "source": "detector",
                    "victim_ip": row.victim_ip, "vector": "udp_flood", "action": "ban",
                }))
                .unwrap(),
            );
            repo.insert_event(&ban).await.unwrap();
            row.triggering_event_id = ban.event_id;
            row.last_event_id = ban.event_id;
            repo.insert_mitigation(&row).await.unwrap();
            let (shutdown, rx) = broadcast::channel(1);
            let task = tokio::spawn(async move { reconciler.run(rx).await });
            let settle = || async {
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
            };
            settle().await;
            assert_eq!(lease.health().renew_until, Some(original));

            // The active controller commits the deferral one second before the
            // standby's next read.
            tokio::time::advance(Duration::from_secs(29)).await;
            settle().await;
            let unban = crate::domain::AttackEvent::from_input(
                serde_json::from_value(serde_json::json!({
                    "event_id": "u1", "timestamp": start, "source": "detector",
                    "victim_ip": row.victim_ip, "vector": "udp_flood", "action": "unban",
                }))
                .unwrap(),
            );
            let clock = crate::clock::ManualClock::new(start);
            let terms = crate::domain::UnbanTerms::fixture(&unban, &row.pop, &clock);
            repo.begin_unban_plan(&unban, &terms, None).await.unwrap();
            let deferred = repo
                .get_mitigation(row.mitigation_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(deferred.expires_at, hold);
            assert!(deferred.deferred_by.is_some());
            if read_before_outage {
                tokio::time::advance(Duration::from_secs(1)).await;
                settle().await;
                repo.fail_active_reads.store(true, SeqCst);
            } else {
                repo.fail_active_reads.store(true, SeqCst);
                tokio::time::advance(Duration::from_secs(1)).await;
                settle().await;
            }
            // The paused clock leaves the wall clock at the start, so a bound
            // read 30 s in falls due 30 s later on the test clock.
            let (bound, seconds) = if read_before_outage {
                (hold, 330)
            } else {
                (original, 600)
            };
            let mut last_renewed = 30;
            for elapsed in (40..=900).step_by(10) {
                tokio::time::advance(Duration::from_secs(10)).await;
                settle().await;
                assert_eq!(lease.health().renew_until, Some(bound));
                let before = speaker.renewals.load(SeqCst);
                lease.renew_once(speaker.as_ref()).await;
                if speaker.renewals.load(SeqCst) > before {
                    last_renewed = elapsed;
                }
            }
            // Margin 60 s; a renewal starts only if its 20 s deadline fits.
            assert!(
                (seconds + 30..=seconds + 40).contains(&last_renewed),
                "read before outage: {read_before_outage}, last renewal: {last_renewed}"
            );
            assert_eq!(lease.health().renewal_stopped, Some("ttl_bound"));
            shutdown.send(()).unwrap();
            task.await.unwrap();
        }
    }

    /// As at admission, only an unleased repair add that replaced a different
    /// local route counts, once, on the configured POP.
    #[tokio::test]
    async fn replacement_counter_counts_unleased_replaced_repairs() {
        use crate::bgp::AddOutcome;
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let counter =
            crate::observability::metrics::BLACKHOLE_REPLACED.with_label_values(&["test"]);
        for (name, leased, outcome) in [
            ("unleased created", false, Some(AddOutcome::Created)),
            ("unleased unchanged", false, Some(AddOutcome::Unchanged)),
            ("unleased replaced", false, Some(AddOutcome::Replaced)),
            ("leased created", true, Some(AddOutcome::Created)),
            ("leased unchanged", true, Some(AddOutcome::Unchanged)),
            ("leased replaced", true, Some(AddOutcome::Replaced)),
            ("unleased error", false, None),
            ("leased error", true, None),
        ] {
            let before = counter.get();
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
            let (reconciler, row) = if leased {
                let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease);
                (reconciler, leased_row("192.0.2.1"))
            } else {
                let reconciler =
                    blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
                (reconciler, blackhole_row("192.0.2.1"))
            };
            repo.insert_mitigation(&row).await.unwrap();
            // The repair read finds nothing; this route lands just before the add.
            if matches!(outcome, Some(AddOutcome::Unchanged | AddOutcome::Replaced)) {
                let mut raced = row.clone();
                if outcome == Some(AddOutcome::Replaced) {
                    raced.action_params.blackhole.as_mut().unwrap().next_hop =
                        "192.0.2.99".parse().unwrap();
                }
                *speaker.before_add.lock().unwrap() = Some(frozen(&raced));
            }
            speaker.fail_adds.store(outcome.is_none(), SeqCst);
            assert_eq!(
                reconciler.reconcile().await.is_ok(),
                outcome.is_some(),
                "{name}"
            );
            let increment = if !leased && outcome == Some(AddOutcome::Replaced) {
                1.0
            } else {
                0.0
            };
            assert_eq!(counter.get(), before + increment, "{name}");
            // The speaker reported the case's outcome.
            let audited: Vec<String> = repo
                .list_audit(&crate::db::ListParams {
                    limit: 1000,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_iter()
                .filter(|entry| entry.action == "announce")
                .map(|entry| entry.details["outcome"].as_str().unwrap().into())
                .collect();
            let expected_audit: &[&str] = match outcome {
                Some(AddOutcome::Created) => &["created"],
                Some(AddOutcome::Replaced) => &["replaced"],
                _ => &[],
            };
            assert_eq!(audited, expected_audit, "{name}");
            let expected_routes = if outcome.is_some() {
                vec![frozen(&row)]
            } else {
                vec![]
            };
            assert_eq!(speaker.routes().await, expected_routes, "{name}");
            assert_eq!(speaker.adds.load(SeqCst), usize::from(!leased), "{name}");
            assert_eq!(
                speaker.leased_adds.load(SeqCst),
                usize::from(leased),
                "{name}"
            );
        }
    }

    /// A refused renewal wakes the reconciler at once for a full leased re-add,
    /// which adopts the new generation. Unleased rows keep `AddPath`; leased
    /// rows never use it.
    #[tokio::test]
    async fn refused_renewal_triggers_an_immediate_full_leased_readd() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        let leased = [leased_row("192.0.2.1"), leased_row("192.0.2.2")];
        let unleased = blackhole_row("192.0.2.3");
        for mitigation in leased.iter().chain([&unleased]) {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let counts = || (speaker.adds.load(SeqCst), speaker.leased_adds.load(SeqCst));
        // Startup re-adds the leased intent and adopts the generation.
        reconciler.reconcile().await.unwrap();
        assert_eq!(counts(), (1, 2));
        let first = lease.generation().unwrap();
        let routes = speaker.routes().await;
        for mitigation in leased.iter().chain([&unleased]) {
            assert!(routes.contains(&frozen(mitigation)));
        }
        // Converged: nothing is re-added.
        reconciler.reconcile().await.unwrap();
        assert_eq!(counts(), (1, 2));

        // The daemon restarted: the renewal is refused and a re-add requested now.
        speaker.inner.restart().await;
        lease.renew_once(speaker.as_ref()).await;
        assert!(
            tokio::time::timeout(EVENT_WAIT, lease.readd_requested())
                .await
                .is_ok(),
            "a refused renewal must wake the reconciler, not wait for its poll"
        );
        reconciler.reconcile().await.unwrap();
        assert_eq!(counts(), (2, 4));
        let second = lease.generation().unwrap();
        assert_ne!(second.incarnation, first.incarnation);
        assert!(!lease.take_readd(), "the re-add completed");
        assert_eq!(speaker.routes().await.len(), 3);

        // Deletes pass the owner each route was added under.
        for mitigation in [&leased[0], &unleased] {
            let request = request_withdrawal(
                repo.as_ref(),
                mitigation,
                false,
                "operator",
                "alice",
                "attack over".into(),
                true,
                None,
            )
            .await
            .unwrap();
            execute_withdrawal(
                repo.as_ref(),
                speaker.as_ref(),
                false,
                &request,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn(),
            )
            .await
            .unwrap();
        }
        assert_eq!(*speaker.delete_owners.lock().unwrap(), [LEASE_OWNER, ""]);
    }

    /// A leased add returning another generation means earlier state may be
    /// gone: the next pass re-adds every leased route, present ones included.
    #[tokio::test]
    async fn a_changed_generation_re_adds_present_leased_routes_too() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        let [first, second] = [leased_row("192.0.2.1"), leased_row("192.0.2.2")];
        for mitigation in [&first, &second] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_adds.load(SeqCst), 2);
        // The lease lapsed and another add started a new generation; one route is back.
        speaker.inner.expire_lease(LEASE_OWNER).await;
        speaker
            .inner
            .announce_leased_blackhole(&frozen(&second), 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        reconciler.reconcile().await.unwrap();
        // Only the missing route was repaired; its new generation requested a full re-add.
        assert_eq!(speaker.leased_adds.load(SeqCst), 3);
        assert!(lease.take_readd());
        lease.request_readd();
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_adds.load(SeqCst), 5);
        assert!(!lease.take_readd());
        assert_eq!(speaker.adds.load(SeqCst), 0);
    }

    /// A row of ours with no lease time left forces the full re-add; another
    /// owner's rows and unowned rows are reported and never modified.
    #[tokio::test]
    async fn expired_rows_force_a_readd_and_foreign_rows_stay_untouched() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        let desired = leased_row("192.0.2.1");
        repo.insert_mitigation(&desired).await.unwrap();
        let foreign = crate::bgp::BlackholeRoute::new(
            "192.0.2.9/32".parse().unwrap(),
            "192.0.2.66".parse().unwrap(),
            vec![(64512 << 16) | 1],
            vec![],
        )
        .unwrap();
        speaker
            .inner
            .announce_leased_blackhole(
                &foreign.clone().with_owner("other.owner"),
                60,
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        let unowned = crate::bgp::BlackholeRoute::new(
            "192.0.2.10/32".parse().unwrap(),
            "192.0.2.66".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap();
        speaker
            .inner
            .announce_blackhole(&unowned, crate::fence::fixture::auth())
            .await
            .unwrap();
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_adds.load(SeqCst), 1);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_adds.load(SeqCst), 1);
        // The speaker reports our row expired, withdrawal pending.
        *speaker.expired.lock().unwrap() = vec![frozen(&desired)];
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_adds.load(SeqCst), 2);
        speaker.expired.lock().unwrap().clear();
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        let routes = speaker.routes().await;
        assert!(routes.contains(&foreign.with_owner("other.owner")));
        assert!(routes.contains(&unowned));
        assert_eq!(
            crate::observability::metrics::UNKNOWN_LOCAL_ROUTES
                .with_label_values(&["blackhole"])
                .get(),
            2.0
        );
    }

    /// Without the controller's lease, a leased row is never repaired, and never unleased.
    #[tokio::test]
    async fn leased_intent_without_the_lease_fails_closed() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        repo.insert_mitigation(&leased_row("192.0.2.1"))
            .await
            .unwrap();
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.adds.load(SeqCst), 0);
        assert_eq!(speaker.leased_adds.load(SeqCst), 0);
    }

    /// Live leased FlowSpec intent recorded under `LEASE_OWNER`.
    fn leased_rule_row(prefix: &str) -> Mitigation {
        let mut mitigation = action_mitigation(prefix, FlowSpecAction::discard());
        mitigation.action_params.injection_owner = LEASE_OWNER.into();
        mitigation
    }

    /// Leased FlowSpec shares the controller's lease with blackholes: one
    /// generation, and a changed incarnation re-adds both kinds at once, never
    /// through `AddFlowSpec`.
    #[tokio::test]
    async fn restart_probe_readds_leased_flowspec_and_blackholes_without_renewal() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        let rule_row = leased_rule_row("192.0.2.10/32");
        let unleased_rule = action_mitigation("192.0.2.11/32", FlowSpecAction::discard());
        let blackhole = leased_row("192.0.2.1");
        for mitigation in [&rule_row, &unleased_rule, &blackhole] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let counts = || {
            (
                speaker.flowspec_adds.load(SeqCst),
                speaker.leased_flowspec_adds.load(SeqCst),
                speaker.leased_adds.load(SeqCst),
            )
        };
        reconciler.reconcile().await.unwrap();
        assert_eq!(counts(), (1, 1, 1));
        let generation = lease.generation().unwrap();
        assert!(!lease.take_readd(), "both kinds joined one generation");
        let rules = speaker.inner.list_active().await.unwrap();
        let owner = |prefix: &str| {
            rules
                .iter()
                .find(|rule| rule.nlri.dst_prefix == prefix)
                .map(|rule| rule.owner.clone())
        };
        assert_eq!(owner("192.0.2.10/32").as_deref(), Some(LEASE_OWNER));
        assert_eq!(owner("192.0.2.11/32").as_deref(), Some(""));
        reconciler.reconcile().await.unwrap();
        assert_eq!(counts(), (1, 1, 1), "converged");

        speaker.inner.restart().await;
        lease.probe_restart(speaker.as_ref()).await;
        tokio::time::timeout(EVENT_WAIT, lease.readd_requested())
            .await
            .expect("incarnation change wakes reconciliation without waiting for its poll");
        assert_eq!(speaker.renewals.load(SeqCst), 0);
        assert_eq!(lease.generation(), None);
        reconciler.reconcile().await.unwrap();
        assert_eq!(counts(), (2, 2, 2));
        assert_ne!(lease.generation().unwrap(), generation);
        assert!(!lease.take_readd());

        // Deletes pass the recorded owner.
        for mitigation in [&rule_row, &unleased_rule] {
            let request = request_withdrawal(
                repo.as_ref(),
                mitigation,
                false,
                "operator",
                "alice",
                "attack over".into(),
                true,
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                request.flowspec_rule().unwrap().owner,
                mitigation.action_params.injection_owner
            );
            execute_withdrawal(
                repo.as_ref(),
                speaker.as_ref(),
                false,
                &request,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn(),
            )
            .await
            .unwrap();
        }
        assert_eq!(
            *speaker.flowspec_delete_owners.lock().unwrap(),
            [LEASE_OWNER, ""]
        );
    }

    /// A requested full re-add sends every leased rule again, present ones
    /// included; unleased rules are left alone.
    #[tokio::test]
    async fn a_full_readd_re_adds_present_leased_flowspec_rules() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        for mitigation in [
            leased_rule_row("192.0.2.10/32"),
            leased_rule_row("192.0.2.12/32"),
            action_mitigation("192.0.2.11/32", FlowSpecAction::discard()),
        ] {
            repo.insert_mitigation(&mitigation).await.unwrap();
        }
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 2);
        lease.request_readd();
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 4);
        assert_eq!(speaker.flowspec_adds.load(SeqCst), 1);
        assert!(!lease.take_readd());

        // Leased FlowSpec without blackholes: the idle blackhole stage must not
        // keep the completed re-add pending.
        let reconciler =
            blackhole_reconciler(repo.clone(), speaker.clone(), Default::default(), false)
                .with_lease(lease.clone());
        lease.request_readd();
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 6);
        assert!(!lease.take_readd(), "a completed re-add is not retried");
    }

    /// A forced re-add counts by what the same pass read back: held unchanged is
    /// a lease re-add; missing or different, as after a speaker restart, is a
    /// repair. A failed one counts as an error there and stays pending.
    #[tokio::test]
    async fn forced_readds_count_as_repairs_unless_the_speaker_held_them_unchanged() {
        use crate::observability::metrics::{LEASE_READDS, RECONCILIATION_REPAIRS};
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        // (lease re-adds, repairs), each (success, error).
        let counts = || {
            [&LEASE_READDS, &RECONCILIATION_REPAIRS].map(|counter| {
                ["success", "error"].map(|status| counter.with_label_values(&[status]).get())
            })
        };
        let rose = |before: [[f64; 2]; 2]| {
            let after = counts();
            [0, 1].map(|counter| {
                [0, 1].map(|status| after[counter][status] - before[counter][status])
            })
        };
        // `held`: the speaker's copy is identical, different or absent. A held
        // copy's generation is known, so only a pending retry forces pass two.
        for (name, leased, held, reasons) in [
            ("leased present", true, Some(true), ["lease re-add"; 2]),
            (
                "leased different",
                true,
                Some(false),
                ["action_drift", "drift"],
            ),
            ("leased missing", true, None, ["missing"; 2]),
            ("unleased missing", false, None, ["missing"; 2]),
        ] {
            let repair = held != Some(true);
            for (blackhole, fail) in [(false, false), (false, true), (true, false), (true, true)] {
                let case = format!("{name}, blackhole={blackhole}, fail={fail}");
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(FaultyBlackholes::default());
                let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
                let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
                let row = match (blackhole, leased) {
                    (false, true) => leased_rule_row("192.0.2.10/32"),
                    (false, false) => action_mitigation("192.0.2.10/32", FlowSpecAction::discard()),
                    (true, true) => leased_row("192.0.2.1"),
                    (true, false) => blackhole_row("192.0.2.1"),
                };
                repo.insert_mitigation(&row).await.unwrap();
                if let Some(identical) = held {
                    let mut observed = row.clone();
                    if blackhole {
                        if !identical {
                            let rule = observed.action_params.blackhole.as_mut().unwrap();
                            rule.next_hop = "192.0.2.99".parse().unwrap();
                        }
                        let route = frozen(&observed);
                        let inner = &speaker.inner;
                        let added = inner
                            .announce_leased_blackhole(&route, 60, crate::fence::fixture::auth())
                            .await;
                        lease.observe_add(added.unwrap().0);
                    } else {
                        if !identical {
                            observed.action_type = ActionType::Police;
                            observed.action_params.rate_bps = Some(7);
                        }
                        let rule = crate::domain::mitigation_rule(&observed).unwrap();
                        let added = speaker
                            .inner
                            .announce_leased(&rule, 60, crate::fence::fixture::auth())
                            .await;
                        lease.observe_add(added.unwrap());
                    }
                }
                let adds = || {
                    speaker.adds.load(SeqCst)
                        + speaker.leased_adds.load(SeqCst)
                        + speaker.flowspec_adds.load(SeqCst)
                        + speaker.leased_flowspec_adds.load(SeqCst)
                };
                let logs = CapturedLogs::default();
                let _subscriber = capture(
                    tracing_subscriber::fmt()
                        .with_ansi(false)
                        .with_writer(logs.clone())
                        .finish(),
                );
                // The startup pass re-adds every leased row.
                let before = counts();
                speaker.fail_adds.store(fail, SeqCst);
                assert_eq!(reconciler.reconcile().await.is_err(), fail, "{case}");
                assert_eq!(adds(), 1, "{case}");
                let mut expected = [[0.0; 2]; 2];
                expected[usize::from(repair)][usize::from(fail)] = 1.0;
                assert_eq!(rose(before), expected, "{case}");
                let output = logs.text();
                let level = if repair { " WARN " } else { " INFO " };
                let message = match (repair, blackhole) {
                    (false, false) => "re-adding leased FlowSpec rule",
                    (false, true) => "re-adding leased blackhole route",
                    (true, false) => "repairing local announcement",
                    (true, true) => "repairing local blackhole route",
                };
                let reason = format!("reason=\"{}\"", reasons[usize::from(blackhole)]);
                let logged: Vec<_> = output
                    .lines()
                    .filter(|line| {
                        line.contains("re-adding leased ") || line.contains("repairing local ")
                    })
                    .collect();
                assert_eq!(logged.len(), 1, "{case}: {output}");
                for part in [level, message, &reason] {
                    assert!(logged[0].contains(part), "{case}: {output}");
                }
                // A failed leased re-add stays pending, a completed one does not.
                let pending = lease.take_readd();
                assert_eq!(pending, leased && fail, "{case}");
                if pending {
                    lease.retry_readd();
                }
                speaker.fail_adds.store(false, SeqCst);
                reconciler.reconcile().await.unwrap();
                assert_eq!(adds(), 1 + usize::from(fail), "{case}");
                expected[usize::from(repair)][0] = 1.0;
                assert_eq!(rose(before), expected, "{case}");
            }
        }
    }

    /// Another owner's rule at a desired key, and a desired leased rule held
    /// unowned, are reported and never touched or overwritten.
    #[tokio::test]
    async fn foreign_and_unowned_flowspec_rules_at_desired_keys_stay_untouched() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        lease.take_readd();
        let foreign_key = leased_rule_row("192.0.2.10/32");
        let unowned_key = leased_rule_row("192.0.2.12/32");
        for mitigation in [&foreign_key, &unowned_key] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let foreign = crate::domain::mitigation_rule(&foreign_key)
            .unwrap()
            .with_owner("other.owner");
        speaker
            .inner
            .announce_leased(&foreign, 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        let unowned = crate::domain::mitigation_rule(&unowned_key)
            .unwrap()
            .with_owner("");
        speaker
            .inner
            .announce(&unowned, crate::fence::fixture::auth())
            .await
            .unwrap();
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 0);
        assert_eq!(speaker.flowspec_adds.load(SeqCst), 0);
        let rules = speaker.inner.list_active().await.unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().any(|rule| rule.owner == "other.owner"));
        assert_eq!(
            crate::observability::metrics::UNKNOWN_LOCAL_ROUTES
                .with_label_values(&["flowspec"])
                .get(),
            2.0
        );
    }

    /// A leased add whose reply was lost but which the daemon committed leaves
    /// a desired route under our owner while no generation is held, so nothing
    /// renews it. Reconciliation re-adds it to learn the generation instead of
    /// letting the speaker expire it one lease later.
    #[tokio::test]
    async fn a_present_leased_route_without_a_held_generation_is_re_added() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        // The startup re-add with nothing leased yet.
        reconciler.reconcile().await.unwrap();
        assert!(!lease.take_readd());
        let desired = leased_row("192.0.2.1");
        repo.insert_mitigation(&desired).await.unwrap();
        speaker
            .inner
            .announce_leased_blackhole(&frozen(&desired), 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        assert_eq!(lease.generation(), None);
        reconciler.reconcile().await.unwrap();
        assert!(
            lease.generation().is_some(),
            "a desired leased route that nothing renews"
        );
        assert_eq!(speaker.leased_adds.load(SeqCst), 1);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_adds.load(SeqCst), 1, "converged");
        assert_eq!(speaker.adds.load(SeqCst), 0);
    }
    /// The FlowSpec side of a lost add reply: a desired rule under our owner
    /// while no generation is held is renewed by nothing, with no leased
    /// blackhole to notice it. Reconciliation re-adds it to learn the generation.
    #[tokio::test]
    async fn a_present_leased_flowspec_rule_without_a_held_generation_is_re_added() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        // Leased FlowSpec without blackholes.
        let reconciler =
            blackhole_reconciler(repo.clone(), speaker.clone(), Default::default(), false)
                .with_lease(lease.clone());
        reconciler.reconcile().await.unwrap();
        assert!(!lease.take_readd());
        let desired = leased_rule_row("192.0.2.10/32");
        repo.insert_mitigation(&desired).await.unwrap();
        speaker
            .inner
            .announce_leased(
                &crate::domain::mitigation_rule(&desired).unwrap(),
                60,
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        assert_eq!(lease.generation(), None);
        reconciler.reconcile().await.unwrap();
        assert!(
            lease.generation().is_some(),
            "a desired leased rule that nothing renews"
        );
        assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 1);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 1, "converged");
        assert_eq!(speaker.flowspec_adds.load(SeqCst), 0);
    }

    /// A leased row whose key another owner, or no owner, holds keeps failing
    /// with an ownership refusal. It stays reported each pass but does not
    /// re-trigger the full re-add every interval.
    #[tokio::test]
    async fn an_ownership_refusal_does_not_keep_the_full_readd_pending() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        let held = leased_row("192.0.2.1");
        let fine = leased_row("192.0.2.2");
        for mitigation in [&held, &fine] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        let unowned = frozen(&held).with_owner("");
        speaker
            .inner
            .announce_blackhole(&unowned, crate::fence::fixture::auth())
            .await
            .unwrap();
        // The startup re-add: one refused, one added.
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.leased_adds.load(SeqCst), 2);
        assert!(
            !lease.take_readd(),
            "a refusal must not keep the re-add pending"
        );
        // Still reported on later passes, and the unowned route is untouched.
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.routes().await.len(), 2);
        assert!(speaker.routes().await.contains(&unowned));
        assert_eq!(speaker.deletes.load(SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn flowspec_and_blackholes_share_a_fair_export_budget_and_separate_metrics() {
        use crate::observability::metrics::{BLACKHOLE_EXPORT_PEERS, FLOWSPEC_EXPORT_PEERS};
        let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
        let speaker = Arc::new(SlowExportSpeaker {
            enabled: std::sync::atomic::AtomicBool::new(true),
            read_time: Duration::from_secs(6),
            completed: std::sync::Mutex::new(vec![]),
        });
        let reconciler = blackhole_reconciler(
            Arc::new(MockRepository::new()),
            speaker.clone(),
            live_config(),
            false,
        );
        let blackholes = vec![(uuid::Uuid::from_u128(2), "192.0.2.2/32".parse().unwrap()).into()];
        let flowspec: Vec<_> = [1, 3, 4]
            .into_iter()
            .map(|n| {
                (
                    uuid::Uuid::from_u128(n),
                    crate::domain::FlowSpecNlri {
                        dst_prefix: format!("192.0.2.{n}/32"),
                        ..Default::default()
                    },
                )
            })
            .collect();
        for pass in 0..4 {
            let started = tokio::time::Instant::now();
            reconciler
                .observe_exports(
                    Some(blackholes.clone()),
                    Some(flowspec.clone()),
                    None,
                    Some(0),
                )
                .await;
            assert!(started.elapsed() <= EXPORT_OBSERVATION_BUDGET + Duration::from_millis(1));
            assert_eq!(
                BLACKHOLE_EXPORT_PEERS
                    .with_label_values(&["committed"])
                    .get(),
                if pass == 1 { 1.0 } else { 0.0 }
            );
            assert_eq!(
                FLOWSPEC_EXPORT_PEERS
                    .with_label_values(&["committed"])
                    .get(),
                if pass != 1 { 1.0 } else { 0.0 }
            );
        }
        assert_eq!(
            *speaker.completed.lock().unwrap(),
            (1..=4)
                .map(|n| format!("192.0.2.{n}/32").parse::<ipnet::IpNet>().unwrap())
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn flowspec_export_read_crossing_fence_loss_is_discarded() {
        use crate::domain::BlackholeExportEvidence;
        let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
        let speaker = Arc::new(PausedExportRead {
            started: tokio::sync::Notify::new(),
            proceed: tokio::sync::Notify::new(),
        });
        let reconciler = Arc::new(blackhole_reconciler(
            Arc::new(MockRepository::new()),
            speaker.clone(),
            live_config(),
            false,
        ));
        let state = reconciler.state.clone().unwrap();
        let id = uuid::Uuid::new_v4();
        let nlri = crate::domain::FlowSpecNlri {
            dst_prefix: "192.0.2.1/32".into(),
            ..Default::default()
        };
        let old_time = jiff::Timestamp::from_second(0).unwrap();
        let old = BlackholeExportEvidence::from_read(&Ok(Some(vec![])), None, old_time);
        state.flowspec_export_evidence.replace(
            old_time,
            0,
            [(id, (nlri.dst_prefix.clone(), old))].into(),
        );
        let pass = tokio::spawn({
            let reconciler = reconciler.clone();
            let nlri = nlri.clone();
            async move {
                reconciler
                    .observe_exports(None, Some(vec![(id, nlri)]), None, Some(0))
                    .await
            }
        });
        speaker.started.notified().await;
        state.fence.set(false);
        state.fence.set(true);
        speaker.proceed.notify_one();
        pass.await.unwrap();
        let retained = state.flowspec_export_evidence.get(id, Some(1)).unwrap();
        assert!(retained.historical);
        assert_eq!(retained.observed_at, Some(old_time));
        assert_eq!(retained.counts.committed, 0);
        speaker.proceed.notify_one();
        reconciler
            .observe_exports(None, Some(vec![(id, nlri)]), None, Some(1))
            .await;
        let current = state.flowspec_export_evidence.get(id, Some(1)).unwrap();
        assert!(!current.historical);
        assert_eq!(current.counts.committed, 1);
    }

    #[derive(Default)]
    struct DryRunFlowSpecObserver {
        speaker: FaultyBlackholes,
        observed: std::sync::Mutex<Vec<String>>,
    }

    impl FlowSpecAnnouncer for DryRunFlowSpecObserver {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn reader(&self) -> Option<&dyn FlowSpecReader> {
            Some(&self.speaker)
        }
        fn injection_leases(&self) -> Option<&dyn crate::bgp::InjectionLeases> {
            Some(&self.speaker)
        }
        fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
            Some(self)
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for DryRunFlowSpecObserver {
        async fn announce(&self, rule: &FlowSpecRule, auth: crate::bgp::AddAuth<'_>) -> Result<()> {
            self.speaker.announce(rule, auth).await
        }
        async fn announce_leased(
            &self,
            rule: &FlowSpecRule,
            seconds: u32,
            auth: crate::bgp::AddAuth<'_>,
        ) -> Result<crate::bgp::LeaseGeneration> {
            self.speaker.announce_leased(rule, seconds, auth).await
        }
        async fn withdraw(&self, rule: &FlowSpecRule, turn: &crate::fence::Turn) -> Result<()> {
            self.speaker.withdraw(rule, turn).await
        }
    }

    #[async_trait::async_trait]
    impl ExportObserver for DryRunFlowSpecObserver {
        async fn blackhole_exports(
            &self,
            prefix: &ipnet::IpNet,
        ) -> Result<Option<Vec<crate::bgp::PeerExport>>> {
            self.speaker.inner.blackhole_exports(prefix).await
        }
        async fn flowspec_exports(
            &self,
            nlri: &crate::domain::FlowSpecNlri,
        ) -> Result<Option<Vec<crate::bgp::PeerExport>>> {
            self.observed.lock().unwrap().push(nlri.compute_hash());
            self.speaker.inner.flowspec_exports(nlri).await
        }
    }

    #[tokio::test]
    async fn dry_run_observes_retained_flowspec_without_reading_simulations_or_mutating() {
        use crate::bgp::{ExportDisposition, PeerExport};
        use crate::config::OperationMode;
        use crate::domain::{ExportObservation, LeaseKeeper};
        let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(DryRunFlowSpecObserver::default());
        let owner = "prefixd.test.0123456789abcdef";
        let mut rows = [
            expired_mitigation("192.0.2.1"),
            expired_mitigation("192.0.2.2"),
            expired_mitigation("192.0.2.3"),
        ];
        rows[0].origin_mode = Some(OperationMode::Enforced);
        // A successful export read cannot infer this legacy row's admission mode.
        rows[1].origin_mode = None;
        rows[2].origin_mode = Some(OperationMode::DryRun);
        for (index, row) in rows.iter_mut().enumerate() {
            row.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
            if index < 2 {
                row.action_params.injection_owner = owner.into();
            }
            repo.insert_mitigation(row).await.unwrap();
        }
        let rules: Vec<_> = rows
            .iter()
            .map(|row| crate::domain::mitigation_rule(row).unwrap())
            .collect();
        for rule in &rules[..2] {
            // Seed the retained speaker state before the dry-run controller starts.
            speaker
                .speaker
                .inner
                .announce_leased(rule, 60, crate::fence::fixture::auth())
                .await
                .unwrap();
        }
        speaker.speaker.inner.set_flowspec_exports(
            &rules[1].nlri,
            Ok(vec![PeerExport {
                peer_address: "192.0.2.10".into(),
                disposition: ExportDisposition::Withheld,
                reason: "family_not_negotiated".into(),
                explain_code: String::new(),
                detail: String::new(),
                advertised_path_id: 0,
            }]),
        );
        speaker.speaker.inner.set_flowspec_exports(
            &rules[0].nlri,
            Ok(vec![PeerExport {
                peer_address: "192.0.2.10".into(),
                disposition: ExportDisposition::Committed,
                reason: String::new(),
                explain_code: String::new(),
                detail: String::new(),
                advertised_path_id: 0,
            }]),
        );
        let keeper = Arc::new(LeaseKeeper::new(owner.into(), 60).without_renewal());
        keeper.recover(&speaker.speaker).await.unwrap();
        assert!(keeper.generation().is_some());
        let mut reconciler =
            blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), true)
                .with_lease(keeper.clone());
        Arc::get_mut(reconciler.state.as_mut().unwrap())
            .unwrap()
            .settings
            .mode = OperationMode::DryRun;
        reconciler.reconcile().await.unwrap();
        keeper.renew_once(&speaker.speaker).await;
        let state = reconciler.state.as_ref().unwrap();
        for (row, disposition) in rows[..2]
            .iter()
            .zip([ExportDisposition::Committed, ExportDisposition::Withheld])
        {
            let evidence = state
                .flowspec_export_evidence
                .get(row.mitigation_id, Some(0))
                .expect("retained rule remains observable in dry-run");
            assert_eq!(evidence.status, ExportObservation::Observed);
            assert_eq!(evidence.peers[0].disposition, disposition);
        }
        assert!(
            state
                .flowspec_export_evidence
                .get(rows[2].mitigation_id, Some(0))
                .is_none()
        );
        let mut observed = speaker.observed.lock().unwrap().clone();
        observed.sort();
        let mut expected = rules[..2]
            .iter()
            .map(FlowSpecRule::nlri_hash)
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(observed, expected, "simulation-origin intent is never read");
        assert_eq!(speaker.speaker.flowspec_adds.load(SeqCst), 0);
        assert_eq!(speaker.speaker.leased_flowspec_adds.load(SeqCst), 0);
        assert!(
            speaker
                .speaker
                .flowspec_delete_owners
                .lock()
                .unwrap()
                .is_empty()
        );
        assert_eq!(speaker.speaker.renewals.load(SeqCst), 0);
        assert_eq!(speaker.speaker.inner.list_active().await.unwrap().len(), 2);
        assert_eq!(
            repo.get_mitigation(rows[1].mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .origin_mode,
            None
        );
    }

    /// The deadline passes during the last read before a repair add. Both route
    /// kinds then leave the row to expiry. One second earlier they still add it.
    #[tokio::test]
    async fn repair_never_adds_a_route_that_expired_during_its_last_read() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for blackhole in [true, false] {
            for (early, adds) in [(1, 1), (0, 0)] {
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(FaultyBlackholes::default());
                let (reconciler, row) = if blackhole {
                    (
                        blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false),
                        blackhole_row("192.0.2.1"),
                    )
                } else {
                    let prefix = "203.0.112.0/22";
                    let state =
                        destination_prefix_state(repo.clone(), speaker.clone(), &[prefix]).await;
                    (
                        ReconciliationLoop::new(
                            repo.clone(),
                            speaker.clone(),
                            30,
                            false,
                            crate::fence::fixture::fence(),
                        )
                        .with_app_state(state),
                        destination_prefix_mitigation(prefix),
                    )
                };
                repo.insert_mitigation(&row).await.unwrap();
                let clock = Arc::new(crate::clock::ManualClock::new(row.created_at));
                let mut reconciler = reconciler;
                let state = reconciler.state.take().unwrap();
                reconciler.state = Some(state.with_clock(clock.clone()).unwrap());
                let crossed = row.expires_at - jiff::SignedDuration::from_secs(early);
                *repo.on_safelist_read.lock().unwrap() = Some(Box::new(move || clock.set(crossed)));
                reconciler.reconcile().await.unwrap();
                assert!(repo.on_safelist_read.lock().unwrap().is_none());
                assert_eq!(
                    speaker.adds.load(SeqCst) + speaker.flowspec_adds.load(SeqCst),
                    adds,
                    "blackhole {blackhole}, {early} s early"
                );
                assert_eq!(status(&repo, &row).await, MitigationStatus::Active);
            }
        }
    }

    /// A repair or orphan delete that waited for the lifecycle lock belongs to
    /// the fence epoch it read in. Losing the fence meanwhile stops it, even
    /// when the controller has taken it back.
    #[tokio::test]
    async fn a_stale_repair_stage_sends_nothing() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for stage in ["flowspec", "blackhole", "orphan"] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let mut row = if stage == "flowspec" {
                action_mitigation("192.0.2.1/32", FlowSpecAction::discard())
            } else {
                blackhole_row("192.0.2.1")
            };
            if stage == "orphan" {
                speaker
                    .inner
                    .announce_blackhole(&frozen(&row), crate::fence::fixture::auth())
                    .await
                    .unwrap();
                row.status = MitigationStatus::Withdrawn;
            }
            repo.insert_mitigation(&row).await.unwrap();
            let reconciler =
                blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
            let state = reconciler.state.clone().unwrap();
            let sent = || {
                speaker.adds.load(SeqCst)
                    + speaker.flowspec_adds.load(SeqCst)
                    + speaker.deletes.load(SeqCst)
            };
            {
                let guard = state.mitigation_lock.lock().await;
                let turn = reconciler.fence.begin_turn().unwrap();
                let mut pass = Box::pin(async {
                    if stage == "flowspec" {
                        reconciler.sync_announcements().await
                    } else {
                        reconciler
                            .sync_blackholes_with(&turn, &mut false, &mut false, &mut None, None)
                            .await
                    }
                });
                assert!(futures_util::poll!(&mut pass).is_pending(), "{stage}");
                state.fence.set(false);
                state.fence.set(true);
                drop(guard);
                assert!(pass.await.is_err(), "{stage}");
            }
            assert_eq!(sent(), 0, "{stage}");
            reconciler.reconcile().await.unwrap();
            assert_eq!(sent(), 1, "{stage}: the next pass repairs it");
        }
    }

    /// Every repair that withdraws instead of adding stores its intent only if
    /// the pass still holds the fence epoch it read in, checked last.
    #[tokio::test]
    async fn a_stale_repair_stores_no_withdrawal() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for repair in [
            "source safety",
            "ownership",
            "safelisted FlowSpec",
            "safelisted blackhole, installed",
            "safelisted blackhole, missing",
        ] {
            for regained in [false, true] {
                let case = format!("{repair}, regained {regained}");
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(FaultyBlackholes::default());
                let blackhole = repair.contains("blackhole");
                let prefix = "203.0.112.0/22";
                let (reconciler, row, protected) = if blackhole {
                    (
                        blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false),
                        blackhole_row("192.0.2.1"),
                        "192.0.2.1/32",
                    )
                } else {
                    let (state, row, protected) = if repair == "source safety" {
                        let family = crate::domain::VpnFlowSpecFamily::Ipv4;
                        let state = source_only_state(repo.clone(), speaker.clone(), family);
                        let row = source_only_mitigation(&state, "A", "198.51.100.0/24");
                        (state, row, "198.51.100.10/32")
                    } else {
                        let owned = match repair {
                            "ownership" => "203.0.116.0/22",
                            _ => prefix,
                        };
                        (
                            destination_prefix_state(repo.clone(), speaker.clone(), &[owned]).await,
                            destination_prefix_mitigation(prefix),
                            "203.0.113.10/32",
                        )
                    };
                    (
                        ReconciliationLoop::new(
                            repo.clone(),
                            speaker.clone(),
                            30,
                            false,
                            crate::fence::fixture::fence(),
                        )
                        .with_app_state(state),
                        row,
                        protected,
                    )
                };
                repo.insert_mitigation(&row).await.unwrap();
                if repair != "ownership" {
                    repo.insert_safelist(protected, "test", None).await.unwrap();
                }
                // A missing route is read again and withdrawn inside the add.
                if repair == "safelisted blackhole, installed" {
                    speaker
                        .inner
                        .announce_blackhole(&frozen(&row), crate::fence::fixture::auth())
                        .await
                        .unwrap();
                }
                let fence = reconciler.state.as_ref().unwrap().fence.clone();
                let lost = fence.clone();
                *repo.before_withdrawal_commit.lock().unwrap() = Some(Box::new(move || {
                    lost.set(false);
                    lost.set(regained);
                }));
                assert!(reconciler.reconcile().await.is_err(), "{case}");
                assert!(
                    repo.before_withdrawal_commit.lock().unwrap().is_none(),
                    "{case}: the repair reached its commit"
                );
                assert!(
                    repo.pending_withdrawals(None).await.unwrap().is_empty(),
                    "{case}"
                );
                assert_eq!(status(&repo, &row).await, MitigationStatus::Active);
                assert_eq!(
                    speaker.adds.load(SeqCst)
                        + speaker.flowspec_adds.load(SeqCst)
                        + speaker.deletes.load(SeqCst)
                        + speaker.flowspec_delete_owners.lock().unwrap().len(),
                    0,
                    "{case}"
                );
                fence.set(true);
                // This speaker cannot encode a source-only delete, so that intent
                // stays pending; the others complete.
                let result = reconciler.reconcile().await;
                assert!(
                    status(&repo, &row).await == MitigationStatus::Withdrawn
                        || !repo.pending_withdrawals(None).await.unwrap().is_empty(),
                    "{case}: the next pass stores it: {result:?}"
                );
            }
        }
    }

    /// Losing the fence while the blackhole add reply is in flight stops the
    /// stage before it counts or logs an add error.
    #[tokio::test]
    async fn a_blackhole_repair_that_lost_its_turn_is_not_counted_as_an_error() {
        use crate::observability::metrics::{LEASE_READDS, RECONCILIATION_REPAIRS};
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for leased in [false, true] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
            let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease);
            let row = if leased {
                leased_row("192.0.2.1")
            } else {
                blackhole_row("192.0.2.1")
            };
            repo.insert_mitigation(&row).await.unwrap();
            let fence = reconciler.state.as_ref().unwrap().fence.clone();
            *speaker.flicker_before_reply.lock().unwrap() = Some(fence);
            let errors = || {
                [&LEASE_READDS, &RECONCILIATION_REPAIRS]
                    .map(|counter| counter.with_label_values(&["error"]).get())
            };
            let before = errors();
            let logs = CapturedLogs::default();
            let _subscriber = capture(
                tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_writer(logs.clone())
                    .finish(),
            );
            assert!(reconciler.reconcile().await.is_err(), "leased={leased}");
            assert_eq!(speaker.routes().await.len(), 1, "leased={leased}");
            assert_eq!(errors(), before, "leased={leased}");
            let text = logs.text();
            assert!(
                !text.contains("failed to re-announce blackhole route"),
                "leased={leased}: {text}"
            );
        }
    }

    /// A failed forced re-add keeps the full re-add pending, including the
    /// errors the real rustbgpd announcer returns for `Unavailable` and
    /// `DeadlineExceeded`; the next pass re-adds the rule still held under its
    /// old lease.
    #[cfg(all(feature = "bgp-rustbgpd", feature = "test-utils"))]
    #[tokio::test]
    async fn a_failed_readd_keeps_the_full_readd_pending_with_a_real_speaker() {
        use crate::bgp::leased_repair_speaker;
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for blackhole in [false, true] {
            for code in [tonic::Code::Unavailable, tonic::Code::DeadlineExceeded] {
                let (speaker, handle, server) = leased_repair_speaker().await;
                let first = if blackhole {
                    leased_row("192.0.2.1")
                } else {
                    leased_rule_row("192.0.2.10/32")
                };
                let second = if blackhole {
                    leased_row("192.0.2.2")
                } else {
                    leased_rule_row("192.0.2.11/32")
                };
                let first_rule =
                    (!blackhole).then(|| crate::domain::mitigation_rule(&first).unwrap());
                let second_rule =
                    (!blackhole).then(|| crate::domain::mitigation_rule(&second).unwrap());
                let first_route = blackhole.then(|| frozen(&first));
                let second_route = blackhole.then(|| frozen(&second));
                handle.set_add_generation(7, 1);
                if let (Some(first_route), Some(second_route)) = (&first_route, &second_route) {
                    for route in [first_route, second_route] {
                        speaker
                            .blackhole()
                            .unwrap()
                            .announce_leased_blackhole(route, 60, crate::fence::fixture::auth())
                            .await
                            .unwrap();
                    }
                }
                if let (Some(first_rule), Some(second_rule)) = (&first_rule, &second_rule) {
                    for rule in [first_rule, second_rule] {
                        speaker
                            .announce_leased(rule, 60, crate::fence::fixture::auth())
                            .await
                            .unwrap();
                    }
                }
                let repo = Arc::new(MockRepository::new());
                // Mock active inventory is newest-first, so insert the failed
                // row first to repair the successful row before it.
                for row in [&second, &first] {
                    repo.insert_mitigation(row).await.unwrap();
                }
                handle.set_add_generation(7, 2);
                handle.fail_after_successes(
                    1,
                    crate::bgp::RetryPolicy::Durable.attempts() as usize,
                    code,
                    "temporary outage",
                );
                let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
                let speaker: Arc<dyn FlowSpecAnnouncer> = Arc::new(speaker);
                let binding = crate::domain::VerifiedSpeakerBinding::new(
                    "test".into(),
                    uuid::Uuid::new_v4(),
                    crate::domain::SpeakerTarget {
                        backend: "rustbgpd",
                        endpoint: "http://127.0.0.1:1".into(),
                        namespace: "GLOBAL",
                    },
                );
                let reconciler = ReconciliationLoop::new(
                    repo,
                    speaker.clone(),
                    30,
                    false,
                    crate::fence::fixture::fence(),
                )
                .with_speaker_binding(binding)
                .with_lease(lease.clone());
                let error = reconciler.reconcile().await.unwrap_err().to_string();
                let label = match code {
                    tonic::Code::Unavailable => "Unavailable",
                    tonic::Code::DeadlineExceeded => "DeadlineExceeded",
                    _ => unreachable!(),
                };
                assert!(
                    error.contains(label) && error.contains("rustbgpd:"),
                    "blackhole={blackhole}, {label}: {error}"
                );
                if let (Some(first_route), Some(second_route)) = (&first_route, &second_route) {
                    assert_eq!(
                        handle.blackhole_adds(first_route),
                        2,
                        "blackhole={blackhole}, {label}: first re-add"
                    );
                    assert_eq!(
                        handle.blackhole_adds(second_route),
                        1,
                        "blackhole={blackhole}, {label}: failed second re-add"
                    );
                    assert_eq!(
                        handle.blackhole_generation(second_route),
                        Some((7, 1)),
                        "blackhole={blackhole}, {label}: the second rule is still under its old lease"
                    );
                    assert!(
                        lease.take_readd(),
                        "blackhole={blackhole}, {label}: the failed re-add stayed pending"
                    );
                    lease.retry_readd();
                    let present = speaker
                        .blackhole()
                        .unwrap()
                        .list_blackholes()
                        .await
                        .unwrap()
                        .routes;
                    assert!(
                        present.contains(second_route),
                        "blackhole={blackhole}, {label}: the second route is still present"
                    );
                    reconciler.reconcile().await.unwrap();
                    assert_eq!(
                        handle.blackhole_adds(second_route),
                        2,
                        "blackhole={blackhole}, {label}: the next pass re-added the present rule"
                    );
                    assert_eq!(handle.blackhole_generation(second_route), Some((7, 2)));
                }
                if let (Some(first_rule), Some(second_rule)) = (&first_rule, &second_rule) {
                    assert_eq!(
                        handle.flow_spec_adds(first_rule),
                        2,
                        "blackhole={blackhole}, {label}: first re-add"
                    );
                    assert_eq!(
                        handle.flow_spec_adds(second_rule),
                        1,
                        "blackhole={blackhole}, {label}: failed second re-add"
                    );
                    assert_eq!(
                        handle.flow_spec_generation(second_rule),
                        Some((7, 1)),
                        "blackhole={blackhole}, {label}: the second rule is still under its old lease"
                    );
                    assert!(
                        lease.take_readd(),
                        "blackhole={blackhole}, {label}: the failed re-add stayed pending"
                    );
                    lease.retry_readd();
                    let present = speaker.reader().unwrap().list_active().await.unwrap();
                    assert!(
                        present
                            .iter()
                            .any(|rule| rule.nlri_hash() == second_rule.nlri_hash()),
                        "blackhole={blackhole}, {label}: the second rule is still present"
                    );
                    reconciler.reconcile().await.unwrap();
                    assert_eq!(
                        handle.flow_spec_adds(second_rule),
                        2,
                        "blackhole={blackhole}, {label}: the next pass re-added the present rule"
                    );
                    assert_eq!(handle.flow_spec_generation(second_rule), Some((7, 2)));
                }
                assert!(!lease.take_readd(), "the completed re-add is not retried");
                server.abort();
            }
        }
    }

    /// A lasting conflict on one rule keeps the full re-add open; the other
    /// rules are sent again without changing the speaker and the pass fails.
    #[tokio::test]
    async fn a_lasting_conflict_keeps_a_full_readd_pending_and_resends_healthy_rules() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        for blackhole in [false, true] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
            let reconciler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
            let (conflicting, healthy) = if blackhole {
                (leased_row("192.0.2.2"), leased_row("192.0.2.3"))
            } else {
                (
                    leased_rule_row("192.0.2.20/32"),
                    leased_rule_row("192.0.2.21/32"),
                )
            };
            let mut second = conflicting.clone();
            second.mitigation_id = uuid::Uuid::new_v4();
            for row in [&conflicting, &second, &healthy] {
                repo.insert_mitigation(row).await.unwrap();
            }
            let healthy_adds = || {
                if blackhole {
                    speaker.leased_adds.load(SeqCst)
                } else {
                    speaker.leased_flowspec_adds.load(SeqCst)
                }
            };
            for pass in 1..=3 {
                assert!(
                    reconciler.reconcile().await.is_err(),
                    "blackhole={blackhole}, lasting pass {pass}"
                );
                assert_eq!(
                    healthy_adds(),
                    pass,
                    "blackhole={blackhole}, lasting pass {pass}: healthy rule re-sent"
                );
                let installed = if blackhole {
                    speaker.routes().await.len()
                } else {
                    speaker.inner.list_active().await.unwrap().len()
                };
                assert_eq!(
                    installed, 1,
                    "blackhole={blackhole}, lasting pass {pass}: speaker unchanged"
                );
                assert!(
                    lease.take_readd(),
                    "blackhole={blackhole}, lasting pass {pass}: the conflict kept the re-add open"
                );
                lease.retry_readd();
            }
        }
    }

    /// Dry run reports missing, drifted and leased blackhole repairs without
    /// counting an attempt or sending a route.
    #[tokio::test]
    async fn dry_run_reports_missing_drifted_and_leased_blackhole_repairs_without_sending() {
        use crate::observability::metrics::{LEASE_READDS, RECONCILIATION_REPAIRS};
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let counts = || {
            [&LEASE_READDS, &RECONCILIATION_REPAIRS].map(|counter| {
                ["success", "error"].map(|status| counter.with_label_values(&[status]).get())
            })
        };
        let before = counts();
        let logs = CapturedLogs::default();
        let _subscriber = capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        for (prefix, drifted, leased) in [
            ("192.0.2.1", false, false),
            ("192.0.2.2", true, false),
            ("192.0.2.3", false, true),
        ] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let row = if leased {
                leased_row(prefix)
            } else {
                blackhole_row(prefix)
            };
            repo.insert_mitigation(&row).await.unwrap();
            if drifted {
                let mut drift = row.clone();
                drift.action_params.blackhole.as_mut().unwrap().next_hop =
                    "192.0.2.99".parse().unwrap();
                speaker
                    .inner
                    .announce_blackhole(&frozen(&drift), crate::fence::fixture::auth())
                    .await
                    .unwrap();
            } else if leased {
                speaker
                    .inner
                    .announce_leased_blackhole(&frozen(&row), 60, crate::fence::fixture::auth())
                    .await
                    .unwrap();
            }
            let config = crate::config::BlackholeConfig {
                leased,
                ..live_config()
            };
            let mut reconciler = blackhole_reconciler(repo, speaker.clone(), config, true);
            if leased {
                reconciler = reconciler.with_lease(Arc::new(crate::domain::LeaseKeeper::new(
                    LEASE_OWNER.into(),
                    60,
                )));
            }
            reconciler.reconcile().await.unwrap();
            assert_eq!(speaker.all_adds(), 0);
            assert_eq!(speaker.all_deletes(), 0);
        }
        let text = logs.text();
        for (prefix, message, reason) in [
            ("192.0.2.1/32", "repairing local blackhole route", "missing"),
            ("192.0.2.2/32", "repairing local blackhole route", "drift"),
            (
                "192.0.2.3/32",
                "re-adding leased blackhole route",
                "lease re-add",
            ),
        ] {
            let line = text
                .lines()
                .find(|line| line.contains(&format!("prefix={prefix}")) && line.contains(message))
                .unwrap_or_else(|| panic!("missing {message} for {prefix}: {text}"));
            assert!(line.contains(&format!("reason=\"{reason}\"")), "{line}");
        }
        assert_eq!(counts(), before);
    }

    #[test]
    fn repair_failures_exempt_only_definitive_ownership_refusals() {
        use crate::error::InjectionRefusalReason;

        for (reason, exempt) in [
            (InjectionRefusalReason::OwnerMismatch, true),
            (InjectionRefusalReason::KeyUnowned, true),
            (InjectionRefusalReason::Unspecified, false),
            (InjectionRefusalReason::GenerationNotLive, false),
        ] {
            let mut failures = RepairFailures::default();
            failures
                .record(
                    crate::fence::fixture::turn(),
                    true,
                    PrefixdError::InjectionOwnerMismatch {
                        reason,
                        message: format!("refused: {reason}"),
                    },
                )
                .unwrap();
            assert_eq!(failures.forced, !exempt, "reason={reason}");
            assert!(failures.last.is_some(), "reason={reason}");
        }
    }

    struct CountingSpeaker {
        inner: MockAnnouncer,
        deletes: AtomicUsize,
        inventories: AtomicUsize,
        fail_delete: bool,
        fence_flicker: std::sync::Mutex<Option<Arc<crate::fence::ControllerFence>>>,
    }

    impl CountingSpeaker {
        fn new(fail_delete: bool) -> Arc<Self> {
            Arc::new(Self {
                inner: MockAnnouncer::new(),
                deletes: AtomicUsize::new(0),
                inventories: AtomicUsize::new(0),
                fail_delete,
                fence_flicker: std::sync::Mutex::new(None),
            })
        }
    }

    impl FlowSpecAnnouncer for CountingSpeaker {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn reader(&self) -> Option<&dyn FlowSpecReader> {
            Some(self)
        }
        fn match_support(&self) -> crate::bgp::FlowSpecMatchSupport {
            self.inner.match_support()
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for CountingSpeaker {
        async fn announce(&self, rule: &FlowSpecRule, auth: crate::bgp::AddAuth<'_>) -> Result<()> {
            self.inner.announce(rule, auth).await
        }
        async fn withdraw(&self, rule: &FlowSpecRule, turn: &Turn) -> Result<()> {
            self.deletes.fetch_add(1, SeqCst);
            if let Some(fence) = self.fence_flicker.lock().unwrap().take() {
                fence.set(false);
                fence.set(true);
            }
            if self.fail_delete {
                return Err(PrefixdError::BgpWithdrawalFailed(
                    "seeded delete failure".into(),
                ));
            }
            self.inner.withdraw(rule, turn).await
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecReader for CountingSpeaker {
        async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
            self.inventories.fetch_add(1, SeqCst);
            self.inner.list_active().await
        }
    }

    fn expiry_rule(ip: &str, expires_at: jiff::Timestamp) -> Mitigation {
        let mut mitigation = expired_mitigation(ip);
        mitigation.created_at = expires_at - jiff::SignedDuration::from_secs(30);
        mitigation.updated_at = mitigation.created_at;
        mitigation.expires_at = expires_at;
        mitigation
    }

    async fn settle_expiry_loop() {
        for _ in 0..1_000 {
            tokio::task::yield_now().await;
        }
    }

    async fn wait_for(mut condition: impl FnMut() -> bool, label: &str) {
        for _ in 0..10_000 {
            if condition() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("timed out waiting for {label}");
    }

    struct ExpiryHarness {
        state: Arc<AppState>,
        clock: Arc<crate::clock::ManualClock>,
        shutdown: broadcast::Sender<()>,
        task: tokio::task::JoinHandle<()>,
    }

    impl ExpiryHarness {
        async fn advance_tokio(&self) {
            tokio::time::advance(Duration::from_secs(1)).await;
            settle_expiry_loop().await;
        }

        async fn step(&self) {
            self.clock.advance(jiff::SignedDuration::from_secs(1));
            self.advance_tokio().await;
        }

        async fn seconds(&self, count: u64) {
            for _ in 0..count {
                self.step().await;
            }
        }

        async fn stop(self) {
            self.shutdown.send(()).unwrap();
            self.task.await.unwrap();
        }

        fn scrape(&self) -> String {
            self.state.fence.with_observation_epoch(|epoch| {
                crate::observability::metrics::gather_controller_metrics(&self.state, epoch)
            })
        }
    }

    async fn start_expiry_harness(
        repo: Arc<MockRepository>,
        speaker: Arc<dyn FlowSpecAnnouncer>,
        interval: u32,
        start: jiff::Timestamp,
        fence: Arc<crate::fence::ControllerFence>,
    ) -> ExpiryHarness {
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state = action_state(repo.clone(), speaker.clone())
            .with_fence(fence.clone())
            .unwrap()
            .with_clock(clock.clone())
            .unwrap();
        let reconciler =
            ReconciliationLoop::new(repo, speaker, interval, false, state.fence.clone())
                .with_app_state(state.clone());
        let (shutdown, rx) = broadcast::channel(1);
        let task = tokio::spawn(async move { reconciler.run(rx).await });
        settle_expiry_loop().await;
        ExpiryHarness {
            state,
            clock,
            shutdown,
            task,
        }
    }

    fn blackhole_expiry_state(
        repo: Arc<MockRepository>,
        speaker: Arc<FaultyBlackholes>,
        clock: Arc<crate::clock::ManualClock>,
        fence: Arc<crate::fence::ControllerFence>,
    ) -> Arc<AppState> {
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.pop = "test".into();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.mode = crate::config::OperationMode::Enforced;
        settings.blackhole = blackhole_config("192.0.2.66", "64512:1");
        AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            repo,
            speaker,
            ".".into(),
        )
        .unwrap()
        .with_fence(fence)
        .unwrap()
        .with_clock(clock)
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_expires_at_deadline_without_a_full_pass_or_pass_metrics() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(10));
        repo.insert_mitigation(&rule).await.unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        let runs = || {
            ["success", "error"].map(|status| {
                crate::observability::metrics::RECONCILIATION_RUNS
                    .with_label_values(&[status])
                    .get()
            })
        };
        let runs_before = runs();
        let stamp = |text: &str| {
            text.lines()
                .find(|line| {
                    line.starts_with("prefixd_reconciliation_last_completed_timestamp_seconds ")
                })
                .map(str::to_owned)
        };
        let stamp_before = stamp(&harness.scrape()).expect("initial pass timestamp");
        harness.seconds(9).await;
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
        harness.step().await;
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
        assert_eq!(
            speaker.inventories.load(SeqCst),
            1,
            "expiry tick ran a full pass"
        );
        assert_eq!(runs(), runs_before, "expiry tick moved pass metrics");
        assert_eq!(
            stamp(&harness.scrape()).as_deref(),
            Some(stamp_before.as_str()),
            "expiry tick moved the completed-pass timestamp"
        );
        harness.seconds(20).await;
        assert_eq!(
            speaker.inventories.load(SeqCst),
            2,
            "normal pass was skipped"
        );
        assert_ne!(
            stamp(&harness.scrape()).as_deref(),
            Some(stamp_before.as_str())
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_batches_same_deadline_rules_in_one_wake() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let deadline = start + jiff::SignedDuration::from_secs(10);
        let rules: Vec<_> = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
            .into_iter()
            .map(|ip| expiry_rule(ip, deadline))
            .collect();
        for rule in &rules {
            repo.insert_mitigation(rule).await.unwrap();
        }
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        harness.seconds(9).await;
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        harness.step().await;
        assert_eq!(speaker.deletes.load(SeqCst), 3);
        for rule in &rules {
            assert_eq!(
                repo.get_mitigation(rule.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                MitigationStatus::Expired
            );
        }
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_row_whose_save_fails_is_attempted_once_between_passes() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(2));
        repo.insert_mitigation(&rule).await.unwrap();
        *repo.fail_withdrawal_begin.lock().unwrap() = Some(rule.mitigation_id);
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        assert_eq!(
            repo.withdrawal_begin_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        harness.seconds(2).await;
        assert_eq!(
            repo.withdrawal_begin_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
        harness.seconds(5).await;
        assert_eq!(
            repo.withdrawal_begin_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "overdue failed row triggered another expiry tick"
        );
        harness.seconds(23).await;
        assert_eq!(
            repo.withdrawal_begin_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            2,
            "the next normal pass should retry the failed row"
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn full_pass_continues_after_delete_failures_and_records_error() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(true);
        let start = jiff::Timestamp::now();
        let rules: Vec<_> = ["192.0.2.1", "192.0.2.2"]
            .into_iter()
            .map(|ip| expiry_rule(ip, start + jiff::SignedDuration::from_hours(1)))
            .collect();
        for rule in &rules {
            repo.insert_mitigation(rule).await.unwrap();
            request_withdrawal(
                repo.as_ref(),
                rule,
                false,
                "operator",
                "alice",
                "alice: fixture".into(),
                true,
                None,
            )
            .await
            .unwrap();
        }
        let runs = || {
            crate::observability::metrics::RECONCILIATION_RUNS
                .with_label_values(&["error"])
                .get()
        };
        let before = runs();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        assert_eq!(
            speaker.deletes.load(SeqCst),
            2,
            "full pass stopped at the first delete failure"
        );
        assert_eq!(runs(), before + 1.0, "failed full pass recorded success");
        assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 2);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn full_pass_continues_after_row_read_failure_and_records_error() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rules: Vec<_> = ["192.0.2.1", "192.0.2.2"]
            .into_iter()
            .map(|ip| expiry_rule(ip, start + jiff::SignedDuration::from_hours(1)))
            .collect();
        for rule in &rules {
            repo.insert_mitigation(rule).await.unwrap();
            request_withdrawal(
                repo.as_ref(),
                rule,
                false,
                "operator",
                "alice",
                "alice: fixture".into(),
                true,
                None,
            )
            .await
            .unwrap();
        }
        *repo.fail_mitigation_read.lock().unwrap() = Some(rules[0].mitigation_id);
        let runs = || {
            crate::observability::metrics::RECONCILIATION_RUNS
                .with_label_values(&["error"])
                .get()
        };
        let before = runs();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        assert_eq!(
            speaker.deletes.load(SeqCst),
            1,
            "full pass stopped after the first row read failure"
        );
        assert_eq!(runs(), before + 1.0, "failed full pass recorded success");
        assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_does_not_retry_pending_withdrawal_and_keeps_delete_attempts() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(true);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(2));
        repo.insert_mitigation(&rule).await.unwrap();
        request_withdrawal(
            repo.as_ref(),
            &rule,
            false,
            "operator",
            "alice",
            "alice: fixture".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        assert_eq!(
            speaker.deletes.load(SeqCst),
            1,
            "initial pass retries pending"
        );
        harness.seconds(2).await;
        assert_eq!(
            speaker.deletes.load(SeqCst),
            1,
            "expiry tick retried a pending withdrawal"
        );
        harness.seconds(28).await;
        assert_eq!(
            speaker.deletes.load(SeqCst),
            2,
            "the normal pass should retry the pending withdrawal"
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_notices_a_two_second_rule_and_a_moved_deadline() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(5));
        repo.insert_mitigation(&rule).await.unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        harness.seconds(4).await;
        let mut extended = rule.clone();
        extended.expires_at = start + jiff::SignedDuration::from_secs(15);
        repo.update_mitigation(&extended).await.unwrap();
        harness.step().await;
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active,
            "extension happened before the old deadline"
        );
        harness.seconds(10).await;
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
        let now = harness.clock.now();
        let new_rule = expiry_rule("192.0.2.2", now + jiff::SignedDuration::from_secs(2));
        repo.insert_mitigation(&new_rule).await.unwrap();
        harness.step().await;
        assert_eq!(
            repo.get_mitigation(new_rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
        harness.step().await;
        assert_eq!(
            repo.get_mitigation(new_rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_handles_wall_clock_jumps_without_spinning() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(10));
        repo.insert_mitigation(&rule).await.unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        harness.seconds(2).await;
        harness
            .clock
            .set(start + jiff::SignedDuration::from_secs(32));
        harness.advance_tokio().await;
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired,
            "forward jump missed expiry"
        );
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        harness.stop().await;

        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(10));
        repo.insert_mitigation(&rule).await.unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        harness.seconds(2).await;
        harness
            .clock
            .set(start - jiff::SignedDuration::from_secs(100));
        harness.advance_tokio().await;
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active,
            "backward clock expired a future rule"
        );
        harness
            .clock
            .set(start + jiff::SignedDuration::from_secs(10));
        harness.advance_tokio().await;
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired,
            "backward jump caused a missed expiry"
        );
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_database_error_logs_and_queries_once_until_the_next_pass() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(5));
        repo.insert_mitigation(&rule).await.unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        let logs = CapturedLogs::default();
        let _capture = capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        let reads = repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed);
        repo.fail_expiry_reads.store(true, SeqCst);
        harness.seconds(5).await;
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            reads + 1,
            "failed database read was repeated every second"
        );
        assert_eq!(
            logs.text().matches("on-time expiry check failed").count(),
            1,
            "{}",
            logs.text()
        );
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_ticks_resume_after_failed_read_and_pass_resets() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        let reads = repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed);
        repo.fail_expiry_reads.store(true, SeqCst);
        harness.seconds(3).await;
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            reads + 1
        );
        repo.fail_expiry_reads.store(false, SeqCst);
        harness.seconds(27).await;
        wait_for(
            || speaker.inventories.load(SeqCst) == 2,
            "normal pass after failed expiry read",
        )
        .await;
        let rule = expiry_rule(
            "192.0.2.1",
            harness.clock.now() + jiff::SignedDuration::from_secs(2),
        );
        repo.insert_mitigation(&rule).await.unwrap();
        harness.seconds(2).await;
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired,
            "expiry ticks stayed paused after the normal pass reset"
        );
        assert_eq!(speaker.inventories.load(SeqCst), 2);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_clock_back_then_forward_with_failed_save_is_one_attempt() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(1));
        repo.insert_mitigation(&rule).await.unwrap();
        *repo.fail_withdrawal_begin.lock().unwrap() = Some(rule.mitigation_id);
        let logs = CapturedLogs::default();
        let _capture = capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        harness.step().await;
        assert_eq!(repo.withdrawal_begin_attempts.load(SeqCst), 1);
        assert_eq!(
            logs.text()
                .matches("expiry tick: withdrawal request save failed")
                .count(),
            1,
            "{}",
            logs.text()
        );
        assert!(logs.text().contains(&rule.mitigation_id.to_string()));
        assert!(logs.text().contains("seeded intent write failure"));
        assert_eq!(status(&repo, &rule).await, MitigationStatus::Active);
        harness
            .clock
            .set(start - jiff::SignedDuration::from_secs(100));
        harness.advance_tokio().await;
        harness
            .clock
            .set(start + jiff::SignedDuration::from_secs(100));
        harness.advance_tokio().await;
        assert_eq!(
            repo.withdrawal_begin_attempts.load(SeqCst),
            1,
            "clock jump retried the failed row before the pass"
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_sees_lowered_unban_expiry_after_its_read() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(100));
        repo.insert_mitigation(&rule).await.unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        harness.step().await;
        let mut lowered = rule.clone();
        lowered.expires_at = start + jiff::SignedDuration::from_secs(1);
        lowered.updated_at = start;
        repo.update_mitigation(&lowered).await.unwrap();
        harness.step().await;
        assert_eq!(
            status(&repo, &rule).await,
            MitigationStatus::Expired,
            "next tick missed the lowered expiry"
        );
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_skips_operator_request_after_its_read() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(true);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(1));
        repo.insert_mitigation(&rule).await.unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        let guard = harness.state.mitigation_lock.lock().await;
        let reads = repo.expiry_reads.load(SeqCst);
        harness.clock.advance(jiff::SignedDuration::from_secs(1));
        tokio::time::advance(Duration::from_secs(1)).await;
        wait_for(
            || repo.expiry_reads.load(SeqCst) > reads,
            "expiry tick read while waiting for the lifecycle lock",
        )
        .await;
        let request = request_withdrawal(
            repo.as_ref(),
            &rule,
            false,
            "operator",
            "alice",
            "alice: fixture".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let turn = harness.state.fence.begin_turn().unwrap();
        let result = execute_withdrawal(
            repo.as_ref(),
            speaker.as_ref(),
            false,
            &request,
            None,
            RetryPolicy::Durable,
            &turn,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        drop(guard);
        settle_expiry_loop().await;
        assert_eq!(
            speaker.deletes.load(SeqCst),
            1,
            "expiry tick repeated the operator's failed delete"
        );
        assert_eq!(status(&repo, &rule).await, MitigationStatus::Active);
        assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_skips_deferred_request_saved_after_its_read() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let operation_id = uuid::Uuid::new_v4();
        let mut rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(1));
        rule.deferred_by = Some(crate::domain::DeferredUnban {
            operation_id,
            event_id: uuid::Uuid::new_v4(),
            source: "alertmanager".into(),
            actor_type: "detector".into(),
            actor: "alertmanager".into(),
            reason: "Detector unban: alertmanager".into(),
            deferred_at: start,
        });
        repo.insert_mitigation(&rule).await.unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        let guard = harness.state.mitigation_lock.lock().await;
        let reads = repo.expiry_reads.load(SeqCst);
        harness.clock.advance(jiff::SignedDuration::from_secs(1));
        tokio::time::advance(Duration::from_secs(1)).await;
        wait_for(
            || repo.expiry_reads.load(SeqCst) > reads,
            "expiry tick read while waiting for the lifecycle lock",
        )
        .await;
        let mut saved = crate::domain::deferred_withdrawal_request(&rule, true).unwrap();
        saved.requested_at = start - jiff::SignedDuration::from_secs(2);
        crate::domain::persist_withdrawal_at(repo.as_ref(), saved, Some(&rule), None, start, None)
            .await
            .unwrap();
        drop(guard);
        settle_expiry_loop().await;
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert_eq!(status(&repo, &rule).await, MitigationStatus::Active);
        assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_retries_extended_rule_after_failed_attempt() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(2));
        repo.insert_mitigation(&rule).await.unwrap();
        *repo.fail_withdrawal_begin.lock().unwrap() = Some(rule.mitigation_id);
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        harness.seconds(2).await;
        assert_eq!(repo.withdrawal_begin_attempts.load(SeqCst), 1);
        *repo.fail_withdrawal_begin.lock().unwrap() = None;
        let mut extended = rule.clone();
        extended.expires_at = start + jiff::SignedDuration::from_secs(10);
        repo.update_mitigation(&extended).await.unwrap();
        harness.seconds(8).await;
        assert_eq!(
            status(&repo, &rule).await,
            MitigationStatus::Expired,
            "extended rule was not tried at its new deadline"
        );
        assert_eq!(repo.withdrawal_begin_attempts.load(SeqCst), 2);
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_stops_after_first_delete_failure() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(true);
        let start = jiff::Timestamp::now();
        let rules: Vec<_> = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
            .into_iter()
            .map(|ip| expiry_rule(ip, start + jiff::SignedDuration::from_secs(1)))
            .collect();
        for rule in &rules {
            repo.insert_mitigation(rule).await.unwrap();
        }
        let logs = CapturedLogs::default();
        let _capture = capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        harness.step().await;
        assert_eq!(speaker.deletes.load(SeqCst), 1);
        let pending = repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), 1);
        let pending = &pending[0];
        assert_eq!(
            logs.text()
                .matches("withdrawal completion not confirmed")
                .count(),
            1,
            "{}",
            logs.text()
        );
        assert!(logs.text().contains(&pending.operation_id.to_string()));
        assert!(logs.text().contains(&pending.mitigation_id.to_string()));
        assert!(logs.text().contains("seeded delete failure"));
        harness.seconds(28).await;
        assert_eq!(
            speaker.deletes.load(SeqCst),
            1,
            "tick continued through other due rules after delete failure"
        );
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
        assert_eq!(status(&repo, &rules[1]).await, MitigationStatus::Active);
        assert_eq!(status(&repo, &rules[2]).await, MitigationStatus::Active);
        harness.step().await;
        assert_eq!(
            speaker.inventories.load(SeqCst),
            2,
            "normal pass after a paused tick"
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn standby_expiry_tick_does_no_query() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(2));
        repo.insert_mitigation(&rule).await.unwrap();
        let fence = Arc::new(crate::fence::ControllerFence::new(false));
        let harness = start_expiry_harness(repo.clone(), speaker.clone(), 30, start, fence).await;
        harness.seconds(5).await;
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn ready_pass_goes_before_expiry_tick() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(2));
        repo.insert_mitigation(&rule).await.unwrap();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            2,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        let order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let pass_order = order.clone();
        *repo.on_pending_read.lock().unwrap() = Some(Box::new(move || {
            pass_order.lock().unwrap().push("pass");
        }));
        let expiry_order = order.clone();
        *repo.on_expiry_read.lock().unwrap() = Some(Box::new(move || {
            expiry_order.lock().unwrap().push("expiry");
        }));
        harness.clock.advance(jiff::SignedDuration::from_secs(2));
        tokio::time::advance(Duration::from_secs(2)).await;
        wait_for(
            || order.lock().unwrap().len() >= 2,
            "ready pass and expiry tick",
        )
        .await;
        assert_eq!(*order.lock().unwrap(), vec!["pass", "expiry"]);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn standby_tick_error_is_not_a_database_pause() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(1));
        repo.insert_mitigation(&rule).await.unwrap();
        let fence = Arc::new(crate::fence::ControllerFence::new(true));
        let harness =
            start_expiry_harness(repo.clone(), speaker.clone(), 30, start, fence.clone()).await;
        let logs = CapturedLogs::default();
        let _capture = capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        *repo.on_expiry_read.lock().unwrap() = Some(Box::new(move || {
            fence.set(false);
            fence.set(true);
        }));
        harness.step().await;
        let mut expired = false;
        for _ in 0..10_000 {
            if status(&repo, &rule).await == MitigationStatus::Expired {
                expired = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(expired, "rule did not expire after the fence flap");
        assert!(
            !logs.text().contains("on-time expiry check failed"),
            "{}",
            logs.text()
        );
        assert_eq!(
            speaker.inventories.load(SeqCst),
            2,
            "fence flap around a tick must not run two full passes"
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tick_fence_flap_in_delete_runs_one_full_pass() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = CountingSpeaker::new(false);
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(1));
        repo.insert_mitigation(&rule).await.unwrap();
        let fence = Arc::new(crate::fence::ControllerFence::new(true));
        *speaker.fence_flicker.lock().unwrap() = Some(fence.clone());
        let harness = start_expiry_harness(repo.clone(), speaker.clone(), 30, start, fence).await;
        assert_eq!(speaker.inventories.load(SeqCst), 1);
        harness.step().await;
        let mut expired = false;
        for _ in 0..10_000 {
            if status(&repo, &rule).await == MitigationStatus::Expired {
                expired = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(expired, "rule did not expire after fence flicker");
        assert_eq!(
            speaker.inventories.load(SeqCst),
            2,
            "fence flap inside a delete ran two full passes"
        );
        harness.stop().await;
    }

    #[cfg(feature = "test-utils")]
    #[tokio::test]
    async fn real_postgres_expiry_tick_expires_due_rows_without_pending() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        let repo: Arc<dyn RepositoryTrait> = Arc::new(crate::db::Repository::new(pool));
        let speaker = Arc::new(MockAnnouncer::new());
        let start = jiff::Timestamp::now();
        let rule = expiry_rule("203.0.113.10", start - jiff::SignedDuration::from_secs(1));
        let pending_rule = expiry_rule("203.0.113.11", start - jiff::SignedDuration::from_secs(1));
        let mut foreign = expiry_rule("203.0.113.12", start - jiff::SignedDuration::from_secs(1));
        foreign.pop = "other".into();
        let outside = expiry_rule("203.0.113.13", start + jiff::SignedDuration::from_secs(10));
        for mitigation in [&rule, &pending_rule, &foreign, &outside] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        speaker
            .announce(
                &crate::domain::mitigation_rule(&rule).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        request_withdrawal(
            repo.as_ref(),
            &pending_rule,
            false,
            "operator",
            "alice",
            "alice: fixture".into(),
            true,
            None,
        )
        .await
        .unwrap();

        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.pop = "test".into();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.mode = crate::config::OperationMode::Enforced;
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state = AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap()
        .with_clock(clock)
        .unwrap();
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            state.fence.clone(),
        )
        .with_app_state(state);
        let mut failed = HashSet::new();
        let outcome = reconciler.expire_due_now(&mut failed).await.unwrap();
        assert!(!outcome.pause_ticks);
        assert_eq!(
            repo.get_mitigation(rule.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
        assert!(speaker.list_active().await.unwrap().is_empty());
        for mitigation in [&pending_rule, &foreign, &outside] {
            assert_eq!(
                repo.get_mitigation(mitigation.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                MitigationStatus::Active
            );
        }
        assert_eq!(
            repo.pending_withdrawals(Some("test")).await.unwrap().len(),
            1
        );
    }

    #[cfg(feature = "test-utils")]
    #[tokio::test]
    async fn real_postgres_due_expiry_plan_uses_live_expiry_index() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let (_container, pool) = crate::db::turn_tests::postgres().await;
        sqlx::raw_sql(
            r#"
            INSERT INTO mitigations (
                mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type,
                status, created_at, updated_at, expires_at, triggering_event_id, last_event_id, reason
            )
            SELECT gen_random_uuid(), 'terminal-' || lpad(g::text, 7, '0'), 'test-pop',
                   '198.51.100.1', 'udp_flood', '{"dst_prefix":"198.51.100.1/32"}', 'discard',
                   'withdrawn', now() - make_interval(secs => g / 1000),
                   now(), now() - interval '1 hour', gen_random_uuid(), gen_random_uuid(),
                   'terminal seed'
            FROM generate_series(1, 1000000) g;
            INSERT INTO mitigations (
                mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type,
                status, created_at, updated_at, expires_at, triggering_event_id, last_event_id, reason
            )
            SELECT gen_random_uuid(), 'active-' || lpad(g::text, 5, '0'), 'test-pop',
                   '198.51.100.1', 'udp_flood', '{"dst_prefix":"198.51.100.1/32"}', 'discard',
                   'active', now() - make_interval(secs => g), now(),
                   now() - make_interval(secs => 1),
                   gen_random_uuid(), gen_random_uuid(),
                   'active seed'
            FROM generate_series(1, 200) g;
            ANALYZE mitigations;
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let now = jiff::Timestamp::now();
        let plan: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT)\n{}",
            crate::db::repository::DUE_MITIGATIONS_SQL
        )))
        .bind(jiff_sqlx::Timestamp::from(now))
        .bind("test-pop")
        .fetch_all(&pool)
        .await
        .unwrap();
        let text = plan
            .iter()
            .map(|(line,)| line.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        println!("DUE EXPIRY PLAN\n{text}");
        assert!(text.contains("idx_mitigations_expires"), "{text}");
        assert!(text.contains("rows=200"), "{text}");
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_during_slow_flowspec_repairs_runs_before_the_second_add() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let expiring = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(5));
        repo.insert_mitigation(&expiring).await.unwrap();
        for ip in ["192.0.2.2", "192.0.2.3"] {
            let future = expiry_rule(ip, start + jiff::SignedDuration::from_secs(300));
            repo.insert_mitigation(&future).await.unwrap();
        }
        speaker.block_flowspec_adds.store(true, SeqCst);
        speaker.block_deletes.store(true, SeqCst);
        let started = tokio::time::Instant::now();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;

        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 1,
            "first slow FlowSpec add",
        )
        .await;
        harness.clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        settle_expiry_loop().await;
        assert_eq!(speaker.all_deletes(), 0);
        assert_eq!(status(&repo, &expiring).await, MitigationStatus::Active);

        speaker.block_flowspec_adds.store(true, SeqCst);
        speaker.release_flowspec_add.notify_one();
        wait_for(
            || speaker.all_deletes() == 1,
            "FlowSpec expiry withdrawal before the second add",
        )
        .await;
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        assert_eq!(
            speaker.flowspec_adds.load(SeqCst),
            1,
            "withdrawal starts before the second add"
        );
        assert_eq!(status(&repo, &expiring).await, MitigationStatus::Active);
        speaker.release_delete.notify_one();
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 2,
            "second FlowSpec add",
        )
        .await;
        assert_eq!(status(&repo, &expiring).await, MitigationStatus::Expired);
        speaker.release_flowspec_add.notify_one();
        settle_expiry_loop().await;
        assert_eq!(
            speaker.flowspec_adds.load(SeqCst),
            2,
            "the expired rule is not re-added by the same pass"
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_during_slow_blackhole_repairs_runs_before_the_second_add() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let mut expiring = blackhole_row("192.0.2.1");
        expiring.created_at = start - jiff::SignedDuration::from_secs(30);
        expiring.updated_at = expiring.created_at;
        expiring.expires_at = start + jiff::SignedDuration::from_secs(5);
        repo.insert_mitigation(&expiring).await.unwrap();
        for ip in ["192.0.2.2", "192.0.2.3"] {
            let mut future = blackhole_row(ip);
            future.created_at = start - jiff::SignedDuration::from_secs(30);
            future.updated_at = future.created_at;
            future.expires_at = start + jiff::SignedDuration::from_secs(300);
            repo.insert_mitigation(&future).await.unwrap();
        }
        speaker.block_adds.store(true, SeqCst);
        speaker.block_deletes.store(true, SeqCst);
        let started = tokio::time::Instant::now();
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.pop = "test".into();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.mode = crate::config::OperationMode::Enforced;
        settings.blackhole = blackhole_config("192.0.2.66", "64512:1");
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let fence = crate::fence::fixture::fence();
        let state = AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap()
        .with_fence(fence.clone())
        .unwrap()
        .with_clock(clock.clone())
        .unwrap();
        let reconciler = ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence)
            .with_app_state(state.clone());
        let (shutdown, rx) = broadcast::channel(1);
        let task = tokio::spawn(async move { reconciler.run(rx).await });
        settle_expiry_loop().await;
        let harness = ExpiryHarness {
            state,
            clock,
            shutdown,
            task,
        };

        wait_for(
            || speaker.adds.load(SeqCst) == 1,
            "first slow blackhole add",
        )
        .await;
        harness.clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        settle_expiry_loop().await;
        assert_eq!(speaker.all_deletes(), 0);
        assert_eq!(status(&repo, &expiring).await, MitigationStatus::Active);

        speaker.block_adds.store(true, SeqCst);
        speaker.release_add.notify_one();
        wait_for(
            || speaker.all_deletes() == 1,
            "blackhole expiry withdrawal before the second add",
        )
        .await;
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        assert_eq!(
            speaker.adds.load(SeqCst),
            1,
            "withdrawal starts before the second add"
        );
        assert_eq!(status(&repo, &expiring).await, MitigationStatus::Active);
        speaker.release_delete.notify_one();
        wait_for(|| speaker.adds.load(SeqCst) == 2, "second blackhole add").await;
        assert_eq!(status(&repo, &expiring).await, MitigationStatus::Expired);
        speaker.release_add.notify_one();
        settle_expiry_loop().await;
        assert_eq!(
            speaker.adds.load(SeqCst),
            2,
            "the expired blackhole is not re-added by the same pass"
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn full_sweep_failure_stops_inline_checks_and_pauses_ticks() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let pending = expiry_rule("192.0.2.9", start + jiff::SignedDuration::from_secs(300));
        repo.insert_mitigation(&pending).await.unwrap();
        request_withdrawal(
            repo.as_ref(),
            &pending,
            false,
            "operator",
            "alice",
            "alice: fixture".into(),
            true,
            None,
        )
        .await
        .unwrap();
        for ip in ["192.0.2.1", "192.0.2.2"] {
            let future = expiry_rule(ip, start + jiff::SignedDuration::from_secs(300));
            repo.insert_mitigation(&future).await.unwrap();
        }
        speaker.fail_flowspec_deletes.store(true, SeqCst);
        speaker.block_flowspec_adds.store(true, SeqCst);
        let errors = || {
            crate::observability::metrics::RECONCILIATION_RUNS
                .with_label_values(&["error"])
                .get()
        };
        let errors_before = errors();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 1,
            "first slow FlowSpec add",
        )
        .await;
        assert_eq!(
            speaker.all_deletes(),
            1,
            "the full sweep tried its pending row once"
        );
        harness.clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        settle_expiry_loop().await;
        speaker.release_flowspec_add.notify_one();
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 2,
            "second repair add",
        )
        .await;
        wait_for(
            || errors() == errors_before + 1.0,
            "failed full pass counted",
        )
        .await;
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "the failed full sweep stops inline checks for the pass"
        );
        harness.clock.advance(jiff::SignedDuration::from_secs(2));
        tokio::time::advance(Duration::from_secs(2)).await;
        settle_expiry_loop().await;
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "the failed full sweep pauses ticks after the pass"
        );
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn silent_expiry_during_repairs_is_tried_once_per_pass_with_one_budget() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let due: Vec<_> = ["192.0.2.1", "192.0.2.2"]
            .into_iter()
            .map(|ip| expiry_rule(ip, start + jiff::SignedDuration::from_secs(5)))
            .collect();
        for expiring in &due {
            repo.insert_mitigation(expiring).await.unwrap();
        }
        for ip in ["192.0.2.3", "192.0.2.4"] {
            let future = expiry_rule(ip, start + jiff::SignedDuration::from_secs(300));
            repo.insert_mitigation(&future).await.unwrap();
        }
        let errors = || {
            crate::observability::metrics::RECONCILIATION_RUNS
                .with_label_values(&["error"])
                .get()
        };
        let successes = || {
            crate::observability::metrics::RECONCILIATION_RUNS
                .with_label_values(&["success"])
                .get()
        };
        let errors_before = errors();
        let successes_before = successes();
        speaker.block_flowspec_adds.store(true, SeqCst);
        speaker.block_deletes.store(true, SeqCst);
        // An ambiguous delete after its pause. The second due row would cost
        // another full budget if the check retried in this pass.
        speaker.withdraw_fault.store(1, SeqCst);
        let started = tokio::time::Instant::now();
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 1,
            "first slow FlowSpec add",
        )
        .await;
        harness.clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        settle_expiry_loop().await;
        speaker.release_flowspec_add.notify_one();
        wait_for(|| speaker.all_deletes() == 1, "first silent expiry delete").await;
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        assert_eq!(
            speaker.flowspec_adds.load(SeqCst),
            1,
            "the failed check runs before the next repair add"
        );
        harness.clock.advance(jiff::SignedDuration::from_secs(30));
        tokio::time::advance(Duration::from_secs(30)).await;
        settle_expiry_loop().await;
        speaker.block_deletes.store(true, SeqCst);
        speaker.release_delete.notify_one();
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 2,
            "repair after the failed expiry",
        )
        .await;
        assert_eq!(started.elapsed(), Duration::from_secs(40));
        wait_for(
            || errors() == errors_before + 1.0,
            "unconfirmed expiry counts the pass as failed",
        )
        .await;
        settle_expiry_loop().await;
        assert_eq!(successes(), successes_before);
        let epoch = harness.state.fence.epoch().unwrap();
        let snapshot = harness.state.observations.current(Some(epoch));
        assert_eq!(
            snapshot.reconciliation.unwrap().failures,
            1,
            "the failed pass starts a failure streak"
        );
        assert_eq!(
            speaker.all_deletes(),
            1,
            "the failed expiry and the next due row are not retried in this pass"
        );
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        let reads = repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed);
        harness.clock.advance(jiff::SignedDuration::from_secs(2));
        tokio::time::advance(Duration::from_secs(2)).await;
        settle_expiry_loop().await;
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            reads,
            "a failed check pauses expiry ticks after the pass"
        );
        assert_eq!(speaker.all_deletes(), 1);
        let pending = repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].mitigation_id, due[0].mitigation_id);
        assert_eq!(status(&repo, &due[1]).await, MitigationStatus::Active);
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn operator_withdrawal_queued_during_an_add_runs_before_expiry() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let expiring = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(5));
        let operator_rule = expiry_rule("192.0.2.2", start + jiff::SignedDuration::from_secs(300));
        let future1 = expiry_rule("192.0.2.3", start + jiff::SignedDuration::from_secs(300));
        let future2 = expiry_rule("192.0.2.4", start + jiff::SignedDuration::from_secs(300));
        for rule in [&expiring, &operator_rule, &future1, &future2] {
            repo.insert_mitigation(rule).await.unwrap();
        }
        speaker.block_flowspec_adds.store(true, SeqCst);
        speaker.block_deletes.store(true, SeqCst);
        let harness = start_expiry_harness(
            repo.clone(),
            speaker.clone(),
            30,
            start,
            crate::fence::fixture::fence(),
        )
        .await;
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 1,
            "slow FlowSpec add",
        )
        .await;
        harness.clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        let started = Arc::new(tokio::sync::Notify::new());
        let operator = {
            let started = started.clone();
            let state = harness.state.clone();
            let repo = repo.clone();
            let speaker = speaker.clone();
            let operator_rule = operator_rule.clone();
            tokio::spawn(async move {
                started.notify_one();
                let _guard = state.mitigation_lock.lock().await;
                let request = request_withdrawal(
                    repo.as_ref(),
                    &operator_rule,
                    false,
                    "operator",
                    "alice",
                    "investigated".into(),
                    true,
                    None,
                )
                .await
                .unwrap();
                let turn = state.fence.begin_turn().unwrap();
                execute_withdrawal(
                    repo.as_ref(),
                    speaker.as_ref(),
                    false,
                    &request,
                    None,
                    RetryPolicy::Durable,
                    &turn,
                )
                .await
                .unwrap();
            })
        };
        started.notified().await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        speaker.block_flowspec_adds.store(true, SeqCst);
        speaker.release_flowspec_add.notify_one();
        wait_for(
            || speaker.all_deletes() == 1,
            "operator withdrawal while the next repair is blocked",
        )
        .await;
        assert_eq!(
            speaker.flowspec_delete_prefixes.lock().unwrap().as_slice(),
            ["192.0.2.2/32"]
        );
        assert_eq!(
            speaker.flowspec_adds.load(SeqCst),
            1,
            "the expiry check runs before the second live add"
        );
        speaker.block_deletes.store(true, SeqCst);
        speaker.release_delete.notify_one();
        wait_for(
            || speaker.all_deletes() == 2,
            "expiry withdrawal after the operator",
        )
        .await;
        assert_eq!(
            speaker.flowspec_delete_prefixes.lock().unwrap().as_slice(),
            ["192.0.2.2/32", "192.0.2.1/32"]
        );
        assert_eq!(speaker.flowspec_adds.load(SeqCst), 1);
        speaker.release_delete.notify_one();
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 2,
            "second live candidate after both withdrawals",
        )
        .await;
        operator.await.unwrap();
        assert_eq!(
            status(&repo, &operator_rule).await,
            MitigationStatus::Withdrawn
        );
        assert_eq!(status(&repo, &expiring).await, MitigationStatus::Expired);
        speaker.release_flowspec_add.notify_one();
        harness.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn lost_and_regained_fence_during_inventory_read_ends_pass() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let flow = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(300));
        let mut blackhole = blackhole_row("192.0.2.2");
        blackhole.created_at = start - jiff::SignedDuration::from_secs(30);
        blackhole.updated_at = blackhole.created_at;
        blackhole.expires_at = start + jiff::SignedDuration::from_secs(300);
        for rule in [&flow, &blackhole] {
            repo.insert_mitigation(rule).await.unwrap();
        }
        let fence = Arc::new(crate::fence::ControllerFence::new(true));
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state = blackhole_expiry_state(repo.clone(), speaker.clone(), clock, fence.clone());
        let reconciler = ReconciliationLoop::new(repo, speaker.clone(), 30, false, fence.clone())
            .with_app_state(state);
        let hook_fence = fence.clone();
        speaker.before_flowspec_read.set(move || {
            hook_fence.set(false);
            hook_fence.set(true);
        });
        assert!(
            reconciler.reconcile().await.is_err(),
            "the pass keeps its original turn"
        );
        assert_eq!(speaker.all_adds(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn lost_and_regained_fence_during_empty_due_read_ends_pass() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let flow1 = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(300));
        let flow2 = expiry_rule("192.0.2.2", start + jiff::SignedDuration::from_secs(300));
        let mut blackhole = blackhole_row("192.0.2.3");
        blackhole.created_at = start - jiff::SignedDuration::from_secs(30);
        blackhole.updated_at = blackhole.created_at;
        blackhole.expires_at = start + jiff::SignedDuration::from_secs(300);
        for rule in [&flow1, &flow2, &blackhole] {
            repo.insert_mitigation(rule).await.unwrap();
        }
        speaker.block_flowspec_adds.store(true, SeqCst);
        let fence = Arc::new(crate::fence::ControllerFence::new(true));
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state =
            blackhole_expiry_state(repo.clone(), speaker.clone(), clock.clone(), fence.clone());
        let reconciler =
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence.clone())
                .with_app_state(state);
        let task = tokio::spawn(async move { reconciler.reconcile().await });
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 1,
            "first slow FlowSpec add",
        )
        .await;
        clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        let flap = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_fence = fence.clone();
        let hook_flap = flap.clone();
        *repo.on_expiry_read.lock().unwrap() = Some(Box::new(move || {
            hook_fence.set(false);
            hook_fence.set(true);
            hook_flap.store(true, SeqCst);
        }));
        speaker.release_flowspec_add.notify_one();
        assert!(task.await.unwrap().is_err());
        assert!(flap.load(SeqCst), "the empty due read ran the check");
        assert_eq!(speaker.flowspec_adds.load(SeqCst), 1);
        assert_eq!(
            speaker.adds.load(SeqCst),
            0,
            "the blackhole stage never ran"
        );
        assert_eq!(speaker.all_adds(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fence_flap_during_slow_inventory_after_gate_never_deletes_under_new_turn() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let live = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(300));
        let due = expiry_rule("192.0.2.2", start + jiff::SignedDuration::from_secs(5));
        for rule in [&live, &due] {
            repo.insert_mitigation(rule).await.unwrap();
        }
        let fence = Arc::new(crate::fence::ControllerFence::new(true));
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state =
            blackhole_expiry_state(repo.clone(), speaker.clone(), clock.clone(), fence.clone());
        let reconciler =
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence.clone())
                .with_app_state(state);
        speaker.block_flowspec_read.store(true, SeqCst);
        let task = tokio::spawn(async move { reconciler.reconcile().await });
        speaker.flowspec_read_entered.notified().await;
        fence.set(false);
        fence.set(true);
        clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        speaker.release_flowspec_read.notify_one();
        assert!(task.await.unwrap().is_err());
        assert!(
            speaker.flowspec_delete_prefixes.lock().unwrap().is_empty(),
            "the new turn must not delete after the fence flap"
        );
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "the due check must not run under a new turn"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fence_flap_during_empty_due_read_stops_before_the_next_candidate() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let slow = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(300));
        let checked = expiry_rule("192.0.2.2", start + jiff::SignedDuration::from_secs(300));
        let later = expiry_rule("192.0.2.3", start + jiff::SignedDuration::from_secs(300));
        // Active inventory is newest-first, so insert the last candidate first.
        for rule in [&later, &checked, &slow] {
            repo.insert_mitigation(rule).await.unwrap();
        }
        for rule in [&checked, &later] {
            speaker
                .inner
                .announce(
                    &crate::domain::mitigation_rule(rule).unwrap(),
                    crate::fence::fixture::auth(),
                )
                .await
                .unwrap();
        }
        speaker.block_flowspec_adds.store(true, SeqCst);
        let fence = Arc::new(crate::fence::ControllerFence::new(true));
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state =
            blackhole_expiry_state(repo.clone(), speaker.clone(), clock.clone(), fence.clone());
        let reconciler =
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence.clone())
                .with_app_state(state);
        let task = tokio::spawn(async move { reconciler.reconcile().await });
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 1,
            "first slow FlowSpec add",
        )
        .await;
        clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        let flap = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_fence = fence.clone();
        let hook_flap = flap.clone();
        *repo.on_expiry_read.lock().unwrap() = Some(Box::new(move || {
            hook_fence.set(false);
            hook_fence.set(true);
            hook_flap.store(true, SeqCst);
        }));
        speaker.release_flowspec_add.notify_one();
        assert!(task.await.unwrap().is_err());
        assert!(flap.load(SeqCst), "the empty due read ran the check");
        assert_eq!(speaker.flowspec_adds.load(SeqCst), 1);
        let matches = speaker.matches_nlri_prefixes.lock().unwrap().clone();
        assert!(
            !matches.iter().any(|prefix| prefix == "192.0.2.3/32"),
            "the candidate after the empty due read must not be inspected: {matches:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn backward_clock_step_does_not_stop_the_between_repair_check() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        for ip in ["192.0.2.1", "192.0.2.2"] {
            let rule = expiry_rule(ip, start + jiff::SignedDuration::from_secs(300));
            repo.insert_mitigation(&rule).await.unwrap();
        }
        speaker.block_flowspec_adds.store(true, SeqCst);
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_clock(clock.clone());
        let task = tokio::spawn(async move { reconciler.reconcile().await });
        wait_for(
            || speaker.flowspec_adds.load(SeqCst) == 1,
            "first slow FlowSpec add",
        )
        .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        clock.set(start - jiff::SignedDuration::from_secs(10));
        speaker.release_flowspec_add.notify_one();
        task.await.unwrap().unwrap();
        assert_eq!(speaker.flowspec_adds.load(SeqCst), 2);
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the Instant gate still runs the check after a wall-clock step backward"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_walk_does_not_double_delete_a_rule_expiring_after_admission() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let earlier = blackhole_row("192.0.2.9");
        speaker
            .inner
            .announce_blackhole(&frozen(&earlier), crate::fence::fixture::auth())
            .await
            .unwrap();
        let mut admitted = blackhole_row("192.0.2.2");
        admitted.created_at = start - jiff::SignedDuration::from_secs(30);
        admitted.updated_at = admitted.created_at;
        admitted.expires_at = start + jiff::SignedDuration::from_secs(5);
        let fence = crate::fence::fixture::fence();
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state =
            blackhole_expiry_state(repo.clone(), speaker.clone(), clock.clone(), fence.clone());
        let guard = state.mitigation_lock.lock().await;
        let reconciler = Arc::new(
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence)
                .with_app_state(state.clone()),
        );
        let hook_done = Arc::new(tokio::sync::Notify::new());
        let hook_repo = repo.clone();
        let hook_speaker = speaker.clone();
        let hook_admitted = admitted.clone();
        let hook_notify = hook_done.clone();
        speaker.before_blackhole_read.set(move || {
            futures_util::FutureExt::now_or_never(hook_repo.insert_mitigation(&hook_admitted))
                .expect("mock insert")
                .unwrap();
            futures_util::FutureExt::now_or_never(
                hook_speaker
                    .inner
                    .announce_blackhole(&frozen(&hook_admitted), crate::fence::fixture::auth()),
            )
            .expect("mock announce")
            .unwrap();
            hook_notify.notify_one();
        });
        let turn = crate::fence::fixture::turn();
        let pass = tokio::spawn({
            let reconciler = reconciler.clone();
            async move {
                let mut readd = false;
                let mut readd_failed = false;
                let mut observe = None;
                let mut failed = HashSet::new();
                let mut pass_expiry = PassExpiry::new(turn, &mut failed);
                let result = reconciler
                    .sync_blackholes_with(
                        turn,
                        &mut readd,
                        &mut readd_failed,
                        &mut observe,
                        Some(&mut pass_expiry),
                    )
                    .await;
                result.is_ok()
            }
        });
        hook_done.notified().await;
        clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        drop(guard);
        assert!(pass.await.unwrap());
        assert_eq!(
            speaker.blackhole_delete_prefixes.lock().unwrap().len(),
            0,
            "the orphan walk does not expire a route admitted after its snapshot"
        );
        assert_eq!(status(&repo, &admitted).await, MitigationStatus::Active);
        let mut failed = HashSet::new();
        reconciler.expire_due_now(&mut failed).await.unwrap();
        let prefixes = speaker.blackhole_delete_prefixes.lock().unwrap().clone();
        assert_eq!(prefixes, ["192.0.2.2/32"]);
        assert_eq!(
            speaker.blackhole_delete_prefixes.lock().unwrap().len(),
            1,
            "one delete after expiry"
        );
        assert_eq!(status(&repo, &admitted).await, MitigationStatus::Expired);
        let id = admitted.mitigation_id.to_string();
        let audits: Vec<_> = repo
            .list_audit(&crate::db::ListParams {
                limit: 100,
                cursor: None,
                start: None,
                end: None,
            })
            .await
            .unwrap()
            .into_iter()
            .filter(|entry| entry.target_id.as_deref() == Some(id.as_str()))
            .collect();
        assert_eq!(audits.len(), 1, "one audit for the expiry");
        assert_eq!(audits[0].action, "expire");
        assert_eq!(audits[0].details["reason"], "TTL expired");
    }

    #[tokio::test(start_paused = true)]
    async fn blackhole_withdrawn_by_check_is_not_in_the_export_candidates() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let mut expiring = blackhole_row("192.0.2.1");
        expiring.created_at = start - jiff::SignedDuration::from_secs(30);
        expiring.updated_at = expiring.created_at;
        expiring.expires_at = start + jiff::SignedDuration::from_secs(5);
        let mut future = blackhole_row("192.0.2.2");
        future.created_at = start - jiff::SignedDuration::from_secs(30);
        future.updated_at = future.created_at;
        future.expires_at = start + jiff::SignedDuration::from_secs(300);
        repo.insert_mitigation(&expiring).await.unwrap();
        repo.insert_mitigation(&future).await.unwrap();
        speaker.block_adds.store(true, SeqCst);
        let fence = Arc::new(crate::fence::ControllerFence::new(true));
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state =
            blackhole_expiry_state(repo.clone(), speaker.clone(), clock.clone(), fence.clone());
        let epoch = state.fence.epoch().unwrap();
        let reconciler = ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence)
            .with_app_state(state.clone());
        let task = tokio::spawn(async move { reconciler.reconcile().await });
        wait_for(
            || speaker.adds.load(SeqCst) == 1,
            "first slow blackhole add",
        )
        .await;
        clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        speaker.release_add.notify_one();
        task.await.unwrap().unwrap();
        assert_eq!(status(&repo, &expiring).await, MitigationStatus::Expired);
        assert!(
            state
                .export_evidence
                .get(expiring.mitigation_id, Some(epoch))
                .is_none(),
            "a withdrawn blackhole is not observed as missing"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_later_due_lookup_keeps_an_earlier_blackhole_out_of_export_evidence() {
        use crate::bgp::{ExportDisposition, PeerExport};
        use crate::domain::ExportObservation;
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let completed = {
            let mut row = blackhole_row("192.0.2.1");
            row.created_at = start - jiff::SignedDuration::from_secs(30);
            row.updated_at = row.created_at;
            row.expires_at = start + jiff::SignedDuration::from_secs(5);
            row
        };
        let failed = {
            let mut row = blackhole_row("192.0.2.2");
            row.created_at = start - jiff::SignedDuration::from_secs(30);
            row.updated_at = row.created_at;
            row.expires_at = start + jiff::SignedDuration::from_secs(5);
            row
        };
        let survivor = {
            let mut row = blackhole_row("192.0.2.3");
            row.created_at = start - jiff::SignedDuration::from_secs(30);
            row.updated_at = row.created_at;
            row.expires_at = start + jiff::SignedDuration::from_secs(300);
            row
        };
        for row in [&completed, &failed, &survivor] {
            repo.insert_mitigation(row).await.unwrap();
        }
        for row in [&completed, &failed] {
            speaker
                .inner
                .announce_blackhole(&frozen(row), crate::fence::fixture::auth())
                .await
                .unwrap();
        }
        speaker.inner.set_exports(
            frozen(&survivor).prefix(),
            Ok(vec![PeerExport {
                peer_address: "192.0.2.10".into(),
                disposition: ExportDisposition::Committed,
                reason: String::new(),
                explain_code: String::new(),
                detail: String::new(),
                advertised_path_id: 0,
            }]),
        );
        speaker.block_adds.store(true, SeqCst);
        let fence = Arc::new(crate::fence::ControllerFence::new(true));
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let state =
            blackhole_expiry_state(repo.clone(), speaker.clone(), clock.clone(), fence.clone());
        let epoch = state.fence.epoch().unwrap();
        let reconciler = ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fence)
            .with_app_state(state.clone());
        let task = tokio::spawn(async move { reconciler.reconcile().await });
        wait_for(
            || speaker.adds.load(SeqCst) == 1,
            "first slow blackhole add",
        )
        .await;
        clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        *repo.fail_mitigation_read.lock().unwrap() = Some(failed.mitigation_id);
        speaker.release_add.notify_one();
        task.await
            .unwrap()
            .expect("the later due-row read failure stays log-only");
        *repo.fail_mitigation_read.lock().unwrap() = None;
        assert_eq!(status(&repo, &completed).await, MitigationStatus::Expired);
        assert_eq!(status(&repo, &failed).await, MitigationStatus::Active);
        assert!(
            state
                .export_evidence
                .get(completed.mitigation_id, Some(epoch))
                .is_none(),
            "a completed blackhole is not observed as missing"
        );
        let observed = state
            .export_evidence
            .get(survivor.mitigation_id, Some(epoch))
            .expect("the surviving rule is still observed");
        assert_eq!(observed.status, ExportObservation::Observed);
        assert_eq!(observed.counts.committed, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_withdrawal_is_not_re_added_by_the_same_forced_readd_pass() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        let mut expiring = expiry_rule("192.0.2.1", start + jiff::SignedDuration::from_secs(5));
        expiring.action_params.injection_owner = LEASE_OWNER.into();
        let mut future = expiry_rule("192.0.2.2", start + jiff::SignedDuration::from_secs(300));
        future.action_params.injection_owner = LEASE_OWNER.into();
        repo.insert_mitigation(&expiring).await.unwrap();
        repo.insert_mitigation(&future).await.unwrap();
        speaker.block_flowspec_adds.store(true, SeqCst);
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_clock(clock.clone())
        .with_lease(lease);
        let task = tokio::spawn({
            async move {
                let turn = crate::fence::fixture::turn();
                let mut failed = HashSet::new();
                let mut pass = PassExpiry::new(turn, &mut failed);
                let mut readd_failed = false;
                let result = reconciler
                    .sync_announcements_with(
                        turn,
                        true,
                        &mut readd_failed,
                        &mut None,
                        Some(&mut pass),
                    )
                    .await;
                (result.is_ok(), pass.paused)
            }
        });
        wait_for(
            || speaker.leased_flowspec_adds.load(SeqCst) == 1,
            "first forced leased add",
        )
        .await;
        clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        settle_expiry_loop().await;
        speaker.release_flowspec_add.notify_one();
        let (ok, _) = task.await.unwrap();
        assert!(ok);
        assert_eq!(
            speaker.leased_flowspec_adds.load(SeqCst),
            1,
            "the forced re-add skips the row the check withdrew"
        );
        assert_eq!(speaker.all_deletes(), 1);
        assert_eq!(status(&repo, &expiring).await, MitigationStatus::Expired);
    }

    #[tokio::test(start_paused = true)]
    async fn thousand_fast_repairs_in_one_second_make_no_extra_due_reads() {
        let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = jiff::Timestamp::now();
        for index in 0..1000 {
            let ip = format!("10.0.{}.{}", index / 256, index % 256);
            let mitigation = expiry_rule(&ip, start + jiff::SignedDuration::from_secs(300));
            repo.insert_mitigation(&mitigation).await.unwrap();
        }
        let clock = Arc::new(crate::clock::ManualClock::new(start));
        let reconciler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_clock(clock.clone());
        let turn = crate::fence::fixture::turn();
        let mut failed = HashSet::new();
        let mut pass = PassExpiry::new(turn, &mut failed);
        let mut readd_failed = false;
        reconciler
            .sync_announcements_with(turn, false, &mut readd_failed, &mut None, Some(&mut pass))
            .await
            .unwrap();
        assert_eq!(speaker.flowspec_adds.load(SeqCst), 1000);
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "fast repairs inside one second do not probe due expiry"
        );
        let extra = expiry_rule("10.0.4.0", start + jiff::SignedDuration::from_secs(300));
        repo.insert_mitigation(&extra).await.unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        reconciler
            .sync_announcements_with(turn, false, &mut readd_failed, &mut None, Some(&mut pass))
            .await
            .unwrap();
        assert_eq!(
            repo.expiry_reads.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the due read counter is live once the gate elapses"
        );
    }

    #[cfg(feature = "test-utils")]
    mod candidate_budget_tests;
    #[cfg(feature = "test-utils")]
    mod pass_budget_tests;
    #[cfg(feature = "test-utils")]
    mod replay_budget_tests;

    mod export_batches;
    mod late_add;
    mod operations;
    mod turns;
}
