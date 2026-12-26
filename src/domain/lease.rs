//! Owner-scoped injection lease (ADR 027, rustbgpd ADR-0141): the live
//! generation, held in memory only, its renewal, the full leased re-add after
//! the owner's state is lost, and the TTL bound that keeps a database outage
//! from renewing leased routes past every TTL (ADR 003).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use jiff::Timestamp;
use tokio::time::Instant;

use crate::bgp::{AddAuth, FlowSpecAnnouncer, InjectionLeases, LeaseGeneration, RetryPolicy};
use crate::error::{PrefixdError, Result};

use super::{ActionType, Mitigation};

mod confirmation;
use confirmation::Confirmation;

const RESTART_PROBE_INTERVAL: Duration = Duration::from_secs(2);

/// `LeaseHealth::renewal_stopped` value when the TTL bound, not a failure,
/// stopped renewal.
const TTL_BOUND: &str = "ttl_bound";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    /// No generation held: nothing leased was added since startup.
    None,
    Live,
    /// The last renewal failed, but the lease may still be live.
    RenewalFailing,
    /// Local proof ran out or the writer lost the generation. Awaiting an owner read.
    EstimateLapsed,
    /// The last owner read cannot establish the state of this generation.
    Unknown,
    /// A complete owner read confirmed this generation is no longer live.
    Expired,
    /// Dry-run: renewal is a speaker mutation, so the lease is never renewed
    /// and leased routes lapse within one lease.
    NotRenewing,
    /// This controller is standby and stopped renewing at the TTL bound, so
    /// it cannot tell whether the active controller keeps the lease live.
    Standby,
}

impl LeaseState {
    pub const ALL: [Self; 8] = [
        Self::None,
        Self::Live,
        Self::RenewalFailing,
        Self::EstimateLapsed,
        Self::Unknown,
        Self::Expired,
        Self::NotRenewing,
        Self::Standby,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Live => "live",
            Self::RenewalFailing => "renewal_failing",
            Self::EstimateLapsed => "estimate_lapsed",
            Self::Unknown => "unknown",
            Self::Expired => "expired",
            Self::NotRenewing => "not_renewing",
            Self::Standby => "standby",
        }
    }
}

/// Authenticated operational health of the lease.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct LeaseHealth {
    pub owner: String,
    pub lease_seconds: u32,
    pub state: LeaseState,
    pub generation: Option<LeaseGeneration>,
    /// Positive seconds round up. Only confirmed expiry reports zero.
    pub remaining_seconds: Option<u64>,
    /// Doctor distinguishes an unsupported observation from a failed one.
    #[serde(skip)]
    pub(crate) confirmation_error: Option<&'static str>,
    /// Doctor still checks proof age while the public countdown is pending.
    #[serde(skip)]
    pub(crate) overdue_at_lapse: bool,
    /// A held live or failing lease has missed two renewal intervals, or
    /// renewal stopped at the TTL bound. This does not prove remote expiry.
    pub renewal_overdue: bool,
    /// Local desired leased intent, not the remote RIB. Unknown until a
    /// successful inventory or committed leased write; failed reads preserve it.
    pub has_leased_intent: Option<bool>,
    /// Controller time of the last renewal attempt.
    pub last_renewal_at: Option<Timestamp>,
    /// success, not_live or error.
    pub last_renewal_result: Option<&'static str>,
    /// Latest `expires_at` of the routes this owner holds, from the last
    /// successful leased-intent read and every leased admission or extension
    /// committed since; a runtime read stops renewal one margin after it, while
    /// the startup seed stops at once when its expiry is already past or the
    /// stored set is empty. An empty leased set reports the read, and `None`
    /// means no stored read or leased write has established a bound yet;
    /// renewal does not run without one.
    pub renew_until: Option<Timestamp>,
    /// `ttl_bound` once renewal of a held generation stopped at or after its
    /// lease TTL bound; `None` while renewal continues, with no generation held
    /// and in dry-run, which never renews at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renewal_stopped: Option<&'static str>,
}

/// One leased-intent deadline: the monotonic instant renewal checks, and the
/// wall clock it came from.
#[derive(Debug, Clone, Copy)]
struct RenewUntil {
    deadline: Instant,
    at: Timestamp,
    /// The startup seed found an already-past expiry or an empty leased set,
    /// so renewal stops at once until a read or a leased write confirms active
    /// intent and replaces this bound.
    stop_now: bool,
}

impl RenewUntil {
    /// `None` (an empty leased set) bounds renewal to now. A past expiry, such
    /// as a row awaiting withdrawal, keeps its past deadline, so rereading it
    /// never grants a fresh margin; one older than the monotonic clock can
    /// represent falls back to `floor`. Runtime reads keep the margin; only
    /// [`Self::startup_stop`] stops immediately.
    fn from_expiry(expires_at: Option<Timestamp>, floor: Instant) -> Self {
        let (now, instant) = (Timestamp::now(), Instant::now());
        let Some(expires_at) = expires_at else {
            return Self {
                deadline: instant,
                at: now,
                stop_now: false,
            };
        };
        let deadline = match Duration::try_from(expires_at - now) {
            Ok(remaining) => instant + remaining,
            Err(_) => Duration::try_from(now - expires_at)
                .ok()
                .and_then(|overdue| instant.checked_sub(overdue))
                .unwrap_or(floor)
                .min(instant),
        };
        Self {
            deadline,
            at: expires_at,
            stop_now: false,
        }
    }

    /// The startup seed stops renewal at once for an already-past expiry or an
    /// empty leased set, without granting the runtime margin.
    fn startup_stop(expires_at: Option<Timestamp>, floor: Instant) -> Self {
        let mut bound = Self::from_expiry(expires_at, floor);
        bound.stop_now = true;
        bound
    }

    fn later(self, other: Option<Self>) -> Self {
        match other {
            Some(other) if self.stop_now && !other.stop_now => other,
            Some(other) if !self.stop_now && other.stop_now => self,
            Some(other) if other.deadline > self.deadline => other,
            _ => self,
        }
    }
}

/// Renewal overdue uses the age of the proof, not the estimated deadline:
/// an adopted lease may have a different duration from this controller's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LiveSample {
    at: Instant,
    deadline: Instant,
}

impl LiveSample {
    fn new(at: Instant, remaining: Duration) -> Self {
        Self {
            at,
            deadline: at + remaining,
        }
    }
}

#[derive(Debug)]
struct Held {
    generation: Option<LeaseGeneration>,
    state: LeaseState,
    live: Option<LiveSample>,
    /// Until the first ready record, protect the adopted end (ADR 051).
    /// Unlike the health estimate, charge transit from receipt, not dispatch:
    /// remaining_ms rounds up, so this is the later edge of the observation.
    adopted_until: Option<Instant>,
    /// Restart/refusal drops write authority immediately, not the identity to verify.
    lost: Option<LeaseGeneration>,
    revision: u64,
    confirmation: Option<Confirmation>,
    /// Earliest unresolved renewal. A lost reply does not cancel the RPC:
    /// it can still shorten a deadline sampled by a later owner read.
    renewal_cap: Option<Instant>,
    last_renewal: Option<(Timestamp, &'static str)>,
    /// Latest leased-intent expiry a successful read saw, raised by every
    /// leased write since. Renewal stops one margin after it. `None` means no
    /// stored read or write has established a bound, so renewal must not run.
    renew_until: Option<RenewUntil>,
    /// Leased writes since the last read was observed, so a read whose
    /// snapshot predates a write cannot lower the bound below it.
    written_since_read: Option<RenewUntil>,
    has_leased_intent: Option<bool>,
    /// Renewal stopped at the TTL bound and logged its one warning.
    ttl_bound: bool,
    /// Bumped by a committed deferral. A leased-intent read samples this
    /// before its inventory query and publishes only if it is still current,
    /// so a snapshot taken before the deferral cannot restore the old bound.
    intent_generation: u64,
}

/// One per controller. Every leased add and renewal uses its owner and
/// `lease_seconds`, because any leased add moves the owner's whole deadline.
#[derive(Debug)]
pub struct LeaseKeeper {
    owner: String,
    lease_seconds: u32,
    /// How long a runtime read or leased write continues renewal after its
    /// expiry: `max(lease, reconciliation interval + lease / 3)`, so a healthy
    /// reconciler always reads, and withdraws an expired row, before it stops.
    /// The startup seed grants no margin for an already-past expiry or an empty
    /// stored leased set.
    margin: Duration,
    /// Monotonic floor for a persisted expiry older than the clock can
    /// represent; never a renewal bound.
    floor: Instant,
    held: Mutex<Held>,
    readd: AtomicBool,
    readd_requested: tokio::sync::Notify,
    /// Wakes renewal at once when the bound is refreshed after a stop.
    renew_requested: tokio::sync::Notify,
    /// The renewal loop finished an attempt, whatever its result.
    renewal_tried: tokio::sync::Notify,
    fence: Option<std::sync::Arc<crate::fence::ControllerFence>>,
    /// False in dry-run, which sends no speaker mutation.
    renewing: bool,
    confirmation_changed: tokio::sync::Notify,
    confirming: tokio::sync::Mutex<()>,
}

impl LeaseKeeper {
    /// Starts with a full re-add pending: after a restart every active leased
    /// route is re-added under its recorded owner and joins the live lease.
    pub fn new(owner: String, lease_seconds: u32) -> Self {
        Self {
            owner,
            lease_seconds,
            margin: Duration::from_secs(u64::from(lease_seconds)),
            floor: Instant::now(),
            held: Mutex::new(Held {
                generation: None,
                state: LeaseState::None,
                live: None,
                adopted_until: None,
                lost: None,
                revision: 0,
                confirmation: None,
                renewal_cap: None,
                last_renewal: None,
                renew_until: None,
                written_since_read: None,
                has_leased_intent: None,
                ttl_bound: false,
                intent_generation: 0,
            }),
            readd: AtomicBool::new(true),
            readd_requested: tokio::sync::Notify::new(),
            renew_requested: tokio::sync::Notify::new(),
            renewal_tried: tokio::sync::Notify::new(),
            fence: None,
            renewing: true,
            confirmation_changed: tokio::sync::Notify::new(),
            confirming: tokio::sync::Mutex::new(()),
        }
    }

    /// Renewal continues `max(lease, interval + lease / 3)` past `renew_until`,
    /// so with `lease_seconds` shorter than the reconciliation interval a
    /// healthy controller still reads before renewal would stop.
    pub fn with_reconcile_interval(mut self, interval_seconds: u32) -> Self {
        let lease = Duration::from_secs(u64::from(self.lease_seconds));
        self.margin = lease.max(Duration::from_secs(u64::from(interval_seconds)) + lease / 3);
        self
    }

    /// Dry-run: the keeper reports, but never renews.
    pub fn without_renewal(mut self) -> Self {
        self.renewing = false;
        self
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn lease_seconds(&self) -> u32 {
        self.lease_seconds
    }

    pub fn generation(&self) -> Option<LeaseGeneration> {
        self.held.lock().unwrap().generation
    }

    /// `lease_seconds / 3`: one lost renewal still leaves a third of the lease.
    pub fn renew_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.lease_seconds)) / 3
    }

    /// Scrape-time warning even if the renewal task stopped running. Two
    /// intervals leave one interval before a full lease since the last proof.
    pub fn renewal_overdue(&self) -> bool {
        let held = self.held.lock().unwrap();
        self.renewal_overdue_with_held(&held)
    }

    fn renewal_overdue_with_held(&self, held: &Held) -> bool {
        !self.renewing
            || held.generation.is_none()
            || self.stopped_at_bound(held)
            || held
                .live
                .is_none_or(|sample| sample.at.elapsed() >= self.renew_interval() * 2)
    }

    fn lease_duration(&self) -> Duration {
        Duration::from_secs(u64::from(self.lease_seconds))
    }

    /// One successful read of leased intent, from the database, refreshes the
    /// TTL bound to `latest_expiry`, the latest `expires_at` among the routes
    /// this owner holds, or to the read itself for an empty leased set.
    /// Leased writes since the previous observation still count, because the
    /// read's snapshot may predate them.
    ///
    /// Renewal is deliberately independent of the database and the fence, so
    /// this bound is what keeps a database outage from extending the lease
    /// past every TTL: renewal stops one margin after it and the speaker
    /// removes the routes within one more lease. A read that may overlap a
    /// committed deferral samples [`Self::intent_generation`] first and
    /// publishes through [`Self::observe_intent_expiry_if`].
    // ponytail: one reader (the reconciliation task) observes at a time; a
    // second concurrent reader would need per-read write tokens.
    pub fn observe_intent_expiry(&self, latest_expiry: Option<Timestamp>) {
        let read = RenewUntil::from_expiry(latest_expiry, self.floor);
        let mut held = self.held.lock().unwrap();
        self.publish_read(&mut held, read, latest_expiry);
        self.resume(held);
    }

    /// Sample the intent generation before a leased-intent inventory read.
    /// [`Self::observe_intent_expiry_if`] publishes the read only when no
    /// committed deferral lowered the bound while that read was in flight.
    pub fn intent_generation(&self) -> u64 {
        self.held.lock().unwrap().intent_generation
    }

    /// [`Self::observe_intent_expiry`] for an inventory read that may predate a
    /// committed deferral. Returns `false` without touching the bound when the
    /// generation moved after it was sampled, so a stale snapshot cannot
    /// restore the pre-deferral deadline during a database outage.
    pub fn observe_intent_expiry_if(
        &self,
        generation: u64,
        latest_expiry: Option<Timestamp>,
    ) -> bool {
        let read = RenewUntil::from_expiry(latest_expiry, self.floor);
        let mut held = self.held.lock().unwrap();
        if held.intent_generation != generation {
            return false;
        }
        self.publish_read(&mut held, read, latest_expiry);
        self.resume(held);
        true
    }

    /// Apply one successful read under an already held lock.
    fn publish_read(&self, held: &mut Held, read: RenewUntil, latest_expiry: Option<Timestamp>) {
        let written = held.written_since_read.take();
        held.has_leased_intent = Some(latest_expiry.is_some() || written.is_some());
        let mut bound = read.later(written);
        if latest_expiry.is_none()
            && written.is_none()
            && held.renew_until.is_some_and(|bound| bound.stop_now)
        {
            // An empty runtime read does not confirm active intent; keep the
            // startup stop until a read or a leased write sees active intent.
            bound.stop_now = true;
        }
        held.renew_until = Some(bound);
    }

    /// A committed leased admission or TTL extension raises the bound to its
    /// `expires_at` at once, so a row written after the last read cannot lapse
    /// inside its TTL while the next read is late.
    pub fn observe_leased_write(&self, mitigation: &Mitigation) {
        if !leased_by(mitigation, &self.owner) {
            return;
        }
        let written = RenewUntil::from_expiry(Some(mitigation.expires_at), self.floor);
        let mut held = self.held.lock().unwrap();
        held.has_leased_intent = Some(true);
        held.written_since_read = Some(written.later(held.written_since_read));
        held.renew_until = Some(written.later(held.renew_until));
        self.resume(held);
    }

    /// A committed detector deferral lowered one or more of this owner's rows
    /// inside the hold (ADR 036 §5). `latest_expiry` is the owner-wide latest
    /// `expires_at` after that commit, over the same active leased rows
    /// [`Self::observe_intent_expiry`] bounds on, so a lowered row never
    /// shortens another leased rule. Unlike a leased write, this observation
    /// may lower the bound: it replaces the pre-deferral write's watermarks,
    /// so a database outage that blocks the next read cannot renew the
    /// deferred route against its old deadline. `None`, as for an empty read,
    /// stops renewal one margin after the commit.
    pub fn observe_deferred_expiry(&self, latest_expiry: Option<Timestamp>) {
        let observed = RenewUntil::from_expiry(latest_expiry, self.floor);
        let mut held = self.held.lock().unwrap();
        // Invalidate every inventory read that sampled the pre-deferral bound.
        held.intent_generation = held.intent_generation.wrapping_add(1);
        held.has_leased_intent = Some(latest_expiry.is_some());
        held.written_since_read = None;
        held.renew_until = Some(observed);
        self.resume(held);
    }

    /// After a stop at the bound, a refreshed bound renews at once rather than
    /// on the next tick.
    fn resume(&self, mut held: std::sync::MutexGuard<'_, Held>) {
        self.confirmation_changed.notify_one();
        if !self.renewing || self.stopped_at_bound(&held) || !std::mem::take(&mut held.ttl_bound) {
            return;
        }
        let renew_until = held.renew_until.map(|bound| bound.at);
        drop(held);
        tracing::info!(owner = %self.owner, ?renew_until,
            "injection lease renewal resumed after leased intent refreshed the TTL bound");
        self.renew_requested.notify_one();
    }

    /// The controller fence, read directly so a fence loss is reported even
    /// while reconciliation is blocked: a standby that stopped at the bound
    /// reports `standby`, not `expired`.
    pub fn with_fence(mut self, fence: std::sync::Arc<crate::fence::ControllerFence>) -> Self {
        self.fence = Some(fence);
        self
    }

    fn standby(&self) -> bool {
        self.fence.as_ref().is_some_and(|fence| !fence.is_active())
    }

    /// The outage has outlasted every leased route's TTL, so renewal stops
    /// rather than propping the routes up. A renewal is sent only if its own
    /// deadline ends by `renew_until + margin`, so no renewal the speaker
    /// accepts lands after that cutoff. Without a stored read or write there is
    /// no bound, so renewal stops immediately.
    fn stopped_at_bound(&self, held: &Held) -> bool {
        if held.renew_until.is_some_and(|bound| bound.stop_now) {
            return true;
        }
        self.cutoff(held)
            .is_none_or(|cutoff| Instant::now() + self.renew_interval() > cutoff)
    }

    fn cutoff(&self, held: &Held) -> Option<Instant> {
        held.renew_until.map(|bound| bound.deadline + self.margin)
    }

    /// One warning per outage, naming the bound rather than a renewal failure.
    fn report_ttl_bound(&self) {
        let (renew_until, startup) = {
            let mut held = self.held.lock().unwrap();
            // A read or leased write may have refreshed the bound after the
            // caller's stop check; its resume saw no recorded stop to wake, so
            // wake renewal here instead of recording a stale stop.
            if !self.stopped_at_bound(&held) {
                drop(held);
                self.renew_requested.notify_one();
                return;
            }
            if std::mem::replace(&mut held.ttl_bound, true) {
                return;
            }
            (
                held.renew_until.map(|bound| bound.at),
                held.renew_until.is_some_and(|bound| bound.stop_now),
            )
        };
        if startup {
            tracing::warn!(owner = %self.owner, renew_until = ?renew_until,
                "injection lease renewal stopped at startup: the stored active leased rows have \
                 no future expiry, so this controller stopped renewing; leased routes lapse \
                 within one lease unless another controller renews them");
        } else {
            tracing::warn!(owner = %self.owner, renew_until = ?renew_until,
                "injection lease renewal stopped at the TTL bound: no successful database read \
                 refreshed leased intent, so this controller stopped renewing; leased routes \
                 lapse within one lease unless another controller renews them");
        }
    }

    /// Seed the startup renewal bound from the POP's active leased rows read
    /// once by startup validation. A future latest expiry uses the normal
    /// margin; an already-past latest expiry, and an empty leased set, stop
    /// renewal at once until a later read or leased write confirms active
    /// intent.
    pub fn seed_from_active_rows(&self, rows: &[Mitigation]) {
        let latest_expiry = leased_expiry(rows, &self.owner);
        let read = match latest_expiry {
            Some(expiry) if expiry > Timestamp::now() => {
                RenewUntil::from_expiry(Some(expiry), self.floor)
            }
            Some(expiry) => RenewUntil::startup_stop(Some(expiry), self.floor),
            None => RenewUntil::startup_stop(None, self.floor),
        };
        let mut held = self.held.lock().unwrap();
        let written = held.written_since_read.take();
        held.has_leased_intent = Some(latest_expiry.is_some() || written.is_some());
        held.renew_until = Some(if read.stop_now {
            written.unwrap_or(read)
        } else {
            read.later(written)
        });
    }

    /// `ListInjectionLeases(owner)`: recovers the live generation after a
    /// prefixd restart. A failed read is an error, so configured leases refuse
    /// startup rather than starting without recovery.
    pub async fn recover(&self, leases: &dyn InjectionLeases) -> Result<()> {
        let started = Instant::now();
        if let Some(sample) = leases.observe_lease(&self.owner).await?
            && sample.remaining_ms > 0
        {
            let generation = sample.generation;
            let mut held = self.held.lock().unwrap();
            if held.generation.is_none() {
                held.generation = Some(generation);
                held.state = LeaseState::Live;
                let remaining = Duration::from_millis(u64::from(sample.remaining_ms));
                held.live = Some(LiveSample::new(started, remaining));
                held.adopted_until = self.fence.as_ref().map(|_| Instant::now() + remaining);
                held.reset_confirmation();
                drop(held);
                self.confirmation_changed.notify_one();
                tracing::info!(owner = %self.owner, ?generation, "adopted the live injection lease");
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn observe_add(&self, generation: LeaseGeneration) {
        self.observe_add_at(generation, Instant::now());
    }

    /// Every leased add returns the owner's live generation. A different one
    /// than held means the owner's earlier state may be gone: re-add it all.
    pub fn observe_add_at(&self, generation: LeaseGeneration, started: Instant) {
        let previous = {
            let mut held = self.held.lock().unwrap();
            // Joining extends an existing deadline but never shortens it.
            let mut sample = LiveSample::new(started, self.lease_duration());
            if held.generation == Some(generation)
                && let Some(previous) = held.live
            {
                sample.at = sample.at.max(previous.at);
                if held.can_join_deadline() {
                    sample.deadline = sample.deadline.max(previous.deadline);
                }
            } else {
                held.renewal_cap = None;
            }
            held.reset_confirmation();
            held.state = LeaseState::Live;
            held.live = Some(sample);
            held.generation.replace(generation)
        };
        self.confirmation_changed.notify_one();
        if previous.is_some_and(|previous| previous != generation) {
            tracing::warn!(owner = %self.owner, ?previous, ?generation,
                "injection lease generation changed; re-adding all active leased intent");
            self.request_readd();
        }
    }

    /// Wake the reconciler for a full leased re-add now, not on its next poll.
    pub fn request_readd(&self) {
        self.readd.store(true, Ordering::SeqCst);
        self.readd_requested.notify_one();
    }

    /// Keep a full re-add pending for the next pass without waking it.
    pub fn retry_readd(&self) {
        self.readd.store(true, Ordering::SeqCst);
    }

    pub fn take_readd(&self) -> bool {
        self.readd.swap(false, Ordering::SeqCst)
    }

    pub async fn readd_requested(&self) {
        self.readd_requested.notified().await
    }

    /// Detect a daemon restart without waiting for renewal. Only the held
    /// generation captured before the read can be invalidated by its reply.
    pub async fn probe_restart(&self, leases: &dyn InjectionLeases) {
        let Some(generation) = self.generation() else {
            return;
        };
        let Ok(Ok(incarnation)) =
            tokio::time::timeout(RESTART_PROBE_INTERVAL, leases.incarnation()).await
        else {
            return;
        };
        if incarnation == 0 || incarnation == generation.incarnation {
            return;
        }
        {
            let mut held = self.held.lock().unwrap();
            if held.generation != Some(generation) {
                return;
            }
            held.invalidate();
        }
        self.confirmation_changed.notify_one();
        tracing::warn!(owner = %self.owner, ?generation, incarnation,
            "speaker incarnation changed; re-adding all active leased intent");
        self.request_readd();
    }

    /// One `RenewLease` with its own deadline. It takes no lifecycle mutex and
    /// touches no database, and it never resurrects: a refused generation is
    /// dropped and a full re-add requested. Replies past the deadline fail;
    /// replies for superseded generations cannot restore the held lease.
    /// Renewal also stops at the TTL bound when no read refreshed it for a
    /// lease, so a database outage cannot outlive every TTL.
    pub async fn renew_once(&self, leases: &dyn InjectionLeases) {
        if !self.renewing {
            return;
        }
        let (generation, started) = {
            let mut held = self.held.lock().unwrap();
            let Some(generation) = held.generation else {
                return;
            };
            if self.stopped_at_bound(&held) {
                drop(held);
                self.report_ttl_bound();
                return;
            }
            if held
                .adopted_until
                .is_some_and(|end| end >= Instant::now() + self.lease_duration())
            {
                return;
            }
            // RenewLease can shorten an adopted lease even if its reply is
            // lost. Cap before sending so a concurrent add cannot join against
            // the old deadline. An attempt is not fresh proof of life.
            let started = Instant::now();
            let cap = started + self.lease_duration();
            held.revision = held.revision.wrapping_add(1);
            held.renewal_cap = Some(held.renewal_cap.map_or(cap, |old| old.min(cap)));
            if let Some(sample) = &mut held.live {
                sample.deadline = sample.deadline.min(cap);
            }
            (generation, started)
        };
        self.confirmation_changed.notify_one();
        let result = tokio::time::timeout(
            self.renew_interval(),
            leases.renew_lease(&self.owner, generation, self.lease_seconds),
        )
        .await;
        let outcome = match result {
            Ok(Ok(true)) => "success",
            Ok(Ok(false)) => "not_live",
            // Not reached through the fenced speaker, which does not gate renewal.
            Ok(Err(PrefixdError::Standby | PrefixdError::FenceLost)) => return,
            Ok(Err(error)) => {
                tracing::warn!(owner = %self.owner, error = %error, "injection lease renewal failed");
                "error"
            }
            Err(_) => {
                tracing::warn!(owner = %self.owner, "injection lease renewal missed its deadline");
                "error"
            }
        };
        crate::observability::metrics::INJECTION_LEASE_RENEWALS
            .with_label_values(&[outcome])
            .inc();
        let readd = {
            let mut held = self.held.lock().unwrap();
            held.last_renewal = Some((Timestamp::now(), outcome));
            // A newer generation from a concurrent add supersedes this result.
            if held.generation != Some(generation) {
                return;
            }
            held.revision = held.revision.wrapping_add(1);
            match outcome {
                "success" => {
                    held.renewal_cap = None;
                    held.confirmation = None;
                    held.state = LeaseState::Live;
                    // An add dispatched later may already have joined this pair.
                    let proof = held.live.map_or(started, |sample| sample.at.max(started));
                    held.live = Some(LiveSample::new(proof, self.lease_duration()));
                    false
                }
                "not_live" => {
                    held.invalidate();
                    true
                }
                _ => {
                    held.state = LeaseState::RenewalFailing;
                    false
                }
            }
        };
        self.confirmation_changed.notify_one();
        if readd {
            tracing::warn!(owner = %self.owner, ?generation,
                "injection lease is not live; re-adding all active leased intent");
            self.request_readd();
        }
    }

    /// Wait for the first decision, including a skipped renewal, at most `limit`.
    pub async fn first_renewal(&self, limit: Duration) {
        let _ = tokio::time::timeout(limit, self.renewal_tried.notified()).await;
    }

    pub(crate) fn metric_state(&self, epoch: Option<u64>) -> LeaseState {
        let held = self.held.lock().unwrap();
        self.project(&held, epoch.is_some(), Instant::now()).0
    }

    pub fn health(&self) -> LeaseHealth {
        let active = !self.standby();
        let held = self.held.lock().unwrap();
        let (state, remaining_seconds, confirmation_error) =
            self.project(&held, active, Instant::now());
        // Only a held generation has a renewal to stop, as in `renew_once`.
        let stopped = self.renewing && held.generation.is_some() && self.stopped_at_bound(&held);
        LeaseHealth {
            owner: self.owner.clone(),
            lease_seconds: self.lease_seconds,
            state,
            generation: held.generation,
            remaining_seconds,
            confirmation_error,
            overdue_at_lapse: state == LeaseState::EstimateLapsed
                && held.generation.is_some()
                && self.renewal_overdue_with_held(&held),
            renewal_overdue: matches!(state, LeaseState::Live | LeaseState::RenewalFailing)
                && self.renewal_overdue_with_held(&held),
            has_leased_intent: held.has_leased_intent,
            last_renewal_at: held.last_renewal.map(|(at, _)| at),
            last_renewal_result: held.last_renewal.map(|(_, result)| result),
            renew_until: held.renew_until.map(|bound| bound.at),
            renewal_stopped: stopped.then_some(TTL_BOUND),
        }
    }
}

/// The latest `expires_at` among the rows `owner` added under its injection
/// lease: FlowSpec rules by their recorded `injection_owner`, leased blackholes
/// by their frozen route's owner. Dry-run and pending rows are never speaker
/// state, so they cannot extend another route's TTL bound.
pub fn leased_expiry(mitigations: &[Mitigation], owner: &str) -> Option<Timestamp> {
    mitigations
        .iter()
        .filter(|mitigation| leased_by(mitigation, owner))
        .map(|mitigation| mitigation.expires_at)
        .max()
}

pub(crate) fn leased_by(mitigation: &Mitigation, owner: &str) -> bool {
    mitigation.is_active()
        && !mitigation.is_dry_run_origin()
        && recorded_owner(mitigation) == Some(owner)
}

/// The injection owner a row's route was added under; `None` when unleased.
fn recorded_owner(mitigation: &Mitigation) -> Option<&str> {
    let owner = match mitigation.action_type {
        ActionType::Blackhole => mitigation
            .action_params
            .blackhole
            .as_ref()
            .map(|rule| rule.owner.as_str())?,
        _ => mitigation.action_params.injection_owner.as_str(),
    };
    (!owner.is_empty()).then_some(owner)
}

/// Sends one FlowSpec rule by its recorded owner: `AddLeasedFlowSpec` under
/// the controller's lease for an owned rule, `AddFlowSpec` for an unleased one.
/// A failure never switches between them.
///
/// The caller states who is waiting. `RetryPolicy::Bounded` is for a caller
/// holding the lifecycle mutex: one attempt inside the interactive deadline,
/// with reconciliation repairing the durable intent from there.
pub async fn announce_flowspec(
    announcer: &dyn FlowSpecAnnouncer,
    rule: &crate::domain::FlowSpecRule,
    lease: Option<&LeaseKeeper>,
    policy: RetryPolicy,
    auth: AddAuth<'_>,
) -> Result<()> {
    if rule.owner.is_empty() {
        let result = match policy {
            RetryPolicy::Bounded => announcer.announce_bounded(rule, auth).await,
            RetryPolicy::Durable => announcer.announce(rule, auth).await,
        };
        auth.turn().ensure()?;
        return result;
    }
    let lease = lease
        .filter(|lease| lease.owner() == rule.owner)
        .ok_or_else(|| {
            PrefixdError::Config(format!(
                "FlowSpec rule {} was added under injection owner {}, which this controller does not renew; \
                 it needs bgp.rustbgpd.leased_flowspec and the same POP and speaker target",
                rule.nlri.dst_prefix, rule.owner
            ))
        })?;
    let started = Instant::now();
    let added = match policy {
        RetryPolicy::Bounded => {
            announcer
                .announce_leased_bounded(rule, lease.lease_seconds(), auth)
                .await
        }
        RetryPolicy::Durable => {
            announcer
                .announce_leased(rule, lease.lease_seconds(), auth)
                .await
        }
    };
    auth.turn().ensure()?;
    lease.observe_add_at(added?, started);
    Ok(())
}

/// Seed the renewal bound from the stored active leased rows already read by
/// startup validation, then start the renewal loop when the keeper renews and
/// the speaker provides injection leases. A dry-run keeper neither seeds nor
/// renews.
pub fn start_lease_renewals_from_rows(
    keeper: std::sync::Arc<LeaseKeeper>,
    announcer: std::sync::Arc<dyn FlowSpecAnnouncer>,
    active_rows: &[Mitigation],
) -> Option<tokio::task::JoinHandle<()>> {
    if !keeper.renewing || announcer.injection_leases().is_none() {
        return None;
    }
    keeper.seed_from_active_rows(active_rows);
    Some(tokio::spawn(run_lease_renewals(keeper, announcer)))
}

/// Independent renewal, confirmation and restart-probe loops.
/// None waits for reconciliation, the lifecycle mutex or the database;
/// a stalled renewal cannot delay restart detection.
pub async fn run_lease_renewals(
    keeper: std::sync::Arc<LeaseKeeper>,
    announcer: std::sync::Arc<dyn FlowSpecAnnouncer>,
) {
    let Some(leases) = announcer.injection_leases() else {
        return;
    };
    let renewals = async {
        let mut interval = tokio::time::interval(keeper.renew_interval());
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = keeper.renew_requested.notified() => {}
                _ = async {
                    if let Some(fence) = &keeper.fence {
                        fence.ready_recorded.notified().await;
                    }
                }, if keeper.fence.is_some() => {
                    // A later fence loss does not undo readiness. Resume normal
                    // renewal immediately, still subject to the stored TTL bound.
                    if keeper.held.lock().unwrap().adopted_until.take().is_none() {
                        continue;
                    }
                }
            }
            keeper.renew_once(leases).await;
            keeper.renewal_tried.notify_one();
        }
    };
    let probes = async {
        let mut interval = tokio::time::interval(RESTART_PROBE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            keeper.probe_restart(leases).await;
        }
    };
    tokio::join!(renewals, probes, keeper.confirmations(leases));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::{BlackholeRoute, BlackholeSpeaker, FaultyBlackholes, LeaseObservation};
    use crate::db::RepositoryTrait as _;
    use std::sync::atomic::Ordering::SeqCst;

    mod confirmation;

    const OWNER: &str = "prefixd.pop-a.0123456789abcdef";

    fn route() -> BlackholeRoute {
        BlackholeRoute::new(
            "192.0.2.1/32".parse().unwrap(),
            "192.0.2.66".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap()
        .with_owner(OWNER)
    }

    #[tokio::test(start_paused = true)]
    async fn leased_alert_overdue_advances_without_a_renewal_tick_and_recovers() {
        use crate::observability::metrics::{
            INJECTION_LEASE_RENEWAL_OVERDUE, METRICS_TEST_LOCK, update_lease_metrics,
        };
        let _metrics = METRICS_TEST_LOCK.lock().await;
        for seconds in [5, 60, 3600] {
            let keeper = LeaseKeeper::new(OWNER.into(), seconds);
            assert!(keeper.renewal_overdue(), "no generation is not live proof");
            let speaker = FaultyBlackholes::default();
            let generation = speaker
                .announce_leased_blackhole(&route(), seconds, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0;
            keeper.observe_add(generation);
            keeper.observe_intent_expiry(Some(
                Timestamp::now() + jiff::SignedDuration::from_hours(3),
            ));
            update_lease_metrics(Some(&keeper));
            assert_eq!(INJECTION_LEASE_RENEWAL_OVERDUE.get(), 0.0);
            tokio::time::advance(keeper.renew_interval() * 2).await;
            assert_eq!(keeper.health().state, LeaseState::Live);
            update_lease_metrics(Some(&keeper));
            assert_eq!(INJECTION_LEASE_RENEWAL_OVERDUE.get(), 1.0);
            keeper.renew_once(&speaker).await;
            update_lease_metrics(Some(&keeper));
            assert_eq!(INJECTION_LEASE_RENEWAL_OVERDUE.get(), 0.0);
            speaker.inner.expire_lease(OWNER).await;
            keeper.renew_once(&speaker).await;
            assert!(keeper.renewal_overdue());
        }
        assert!(
            LeaseKeeper::new(OWNER.into(), 60)
                .without_renewal()
                .renewal_overdue()
        );
        // A recent successful add cannot hide a TTL-bound renewal stop.
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        tokio::time::advance(Duration::from_secs(20)).await;
        keeper.observe_add(LeaseGeneration {
            incarnation: 1,
            sequence: 1,
        });
        tokio::time::advance(Duration::from_secs(21)).await;
        assert!(keeper.renewal_overdue());
        update_lease_metrics(None);
        assert_eq!(INJECTION_LEASE_RENEWAL_OVERDUE.get(), 0.0);
    }

    #[derive(Default)]
    struct Probe {
        incarnation: u64,
        fail: bool,
        block: bool,
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl InjectionLeases for Probe {
        async fn incarnation(&self) -> Result<u64> {
            self.entered.notify_one();
            if self.block {
                self.release.notified().await;
            }
            if self.fail {
                Err(PrefixdError::Internal("probe failed".into()))
            } else {
                Ok(self.incarnation)
            }
        }
        async fn observe_lease(&self, _: &str) -> Result<Option<LeaseObservation>> {
            unreachable!()
        }
        async fn renew_lease(&self, _: &str, _: LeaseGeneration, _: u32) -> Result<bool> {
            unreachable!()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn health_intent_observation_preserves_unknown_and_failed_reads() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = std::sync::Arc::new(crate::db::MockRepository::new());
        let keeper = std::sync::Arc::new(LeaseKeeper::new(OWNER.into(), 60));
        let reconciler = crate::scheduler::ReconciliationLoop::new(
            repo.clone(),
            std::sync::Arc::new(crate::bgp::MockAnnouncer::new()),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_lease(keeper.clone());
        assert_eq!(keeper.health().has_leased_intent, None);
        repo.fail_active_reads.store(true, SeqCst);
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(keeper.health().has_leased_intent, None);
        repo.fail_active_reads.store(false, SeqCst);
        reconciler.reconcile().await.unwrap();
        assert_eq!(keeper.health().has_leased_intent, Some(false));
        repo.fail_active_reads.store(true, SeqCst);
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(keeper.health().has_leased_intent, Some(false));
        keeper.observe_leased_write(&leased_rule(300));
        assert_eq!(keeper.health().has_leased_intent, Some(true));
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(keeper.health().has_leased_intent, Some(true));
    }

    #[tokio::test(start_paused = true)]
    async fn health_countdown_uses_last_live_observation_and_recovers() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(10)));
        assert_eq!(keeper.health().remaining_seconds, None);
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        assert_eq!(keeper.health().remaining_seconds, Some(60));
        tokio::time::advance(Duration::from_secs(20)).await;
        speaker.fail_renewals.store(true, SeqCst);
        keeper.renew_once(&speaker).await;
        assert_eq!(keeper.health().state, LeaseState::RenewalFailing);
        assert_eq!(keeper.health().remaining_seconds, Some(40));
        assert!(!keeper.health().renewal_overdue);
        tokio::time::advance(Duration::from_secs(20)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(keeper.health().last_renewal_result, Some("error"));
        assert_eq!(keeper.health().remaining_seconds, Some(20));
        assert!(keeper.health().renewal_overdue);
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
        assert_eq!(keeper.health().remaining_seconds, None);
        speaker.fail_renewals.store(false, SeqCst);
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        assert_eq!(keeper.health().state, LeaseState::Live);
        assert_eq!(keeper.health().remaining_seconds, Some(60));
        tokio::time::advance(Duration::from_secs(20)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(keeper.health().last_renewal_result, Some("success"));
        assert_eq!(keeper.health().remaining_seconds, Some(60));
    }

    #[tokio::test(start_paused = true)]
    async fn restart_probe_only_invalidates_a_known_changed_incarnation() {
        let generation = LeaseGeneration {
            incarnation: 42,
            sequence: 1,
        };
        for (incarnation, fail, block) in [
            (42, false, false),
            (0, false, false),
            (43, true, false),
            (43, false, true),
            (43, false, false),
        ] {
            let keeper = LeaseKeeper::new(OWNER.into(), 60);
            keeper.take_readd();
            keeper.observe_add(generation);
            let live = keeper.held.lock().unwrap().live;
            let probe = Probe {
                incarnation,
                fail,
                block,
                ..Default::default()
            };
            let changed = incarnation == 43 && !fail && !block;
            keeper.probe_restart(&probe).await;
            assert_eq!(
                keeper.generation(),
                if changed { None } else { Some(generation) }
            );
            assert_eq!(
                keeper.health().state,
                if changed {
                    LeaseState::EstimateLapsed
                } else {
                    LeaseState::Live
                }
            );
            assert_eq!(keeper.take_readd(), changed);
            assert_eq!(keeper.held.lock().unwrap().live, live);
            assert!(keeper.health().last_renewal_at.is_none());
            assert!(keeper.health().last_renewal_result.is_none());
            if changed {
                keeper.readd_requested().await;
                keeper.probe_restart(&probe).await;
                assert!(
                    !keeper.take_readd(),
                    "no generation means no repeated recovery"
                );
            }
        }
    }

    #[tokio::test]
    async fn late_restart_probe_cannot_invalidate_a_concurrent_add_generation() {
        for next in [
            LeaseGeneration {
                incarnation: 42,
                sequence: 2,
            },
            LeaseGeneration {
                incarnation: 43,
                sequence: 1,
            },
        ] {
            let keeper = LeaseKeeper::new(OWNER.into(), 60);
            keeper.take_readd();
            keeper.observe_add(LeaseGeneration {
                incarnation: 42,
                sequence: 1,
            });
            let probe = Probe {
                incarnation: 43,
                block: true,
                ..Default::default()
            };
            let add = async {
                probe.entered.notified().await;
                keeper.observe_add(next);
                assert!(keeper.take_readd());
                probe.release.notify_one();
            };
            tokio::join!(keeper.probe_restart(&probe), add);
            assert_eq!(keeper.generation(), Some(next));
            assert_eq!(keeper.health().state, LeaseState::Live);
            assert!(!keeper.take_readd());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restart_probe_does_not_restore_failed_renewal_health() {
        let speaker = FaultyBlackholes::default();
        speaker.inner.restart().await;
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(10)));
        speaker.fail_renewals.store(true, SeqCst);
        keeper.renew_once(&speaker).await;
        let before = keeper.health();
        let live = keeper.held.lock().unwrap().live;
        tokio::time::advance(Duration::from_secs(60)).await;
        keeper.probe_restart(&speaker).await;
        assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
        assert_eq!(keeper.health().last_renewal_at, before.last_renewal_at);
        assert_eq!(keeper.health().last_renewal_result, Some("error"));
        assert_eq!(keeper.held.lock().unwrap().live, live);
        assert!(!keeper.take_readd());
    }

    #[derive(Debug)]
    struct RestartLoopSpeaker {
        owner: String,
        generation: LeaseGeneration,
        deadline: std::sync::Mutex<Option<Instant>>,
        renewals: std::sync::atomic::AtomicUsize,
        renewed: tokio::sync::Notify,
    }

    impl RestartLoopSpeaker {
        fn live(&self) -> bool {
            self.deadline
                .lock()
                .unwrap()
                .is_some_and(|deadline| Instant::now() < deadline)
        }
    }

    #[async_trait::async_trait]
    impl crate::bgp::FlowSpecWriter for RestartLoopSpeaker {
        async fn announce(&self, _: &crate::domain::FlowSpecRule, _: AddAuth<'_>) -> Result<()> {
            unreachable!("this reproduction only renews an existing lease")
        }

        async fn withdraw(
            &self,
            _: &crate::domain::FlowSpecRule,
            _: &crate::fence::Turn,
        ) -> Result<()> {
            unreachable!("this reproduction only renews an existing lease")
        }
    }

    impl FlowSpecAnnouncer for RestartLoopSpeaker {
        fn backend(&self) -> &'static str {
            "restart-loop-reproduction"
        }

        fn injection_leases(&self) -> Option<&dyn InjectionLeases> {
            Some(self)
        }
    }

    #[async_trait::async_trait]
    impl InjectionLeases for RestartLoopSpeaker {
        async fn incarnation(&self) -> Result<u64> {
            Ok(self.generation.incarnation)
        }

        async fn observe_lease(&self, owner: &str) -> Result<Option<LeaseObservation>> {
            let deadline = *self.deadline.lock().unwrap();
            Ok(deadline
                .filter(|_| owner == self.owner)
                .map(|at| LeaseObservation {
                    generation: self.generation,
                    remaining_ms: at
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .try_into()
                        .unwrap(),
                }))
        }

        async fn renew_lease(
            &self,
            owner: &str,
            generation: LeaseGeneration,
            lease_seconds: u32,
        ) -> Result<bool> {
            let now = Instant::now();
            let mut deadline = self.deadline.lock().unwrap();
            if owner != self.owner
                || generation != self.generation
                || !deadline.is_some_and(|at| now < at)
            {
                *deadline = None;
                return Ok(false);
            }
            *deadline = Some(now + Duration::from_secs(u64::from(lease_seconds)));
            self.renewals
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.renewed.notify_one();
            Ok(true)
        }
    }

    /// Seed from the rows startup validation reads: the POP's active
    /// mitigations, as `check_lease_startup_snapshot` returns them.
    async fn seed(keeper: &LeaseKeeper, repo: &crate::db::MockRepository) {
        keeper.seed_from_active_rows(&repo.active_mitigations_for_pop("pop-a").await.unwrap());
    }

    /// Regression: a crash loop after startup checks must not keep renewing past
    /// the stored leased TTL. Every start seeds its bound from the database;
    /// once the bound is reached, renewal stops and the speaker lease laps
    /// within one more lease.
    #[tokio::test(start_paused = true)]
    async fn restart_loop_renews_adopted_lease_only_to_stored_ttl_bound() {
        const LEASE_SECONDS: u32 = 60;
        const RULE_TTL_SECONDS: i64 = 300;
        const RESTART_GAP: Duration = Duration::from_secs(5);
        const STARTS: usize = 90;
        let test_start = Instant::now();
        let max_ttl_deadline = test_start + Duration::from_secs(300);
        // Lease 60 with a 30 s reconcile interval gives a 60 s margin; the
        // speaker may hold the lease for at most one more lease past the bound.
        let max_speaker_deadline = test_start + Duration::from_secs(300 + 60 + 60);
        let expires_at = Timestamp::now() + jiff::SignedDuration::from_secs(RULE_TTL_SECONDS);
        let first = LeaseGeneration {
            incarnation: 7,
            sequence: 1,
        };
        let speaker = std::sync::Arc::new(RestartLoopSpeaker {
            owner: OWNER.into(),
            generation: first,
            deadline: std::sync::Mutex::new(Some(test_start + Duration::from_secs(30))),
            renewals: std::sync::atomic::AtomicUsize::new(0),
            renewed: tokio::sync::Notify::new(),
        });
        let mut previous_deadline = speaker.deadline.lock().unwrap().unwrap();

        for start in 0..STARTS {
            // Paused Tokio time advances `Instant` but not `Timestamp::now`; shift
            // the stored expiry by the same elapsed time so the seed sees the
            // remaining wall time a real restart would see.
            let elapsed = test_start.elapsed();
            let repo = crate::db::MockRepository::new();
            let mut row = leased_rule(300);
            row.expires_at = expires_at - elapsed;
            repo.insert_mitigation(&row).await.unwrap();
            let keeper = std::sync::Arc::new(
                LeaseKeeper::new(OWNER.into(), LEASE_SECONDS).with_reconcile_interval(30),
            );
            keeper.recover(speaker.as_ref()).await.unwrap();
            seed(&keeper, &repo).await;
            if keeper.generation().is_none() {
                assert!(!speaker.live(), "start {start} did not adopt a dead lease");
                if let Some(deadline) = *speaker.deadline.lock().unwrap() {
                    assert_eq!(
                        deadline, previous_deadline,
                        "start {start} changed the deadline after the lease lapsed"
                    );
                }
                if start + 1 < STARTS {
                    tokio::time::advance(RESTART_GAP).await;
                }
                continue;
            }
            assert_eq!(
                keeper.generation(),
                Some(first),
                "start {start} recovers the adopted lease"
            );
            let renewed = speaker.renewed.notified();
            let task = tokio::spawn(run_lease_renewals(keeper.clone(), speaker.clone()));
            let renewed_this_start = {
                tokio::pin!(renewed);
                let mut yields = 0;
                loop {
                    tokio::select! {
                        _ = &mut renewed => break true,
                        _ = tokio::task::yield_now() => {
                            if keeper.health().renewal_stopped.is_some() {
                                break false;
                            }
                            yields += 1;
                            assert!(
                                yields < 10_000,
                                "start {start} neither renewed nor stopped at the bound"
                            );
                        }
                    }
                }
            };
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            let deadline = speaker.deadline.lock().unwrap().unwrap();
            assert!(
                deadline <= max_speaker_deadline,
                "start {start} moved the speaker deadline to {:?}, past the stored TTL bound {:?}",
                deadline.duration_since(test_start),
                max_speaker_deadline.duration_since(test_start)
            );
            if renewed_this_start {
                assert!(
                    deadline > previous_deadline,
                    "start {start} renewed without extending {:?}",
                    previous_deadline.duration_since(test_start)
                );
            } else {
                assert_eq!(
                    deadline, previous_deadline,
                    "start {start} renewed after the bound"
                );
            }
            previous_deadline = deadline;
            if start + 1 < STARTS {
                tokio::time::advance(RESTART_GAP).await;
            }
        }

        assert!(
            Instant::now() > max_ttl_deadline,
            "the restart loop must outlast the leased rule TTL"
        );
        assert!(
            previous_deadline <= max_speaker_deadline,
            "the speaker lease deadline {:?} must stay within the stored TTL bound {:?}",
            previous_deadline.duration_since(test_start),
            max_speaker_deadline.duration_since(test_start)
        );
        assert!(
            !speaker.live(),
            "after the bound, the speaker lease lapses within one lease"
        );
        let renewals = speaker.renewals.load(SeqCst);
        assert!(renewals > 0, "the restart loop renewed before the bound");
        assert!(
            renewals < STARTS,
            "the restart loop stopped renewing at the stored bound"
        );
        println!(
            "RESTART_LOOP_BOUNDED starts={STARTS} rule_ttl={:?} speaker_deadline={:?}",
            max_ttl_deadline.duration_since(test_start),
            previous_deadline.duration_since(test_start)
        );
    }

    /// A normal restart with live leased rules renews at once, even at the 5 s
    /// minimum lease with only the normal remaining time before expiry.
    #[tokio::test(start_paused = true)]
    async fn normal_restart_at_minimum_lease_renews_immediately() {
        const LEASE_SECONDS: u32 = 5;
        let test_start = Instant::now();
        let repo = std::sync::Arc::new(crate::db::MockRepository::new());
        let mut row = leased_rule(30);
        row.expires_at = Timestamp::now() + jiff::SignedDuration::from_secs(30);
        repo.insert_mitigation(&row).await.unwrap();
        let first = LeaseGeneration {
            incarnation: 7,
            sequence: 1,
        };
        let initial_deadline = test_start + Duration::from_secs(4);
        let speaker = std::sync::Arc::new(RestartLoopSpeaker {
            owner: OWNER.into(),
            generation: first,
            deadline: std::sync::Mutex::new(Some(initial_deadline)),
            renewals: std::sync::atomic::AtomicUsize::new(0),
            renewed: tokio::sync::Notify::new(),
        });
        let keeper = std::sync::Arc::new(
            LeaseKeeper::new(OWNER.into(), LEASE_SECONDS).with_reconcile_interval(30),
        );
        keeper.recover(speaker.as_ref()).await.unwrap();
        assert_eq!(keeper.generation(), Some(first));
        let start = Instant::now();
        let renewed = speaker.renewed.notified();
        let lease_task = start_lease_renewals_from_rows(
            keeper.clone(),
            speaker.clone(),
            &repo.active_mitigations_for_pop("pop-a").await.unwrap(),
        )
        .expect("enforced keeper with lease speaker must return renewal handle");
        tokio::pin!(renewed);
        let mut yields = 0;
        loop {
            tokio::select! {
                _ = &mut renewed => break,
                _ = tokio::task::yield_now() => {
                    yields += 1;
                    assert!(yields < 10_000, "restart did not renew at once");
                }
            }
        }
        assert_eq!(
            start.elapsed(),
            Duration::ZERO,
            "the first renewal must not advance paused time"
        );
        assert_eq!(
            keeper.health().has_leased_intent,
            Some(true),
            "an active leased row seeds stored intent"
        );
        assert!(
            Instant::now() < initial_deadline,
            "renewal happened before the adopted lease could lapse"
        );
        let first_deadline = speaker.deadline.lock().unwrap().unwrap();
        assert!(first_deadline > initial_deadline);
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        assert!(speaker.live());
        // The renewal loop keeps it live across the old deadline.
        tokio::time::advance(Duration::from_secs(4)).await;
        let renewed = speaker.renewed.notified();
        tokio::time::timeout(Duration::from_secs(1), renewed)
            .await
            .expect("renewal continues after restart");
        assert!(speaker.live(), "the live lease is not dropped");
        lease_task.abort();
    }

    /// A dry-run keeper never renews: even with live leased rows in the
    /// startup snapshot it neither seeds a bound nor spawns renewal.
    #[tokio::test(start_paused = true)]
    async fn dry_run_start_does_not_seed_or_renew() {
        let speaker = std::sync::Arc::new(FaultyBlackholes::default());
        speaker
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        let keeper = std::sync::Arc::new(LeaseKeeper::new(OWNER.into(), 60).without_renewal());
        keeper.recover(speaker.as_ref()).await.unwrap();
        let mut row = leased_rule(300);
        row.expires_at = Timestamp::now() + jiff::SignedDuration::from_secs(300);
        assert!(
            start_lease_renewals_from_rows(keeper.clone(), speaker.clone(), &[row]).is_none(),
            "dry-run must not spawn a lease renewal task"
        );
        assert_eq!(keeper.health().renew_until, None, "dry-run does not seed");
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(speaker.renewals.load(SeqCst), 0);

        // A speaker without injection leases (such as GoBGP) returns no handle either.
        let enforced_keeper = std::sync::Arc::new(LeaseKeeper::new(OWNER.into(), 60));
        let unleased: std::sync::Arc<dyn FlowSpecAnnouncer> =
            std::sync::Arc::new(crate::bgp::GoBgpAnnouncer::new("http://127.0.0.1:1".into()));
        assert!(
            start_lease_renewals_from_rows(enforced_keeper, unleased, &[]).is_none(),
            "speaker without injection leases must not spawn a lease renewal task"
        );
    }

    /// The lease renewal task stays alive across standby, active and lost-fence
    /// transitions so supervising it never produces a false failure.
    #[tokio::test(start_paused = true)]
    async fn lease_renewal_task_stays_alive_across_standby_and_lost_fence() {
        let speaker = std::sync::Arc::new(FaultyBlackholes::default());
        let fence = std::sync::Arc::new(crate::fence::ControllerFence::new(false));
        let keeper =
            std::sync::Arc::new(LeaseKeeper::new(OWNER.into(), 60).with_fence(fence.clone()));
        let handle = start_lease_renewals_from_rows(keeper, speaker, &[])
            .expect("enforced renewing keeper must spawn lease renewal task");
        for active in [false, true, false] {
            fence.set(active);
            tokio::time::advance(Duration::from_secs(65)).await;
            tokio::task::yield_now().await;
            assert!(
                !handle.is_finished(),
                "lease renewal task exited on fence active={active}"
            );
        }
        handle.abort();
    }

    /// A startup stop logs its own reason: the startup read succeeded, so the
    /// runtime wording about a missing database read would be wrong.
    #[tokio::test(start_paused = true)]
    async fn startup_stop_logs_the_startup_reason() {
        #[derive(Clone, Default)]
        struct Logs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Logs {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        const STARTUP: &str = "injection lease renewal stopped at startup";
        const RUNTIME: &str = "no successful database read refreshed leased intent";
        const LAPSE: &str = "this controller stopped renewing; leased routes lapse within one \
                             lease unless another controller renews them";
        for startup in [true, false] {
            let logs = Logs::default();
            let writer = logs.clone();
            let _guard = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_writer(move || writer.clone())
                    .with_ansi(false)
                    .finish(),
            );
            let speaker = FaultyBlackholes::default();
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap();
            let keeper = LeaseKeeper::new(OWNER.into(), 60);
            keeper.recover(&speaker).await.unwrap();
            if startup {
                keeper.seed_from_active_rows(&[]);
            } else {
                keeper.observe_intent_expiry(None);
                tokio::time::advance(Duration::from_secs(61)).await;
            }
            keeper.renew_once(&speaker).await;
            assert_eq!(speaker.renewals.load(SeqCst), 0, "startup={startup}");
            let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
            assert_eq!(logs.contains(STARTUP), startup, "{logs}");
            assert_eq!(logs.contains(RUNTIME), !startup, "{logs}");
            assert!(logs.contains(LAPSE), "{logs}");
        }
    }

    /// A renewal tick checks the bound and records the stop under two separate
    /// locks. A read that refreshes the bound between them finds no recorded
    /// stop, so its resume wakes nothing; recording must recheck and wake
    /// renewal, or an adopted lease waits a whole interval and can lapse.
    #[tokio::test(start_paused = true)]
    async fn a_refresh_between_the_stop_check_and_its_record_wakes_renewal() {
        let speaker = FaultyBlackholes::default();
        speaker
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        keeper.seed_from_active_rows(&[]);
        // The tick's stop check, as in `renew_once`.
        assert!(keeper.stopped_at_bound(&keeper.held.lock().unwrap()));
        // A reconciliation read confirms active intent before the tick records.
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(5)));
        // The tick records the stop.
        keeper.report_ttl_bound();
        let woken = tokio::time::timeout(Duration::ZERO, keeper.renew_requested.notified());
        assert!(woken.await.is_ok(), "the refreshed bound must wake renewal");
        assert_eq!(keeper.health().renewal_stopped, None);
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
    }

    /// Empty stored leased state stops renewal at startup until a leased write
    /// confirms active intent and raises the bound again.
    #[tokio::test(start_paused = true)]
    async fn empty_startup_seed_stops_until_a_leased_write() {
        let repo = crate::db::MockRepository::new();
        let speaker = FaultyBlackholes::default();
        speaker
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        assert!(keeper.generation().is_some());
        seed(&keeper, &repo).await;
        assert_eq!(keeper.health().has_leased_intent, Some(false));
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 0);
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
        // An empty runtime read does not confirm active intent either.
        keeper.observe_intent_expiry(None);
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 0);
        let mut row = leased_rule(300);
        row.expires_at = Timestamp::now() + jiff::SignedDuration::from_secs(120);
        keeper.observe_leased_write(&row);
        assert_eq!(keeper.health().renewal_stopped, None);
        assert!(
            tokio::time::timeout(Duration::ZERO, keeper.renew_requested.notified())
                .await
                .is_ok(),
            "a leased write wakes renewal"
        );
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
    }

    /// An overdue startup seed stops renewal at once, but health keeps
    /// estimating the adopted lease's lapse from the confirmed-live observation
    /// plus one lease, not from the old expiry plus unused margin.
    #[tokio::test(start_paused = true)]
    async fn overdue_startup_seed_health_lapses_one_lease_after_confirmed_live() {
        const LEASE_SECONDS: u32 = 60;
        for overdue in [
            jiff::SignedDuration::from_secs(1),
            jiff::SignedDuration::from_mins(10),
        ] {
            let now = Instant::now();
            let repo = crate::db::MockRepository::new();
            let mut row = leased_rule(LEASE_SECONDS);
            row.expires_at = Timestamp::now() - overdue;
            repo.insert_mitigation(&row).await.unwrap();
            let speaker = RestartLoopSpeaker {
                owner: OWNER.into(),
                generation: LeaseGeneration {
                    incarnation: 7,
                    sequence: 1,
                },
                deadline: std::sync::Mutex::new(Some(now + Duration::from_secs(60))),
                renewals: std::sync::atomic::AtomicUsize::new(0),
                renewed: tokio::sync::Notify::new(),
            };
            let keeper = LeaseKeeper::new(OWNER.into(), LEASE_SECONDS).with_reconcile_interval(30);
            keeper.recover(&speaker).await.unwrap();
            seed(&keeper, &repo).await;
            let health = keeper.health();
            assert_eq!(health.state, LeaseState::Live, "overdue={overdue:?}");
            assert_eq!(
                health.remaining_seconds,
                Some(u64::from(LEASE_SECONDS)),
                "overdue={overdue:?}"
            );
            assert_eq!(health.renewal_stopped, Some("ttl_bound"));
            tokio::time::advance(Duration::from_secs(u64::from(LEASE_SECONDS - 1))).await;
            let health = keeper.health();
            assert_eq!(health.state, LeaseState::Live, "overdue={overdue:?}");
            assert_eq!(health.remaining_seconds, Some(1));
            tokio::time::advance(Duration::from_secs(1)).await;
            let health = keeper.health();
            assert_eq!(
                health.state,
                LeaseState::EstimateLapsed,
                "overdue={overdue:?}"
            );
            assert_eq!(health.remaining_seconds, None);
            keeper.confirm_lapse(&speaker).await;
            assert_eq!(keeper.health().state, LeaseState::Expired);
        }
    }

    /// A restart loop with only a terminal row and its still-live speaker route
    /// must not renew the leftover route when the stored lease set is empty.
    #[tokio::test(start_paused = true)]
    async fn restart_loop_with_only_terminal_row_never_renews_leftover_route() {
        const LEASE_SECONDS: u32 = 60;
        const RESTART_GAP: Duration = Duration::from_secs(5);
        const STARTS: usize = 20;
        let test_start = Instant::now();
        let repo = crate::db::MockRepository::new();
        let mut row = leased_rule(300);
        row.status = crate::domain::MitigationStatus::Withdrawn;
        row.expires_at = Timestamp::now() + jiff::SignedDuration::from_secs(300);
        repo.insert_mitigation(&row).await.unwrap();
        let speaker = std::sync::Arc::new(RestartLoopSpeaker {
            owner: OWNER.into(),
            generation: LeaseGeneration {
                incarnation: 7,
                sequence: 1,
            },
            deadline: std::sync::Mutex::new(Some(
                test_start + Duration::from_secs(u64::from(LEASE_SECONDS)),
            )),
            renewals: std::sync::atomic::AtomicUsize::new(0),
            renewed: tokio::sync::Notify::new(),
        });
        for start in 0..STARTS {
            let keeper = std::sync::Arc::new(
                LeaseKeeper::new(OWNER.into(), LEASE_SECONDS).with_reconcile_interval(30),
            );
            keeper.recover(speaker.as_ref()).await.unwrap();
            seed(&keeper, &repo).await;
            if keeper.generation().is_some() {
                assert_eq!(
                    keeper.health().renewal_stopped,
                    Some("ttl_bound"),
                    "start {start}"
                );
                keeper.renew_once(speaker.as_ref()).await;
            }
            assert_eq!(speaker.renewals.load(SeqCst), 0, "start {start}");
            if start + 1 < STARTS {
                tokio::time::advance(RESTART_GAP).await;
            }
        }
        assert_eq!(speaker.renewals.load(SeqCst), 0);
        assert!(
            !speaker.live(),
            "the leftover route lapses within one lease"
        );
    }

    /// Stored leased rows all past their TTL stop renewal at once, so the
    /// speaker withdraws the routes within one lease.
    #[tokio::test(start_paused = true)]
    async fn startup_seed_with_all_ttls_past_stops_renewal_at_once() {
        const LEASE_SECONDS: u32 = 60;
        let test_start = Instant::now();
        let repo = std::sync::Arc::new(crate::db::MockRepository::new());
        let mut row = leased_rule(LEASE_SECONDS);
        row.expires_at = Timestamp::now() - jiff::SignedDuration::from_secs(10);
        repo.insert_mitigation(&row).await.unwrap();
        let first = LeaseGeneration {
            incarnation: 7,
            sequence: 1,
        };
        let speaker = RestartLoopSpeaker {
            owner: OWNER.into(),
            generation: first,
            deadline: std::sync::Mutex::new(Some(test_start + Duration::from_secs(60))),
            renewals: std::sync::atomic::AtomicUsize::new(0),
            renewed: tokio::sync::Notify::new(),
        };
        let keeper = LeaseKeeper::new(OWNER.into(), LEASE_SECONDS).with_reconcile_interval(30);
        keeper.recover(&speaker).await.unwrap();
        seed(&keeper, &repo).await;
        assert_eq!(keeper.health().renew_until, Some(row.expires_at));
        let deadline = *speaker.deadline.lock().unwrap();
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 0);
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
        assert_eq!(*speaker.deadline.lock().unwrap(), deadline);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(!speaker.live(), "the speaker withdraws within one lease");
    }

    #[tokio::test(start_paused = true)]
    async fn restart_probe_runs_while_renewal_is_blocked_and_late_success_stays_expired() {
        let speaker = std::sync::Arc::new(FaultyBlackholes::default());
        let keeper = std::sync::Arc::new(LeaseKeeper::new(OWNER.into(), 60));
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(10)));
        speaker.block_renewals.store(true, SeqCst);
        let task = tokio::spawn(run_lease_renewals(keeper.clone(), speaker.clone()));
        speaker.renewal_entered.notified().await;
        speaker.inner.restart().await;
        tokio::time::advance(RESTART_PROBE_INTERVAL).await;
        tokio::time::timeout(Duration::from_millis(1), keeper.readd_requested())
            .await
            .unwrap();
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        assert_eq!(keeper.generation(), None);
        keeper.confirm_lapse(speaker.as_ref()).await;
        assert_eq!(keeper.health().state, LeaseState::Expired);
        assert!(
            keeper.health().last_renewal_result.is_none(),
            "renewal still in flight"
        );
        assert!(keeper.take_readd());
        speaker.release_renewal.notify_one();
        tokio::task::yield_now().await;
        assert_eq!(keeper.health().last_renewal_result, Some("success"));
        assert_eq!(
            keeper.generation(),
            None,
            "late renewal cannot restore lost state"
        );
        assert_eq!(keeper.health().state, LeaseState::Expired);
        assert!(!keeper.take_readd());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn renewal_success_keeps_the_generation_and_uses_lease_seconds() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 45);
        assert!(keeper.take_readd(), "a restart re-adds once");
        // Nothing held: no renewal is sent.
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 0);
        assert_eq!(keeper.health().state, LeaseState::None);
        let generation = speaker
            .announce_leased_blackhole(
                &route(),
                keeper.lease_seconds(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap()
            .0;
        keeper.observe_add(generation);
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(10)));
        assert!(!keeper.take_readd(), "a first add adopts without a re-add");
        for _ in 0..3 {
            keeper.renew_once(&speaker).await;
        }
        assert_eq!(*speaker.lease_seconds.lock().unwrap(), [45, 45, 45, 45]);
        let health = keeper.health();
        assert_eq!(health.state, LeaseState::Live);
        assert_eq!(health.generation, Some(generation));
        assert_eq!(health.last_renewal_result, Some("success"));
        assert!(!keeper.take_readd());
        assert_eq!(keeper.renew_interval(), Duration::from_secs(15));
    }

    #[tokio::test]
    async fn not_live_drops_the_generation_and_requests_a_full_readd_once() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        let generation = speaker
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap()
            .0;
        keeper.observe_add(generation);
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(10)));
        // The daemon restarted: renewal is refused and never resurrects the lease.
        speaker.inner.restart().await;
        keeper.renew_once(&speaker).await;
        assert!(keeper.take_readd());
        assert_eq!(keeper.generation(), None);
        assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
        assert_eq!(keeper.health().last_renewal_result, Some("not_live"));
        // Nothing is renewed until a leased add starts the next generation.
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        assert!(!keeper.take_readd());
        let next = speaker
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap()
            .0;
        assert_ne!(next, generation);
        keeper.observe_add(next);
        assert!(
            !keeper.take_readd(),
            "nothing was held, so the new generation is adopted"
        );
        assert_eq!(keeper.health().state, LeaseState::Live);
    }

    #[tokio::test]
    async fn a_different_generation_from_an_add_requests_a_full_readd() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        let generation = speaker
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap()
            .0;
        keeper.observe_add(generation);
        keeper.observe_add(generation);
        assert!(!keeper.take_readd(), "the same generation joins the lease");
        speaker.inner.expire_lease(OWNER).await;
        let next = speaker
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap()
            .0;
        keeper.observe_add(next);
        assert!(keeper.take_readd());
        // A late renewal of the old generation cannot undo the adopted one.
        assert_eq!(keeper.generation(), Some(next));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_renewals_report_failing_then_await_confirmation() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 5);
        keeper.take_readd();
        let generation = speaker
            .announce_leased_blackhole(&route(), 5, crate::fence::fixture::auth())
            .await
            .unwrap()
            .0;
        keeper.observe_add(generation);
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(10)));
        speaker.fail_renewals.store(true, SeqCst);
        keeper.renew_once(&speaker).await;
        assert_eq!(keeper.health().state, LeaseState::RenewalFailing);
        assert_eq!(keeper.health().last_renewal_result, Some("error"));
        assert!(
            !keeper.take_readd(),
            "a transport error is not proof of loss"
        );
        // A whole lease without proof of life is not confirmation.
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
        assert_eq!(keeper.generation(), Some(generation));
    }

    /// A database outage that outlasts every leased TTL stops renewal one
    /// lease after the last read's latest `expires_at`, and says so without
    /// reporting a failure. rustbgpd removes the routes within one more lease.
    #[tokio::test(start_paused = true)]
    async fn renewal_stops_one_lease_after_the_last_leased_ttl() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        let expires_at = Timestamp::now() + jiff::SignedDuration::from_secs(300);
        keeper.observe_intent_expiry(Some(expires_at));
        assert_eq!(keeper.health().renew_until, Some(expires_at));
        assert_eq!(keeper.health().renewal_stopped, None);
        // Every leased TTL still tolerates the outage: renewal continues.
        tokio::time::advance(Duration::from_secs(300)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        let health = keeper.health();
        assert_eq!(health.renewal_stopped, None);
        assert_eq!(health.state, LeaseState::Live);
        // One lease past the last leased TTL: renewal stops, without a failed
        // attempt and without a failure result.
        tokio::time::advance(Duration::from_secs(61)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        let health = keeper.health();
        assert_eq!(health.renewal_stopped, Some("ttl_bound"));
        assert_eq!(health.last_renewal_result, Some("success"));
        // One lease after the last successful renewal, expect the lease lapsed.
        assert_eq!(health.state, LeaseState::EstimateLapsed);
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
    }

    /// A read that finds no leased intent still bounds renewal: an empty set
    /// must not keep a lease alive indefinitely.
    #[tokio::test(start_paused = true)]
    async fn an_empty_leased_read_bounds_renewal_to_one_lease() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        let read_at = Timestamp::now();
        keeper.observe_intent_expiry(None);
        let reported = keeper.health().renew_until.expect("the read is recorded");
        assert!(reported >= read_at && reported <= Timestamp::now());
        // The last renewal must end, deadline included, by the cutoff.
        tokio::time::advance(Duration::from_secs(39)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        tokio::time::advance(Duration::from_secs(2)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
    }

    #[tokio::test(start_paused = true)]
    async fn refreshed_bound_keeps_estimate_lapsed_until_speaker_confirmation() {
        for write in [false, true] {
            let speaker = FaultyBlackholes::default();
            let keeper = LeaseKeeper::new(OWNER.into(), 60);
            let generation = speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0;
            keeper.observe_add(generation);
            keeper.seed_from_active_rows(&[]);
            keeper.renew_once(&speaker).await;
            assert_eq!(keeper.health().renewal_stopped, Some(TTL_BOUND));
            assert_eq!(speaker.renewals.load(SeqCst), 0);
            tokio::time::advance(keeper.lease_duration()).await;
            assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);

            let row = leased_rule(600);
            if write {
                keeper.observe_leased_write(&row);
            } else {
                keeper.observe_intent_expiry(Some(row.expires_at));
            }
            let assert_lapsed = || {
                let health = keeper.health();
                assert_eq!(health.renewal_stopped, None);
                assert_eq!(health.generation, Some(generation));
                assert_eq!(health.state, LeaseState::EstimateLapsed, "write={write}");
                assert_eq!(health.remaining_seconds, None);
                assert!(keeper.renewal_overdue(), "the scrape alarm stays on");
            };
            assert_lapsed();
            speaker.block_renewals.store(true, SeqCst);
            let renewal = keeper.renew_once(&speaker);
            tokio::pin!(renewal);
            tokio::select! {
                _ = &mut renewal => panic!("renewal did not wait for the speaker"),
                _ = speaker.renewal_entered.notified() => {}
            }
            assert_lapsed();
            if write {
                // A missed deadline is not proof of either loss or recovery.
                tokio::time::advance(keeper.renew_interval()).await;
                renewal.await;
                assert_eq!(keeper.health().last_renewal_result, Some("error"));
                assert_lapsed();
                keeper.observe_add(generation);
            } else {
                speaker.release_renewal.notify_one();
                renewal.await;
                assert_eq!(keeper.health().last_renewal_result, Some("success"));
            }
            assert_eq!(keeper.health().state, LeaseState::Live);
            assert_eq!(keeper.health().remaining_seconds, Some(60));
            assert!(!keeper.renewal_overdue());
        }
    }

    /// A new successful read refreshes the bound, so recovery resumes normal
    /// renewal of the same generation.
    #[tokio::test(start_paused = true)]
    async fn a_successful_read_resumes_renewal_after_the_ttl_bound() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        let generation = speaker
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap()
            .0;
        keeper.observe_add(generation);
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_secs(30)));
        tokio::time::advance(Duration::from_secs(91)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 0);
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
        keeper.observe_intent_expiry(Some(
            Timestamp::now() + jiff::SignedDuration::from_secs(600),
        ));
        assert_eq!(keeper.health().renewal_stopped, None);
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        let health = keeper.health();
        assert_eq!(health.state, LeaseState::Live);
        assert_eq!(health.generation, Some(generation));
        assert_eq!(health.last_renewal_result, Some("success"));
    }

    /// A standby renews without the fence, as the database outage forces, but
    /// follows the same bound: two processes cannot hold routes past every TTL.
    #[tokio::test(start_paused = true)]
    async fn standby_renewal_stops_at_the_ttl_bound() {
        let inner = std::sync::Arc::new(FaultyBlackholes::default());
        let fence = std::sync::Arc::new(crate::fence::ControllerFence::new(false));
        let fenced = crate::fence::FencedAnnouncer::new(inner.clone(), fence.clone());
        let keeper = LeaseKeeper::new(OWNER.into(), 60).with_fence(fence.clone());
        keeper.take_readd();
        keeper.observe_add(
            inner
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_secs(30)));
        let leases = fenced.injection_leases().unwrap();
        tokio::time::advance(Duration::from_secs(30)).await;
        keeper.renew_once(leases).await;
        assert_eq!(inner.renewals.load(SeqCst), 1, "unfenced inside the TTL");
        tokio::time::advance(Duration::from_secs(61)).await;
        keeper.renew_once(leases).await;
        assert_eq!(inner.renewals.load(SeqCst), 1);
        let health = keeper.health();
        assert_eq!(health.renewal_stopped, Some("ttl_bound"));
        // The active controller may still keep the owner's lease live, so a
        // standby never derives `expired` from its own bound.
        assert_eq!(health.state, LeaseState::Standby);
        tokio::time::advance(Duration::from_secs(120)).await;
        assert_eq!(keeper.health().state, LeaseState::Standby);
        // The fence alone decides, with no reconciliation pass involved, so a
        // fence change during a stalled read is reported at once.
        fence.set(true);
        assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
        fence.set(false);
        assert_eq!(keeper.health().state, LeaseState::Standby);
    }

    fn leased_rule(ttl_seconds: u32) -> Mitigation {
        let mut mitigation = Mitigation::from_intent(
            super::super::MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "pop-a".into(),
                match_criteria: super::super::MatchCriteria {
                    dst_prefix: "192.0.2.10/32".into(),
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: super::super::ActionParams {
                    injection_owner: OWNER.into(),
                    ..Default::default()
                },
                ttl_seconds,
                reason: "test".into(),

                unban_hold_seconds: 0,
            },
            "192.0.2.10".into(),
            super::super::AttackVector::UdpFlood,
        );
        mitigation.activate();
        mitigation.origin_mode = Some(crate::config::OperationMode::Enforced);
        mitigation
    }

    /// A leased admission after the last read raises the bound at once: with
    /// the next read late, the new row keeps renewing until its own expiry,
    /// and a read whose snapshot predates the write cannot lower the bound.
    #[tokio::test(start_paused = true)]
    async fn a_leased_write_after_an_empty_read_renews_until_its_expiry() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        keeper.observe_intent_expiry(None);
        let row = leased_rule(300);
        assert_eq!(keeper.health().has_leased_intent, Some(false));
        keeper.observe_leased_write(&row);
        assert_eq!(keeper.health().has_leased_intent, Some(true));
        assert_eq!(keeper.health().renew_until, Some(row.expires_at));
        // A read that started before the write committed saw no leased row.
        keeper.observe_intent_expiry(None);
        assert_eq!(keeper.health().has_leased_intent, Some(true));
        assert_eq!(keeper.health().renew_until, Some(row.expires_at));
        tokio::time::advance(Duration::from_secs(335)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(
            speaker.renewals.load(SeqCst),
            1,
            "ends inside expiry plus one lease"
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
        // Once that write was observed, a later read may lower the bound again.
        keeper.observe_intent_expiry(None);
        assert_eq!(keeper.health().has_leased_intent, Some(false));
        assert_ne!(keeper.health().renew_until, Some(row.expires_at));
    }

    /// A committed deferral lowers the owner's bound at once. With the database
    /// then unreadable, renewal must stop one margin after the hold instead of
    /// renewing the leased route against the TTL the ban installed.
    #[tokio::test(start_paused = true)]
    async fn a_committed_deferral_lowers_the_renewal_bound_during_a_database_outage() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        let now = Timestamp::now();
        let mut admitted = leased_rule(3600);
        admitted.expires_at = now + jiff::SignedDuration::from_secs(3600);
        keeper.observe_leased_write(&admitted);
        assert_eq!(keeper.health().renew_until, Some(admitted.expires_at));
        // The detector unban commits a hold at +300s and the owner-wide latest
        // expiry after it is the hold itself; no read follows.
        let hold = now + jiff::SignedDuration::from_secs(300);
        keeper.observe_deferred_expiry(Some(hold));
        assert_eq!(keeper.health().renew_until, Some(hold));
        assert_eq!(keeper.health().has_leased_intent, Some(true));
        tokio::time::advance(Duration::from_secs(300)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        tokio::time::advance(Duration::from_secs(61)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(
            speaker.renewals.load(SeqCst),
            1,
            "the lowered hold deadline, not the old ban TTL, bounds renewal"
        );
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
    }

    /// The bound is owner-wide: deferring one rule never shortens a longer
    /// leased rule another victim or customer holds under the same owner.
    #[tokio::test(start_paused = true)]
    async fn a_committed_deferral_keeps_a_longer_owner_rule_renewing() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        let now = Timestamp::now();
        let mut deferred = leased_rule(300);
        deferred.expires_at = now + jiff::SignedDuration::from_secs(300);
        let mut longer = leased_rule(1200);
        longer.expires_at = now + jiff::SignedDuration::from_secs(1200);
        keeper.observe_leased_write(&deferred);
        keeper.observe_leased_write(&longer);
        assert_eq!(keeper.health().renew_until, Some(longer.expires_at));
        // The deferral lowers `deferred`, but the owner-wide latest expiry is
        // still the longer rule, so renewal must continue for it.
        keeper.observe_deferred_expiry(Some(longer.expires_at));
        assert_eq!(keeper.health().renew_until, Some(longer.expires_at));
        tokio::time::advance(Duration::from_secs(361)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(
            speaker.renewals.load(SeqCst),
            1,
            "a deferred rule must not stop renewal for a longer owner rule"
        );
        tokio::time::advance(Duration::from_secs(900)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(
            speaker.renewals.load(SeqCst),
            1,
            "renewal stops after the longer owner rule and its margin"
        );
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
    }

    /// A read that sampled the pre-deferral bound cannot publish its stale
    /// maximum after a deferral lowers it; the next read publishes normally.
    #[tokio::test]
    async fn a_stale_intent_read_cannot_restore_the_pre_deferral_bound() {
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        let now = Timestamp::now();
        let mut admitted = leased_rule(3600);
        admitted.expires_at = now + jiff::SignedDuration::from_secs(3600);
        keeper.observe_leased_write(&admitted);
        let stale = keeper.intent_generation();
        let hold = now + jiff::SignedDuration::from_secs(300);
        keeper.observe_deferred_expiry(Some(hold));
        assert_ne!(keeper.intent_generation(), stale);
        assert_eq!(keeper.health().renew_until, Some(hold));
        assert!(
            !keeper.observe_intent_expiry_if(stale, Some(admitted.expires_at)),
            "the snapshot predates the deferral"
        );
        assert_eq!(
            keeper.health().renew_until,
            Some(hold),
            "a late pre-deferral read must not restore the old deadline"
        );
        let current = keeper.intent_generation();
        assert!(keeper.observe_intent_expiry_if(current, Some(hold)));
        assert_eq!(keeper.health().renew_until, Some(hold));
        // A later current read may still lower the bound when rows end.
        let current = keeper.intent_generation();
        assert!(keeper.observe_intent_expiry_if(current, None));
        assert_ne!(keeper.health().renew_until, Some(hold));
    }

    /// A runtime read of an overdue expiry keeps the margin: a standby that
    /// reads just before the active controller installs a rule must not stop
    /// renewal with no margin. Only the startup seed stops at once.
    #[tokio::test(start_paused = true)]
    async fn runtime_overdue_read_keeps_the_margin() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        let overdue = Timestamp::now() - jiff::SignedDuration::from_secs(10);
        keeper.observe_intent_expiry(Some(overdue));
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        assert_eq!(keeper.health().renewal_stopped, None);
        tokio::time::advance(Duration::from_secs(31)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
    }

    /// A row past its TTL but not yet withdrawn keeps its past deadline:
    /// rereading it never grants a fresh margin.
    #[tokio::test(start_paused = true)]
    async fn rereading_an_overdue_row_never_extends_renewal() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        let overdue = Timestamp::now() - jiff::SignedDuration::from_secs(50);
        for _ in 0..3 {
            keeper.observe_intent_expiry(Some(overdue));
        }
        assert_eq!(keeper.health().renew_until, Some(overdue));
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 0);
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
    }

    /// Unleased, dry-run and other owners' rows never raise the bound.
    #[test]
    fn only_this_owners_enforced_leased_writes_raise_the_bound() {
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        let mut unleased = leased_rule(300);
        unleased.action_params.injection_owner.clear();
        let mut dry_run = leased_rule(300);
        dry_run.origin_mode = Some(crate::config::OperationMode::DryRun);
        let mut foreign = leased_rule(300);
        foreign.action_params.injection_owner = "prefixd.pop-b.0123456789abcdef".into();
        for row in [&unleased, &dry_run, &foreign] {
            keeper.observe_leased_write(row);
        }
        assert_eq!(keeper.health().renew_until, None);
    }

    /// Refreshing the bound after a stop wakes renewal at once.
    #[tokio::test(start_paused = true)]
    async fn a_refreshed_bound_wakes_renewal_after_a_stop() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        keeper.observe_intent_expiry(None);
        tokio::time::advance(Duration::from_secs(61)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
        let woken = tokio::time::timeout(Duration::ZERO, keeper.renew_requested.notified());
        assert!(woken.await.is_err(), "nothing refreshed the bound yet");
        keeper.observe_leased_write(&leased_rule(300));
        let woken = tokio::time::timeout(Duration::ZERO, keeper.renew_requested.notified());
        assert!(woken.await.is_ok());
        assert_eq!(keeper.health().renewal_stopped, None);
    }

    /// With `lease_seconds` below the reconciliation interval, renewal keeps
    /// `interval + lease / 3` after the bound, so a healthy controller reads
    /// again before it would stop.
    #[tokio::test(start_paused = true)]
    async fn the_margin_covers_a_reconciliation_interval_longer_than_the_lease() {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 30).with_reconcile_interval(120);
        keeper.take_readd();
        keeper.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 30, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        keeper.observe_intent_expiry(None);
        tokio::time::advance(Duration::from_secs(119)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        tokio::time::advance(Duration::from_secs(2)).await;
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 1);
        assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
    }

    /// No generation held: nothing to renew, so nothing is reported stopped.
    #[tokio::test(start_paused = true)]
    async fn no_generation_reports_no_stopped_renewal() {
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        tokio::time::advance(Duration::from_secs(600)).await;
        let health = keeper.health();
        assert_eq!(health.renewal_stopped, None);
        assert_eq!(health.state, LeaseState::None);
    }

    /// Renewal never waits on the database or the fence: with the controller
    /// in standby, as a database outage forces it, the lease stays live.
    #[tokio::test]
    async fn renewal_continues_in_standby_and_without_the_database() {
        let inner = std::sync::Arc::new(crate::bgp::MockAnnouncer::new());
        let fence = std::sync::Arc::new(crate::fence::ControllerFence::new(true));
        let turn = fence.begin_turn().unwrap();
        let fenced = crate::fence::FencedAnnouncer::new(inner.clone(), fence.clone());
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        keeper.observe_add(
            fenced
                .blackhole()
                .unwrap()
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth_in(&turn))
                .await
                .unwrap()
                .0,
        );
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(10)));
        fence.set(false);
        for _ in 0..3 {
            keeper.renew_once(fenced.injection_leases().unwrap()).await;
            let health = keeper.health();
            assert_eq!(health.last_renewal_result, Some("success"), "{health:?}");
            assert_eq!(health.state, LeaseState::Live);
        }
        inner.restart().await;
        keeper
            .probe_restart(fenced.injection_leases().unwrap())
            .await;
        assert_eq!(keeper.generation(), None);
        assert!(
            keeper.take_readd(),
            "read-only restart probing stays unfenced"
        );
        // Adds stay fenced.
        assert!(matches!(
            fenced
                .blackhole()
                .unwrap()
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth_in(&turn))
                .await,
            Err(PrefixdError::FenceLost)
        ));
        // One owner lease covers leased FlowSpec too: its adds stay fenced as well.
        let rule = crate::domain::FlowSpecRule::new(
            crate::domain::FlowSpecNlri {
                dst_prefix: "192.0.2.1/32".into(),
                protocol: Some(17),
                ..Default::default()
            },
            crate::domain::FlowSpecAction::discard(),
        )
        .with_owner(OWNER);
        assert!(matches!(
            crate::bgp::FlowSpecWriter::announce_leased(
                &fenced,
                &rule,
                60,
                crate::fence::fixture::auth_in(&turn)
            )
            .await,
            Err(PrefixdError::FenceLost)
        ));
    }

    /// Dry-run reports the recovered lease honestly and never renews it.
    #[tokio::test]
    async fn dry_run_keeper_reports_not_renewing_and_sends_no_renewal() {
        let speaker = FaultyBlackholes::default();
        speaker
            .inner
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        let keeper = LeaseKeeper::new(OWNER.into(), 60).without_renewal();
        keeper.recover(&speaker).await.unwrap();
        assert!(keeper.generation().is_some());
        keeper.renew_once(&speaker).await;
        assert_eq!(speaker.renewals.load(SeqCst), 0);
        assert_eq!(keeper.health().state, LeaseState::NotRenewing);
        speaker.inner.restart().await;
        keeper.probe_restart(&speaker).await;
        assert_eq!(keeper.generation(), None);
        assert_eq!(keeper.health().state, LeaseState::NotRenewing);
        assert_eq!(speaker.renewals.load(SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn adoption_counts_down_the_speaker_sample_independently_of_renewal() {
        let speaker = RestartLoopSpeaker {
            owner: OWNER.into(),
            generation: LeaseGeneration {
                incarnation: 7,
                sequence: 1,
            },
            deadline: std::sync::Mutex::new(Some(Instant::now() + Duration::from_secs(300))),
            renewals: std::sync::atomic::AtomicUsize::new(0),
            renewed: tokio::sync::Notify::new(),
        };
        tokio::time::advance(Duration::from_secs(120)).await;
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        assert_eq!(keeper.health().remaining_seconds, Some(180));
        assert_eq!(keeper.health().renewal_stopped, Some(TTL_BOUND));
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
        assert!(!keeper.renewal_overdue());
        tokio::time::advance(Duration::from_secs(40)).await;
        assert!(keeper.renewal_overdue());
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
        assert_eq!(keeper.health().remaining_seconds, None);
        keeper.confirm_lapse(&speaker).await;
        assert_eq!(keeper.health().state, LeaseState::Live);
        assert_eq!(keeper.health().remaining_seconds, Some(120));

        // Joining the same generation cannot shorten the previous deadline.
        keeper.observe_add(speaker.generation);
        assert_eq!(keeper.health().remaining_seconds, Some(120));
        assert!(!keeper.renewal_overdue());
        keeper.renew_once(&speaker).await;
        assert_eq!(keeper.health().remaining_seconds, Some(60));
        assert_eq!(speaker.renewals.load(SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn adoption_preserves_short_samples_and_skips_pending_removal() {
        let speaker = RestartLoopSpeaker {
            owner: OWNER.into(),
            generation: LeaseGeneration {
                incarnation: 7,
                sequence: 1,
            },
            deadline: std::sync::Mutex::new(Some(Instant::now() + Duration::from_secs(7))),
            renewals: std::sync::atomic::AtomicUsize::new(0),
            renewed: tokio::sync::Notify::new(),
        };
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        assert_eq!(keeper.health().remaining_seconds, Some(7));
        tokio::time::advance(Duration::from_millis(6999)).await;
        let last = LeaseKeeper::new(OWNER.into(), 60);
        last.recover(&speaker).await.unwrap();
        assert_eq!(last.generation(), Some(speaker.generation));
        assert_eq!(last.health().state, LeaseState::Live);
        assert_eq!(last.health().remaining_seconds, Some(1));
        assert_eq!(keeper.health().remaining_seconds, Some(1));
        tokio::time::advance(Duration::from_millis(1)).await;
        for active in [&keeper, &last] {
            assert_eq!(active.health().state, LeaseState::EstimateLapsed);
            assert_eq!(active.health().remaining_seconds, None);
            active.confirm_lapse(&speaker).await;
            assert_eq!(active.health().state, LeaseState::Expired);
            assert_eq!(active.health().remaining_seconds, Some(0));
        }
        let expired = LeaseKeeper::new(OWNER.into(), 60);
        expired.recover(&speaker).await.unwrap();
        assert_eq!(expired.generation(), None);
        assert_eq!(expired.health().state, LeaseState::None);
    }

    struct LostRenewal {
        inner: RestartLoopSpeaker,
        before_apply: Option<tokio::sync::Notify>,
        release: tokio::sync::Notify,
        read_delay: Duration,
    }

    impl LostRenewal {
        fn new() -> Self {
            Self {
                inner: RestartLoopSpeaker {
                    owner: OWNER.into(),
                    generation: LeaseGeneration {
                        incarnation: 7,
                        sequence: 1,
                    },
                    deadline: Mutex::new(Some(Instant::now() + Duration::from_secs(180))),
                    renewals: std::sync::atomic::AtomicUsize::new(0),
                    renewed: tokio::sync::Notify::new(),
                },
                before_apply: None,
                release: tokio::sync::Notify::new(),
                read_delay: Duration::ZERO,
            }
        }
    }

    #[async_trait::async_trait]
    impl InjectionLeases for LostRenewal {
        async fn incarnation(&self) -> Result<u64> {
            self.inner.incarnation().await
        }

        async fn observe_lease(&self, owner: &str) -> Result<Option<LeaseObservation>> {
            let sample = self.inner.observe_lease(owner).await?;
            if !self.read_delay.is_zero() {
                tokio::time::advance(self.read_delay).await;
            }
            Ok(sample)
        }

        async fn renew_lease(
            &self,
            owner: &str,
            generation: LeaseGeneration,
            seconds: u32,
        ) -> Result<bool> {
            if let Some(gate) = &self.before_apply {
                gate.notified().await;
            }
            assert!(self.inner.renew_lease(owner, generation, seconds).await?);
            self.release.notified().await;
            Err(PrefixdError::Internal("reply lost".into()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn adoption_charges_the_owner_read_delay() {
        let mut speaker = LostRenewal::new();
        speaker.read_delay = Duration::from_secs(5);
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        assert_eq!(keeper.health().remaining_seconds, Some(175));
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
        tokio::time::advance(Duration::from_secs(35)).await;
        assert!(keeper.renewal_overdue());
    }

    #[tokio::test(start_paused = true)]
    async fn ambiguous_renewal_after_long_adoption_must_not_overstate() {
        let speaker = LostRenewal::new();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
        speaker.release.notify_one();
        keeper.renew_once(&speaker).await;
        let speaker_left = speaker
            .observe_lease(OWNER)
            .await
            .unwrap()
            .unwrap()
            .remaining_ms
            / 1000;
        let local_left = keeper.health().remaining_seconds.unwrap();
        assert!(
            local_left <= u64::from(speaker_left),
            "local {local_left}s > speaker {speaker_left}s"
        );
        assert_eq!(keeper.health().state, LeaseState::RenewalFailing);
    }

    #[tokio::test(start_paused = true)]
    async fn add_joins_the_shortened_deadline_before_the_renewal_reply() {
        let speaker = LostRenewal::new();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
        let mut renewal = std::pin::pin!(keeper.renew_once(&speaker));
        tokio::select! {
            _ = speaker.inner.renewed.notified() => {}
            _ = &mut renewal => panic!("renewal finished before its reply was released"),
        }
        keeper.observe_add(speaker.inner.generation);
        assert_eq!(keeper.health().remaining_seconds, Some(60));
        tokio::time::advance(Duration::from_secs(5)).await;
        speaker.release.notify_one();
        renewal.await;
        assert_eq!(keeper.health().remaining_seconds, Some(55));
        assert_eq!(keeper.health().last_renewal_result, Some("error"));
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_renewal_cannot_extend_a_short_adoption() {
        let speaker = LostRenewal::new();
        tokio::time::advance(Duration::from_secs(150)).await;
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
        // The speaker accepts the renewal, but the controller never gets proof.
        keeper.renew_once(&speaker).await;
        assert_eq!(keeper.health().last_renewal_result, Some("error"));
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
    }

    #[tokio::test(start_paused = true)]
    async fn adoption_caps_failed_renewal_without_refreshing_overdue_age() {
        let speaker = FaultyBlackholes::default();
        let generation = speaker
            .announce_leased_blackhole(&route(), 300, crate::fence::fixture::auth())
            .await
            .unwrap()
            .0;
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
        speaker.fail_renewals.store(true, SeqCst);
        tokio::time::advance(Duration::from_secs(40)).await;
        keeper.renew_once(&speaker).await;
        assert!(keeper.renewal_overdue());
        assert_eq!(keeper.health().state, LeaseState::RenewalFailing);
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
        assert_eq!(keeper.health().remaining_seconds, None);
        keeper.observe_add(LeaseGeneration {
            sequence: generation.sequence + 1,
            ..generation
        });
        assert_eq!(keeper.health().remaining_seconds, Some(60));
    }

    #[tokio::test]
    async fn recovery_adopts_only_a_live_lease() {
        let speaker = crate::bgp::MockAnnouncer::new();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        assert_eq!(keeper.generation(), None);
        let generation = speaker
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap()
            .0;
        let restarted = LeaseKeeper::new(OWNER.into(), 60);
        restarted.recover(&speaker).await.unwrap();
        assert_eq!(restarted.generation(), Some(generation));
        assert_eq!(restarted.health().state, LeaseState::Live);
        // Re-adding joins the recovered lease: no second re-add.
        assert!(restarted.take_readd());
        restarted.observe_add(
            speaker
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        assert!(!restarted.take_readd());
    }

    /// A failed lease listing is an error, so configured leases refuse startup
    /// instead of starting without recovery.
    #[tokio::test]
    async fn recovery_propagates_a_failed_lease_read() {
        struct Failing;
        #[async_trait::async_trait]
        impl InjectionLeases for Failing {
            async fn incarnation(&self) -> Result<u64> {
                unreachable!()
            }
            async fn observe_lease(&self, _: &str) -> Result<Option<LeaseObservation>> {
                Err(PrefixdError::Internal("lease listing failed".into()))
            }
            async fn renew_lease(&self, _: &str, _: LeaseGeneration, _: u32) -> Result<bool> {
                unreachable!()
            }
        }
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        let error = keeper.recover(&Failing).await.unwrap_err().to_string();
        assert!(error.contains("lease listing failed"), "{error}");
        assert_eq!(keeper.generation(), None);
        assert_eq!(keeper.health().state, LeaseState::None);
    }

    /// A standby seeds the same bound from stored leased state and renews
    /// within it while the fence is inactive.
    #[tokio::test(start_paused = true)]
    async fn standby_seed_renews_within_stored_bound() {
        let repo = crate::db::MockRepository::new();
        let mut row = leased_rule(60);
        row.expires_at = Timestamp::now() + jiff::SignedDuration::from_secs(30);
        repo.insert_mitigation(&row).await.unwrap();
        let inner = std::sync::Arc::new(FaultyBlackholes::default());
        let fence = std::sync::Arc::new(crate::fence::ControllerFence::new(false));
        let fenced = crate::fence::FencedAnnouncer::new(inner.clone(), fence.clone());
        let keeper = LeaseKeeper::new(OWNER.into(), 60).with_fence(fence.clone());
        keeper.take_readd();
        keeper.observe_add(
            inner
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0,
        );
        seed(&keeper, &repo).await;
        let leases = fenced.injection_leases().unwrap();
        tokio::time::advance(Duration::from_secs(30)).await;
        keeper.renew_once(leases).await;
        assert_eq!(
            inner.renewals.load(SeqCst),
            1,
            "standby renews inside the stored bound"
        );
        tokio::time::advance(Duration::from_secs(61)).await;
        keeper.renew_once(leases).await;
        assert_eq!(inner.renewals.load(SeqCst), 1);
        let health = keeper.health();
        assert_eq!(health.renewal_stopped, Some("ttl_bound"));
        assert_eq!(health.state, LeaseState::Standby);
    }

    /// Startup seeding uses the same owner predicate as reconciliation: an
    /// unleased, dry-run or foreign row never raises the renewal bound.
    #[tokio::test]
    async fn startup_seed_ignores_rows_not_leased_by_this_owner() {
        let repo = crate::db::MockRepository::new();
        let mut unleased = leased_rule(300);
        unleased.action_params.injection_owner.clear();
        let mut dry_run = leased_rule(300);
        dry_run.origin_mode = Some(crate::config::OperationMode::DryRun);
        let mut foreign = leased_rule(300);
        foreign.action_params.injection_owner = "prefixd.pop-b.0123456789abcdef".into();
        for row in [&unleased, &dry_run, &foreign] {
            repo.insert_mitigation(row).await.unwrap();
        }
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        seed(&keeper, &repo).await;
        let observed = keeper
            .health()
            .renew_until
            .expect("the empty read records a bound");
        assert!(observed <= Timestamp::now());
        let mut leased = leased_rule(300);
        leased.expires_at = Timestamp::now() + jiff::SignedDuration::from_secs(120);
        repo.insert_mitigation(&leased).await.unwrap();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        seed(&keeper, &repo).await;
        assert_eq!(keeper.health().renew_until, Some(leased.expires_at));
    }

    /// A renewal of g1 in flight while an add adopts g2: g1's late refusal
    /// neither drops g2 nor requests a second re-add.
    #[tokio::test]
    async fn a_late_refusal_of_a_superseded_generation_keeps_the_new_one() {
        struct Gated {
            inner: crate::bgp::MockAnnouncer,
            entered: tokio::sync::Notify,
            release: tokio::sync::Notify,
        }
        #[async_trait::async_trait]
        impl InjectionLeases for Gated {
            async fn incarnation(&self) -> Result<u64> {
                self.inner.incarnation().await
            }
            async fn observe_lease(&self, owner: &str) -> Result<Option<LeaseObservation>> {
                self.inner.observe_lease(owner).await
            }
            async fn renew_lease(
                &self,
                owner: &str,
                generation: LeaseGeneration,
                lease_seconds: u32,
            ) -> Result<bool> {
                self.entered.notify_one();
                self.release.notified().await;
                self.inner
                    .renew_lease(owner, generation, lease_seconds)
                    .await
            }
        }
        let speaker = Gated {
            inner: crate::bgp::MockAnnouncer::new(),
            entered: Default::default(),
            release: Default::default(),
        };
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.take_readd();
        let first = speaker
            .inner
            .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
            .await
            .unwrap()
            .0;
        keeper.observe_add(first);
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(10)));
        let readd = async {
            speaker.entered.notified().await;
            speaker.inner.expire_lease(OWNER).await;
            let next = speaker
                .inner
                .announce_leased_blackhole(&route(), 60, crate::fence::fixture::auth())
                .await
                .unwrap()
                .0;
            keeper.observe_add(next);
            assert!(keeper.take_readd(), "the changed generation re-adds once");
            speaker.release.notify_one();
            next
        };
        let ((), next) = tokio::join!(keeper.renew_once(&speaker), readd);
        assert_ne!(next, first);
        assert_eq!(keeper.generation(), Some(next));
        assert_eq!(keeper.health().state, LeaseState::Live);
        assert!(!keeper.take_readd());
    }
}
