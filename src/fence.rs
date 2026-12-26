//! Controller fence (ADR 042): at most one active controller per owner.
//!
//! The lifecycle mutex is in-process, so a PostgreSQL session advisory lock held
//! on one dedicated connection decides which process may mutate the speaker.
//! Without the lock a controller stays in standby: it runs no scheduler work,
//! sends no speaker mutation and refuses mutation requests.

use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use tokio::sync::watch;

use crate::bgp::{
    AddAuth, AddOutcome, BlackholeInventory, BlackholeRoute, BlackholeRouteRead, BlackholeSpeaker,
    DaemonHealthObserver, ExportObserver, FlowSpecAnnouncer, FlowSpecMatchSupport, FlowSpecReader,
    FlowSpecWriter, InjectionLeases, LeaseGeneration, LeaseObservation, PeerObserver,
};
use crate::config::Inventory;
use crate::db::RepositoryTrait;
use crate::domain::{FlowSpecNlri, FlowSpecRule};
use crate::error::{PrefixdError, Result};
use crate::state::warn_protection;

/// A standby controller retries the lock this often.
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// The holder checks its fence session this often, each check bounded by the same time.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// The whole ready record, with a COMMIT that waits for a slow disk.
const READY_RECORD_LIMIT: Duration = Duration::from_secs(15);

/// Server-side keepalives bound how long PostgreSQL keeps a crashed host's
/// session, and so its lock: about 10 s idle plus three 5 s probes. Keepalives
/// do not run while a reply is unacknowledged; the user timeout bounds that.
const FENCE_SESSION_SETUP: &str = "SELECT set_config('tcp_keepalives_idle', '10', false), \
     set_config('tcp_keepalives_interval', '5', false), \
     set_config('tcp_keepalives_count', '3', false), \
     set_config('tcp_user_timeout', '25000', false)";

/// First 8 bytes, big-endian, of SHA-256 over the fence tag and the owner.
/// Used with the single-bigint advisory lock form, which cannot overlap the
/// two-integer quota lock.
pub fn fence_lock_key(owner: &str) -> i64 {
    let digest = Sha256::new()
        .chain_update(b"prefixd-controller-fence\0")
        .chain_update(owner.as_bytes())
        .finalize();
    let mut key = [0; 8];
    key.copy_from_slice(&digest[..8]);
    i64::from_be_bytes(key)
}

/// The fence and the epoch some work read its inputs in, for a check right
/// before that work is committed.
pub type HeldEpoch<'a> = (&'a ControllerFence, u64);

/// Whether this process holds the fence, shared by the API, scheduler and speaker writer.
#[derive(Debug)]
pub struct ControllerFence {
    active: watch::Sender<bool>,
    /// The initial lock holder is active before it records readiness. Keep a
    /// permit for the lease worker even if it has not started waiting yet.
    pub(crate) ready_recorded: tokio::sync::Notify,
    /// Changed under the watch's write lock, read under its read lock.
    loss_epoch: AtomicU64,
    /// Monotonic start of this tenure, for first-sample monitoring grace.
    active_since: std::sync::Mutex<tokio::time::Instant>,
    #[cfg(test)]
    pub(crate) active_reads: AtomicUsize,
}

impl ControllerFence {
    /// `true` only for unfenced fixtures or after the lock was taken.
    pub fn new(active: bool) -> Self {
        Self {
            active: watch::Sender::new(active),
            ready_recorded: tokio::sync::Notify::new(),
            loss_epoch: AtomicU64::new(0),
            active_since: std::sync::Mutex::new(tokio::time::Instant::now()),
            #[cfg(test)]
            active_reads: AtomicUsize::new(0),
        }
    }

    pub fn is_active(&self) -> bool {
        #[cfg(test)]
        self.active_reads.fetch_add(1, Ordering::Relaxed);
        *self.active.borrow()
    }

    pub fn ensure_active(&self) -> Result<()> {
        if self.is_active() {
            Ok(())
        } else {
            Err(PrefixdError::Standby)
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.active.subscribe()
    }

    /// Keep the ownership state coherent with a synchronous observation read or publication.
    pub(crate) fn with_observation_epoch<T>(&self, observe: impl FnOnce(Option<u64>) -> T) -> T {
        let active = self.active.borrow();
        let epoch = (*active).then(|| self.loss_epoch.load(Ordering::Relaxed));
        let result = observe(epoch);
        drop(active);
        result
    }

    /// Read only inside `with_observation_epoch` while the fence is held.
    pub(crate) fn active_duration(&self) -> Duration {
        self.active_since.lock().unwrap().elapsed()
    }

    /// The epoch this ownership belongs to, for work that checks it again later.
    pub fn epoch(&self) -> Result<u64> {
        self.with_observation_epoch(|epoch| epoch)
            .ok_or(PrefixdError::Standby)
    }

    /// Refuses work from an earlier epoch. A controller that lost the fence and
    /// took it back passes [`Self::ensure_active`], but another controller may
    /// have changed what the work read.
    pub fn ensure_epoch(&self, epoch: u64) -> Result<()> {
        self.with_observation_epoch(|current| {
            if current == Some(epoch) {
                Ok(())
            } else {
                Err(PrefixdError::FenceLost)
            }
        })
    }

    pub(crate) fn set(&self, active: bool) {
        // Notify only on a transition, so the steady-state checks wake no one.
        if self.active.send_if_modified(|current| {
            crate::observability::metrics::CONTROLLER_FENCE_ACTIVE.set(f64::from(active));
            if *current == active {
                return false;
            }
            if active {
                *self.active_since.lock().unwrap() = tokio::time::Instant::now();
            } else {
                self.loss_epoch.fetch_add(1, Ordering::Relaxed);
            }
            *current = active;
            true
        }) {
            if active {
                tracing::info!("controller fence acquired; controller is active");
            } else {
                tracing::warn!("controller fence not held; controller is in standby");
            }
        }
    }
}

/// One ownership of the controller fence, taken before the first read that
/// selects a mutation and carried to every speaker call and commit it leads to.
/// Losing the fence ends it for good: a controller that takes the fence back
/// must begin a new turn and read again. Clone it only to move the same turn
/// into detached work.
#[derive(Clone)]
pub struct Turn {
    fence: Arc<ControllerFence>,
    epoch: u64,
}

impl ControllerFence {
    /// `Standby` without the fence.
    pub fn begin_turn(self: &Arc<Self>) -> Result<Turn> {
        Ok(Turn {
            epoch: self.epoch()?,
            fence: self.clone(),
        })
    }
}

impl Turn {
    /// `FenceLost` once the fence was lost, even if this controller holds it again.
    pub fn ensure(&self) -> Result<()> {
        self.fence.ensure_epoch(self.epoch)
    }

    /// For a request about to make its first write: `Standby` while another
    /// controller holds the fence, `FenceLost` if this one has taken it back.
    pub fn ensure_request(&self) -> Result<()> {
        self.fence.ensure_active()?;
        self.ensure()
    }

    /// Also refuses a turn of another fence, whose equal epoch proves nothing.
    pub fn ensure_for(&self, expected: &Arc<ControllerFence>) -> Result<()> {
        if !Arc::ptr_eq(&self.fence, expected) {
            return Err(PrefixdError::FenceLost);
        }
        self.ensure()
    }

    /// What to answer for a failed decision. A refusal read in a turn that
    /// ended is not this controller's to give, so it becomes `FenceLost`. A
    /// committed retirement, and an error that decided nothing, are kept.
    pub fn refuse(&self, error: PrefixdError) -> PrefixdError {
        if matches!(error, PrefixdError::RetiredAtAdmission(_))
            || crate::domain::EventOutcome::of_refusal(&error).is_none()
        {
            return error;
        }
        self.ensure().err().unwrap_or(error)
    }

    /// The fence epoch this turn belongs to.
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The same turn for a repository check before COMMIT.
    pub(crate) fn held(&self) -> HeldEpoch<'_> {
        (&self.fence, self.epoch)
    }

    /// Resolves once this turn has ended. It compares epochs, so a loss and
    /// regain between two polls still ends the turn.
    pub async fn lost(&self) {
        // Subscribe first: a loss after the check below wakes `changed`.
        let mut changes = self.fence.subscribe();
        while self.ensure().is_ok() {
            if changes.changed().await.is_err() {
                return;
            }
        }
    }
}

/// A standalone fence nothing takes away, for tests that are not about it.
#[cfg(test)]
pub(crate) mod fixture {
    use super::{ControllerFence, Turn};
    use crate::bgp::AddAuth;
    use std::sync::{Arc, LazyLock};

    static TURN: LazyLock<Turn> =
        LazyLock::new(|| Arc::new(ControllerFence::new(true)).begin_turn().unwrap());

    pub(crate) fn turn() -> &'static Turn {
        &TURN
    }

    pub(crate) fn fence() -> Arc<ControllerFence> {
        TURN.fence.clone()
    }

    /// An add whose mitigation has an hour left.
    pub(crate) fn auth() -> AddAuth<'static> {
        auth_in(turn())
    }

    pub(crate) fn auth_in(turn: &Turn) -> AddAuth<'_> {
        let expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        AddAuth::new(turn, expires_at, &crate::clock::SystemClock)
    }
}

async fn fence_session(options: &PgConnectOptions) -> Result<PgConnection> {
    let options = options.clone().application_name("prefixd-controller-fence");
    let mut connection = PgConnection::connect_with(&options).await?;
    sqlx::query(FENCE_SESSION_SETUP)
        .execute(&mut connection)
        .await?;
    Ok(connection)
}

/// Open a dedicated fence session outside the pool and try the lock once.
/// `None` means another session holds it.
pub async fn try_acquire(options: &PgConnectOptions, key: i64) -> Result<Option<PgConnection>> {
    let mut connection = fence_session(options).await?;
    let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(&mut connection)
        .await?;
    if held {
        return Ok(Some(connection));
    }
    let _ = connection.close().await;
    Ok(None)
}

/// One-shot maintenance takes the fence once and refuses while a controller holds
/// it. Closing the returned session releases the lock.
pub async fn acquire_for_maintenance(
    options: &PgConnectOptions,
    owner: &str,
) -> Result<PgConnection> {
    try_acquire(options, fence_lock_key(owner))
        .await?
        .ok_or_else(|| {
            PrefixdError::conflict(
                crate::error::ConflictCause::ActiveMitigation,
                format!("another controller holds the fence for owner {owner}; stop it first"),
            )
        })
}

// Driver text can include connection details or the offending row.
fn session_error(error: sqlx::Error, failed: &'static str) -> PrefixdError {
    let code = error.as_database_error().and_then(|db| db.code());
    let cause = match code.as_deref() {
        Some("25006") => "database is read-only",
        Some("42501") => "permission denied",
        Some("57014") => "statement canceled or timed out",
        Some("55P03") => "lock unavailable",
        Some("57P01") => "session terminated",
        Some("23514") => "check constraint violation",
        Some("42P01" | "42703") => "missing table or column",
        Some(_) => "database rejected statement",
        None => "fence connection or protocol error",
    };
    tracing::warn!(cause, sqlstate = code.as_deref(), "{failed}");
    PrefixdError::Config(format!("{failed}: {cause}"))
}

fn safelist_error(error: sqlx::Error) -> PrefixdError {
    session_error(error, "configured safelist import failed")
}

struct PendingSafelist {
    prefixes: Vec<String>,
    removals: Vec<i64>,
    repo: Arc<dyn RepositoryTrait>,
    inventory: Arc<Inventory>,
    startup: Option<Vec<ipnet::IpNet>>,
}

/// Import on the advisory-lock session itself. A separate pool connection
/// could keep writing after the fence session disappeared.
async fn import_safelist(
    connection: &mut PgConnection,
    prefixes: &[String],
    removals: Option<&[i64]>,
) -> Result<()> {
    if prefixes.is_empty() {
        return Ok(());
    }
    let import = async {
        let mut tx = connection.begin().await?;
        sqlx::query("SET LOCAL statement_timeout = '4s'")
            .execute(&mut *tx)
            .await?;
        if removals.is_some() {
            // Wait for in-flight deletes before taking the INSERT's snapshot.
            sqlx::query("LOCK TABLE safelist IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *tx)
                .await?;
        }
        // Multi-array unnest pads the initial owner's absent counts with NULL.
        sqlx::query(
            "INSERT INTO safelist (prefix, added_at, added_by, reason)
             SELECT DISTINCT prefix, now(), 'config', 'from prefixd.yaml'
             FROM unnest($1::text[], $2::bigint[]) AS configured(prefix, baseline)
             WHERE baseline IS NULL OR baseline = (
                 SELECT count(*) FROM audit_log
                 WHERE target_type = 'safelist' AND target_id = configured.prefix
                   AND action = 'safelist_remove')
             ON CONFLICT (prefix) DO UPDATE SET added_at = EXCLUDED.added_at,
                 added_by = EXCLUDED.added_by, reason = EXCLUDED.reason",
        )
        .bind(prefixes)
        .bind(removals)
        .execute(&mut *tx)
        .await?;
        crate::db::Repository::end_safelisted_attacks_on(&mut tx, prefixes).await?;
        tx.commit().await
    };
    tokio::time::timeout(POLL_INTERVAL, import)
        .await
        .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
        .map_err(safelist_error)
}

/// Record that this controller became ready, on the advisory-lock session for
/// the same reason as [`import_safelist`]. The row proves that a version got as
/// far as serving, so nothing may act as the active controller before it.
///
/// The statement has its own, shorter limit, so a locked table fails before
/// COMMIT is sent. If a COMMIT outlasts even the whole limit, the row can exist
/// although this fails: that claims too much rather than too little.
async fn record_ready(connection: &mut PgConnection, owner: &str) -> Result<()> {
    let record = async {
        let mut tx = connection.begin().await?;
        sqlx::query("SET LOCAL statement_timeout = '4s'")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO controller_ready (owner, version, ready_at) VALUES ($1, $2, now())
             ON CONFLICT (owner) DO UPDATE SET version = EXCLUDED.version,
                 ready_at = EXCLUDED.ready_at",
        )
        .bind(owner)
        .bind(env!("CARGO_PKG_VERSION"))
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    };
    tokio::time::timeout(READY_RECORD_LIMIT, record)
        .await
        .map_err(|_| PrefixdError::Config("controller ready record failed: timed out".into()))?
        .map_err(|error| session_error(error, "controller ready record failed"))
}

/// A controller whose start is not finished. It keeps the fence session it got,
/// but does not poll for one it did not get: a standby can take over only once
/// it can answer.
#[must_use = "the fence is neither watched nor polled for until `ready`"]
pub struct StartingController {
    fence: Arc<ControllerFence>,
    options: PgConnectOptions,
    owner: String,
    held: Option<PgConnection>,
    pending: Option<PendingSafelist>,
    poll: Duration,
    check: Duration,
}

impl StartingController {
    /// Call with the port open and the certificate loaded, before any request is
    /// answered and any task starts that writes to the database or changes
    /// routes. Lease renewal may already run: it does neither. The holder of the
    /// fence records that it is ready; a failure ends the start. A standby goes
    /// on without a record and writes it at its takeover. Returns the task that
    /// keeps or takes the fence.
    pub async fn ready(mut self) -> Result<tokio::task::JoinHandle<()>> {
        if let Some(connection) = self.held.as_mut() {
            record_ready(connection, &self.owner).await?;
            self.fence.ready_recorded.notify_one();
        }
        Ok(tokio::spawn(maintain(self)))
    }
}

/// Publish the first active tenure only after the configured exemptions
/// commit. Only a standby needs to retain a copy for its first promotion.
pub async fn start_controller(
    options: PgConnectOptions,
    owner: &str,
    prefixes: &[String],
    repo: Arc<dyn RepositoryTrait>,
    inventory: Arc<Inventory>,
    poll: Duration,
    check: Duration,
) -> Result<(Arc<ControllerFence>, StartingController)> {
    for prefix in prefixes {
        crate::config::parse_safelist_prefix(prefix)
            .map_err(|error| PrefixdError::Config(format!("configured safelist: {error}")))?;
    }
    let mut connection = fence_session(&options).await?;
    // Snapshot committed removals at the lock attempt, not at a later poll.
    // Audit timestamps use the deleting controller's clock before COMMIT.
    let attempt = sqlx::query_as::<_, (bool, Vec<i64>)>(
        "WITH attempt AS (SELECT pg_try_advisory_lock($1) AS held)
         SELECT held, CASE WHEN held THEN '{}'::bigint[] ELSE ARRAY(
             SELECT (SELECT count(*) FROM audit_log
                     WHERE target_type = 'safelist' AND target_id = configured.prefix
                       AND action = 'safelist_remove')
             FROM unnest($2::text[]) WITH ORDINALITY AS configured(prefix, n)
             ORDER BY n) END FROM attempt",
    )
    .bind(fence_lock_key(owner))
    .bind(prefixes)
    .fetch_one(&mut connection);
    let (acquired, removals) = tokio::time::timeout(POLL_INTERVAL, attempt)
        .await
        .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
        .map_err(safelist_error)?;
    let held = if acquired {
        import_safelist(&mut connection, prefixes, None).await?;
        Some(connection)
    } else {
        let _ = connection.close().await;
        None
    };
    let startup = warn_protection(
        repo.clone(),
        inventory.clone(),
        None,
        crate::bgp::GUARDED_RPC_DEADLINE,
    )
    .await;
    let pending = (!acquired && !prefixes.is_empty()).then(|| PendingSafelist {
        prefixes: prefixes.to_vec(),
        removals,
        repo,
        inventory,
        startup,
    });
    let fence = Arc::new(ControllerFence::new(held.is_some()));
    let starting = StartingController {
        fence: fence.clone(),
        options,
        owner: owner.to_owned(),
        held,
        pending,
        poll,
        check,
    };
    Ok((fence, starting))
}

// Process exit closes the session and releases the lock, so a graceful
// drain stays fenced. An RPC already in flight runs to its own deadline.
async fn maintain(starting: StartingController) {
    let StartingController {
        fence,
        options,
        owner,
        mut held,
        mut pending,
        poll,
        check,
    } = starting;
    let key = fence_lock_key(&owner);
    loop {
        fence.set(held.is_some());
        match held.as_mut() {
            Some(connection) => {
                tokio::time::sleep(check).await;
                let probe = sqlx::query("SELECT 1").execute(&mut *connection);
                if !matches!(tokio::time::timeout(check, probe).await, Ok(Ok(_))) {
                    tracing::warn!("controller fence session check failed; the lock may be lost");
                    held = None;
                }
            }
            None => {
                tokio::time::sleep(poll).await;
                held = match tokio::time::timeout(poll, try_acquire(&options, key)).await {
                    Ok(Ok(Some(mut connection))) => {
                        if let Some(list) = pending.take() {
                            if let Err(error) = import_safelist(
                                &mut connection,
                                &list.prefixes,
                                Some(&list.removals),
                            )
                            .await
                            {
                                tracing::warn!(%error, "remaining in standby after safelist failure");
                                pending = Some(list);
                                continue;
                            }
                            warn_protection(
                                list.repo,
                                list.inventory,
                                list.startup,
                                // Bounded reads reserve 500 ms for connection release.
                                Duration::from_millis(750),
                            )
                            .await;
                        }
                        if let Err(error) = record_ready(&mut connection, &owner).await {
                            tracing::warn!(%error, "remaining in standby without a ready record");
                            continue;
                        }
                        fence.ready_recorded.notify_one();
                        Some(connection)
                    }
                    Ok(Ok(None)) => None,
                    Ok(Err(error)) => {
                        tracing::warn!(error = %error, "controller fence acquisition failed");
                        None
                    }
                    Err(_) => {
                        tracing::warn!("controller fence acquisition timed out");
                        None
                    }
                };
            }
        }
    }
}

/// Refuses a mutation whose turn ended, or belongs to another fence, before any
/// preparatory work. The backend checks the turn again at each attempt.
/// Reads and observations pass through, so standby health stays observable.
pub struct FencedAnnouncer {
    inner: Arc<dyn FlowSpecAnnouncer>,
    fence: Arc<ControllerFence>,
}

impl FencedAnnouncer {
    pub fn new(inner: Arc<dyn FlowSpecAnnouncer>, fence: Arc<ControllerFence>) -> Self {
        Self { inner, fence }
    }
}

#[async_trait]
impl FlowSpecWriter for FencedAnnouncer {
    fn register_scope(&self, scope: Option<&crate::domain::VpnFlowSpecIdentity>) -> Result<()> {
        self.inner.register_scope(scope)
    }

    fn matches_nlri(&self, left: &FlowSpecNlri, right: &FlowSpecNlri) -> Result<bool> {
        self.inner.matches_nlri(left, right)
    }

    async fn announce(&self, rule: &FlowSpecRule, auth: AddAuth<'_>) -> Result<()> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner.announce(rule, auth).await
    }

    async fn announce_leased(
        &self,
        rule: &FlowSpecRule,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<LeaseGeneration> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner.announce_leased(rule, lease_seconds, auth).await
    }

    async fn withdraw(&self, rule: &FlowSpecRule, turn: &Turn) -> Result<()> {
        turn.ensure_for(&self.fence)?;
        self.inner.withdraw(rule, turn).await
    }

    // The bounded variants forward to the inner speaker's own overrides; the
    // trait defaults would wrap the inner retrying path instead.
    async fn announce_bounded(&self, rule: &FlowSpecRule, auth: AddAuth<'_>) -> Result<()> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner.announce_bounded(rule, auth).await
    }

    async fn announce_leased_bounded(
        &self,
        rule: &FlowSpecRule,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<LeaseGeneration> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner
            .announce_leased_bounded(rule, lease_seconds, auth)
            .await
    }

    async fn withdraw_bounded(&self, rule: &FlowSpecRule, turn: &Turn) -> Result<()> {
        turn.ensure_for(&self.fence)?;
        self.inner.withdraw_bounded(rule, turn).await
    }
}

impl FlowSpecAnnouncer for FencedAnnouncer {
    fn guarded_flowspec(&self) -> Option<&dyn crate::bgp::GuardedFlowSpecSpeaker> {
        self.inner
            .guarded_flowspec()
            .map(|_| self as &dyn crate::bgp::GuardedFlowSpecSpeaker)
    }
    fn backend(&self) -> &'static str {
        self.inner.backend()
    }

    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        self.inner.reader()
    }

    fn daemon_health_observer(&self) -> Option<&dyn DaemonHealthObserver> {
        self.inner.daemon_health_observer()
    }

    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        self.inner.peer_observer()
    }

    /// Read-only, so not fenced: a standby controller may still observe.
    fn export_observer(&self) -> Option<&dyn ExportObserver> {
        self.inner.export_observer()
    }

    fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
        self.inner.flowspec_export_observer()
    }

    /// The wrapper must not fall back to the trait default, which supports nothing.
    fn match_support(&self) -> FlowSpecMatchSupport {
        self.inner.match_support()
    }

    /// Never the inner handle: blackhole writes go through the fence too.
    fn blackhole(&self) -> Option<&dyn BlackholeSpeaker> {
        self.inner
            .blackhole()
            .map(|_| self as &dyn BlackholeSpeaker)
    }

    /// Never the inner handle, so leased adds stay behind the fence. Renewal
    /// is deliberately not fenced (see `renew_lease`).
    fn injection_leases(&self) -> Option<&dyn InjectionLeases> {
        self.inner
            .injection_leases()
            .map(|_| self as &dyn InjectionLeases)
    }
}

/// Every guarded mutation checks its turn before the RPC: a stale turn gets
/// `FenceLost` and nothing is sent, because a stale window could recreate a
/// withdrawn rule or shorten a newer window's lease. There is no check after
/// the call. An RPC already sent when the fence is lost may still land, and
/// discarding its result would hide that: the delete names the exact rule and
/// revision and is idempotent, the withdrawal row stays durably `Withdrawing`,
/// and a window is time-bounded, so reconciliation settles it from the durable
/// row. Callers re-check their epoch after each call. Reading is side-effect
/// free, and ordinary lease renewal is unfenced by design.
#[async_trait]
impl crate::bgp::GuardedFlowSpecSpeaker for FencedAnnouncer {
    async fn issue_window(
        &self,
        owner: &str,
        seconds: u32,
        turn: &Turn,
    ) -> Result<crate::bgp::IssuedWindow> {
        turn.ensure_for(&self.fence)?;
        self.inner
            .guarded_flowspec()
            .ok_or_else(|| PrefixdError::Config("guarded FlowSpec unsupported".into()))?
            .issue_window(owner, seconds, turn)
            .await
    }
    async fn add_guarded(
        &self,
        rule: &crate::bgp::GuardedRule,
        window: crate::bgp::GuardedStamp,
        seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<crate::bgp::GuardedStamp> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner
            .guarded_flowspec()
            .ok_or_else(|| PrefixdError::Config("guarded FlowSpec unsupported".into()))?
            .add_guarded(rule, window, seconds, auth)
            .await
    }
    async fn renew_guarded(
        &self,
        owner: &str,
        generation: crate::bgp::GuardedStamp,
        window: crate::bgp::GuardedStamp,
        seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<u32> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner
            .guarded_flowspec()
            .ok_or_else(|| PrefixdError::Config("guarded FlowSpec unsupported".into()))?
            .renew_guarded(owner, generation, window, seconds, auth)
            .await
    }
    async fn delete_guarded(&self, rule: &crate::bgp::GuardedRule, turn: &Turn) -> Result<()> {
        turn.ensure_for(&self.fence)?;
        self.inner
            .guarded_flowspec()
            .ok_or_else(|| PrefixdError::Config("guarded FlowSpec unsupported".into()))?
            .delete_guarded(rule, turn)
            .await
    }
    async fn guarded_inventory(&self) -> Result<crate::bgp::GuardedInventory> {
        self.inner
            .guarded_flowspec()
            .ok_or_else(|| PrefixdError::Config("guarded FlowSpec unsupported".into()))?
            .guarded_inventory()
            .await
    }
}

impl FencedAnnouncer {
    fn inner_blackhole(&self) -> Result<&dyn BlackholeSpeaker> {
        self.inner.blackhole().ok_or_else(|| {
            PrefixdError::Internal("speaker does not support blackhole routes".into())
        })
    }

    fn inner_leases(&self) -> Result<&dyn InjectionLeases> {
        self.inner.injection_leases().ok_or_else(|| {
            PrefixdError::Internal("speaker does not support injection leases".into())
        })
    }
}

#[async_trait]
impl InjectionLeases for FencedAnnouncer {
    async fn incarnation(&self) -> Result<u64> {
        self.inner_leases()?.incarnation().await
    }

    async fn observe_lease(&self, owner: &str) -> Result<Option<LeaseObservation>> {
        self.inner_leases()?.observe_lease(owner).await
    }

    /// Not fenced: renewal only extends what this owner already holds and can
    /// never add or resurrect anything, and a second process with the same owner
    /// renewing is harmless. Gating it on the fence would tie it to the database,
    /// so an outage longer than the lease would drop every leased route even
    /// inside its TTL. The keeper's TTL bound, from the last successful read,
    /// stops renewal once an outage outlasts every leased TTL (ADR 003).
    async fn renew_lease(
        &self,
        owner: &str,
        generation: LeaseGeneration,
        lease_seconds: u32,
    ) -> Result<bool> {
        self.inner_leases()?
            .renew_lease(owner, generation, lease_seconds)
            .await
    }
}

#[async_trait]
impl BlackholeSpeaker for FencedAnnouncer {
    async fn announce_blackhole(
        &self,
        route: &BlackholeRoute,
        auth: AddAuth<'_>,
    ) -> Result<AddOutcome> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner_blackhole()?
            .announce_blackhole(route, auth)
            .await
    }

    async fn announce_leased_blackhole(
        &self,
        route: &BlackholeRoute,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<(LeaseGeneration, AddOutcome)> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner_blackhole()?
            .announce_leased_blackhole(route, lease_seconds, auth)
            .await
    }

    async fn withdraw_blackhole(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        turn: &Turn,
    ) -> Result<()> {
        turn.ensure_for(&self.fence)?;
        self.inner_blackhole()?
            .withdraw_blackhole(prefix, owner, turn)
            .await
    }

    async fn announce_blackhole_bounded(
        &self,
        route: &BlackholeRoute,
        auth: AddAuth<'_>,
    ) -> Result<AddOutcome> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner_blackhole()?
            .announce_blackhole_bounded(route, auth)
            .await
    }

    async fn announce_leased_blackhole_bounded(
        &self,
        route: &BlackholeRoute,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<(LeaseGeneration, AddOutcome)> {
        auth.turn().ensure_for(&self.fence)?;
        self.inner_blackhole()?
            .announce_leased_blackhole_bounded(route, lease_seconds, auth)
            .await
    }

    async fn withdraw_blackhole_bounded(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        turn: &Turn,
    ) -> Result<()> {
        turn.ensure_for(&self.fence)?;
        self.inner_blackhole()?
            .withdraw_blackhole_bounded(prefix, owner, turn)
            .await
    }

    async fn list_blackholes(&self) -> Result<BlackholeInventory> {
        self.inner_blackhole()?.list_blackholes().await
    }

    async fn read_blackhole(&self, route: &BlackholeRoute) -> Result<BlackholeRouteRead> {
        self.inner_blackhole()?.read_blackhole(route).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn observation_epoch_detects_a_coalesced_loss_and_regain() {
        let fence = ControllerFence::new(true);
        let mut subscriber = fence.subscribe();
        assert_eq!(fence.with_observation_epoch(|epoch| epoch), Some(0));
        fence.set(false);
        assert_eq!(fence.with_observation_epoch(|epoch| epoch), None);
        fence.set(false);
        fence.set(true);
        // The public boolean subscription remains unchanged and may coalesce transitions.
        subscriber.changed().await.unwrap();
        assert!(*subscriber.borrow_and_update());
        assert_eq!(fence.with_observation_epoch(|epoch| epoch), Some(1));
        fence.set(true);
        assert_eq!(fence.with_observation_epoch(|epoch| epoch), Some(1));
    }

    /// A turn ends with the fence it was begun on and never comes back, whether
    /// the loss came before anyone waited, during the wait, or was already over
    /// when the waiter looked.
    #[tokio::test]
    async fn a_turn_ends_at_the_first_loss_whenever_it_is_seen() {
        use futures_util::FutureExt as _;
        for regained in [false, true] {
            let fence = Arc::new(ControllerFence::new(true));
            let turn = fence.begin_turn().unwrap();
            let mut waiting = Box::pin(turn.lost());
            assert!(futures_util::poll!(&mut waiting).is_pending());
            // Taking a held fence again is no loss.
            fence.set(true);
            assert!(futures_util::poll!(&mut waiting).is_pending());
            turn.ensure().unwrap();
            turn.ensure_for(&fence).unwrap();

            fence.set(false);
            fence.set(regained);
            assert!(futures_util::poll!(&mut waiting).is_ready());
            assert!(matches!(turn.ensure(), Err(PrefixdError::FenceLost)));
            assert!(matches!(
                turn.ensure_for(&fence),
                Err(PrefixdError::FenceLost)
            ));
            // Nothing changes any more, so only the check itself can end this.
            assert!(turn.lost().now_or_never().is_some());
            assert!(turn.clone().lost().now_or_never().is_some());
            assert_eq!(fence.begin_turn().is_ok(), regained);
            if regained {
                fence.begin_turn().unwrap().ensure().unwrap();
            }
        }
    }

    #[test]
    fn fence_lock_key_is_pinned() {
        assert_eq!(
            fence_lock_key("prefixd.fra1.6bec5166e567c666"),
            -5_384_075_860_891_307_361
        );
        assert_eq!(
            fence_lock_key(&format!("prefixd.{}.adb02dd5cde4b473", "x".repeat(39))),
            -6_037_144_351_760_232_306
        );
    }

    #[tokio::test]
    async fn standby_writer_sends_no_rpc_but_still_reads() {
        let inner = Arc::new(crate::bgp::MockAnnouncer::new());
        let fence = Arc::new(ControllerFence::new(true));
        let old = fence.begin_turn().unwrap();
        fence.set(false);
        let writer = FencedAnnouncer::new(inner.clone(), fence.clone());
        let rule = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: "192.0.2.1/32".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            crate::domain::FlowSpecAction::discard(),
        );
        assert!(matches!(
            writer.announce(&rule, fixture::auth_in(&old)).await,
            Err(PrefixdError::FenceLost)
        ));
        assert!(matches!(
            writer.withdraw(&rule, &old).await,
            Err(PrefixdError::FenceLost)
        ));
        assert_eq!(inner.announced_count().await, 0);
        assert!(writer.reader().is_some() && writer.peer_observer().is_some());
        assert_eq!(writer.match_support(), FlowSpecMatchSupport::ALL);
        fence.set(true);
        // Holding the fence again does not revive work from before the loss.
        assert!(matches!(
            writer.announce(&rule, fixture::auth_in(&old)).await,
            Err(PrefixdError::FenceLost)
        ));
        assert_eq!(inner.announced_count().await, 0);
        let fresh = fence.begin_turn().unwrap();
        writer
            .announce(&rule, fixture::auth_in(&fresh))
            .await
            .unwrap();
        assert_eq!(inner.announced_count().await, 1);
    }

    #[tokio::test]
    async fn standby_blackhole_writes_send_no_rpc_but_still_read() {
        let inner = Arc::new(crate::bgp::MockAnnouncer::new());
        let fence = Arc::new(ControllerFence::new(true));
        let turn = fence.begin_turn().unwrap();
        fence.set(false);
        let writer = FencedAnnouncer::new(inner.clone(), fence.clone());
        let fenced = writer.blackhole().expect("capability passes through");
        assert!((&writer as &dyn FlowSpecAnnouncer).capabilities().blackhole);
        // The handle is the fenced wrapper, never the inner speaker's.
        assert!(std::ptr::addr_eq(
            fenced as *const dyn BlackholeSpeaker,
            &writer as *const FencedAnnouncer
        ));
        let route = BlackholeRoute::new(
            "192.0.2.1/32".parse().unwrap(),
            "192.0.2.66".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap();
        let stored = || async { inner.list_blackholes().await.unwrap().routes.len() };
        assert!(matches!(
            fenced
                .announce_blackhole(&route, fixture::auth_in(&turn))
                .await,
            Err(PrefixdError::FenceLost)
        ));
        assert_eq!(stored().await, 0, "standby announce reached the speaker");
        fence.set(true);
        let turn = fence.begin_turn().unwrap();
        fenced
            .announce_blackhole(&route, fixture::auth_in(&turn))
            .await
            .unwrap();
        assert_eq!(stored().await, 1);
        fence.set(false);
        assert!(matches!(
            fenced.withdraw_blackhole(&route.prefix(), "", &turn).await,
            Err(PrefixdError::FenceLost)
        ));
        assert_eq!(stored().await, 1, "standby withdraw reached the speaker");
        // Reads stay available in standby.
        assert_eq!(fenced.list_blackholes().await.unwrap().routes.len(), 1);
        // Leased adds and renewals are mutations; the lease probe is a read.
        let leased = BlackholeRoute::new(
            "192.0.2.2/32".parse().unwrap(),
            "192.0.2.66".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap()
        .with_owner("prefixd.test.0000000000000000");
        assert!(matches!(
            fenced
                .announce_leased_blackhole(&leased, 60, fixture::auth_in(&turn))
                .await,
            Err(PrefixdError::FenceLost)
        ));
        let leases = writer
            .injection_leases()
            .expect("lease capability passes through");
        assert_eq!(leases.observe_lease(leased.owner()).await.unwrap(), None);
        assert!(
            (&writer as &dyn FlowSpecAnnouncer)
                .capabilities()
                .blackhole_lease
        );
        fence.set(true);
        let turn = fence.begin_turn().unwrap();
        let generation = fenced
            .announce_leased_blackhole(&leased, 60, fixture::auth_in(&turn))
            .await
            .unwrap()
            .0;
        // Renewal is not a fenced mutation: standby, or a database outage that
        // forces it, must not drop the leased routes.
        fence.set(false);
        assert!(
            leases
                .renew_lease(leased.owner(), generation, 60)
                .await
                .unwrap()
        );
        fence.set(true);
        assert!(
            leases
                .renew_lease(leased.owner(), generation, 60)
                .await
                .unwrap()
        );
    }

    /// Records which inner path ran. The retrying path is mute, as a wedged
    /// daemon is; the bounded path answers inside the interactive deadline.
    #[derive(Default)]
    struct PathRecorder {
        durable: std::sync::atomic::AtomicUsize,
        bounded: std::sync::atomic::AtomicUsize,
    }

    impl PathRecorder {
        async fn durable(&self) -> PrefixdError {
            self.durable
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(90)).await;
            PrefixdError::Internal("retry budget spent".into())
        }

        async fn bounded(&self) -> PrefixdError {
            self.bounded
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(crate::bgp::GUARDED_RPC_DEADLINE).await;
            PrefixdError::Internal("one bounded attempt".into())
        }
    }

    #[async_trait]
    impl FlowSpecWriter for PathRecorder {
        async fn announce(&self, _: &FlowSpecRule, _auth: crate::bgp::AddAuth<'_>) -> Result<()> {
            Err(self.durable().await)
        }
        async fn announce_bounded(
            &self,
            _: &FlowSpecRule,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> Result<()> {
            Err(self.bounded().await)
        }
        async fn announce_leased(
            &self,
            _: &FlowSpecRule,
            _: u32,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> Result<LeaseGeneration> {
            Err(self.durable().await)
        }
        async fn announce_leased_bounded(
            &self,
            _: &FlowSpecRule,
            _: u32,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> Result<LeaseGeneration> {
            Err(self.bounded().await)
        }
        async fn withdraw(&self, _: &FlowSpecRule, _turn: &crate::fence::Turn) -> Result<()> {
            Err(self.durable().await)
        }
        async fn withdraw_bounded(
            &self,
            _: &FlowSpecRule,
            _turn: &crate::fence::Turn,
        ) -> Result<()> {
            Err(self.bounded().await)
        }
    }

    #[async_trait]
    impl BlackholeSpeaker for PathRecorder {
        async fn announce_blackhole(
            &self,
            _: &BlackholeRoute,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> Result<AddOutcome> {
            Err(self.durable().await)
        }
        async fn announce_blackhole_bounded(
            &self,
            _: &BlackholeRoute,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> Result<AddOutcome> {
            Err(self.bounded().await)
        }
        async fn announce_leased_blackhole(
            &self,
            _: &BlackholeRoute,
            _: u32,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> Result<(LeaseGeneration, AddOutcome)> {
            Err(self.durable().await)
        }
        async fn announce_leased_blackhole_bounded(
            &self,
            _: &BlackholeRoute,
            _: u32,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> Result<(LeaseGeneration, AddOutcome)> {
            Err(self.bounded().await)
        }
        async fn withdraw_blackhole(
            &self,
            _: &ipnet::IpNet,
            _: &str,
            _turn: &crate::fence::Turn,
        ) -> Result<()> {
            Err(self.durable().await)
        }
        async fn withdraw_blackhole_bounded(
            &self,
            _: &ipnet::IpNet,
            _: &str,
            _turn: &crate::fence::Turn,
        ) -> Result<()> {
            Err(self.bounded().await)
        }
        async fn list_blackholes(&self) -> Result<BlackholeInventory> {
            Ok(BlackholeInventory::default())
        }
        async fn read_blackhole(&self, _: &BlackholeRoute) -> Result<BlackholeRouteRead> {
            Ok(BlackholeRouteRead::Absent)
        }
    }

    impl FlowSpecAnnouncer for PathRecorder {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn blackhole(&self) -> Option<&dyn BlackholeSpeaker> {
            Some(self)
        }
    }

    #[derive(Default)]
    struct GuardedRecorder {
        issues: std::sync::atomic::AtomicUsize,
        adds: std::sync::atomic::AtomicUsize,
        renews: std::sync::atomic::AtomicUsize,
        deletes: std::sync::atomic::AtomicUsize,
        reads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl FlowSpecWriter for GuardedRecorder {
        async fn announce(&self, _: &FlowSpecRule, _: AddAuth<'_>) -> Result<()> {
            Err(PrefixdError::Internal("ordinary announce".into()))
        }
        async fn withdraw(&self, _: &FlowSpecRule, _: &Turn) -> Result<()> {
            Err(PrefixdError::Internal("ordinary withdraw".into()))
        }
    }

    impl FlowSpecAnnouncer for GuardedRecorder {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn guarded_flowspec(&self) -> Option<&dyn crate::bgp::GuardedFlowSpecSpeaker> {
            Some(self)
        }
    }

    #[async_trait]
    impl crate::bgp::GuardedFlowSpecSpeaker for GuardedRecorder {
        async fn issue_window(
            &self,
            _: &str,
            seconds: u32,
            _: &Turn,
        ) -> Result<crate::bgp::IssuedWindow> {
            self.issues
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(crate::bgp::IssuedWindow {
                stamp: crate::bgp::GuardedStamp {
                    incarnation: 1,
                    sequence: 1,
                },
                remaining_ms: seconds * 1000,
            })
        }
        async fn add_guarded(
            &self,
            _: &crate::bgp::GuardedRule,
            _: crate::bgp::GuardedStamp,
            _: u32,
            _: AddAuth<'_>,
        ) -> Result<crate::bgp::GuardedStamp> {
            self.adds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(crate::bgp::GuardedStamp {
                incarnation: 1,
                sequence: 1,
            })
        }
        async fn renew_guarded(
            &self,
            _: &str,
            _: crate::bgp::GuardedStamp,
            _: crate::bgp::GuardedStamp,
            _: u32,
            _: AddAuth<'_>,
        ) -> Result<u32> {
            self.renews
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(30_000)
        }
        async fn delete_guarded(&self, _: &crate::bgp::GuardedRule, _: &Turn) -> Result<()> {
            self.deletes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn guarded_inventory(&self) -> Result<crate::bgp::GuardedInventory> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Default::default())
        }
    }

    #[tokio::test]
    async fn guarded_mutations_refuse_a_stale_turn_before_any_rpc() {
        use std::sync::atomic::Ordering::SeqCst;
        let inner = Arc::new(GuardedRecorder::default());
        let fence = Arc::new(ControllerFence::new(true));
        let old = fence.begin_turn().unwrap();
        fence.set(false);
        fence.set(true);
        let writer = FencedAnnouncer::new(inner.clone(), fence.clone());
        let speaker = writer.guarded_flowspec().unwrap();
        let rule = crate::bgp::GuardedRule {
            nlri: FlowSpecNlri {
                dst_prefix: "192.0.2.1/32".into(),
                protocol: Some(6),
                dst_ports: vec![443],
                ..Default::default()
            },
            route_targets: vec![],
            target: Some("192.0.2.99".parse().unwrap()),
            redirect_route_target: None,
            owner: "prefixd.scrub.a".into(),
            revision: 1,
            export_community: None,
        };
        let stamp = crate::bgp::GuardedStamp {
            incarnation: 1,
            sequence: 1,
        };
        let stale = fixture::auth_in(&old);
        assert!(matches!(
            speaker.add_guarded(&rule, stamp, 30, stale).await,
            Err(PrefixdError::FenceLost)
        ));
        assert!(matches!(
            speaker
                .renew_guarded("prefixd.scrub.a", stamp, stamp, 30, stale)
                .await,
            Err(PrefixdError::FenceLost)
        ));
        let unrelated_fence = Arc::new(ControllerFence::new(true));
        unrelated_fence.set(false);
        unrelated_fence.set(true);
        let unrelated = unrelated_fence.begin_turn().unwrap();
        assert_eq!(unrelated.epoch, fence.epoch().unwrap());
        let auth = fixture::auth_in(&unrelated);
        assert!(matches!(
            speaker.add_guarded(&rule, stamp, 30, auth).await,
            Err(PrefixdError::FenceLost)
        ));
        assert!(matches!(
            speaker
                .renew_guarded("prefixd.scrub.a", stamp, stamp, 30, auth)
                .await,
            Err(PrefixdError::FenceLost)
        ));
        assert_eq!(
            inner.adds.load(SeqCst) + inner.renews.load(SeqCst),
            0,
            "no stale guarded add or renewal reached the inner speaker"
        );
        // These calls were selected in the old, ended turn: a loss and regain
        // must answer FenceLost, not Standby, and reach no RPC.
        assert!(matches!(
            speaker.issue_window("prefixd.scrub.a", 30, &old).await,
            Err(PrefixdError::FenceLost)
        ));
        assert!(matches!(
            speaker.delete_guarded(&rule, &old).await,
            Err(PrefixdError::FenceLost)
        ));
        assert_eq!(
            (inner.issues.load(SeqCst), inner.deletes.load(SeqCst)),
            (0, 0)
        );
        fence.set(false);
        speaker.guarded_inventory().await.unwrap();
        assert_eq!(inner.reads.load(SeqCst), 1, "reads stay available");

        fence.set(true);
        let fresh = fence.begin_turn().unwrap();
        speaker
            .issue_window("prefixd.scrub.a", 30, &fresh)
            .await
            .unwrap();
        speaker.delete_guarded(&rule, &fresh).await.unwrap();
        assert_eq!(
            (inner.issues.load(SeqCst), inner.deletes.load(SeqCst)),
            (1, 1)
        );
        let auth = fixture::auth_in(&fresh);
        speaker.add_guarded(&rule, stamp, 30, auth).await.unwrap();
        speaker
            .renew_guarded("prefixd.scrub.a", stamp, stamp, 30, auth)
            .await
            .unwrap();
        assert_eq!((inner.adds.load(SeqCst), inner.renews.load(SeqCst)), (1, 1));
    }

    /// Production wraps every backend in the fence, so the bounded variants must
    /// reach the backend's own bounded path, not the trait default around the
    /// retrying one, and must still refuse in standby without an RPC.
    #[tokio::test(start_paused = true)]
    async fn bounded_mutations_reach_the_inner_bounded_path_behind_the_fence() {
        use std::sync::atomic::Ordering::SeqCst;
        let inner = Arc::new(PathRecorder::default());
        let fence = Arc::new(ControllerFence::new(true));
        let old = fence.begin_turn().unwrap();
        fence.set(false);
        let writer = FencedAnnouncer::new(inner.clone(), fence.clone());
        let rule = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: "192.0.2.1/32".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            crate::domain::FlowSpecAction::discard(),
        );
        let route = BlackholeRoute::new(
            "192.0.2.1/32".parse().unwrap(),
            "192.0.2.66".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap();
        let prefix = route.prefix();
        let blackhole = writer.blackhole().unwrap();
        macro_rules! each_bounded {
            ($turn:expr) => {
                vec![
                    writer
                        .announce_bounded(&rule, fixture::auth_in($turn))
                        .await
                        .map(drop),
                    writer
                        .announce_leased_bounded(&rule, 60, fixture::auth_in($turn))
                        .await
                        .map(drop),
                    writer.withdraw_bounded(&rule, $turn).await,
                    blackhole
                        .announce_blackhole_bounded(&route, fixture::auth_in($turn))
                        .await
                        .map(drop),
                    blackhole
                        .announce_leased_blackhole_bounded(&route, 60, fixture::auth_in($turn))
                        .await
                        .map(drop),
                    blackhole
                        .withdraw_blackhole_bounded(&prefix, "", $turn)
                        .await,
                ]
            };
        }

        for result in each_bounded!(&old) {
            assert!(matches!(result, Err(PrefixdError::FenceLost)), "{result:?}");
        }
        fence.set(true);
        let fresh = fence.begin_turn().unwrap();
        // Another fence's live turn has no say here, not even at this epoch.
        let unrelated = Arc::new(ControllerFence::new(true));
        unrelated.set(false);
        unrelated.set(true);
        let unrelated = unrelated.begin_turn().unwrap();
        assert_eq!(unrelated.epoch, fresh.epoch);
        let mut refused = each_bounded!(&unrelated);
        let auth = || fixture::auth_in(&unrelated);
        refused.extend([
            writer.announce(&rule, auth()).await,
            writer.announce_leased(&rule, 60, auth()).await.map(drop),
            writer.withdraw(&rule, &unrelated).await,
            blackhole.announce_blackhole(&route, auth()).await.map(drop),
            blackhole
                .announce_leased_blackhole(&route, 60, auth())
                .await
                .map(drop),
            blackhole.withdraw_blackhole(&prefix, "", &unrelated).await,
        ]);
        assert_eq!(refused.len(), 12);
        for result in refused {
            assert!(matches!(result, Err(PrefixdError::FenceLost)), "{result:?}");
        }
        assert_eq!(inner.durable.load(SeqCst) + inner.bounded.load(SeqCst), 0);

        let started = tokio::time::Instant::now();
        let results = each_bounded!(&fresh);
        assert_eq!(results.len(), 6);
        assert!(results.iter().all(Result::is_err));
        assert_eq!(inner.bounded.load(SeqCst), 6, "one bounded attempt each");
        assert_eq!(inner.durable.load(SeqCst), 0, "the retrying path never ran");
        assert!(
            started.elapsed() <= 6 * crate::bgp::GUARDED_RPC_DEADLINE + Duration::from_millis(10),
            "{:?}",
            started.elapsed()
        );
    }
}
