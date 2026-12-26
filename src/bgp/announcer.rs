use async_trait::async_trait;
use std::time::Duration;

use jiff::Timestamp;
use tokio::time::Instant;

use crate::clock::Clock;
use crate::domain::{FlowSpecNlri, FlowSpecRule, VpnFlowSpecIdentity, canonical_ports};
use crate::error::{PrefixdError, Result};
use crate::fence::Turn;

/// Longest wait for a speaker call whose caller holds the lifecycle mutex,
/// whose result a guarded operation cannot proceed without, or that an
/// interactive operator read is waiting on. A wedged speaker
/// that accepts connections and never answers costs this deadline once, not a
/// retry budget; repair belongs to reconciliation.
pub const GUARDED_RPC_DEADLINE: Duration = Duration::from_secs(3);

/// Shared by the speaker decoder, diagnostic roster and CLI expectations.
pub(crate) fn valid_peer_interface(interface: &str) -> bool {
    !interface.is_empty()
        && !interface
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
}

/// How a mutation may spend time against the speaker, chosen by who is waiting.
///
/// Every intent this controller sends is durable, so a transient failure is
/// always repairable. The reconciler can retry within a mutation's deadline.
/// Interactive callers make one bounded attempt and leave repair to reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryPolicy {
    /// Up to three attempts sharing 30 s for a mutation. Ordinary reads
    /// retain their per-attempt deadlines.
    Durable,
    /// One attempt returning inside [`GUARDED_RPC_DEADLINE`].
    Bounded,
}

impl RetryPolicy {
    pub const fn attempts(self) -> u32 {
        match self {
            Self::Durable => 3,
            Self::Bounded => 1,
        }
    }

    pub const fn attempt_deadline(self) -> Duration {
        match self {
            Self::Durable => Duration::from_secs(30),
            Self::Bounded => GUARDED_RPC_DEADLINE,
        }
    }

    pub const fn is_bounded(self) -> bool {
        matches!(self, Self::Bounded)
    }
}

/// A timed-out add is ambiguous, so it is reported as unconfirmed rather than as
/// a refusal; durable intent and reconciliation repair it.
fn unconfirmed_add(operation: &str) -> crate::error::PrefixdError {
    crate::error::PrefixdError::BgpAnnouncementFailed(format!(
        "{operation} outcome unconfirmed after the {} s interactive deadline; reconciliation repairs from durable intent",
        GUARDED_RPC_DEADLINE.as_secs()
    ))
}

/// A timed-out delete stays a pending withdrawal exactly as its intent was recorded.
fn unconfirmed_withdrawal(operation: &str) -> crate::error::PrefixdError {
    crate::error::PrefixdError::BgpWithdrawalFailed(format!(
        "{operation} outcome unconfirmed after the {} s interactive deadline; reconciliation repairs from durable intent",
        GUARDED_RPC_DEADLINE.as_secs()
    ))
}

/// Tonic reports its local request timer as Cancelled with a typed cause.
/// A remote cancellation alone is not a deadline.
pub(super) fn rpc_timed_out(status: &tonic::Status) -> bool {
    use std::error::Error;
    let mut cause = status.source();
    while let Some(error) = cause {
        if error.is::<tonic::TimeoutExpired>() {
            return true;
        }
        cause = error.source();
    }
    status.code() == tonic::Code::DeadlineExceeded
}

/// Authority for one add: the turn that selected it and the expiry of the exact
/// row it announces. At or after that instant no attempt starts. Build it once
/// from the admitted or re-read row, never from configuration or a lease.
#[derive(Clone, Copy)]
pub struct AddAuth<'a> {
    turn: &'a Turn,
    expires_at: Timestamp,
    clock: &'a dyn Clock,
    cutoff: Option<Instant>,
}

impl<'a> AddAuth<'a> {
    /// `clock` is the one the caller selected the row with.
    pub fn new(turn: &'a Turn, expires_at: Timestamp, clock: &'a dyn Clock) -> Self {
        Self {
            turn,
            expires_at,
            clock,
            cutoff: None,
        }
    }

    pub(crate) fn with_cutoff(mut self, end: Instant) -> Self {
        self.cutoff = Some(end);
        self
    }

    fn bounded_end(self) -> Instant {
        let end = Instant::now() + GUARDED_RPC_DEADLINE;
        self.cutoff.map_or(end, |limit| end.min(limit))
    }

    fn timed_out(self, operation: &'static str) -> PrefixdError {
        if self.cutoff.is_some() {
            PrefixdError::BgpAddTimeout(operation)
        } else {
            unconfirmed_add(operation)
        }
    }

    /// The turn that selected this add, to check that it is of the right fence.
    pub fn turn(&self) -> &'a Turn {
        self.turn
    }

    /// Refuses an add whose turn ended or whose mitigation expired. Call it
    /// right before each attempt.
    pub fn ensure(&self) -> Result<()> {
        self.turn.ensure()?;
        if self.expires_at <= self.clock.now() {
            return Err(Stop::Expired.error(Mutation::Add(*self), "add", false));
        }
        Ok(())
    }
}

/// What one speaker mutation is allowed by. A delete has no expiry: an expired
/// rule still needs withdrawing.
#[derive(Clone, Copy)]
pub(crate) enum Mutation<'a> {
    Add(AddAuth<'a>),
    Delete(&'a Turn),
}

/// Why prefixd itself ended an attempt. Never a statement about the speaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    Lost,
    Expired,
    Budget,
}

impl Stop {
    /// `sent`: a mutation may have reached the speaker, so the outcome is
    /// unconfirmed. Before that, a lost turn is a clean `FenceLost`.
    pub(crate) fn error(self, mutation: Mutation<'_>, operation: &str, sent: bool) -> PrefixdError {
        let why = match self {
            Self::Lost if !sent => return PrefixdError::FenceLost,
            Self::Lost => "the controller fence was lost",
            Self::Expired => "the mitigation expired",
            Self::Budget => "the call ran out of time",
        };
        let message = if sent {
            format!(
                "{operation} outcome unconfirmed: {why}; reconciliation repairs from durable intent"
            )
        } else {
            format!("{operation} not sent: {why}")
        };
        match mutation {
            Mutation::Add(_) => PrefixdError::BgpAnnouncementFailed(message),
            Mutation::Delete(_) => PrefixdError::BgpWithdrawalFailed(message),
        }
    }
}

impl<'a> Mutation<'a> {
    pub(super) fn is_event_add(self) -> bool {
        matches!(self, Self::Add(auth) if auth.cutoff.is_some())
    }

    pub(crate) fn attempt_end(self, policy: RetryPolicy) -> Instant {
        if let (Self::Add(auth), RetryPolicy::Bounded) = (self, policy) {
            return auth.bounded_end();
        }
        Instant::now() + policy.attempt_deadline()
    }

    pub(crate) fn turn(&self) -> &'a Turn {
        match self {
            Self::Add(auth) => auth.turn,
            Self::Delete(turn) => turn,
        }
    }

    /// When an add's mitigation expires, as an instant no clock change moves.
    /// `None` for a delete, and for an expiry too far off for an `Instant`.
    fn lifetime_end(&self, now: Instant) -> std::result::Result<Option<Instant>, Stop> {
        let Self::Add(auth) = self else {
            return Ok(None);
        };
        let left = auth.expires_at - auth.clock.now();
        if left <= jiff::SignedDuration::ZERO {
            return Err(Stop::Expired);
        }
        Ok(std::time::Duration::try_from(left)
            .ok()
            .and_then(|left| now.checked_add(left)))
    }
}

/// The attempts of one logical mutation. Every wait ends when the turn is lost,
/// the mitigation expires or the policy's time runs out, whichever is first.
///
/// Canceling a call is not proof that it was not delivered: the channel can
/// already have taken it. So `may_have_sent` stays set for the whole call.
pub(crate) struct Attempts<'a> {
    mutation: Mutation<'a>,
    /// The earliest lifetime end seen. A clock stepping back never extends it.
    lifetime_end: Option<Instant>,
    may_have_sent: bool,
}

impl<'a> Attempts<'a> {
    pub(crate) fn new(mutation: Mutation<'a>) -> Self {
        Self {
            mutation,
            lifetime_end: None,
            may_have_sent: false,
        }
    }

    /// The instant an attempt allowed now must end by, at most `policy_end`.
    pub(crate) fn check(&mut self, policy_end: Instant) -> std::result::Result<Instant, Stop> {
        let now = Instant::now();
        self.mutation.turn().ensure().map_err(|_| Stop::Lost)?;
        let seen = self.mutation.lifetime_end(now)?;
        self.lifetime_end = self.lifetime_end.into_iter().chain(seen).min();
        if self.lifetime_end.is_some_and(|end| end <= now) {
            return Err(Stop::Expired);
        }
        if policy_end <= now {
            return Err(Stop::Budget);
        }
        Ok(self
            .lifetime_end
            .map_or(policy_end, |end| end.min(policy_end)))
    }

    /// The turn and the lifetime outrank a result that is ready with them. The
    /// policy's timer comes last, so a transport that reports its own timeout
    /// at that instant keeps its status. The work that lost the race is dropped
    /// here, which cancels a call the channel has queued.
    async fn race<T>(
        turn: &Turn,
        lifetime_end: Option<Instant>,
        policy_end: Instant,
        work: impl Future<Output = T>,
    ) -> std::result::Result<T, Stop> {
        tokio::select! {
            biased;
            () = turn.lost() => Err(Stop::Lost),
            () = tokio::time::sleep_until(lifetime_end.unwrap_or(policy_end)),
                if lifetime_end.is_some() => Err(Stop::Expired),
            done = work => Ok(done),
            () = tokio::time::sleep_until(policy_end) => Err(Stop::Budget),
        }
    }

    /// Only schedule and log a retry if the backoff leaves time to send.
    pub(super) fn backoff(
        &self,
        policy_end: Instant,
        delay: Duration,
    ) -> std::result::Result<tokio::time::Sleep, Stop> {
        let retry_at = Instant::now() + delay;
        if self
            .lifetime_end
            .is_some_and(|ttl| ttl <= policy_end && ttl <= retry_at)
        {
            return Err(Stop::Expired);
        }
        if retry_at >= policy_end {
            return Err(Stop::Budget);
        }
        Ok(tokio::time::sleep_until(retry_at))
    }

    /// Anything that sends no mutation: a client wait or a backoff.
    pub(crate) async fn prepare<T>(
        &mut self,
        policy_end: Instant,
        work: impl Future<Output = T>,
    ) -> std::result::Result<T, Stop> {
        self.check(policy_end)?;
        let turn = self.mutation.turn();
        let done = Self::race(turn, self.lifetime_end, policy_end, work).await?;
        self.check(policy_end).map(|_| done)
    }

    /// One mutation call. `call` gets the time left and must send at once: no
    /// await may come between the last check and its first poll.
    pub(crate) async fn send<T, F: Future<Output = T>>(
        &mut self,
        policy_end: Instant,
        call: impl FnOnce(Duration) -> F,
    ) -> std::result::Result<T, Stop> {
        self.check(policy_end)?;
        let (turn, lifetime_end) = (self.mutation.turn(), self.lifetime_end);
        let reply = Self::race(turn, lifetime_end, policy_end, async {
            let end = self.check(policy_end)?;
            self.may_have_sent = true;
            Ok(call(end.saturating_duration_since(Instant::now())).await)
        })
        .await??;
        // A reply that raced the end of the turn or lifetime confirms nothing.
        match self.check(policy_end) {
            Ok(_) | Err(Stop::Budget) => Ok(reply),
            Err(stop) => Err(stop),
        }
    }

    /// The error for a local stop when no earlier attempt left one to report.
    pub(crate) fn stopped(&self, stop: Stop, operation: &str) -> PrefixdError {
        stop.error(self.mutation, operation, self.may_have_sent)
    }
}

#[derive(Debug, Clone)]
pub struct PeerStatus {
    pub name: String,
    pub address: String,
    pub state: SessionState,
    /// Speaker-configured human description, when reported.
    pub description: Option<String>,
    /// Administrative or latch state reported by the backend.
    pub admin_state: PeerAdminState,
    /// Age of the current session in seconds, when the backend reports it.
    pub session_age_seconds: Option<f64>,
}

impl Default for PeerStatus {
    fn default() -> Self {
        Self {
            name: String::new(),
            address: String::new(),
            state: SessionState::Idle,
            description: None,
            admin_state: PeerAdminState::Enabled,
            session_age_seconds: None,
        }
    }
}

impl PeerStatus {
    pub fn is_admin_disabled(&self) -> bool {
        self.admin_state.is_admin_disabled()
    }

    /// Established and not held down by a latch or an unknown admin state.
    pub fn is_up(&self) -> bool {
        self.state.is_established() && self.admin_state.down_state_name().is_none()
    }

    /// State shown for an enabled peer that is not up.
    pub fn down_state(&self) -> &'static str {
        self.admin_state
            .down_state_name()
            .unwrap_or(match self.state {
                SessionState::Idle => "idle",
                SessionState::Connect => "connect",
                SessionState::Active => "active",
                SessionState::OpenSent => "opensent",
                SessionState::OpenConfirm => "openconfirm",
                SessionState::Established => "established",
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
pub enum PeerAdminState {
    Enabled,
    #[default]
    Unspecified,
    /// GoBGP does not distinguish the source of a disable.
    AdminDisabled,
    OperatorDisabled,
    ConfigAdminDown,
    MaxPrefixLatched,
    SessionCrashLatched,
    /// GoBGP prefix-count limit hold-down (`ADMIN_STATE_PFX_CT`).
    #[schema(rename = "pfx_ct")]
    PrefixCountLimit,
    /// The backend reported an admin state this controller does not know.
    #[schema(rename = "unknown")]
    AdminStateUnknown,
}

/// Bound a speaker-provided peer description for health responses.
pub(crate) fn bounded_peer_description(description: &str) -> Option<String> {
    (!description.is_empty()).then(|| description.chars().take(64).collect())
}

impl PeerAdminState {
    pub fn is_admin_disabled(self) -> bool {
        matches!(
            self,
            Self::AdminDisabled | Self::OperatorDisabled | Self::ConfigAdminDown
        )
    }

    /// Administrative observation, independent of the FSM and doctor reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Unspecified => "unspecified",
            Self::AdminDisabled => "admin_disabled",
            Self::OperatorDisabled => "operator_disabled",
            Self::ConfigAdminDown => "config_admin_down",
            Self::MaxPrefixLatched => "max_prefix_latched",
            Self::SessionCrashLatched => "session_crash_latched",
            Self::PrefixCountLimit => "pfx_ct",
            Self::AdminStateUnknown => "unknown",
        }
    }

    pub fn down_state_name(self) -> Option<&'static str> {
        match self {
            Self::MaxPrefixLatched | Self::SessionCrashLatched | Self::PrefixCountLimit => {
                Some(self.as_str())
            }
            Self::AdminStateUnknown => Some("admin_state_unknown"),
            Self::Enabled
            | Self::Unspecified
            | Self::AdminDisabled
            | Self::OperatorDisabled
            | Self::ConfigAdminDown => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
}

impl SessionState {
    pub fn is_established(&self) -> bool {
        matches!(self, Self::Established)
    }
}

impl std::fmt::Display for SessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Idle => write!(f, "idle"),
            Self::Connect => write!(f, "connect"),
            Self::Active => write!(f, "active"),
            Self::OpenSent => write!(f, "opensent"),
            Self::OpenConfirm => write!(f, "openconfirm"),
            Self::Established => write!(f, "established"),
        }
    }
}

/// Required mutation contract: announcement is an upsert and withdrawal is idempotent.
/// Implementations must make retrying the same request safe after an ambiguous response.
/// Success acknowledges the backend's local mutation stage, not router enforcement.
/// A backend checks the turn, and an add's expiry, immediately before each attempt.
#[async_trait]
pub trait FlowSpecWriter: Send + Sync {
    /// Register required inventory scope before the first read, including persisted intent.
    /// Refuses a backend that does not support scoped VPN FlowSpec before any RPC.
    fn register_scope(&self, scope: Option<&VpnFlowSpecIdentity>) -> Result<()> {
        require_global_scope("speaker", scope)
    }

    /// Whether both matches address the same backend-local route for upsert and delete.
    /// Writers that normalize match terms must use the same normalization here.
    fn matches_nlri(&self, left: &FlowSpecNlri, right: &FlowSpecNlri) -> Result<bool> {
        for nlri in [left, right] {
            if nlri.src_prefix.is_some() || nlri.scope.is_some() {
                nlri.validate().map_err(|error| {
                    crate::error::PrefixdError::BgpAnnouncementFailed(error.to_string())
                })?;
            }
        }
        let prefix = |nlri: &FlowSpecNlri| {
            if nlri.dst_prefix.is_empty() && nlri.scope.is_some() {
                return Ok(None);
            }
            nlri.dst_prefix
                .parse::<ipnet::IpNet>()
                .map(Some)
                .map_err(|_| {
                    crate::error::PrefixdError::BgpAnnouncementFailed(
                        "invalid destination prefix".into(),
                    )
                })
        };
        let source = |nlri: &FlowSpecNlri| {
            nlri.src_prefix
                .as_deref()
                .map(crate::domain::canonical_source_prefix)
                .transpose()
                .map_err(|error| {
                    crate::error::PrefixdError::BgpAnnouncementFailed(error.to_string())
                })
        };
        Ok(left.scope == right.scope
            && prefix(left)? == prefix(right)?
            && source(left)? == source(right)?
            && left.protocol == right.protocol
            && left.dst_ports == right.dst_ports
            // Source ports are an equality set; speakers read them back ascending.
            && canonical_ports(&left.src_ports) == canonical_ports(&right.src_ports)
            && left.fragment == right.fragment
            && left.packet_length == right.packet_length
            && left.tcp_flags == right.tcp_flags)
    }

    /// Unleased upsert; a rule with an owner is refused before any RPC.
    async fn announce(&self, rule: &FlowSpecRule, auth: AddAuth<'_>) -> Result<()>;
    /// One upsert attempt for a caller holding the lifecycle mutex. Backends
    /// override this to honor the budget inside their own retry loop; the default
    /// cancels the retrying call at the deadline.
    async fn announce_bounded(&self, rule: &FlowSpecRule, auth: AddAuth<'_>) -> Result<()> {
        tokio::time::timeout_at(auth.bounded_end(), self.announce(rule, auth))
            .await
            .map_err(|_| auth.timed_out("AddFlowSpec"))?
    }
    /// Leased upsert under the rule's owner, returning the owner's live
    /// generation (ADR 027). It never falls back to `announce`. Backends
    /// without the injection lease refuse it.
    async fn announce_leased(
        &self,
        _rule: &FlowSpecRule,
        _lease_seconds: u32,
        _auth: AddAuth<'_>,
    ) -> Result<LeaseGeneration> {
        Err(crate::error::PrefixdError::Config(
            "the speaker has no leased FlowSpec injection".into(),
        ))
    }
    /// One leased upsert attempt under the lifecycle mutex; see [`Self::announce_bounded`].
    async fn announce_leased_bounded(
        &self,
        rule: &FlowSpecRule,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<LeaseGeneration> {
        tokio::time::timeout_at(
            auth.bounded_end(),
            self.announce_leased(rule, lease_seconds, auth),
        )
        .await
        .map_err(|_| auth.timed_out("AddLeasedFlowSpec"))?
    }
    /// Idempotent delete; passes the rule's recorded owner where supported.
    async fn withdraw(&self, rule: &FlowSpecRule, turn: &Turn) -> Result<()>;
    /// One delete attempt for a caller holding the lifecycle mutex. A timeout
    /// leaves the withdrawal pending with its recorded intent unchanged.
    async fn withdraw_bounded(&self, rule: &FlowSpecRule, turn: &Turn) -> Result<()> {
        match tokio::time::timeout(GUARDED_RPC_DEADLINE, self.withdraw(rule, turn)).await {
            Ok(result) => result,
            Err(_) => Err(unconfirmed_withdrawal("DeleteFlowSpec")),
        }
    }
}

pub(crate) fn require_global_scope(
    backend: &'static str,
    scope: Option<&VpnFlowSpecIdentity>,
) -> Result<()> {
    match scope {
        Some(scope) => Err(crate::error::PrefixdError::UnsupportedFlowSpecScope {
            backend,
            family: scope.family.afi_safi(),
        }),
        None => Ok(()),
    }
}

/// Announcement policy must not prevent deletion of a historical routing key.
pub(crate) fn validate_add_scope(rule: &FlowSpecRule) -> Result<()> {
    use crate::domain::{ActionType, canonical_route_target};
    for action in &rule.actions {
        if action.action_type == ActionType::Mark
            && (rule.nlri.scope.is_none() || rule.nlri.dst_prefix.is_empty())
        {
            return Err(crate::error::PrefixdError::InvalidRequest(
                crate::domain::FlowSpecActionError::MarkRequiresVpnDestination.to_string(),
            ));
        }
    }
    match &rule.nlri.scope {
        Some(_) => {
            if rule.route_targets.is_empty() {
                return Err(crate::error::PrefixdError::InvalidRequest(
                    "VPN FlowSpec requires scope route targets".into(),
                ));
            }
            for target in &rule.route_targets {
                canonical_route_target(target).map_err(|error| {
                    crate::error::PrefixdError::InvalidRequest(error.to_string())
                })?;
            }
        }
        None if !rule.route_targets.is_empty() => {
            return Err(crate::error::PrefixdError::InvalidRequest(
                "global FlowSpec cannot carry scope route targets".into(),
            ));
        }
        None => {}
    }
    Ok(())
}

/// Complete local-rule observation; errors must never become an empty inventory.
/// GoBGP observes accepted local RIB state after import policy; rustbgpd observes
/// retained local injection intent. Neither view proves export or enforcement.
#[async_trait]
pub trait FlowSpecReader: Send + Sync {
    async fn list_active(&self) -> Result<Vec<FlowSpecRule>>;
}

/// One speaker observation's peer sessions and per-peer family scope.
/// `families` is keyed by [`PeerStatus::name`]; a missing entry means the
/// backend did not observe that peer's scope or negotiation.
#[derive(Debug, Clone, Default)]
pub struct DoctorPeers {
    pub sessions: Vec<PeerStatus>,
    pub families: std::collections::BTreeMap<String, PeerFamilies>,
}

/// Canonical FlowSpec families a peer is configured to negotiate and those
/// negotiated with it. `None` means that side was not observed; `Some` is the
/// authoritative set, which may be empty.
#[derive(Debug, Clone, Default)]
pub struct PeerFamilies {
    pub configured: Option<Vec<String>>,
    pub negotiated: Option<Vec<String>>,
}

#[async_trait]
pub trait PeerObserver: Send + Sync {
    async fn session_status(&self) -> Result<Vec<PeerStatus>>;

    /// Sessions and family scope from one observation for doctor. Backends
    /// that cannot read families leave the map empty, so that scope is unobserved.
    async fn doctor_peers(&self) -> Result<DoctorPeers> {
        Ok(DoctorPeers {
            sessions: self.session_status().await?,
            families: std::collections::BTreeMap::new(),
        })
    }
}

/// Process metadata observed from the speaker, independently of peer sessions.
#[derive(Debug, Clone)]
pub struct DaemonHealth {
    pub version: Option<String>,
    pub uptime_seconds: u64,
    pub ready: bool,
}

#[async_trait]
pub trait DaemonHealthObserver: Send + Sync {
    async fn daemon_health(&self) -> Result<DaemonHealth>;
}

/// A local route's export state toward one configured peer.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ExportDisposition {
    /// In the peer's Adj-RIB-Out. Not proof that the peer received, accepted,
    /// installed or enforces the route: BGP reports none of these.
    Committed,
    /// Not exported to this peer; `reason` says why.
    Withheld,
    /// Export has not settled; `reason` names what is outstanding.
    Pending,
    /// Configured without an Established session; excluded from export counts.
    NotEstablished,
}

impl ExportDisposition {
    /// The Established-peer dispositions used by export metrics.
    pub const ALL: [Self; 3] = [Self::Committed, Self::Withheld, Self::Pending];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Withheld => "withheld",
            Self::Pending => "pending",
            Self::NotEstablished => "not_established",
        }
    }
}

/// One configured peer's export disposition, as the speaker reports it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct PeerExport {
    #[schema(example = "192.0.2.10")]
    pub peer_address: String,
    pub disposition: ExportDisposition,
    /// Bounded speaker reason code; empty when committed.
    #[schema(example = "export_policy")]
    pub reason: String,
    /// Stop code of the speaker's export explain ladder; empty when none applies.
    #[schema(example = "policy_denied")]
    pub explain_code: String,
    /// Speaker text; not a stable string.
    pub detail: String,
    /// Outbound Add-Path identifier when committed; 0 on single-best.
    pub advertised_path_id: u32,
}

/// Maximum number of input keys in one rustbgpd export walk.
pub const MAX_EXPORT_KEYS: usize = 1_000;

/// Rows in one rustbgpd export page: one per peer of a found key, or one for a
/// key that is absent, rejected or has no peers. prefixd requests this many,
/// which is also rustbgpd's cap.
pub const EXPORT_PAGE_ROWS: usize = 1_000;

/// Per-key result of a complete walk: absent, present (possibly no peers), or rejected.
pub type ExportRead = Result<Option<Vec<PeerExport>>>;

/// Optional, read-only export observation of local routes and FlowSpec rules. It is
/// separate from every writer and mutates nothing.
#[async_trait]
pub trait ExportObserver: Send + Sync {
    /// Single-key observers keep their individual deadlines and error boundaries.
    fn export_batch_size(&self) -> usize {
        1
    }

    /// Results in input order. A failed walk returns no partial results.
    async fn blackhole_export_batch(&self, keys: &[ipnet::IpNet]) -> Result<Vec<ExportRead>> {
        let [prefix] = keys else {
            return Err(PrefixdError::InvalidRequest(
                "expected one blackhole key".into(),
            ));
        };
        Ok(vec![self.blackhole_exports(prefix).await])
    }

    /// As for blackholes, with the complete global or VPN match key.
    async fn flowspec_export_batch(&self, keys: &[&FlowSpecNlri]) -> Result<Vec<ExportRead>> {
        let [nlri] = keys else {
            return Err(PrefixdError::InvalidRequest(
                "expected one FlowSpec key".into(),
            ));
        };
        Ok(vec![self.flowspec_exports(nlri).await])
    }

    /// Every configured addressed peer's disposition of the blackhole at `prefix`
    /// (`path_id` 0), read to the last page. `None` when the speaker holds no
    /// local route at that key. Peers without a session use `NotEstablished`.
    /// A failed or partial read is an error, never an empty list.
    async fn blackhole_exports(&self, prefix: &ipnet::IpNet) -> Result<Option<Vec<PeerExport>>>;

    /// Every configured addressed peer's disposition at the exact AddFlowSpec match key.
    /// Partial reads fail; `None` means the speaker holds no local rule.
    async fn flowspec_exports(
        &self,
        _nlri: &crate::domain::FlowSpecNlri,
    ) -> Result<Option<Vec<PeerExport>>> {
        Err(crate::error::PrefixdError::Internal(
            "FlowSpec export observation is unsupported".into(),
        ))
    }
}

/// RFC 7999 BLACKHOLE, 65535:666. Every blackhole route carries it.
pub const BLACKHOLE_COMMUNITY: u32 = 0xFFFF_029A;

/// Unicast RTBH host route as the speaker holds it (ADR 027): an IPv4 `/32` or
/// IPv6 `/128`, a same-family unicast discard next hop and canonical (sorted,
/// unique) communities that always include BLACKHOLE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackholeRoute {
    prefix: ipnet::IpNet,
    next_hop: std::net::IpAddr,
    communities: Vec<u32>,
    large_communities: Vec<[u32; 3]>,
    /// Injection owner (ADR 027); `""` for an unleased route. Part of equality,
    /// so a desired route matches only a row held by its recorded owner.
    owner: String,
}

impl BlackholeRoute {
    /// Adds BLACKHOLE and canonicalizes the communities.
    pub fn new(
        prefix: ipnet::IpNet,
        next_hop: std::net::IpAddr,
        mut communities: Vec<u32>,
        mut large_communities: Vec<[u32; 3]>,
    ) -> Result<Self> {
        let rejected = |message: &str| {
            Err(crate::error::PrefixdError::InvalidRequest(format!(
                "blackhole route: {message}"
            )))
        };
        require_host_route(&prefix)?;
        if prefix.addr().is_ipv4() != next_hop.is_ipv4() {
            return rejected("next hop family must match the prefix");
        }
        let unusable = match next_hop {
            std::net::IpAddr::V4(ip) => {
                ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()
            }
            std::net::IpAddr::V6(ip) => ip.is_unspecified() || ip.is_multicast(),
        };
        if unusable {
            return rejected("next hop must be a nonzero unicast address");
        }
        communities.push(BLACKHOLE_COMMUNITY);
        communities.sort_unstable();
        communities.dedup();
        large_communities.sort_unstable();
        large_communities.dedup();
        Ok(Self {
            prefix,
            next_hop,
            communities,
            large_communities,
            owner: String::new(),
        })
    }

    /// The same route held under an injection owner.
    pub fn with_owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = owner.into();
        self
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn prefix(&self) -> ipnet::IpNet {
        self.prefix
    }

    pub fn next_hop(&self) -> std::net::IpAddr {
        self.next_hop
    }

    pub fn communities(&self) -> &[u32] {
        &self.communities
    }

    pub fn large_communities(&self) -> &[[u32; 3]] {
        &self.large_communities
    }
}

/// Blackholes are exactly IPv4 `/32` or IPv6 `/128` (ADR 027).
pub fn require_host_route(prefix: &ipnet::IpNet) -> Result<()> {
    if prefix.prefix_len() != prefix.max_prefix_len() {
        return Err(crate::error::PrefixdError::InvalidRequest(
            "blackhole route: prefix must be an IPv4 /32 or IPv6 /128".into(),
        ));
    }
    Ok(())
}

/// A well-formed local route that is not prefixd-shaped, such as another tool's
/// injection. Callers report it and never touch it; it is not an observation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnrecognizedRoute {
    pub prefix: ipnet::IpNet,
    pub reason: &'static str,
}

/// Complete retained local unicast intent, split into prefixd-shaped blackholes
/// and unrecognized local routes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlackholeInventory {
    pub routes: Vec<BlackholeRoute>,
    pub unrecognized: Vec<UnrecognizedRoute>,
    /// Leased rows whose lease has expired, withdrawal pending (remaining 0).
    /// They are lost intent, not retained routes.
    pub expired: Vec<BlackholeRoute>,
}

/// Result of one exact-prefix local route read used before orphan cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlackholeRouteRead {
    /// No local route exists at the exact prefix.
    Absent,
    /// Exactly one live local route is identical to the candidate.
    Same,
    /// A live local route exists with different path attributes or shape.
    Changed,
    /// A live local route exists under another injection owner.
    Foreign,
    /// The leased route has expired with withdrawal pending.
    Expired,
    /// More than one local route matched the exact prefix.
    Ambiguous,
}

/// An owner's live lease generation (rustbgpd ADR-0141 §2). Held in memory only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct LeaseGeneration {
    pub incarnation: u64,
    pub sequence: u64,
}

/// One owner row. Zero time means expired with removal pending, not absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseObservation {
    pub generation: LeaseGeneration,
    pub remaining_ms: u32,
}

/// Owner-scoped injection lease RPCs (ADR 027). Availability is not success.
#[async_trait]
pub trait InjectionLeases: Send + Sync {
    /// Process incarnation. Zero is unknown; liveness alone never proves that
    /// an owner's lease remains live.
    async fn incarnation(&self) -> Result<u64>;

    /// `ListInjectionLeases(owner)`: `None` only for a successful empty read.
    async fn observe_lease(&self, owner: &str) -> Result<Option<LeaseObservation>>;
    /// `RenewLease`: `false` when the generation is not live, which never
    /// resurrects a lease. Any other failure is an error.
    async fn renew_lease(
        &self,
        owner: &str,
        generation: LeaseGeneration,
        lease_seconds: u32,
    ) -> Result<bool>;
    /// One `RenewLease` attempt whose wire deadline is `deadline`, with no
    /// retries. Backends that cannot bound a single attempt refuse this path:
    /// it never falls back to their retrying `renew_lease`.
    async fn renew_lease_once(
        &self,
        _owner: &str,
        _generation: LeaseGeneration,
        _lease_seconds: u32,
        _deadline: Duration,
    ) -> Result<bool> {
        Err(PrefixdError::Internal(
            "single-attempt injection lease renewal is unsupported".into(),
        ))
    }
}

/// What an add did to the speaker's local route at its key (rustbgpd
/// `PathInjectOutcome`). Local RPC acceptance only, never export or enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddOutcome {
    Created,
    Replaced,
    /// An identical local route was already held; nothing was redistributed.
    Unchanged,
}

/// Optional unicast blackhole capability (ADR 027). Reading is mandatory: an
/// unreadable speaker cannot prove absence. Success is the backend's local RPC
/// acceptance or retained local intent, never export or router enforcement.
#[async_trait]
pub trait BlackholeSpeaker: Send + Sync {
    /// Unleased upsert keyed on the host prefix; retrying after an ambiguous
    /// response is safe. A route with an owner is refused before any RPC.
    async fn announce_blackhole(
        &self,
        route: &BlackholeRoute,
        auth: AddAuth<'_>,
    ) -> Result<AddOutcome>;
    /// Leased upsert under the route's owner, returning the owner's live
    /// generation. It never falls back to the unleased add: an unowned route is
    /// refused, and a failed leased add is an error with nothing created.
    async fn announce_leased_blackhole(
        &self,
        route: &BlackholeRoute,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<(LeaseGeneration, AddOutcome)>;
    /// Idempotent delete passing the owner the route was added under (`""`
    /// unleased), never an override: an absent route is success.
    async fn withdraw_blackhole(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        turn: &Turn,
    ) -> Result<()>;
    /// One unleased upsert attempt for a caller holding the lifecycle mutex; see
    /// [`FlowSpecWriter::announce_bounded`].
    async fn announce_blackhole_bounded(
        &self,
        route: &BlackholeRoute,
        auth: AddAuth<'_>,
    ) -> Result<AddOutcome> {
        match tokio::time::timeout(GUARDED_RPC_DEADLINE, self.announce_blackhole(route, auth)).await
        {
            Ok(result) => result,
            Err(_) => Err(unconfirmed_add("AddPath")),
        }
    }
    /// One leased upsert attempt under the lifecycle mutex.
    async fn announce_leased_blackhole_bounded(
        &self,
        route: &BlackholeRoute,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<(LeaseGeneration, AddOutcome)> {
        match tokio::time::timeout(
            GUARDED_RPC_DEADLINE,
            self.announce_leased_blackhole(route, lease_seconds, auth),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(unconfirmed_add("AddLeasedPath")),
        }
    }
    /// One delete attempt under the lifecycle mutex: a timeout keeps the
    /// withdrawal pending with its recorded intent.
    async fn withdraw_blackhole_bounded(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        turn: &Turn,
    ) -> Result<()> {
        match tokio::time::timeout(
            GUARDED_RPC_DEADLINE,
            self.withdraw_blackhole(prefix, owner, turn),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(unconfirmed_withdrawal("DeletePath")),
        }
    }
    /// Complete retained local intent for both families. A failed, partial or
    /// malformed read is an error, never an empty or truncated inventory.
    async fn list_blackholes(&self) -> Result<BlackholeInventory>;
    /// Exact-prefix local route read for one blackhole key. A failed, partial
    /// or malformed read is an error, never absence.
    async fn read_blackhole(&self, route: &BlackholeRoute) -> Result<BlackholeRouteRead>;
    /// One exact-prefix read bounded as a whole, including all pages.
    async fn read_blackhole_bounded(&self, route: &BlackholeRoute) -> Result<BlackholeRouteRead> {
        match tokio::time::timeout(GUARDED_RPC_DEADLINE, self.read_blackhole(route)).await {
            Ok(result) => result,
            Err(_) => Err(crate::error::PrefixdError::BgpReadTimeout(
                "ListReceivedRoutes",
            )),
        }
    }
}

/// Selected speaker: writing is required, observation is explicitly optional.
/// A production write-only backend still needs a durable reconciliation ledger.
pub trait FlowSpecAnnouncer: FlowSpecWriter {
    fn backend(&self) -> &'static str;

    fn guarded_flowspec(&self) -> Option<&dyn super::GuardedFlowSpecSpeaker> {
        None
    }

    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        None
    }

    fn daemon_health_observer(&self) -> Option<&dyn DaemonHealthObserver> {
        None
    }

    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        None
    }

    fn blackhole(&self) -> Option<&dyn BlackholeSpeaker> {
        None
    }

    fn injection_leases(&self) -> Option<&dyn InjectionLeases> {
        None
    }

    fn export_observer(&self) -> Option<&dyn ExportObserver> {
        None
    }

    fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
        None
    }

    /// ADR 028 components this adapter encodes. Defaults to none, so an adapter
    /// that has not opted in is refused instead of silently dropping a component.
    fn match_support(&self) -> FlowSpecMatchSupport {
        FlowSpecMatchSupport::default()
    }
}

/// ADR 028 match components a speaker can encode: availability, not delivery.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    utoipa::ToSchema,
)]
#[serde(default)]
pub struct FlowSpecMatchSupport {
    pub source_prefix: bool,
    pub source_ports: bool,
    pub fragment: bool,
    pub packet_length: bool,
    pub tcp_flags: bool,
}

impl FlowSpecMatchSupport {
    pub const ALL: Self = Self {
        source_prefix: true,
        source_ports: true,
        fragment: true,
        packet_length: true,
        tcp_flags: true,
    };

    /// Match components this speaker cannot encode for `nlri`, in rule order.
    fn unsupported_components(self, nlri: &FlowSpecNlri) -> impl Iterator<Item = &'static str> {
        [
            (
                nlri.src_prefix.is_some(),
                self.source_prefix,
                "source prefix",
            ),
            (!nlri.src_ports.is_empty(), self.source_ports, "source port"),
            (nlri.fragment.is_some(), self.fragment, "fragment"),
            (
                nlri.packet_length.is_some(),
                self.packet_length,
                "packet length",
            ),
            (nlri.tcp_flags.is_some(), self.tcp_flags, "TCP flags"),
        ]
        .into_iter()
        .filter_map(|(present, supported, component)| (present && !supported).then_some(component))
    }

    /// Refuses, before any RPC, a rule with a component this speaker cannot
    /// encode. Dropping the component instead would widen the rule.
    pub fn require(self, nlri: &FlowSpecNlri) -> Result<()> {
        match self.unsupported_components(nlri).next() {
            Some(component) => Err(unsupported_match_error(component)),
            None => Ok(()),
        }
    }

    /// Every refusal [`Self::require`] would report for `nlri`, in rule order.
    pub(crate) fn unsupported_match_errors(
        self,
        nlri: &FlowSpecNlri,
    ) -> impl Iterator<Item = PrefixdError> {
        self.unsupported_components(nlri)
            .map(unsupported_match_error)
    }
}

fn unsupported_match_error(component: &str) -> PrefixdError {
    PrefixdError::InvalidRequest(format!(
        "the selected speaker cannot encode the {component} match"
    ))
}

/// Observation availability, not the success of a recent read or rule delivery.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
pub struct SpeakerCapabilities {
    pub rule_reader: bool,
    pub peer_observer: bool,
    #[serde(default)]
    pub daemon_health: bool,
    #[serde(default)]
    pub blackhole: bool,
    /// Owner-scoped injection lease (ADR 027): backend support for the lease
    /// RPCs, not a successful lease listing. Configured leases recover at startup.
    #[serde(default)]
    pub blackhole_lease: bool,
    /// Per-peer export dispositions of blackhole routes (rustbgpd
    /// `ListPathExportDispositions`); availability, not export.
    #[serde(default)]
    pub blackhole_export: bool,
    /// Exact-key per-peer FlowSpec export observation; availability, not export.
    #[serde(default)]
    pub flowspec_export: bool,
    /// ADR 028 match components the adapter encodes; all false when absent.
    #[serde(default)]
    pub flowspec_match: FlowSpecMatchSupport,
}

impl SpeakerCapabilities {
    /// The capabilities shared with another speaker: each capability and
    /// match component is present only if both report it. Used where live and
    /// configured capabilities for the same backend may differ.
    pub fn stricter(self, other: Self) -> Self {
        let matches = |mine: bool, theirs: bool| mine && theirs;
        Self {
            rule_reader: self.rule_reader && other.rule_reader,
            peer_observer: self.peer_observer && other.peer_observer,
            daemon_health: self.daemon_health && other.daemon_health,
            blackhole: self.blackhole && other.blackhole,
            blackhole_lease: self.blackhole_lease && other.blackhole_lease,
            blackhole_export: self.blackhole_export && other.blackhole_export,
            flowspec_export: self.flowspec_export && other.flowspec_export,
            flowspec_match: FlowSpecMatchSupport {
                source_prefix: matches(
                    self.flowspec_match.source_prefix,
                    other.flowspec_match.source_prefix,
                ),
                source_ports: matches(
                    self.flowspec_match.source_ports,
                    other.flowspec_match.source_ports,
                ),
                fragment: matches(self.flowspec_match.fragment, other.flowspec_match.fragment),
                packet_length: matches(
                    self.flowspec_match.packet_length,
                    other.flowspec_match.packet_length,
                ),
                tcp_flags: matches(
                    self.flowspec_match.tcp_flags,
                    other.flowspec_match.tcp_flags,
                ),
            },
        }
    }
}

impl dyn FlowSpecAnnouncer + '_ {
    pub fn capabilities(&self) -> SpeakerCapabilities {
        SpeakerCapabilities {
            rule_reader: self.reader().is_some(),
            peer_observer: self.peer_observer().is_some(),
            daemon_health: self.daemon_health_observer().is_some(),
            blackhole: self.blackhole().is_some(),
            blackhole_lease: self.injection_leases().is_some(),
            blackhole_export: self.export_observer().is_some(),
            flowspec_export: self.flowspec_export_observer().is_some(),
            flowspec_match: self.match_support(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_deadline_and_local_timer_are_not_generic_cancellations() {
        assert!(rpc_timed_out(&tonic::Status::deadline_exceeded("")));
        assert!(rpc_timed_out(&tonic::Status::from_error(Box::new(
            tonic::TimeoutExpired(())
        ))));
        assert!(!rpc_timed_out(&tonic::Status::cancelled("Timeout expired")));
        assert!(!rpc_timed_out(&tonic::Status::unavailable("refused")));
    }

    #[test]
    fn blackhole_capability_is_reported_only_by_supporting_backends() {
        let mock = crate::bgp::MockAnnouncer::new();
        let gobgp = crate::bgp::GoBgpAnnouncer::new("http://127.0.0.1:1".into());
        let mock: &dyn FlowSpecAnnouncer = &mock;
        let gobgp: &dyn FlowSpecAnnouncer = &gobgp;
        assert!(mock.capabilities().blackhole);
        // GoBGP is unsupported, which is not an empty blackhole inventory.
        assert!(gobgp.blackhole().is_none());
        assert!(!gobgp.capabilities().blackhole);
        // Capability reports backend support, not a successful lease listing.
        assert!(mock.capabilities().blackhole_lease);
        assert!(!gobgp.capabilities().blackhole_lease);
        let older: SpeakerCapabilities =
            serde_json::from_str(r#"{"rule_reader":true,"peer_observer":true}"#).unwrap();
        assert!(!older.blackhole && !older.blackhole_lease && !older.daemon_health);
        assert_eq!(older.flowspec_match, FlowSpecMatchSupport::default());
    }

    #[test]
    fn match_support_is_reported_and_refuses_each_unsupported_component() {
        use crate::domain::{FragmentMatch, PacketLengthRange};
        let mock = crate::bgp::MockAnnouncer::new();
        let gobgp = crate::bgp::GoBgpAnnouncer::new("http://127.0.0.1:1".into());
        for speaker in [&mock as &dyn FlowSpecAnnouncer, &gobgp] {
            assert_eq!(
                speaker.capabilities().flowspec_match,
                FlowSpecMatchSupport::ALL
            );
        }
        let json = serde_json::to_value(FlowSpecMatchSupport::ALL).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"source_prefix": true, "source_ports": true, "fragment": true, "packet_length": true, "tcp_flags": true})
        );
        let base = FlowSpecNlri {
            dst_prefix: "192.0.2.1/32".into(),
            protocol: Some(17),
            ..Default::default()
        };
        let cases = [
            (
                FlowSpecNlri {
                    src_prefix: Some("198.51.100.0/24".into()),
                    ..base.clone()
                },
                "source prefix",
            ),
            (
                FlowSpecNlri {
                    src_ports: vec![123],
                    ..base.clone()
                },
                "source port",
            ),
            (
                FlowSpecNlri {
                    fragment: Some(FragmentMatch::NonFirst),
                    ..base.clone()
                },
                "fragment",
            ),
            (
                FlowSpecNlri {
                    src_ports: vec![123],
                    packet_length: Some(PacketLengthRange {
                        min: 468,
                        max: 65535,
                    }),
                    ..base.clone()
                },
                "packet length",
            ),
            (
                FlowSpecNlri {
                    protocol: Some(6),
                    tcp_flags: Some(crate::domain::TcpFlagsMatch {
                        set: [crate::domain::TcpFlag::Syn].into(),
                        not_set: Default::default(),
                    }),
                    ..base.clone()
                },
                "TCP flags",
            ),
        ];
        // The trait default supports nothing, so only legacy rules pass.
        let none = FlowSpecMatchSupport::default();
        none.require(&base).unwrap();
        let all = FlowSpecMatchSupport::ALL;
        let lacking = [
            FlowSpecMatchSupport {
                source_prefix: false,
                ..all
            },
            FlowSpecMatchSupport {
                source_ports: false,
                ..all
            },
            FlowSpecMatchSupport {
                fragment: false,
                ..all
            },
            FlowSpecMatchSupport {
                packet_length: false,
                ..all
            },
            FlowSpecMatchSupport {
                tcp_flags: false,
                ..all
            },
        ];
        for ((nlri, component), support) in cases.iter().zip(lacking) {
            all.require(nlri).unwrap();
            assert!(none.require(nlri).is_err());
            // Each flag gates exactly its own component.
            let error = support.require(nlri).unwrap_err().to_string();
            assert!(error.contains(&format!("{component} match")), "{error}");
        }
        lacking[3].require(&cases[1].0).unwrap();
    }

    #[test]
    fn blackhole_route_is_a_canonical_host_route_with_blackhole() {
        let v4: ipnet::IpNet = "192.0.2.1/32".parse().unwrap();
        let v6: ipnet::IpNet = "2001:db8::1/128".parse().unwrap();
        let route = BlackholeRoute::new(
            v4,
            "192.0.2.66".parse().unwrap(),
            vec![7, BLACKHOLE_COMMUNITY, 7],
            vec![[3, 2, 1], [1, 2, 3], [3, 2, 1]],
        )
        .unwrap();
        assert_eq!(route.communities(), [7, BLACKHOLE_COMMUNITY]);
        assert_eq!(route.large_communities(), [[1, 2, 3], [3, 2, 1]]);
        for (prefix, next_hop) in [
            ("192.0.2.0/24", "192.0.2.66"),
            ("2001:db8::/64", "2001:db8::66"),
            ("192.0.2.1/32", "2001:db8::66"),
            ("2001:db8::1/128", "192.0.2.66"),
            ("192.0.2.1/32", "0.0.0.0"),
            ("192.0.2.1/32", "255.255.255.255"),
            ("192.0.2.1/32", "224.0.0.1"),
            ("2001:db8::1/128", "::"),
            ("2001:db8::1/128", "ff02::1"),
        ] {
            let prefix = prefix.parse().unwrap();
            assert!(
                BlackholeRoute::new(prefix, next_hop.parse().unwrap(), vec![], vec![]).is_err()
            );
        }
        assert!(BlackholeRoute::new(v6, "2001:db8::66".parse().unwrap(), vec![], vec![]).is_ok());
    }

    #[test]
    fn default_match_identity_preserves_port_order_and_duplicate_terms() {
        let writer = crate::bgp::MockAnnouncer::new();
        for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
            let left = FlowSpecNlri {
                dst_prefix: prefix.into(),
                protocol: Some(17),
                dst_ports: vec![443, 53],
                ..Default::default()
            };
            assert!(writer.matches_nlri(&left, &left).unwrap());
            let mut right = left.clone();
            if prefix.contains(':') {
                right.dst_prefix = "2001:0DB8:0:0:0:0:0:1/128".into();
                assert!(writer.matches_nlri(&left, &right).unwrap());
            }
            right.dst_ports.reverse();
            assert!(!writer.matches_nlri(&left, &right).unwrap());
            right.dst_ports = vec![443, 53, 53];
            assert!(!writer.matches_nlri(&left, &right).unwrap());
            right.dst_ports = left.dst_ports.clone();
            right.protocol = Some(6);
            assert!(!writer.matches_nlri(&left, &right).unwrap());
            right.dst_prefix = "invalid".into();
            assert!(writer.matches_nlri(&left, &right).is_err());
            assert!(writer.matches_nlri(&right, &left).is_err());
        }
    }

    #[tokio::test]
    async fn doctor_peers_default_wraps_session_status_without_scope() {
        struct Sessions(Vec<PeerStatus>);

        #[async_trait]
        impl PeerObserver for Sessions {
            async fn session_status(&self) -> Result<Vec<PeerStatus>> {
                Ok(self.0.clone())
            }
        }

        let observer = Sessions(vec![PeerStatus {
            name: "192.0.2.1".into(),
            address: "192.0.2.1".into(),
            ..Default::default()
        }]);
        let observed = observer.doctor_peers().await.unwrap();
        assert_eq!(observed.sessions.len(), 1);
        assert_eq!(observed.sessions[0].name, "192.0.2.1");
        assert!(observed.families.is_empty());
    }

    #[tokio::test]
    async fn single_attempt_lease_renewal_default_refuses_without_retrying() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        struct Legacy(AtomicUsize);

        #[async_trait]
        impl InjectionLeases for Legacy {
            async fn incarnation(&self) -> Result<u64> {
                Ok(0)
            }

            async fn observe_lease(&self, _owner: &str) -> Result<Option<LeaseObservation>> {
                Ok(None)
            }

            async fn renew_lease(
                &self,
                _owner: &str,
                _generation: LeaseGeneration,
                _lease_seconds: u32,
            ) -> Result<bool> {
                self.0.fetch_add(1, SeqCst);
                Ok(true)
            }
        }

        let legacy = Legacy(AtomicUsize::new(0));
        let error = legacy
            .renew_lease_once(
                "owner",
                LeaseGeneration {
                    incarnation: 1,
                    sequence: 2,
                },
                60,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, PrefixdError::Internal(message) if message.contains("unsupported")),
            "{error}"
        );
        assert_eq!(legacy.0.load(SeqCst), 0, "no retrying fallback");
    }
}
