use async_trait::async_trait;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::correlation::engine::{SignalGroup, SignalGroupEvent, SignalGroupFilter};
use crate::domain::{
    AccessWriter, ActingSession, ApiToken, AttackEvent, AutomationControl, AutomationGate,
    ClaimedOidcLogin, Mitigation, MitigationStatus, NewOidcGrant, NewOidcLogin, OidcGrant,
    OperationsIncident, OperationsIncidentTransition, Operator, OperatorRole, PausedEvent,
    Sha256Hash, SsoAccount, WithdrawalBatchOutcome, WithdrawalRequest,
};
use crate::error::Result;
use crate::observability::AuditEntry;

use super::{GlobalStats, PopInfo, SafelistEntry, TimeseriesBucket, WithdrawalBacklog};

/// Counts only, indexed by SCOPES. No credential metadata leaves the aggregate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenExpiryCounts {
    pub soon: [i64; 3],
    pub expired_recent_use: [i64; 3],
    pub expired_other: [i64; 3],
}

impl TokenExpiryCounts {
    pub const SCOPES: [crate::domain::TokenScope; 3] = [
        crate::domain::TokenScope::Ingest,
        crate::domain::TokenScope::Operator,
        crate::domain::TokenScope::Admin,
    ];
    pub(crate) const WINDOW: jiff::SignedDuration = jiff::SignedDuration::from_hours(24 * 14);
}

/// A paired end identifies the unban event. An attack_ends row stores only
/// the ban UUID and cause, including when the unban had no external ID.
#[derive(Clone, Copy)]
pub enum DetectorEnd {
    Paired(Uuid),
    Recorded,
}

pub struct BanAdmission {
    pub control: AutomationControl,
    pub previous: Option<AttackEvent>,
    pub end: Option<DetectorEnd>,
    pub outgoing: Option<String>,
}

impl BanAdmission {
    /// Only a new or recoverable ban needs an end lookup. Use the original
    /// receipt and destination, never replacement values on a retry.
    pub(crate) fn candidate<'a>(&'a self, input: &'a AttackEvent) -> Option<&'a AttackEvent> {
        if self.control.paused || self.outgoing.is_some() {
            return None;
        }
        let event = match &self.previous {
            Some(row)
                if row.recoverable()
                    && row.ban_admission_pop.as_ref() == Some(&self.control.pop) =>
            {
                row
            }
            Some(_) => return None,
            None => input,
        };
        event
            .external_event_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .map(|_| event)
    }
}

/// Which source-owned rules to consider for a detector operation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LiveRules {
    All,
    /// Skip rules whose last event was explicitly incoming. When another source
    /// wrote that event, the triggering event decides.
    OutgoingUnban,
    /// Only rules that a resolution of the last event could still end.
    Resolvable,
}

/// What a stored detector unban withdraws, for a resend or replay of its
/// event ID on the same POP.
#[derive(Debug, Clone, PartialEq, Eq, Default, sqlx::FromRow)]
pub struct UnbanReplay {
    pub event_id: Uuid,
    pub external_event_id: Option<String>,
    pub victim_ip: String,
    /// Every target the unban selected, in selection order.
    pub target_ids: Vec<Uuid>,
    /// The targets it deferred or found already deferred (ADR 036); empty for
    /// unbans stored before that migration.
    pub deferred_ids: Vec<Uuid>,
    /// The rules it left untouched for another attack (ADR 045). This is also
    /// the marker that selects the replay, whatever the settings are now:
    /// `None` was decided the ADR 036 way, `Some`, even empty, the ADR 045 way.
    pub kept_ids: Option<Vec<Uuid>>,
    /// The deferral of each `deferred_ids` entry, in the same order. Empty
    /// without `kept_ids`.
    pub deferred_operation_ids: Vec<Uuid>,
}

/// Return value for `delete_expired_corroborating_signals`.
///
/// `unattached_expired` is per-source counts of signals the scheduler
/// should increment `CORROBORATOR_EXPIRED_TOTAL{source}` by: signals
/// that were cached because no primary group matched at ingest and
/// then timed out without ever attaching. `attached_expired` rows are
/// the audit copies retained for late fan-out; their deletion is
/// bookkeeping, not a cache miss, so we don't attribute them by
/// source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CorroboratorSweepStats {
    pub unattached_expired: std::collections::HashMap<String, u64>,
    pub attached_expired: u64,
}

impl CorroboratorSweepStats {
    pub fn unattached_total(&self) -> u64 {
        self.unattached_expired.values().sum()
    }
}

/// Per-source activity summary for the Signals dashboard, covering both
/// primary-event sources (via the `events` table) and corroborator-only
/// sources (via `corroborating_signals` + `signal_group_events`).
#[derive(Debug, Clone, Default)]
pub struct CorroboratorSourceActivity {
    pub source: String,
    pub last_seen: Option<Timestamp>,
    pub count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NotificationPreferences {
    #[serde(default)]
    pub muted_events: Vec<String>,
    #[serde(default)]
    pub quiet_hours_start: Option<i16>,
    #[serde(default)]
    pub quiet_hours_end: Option<i16>,
}

/// Stable continuation position for events, audit entries and signal groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListCursor {
    pub timestamp: Timestamp,
    pub id: Uuid,
}

/// Tuple pagination parameters for events, audit entries and signal groups.
#[derive(Debug, Clone, Default)]
pub struct ListParams {
    pub limit: u32,
    pub cursor: Option<ListCursor>,
    pub start: Option<Timestamp>,
    pub end: Option<Timestamp>,
}

/// Event-only filters, applied before tuple pagination.
#[derive(Debug, Clone, Default)]
pub struct EventListParams {
    pub pagination: ListParams,
    /// Literal case-insensitive substring across IP and event UUID.
    pub query: Option<String>,
    pub source: Option<String>,
    pub vector: Option<String>,
    /// Any of these outcomes; `not_recorded` matches events without one.
    pub outcomes: Option<Vec<crate::domain::EventOutcome>>,
    /// Only these events.
    pub ids: Option<Vec<Uuid>>,
    /// Only bans whose `outcome_mitigation_ids` contains this rule.
    pub mitigation_id: Option<Uuid>,
}

/// Observed-rule filters. Pages follow the storage order, newest first.
#[derive(Debug, Clone, Default)]
pub struct ObservedListParams {
    pub limit: u32,
    /// Only rows with a smaller `sequence`.
    pub before: Option<i64>,
    pub start: Option<Timestamp>,
    pub end: Option<Timestamp>,
    pub pop: String,
    pub playbook: Option<String>,
    pub event_id: Option<Uuid>,
    pub result: Option<crate::domain::ObservedResult>,
}

#[derive(Debug, Clone, Default)]
pub struct ObservedPage {
    pub rows: Vec<crate::domain::ObservedRule>,
    /// `observed_at` of the oldest row of this POP, whatever the filters.
    pub oldest_kept: Option<Timestamp>,
}

/// Read-time projection only. The original evidence never changes.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuditListEntry {
    #[serde(flatten)]
    pub entry: AuditEntry,
    /// Recorded address or network, falling back to the targeted mitigation.
    pub victim_ip: Option<String>,
}

/// Audit-only filters, applied before tuple pagination.
#[derive(Debug, Clone, Default)]
pub struct AuditListParams {
    pub pagination: ListParams,
    pub action: Option<String>,
    pub actor_type: Option<String>,
    pub actor_id: Option<String>,
    pub operation_id: Option<String>,
    pub victim_ip: Option<String>,
    pub query: Option<String>,
    /// Exact case-sensitive target type, e.g. `mitigation`.
    pub target_type: Option<String>,
    /// Exact case-sensitive target identifier.
    pub target_id: Option<String>,
    /// Exact case-sensitive `(target_type, target_id)` pairs; empty matches every target.
    pub targets: Vec<(String, String)>,
}

/// Order of a public mitigation listing, with the ID as the unique tiebreaker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MitigationSort {
    /// Newest first.
    #[default]
    CreatedAt,
    /// The next to expire first.
    ExpiresAt,
}

/// Mitigation pagination uses a unique tiebreaker; other list endpoints retain their parameters.
#[derive(Debug, Clone, Default)]
pub struct MitigationListParams {
    /// None lists every POP; Some matches the stored identifier exactly.
    pub pop: Option<String>,
    /// Literal case-insensitive substring across target, vector, customer and ID.
    pub query: Option<String>,
    pub limit: u32,
    pub sort: MitigationSort,
    /// A position in the order of `sort`.
    pub cursor: Option<ListCursor>,
    pub start: Option<Timestamp>,
    pub end: Option<Timestamp>,
    /// Include rows matching the stored statuses or having a pending withdrawal
    /// request; the API token `withdrawing` is a union with the status filter.
    pub withdrawing: bool,
}

/// The recorded immutable fields of a pending withdrawal for API responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWithdrawal {
    pub requested_at: Timestamp,
    pub operation_id: Uuid,
    pub actor: String,
    pub reason: String,
}

impl From<&WithdrawalRequest> for PendingWithdrawal {
    fn from(request: &WithdrawalRequest) -> Self {
        Self {
            requested_at: request.requested_at,
            operation_id: request.operation_id,
            actor: request.actor.clone(),
            reason: request.reason.clone(),
        }
    }
}

/// One mitigation row and its still-pending withdrawal, when one exists.
#[derive(Debug, Clone)]
pub struct MitigationListRow {
    pub mitigation: Mitigation,
    pub withdrawal_pending: Option<PendingWithdrawal>,
}

/// Active mitigation totals for health: all active rows and those whose
/// stored origin is not dry-run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ActiveMitigationCounts {
    pub total: u32,
    pub non_dry_run: u32,
}

/// One bounded read of the active quotas for the configured POP and globally.
/// Counts use the same predicates and return-leg weighting as admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuotaUsage {
    pub flowspec_pop: u32,
    pub flowspec_global: u32,
    pub blackhole_pop: u32,
    pub blackhole_global: u32,
}

/// A frozen withdrawal and its linked mitigation, never authority to delete.
#[derive(sqlx::FromRow)]
pub struct CompletedFlowSpec {
    pub operation_id: Uuid,
    pub mitigation_id: Uuid,
    pub nlri_hash: String,
    pub rule_json: String,
    pub terminal_status: String,
    pub position: i64,
    pub pop: String,
    pub status: String,
    pub origin_mode: Option<String>,
}

#[async_trait]
pub trait RepositoryTrait: Send + Sync {
    /// Newest eight per hash plus a ninth to signal incomplete history.
    async fn completed_flowspec(
        &self,
        target: Uuid,
        pop: &str,
        hashes: &[String],
    ) -> Result<Vec<CompletedFlowSpec>>;
    async fn list_diversions(&self, _pop: &str) -> Result<Vec<crate::scrubber::Diversion>> {
        Err(crate::error::PrefixdError::Internal(
            "scrubber persistence unsupported".into(),
        ))
    }
    async fn get_diversion(&self, _id: Uuid) -> Result<Option<crate::scrubber::Diversion>> {
        Err(crate::error::PrefixdError::Internal(
            "scrubber persistence unsupported".into(),
        ))
    }
    /// Atomically check a diversion's exclusions, quotas and rates, and persist
    /// it with its audit entry. `fence` is checked last, as in `admit_mitigation`;
    /// a refused admission may skip an admission revision, never reuse one.
    async fn admit_diversion(
        &self,
        _intent: &crate::scrubber::Diversion,
        _profile: &crate::scrubber::ScrubberProfile,
        _quotas: &crate::config::QuotasConfig,
        _fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<crate::scrubber::Diversion> {
        Err(crate::error::PrefixdError::Internal(
            "scrubber persistence unsupported".into(),
        ))
    }
    /// Persist a diversion's next lifecycle state with its audit entry. `fence`
    /// is checked last, as in `admit_mitigation`: a lost one leaves the row as it
    /// was, for the next owner to drain.
    async fn save_diversion(
        &self,
        _intent: &crate::scrubber::Diversion,
        _action: &str,
        _fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()> {
        Err(crate::error::PrefixdError::Internal(
            "scrubber persistence unsupported".into(),
        ))
    }
    /// Arm and readiness evidence belongs to the epoch that checked the profile.
    async fn insert_scrubber_audit(
        &self,
        entry: &AuditEntry,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<()>;
    /// One lifecycle acquisition. Bounds get_mitigation, active inventory,
    /// pending withdrawal lists and operations, safelist checks, victim history,
    /// FlowSpec quota and rate reads, mitigation admission preparation, and
    /// preparation of begin/finish withdrawal, speaker audit and lifetime
    /// extension, diversion inventory, admission, saves and profile audits.
    /// A COMMIT is never part of a cancellable database phase.
    fn for_lifecycle(
        self: Arc<Self>,
        _budget: super::DbBudget,
    ) -> Result<Arc<dyn RepositoryTrait>> {
        Err(crate::error::PrefixdError::Config(
            "lifecycle database budgets are unsupported by this repository".into(),
        ))
    }

    /// Bound read-only preparation's mitigation lookup, ownership inventory,
    /// live victim/source selection, unban replay lookup, pending-withdrawal,
    /// safelist, health counts, schema version, audit pages and actions, FlowSpec quota/rate reads and
    /// active quota usage snapshots by an absolute deadline. The implementation must bound server work and must not hand
    /// cancelled work, open transactions or changed session settings to later pool
    /// users; it should reuse pooled connections. Other reads and all mutations are outside
    /// this contract; persistence must use the original repository. Unsupported
    /// repositories fail closed; explicitly cancellation-safe mocks may reuse self.
    fn for_bounded_reads(
        self: Arc<Self>,
        _deadline: tokio::time::Instant,
    ) -> Result<Arc<dyn RepositoryTrait>> {
        Err(crate::error::PrefixdError::Config(
            "bounded preparation reads are unsupported by this repository".into(),
        ))
    }

    /// Serialize startup registration/adoption; never rebind an existing POP or target.
    /// Trusted implementations must persist/validate ownership and commit before
    /// issuing a binding. Legacy implementations remain source-compatible but
    /// explicitly fail closed until they implement this contract.
    async fn register_speaker_target(
        &self,
        _pop: &str,
        _target: &crate::domain::SpeakerTarget,
        _adopt_legacy: bool,
    ) -> Result<crate::domain::VerifiedSpeakerBinding> {
        Err(crate::error::PrefixdError::Config(
            "speaker target registration is unsupported by this repository".into(),
        ))
    }

    /// Read-only lookup of an already registered target's ID, so one-shot
    /// maintenance can take the controller fence before registration writes.
    async fn registered_speaker_target_id(
        &self,
        _target: &crate::domain::SpeakerTarget,
    ) -> Result<Option<uuid::Uuid>> {
        Err(crate::error::PrefixdError::Config(
            "speaker target lookup is unsupported by this repository".into(),
        ))
    }

    /// Record `mode` as the origin of this POP's live rows that predate origin
    /// tracking, with one system audit entry. Never changes `updated_at`, so
    /// pending withdrawals keep matching. Returns the number of rows tagged.
    async fn tag_unknown_origin(
        &self,
        _pop: &str,
        _mode: crate::config::OperationMode,
    ) -> Result<u64> {
        Err(crate::error::PrefixdError::Config(
            "mitigation origin tracking is unsupported by this repository".into(),
        ))
    }

    // Events
    async fn insert_event(&self, event: &AttackEvent) -> Result<()>;
    /// Persist an attack event with an optional fence epoch checked immediately
    /// before COMMIT. Under a lifecycle budget, preparation shares the turn's
    /// allowance and COMMIT stays outside the deadline.
    async fn insert_event_fenced(
        &self,
        event: &AttackEvent,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;
    /// Find the most recent ban event by external_event_id.
    /// Used for duplicate detection (ban) and correlation (unban).
    /// external_event_id should be unique per ban occurrence. This method returns
    /// only ban events, ordered by most recent first.
    async fn find_ban_event_by_external_id(
        &self,
        source: &str,
        external_id: &str,
    ) -> Result<Option<AttackEvent>>;
    /// The first read of a detector ban: its POP's pause state and, with an
    /// external ID, the latest ban event of that ID, in one budget phase. The
    /// event row is locked first, so a COMMIT still in flight for it is settled
    /// before the pause state is read. Nothing stays locked afterwards.
    async fn begin_ban_admission(&self, pop: &str, input: &AttackEvent) -> Result<BanAdmission>;
    /// Commit the late answer and audit together under the same lifecycle
    /// lock as the admission read.
    async fn store_ended_ban(
        &self,
        event: &AttackEvent,
        stored: bool,
        audit: &AuditEntry,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;
    /// Store a ban as `paused`, or finish its `stored` row that way, in one
    /// fenced transaction that holds the pause to COMMIT (ADR 039 section 2).
    /// `AutomationChanged` when the POP is no longer paused; `BanAdmissionChanged`
    /// when the stored row already has a final outcome or a mitigation.
    async fn store_paused_ban(
        &self,
        event: &AttackEvent,
        stored: bool,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;
    /// One POP's pause state. A missing row was never paused; an error is
    /// unknown and must never be read as "not paused".
    async fn automation_control(&self, pop: &str) -> Result<AutomationControl>;
    /// Pause (`reason` required) or resume one POP with its audit entry in the
    /// same fenced transaction. Returns the row and whether it changed; a repeat
    /// writes nothing and keeps the first pause's actor, time and reason. With
    /// `expected_revision`, a row whose revision differs refuses atomically with
    /// `ConflictAutomationRevision`; nothing is written or audited.
    async fn set_automation(
        &self,
        pop: &str,
        paused: bool,
        actor: &str,
        reason: Option<&str>,
        expected_revision: Option<i64>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<(AutomationControl, bool)>;
    /// How many events this pause revision refused, and the newest `limit`.
    async fn paused_events(
        &self,
        pop: &str,
        revision: i64,
        limit: u32,
    ) -> Result<(u64, Vec<PausedEvent>)>;
    /// Seed the historical pre-atomic replay shape for regression tests only.
    #[cfg(any(test, feature = "test-utils"))]
    async fn insert_legacy_unban_for_test(
        &self,
        event: &AttackEvent,
        pop: &str,
        targets: &[Uuid],
    ) -> Result<()>;
    /// Decide one unban and commit its event, its immediate withdrawal intents,
    /// its in-hold deferrals (ADR 036) and the ends of its attacks (ADR 045) in one
    /// transaction, before any speaker call. The replay key is locked first: an
    /// event that committed since the caller's lookup returns `AlreadyRecorded`.
    /// Then the selected rules are locked in one order and the selection is read
    /// again. A rule that joined it during the wait starts the attempt over, until
    /// `terms.deadline`. A target with an immutable pending request is not
    /// deferred: that request is returned in `requests` instead. `guard`, when the
    /// ingest path passes it, is entered after the writes and immediately before
    /// COMMIT; a controller that lost the fence since then commits nothing.
    async fn begin_unban_plan(
        &self,
        _event: &AttackEvent,
        _terms: &crate::domain::UnbanTerms<'_>,
        _guard: Option<&crate::domain::UnbanCommitGuard<'_>>,
    ) -> Result<crate::domain::UnbanPlanOutcome> {
        Err(crate::error::PrefixdError::Internal(
            "deferred detector unbans are unsupported by this repository".into(),
        ))
    }
    /// The first unban `source` sent on `pop` with this external ID that has
    /// a replay record: the targets a resend or replay of it reuses. Unbans
    /// stored without one are not returned.
    async fn find_unban_replay(
        &self,
        pop: &str,
        source: &str,
        external_id: &str,
    ) -> Result<Option<UnbanReplay>>;
    async fn list_events(&self, params: &ListParams) -> Result<Vec<AttackEvent>> {
        self.list_events_filtered(&EventListParams {
            pagination: params.clone(),
            ..Default::default()
        })
        .await
    }
    async fn list_events_filtered(&self, params: &EventListParams) -> Result<Vec<AttackEvent>>;
    /// The highest reported rates per source, victim, vector and step, of events
    /// stored from `first` until before `now`. The steps start at `first`.
    async fn reported_rates(
        &self,
        first: Timestamp,
        now: Timestamp,
        step: jiff::SignedDuration,
    ) -> Result<Vec<crate::domain::StepRates>>;
    /// Record what ingestion did with a stored event, preserving committed
    /// mitigation IDs. Final outcomes are write-once; a failed ban may recover.
    /// `fence` is checked right before COMMIT, as for `begin_withdrawal`.
    async fn record_event_outcome(
        &self,
        event_id: Uuid,
        record: &crate::domain::EventOutcomeRecord,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;

    /// Check the half-step window before reading any events. PostgreSQL
    /// samples its own clock; the in-memory store uses the lifecycle clock.
    /// Reports here are for policy evaluation, not event history.
    async fn renewal_bans(
        &self,
        settings: &crate::config::Settings,
        now: Timestamp,
        windows: &crate::domain::RenewalWindows,
        selected: Option<&[Uuid]>,
    ) -> Result<(Timestamp, Vec<AttackEvent>)>;

    /// All successful holders and competing active owners of the listed
    /// rules. No page limit.
    async fn renewal_inputs(
        &self,
        settings: &crate::config::Settings,
        now: Timestamp,
        ids: &[Uuid],
    ) -> Result<(Vec<AttackEvent>, Vec<Mitigation>)>;

    /// Recheck the locked rules and all their holders in one decision.
    /// Only acknowledged writes may be returned.
    async fn renew_rules(&self, batch: &crate::domain::RenewalBatch<'_>)
    -> Result<Vec<Mitigation>>;

    /// The attacks of `pop` in `scope` (ADR 045), with every stored end applied.
    /// Rules are judged live at `now`.
    async fn attacks(
        &self,
        pop: &str,
        scope: crate::domain::AttackScope<'_>,
        now: Timestamp,
    ) -> Result<Vec<crate::domain::AttackRow>>;
    /// Store these ends. The earliest end of an attack counts, so storing one
    /// twice is harmless. COMMIT has no deadline here.
    async fn end_attacks(
        &self,
        ends: &[crate::domain::AttackEnding],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;
    /// Store the end of a batch of attacks of `pop` that reached `max_age`, so that
    /// a longer one does not open them again. COMMIT has no deadline here.
    async fn end_aged_attacks(
        &self,
        pop: &str,
        max_age: jiff::SignedDuration,
        now: Timestamp,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;
    /// Rules that attacks of `pop`, open under `policy`, lost since `since`: how
    /// many, and the `limit` that ended last.
    async fn lost_rules(
        &self,
        pop: &str,
        policy: &crate::domain::AttackPolicy,
        since: Timestamp,
        now: Timestamp,
        limit: u32,
    ) -> Result<(u64, Vec<crate::domain::LostRule>)>;

    // Audit Log
    async fn insert_audit(&self, entry: &AuditEntry) -> Result<()>;

    /// The live state for [`crate::domain::ObservedRule`]s, from one snapshot.
    async fn observation_snapshot(
        &self,
        scope: crate::domain::ObservationScope<'_>,
    ) -> Result<crate::domain::ObservationSnapshot>;

    /// Append one ban's observed rules, all or none, after removing the oldest
    /// rows of the POP that would exceed the cap. Rows that are stored already
    /// add nothing. `kept` is the POP's row count when the caller knows it from
    /// its last write; `None` counts. Returns the new count. Every write of
    /// observed rules waits for the POP's previous one, also one whose COMMIT
    /// reply was lost. Never read by a quota, ownership, expiry, startup or
    /// reconciliation query (ADR 044).
    async fn insert_observed_rules(
        &self,
        rows: &[crate::domain::ObservedRule],
        kept: Option<i64>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<i64>;

    /// Record a detector unban on the unexpired observed rules it would have ended.
    async fn mark_observed_unban(
        &self,
        unban: &crate::domain::ObservedUnban,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;

    /// Remove observed rules from before `cutoff`, at most
    /// `crate::domain::OBSERVED_BATCH`, and return how many went.
    async fn prune_observed_rules(
        &self,
        pop: &str,
        cutoff: Timestamp,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<u64>;

    async fn list_observed_rules(&self, params: &ObservedListParams) -> Result<ObservedPage>;

    async fn observed_totals(
        &self,
        pop: &str,
        start: Timestamp,
        end: Timestamp,
        playbook: Option<&str>,
        now: Timestamp,
        observing: &std::collections::BTreeMap<String, String>,
    ) -> Result<crate::domain::ObservedTotals>;

    /// Who sent attacks at any POP, from the reports stored in `start..end`.
    async fn attack_senders(
        &self,
        start: Timestamp,
        end: Timestamp,
    ) -> Result<crate::domain::AttackSenders>;

    /// Record an accepted speaker mutation using the turn's completion allowance.
    /// With a lifecycle budget, `fence` is checked before COMMIT; without one,
    /// the write follows `insert_audit` and checks no fence, as before budgets.
    async fn insert_speaker_audit(
        &self,
        entry: &AuditEntry,
        mitigation_id: Uuid,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<()>;
    async fn list_audit(&self, params: &ListParams) -> Result<Vec<AuditEntry>> {
        self.list_audit_filtered(&AuditListParams {
            pagination: params.clone(),
            ..Default::default()
        })
        .await
        .map(|rows| rows.into_iter().map(|r| r.entry).collect())
    }
    async fn list_audit_filtered(&self, params: &AuditListParams) -> Result<Vec<AuditListEntry>>;
    async fn audit_actions(&self) -> Result<Vec<String>>;

    // Mitigations
    /// Raw persistence for fixtures/imports; bypasses quota admission and audit.
    /// Production creation must use `admit_mitigation`.
    async fn insert_mitigation(&self, m: &Mitigation) -> Result<()>;
    /// Atomically check FlowSpec customer/POP/global quotas or blackhole
    /// POP/global quotas, then the POP's shared
    /// `max_new_per_minute` rate, and persist new intent with its `create` audit entry.
    /// `fence` is checked last, after every lock wait and write and right before
    /// COMMIT: a controller that lost it since the caller's reads stores nothing.
    /// A detector actor also holds its POP's pause revision to COMMIT (ADR 039):
    /// `AutomationPaused` or `AutomationChanged` stores nothing.
    async fn admit_mitigation(
        &self,
        m: &Mitigation,
        quotas: &crate::config::QuotasConfig,
        blackhole: &crate::config::BlackholeConfig,
        actor: &crate::observability::CreationActor,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;
    /// Compare and save live leased intent and its operator audits in one transaction.
    /// None means the selection and end were unchanged.
    async fn change_upstreams(
        &self,
        change: &crate::domain::UpstreamChange<'_>,
        guard: &crate::domain::UnbanCommitGuard<'_>,
    ) -> Result<Option<Mitigation>>;
    async fn update_mitigation(&self, m: &Mitigation) -> Result<()>;
    /// Extend unchanged detector intent and associate it with the event
    /// atomically. Recheck the expected row and pending withdrawal after taking
    /// the mutation lock, including an earlier request's in-flight commit.
    /// The event is `updated.last_event_id`, or `waiting_event` for a renewal
    /// while the event's own playbook waits. A rule that is safelisted by now is
    /// refused as `Safelisted`. For a renewal that is `BanAdmissionChanged`, as
    /// is a rule that is due by the database clock or deferred.
    /// `fence` is checked last and the pause revision held, as in
    /// `admit_mitigation`.
    async fn extend_mitigation_for_event(
        &self,
        expected: &Mitigation,
        updated: &Mitigation,
        waiting_event: Option<Uuid>,
        actor: &crate::observability::CreationActor,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;
    /// Atomically extend an unchanged live FlowSpec row and its authenticated
    /// audit. Implementations must recheck time, binding and pending withdrawal
    /// after waiting for their mutation lock. An unchanged horizon writes nothing.
    async fn extend_flowspec_lifetime(
        &self,
        _request: &crate::domain::LifetimeExtension,
        _fence: &crate::fence::ControllerFence,
    ) -> Result<crate::domain::LifetimeExtensionOutcome> {
        Err(crate::error::PrefixdError::Internal(
            "atomic lifetime extension is unsupported by this repository".into(),
        ))
    }
    async fn get_mitigation(&self, id: Uuid) -> Result<Option<Mitigation>>;
    /// One mitigation row and its incomplete withdrawal request, if any, in one
    /// read so a completion between two reads cannot look like no pending request.
    async fn get_mitigation_with_pending(&self, id: Uuid) -> Result<Option<MitigationListRow>>;

    /// Only withdrawals with affirmative evidence of automatic origin.
    async fn automatic_withdrawals(&self, ids: &[Uuid]) -> Result<Vec<Uuid>>;
    async fn find_active_by_scope(&self, scope_hash: &str, pop: &str)
    -> Result<Option<Mitigation>>;
    /// Live mitigations for any spelling of `victim_ip` on `pop` whose triggering
    /// event came from `source`, oldest first: what a detector unban withdraws.
    /// Manual mitigations have no triggering event and never match.
    /// `Resolvable` keeps only rows that resolving their last event would still
    /// end: that event is from `source`, its vector passes
    /// `AttackVector::unban_selects`, and no unban with its external ID is
    /// recorded on `pop`, since a repeat of one selects nothing.
    async fn list_live_by_victim_and_source(
        &self,
        victim_ip: &str,
        pop: &str,
        source: &str,
        selection: LiveRules,
    ) -> Result<Vec<Mitigation>>;
    /// One page of mitigations with each row's pending withdrawal, in one query.
    async fn list_mitigations_with_pending(
        &self,
        status_filter: Option<&[MitigationStatus]>,
        customer_id: Option<&str>,
        victim_ip: Option<&str>,
        acknowledged: Option<bool>,
        params: &MitigationListParams,
    ) -> Result<Vec<MitigationListRow>>;
    async fn list_mitigations(
        &self,
        status_filter: Option<&[MitigationStatus]>,
        customer_id: Option<&str>,
        victim_ip: Option<&str>,
        acknowledged: Option<bool>,
        params: &MitigationListParams,
    ) -> Result<Vec<Mitigation>> {
        Ok(self
            .list_mitigations_with_pending(
                status_filter,
                customer_id,
                victim_ip,
                acknowledged,
                params,
            )
            .await?
            .into_iter()
            .map(|row| row.mitigation)
            .collect())
    }
    async fn acknowledge_mitigations(&self, ids: &[Uuid], operator_id: &str) -> Result<Vec<Uuid>>;
    async fn count_active_by_customer(&self, customer_id: &str) -> Result<u32>;
    async fn count_active_by_pop(&self, pop: &str) -> Result<u32>;
    async fn count_active_global(&self) -> Result<u32>;
    /// Health reads on one connection: the highest recorded migration (None
    /// for an empty ledger) first, then active rows and active non-dry-run
    /// rows for this POP. Each inner read fails on its own; the outer error
    /// means neither ran.
    async fn read_health(
        &self,
        pop: &str,
    ) -> Result<(Result<Option<i32>>, Result<ActiveMitigationCounts>)>;
    /// Active FlowSpec rows only, for preflight; admission rechecks under its lock.
    async fn count_active_flowspec_by_customer(&self, customer_id: &str) -> Result<u32>;
    async fn count_active_flowspec_by_pop(&self, pop: &str) -> Result<u32>;
    async fn count_active_flowspec_global(&self) -> Result<u32>;
    /// One bounded read of active FlowSpec POP/global and blackhole POP/global
    /// usage for the observer. The predicates match `admit_mitigation` and
    /// `admit_diversion`; this reserves no capacity and takes no admission lock.
    async fn active_quota_usage(&self, _pop: &str) -> Result<QuotaUsage> {
        Err(crate::error::PrefixdError::Config(
            "active quota usage snapshots are unsupported by this repository".into(),
        ))
    }
    /// Active non-host FlowSpec rows a detector event created for one customer,
    /// for the separate detector prefix budget. Manual CIDRs are not counted.
    async fn count_active_detector_prefix_by_customer(&self, customer_id: &str) -> Result<u32>;
    /// Read-only snapshot using admission's 60-second POP window and all row kinds/statuses.
    /// This reserves no capacity; `admit_mitigation` rechecks under its transaction lock.
    async fn check_new_mitigation_rate(&self, pop: &str, max: u32) -> Result<()>;
    async fn find_expired_mitigations(&self) -> Result<Vec<Mitigation>>;
    /// Strict complete expiry inventory at the injected clock; `None` requests
    /// all POPs for standalone reconciliation. Legacy enumeration cannot
    /// promise strict decoding or SQL-level POP isolation.
    async fn expired_mitigation_inventory(
        &self,
        _pop: Option<&str>,
        _now: Timestamp,
    ) -> Result<Vec<Mitigation>> {
        Err(crate::error::PrefixdError::Internal(
            "strict expiry inventory is unsupported by this repository".into(),
        ))
    }
    /// Live rows without an incomplete withdrawal whose expiry is at or before
    /// `now`, for the fixed one-second expiry tick. Implementations should use
    /// a bounded read so PostgreSQL ends slow work itself.
    async fn due_mitigations(
        &self,
        _pop: Option<&str>,
        _now: Timestamp,
    ) -> Result<Vec<Mitigation>> {
        Err(crate::error::PrefixdError::Internal(
            "bounded due-expiry reads are unsupported by this repository".into(),
        ))
    }
    /// Blackholes with transit providers in `pop` that end by `until`, without
    /// those that have a pending withdrawal.
    async fn ending_upstream_blackholes(
        &self,
        _pop: &str,
        _until: Timestamp,
    ) -> Result<Vec<Mitigation>> {
        Err(crate::error::PrefixdError::Internal(
            "ends of blackholes with providers are unsupported by this repository".into(),
        ))
    }
    /// Complete owner inventory, including pending rows, without a timestamp cursor.
    async fn active_mitigations_for_pop(&self, pop: &str) -> Result<Vec<Mitigation>>;
    /// Strict complete owner inventory; `None` requests all POPs for standalone reconciliation.
    /// Existing implementers retain scoped reads; override this method to support all POPs.
    /// The default rejects an unsupported all-POP request instead of returning partial state.
    async fn active_mitigation_inventory(&self, pop: Option<&str>) -> Result<Vec<Mitigation>> {
        match pop {
            Some(pop) => self.active_mitigations_for_pop(pop).await,
            None => Err(crate::error::PrefixdError::Internal(
                "all-POP mitigation inventory is unsupported by this repository".into(),
            )),
        }
    }

    /// Persist one immutable withdrawal, or return the pending one. `fence` is
    /// checked last, after every lock wait and right before COMMIT: a controller
    /// that lost it since the caller's reads stores nothing. A person's new
    /// request also ends the attacks that have no other live rule (ADR 045).
    async fn begin_withdrawal(
        &self,
        request: &WithdrawalRequest,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<WithdrawalRequest>;
    /// Atomically record the requests that still match their mitigation row,
    /// POP and speaker target, locking covered rows in mitigation-ID order.
    /// A changed, already-pending or binding-conflicting row is returned in
    /// `conflicts` without preventing the remaining rows from being stored.
    /// `fence` is checked last, right before COMMIT.
    async fn begin_safelisted_withdrawals(
        &self,
        requests: &[WithdrawalRequest],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<WithdrawalBatchOutcome>;
    async fn pending_withdrawals(&self, pop: Option<&str>) -> Result<Vec<WithdrawalRequest>>;
    /// One pending withdrawal by operation ID within `pop`, so completing a
    /// request reads that row instead of every pending request.
    async fn pending_withdrawal(
        &self,
        operation_id: Uuid,
        pop: &str,
    ) -> Result<Option<WithdrawalRequest>>;
    /// Open the POP's incident for `kind`, or update its active causes in place.
    /// The unique partial index guarantees at most one open row per `(pop, kind)`.
    /// An open row that does not match `expected` (its ID and causes) is returned
    /// as `stale` and left unchanged. The fence epoch and `stop` are checked
    /// immediately before COMMIT; `stop` also abandons preparation.
    async fn record_operations_degraded(
        &self,
        pop: &str,
        kind: crate::domain::OperationsIncidentKind,
        causes: &[String],
        expected: Option<(Uuid, &[String])>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<OperationsIncidentTransition>;
    /// Resolve the POP's open incident `incident_id` for `kind`, returning it
    /// only when this call closed it. Never closes a different episode, class,
    /// or one whose causes differ from `causes`.
    async fn resolve_operations_incident(
        &self,
        pop: &str,
        kind: crate::domain::OperationsIncidentKind,
        incident_id: Uuid,
        causes: &[String],
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Option<OperationsIncident>>;
    /// Open operations incidents for this POP (at most one per class), ordered
    /// `controller` then `detector`.
    async fn open_operations_incidents(&self, pop: &str) -> Result<Vec<OperationsIncident>>;
    /// Open operations incidents and, when bound, the armed and confirmed-down
    /// router peers for one POP and speaker target, read from one snapshot.
    async fn operations_state(
        &self,
        pop: &str,
        target_id: Option<Uuid>,
    ) -> Result<(
        Vec<OperationsIncident>,
        Option<Vec<crate::domain::RouterSessionPeer>>,
    )>;
    /// Commit controller router-peer state changes and/or a controller incident
    /// transition in one fenced transaction. On a stale or missing episode,
    /// neither peers nor the incident are modified.
    async fn commit_controller_operations(
        &self,
        pop: &str,
        commit: &crate::domain::ControllerOperationsCommit<'_>,
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<crate::domain::ControllerOperationsCommitResult>;
    /// Delete at most `limit` of this POP's resolved incidents older than `cutoff`.
    async fn delete_resolved_operations_incidents(
        &self,
        pop: &str,
        cutoff: Timestamp,
        limit: i64,
        fence: Option<crate::fence::HeldEpoch<'_>>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<u64>;

    /// Pending withdrawal backlog for one POP on PostgreSQL's clock: total
    /// pending, oldest age clamped at zero, and
    /// whether any request time is ahead of the database clock. Fails on any
    /// null-safe target mismatch rather than returning partial evidence.
    /// Uses only spare pool capacity and never queues.
    async fn withdrawal_backlog(
        &self,
        pop: &str,
        target_id: Option<Uuid>,
    ) -> Result<WithdrawalBacklog>;
    /// Atomically complete this exact operation and its unchanged mitigation
    /// revision. `fence` is checked last, as in `begin_withdrawal`: a lost one
    /// leaves the request pending and the row active. `unreached` is stored
    /// with the providers of a blackhole.
    async fn finish_withdrawal(
        &self,
        request: &WithdrawalRequest,
        unreached: &[crate::domain::UnreachedRouter],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<Option<Mitigation>>;

    // Safelist
    /// Both ways to add an entry end the open attacks it covers, at every POP
    /// (ADR 045).
    async fn insert_safelist(
        &self,
        prefix: &str,
        added_by: &str,
        reason: Option<&str>,
    ) -> Result<()>;
    /// Record a safelist addition and its audit entry in one prepared
    /// transaction and check `fence` immediately before COMMIT. Used by the
    /// operator API so a stopped controller stores nothing and a lost reply is
    /// reported as unknown.
    async fn insert_safelist_fenced(
        &self,
        prefix: &str,
        added_by: &str,
        reason: Option<&str>,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<()>;
    /// Remove a safelist entry and write its audit record in one prepared
    /// transaction, checking `fence` immediately before COMMIT. The delete API
    /// has no reason field, so the audit reason is null.
    async fn remove_safelist_fenced(
        &self,
        prefix: &str,
        operator_id: &str,
        fence: crate::fence::HeldEpoch<'_>,
    ) -> Result<bool>;
    async fn list_safelist(&self) -> Result<Vec<SafelistEntry>>;
    /// Whether an IP or destination prefix overlaps any protected prefix.
    /// Broader candidates also protect entries contained inside them.
    async fn is_safelisted(&self, target: &str) -> Result<bool>;

    // Multi-POP coordination
    async fn list_pops(&self) -> Result<Vec<PopInfo>>;
    async fn get_stats(&self) -> Result<GlobalStats>;

    // Timeseries
    async fn timeseries_mitigations(
        &self,
        range_hours: u32,
        bucket_minutes: u32,
    ) -> Result<Vec<TimeseriesBucket>>;
    async fn timeseries_events(
        &self,
        range_hours: u32,
        bucket_minutes: u32,
    ) -> Result<Vec<TimeseriesBucket>>;

    // IP history
    async fn list_events_by_ip(&self, ip: &str, limit: u32) -> Result<Vec<AttackEvent>>;
    async fn list_mitigations_by_ip(&self, ip: &str, limit: u32) -> Result<Vec<Mitigation>>;
    /// Whether the history holds more than `count` rules. Does not decode the
    /// others, so a corrupt row outside the limit cannot fail the ones inside.
    async fn has_more_mitigations_by_ip(&self, ip: &str, count: u32) -> Result<bool>;

    // Operators
    async fn get_operator_by_username(&self, username: &str) -> Result<Option<Operator>>;
    async fn get_operator_by_id(&self, id: Uuid) -> Result<Option<Operator>>;
    // `create_operator`, `update_operator_password` and `create_api_token`
    // create access that outlasts a session (ADR 035 §12). Each checks the
    // acting session again in the write's transaction. If it has ended, the
    // result is `Unauthorized` and nothing is written.
    /// Creates a local operator and its `operator.create` audit row in one
    /// transaction. A username already in use is a `Conflict`.
    async fn create_operator(
        &self,
        username: &str,
        password_hash: &str,
        role: OperatorRole,
        created_by: Option<&str>,
        writer: &AccessWriter,
    ) -> Result<Operator>;
    /// Advisory, like [`Self::touch_api_token`]: skipped, returning `Ok`,
    /// unless it can take a connection without queueing and leave one free.
    async fn update_operator_last_login(&self, id: Uuid) -> Result<()>;
    /// An account may change its own password; any other needs an Admin.
    /// Writes `operator.password_change` (never a password or hash) in the
    /// same transaction. Returns the operator's username, or `None` when it
    /// does not exist.
    async fn update_operator_password(
        &self,
        id: Uuid,
        password_hash: &str,
        session: &ActingSession,
    ) -> Result<Option<String>>;
    /// Delete a local operator and its notification preferences, writing
    /// `operator.delete` with `actor` in the same transaction. Deleting the
    /// last local Admin is a `Conflict`, even when two deletes run at once.
    async fn delete_operator(&self, id: Uuid, actor: &str) -> Result<bool>;
    async fn list_operators(&self) -> Result<Vec<Operator>>;

    // Directory sign-in (ADR 035). Directory accounts are never `operators`
    // rows, and a role exists only on one sign-in's grant.
    async fn create_oidc_login(&self, login: &NewOidcLogin) -> Result<()>;
    /// Consume a pending sign-in. Only one of two identical callbacks gets it,
    /// and a mismatch or an expired row consumes nothing.
    async fn claim_oidc_login(
        &self,
        state_hash: &Sha256Hash,
        browser_hash: &Sha256Hash,
        config_hash: &Sha256Hash,
    ) -> Result<Option<ClaimedOidcLogin>>;
    /// Under the account lock, add one grant and audit first creation or
    /// restoration in the same transaction. No audit for an active account.
    /// `None`, with nothing written, when deletion superseded the sign-in.
    async fn create_oidc_grant(&self, grant: &NewOidcGrant<'_>) -> Result<Option<OidcGrant>>;
    /// The grant when both IDs and the configuration match and it has not
    /// expired by the database clock.
    async fn get_oidc_grant(
        &self,
        identity_id: Uuid,
        grant_id: Uuid,
        config_hash: &Sha256Hash,
    ) -> Result<Option<OidcGrant>>;
    async fn delete_oidc_grant(&self, grant_id: Uuid) -> Result<()>;
    /// Every directory account, deleted ones included.
    async fn list_sso_accounts(&self) -> Result<Vec<SsoAccount>>;
    /// Mark the account deleted and remove all its grants, under any
    /// configuration, and its notification preferences, writing
    /// `sso_account.delete` with `actor` in the same transaction. The row
    /// targets `oidc:<account_id>` and carries no issuer or subject. No sign-in
    /// that has already started can use the account again. `false` when it is
    /// unknown or already deleted.
    async fn delete_sso_account(&self, identity_id: Uuid, actor: &str) -> Result<bool>;
    /// Remove expired pending sign-ins and grants. Expiry never depends on it.
    async fn delete_expired_oidc(&self) -> Result<()>;

    /// Move an unexpired dashboard session's expiry to `idle` from now, but no
    /// later than `cap`, when that moves it later by more than `step`. Only an
    /// existing row changes, and only its expiry, so a deleted or expired
    /// session stays gone. Returns the whole seconds left after the change, or
    /// `None` when nothing changed. Advisory, like [`Self::touch_api_token`]:
    /// skipped with `None` when no connection stays free.
    async fn extend_session(
        &self,
        session_id: &str,
        idle: std::time::Duration,
        step: std::time::Duration,
        cap: Timestamp,
    ) -> Result<Option<i64>>;

    // API tokens (ADR 034). The plaintext is never stored; rows hold its SHA-256.
    /// Store a token and its creation audit entry in one transaction. A name
    /// already used, by a revoked token too, is a `Conflict`.
    async fn create_api_token(
        &self,
        token: &ApiToken,
        token_hash: &[u8; 32],
        audit: &AuditEntry,
        writer: &AccessWriter,
    ) -> Result<()>;
    /// Lock the Admin writer and predecessor, then issue and audit a separate
    /// credential with the predecessor's bindings. Never change the original.
    async fn rotate_api_token(
        &self,
        original: &str,
        request: crate::auth::token::RotateToken,
        token_hash: &[u8; 32],
        session: ActingSession,
    ) -> Result<ApiToken>;
    /// The MessagePack record of an unexpired browser session.
    async fn session_data(&self, id: &str) -> Result<Option<Vec<u8>>>;
    /// The token whose SHA-256 is `token_hash`, revoked and expired ones included.
    async fn get_api_token_by_hash(&self, token_hash: &[u8; 32]) -> Result<Option<ApiToken>>;
    /// Every token, revoked ones included, optionally only those `created_by`
    /// created, oldest first.
    async fn list_api_tokens(&self, created_by: Option<&str>) -> Result<Vec<ApiToken>>;
    /// Unrevoked local and unbound tokens expiring within 14 days either side of `now`.
    async fn api_token_expiry_counts(&self, pop: &str, now: Timestamp)
    -> Result<TokenExpiryCounts>;
    /// Revoke the named token, writing `audit` in the same transaction only
    /// when this call revoked it. An already revoked token is returned as
    /// stored. `None` when no token has that name.
    async fn revoke_api_token(
        &self,
        name: &str,
        revoked_by: &str,
        now: Timestamp,
        audit: &AuditEntry,
    ) -> Result<Option<ApiToken>>;
    /// Stamp `last_used_at = now` unless the stored stamp is later than
    /// `stale_before`, so concurrent requests write at most once per interval.
    /// Never waits on a locked row and never stamps a revoked token. The stamp
    /// is advisory: it is skipped, returning `Ok`, unless it can take a
    /// connection without queueing and still leave one free.
    async fn touch_api_token(
        &self,
        token_id: Uuid,
        now: Timestamp,
        stale_before: Timestamp,
    ) -> Result<()>;

    // Notification preferences
    async fn get_notification_preferences(
        &self,
        operator_id: Uuid,
    ) -> Result<Option<NotificationPreferences>>;
    async fn upsert_notification_preferences(
        &self,
        operator_id: Uuid,
        prefs: &NotificationPreferences,
    ) -> Result<()>;

    // Signal groups (correlation engine)
    /// Join the live group for this key or atomically expire its predecessor and insert.
    /// `fence` is checked immediately before COMMIT, here and below.
    async fn insert_signal_group(
        &self,
        group: &SignalGroup,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<SignalGroup>;
    /// Recompute from locked membership. Resolution changes only status and wins over expiry.
    async fn update_signal_group(
        &self,
        group: &SignalGroup,
        refresh: crate::db::GroupRefresh,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;
    /// Publish a fresh pass only if the name and the stamp read still match. Holds every
    /// gate to COMMIT, so no group becomes corroborated while a POP is paused
    /// (ADR 039 section 3). `gates` are in POP order. With `whole_group`, they
    /// must name every POP stored on the open group: one that joined since the
    /// caller's read refuses with `AutomationChanged` and writes nothing.
    async fn corroborate_signal_group(
        &self,
        group: &SignalGroup,
        half_life: u32,
        fingerprint: &[u8; 32],
        gates: &[AutomationGate<'_>],
        whole_group: bool,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<()>;
    /// Get a signal group by ID.
    async fn get_signal_group(&self, group_id: Uuid) -> Result<Option<SignalGroup>>;
    /// Find an open signal group matching (victim_ip, vector) whose window hasn't expired.
    async fn find_open_group(&self, victim_ip: &str, vector: &str) -> Result<Option<SignalGroup>>;
    /// Find all open signal groups whose aggregated event dimensions match
    /// any of the populated dimensions in `dims` and (if `vector` is `Some`)
    /// whose vector matches. Used by the corroborator ingest handler.
    async fn find_open_groups_by_dimensions(
        &self,
        vector: &Option<String>,
        dims: &crate::correlation::EventDimensions,
    ) -> Result<Vec<SignalGroup>>;
    /// Add an event to a signal group (junction table). Returns false if already linked.
    async fn add_event_to_group(
        &self,
        group_id: Uuid,
        event_id: Uuid,
        source_weight: f32,
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<bool>;
    /// List events belonging to a signal group, with denormalized source/confidence/ingested_at.
    async fn list_signal_group_events(&self, group_id: Uuid) -> Result<Vec<SignalGroupEvent>>;
    /// List signal groups with optional filters and cursor pagination.
    async fn list_signal_groups(
        &self,
        filter: &SignalGroupFilter,
        params: &ListParams,
    ) -> Result<Vec<SignalGroup>>;
    /// Count currently open signal groups.
    async fn count_open_groups(&self) -> Result<u32>;
    /// Expire and report one batch of open groups, oldest deadline first.
    async fn expire_signal_groups(&self) -> Result<()>;
    /// List currently open signal groups (status = 'open'). Used by the
    /// reconcile loop's confidence-decay refresh path. No pagination —
    /// callers should expect O(open_groups) results which in practice is
    /// bounded by the corroboration window size.
    async fn list_open_signal_groups(&self) -> Result<Vec<SignalGroup>>;
    /// Find the mitigation ID linked to a specific signal group (if any).
    async fn find_mitigation_id_by_signal_group(
        &self,
        signal_group_id: Uuid,
    ) -> Result<Option<Uuid>>;

    // Corroborating signals (ADR 021)

    /// Attach a corroborating signal to a signal group. Uses `event_id =
    /// signal.signal_id` in the junction table and denormalizes source /
    /// confidence so `list_signal_group_events` can render the row without
    /// touching `corroborating_signals`.
    async fn add_corroborator_event_to_group(
        &self,
        group_id: Uuid,
        signal: &crate::correlation::CorroboratingSignal,
    ) -> Result<bool>;
    /// Attach cached corroborating signals to a signal group and record
    /// `group_id` in each signal's `attached_group_ids`, all in one transaction
    /// (ADR 038). Returns the source of every new membership. The
    /// back-reference is also repaired where the membership already exists.
    async fn attach_corroborators_to_group(
        &self,
        group_id: Uuid,
        signals: &[crate::correlation::CorroboratingSignal],
        fence: Option<crate::fence::HeldEpoch<'_>>,
    ) -> Result<Vec<String>>;
    /// Returns true if the group has at least one `is_corroborating=false`
    /// event (a primary event). Used to enforce the ADR 021 invariant that
    /// groups of only corroborators cannot trigger mitigations.
    async fn group_has_primary_event(&self, group_id: Uuid) -> Result<bool>;
    /// Insert a corroborating signal into the floating cache (used when the
    /// signal arrives before any matching primary signal group exists).
    async fn insert_corroborating_signal(
        &self,
        signal: &crate::correlation::CorroboratingSignal,
    ) -> Result<()>;
    /// Find cached corroborating signals whose dimensions match the given
    /// event dimensions and haven't expired. Used to drain the cache when
    /// a primary event arrives.
    async fn find_matching_corroborators(
        &self,
        vector: &str,
        dims: &crate::correlation::EventDimensions,
        now: jiff::Timestamp,
    ) -> Result<Vec<crate::correlation::CorroboratingSignal>>;
    /// Delete one batch of expired corroborating signals, oldest deadline first.
    /// Returns `CorroboratorSweepStats` so the scheduler can attribute
    /// `CORROBORATOR_EXPIRED_TOTAL` to signals that expired *without* ever
    /// attaching, while still GCing attached rows from the cache.
    async fn delete_expired_corroborating_signals(
        &self,
        now: jiff::Timestamp,
    ) -> Result<CorroboratorSweepStats>;
    /// Count currently-cached (unattached, unexpired) corroborating signals.
    /// For operator dashboards / metrics.
    async fn count_cached_corroborators(&self, now: jiff::Timestamp) -> Result<u64>;
    /// List currently-cached corroborating signals for admin UI /
    /// debugging. When `source` is `Some`, results are filtered to
    /// only that source.
    async fn list_cached_corroborators(
        &self,
        now: jiff::Timestamp,
        limit: i64,
        source: Option<&str>,
    ) -> Result<Vec<crate::correlation::CorroboratingSignal>>;
    /// Aggregate corroborator activity per source since `since`, across
    /// both the live cache (`corroborating_signals`) and attached rows
    /// (`signal_group_events WHERE is_corroborating`). Used by the
    /// Signals dashboard to reflect `mode: corroborating` source health
    /// that otherwise never shows up in the primary `/v1/events` stream.
    async fn corroborator_source_activity(
        &self,
        since: Timestamp,
    ) -> Result<Vec<CorroboratorSourceActivity>>;
    /// Per-source counts of currently-cached unattached, unexpired
    /// corroborating signals. Used by the reconcile loop to set the
    /// `prefixd_corroborator_cache_size{source}` gauge on each tick so
    /// operators can alert on caches that grow without bound (e.g.
    /// when a source posts but no matching primary event ever lands).
    async fn count_cached_corroborators_by_source(
        &self,
        now: Timestamp,
    ) -> Result<Vec<(String, u64)>>;
}
