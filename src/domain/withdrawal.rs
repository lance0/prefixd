use jiff::Timestamp;
use sqlx::FromRow;
use uuid::Uuid;

use crate::bgp::{FlowSpecAnnouncer, RetryPolicy};
use crate::db::RepositoryTrait;
use crate::error::{ConflictCause, PrefixdError, Result};
use crate::fence::{HeldEpoch, Turn};

use super::{
    ActionParams, ActionType, DeferredUnban, FlowSpecAction, FlowSpecNlri, FlowSpecRule,
    MatchCriteria, Mitigation, MitigationStatus,
};

/// The speaker route a mitigation describes. FlowSpec-only paths match on the kind and
/// fail closed on a blackhole; it is never coerced into an any-protocol FlowSpec discard.
#[derive(Debug, Clone)]
pub enum MitigationRoute {
    FlowSpec(FlowSpecRule),
    /// Unicast host route. Its match holds only the host prefix.
    Blackhole {
        prefix: String,
    },
}

impl MitigationRoute {
    pub fn new(action_type: ActionType, criteria: &MatchCriteria, params: &ActionParams) -> Self {
        match action_type {
            ActionType::Police | ActionType::Discard | ActionType::Mark => Self::FlowSpec(
                FlowSpecRule::new(
                    FlowSpecNlri::from(criteria),
                    FlowSpecAction {
                        dscp: params.dscp,
                        action_type,
                        rate_bps: params.rate_bps,
                    },
                )
                .with_owner(params.injection_owner.clone())
                .with_route_targets(
                    criteria
                        .scope
                        .as_ref()
                        .map_or_else(Vec::new, |scope| scope.route_targets.clone()),
                ),
            ),
            ActionType::Blackhole => Self::Blackhole {
                prefix: criteria.dst_prefix.clone(),
            },
        }
    }

    pub fn of(mitigation: &Mitigation) -> Self {
        Self::new(
            mitigation.action_type,
            &mitigation.match_criteria,
            &mitigation.action_params,
        )
    }

    /// The `withdrawal_requests.rule_kind` value for this route.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::FlowSpec(_) => FLOWSPEC_KIND,
            Self::Blackhole { .. } => "blackhole",
        }
    }

    /// Error-message noun for this kind.
    fn noun(&self) -> &'static str {
        match self {
            Self::FlowSpec(_) => "FlowSpec rule",
            Self::Blackhole { .. } => "blackhole route",
        }
    }

    /// Kind-discriminated: a blackhole never shares a key with a FlowSpec rule.
    pub fn ownership_key(&self) -> String {
        match self {
            Self::FlowSpec(rule) => ownership_key(rule),
            Self::Blackhole { prefix } => super::blackhole_identity(prefix),
        }
    }

    pub fn into_flowspec(self) -> Result<FlowSpecRule> {
        match self {
            Self::FlowSpec(rule) => Ok(rule),
            Self::Blackhole { .. } => Err(not_flowspec(self.kind())),
        }
    }
}

const FLOWSPEC_KIND: &str = "flowspec";
const BLACKHOLE_KIND: &str = "blackhole";

/// A completion raced with reconciliation or another writer that already
/// claimed the saved operation.
pub(crate) const WITHDRAWAL_NO_LONGER_PENDING: &str = "withdrawal operation is no longer pending";

/// The route a withdrawal deletes, parsed from its intent with identity checked.
enum PersistedRoute {
    FlowSpec(FlowSpecRule),
    Blackhole(super::BlackholeRule),
}

fn not_flowspec(kind: &str) -> PrefixdError {
    PrefixdError::Internal(format!("{kind} route cannot use a FlowSpec path"))
}

/// A row left out of a batched safelist withdrawal record, with its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalConflict {
    pub mitigation_id: Uuid,
    pub message: String,
}

/// One atomic batch of newly recorded safelist withdrawal intents.
#[derive(Debug, Default)]
pub struct WithdrawalBatchOutcome {
    /// Requests this call inserted, in input order.
    pub stored: Vec<WithdrawalRequest>,
    /// Covered rows that no longer matched or already had pending intent.
    pub conflicts: Vec<WithdrawalConflict>,
}

/// Immutable deletion intent; an uncertain RPC must never turn it back into an announcement.
#[derive(Debug, Clone, FromRow)]
pub struct WithdrawalRequest {
    pub operation_id: Uuid,
    pub mitigation_id: Uuid,
    pub pop: String,
    pub nlri_hash: String,
    /// Route kind `rule_json` describes; rows from before migration 016 are FlowSpec.
    pub rule_kind: String,
    pub rule_json: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub mitigation_updated_at: Timestamp,
    pub terminal_status: String,
    pub speaker_delete_required: bool,
    pub actor_type: String,
    pub actor: String,
    pub reason: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub requested_at: Timestamp,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub completed_at: Option<Timestamp>,
    /// NULL only for legacy or explicitly unbound mock/test operations.
    pub target_id: Option<Uuid>,
    /// The bound source of a detector unban, kept for the completion audit
    /// and metric whoever completes it; NULL for every other withdrawal and
    /// for requests from before migration 024.
    pub detector_source: Option<String>,
}

impl WithdrawalRequest {
    pub fn new(
        mitigation: &Mitigation,
        expired: bool,
        actor_type: &str,
        actor: &str,
        reason: String,
        speaker_delete_required: bool,
    ) -> Result<Self> {
        // A blackhole records its frozen route, never one rebuilt from configuration.
        let (nlri_hash, rule_kind, rule_json) = match MitigationRoute::of(mitigation) {
            MitigationRoute::FlowSpec(rule) => (
                rule.nlri_hash(),
                FLOWSPEC_KIND,
                serde_json::to_string(&rule)?,
            ),
            MitigationRoute::Blackhole { .. } => {
                let rule = super::blackhole_rule(mitigation)?;
                (
                    rule.identity(),
                    BLACKHOLE_KIND,
                    serde_json::to_string(&rule)?,
                )
            }
        };
        Ok(Self {
            operation_id: Uuid::new_v4(),
            mitigation_id: mitigation.mitigation_id,
            pop: mitigation.pop.clone(),
            nlri_hash,
            rule_kind: rule_kind.into(),
            rule_json,
            mitigation_updated_at: mitigation.updated_at,
            terminal_status: if expired { "expired" } else { "withdrawn" }.into(),
            speaker_delete_required,
            actor_type: actor_type.into(),
            actor: actor.into(),
            reason,
            requested_at: Timestamp::now(),
            completed_at: None,
            target_id: None,
            detector_source: None,
        })
    }

    /// The completion audit for `finished`, the row this operation just ended.
    pub fn audit_entry(&self, finished: &Mitigation) -> crate::observability::AuditEntry {
        use crate::observability::{ActorType, AuditEntry};
        let actor_type = ActorType::from_recorded(&self.actor_type);
        let mut details = serde_json::json!({
            "reason": self.reason,
            "operation_id": self.operation_id,
            // Always the request's time, however much later it was completed.
            "requested_at": self.requested_at,
            // The scheduled expiry this operation cut short, and when the lifetime ended.
            "previous_expires_at": finished.expires_at,
            "ended_at": finished.withdrawn_at,
        });
        if let Some(source) = &self.detector_source {
            details["source"] = serde_json::json!(source);
        }
        // A deferred unban ends in exactly one completion entry: its own,
        // carrying when it was deferred, or another operation's, naming it.
        if let Some(deferred) = &finished.deferred_by {
            if deferred.operation_id == self.operation_id {
                details["deferred_at"] = serde_json::json!(deferred.deferred_at);
            } else {
                details["superseded_deferral"] = serde_json::json!(deferred.operation_id);
            }
        }
        AuditEntry::new(
            actor_type,
            Some(self.actor.clone()),
            if self.is_expiry() {
                "expire"
            } else {
                "withdraw"
            },
            Some("mitigation"),
            Some(self.mitigation_id.to_string()),
            details,
        )
    }

    pub fn is_expiry(&self) -> bool {
        self.terminal_status == "expired"
    }

    /// The `prefixd_mitigations_withdrawn_total` reason for completing this
    /// request, the same whether the caller or reconciliation completes it.
    pub fn withdrawn_metric_reason(&self) -> &'static str {
        // A detector unban stays `detector_unban` whoever made the claim: an
        // ingest token, or an Admin, mTLS client or `none` mode as operator.
        if self.detector_source.is_some() {
            return "detector_unban";
        }
        match (self.actor_type.as_str(), self.actor.as_str()) {
            ("detector", _) => "detector_unban",
            ("system", super::SAFELIST_RECHECK_ACTOR) => "safelisted",
            _ => "operator",
        }
    }

    /// The persisted FlowSpec rule; any other kind fails closed before parsing.
    pub fn flowspec_rule(&self) -> Result<FlowSpecRule> {
        if self.rule_kind != FLOWSPEC_KIND {
            return Err(not_flowspec(&self.rule_kind));
        }
        Ok(serde_json::from_str(&self.rule_json)?)
    }

    /// The persisted route of either kind; an unknown kind or a rule whose
    /// identity differs from `nlri_hash` fails closed.
    fn persisted_route(&self) -> Result<PersistedRoute> {
        let (route, identity) = match self.rule_kind.as_str() {
            FLOWSPEC_KIND => {
                let rule = self.flowspec_rule()?;
                let identity = rule.nlri_hash();
                (PersistedRoute::FlowSpec(rule), identity)
            }
            BLACKHOLE_KIND => {
                let rule: super::BlackholeRule =
                    serde_json::from_str(&self.rule_json).map_err(|e| {
                        PrefixdError::Internal(format!(
                            "invalid rule_json for withdrawal {}: {}",
                            self.operation_id,
                            super::blackhole::stored_route_error(&e)
                        ))
                    })?;
                let identity = rule.identity();
                (PersistedRoute::Blackhole(rule), identity)
            }
            kind => {
                return Err(PrefixdError::Internal(format!(
                    "unknown withdrawal rule kind {kind:?}"
                )));
            }
        };
        if identity != self.nlri_hash {
            return Err(PrefixdError::Internal(
                "withdrawal rule identity does not match persisted intent".into(),
            ));
        }
        Ok(route)
    }

    /// The persisted blackhole route, with its recorded owner; `None` for
    /// FlowSpec or unreadable intent.
    pub fn blackhole_rule(&self) -> Option<super::BlackholeRule> {
        match self.persisted_route() {
            Ok(PersistedRoute::Blackhole(rule)) => Some(rule),
            _ => None,
        }
    }

    /// The ownership key this pending deletion blocks, for either kind.
    pub fn ownership_key(&self) -> Result<String> {
        Ok(match self.persisted_route()? {
            PersistedRoute::FlowSpec(rule) => ownership_key(&rule),
            PersistedRoute::Blackhole(rule) => rule.identity(),
        })
    }
}

/// The identity a withdrawal request records for `mitigation`'s route.
fn request_identity(mitigation: &Mitigation) -> Result<String> {
    match MitigationRoute::of(mitigation) {
        MitigationRoute::FlowSpec(rule) => Ok(rule.nlri_hash()),
        MitigationRoute::Blackhole { .. } => Ok(super::blackhole_rule(mitigation)?.identity()),
    }
}

/// The FlowSpec rule for a mitigation; a blackhole is an error, never a FlowSpec discard.
pub fn mitigation_rule(mitigation: &Mitigation) -> Result<FlowSpecRule> {
    MitigationRoute::of(mitigation).into_flowspec()
}

/// Caller holds the controller's lifecycle mutex through preparation, RPC and finalization.
#[allow(
    clippy::too_many_arguments,
    reason = "Persist immutable withdrawal metadata together with its verified speaker target"
)]
pub async fn request_withdrawal(
    repo: &dyn RepositoryTrait,
    mitigation: &Mitigation,
    expired: bool,
    actor_type: &str,
    actor: &str,
    reason: String,
    speaker_delete_required: bool,
    binding: Option<&super::VerifiedSpeakerBinding>,
) -> Result<WithdrawalRequest> {
    request_withdrawal_at(
        repo,
        mitigation,
        expired,
        actor_type,
        actor,
        reason,
        speaker_delete_required,
        binding,
        Timestamp::now(),
        None,
    )
    .await
}

/// [`request_withdrawal`] against the injected lifecycle clock and, for a pass
/// that read its candidates earlier, the fence epoch it read them in.
#[allow(
    clippy::too_many_arguments,
    reason = "Persist immutable withdrawal metadata with the injected clock"
)]
pub async fn request_withdrawal_at(
    repo: &dyn RepositoryTrait,
    mitigation: &Mitigation,
    expired: bool,
    actor_type: &str,
    actor: &str,
    reason: String,
    speaker_delete_required: bool,
    binding: Option<&super::VerifiedSpeakerBinding>,
    now: Timestamp,
    fence: Option<HeldEpoch<'_>>,
) -> Result<WithdrawalRequest> {
    let request = WithdrawalRequest::new(
        mitigation,
        expired,
        actor_type,
        actor,
        reason,
        // A simulation was never sent to the speaker, so its deletion stays local in any mode.
        speaker_delete_required && !mitigation.is_dry_run_origin(),
    )?;
    persist_withdrawal_at(repo, request, None, binding, now, fence).await
}

/// Persist the immutable withdrawal intent a deferred unban decided at defer
/// time (ADR 036 §2). It reuses the deferral's operation ID and attribution,
/// so the completion audit, metric and alert match an immediate unban.
pub(crate) fn deferred_withdrawal_request(
    mitigation: &Mitigation,
    speaker_delete_required: bool,
) -> Result<WithdrawalRequest> {
    let deferred = mitigation
        .deferred_by
        .as_ref()
        .ok_or_else(|| PrefixdError::Internal("mitigation has no deferred unban".into()))?;
    let mut request = WithdrawalRequest::new(
        mitigation,
        false,
        &deferred.actor_type,
        &deferred.actor,
        deferred.reason.clone(),
        speaker_delete_required && !mitigation.is_dry_run_origin(),
    )?;
    request.operation_id = deferred.operation_id;
    request.detector_source = Some(deferred.source.clone());
    Ok(request)
}

pub async fn request_deferred_withdrawal(
    repo: &dyn RepositoryTrait,
    mitigation: &Mitigation,
    speaker_delete_required: bool,
    binding: Option<&super::VerifiedSpeakerBinding>,
    now: Timestamp,
    fence: Option<HeldEpoch<'_>>,
) -> Result<WithdrawalRequest> {
    let request = deferred_withdrawal_request(mitigation, speaker_delete_required)?;
    // Shared-rule ownership protection must read the lifecycle clock that
    // selected this row for deletion, not wall time.
    persist_withdrawal_at(repo, request, Some(mitigation), binding, now, fence).await
}

/// A detector unban to record inside the ban's hold (ADR 036 §1). Nothing is
/// sent to the speaker; expiry completes it at the lowered deadline.
pub struct PreparedDetectorDeferral {
    pub mitigation_id: Uuid,
    pub deferred: DeferredUnban,
    pub hold_until: Timestamp,
    /// The row already carries a deferral; this event records only its own
    /// replay decision and keeps the first operation ID.
    pub already_deferred: bool,
}

/// Persisted results of one unban's atomic commit.
#[derive(Debug)]
pub struct UnbanCommit {
    /// Newly deferred rows as written, excluding repeats and pending withdrawals.
    pub updated: Vec<Mitigation>,
    pub requests: Vec<WithdrawalRequest>,
    /// Every target in selection order, whatever its disposition.
    pub targets: Vec<Uuid>,
    pub deferred_ids: Vec<Uuid>,
    /// Rules left as they are for another attack (ADR 045). Not targets.
    pub kept_ids: Vec<Uuid>,
    /// The first target that was refused. The others were stored.
    pub refusal: Option<PrefixdError>,
}

/// What [`crate::db::RepositoryTrait::begin_unban_plan`] did with an unban.
#[derive(Debug)]
pub enum UnbanPlanOutcome {
    Committed(UnbanCommit),
    /// The same detector event committed after the caller's replay lookup.
    /// Nothing was written; answer from the stored decision.
    AlreadyRecorded(crate::db::UnbanReplay),
}

#[cfg(test)]
impl UnbanPlanOutcome {
    pub(crate) fn committed(self) -> UnbanCommit {
        match self {
            Self::Committed(commit) => commit,
            Self::AlreadyRecorded(original) => panic!("already recorded: {original:?}"),
        }
    }
}

/// The fence epoch one unban began in, and whether its COMMIT may have been
/// sent. Until then a failure proves that nothing was stored.
pub struct UnbanCommitGuard<'a> {
    fence: &'a crate::fence::ControllerFence,
    epoch: u64,
    sent: std::sync::OnceLock<Vec<Mitigation>>,
}

impl<'a> UnbanCommitGuard<'a> {
    pub fn new(fence: &'a crate::fence::ControllerFence, epoch: u64) -> Self {
        Self {
            fence,
            epoch,
            sent: Default::default(),
        }
    }

    /// Before answering from another event record instead of committing.
    pub(crate) fn ensure_held(&self) -> Result<()> {
        self.fence.ensure_epoch(self.epoch)
    }

    /// The repository's last step before COMMIT. `active` is what the POP's
    /// active rules are once it lands; empty when the unban changes none. The
    /// caller's timeout alone can let a COMMIT start after `deadline`: it polls
    /// the plan first, which can find a database answer that waited.
    pub(crate) fn enter_commit(
        &self,
        active: Vec<Mitigation>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        self.ensure_held()?;
        if tokio::time::Instant::now() >= deadline {
            return Err(PrefixdError::DatabaseBudgetExceeded);
        }
        let _ = self.sent.set(active);
        Ok(())
    }

    /// The rules of a COMMIT that was sent, whatever its answer: after a failure
    /// the deferrals may have landed. `None` proves that nothing was stored.
    pub fn sent(&self) -> Option<&[Mitigation]> {
        self.sent.get().map(Vec::as_slice)
    }
}

/// Validate a deferral target exactly as an immediate withdrawal is validated,
/// then build the stored deferral identity. The operation ID is assigned here,
/// at the moment the withdrawal was decided.
#[allow(
    clippy::too_many_arguments,
    reason = "Prepare a deferral with its verified target and injected clock"
)]
pub fn prepare_detector_deferral(
    owners: &[Mitigation],
    mitigation: &Mitigation,
    source: &str,
    actor_type: &str,
    actor: &str,
    reason: String,
    unban_event_id: Uuid,
    hold_until: Timestamp,
    binding: Option<&super::VerifiedSpeakerBinding>,
    now: Timestamp,
) -> Result<PreparedDetectorDeferral> {
    let mut request =
        WithdrawalRequest::new(mitigation, false, actor_type, actor, reason.clone(), false)?;
    request.detector_source = Some(source.into());
    request.target_id = binding.map(super::VerifiedSpeakerBinding::target_id);
    if let Some(binding) = binding {
        binding.validate_request(&request.pop, request.target_id)?;
    }
    check_owner_in(&request, owners, now)?;
    Ok(PreparedDetectorDeferral {
        mitigation_id: mitigation.mitigation_id,
        // A second unban inside the hold keeps the first deferral and records
        // only its own replay decision.
        already_deferred: mitigation.deferred_by.is_some(),
        deferred: mitigation.deferred_by.clone().unwrap_or(DeferredUnban {
            operation_id: request.operation_id,
            event_id: unban_event_id,
            source: source.into(),
            actor_type: actor_type.into(),
            actor: actor.into(),
            reason,
            deferred_at: now,
        }),
        hold_until,
    })
}

/// Build the withdrawal intent of a deferral whose deadline has passed before
/// reconciliation expired the row, reusing its stored identity (ADR 036 §4).
pub fn prepare_stored_deferral_withdrawal(
    owners: &[Mitigation],
    mitigation: &Mitigation,
    speaker_delete_required: bool,
    binding: Option<&super::VerifiedSpeakerBinding>,
    now: Timestamp,
) -> Result<WithdrawalRequest> {
    let mut request = deferred_withdrawal_request(mitigation, speaker_delete_required)?;
    if let Some(binding) = binding {
        request.target_id = Some(binding.target_id());
        binding.validate_request(&request.pop, request.target_id)?;
    }
    check_owner_in(&request, owners, now)?;
    Ok(request)
}

/// Prepare a detector withdrawal without writing it. The repository commits
/// all prepared intents together with the unban's replay record.
#[allow(
    clippy::too_many_arguments,
    reason = "Prepare immutable detector intent with its verified target and clock"
)]
pub fn prepare_detector_withdrawal(
    owners: &[Mitigation],
    mitigation: &Mitigation,
    source: &str,
    actor_type: &str,
    actor: &str,
    reason: String,
    speaker_delete_required: bool,
    binding: Option<&super::VerifiedSpeakerBinding>,
    now: Timestamp,
) -> Result<WithdrawalRequest> {
    let mut request = WithdrawalRequest::new(
        mitigation,
        false,
        actor_type,
        actor,
        reason,
        speaker_delete_required && !mitigation.is_dry_run_origin(),
    )?;
    request.detector_source = Some(source.into());
    request.target_id = binding.map(super::VerifiedSpeakerBinding::target_id);
    if let Some(binding) = binding {
        binding.validate_request(&request.pop, request.target_id)?;
    }
    check_owner_in(&request, owners, now)?;
    Ok(request)
}

/// The scheduler passes the row it read under the current lock. Other callers
/// may hold an earlier snapshot, so fetch their current row before validation.
pub(crate) async fn persist_withdrawal_at(
    repo: &dyn RepositoryTrait,
    mut request: WithdrawalRequest,
    current: Option<&Mitigation>,
    binding: Option<&super::VerifiedSpeakerBinding>,
    now: Timestamp,
    fence: Option<HeldEpoch<'_>>,
) -> Result<WithdrawalRequest> {
    request.target_id = binding.map(super::VerifiedSpeakerBinding::target_id);
    if let Some(binding) = binding {
        binding.validate_request(&request.pop, request.target_id)?;
    }
    if current.is_some() {
        let owners = repo.active_mitigations_for_pop(&request.pop).await?;
        check_owner_in(&request, &owners, now)?;
    } else {
        check_withdrawal_owner_at(repo, &request, now).await?;
    }
    // A pass that is already stale waits for no row lock. The repository
    // checks again after that wait.
    if let Some((fence, epoch)) = fence {
        fence.ensure_epoch(epoch)?;
    }
    repo.begin_withdrawal(&request, fence).await
}

pub(crate) fn ownership_key(rule: &FlowSpecRule) -> String {
    let mut nlri = rule.nlri.clone();
    nlri.dst_ports.sort_unstable();
    nlri.dst_ports.dedup();
    nlri.compute_hash()
}

/// Caller holds the lifecycle mutex; reject ambiguous or deleting owners before consuming an event ID.
pub async fn find_mitigation_owner(
    repo: &dyn RepositoryTrait,
    pop: &str,
    route: &MitigationRoute,
    scope_hash: &str,
) -> Result<Option<Mitigation>> {
    let pending = repo.pending_withdrawals(Some(pop)).await?;
    let active = repo.active_mitigations_for_pop(pop).await?;
    select_mitigation_owner(&pending, &active, route, scope_hash).map(|owner| owner.cloned())
}

/// The decision of [`find_mitigation_owner`], on rows read once for many rules.
pub(crate) fn select_mitigation_owner<'a, 'p>(
    pending: impl IntoIterator<Item = &'p WithdrawalRequest>,
    active: impl IntoIterator<Item = &'a Mitigation>,
    route: &MitigationRoute,
    scope_hash: &str,
) -> Result<Option<&'a Mitigation>> {
    let key = route.ownership_key();
    let owners: Vec<_> = active
        .into_iter()
        .filter(|owner| {
            owner.scope_hash == scope_hash
                || owner.match_criteria.scope_hash_for(owner.action_type) == scope_hash
                || MitigationRoute::of(owner).ownership_key() == key
        })
        .collect();
    for request in pending {
        if request.ownership_key()? == key
            || owners
                .iter()
                .any(|owner| owner.mitigation_id == request.mitigation_id)
        {
            return Err(PrefixdError::PendingWithdrawal {
                route: route.noun(),
            });
        }
    }
    if owners.len() > 1 {
        return Err(PrefixdError::conflict(
            ConflictCause::ActiveMitigation,
            format!("{} has multiple active owners", route.noun()),
        ));
    }
    Ok(owners.into_iter().next())
}

#[cfg(test)]
async fn check_withdrawal_owner(
    repo: &dyn RepositoryTrait,
    request: &WithdrawalRequest,
) -> Result<()> {
    check_withdrawal_owner_at(repo, request, Timestamp::now())
        .await
        .map(drop)
}

/// Check ownership against the injected lifecycle clock.
async fn check_withdrawal_owner_at(
    repo: &dyn RepositoryTrait,
    request: &WithdrawalRequest,
    now: Timestamp,
) -> Result<Mitigation> {
    let current = repo
        .get_mitigation(request.mitigation_id)
        .await?
        .ok_or(PrefixdError::MitigationNotFound(request.mitigation_id))?;
    let owners = repo.active_mitigations_for_pop(&request.pop).await?;
    validate_withdrawal_owner(request, &current, &owners, now)?;
    Ok(current)
}

/// [`check_withdrawal_owner_at`] against a snapshot the caller read under the
/// lifecycle mutex. Only the detector unban plan repeats it after locking the
/// rows; every withdrawal repeats it before its delete.
pub(crate) fn check_owner_in(
    request: &WithdrawalRequest,
    owners: &[Mitigation],
    now: Timestamp,
) -> Result<()> {
    let current = owners
        .iter()
        .find(|owner| owner.mitigation_id == request.mitigation_id)
        .ok_or_else(|| {
            PrefixdError::conflict(
                ConflictCause::WithdrawalState,
                "withdrawal intent no longer matches mitigation",
            )
        })?;
    validate_withdrawal_owner(request, current, owners, now)
}

/// The transaction repeats this check after locking the mitigation row.
pub(crate) fn validate_withdrawal_owner(
    request: &WithdrawalRequest,
    current: &Mitigation,
    owners: &[Mitigation],
    now: Timestamp,
) -> Result<()> {
    // PostgreSQL stores timestamptz at microsecond precision, while an
    // admission request may carry a nanosecond clock value in memory.
    if !current.is_active()
        || current.pop != request.pop
        || current.updated_at.as_microsecond() != request.mitigation_updated_at.as_microsecond()
        || MitigationRoute::of(current).kind() != request.rule_kind
        || request_identity(current)? != request.nlri_hash
    {
        return Err(PrefixdError::conflict(
            ConflictCause::WithdrawalState,
            "withdrawal intent no longer matches mitigation",
        ));
    }
    let route = MitigationRoute::of(current);
    let key = route.ownership_key();
    if owners.iter().any(|owner| {
        owner.mitigation_id != request.mitigation_id
            && owner.is_active()
            && owner.pop == request.pop
            && owner.expires_at > now
            && MitigationRoute::of(owner).ownership_key() == key
    }) {
        return Err(PrefixdError::conflict(
            ConflictCause::ActiveMitigation,
            format!("{} has another active owner", route.noun()),
        ));
    }
    Ok(())
}

/// `turn` is the one `request` was selected in. This keeps no router for a
/// blackhole with providers: use it only when no add was sent for the row.
pub async fn execute_withdrawal(
    repo: &dyn RepositoryTrait,
    announcer: &dyn FlowSpecAnnouncer,
    dry_run: bool,
    request: &WithdrawalRequest,
    binding: Option<&super::VerifiedSpeakerBinding>,
    policy: RetryPolicy,
    turn: &Turn,
) -> Result<Mitigation> {
    finish_withdrawal_request(
        repo,
        announcer,
        dry_run,
        request,
        binding,
        policy,
        &crate::clock::SystemClock,
        turn,
        None,
    )
    .await
}

/// Complete a request that needs no speaker deletion, without a speaker connection.
/// Only offline maintenance, which holds its own fence session, passes no `fence`.
pub async fn complete_local_withdrawal(
    repo: &dyn RepositoryTrait,
    request: &WithdrawalRequest,
    binding: Option<&super::VerifiedSpeakerBinding>,
    fence: Option<HeldEpoch<'_>>,
) -> Result<Mitigation> {
    // No speaker call happens, so the attempt budget cannot apply.
    complete_request(
        repo,
        None,
        false,
        request,
        binding,
        RetryPolicy::Durable,
        &crate::clock::SystemClock,
        fence,
        None,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Complete one intent with its verified target, policy, clock and turn"
)]
pub(crate) async fn finish_withdrawal_request(
    repo: &dyn RepositoryTrait,
    announcer: &dyn FlowSpecAnnouncer,
    dry_run: bool,
    request: &WithdrawalRequest,
    binding: Option<&super::VerifiedSpeakerBinding>,
    policy: RetryPolicy,
    clock: &dyn crate::clock::Clock,
    turn: &Turn,
    sessions: Option<&super::SessionRead<'_>>,
) -> Result<Mitigation> {
    complete_request(
        repo,
        Some((announcer, turn)),
        dry_run,
        request,
        binding,
        policy,
        clock,
        Some(turn.held()),
        sessions,
    )
    .await
}

/// A speaker comes with the turn its delete needs; without one, only local
/// intent can complete.
#[allow(
    clippy::too_many_arguments,
    reason = "Complete one intent with its verified target, policy, clock and turn"
)]
async fn complete_request(
    repo: &dyn RepositoryTrait,
    speaker: Option<(&dyn FlowSpecAnnouncer, &Turn)>,
    dry_run: bool,
    request: &WithdrawalRequest,
    binding: Option<&super::VerifiedSpeakerBinding>,
    policy: RetryPolicy,
    clock: &dyn crate::clock::Clock,
    fence: Option<HeldEpoch<'_>>,
    sessions: Option<&super::SessionRead<'_>>,
) -> Result<Mitigation> {
    let announcer = speaker.map(|(announcer, _)| announcer);
    let ensure_held = || fence.map_or(Ok(()), |(fence, epoch)| fence.ensure_epoch(epoch));
    let validate_target = |request: &WithdrawalRequest| match binding {
        Some(binding) => {
            if let Some(announcer) = announcer {
                binding.validate_backend(announcer.backend())?;
            }
            binding.validate_request(&request.pop, request.target_id)
        }
        None if announcer.is_none_or(|announcer| announcer.backend() == "mock")
            && request.target_id.is_none() =>
        {
            Ok(())
        }
        None => Err(super::binding_mismatch()),
    };
    validate_target(request)?;
    let request = repo
        .pending_withdrawal(request.operation_id, &request.pop)
        .await?
        .filter(|pending| pending.mitigation_id == request.mitigation_id)
        .ok_or_else(|| {
            PrefixdError::conflict(ConflictCause::WithdrawalState, WITHDRAWAL_NO_LONGER_PENDING)
        })?;
    // Do not trust the caller's clone: validate the freshly fetched persisted intent.
    validate_target(&request)?;
    if request.speaker_delete_required && dry_run {
        return Err(PrefixdError::conflict(
            ConflictCause::PendingWithdrawal,
            "pending withdrawal requires enforced mode",
        ));
    }
    if request.speaker_delete_required && announcer.is_none() {
        return Err(PrefixdError::conflict(
            ConflictCause::PendingWithdrawal,
            "pending withdrawal requires a speaker deletion",
        ));
    }
    let current = check_withdrawal_owner_at(repo, &request, clock.now()).await?;
    // Another controller may have completed this request and admitted a new
    // owner of the same key during those reads.
    ensure_held()?;
    let route = request.persisted_route()?;
    let start = tokio::time::Instant::now();
    let mut unreached = Vec::new();
    let mut rpc_seconds = 0.0;
    if request.speaker_delete_required
        && let Some((announcer, turn)) = speaker
    {
        let bounded = policy.is_bounded();
        // Each kind deletes only its own persisted route; an error keeps the intent pending.
        let deleted = match &route {
            PersistedRoute::FlowSpec(rule) => {
                announcer.match_support().require(&rule.nlri)?;
                if bounded {
                    announcer.withdraw_bounded(rule, turn).await
                } else {
                    announcer.withdraw(rule, turn).await
                }
            }
            PersistedRoute::Blackhole(rule) => {
                // The recorded owner, never the current configuration or an override.
                let blackhole = announcer.blackhole().ok_or_else(|| {
                    PrefixdError::conflict(
                        ConflictCause::PendingWithdrawal,
                        "pending blackhole withdrawal requires a blackhole-capable speaker",
                    )
                })?;
                if bounded {
                    blackhole
                        .withdraw_blackhole_bounded(&rule.prefix, &rule.owner, turn)
                        .await
                } else {
                    blackhole
                        .withdraw_blackhole(&rule.prefix, &rule.owner, turn)
                        .await
                }
            }
        };
        // A reply that came after the turn ended says nothing about the row.
        turn.ensure()?;
        deleted?;
        rpc_seconds = start.elapsed().as_secs_f64();
        if let (Some(sessions), Some(upstreams)) = (sessions, &current.upstreams) {
            // An interactive caller waits for the speaker once: the delete used
            // a part of its deadline.
            let budget = if bounded {
                crate::bgp::GUARDED_RPC_DEADLINE.saturating_sub(start.elapsed())
            } else {
                crate::bgp::GUARDED_RPC_DEADLINE
            };
            unreached = sessions.unreached(announcer, upstreams, budget).await;
        }
    } else if let (Some(sessions), Some(upstreams)) = (sessions, &current.upstreams)
        && !current.is_dry_run_origin()
    {
        // Ended in dry-run mode: the route may still be at the speaker and beyond.
        unreached = sessions.unchecked(upstreams);
    }
    let mitigation = repo
        .finish_withdrawal(&request, &unreached, fence)
        .await?
        .ok_or_else(|| {
            PrefixdError::conflict(
                ConflictCause::WithdrawalState,
                "withdrawal completion no longer matches mitigation",
            )
        })?;
    if request.speaker_delete_required
        && let Some(announcer) = announcer
    {
        let backend = crate::observability::metrics::backend_label(announcer.backend());
        crate::observability::metrics::ANNOUNCEMENTS_TOTAL
            .with_label_values(&[backend, "withdrawn"])
            .inc();
        crate::observability::metrics::ANNOUNCEMENTS_LATENCY
            .with_label_values(&[backend])
            .observe(rpc_seconds);
    }
    debug_assert!(matches!(
        mitigation.status,
        MitigationStatus::Withdrawn | MitigationStatus::Expired
    ));
    Ok(mitigation)
}

pub const RETIRE_DRY_RUN_FLAG: &str = "--retire-dry-run-intent";

/// Live dry-run simulations at `pop` without a pending withdrawal. Expired rows and
/// pending requests are left to the scheduler, which completes them locally.
pub async fn dry_run_intent(repo: &dyn RepositoryTrait, pop: &str) -> Result<Vec<Mitigation>> {
    let pending = repo.pending_withdrawals(Some(pop)).await?;
    let now = Timestamp::now();
    Ok(repo
        .active_mitigations_for_pop(pop)
        .await?
        .into_iter()
        .filter(|m| {
            m.is_dry_run_origin()
                && m.expires_at > now
                && !pending.iter().any(|r| r.mitigation_id == m.mitigation_id)
        })
        .collect())
}

/// Enforced mode must not inherit simulations as desired speaker state.
pub async fn check_enforced_startup(repo: &dyn RepositoryTrait, pop: &str) -> Result<()> {
    let count = dry_run_intent(repo, pop).await?.len();
    if count > 0 {
        return Err(PrefixdError::conflict(
            ConflictCause::DryRunOwner,
            format!(
                "{count} unexpired dry-run mitigation(s) at POP {pop} would become enforced intent; \
                 retire them locally once with {RETIRE_DRY_RUN_FLAG}"
            ),
        ));
    }
    Ok(())
}

/// Retire every live simulation through an audited, local-only withdrawal; no speaker call.
pub async fn retire_dry_run_intent(
    repo: &dyn RepositoryTrait,
    pop: &str,
    binding: Option<&super::VerifiedSpeakerBinding>,
) -> Result<usize> {
    let intent = dry_run_intent(repo, pop).await?;
    for mitigation in &intent {
        let request = request_withdrawal(
            repo,
            mitigation,
            false,
            "system",
            "retire-dry-run-intent",
            "dry-run simulation retired before enforced operation".into(),
            false,
            binding,
        )
        .await?;
        complete_local_withdrawal(repo, &request, binding, None).await?;
        tracing::info!(mitigation_id = %mitigation.mitigation_id, operation_id = %request.operation_id,
            "retired dry-run mitigation locally");
    }
    Ok(intent.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bgp::{FlowSpecReader, FlowSpecWriter, MockAnnouncer},
        db::MockRepository,
        domain::{
            ActionParams, ActionType, AttackVector, FragmentMatch, MatchCriteria, MitigationIntent,
            PacketLengthRange,
        },
    };

    fn mitigation(prefix: &str) -> Mitigation {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "test".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 60,
                reason: "test".into(),

                unban_hold_seconds: 0,
            },
            prefix.split('/').next().unwrap().into(),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        mitigation
    }

    /// A caller-supplied snapshot must still match the freshly read active
    /// owners instead of being accepted on its own.
    #[tokio::test]
    async fn stale_caller_snapshot_is_checked_against_fresh_active_owners() {
        let repo = MockRepository::new();
        let mitigation = mitigation("192.0.2.1/32");
        let request =
            WithdrawalRequest::new(&mitigation, false, "operator", "alice", "test".into(), true)
                .unwrap();
        repo.insert_withdrawal_for_test(request.clone());
        let error = persist_withdrawal_at(
            &repo,
            request,
            Some(&mitigation),
            None,
            Timestamp::now(),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, PrefixdError::Conflict { message, .. } if message == "withdrawal intent no longer matches mitigation"),
            "{error}"
        );
    }

    /// The audit entry keeps the request's actor kind, verb, reason and operation ID.
    #[test]
    fn withdrawal_audit_entry_preserves_actor_kind_and_operation() {
        use crate::observability::ActorType;
        let mitigation = mitigation("192.0.2.1/32");
        for (actor_type, expired, kind, action) in [
            ("operator", false, ActorType::Operator, "withdraw"),
            ("detector", false, ActorType::Detector, "withdraw"),
            ("system", true, ActorType::System, "expire"),
        ] {
            let request =
                WithdrawalRequest::new(&mitigation, expired, actor_type, "a", "why".into(), true)
                    .unwrap();
            let entry = request.audit_entry(&mitigation);
            assert_eq!(
                std::mem::discriminant(&entry.actor_type),
                std::mem::discriminant(&kind),
                "{actor_type}"
            );
            assert_eq!(entry.actor_id.as_deref(), Some("a"));
            assert_eq!(entry.action, action);
            assert_eq!(entry.target_id, Some(mitigation.mitigation_id.to_string()));
            assert_eq!(
                entry.details,
                serde_json::json!({
                    "reason": "why",
                    "operation_id": request.operation_id,
                    "requested_at": request.requested_at,
                    "previous_expires_at": mitigation.expires_at,
                    "ended_at": mitigation.withdrawn_at,
                })
            );
        }
    }

    /// A mock completion later than the request keeps the request's time,
    /// actor, reason and operation ID instead of the completion's values.
    #[tokio::test]
    async fn mock_late_completion_keeps_request_fields() {
        let repo = MockRepository::new();
        let mitigation = mitigation("192.0.2.1/32");
        repo.insert_mitigation(&mitigation).await.unwrap();
        let mut request =
            WithdrawalRequest::new(&mitigation, false, "operator", "alice", "why".into(), true)
                .unwrap();
        request.requested_at = Timestamp::now() - jiff::SignedDuration::from_mins(5);
        let saved = repo.begin_withdrawal(&request, None).await.unwrap();
        let finished = repo
            .finish_withdrawal(&saved, &[], None)
            .await
            .unwrap()
            .expect("pending intent completes");
        assert!(finished.withdrawn_at.unwrap() > saved.requested_at);
        let audit = repo
            .list_audit(&crate::db::ListParams {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        let entry = audit
            .iter()
            .find(|entry| entry.action == "withdraw")
            .expect("withdrawal audit");
        assert_eq!(entry.actor_type, crate::observability::ActorType::Operator);
        assert_eq!(entry.actor_id.as_deref(), Some("alice"));
        assert_eq!(
            entry.details["requested_at"],
            serde_json::to_value(saved.requested_at).unwrap()
        );
        assert_eq!(
            entry.details["ended_at"],
            serde_json::to_value(finished.withdrawn_at).unwrap()
        );
        assert_ne!(entry.details["requested_at"], entry.details["ended_at"]);
        assert_eq!(entry.details["reason"], "why");
        assert_eq!(
            entry.details["operation_id"],
            saved.operation_id.to_string()
        );
    }

    #[test]
    fn vpn_withdrawal_freezes_scope_and_rt_snapshot() {
        let mut mitigation = mitigation("192.0.2.1/32");
        mitigation.match_criteria.scope = Some(
            super::super::VpnScopeSnapshot::new(
                "TRANSIT",
                super::super::VpnFlowSpecIdentity::new(
                    super::super::VpnFlowSpecFamily::Ipv4,
                    "64500:40",
                )
                .unwrap(),
                &["64500:777".into()],
            )
            .unwrap(),
        );
        mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
        let request =
            WithdrawalRequest::new(&mitigation, false, "operator", "test", "test".into(), true)
                .unwrap();
        let before = request.flowspec_rule().unwrap();
        assert_eq!(before.nlri.scope.as_ref().unwrap().rd(), "64500:40");
        assert_eq!(before.route_targets, ["64500:777"]);
        assert_eq!(request.ownership_key().unwrap(), before.nlri_hash());
        mitigation.match_criteria.scope.as_mut().unwrap().identity =
            super::super::VpnFlowSpecIdentity::new(
                super::super::VpnFlowSpecFamily::Ipv4,
                "64500:41",
            )
            .unwrap();
        mitigation
            .match_criteria
            .scope
            .as_mut()
            .unwrap()
            .route_targets = vec!["64500:888".into()];
        let after = MitigationRoute::of(&mitigation).into_flowspec().unwrap();
        assert_ne!(before.nlri_hash(), after.nlri_hash());
        let restored = request.flowspec_rule().unwrap();
        assert_eq!(
            serde_json::to_value(restored).unwrap(),
            serde_json::to_value(before).unwrap()
        );
    }

    /// The route-target cap bounds configuration only. A scope recorded with
    /// more targets than a configuration may now hold still loads, and its
    /// mitigation withdraws with the recorded targets.
    #[tokio::test]
    async fn recorded_scope_over_the_route_target_cap_stays_withdrawable() {
        let targets = |count: usize| (0..count).map(|n| format!("64500:{n}")).collect::<Vec<_>>();
        let config = |count: usize| {
            crate::config::parse_yaml::<crate::config::BgpConfig>(&format!(
                "backend: mock\nlocal_asn: 65000\nrouter_id: 192.0.2.1\nvpn_scopes:\n  TRANSIT:\n    \
                 family: ipv4\n    rd: '64500:40'\n    route_targets: {:?}\n",
                targets(count)
            ))
            .is_ok_and(|config| config.validate_vpn_scopes().is_ok())
        };
        assert!(!config(33) && config(32));
        let recorded: super::super::VpnScopeSnapshot = serde_json::from_value(serde_json::json!({
            "name": "TRANSIT",
            "identity": {"family": "ipv4", "rd": "64500:40"},
            "route_targets": targets(33),
        }))
        .unwrap();
        let mut mitigation = mitigation("192.0.2.1/32");
        mitigation.match_criteria.scope = Some(recorded);
        mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
        let repo = MockRepository::new();
        let writer = MockAnnouncer::new();
        repo.insert_mitigation(&mitigation).await.unwrap();
        writer
            .announce(
                &mitigation_rule(&mitigation).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        let request = request_withdrawal(
            &repo,
            &mitigation,
            false,
            "operator",
            "alice",
            "drain".into(),
            true,
            None,
        )
        .await
        .unwrap();
        assert_eq!(request.flowspec_rule().unwrap().route_targets, targets(33));
        execute_withdrawal(
            &repo,
            &writer,
            false,
            &request,
            None,
            RetryPolicy::Durable,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap();
        assert!(writer.list_active().await.unwrap().is_empty());
        let stored = repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert!(!stored.is_active());
    }

    #[tokio::test]
    async fn canonical_shared_owner_blocks_delete_before_intent_or_rpc() {
        let repo = MockRepository::new();
        let first = mitigation("2001:db8::1/128");
        let second = mitigation("2001:0DB8:0:0:0:0:0:1/128");
        repo.insert_mitigation(&first).await.unwrap();
        repo.insert_mitigation(&second).await.unwrap();
        assert_eq!(
            mitigation_rule(&first).unwrap().nlri_hash(),
            mitigation_rule(&second).unwrap().nlri_hash()
        );
        assert!(matches!(
            request_withdrawal(
                &repo,
                &first,
                false,
                "operator",
                "alice",
                "test".into(),
                true,
                None
            )
            .await,
            Err(PrefixdError::Conflict { message, .. }) if message == "FlowSpec rule has another active owner"
        ));
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    }

    /// A deferred withdrawal re-checks shared-rule ownership at the lifecycle
    /// clock that selected the row, never wall time (ADR 036 §8).
    #[tokio::test]
    async fn deferred_withdrawal_protects_shared_rules_at_the_injected_clock() {
        let repo = MockRepository::new();
        let deferred_at = Timestamp::now() - jiff::SignedDuration::from_hours(1);
        let mut current = mitigation("2001:db8::1/128");
        current.deferred_by = Some(DeferredUnban {
            operation_id: Uuid::new_v4(),
            event_id: Uuid::new_v4(),
            source: "hold-test".into(),
            actor_type: "operator".into(),
            actor: "anonymous".into(),
            reason: "Detector unban: hold-test".into(),
            deferred_at,
        });
        // The same canonical rule under a second spelling.
        let mut other = mitigation("2001:0DB8:0:0:0:0:0:1/128");
        let now = Timestamp::now();
        // Live at the injected clock, already expired by wall time: only the
        // lifecycle clock protects the shared rule.
        other.expires_at = now - jiff::SignedDuration::from_mins(30);
        repo.insert_mitigation(&current).await.unwrap();
        repo.insert_mitigation(&other).await.unwrap();
        assert!(matches!(
            request_deferred_withdrawal(&repo, &current, false, None, deferred_at, None).await,
            Err(PrefixdError::Conflict { message, .. })
                if message == "FlowSpec rule has another active owner"
        ));
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        // Past that owner's deadline the same clock admits the deletion and
        // preserves the deferral's operation identity.
        let request = request_deferred_withdrawal(
            &repo,
            &current,
            false,
            None,
            now + jiff::SignedDuration::from_mins(1),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            request.operation_id,
            current.deferred_by.as_ref().unwrap().operation_id
        );
        assert_eq!(request.actor_type, "operator");
        assert_eq!(request.detector_source.as_deref(), Some("hold-test"));
    }

    /// A mute speaker: every attempt spends its own deadline and reports no
    /// answer, which is what a wedged daemon looks like to the controller.
    fn mute() -> crate::bgp::MuteFlowSpec {
        crate::bgp::MuteFlowSpec::default()
    }

    /// The operator withdrawal path holds the lifecycle mutex. A timed-out delete
    /// makes one attempt, keeps the recorded intent and stays pending, so
    /// reconciliation completes exactly that request.
    #[tokio::test(start_paused = true)]
    async fn a_timed_out_delete_keeps_the_recorded_intent_and_stays_pending() {
        use crate::bgp::GUARDED_RPC_DEADLINE;
        use std::sync::atomic::Ordering::SeqCst;
        let repo = MockRepository::new();
        let mitigation = mitigation("192.0.2.1/32");
        repo.insert_mitigation(&mitigation).await.unwrap();
        let speaker = mute();
        let request = request_withdrawal(
            &repo,
            &mitigation,
            false,
            "operator",
            "alice",
            "too broad".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let started = tokio::time::Instant::now();
        let error = execute_withdrawal(
            &repo,
            &speaker,
            false,
            &request,
            None,
            RetryPolicy::Bounded,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(error, PrefixdError::BgpWithdrawalFailed(_)),
            "{error}"
        );
        assert!(
            elapsed <= GUARDED_RPC_DEADLINE + std::time::Duration::from_millis(10),
            "{elapsed:?}"
        );
        assert_eq!(
            speaker.deletes.load(SeqCst),
            1,
            "one attempt under the mutex"
        );

        // The recorded intent survives the timeout unchanged.
        let pending = repo
            .pending_withdrawal(request.operation_id, &request.pop)
            .await
            .unwrap()
            .expect("a timed-out delete stays pending");
        assert_eq!(pending.operation_id, request.operation_id);
        assert_eq!(pending.mitigation_id, mitigation.mitigation_id);
        assert_eq!(pending.actor_type, "operator");
        assert_eq!(pending.actor, "alice");
        assert_eq!(pending.reason, "too broad");
        assert_eq!(pending.mitigation_updated_at, request.mitigation_updated_at);
        assert_eq!(pending.nlri_hash, request.nlri_hash);
        assert!(pending.completed_at.is_none());
        assert!(
            repo.get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active(),
            "the row is not withdrawn while the delete is unconfirmed"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn icmp_withdrawal_keeps_its_stored_rule_through_a_timed_out_retry() {
        use crate::bgp::GUARDED_RPC_DEADLINE;
        let repo = MockRepository::new();
        let mut mitigation = mitigation("192.0.2.10/32");
        mitigation.match_criteria = MatchCriteria {
            dst_prefix: "192.0.2.10/32".into(),
            protocol: Some(1),
            dst_ports: Vec::new(),
            icmp_type: Some(8),
            icmp_code: Some(0),
            ..Default::default()
        };
        mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
        repo.insert_mitigation(&mitigation).await.unwrap();
        let request = request_withdrawal(
            &repo,
            &mitigation,
            false,
            "operator",
            "alice",
            "ICMP echo request".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let frozen = request.flowspec_rule().unwrap();
        assert_eq!(frozen.nlri.icmp_type, Some(8));
        assert_eq!(frozen.nlri.icmp_code, Some(0));
        assert!(request.rule_json.contains(r#""icmp_type":8"#));
        assert!(request.rule_json.contains(r#""icmp_code":0"#));
        let started = tokio::time::Instant::now();
        let error = execute_withdrawal(
            &repo,
            &mute(),
            false,
            &request,
            None,
            RetryPolicy::Bounded,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, PrefixdError::BgpWithdrawalFailed(_)),
            "{error}"
        );
        assert!(
            started.elapsed() <= GUARDED_RPC_DEADLINE + std::time::Duration::from_millis(10),
            "{:?}",
            started.elapsed()
        );
        let pending = repo
            .pending_withdrawal(request.operation_id, &request.pop)
            .await
            .unwrap()
            .expect("a timed-out ICMP delete stays pending");
        assert_eq!(pending.nlri_hash, request.nlri_hash);
        assert!(pending.rule_json.contains(r#""icmp_type":8"#));
        assert!(pending.rule_json.contains(r#""icmp_code":0"#));

        let speaker = MockAnnouncer::new();
        speaker
            .announce(
                &mitigation_rule(&mitigation).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        execute_withdrawal(
            &repo,
            &speaker,
            false,
            &request,
            None,
            RetryPolicy::Durable,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap();
        assert!(speaker.list_active().await.unwrap().is_empty());
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    }

    /// Completing one request must not read every pending request: the lookup is
    /// by operation ID, so the cost does not grow with the pending set.
    #[tokio::test]
    async fn completion_reads_only_the_requested_pending_row() {
        let repo = MockRepository::new();
        let speaker = MockAnnouncer::new();
        for suffix in 1..=4 {
            let other = mitigation(&format!("192.0.2.{suffix}/32"));
            repo.insert_mitigation(&other).await.unwrap();
            request_withdrawal(
                &repo,
                &other,
                false,
                "operator",
                "alice",
                "other".into(),
                true,
                None,
            )
            .await
            .unwrap();
        }
        let target = mitigation("192.0.2.5/32");
        repo.insert_mitigation(&target).await.unwrap();
        let request = request_withdrawal(
            &repo,
            &target,
            false,
            "operator",
            "alice",
            "target".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let (_, scans) = repo.lifecycle_read_counts();
        execute_withdrawal(
            &repo,
            &speaker,
            false,
            &request,
            None,
            RetryPolicy::Durable,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap();
        assert_eq!(
            repo.lifecycle_read_counts().1,
            scans,
            "completion must not scan the pending-withdrawal table"
        );
    }

    /// A simulation with its own pending withdrawal is left to the scheduler;
    /// another simulation's pending request does not hide it.
    #[tokio::test]
    async fn dry_run_intent_skips_only_its_own_pending_withdrawal() {
        let repo = MockRepository::new();
        let simulation = |prefix| {
            let mut mitigation = mitigation(prefix);
            mitigation.origin_mode = Some(crate::config::OperationMode::DryRun);
            mitigation
        };
        let (pending, live) = (simulation("192.0.2.1/32"), simulation("192.0.2.2/32"));
        repo.insert_mitigation(&pending).await.unwrap();
        repo.insert_mitigation(&live).await.unwrap();
        request_withdrawal(
            &repo,
            &pending,
            false,
            "operator",
            "a",
            "why".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let ids: Vec<_> = dry_run_intent(&repo, "test")
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.mitigation_id)
            .collect();
        assert_eq!(ids, [live.mitigation_id]);
    }

    /// Without a verified binding, a request that names a speaker target fails
    /// closed before any RPC, on both the speaker and the local path.
    #[tokio::test]
    async fn unbound_completion_refuses_a_request_naming_a_target() {
        let repo = MockRepository::new();
        let speaker = MockAnnouncer::new();
        let current = mitigation("192.0.2.1/32");
        repo.insert_mitigation(&current).await.unwrap();
        speaker
            .announce(
                &mitigation_rule(&current).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        let request = request_withdrawal(
            &repo,
            &current,
            false,
            "operator",
            "a",
            "why".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let mut targeted = request.clone();
        targeted.target_id = Some(Uuid::new_v4());
        let binding = |result: Result<Mitigation>| {
            matches!(result, Err(PrefixdError::Conflict { message, .. })
                if message == "speaker target ownership is missing or mismatched")
        };
        assert!(binding(
            execute_withdrawal(
                &repo,
                &speaker,
                false,
                &targeted,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn()
            )
            .await
        ));
        assert!(binding(
            complete_local_withdrawal(&repo, &targeted, None, None).await
        ));
        assert_eq!(speaker.list_active().await.unwrap().len(), 1);
        assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
        execute_withdrawal(
            &repo,
            &speaker,
            false,
            &request,
            None,
            RetryPolicy::Durable,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap();
        assert!(speaker.list_active().await.unwrap().is_empty());
    }

    /// Any one drifted field of the frozen intent refuses the withdrawal.
    #[tokio::test]
    async fn withdrawal_owner_check_refuses_each_drifted_field_alone() {
        let repo = MockRepository::new();
        let current = mitigation("192.0.2.1/32");
        repo.insert_mitigation(&current).await.unwrap();
        let request =
            WithdrawalRequest::new(&current, false, "operator", "a", "why".into(), true).unwrap();
        check_withdrawal_owner(&repo, &request).await.unwrap();
        let drifts: [fn(&mut WithdrawalRequest); 4] = [
            |r| r.pop = "other".into(),
            |r| r.mitigation_updated_at += jiff::SignedDuration::from_secs(1),
            |r| r.rule_kind = BLACKHOLE_KIND.into(),
            |r| r.nlri_hash = "drifted".into(),
        ];
        for (case, drift) in drifts.into_iter().enumerate() {
            let mut drifted = request.clone();
            drift(&mut drifted);
            assert!(
                matches!(
                    check_withdrawal_owner(&repo, &drifted).await,
                    Err(PrefixdError::Conflict { message, .. })
                        if message == "withdrawal intent no longer matches mitigation"
                ),
                "case {case}"
            );
        }
    }

    /// Each owner match stands alone: a persisted scope hash, a recomputed
    /// scope hash or the route's ownership key.
    #[tokio::test]
    async fn owner_lookup_matches_on_each_identity_alone() {
        let repo = MockRepository::new();
        let mut persisted = mitigation("192.0.2.1/32");
        persisted.scope_hash = "persisted-before-recompute".into();
        repo.insert_mitigation(&persisted).await.unwrap();
        let other = MitigationRoute::of(&mitigation("192.0.2.2/32"));
        let found = |scope_hash: String, route: MitigationRoute| {
            let repo = &repo;
            async move {
                find_mitigation_owner(repo, "test", &route, &scope_hash)
                    .await
                    .unwrap()
                    .map(|owner| owner.mitigation_id)
            }
        };
        assert_eq!(
            found("persisted-before-recompute".into(), other.clone()).await,
            Some(persisted.mitigation_id)
        );
        let recomputed = persisted
            .match_criteria
            .scope_hash_for(persisted.action_type);
        assert_eq!(
            found(recomputed, other.clone()).await,
            Some(persisted.mitigation_id)
        );
        assert_eq!(
            found("unrelated".into(), MitigationRoute::of(&persisted)).await,
            Some(persisted.mitigation_id)
        );
        assert_eq!(found("unrelated".into(), other).await, None);
    }

    #[tokio::test]
    async fn scope_alias_cannot_extend_a_pending_withdrawal() {
        let repo = MockRepository::new();
        let mut original = mitigation("192.0.2.1/32");
        original.match_criteria.dst_ports = vec![53, 53];
        original.scope_hash = original.match_criteria.compute_scope_hash();
        repo.insert_mitigation(&original).await.unwrap();
        request_withdrawal(
            &repo,
            &original,
            false,
            "operator",
            "alice",
            "test".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let candidate = mitigation("192.0.2.1/32");
        assert_eq!(candidate.scope_hash, original.scope_hash);
        assert_ne!(
            mitigation_rule(&candidate).unwrap().nlri_hash(),
            mitigation_rule(&original).unwrap().nlri_hash()
        );
        let error = find_mitigation_owner(
            &repo,
            "test",
            &MitigationRoute::of(&candidate),
            &candidate.scope_hash,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, PrefixdError::PendingWithdrawal { .. }));
        assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
        assert_eq!(
            error.to_string(),
            "conflict: FlowSpec rule has a pending withdrawal"
        );
    }

    #[tokio::test]
    async fn dry_run_preserves_enforced_intent_and_only_completes_explicit_simulation() {
        let repo = MockRepository::new();
        let speaker = MockAnnouncer::new();
        let enforced = mitigation("192.0.2.1/32");
        repo.insert_mitigation(&enforced).await.unwrap();
        speaker
            .announce(
                &mitigation_rule(&enforced).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        let request = request_withdrawal(
            &repo,
            &enforced,
            false,
            "operator",
            "alice",
            "enforced".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let retried = request_withdrawal(
            &repo,
            &enforced,
            false,
            "operator",
            "bob",
            "dry-run retry".into(),
            false,
            None,
        )
        .await
        .unwrap();
        assert!(retried.speaker_delete_required);
        assert!(
            execute_withdrawal(
                &repo,
                &speaker,
                true,
                &retried,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn()
            )
            .await
            .is_err()
        );
        assert_eq!(speaker.announced_count().await, 1);
        assert!(
            repo.get_mitigation(enforced.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
        assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
        execute_withdrawal(
            &repo,
            &speaker,
            false,
            &request,
            None,
            RetryPolicy::Durable,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap();
        assert_eq!(speaker.announced_count().await, 0);

        let simulated = mitigation("192.0.2.2/32");
        repo.insert_mitigation(&simulated).await.unwrap();
        let request = request_withdrawal(
            &repo,
            &simulated,
            false,
            "operator",
            "alice",
            "simulation".into(),
            false,
            None,
        )
        .await
        .unwrap();
        assert!(!request.speaker_delete_required);
        assert_eq!(
            execute_withdrawal(
                &repo,
                &speaker,
                true,
                &request,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn()
            )
            .await
            .unwrap()
            .status,
            MitigationStatus::Withdrawn
        );
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn original_operation_and_revision_fence_completion_and_repeated_requests() {
        let repo = MockRepository::new();
        let speaker = MockAnnouncer::new();
        let mut mitigation = mitigation("192.0.2.1/32");
        repo.insert_mitigation(&mitigation).await.unwrap();
        speaker
            .announce(
                &mitigation_rule(&mitigation).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        let request = request_withdrawal(
            &repo,
            &mitigation,
            false,
            "operator",
            "alice",
            "first reason".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let repeated = request_withdrawal(
            &repo,
            &mitigation,
            true,
            "system",
            "scheduler",
            "TTL expired".into(),
            false,
            None,
        )
        .await
        .unwrap();
        assert_eq!(repeated.operation_id, request.operation_id);
        assert_eq!(repeated.actor, "alice");
        assert_eq!(repeated.reason, "first reason");
        assert!(!repeated.is_expiry());
        let mut stale = request.clone();
        stale.operation_id = Uuid::new_v4();
        assert!(
            repo.finish_withdrawal(&stale, &[], None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            execute_withdrawal(
                &repo,
                &speaker,
                false,
                &stale,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn()
            )
            .await
            .is_err()
        );
        assert_eq!(speaker.announced_count().await, 1);
        mitigation.extend_ttl(120, Uuid::new_v4(), Timestamp::now(), 0);
        repo.update_mitigation(&mitigation).await.unwrap();
        assert!(
            repo.finish_withdrawal(&request, &[], None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            execute_withdrawal(
                &repo,
                &speaker,
                false,
                &request,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn()
            )
            .await
            .is_err()
        );
        assert_eq!(speaker.announced_count().await, 1);
        assert!(
            repo.get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
        assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
    }

    fn blackhole(prefix: &str) -> Mitigation {
        let mut mitigation = mitigation(prefix);
        mitigation.action_type = ActionType::Blackhole;
        mitigation.match_criteria.protocol = None;
        mitigation.match_criteria.dst_ports.clear();
        mitigation.scope_hash = mitigation
            .match_criteria
            .scope_hash_for(ActionType::Blackhole);
        mitigation
    }

    fn any_protocol_discard(prefix: &str) -> Mitigation {
        let mut mitigation = mitigation(prefix);
        mitigation.match_criteria.protocol = None;
        mitigation.match_criteria.dst_ports.clear();
        mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
        mitigation
    }

    /// Values pinned from the code before blackhole identity existed.
    #[test]
    fn flowspec_identity_is_byte_for_byte_unchanged() {
        for (prefix, protocol, dst_ports, scope, nlri, owner) in [
            (
                "192.0.2.10/32",
                None,
                vec![],
                "250a508578343f3683dadb14d6628aea",
                "250a508578343f3683dadb14d6628aea",
                "250a508578343f3683dadb14d6628aea",
            ),
            (
                "192.0.2.10/32",
                Some(17),
                vec![53, 123, 53],
                "0bf2a7856b8bdde92b116d455c87a056",
                "edf46fc6feb21187a71009851eff316a",
                "0bf2a7856b8bdde92b116d455c87a056",
            ),
            (
                "2001:0DB8::1/128",
                Some(6),
                vec![443, 80],
                "ea4b2b7f532256876f8827f175cd396c",
                "70d05698072c9beb0755432f7483fc7a",
                "70d05698072c9beb0755432f7483fc7a",
            ),
        ] {
            let criteria = MatchCriteria {
                dst_prefix: prefix.into(),
                protocol,
                dst_ports,
                ..Default::default()
            };
            assert_eq!(criteria.compute_scope_hash(), scope);
            for (action_type, rate_bps) in
                [(ActionType::Discard, None), (ActionType::Police, Some(8))]
            {
                assert_eq!(criteria.scope_hash_for(action_type), scope);
                let route = MitigationRoute::new(
                    action_type,
                    &criteria,
                    &ActionParams {
                        rate_bps,
                        ..Default::default()
                    },
                );
                assert_eq!(route.kind(), "flowspec");
                assert_eq!(route.ownership_key(), owner);
                let rule = route.into_flowspec().unwrap();
                assert_eq!(rule.nlri_hash(), nlri);
                assert_eq!(ownership_key(&rule), owner);
            }
        }
    }

    fn amplification_criteria(prefix: &str) -> MatchCriteria {
        MatchCriteria {
            dst_prefix: prefix.into(),
            protocol: Some(17),
            ..Default::default()
        }
    }

    /// ADR 028 v2 values, computed independently from the documented hash input.
    #[test]
    fn extended_identity_is_pinned_and_never_a_legacy_hash() {
        let mut ports_with_length = amplification_criteria("192.0.2.10/32");
        ports_with_length.src_ports = vec![389, 123, 123];
        ports_with_length.packet_length = Some(PacketLengthRange {
            min: 468,
            max: 65535,
        });
        let mut fragment_v4 = amplification_criteria("192.0.2.10/32");
        fragment_v4.fragment = Some(FragmentMatch::NonFirst);
        let mut ports_v6 = amplification_criteria("2001:0DB8::1/128");
        ports_v6.src_ports = vec![11211];
        let mut fragment_v6 = amplification_criteria("2001:db8::1/128");
        fragment_v6.fragment = Some(FragmentMatch::NonFirst);
        for (criteria, pinned) in [
            (ports_with_length, "35be0c818e90f714347cb59dbe167ec1"),
            (fragment_v4, "6d4099d2295355f93fbe0841a3d938e7"),
            (ports_v6, "aca47a8c2dfe411679447f3f014f817d"),
            (fragment_v6, "44b585350db1ad20225d9b7e98a9c383"),
        ] {
            FlowSpecNlri::from(&criteria).validate().unwrap();
            assert_eq!(criteria.compute_scope_hash(), pinned);
            for (action_type, rate_bps) in
                [(ActionType::Discard, None), (ActionType::Police, Some(8))]
            {
                assert_eq!(criteria.scope_hash_for(action_type), pinned);
                let route = MitigationRoute::new(
                    action_type,
                    &criteria,
                    &ActionParams {
                        rate_bps,
                        ..Default::default()
                    },
                );
                assert_eq!(route.ownership_key(), pinned);
                assert_eq!(route.into_flowspec().unwrap().nlri_hash(), pinned);
            }
            // The same rule without its new components keeps its legacy identity.
            let legacy = MatchCriteria {
                dst_prefix: criteria.dst_prefix.clone(),
                protocol: criteria.protocol,
                dst_ports: criteria.dst_ports.clone(),
                ..Default::default()
            };
            let legacy_rule = FlowSpecNlri::from(&legacy);
            for hash in [
                legacy.compute_scope_hash(),
                legacy_rule.compute_hash(),
                legacy.scope_hash_for(ActionType::Blackhole),
            ] {
                assert_ne!(hash, pinned);
            }
        }
    }

    #[test]
    fn source_prefix_v3_identity_is_pinned_and_canonical() {
        let mut tcp = amplification_criteria("192.0.2.10/32");
        tcp.src_prefix = Some("198.51.100.129/24".into());
        tcp.protocol = Some(6);
        tcp.dst_ports = vec![443, 80];
        let mut length = amplification_criteria("192.0.2.10/32");
        length.src_prefix = Some("0.0.0.0/0".into());
        length.src_ports = vec![389, 123, 123];
        length.packet_length = Some(PacketLengthRange {
            min: 468,
            max: 65535,
        });
        let mut fragment = amplification_criteria("2001:0DB8::1/128");
        fragment.src_prefix = Some("2001:DB8:ABCD::1/48".into());
        fragment.fragment = Some(FragmentMatch::NonFirst);
        // Independent Python hashlib/struct calculation of the v3 byte layout.
        for (criteria, pinned) in [
            (tcp, "f0956ed52ace12acf65e35060156a430"),
            (length, "1d1bd486a4df0836bb2931e6b0d1139a"),
            (fragment, "8535936c1892574a69750f81d2aa7f50"),
        ] {
            let rule =
                MitigationRoute::new(ActionType::Discard, &criteria, &ActionParams::default())
                    .into_flowspec()
                    .unwrap();
            assert_eq!(criteria.compute_scope_hash(), pinned);
            assert_eq!(rule.nlri_hash(), pinned);
            assert_eq!(ownership_key(&rule), pinned);
            let stored = serde_json::to_value(&criteria).unwrap();
            let canonical: MatchCriteria = serde_json::from_value(stored).unwrap();
            assert_eq!(canonical.compute_scope_hash(), pinned);
            let writer = MockAnnouncer::new();
            assert!(
                writer
                    .matches_nlri(
                        &FlowSpecNlri::from(&criteria),
                        &FlowSpecNlri::from(&canonical)
                    )
                    .unwrap()
            );
            let absent = MatchCriteria {
                src_prefix: None,
                ..criteria
            };
            assert_ne!(absent.compute_scope_hash(), pinned);
        }
    }

    /// ICMP values are exact: zero is a value, and type-only differs from
    /// type with code 0 and from another code. Computed independently from the
    /// documented extended identity byte layout.
    #[test]
    fn icmp_identity_is_pinned_and_distinguishes_type_and_code() {
        let mut v4_type = amplification_criteria("192.0.2.10/32");
        v4_type.protocol = Some(1);
        v4_type.icmp_type = Some(8);
        let mut v4_type_zero = amplification_criteria("192.0.2.10/32");
        v4_type_zero.protocol = Some(1);
        v4_type_zero.icmp_type = Some(0);
        let mut v4_code_zero = v4_type.clone();
        v4_code_zero.icmp_code = Some(0);
        let mut v4_code_one = v4_type.clone();
        v4_code_one.icmp_code = Some(1);
        let mut v4_code_two = v4_type.clone();
        v4_code_two.icmp_code = Some(2);
        let mut v6_both = amplification_criteria("2001:db8::1/128");
        v6_both.protocol = Some(58);
        v6_both.icmp_type = Some(128);
        v6_both.icmp_code = Some(0);
        let mut v4_source = v4_code_zero.clone();
        v4_source.src_prefix = Some("198.51.100.0/24".into());
        let mut vpn_v4 = v4_code_zero.clone();
        vpn_v4.scope = Some(
            super::super::VpnScopeSnapshot::new(
                "TRANSIT",
                super::super::VpnFlowSpecIdentity::new(
                    super::super::VpnFlowSpecFamily::Ipv4,
                    "64500:40",
                )
                .unwrap(),
                &["64500:777".into()],
            )
            .unwrap(),
        );
        let mut vpn_v6 = v6_both.clone();
        vpn_v6.scope = Some(
            super::super::VpnScopeSnapshot::new(
                "TRANSIT",
                super::super::VpnFlowSpecIdentity::new(
                    super::super::VpnFlowSpecFamily::Ipv6,
                    "64500:41",
                )
                .unwrap(),
                &["64500:778".into()],
            )
            .unwrap(),
        );
        for (criteria, pinned) in [
            (v4_type, "4192d9be9c9afbd59adc209fc91e9b65"),
            (v4_type_zero, "4239ebccc378e99546d3312c8f8f9be7"),
            (v4_code_zero, "67f1dfe7b401e83d2f8285efa984ab71"),
            (v4_code_one, "13dd8f38de492d10015fc0306196c44c"),
            (v4_code_two, "917124fcc6b497e2fa739231ebd1fad7"),
            (v6_both, "b12ad5e4093284326aecbd9eb226a1d4"),
            (v4_source, "bc38e0e388f6673a5a6aa141ebb4483e"),
            (vpn_v4, "fde5696b5ab6fc6f4e8ffb2925d02918"),
            (vpn_v6, "e1e5449fa45ad88792ebcad06077c569"),
        ] {
            FlowSpecNlri::from(&criteria).validate().unwrap();
            assert_eq!(criteria.compute_scope_hash(), pinned);
            let rule =
                MitigationRoute::new(ActionType::Discard, &criteria, &ActionParams::default())
                    .into_flowspec()
                    .unwrap();
            assert_eq!(rule.nlri_hash(), pinned);
            assert_eq!(ownership_key(&rule), pinned);
        }
    }

    #[tokio::test]
    async fn source_prefix_identity_ownership_and_withdrawal_are_exact() {
        let repo = MockRepository::new();
        let writer = MockAnnouncer::new();
        let mut owners = Vec::new();
        for source in [
            None,
            Some("0.0.0.0/0"),
            Some("198.51.100.0/24"),
            Some("198.51.100.0/25"),
        ] {
            let mut owner = mitigation("192.0.2.10/32");
            owner.match_criteria.src_prefix = source.map(str::to_owned);
            owner.scope_hash = owner.match_criteria.compute_scope_hash();
            repo.insert_mitigation(&owner).await.unwrap();
            writer
                .announce(
                    &mitigation_rule(&owner).unwrap(),
                    crate::fence::fixture::auth(),
                )
                .await
                .unwrap();
            owners.push(owner);
        }
        assert_eq!(writer.list_active().await.unwrap().len(), owners.len());
        for owner in &owners {
            let route = MitigationRoute::of(owner);
            assert_eq!(
                find_mitigation_owner(&repo, "test", &route, &owner.scope_hash)
                    .await
                    .unwrap()
                    .unwrap()
                    .mitigation_id,
                owner.mitigation_id
            );
            let request = request_withdrawal(
                &repo,
                owner,
                false,
                "operator",
                "alice",
                "source withdrawal".into(),
                true,
                None,
            )
            .await
            .unwrap();
            let frozen = request.flowspec_rule().unwrap();
            assert_eq!(frozen.nlri.src_prefix, owner.match_criteria.src_prefix);
            assert_eq!(request.ownership_key().unwrap(), route.ownership_key());
            execute_withdrawal(
                &repo,
                &writer,
                false,
                &request,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn(),
            )
            .await
            .unwrap();
            let remaining = writer.list_active().await.unwrap();
            for other in owners
                .iter()
                .filter(|other| other.mitigation_id != owner.mitigation_id)
            {
                if repo
                    .get_mitigation(other.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_active()
                {
                    assert!(remaining.iter().any(
                        |rule| rule.nlri_hash() == mitigation_rule(other).unwrap().nlri_hash()
                    ));
                }
            }
        }
        assert!(writer.list_active().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn icmp_rules_differ_by_code_and_withdraw_only_the_stored_rule() {
        let repo = MockRepository::new();
        let writer = MockAnnouncer::new();
        let mut owners = Vec::new();
        for (icmp_type, icmp_code) in [(8, Some(1)), (8, Some(2))] {
            let mut owner = mitigation("192.0.2.10/32");
            owner.match_criteria = MatchCriteria {
                dst_prefix: "192.0.2.10/32".into(),
                protocol: Some(1),
                dst_ports: Vec::new(),
                icmp_type: Some(icmp_type),
                icmp_code,
                ..Default::default()
            };
            owner.scope_hash = owner.match_criteria.compute_scope_hash();
            repo.insert_mitigation(&owner).await.unwrap();
            writer
                .announce(
                    &mitigation_rule(&owner).unwrap(),
                    crate::fence::fixture::auth(),
                )
                .await
                .unwrap();
            owners.push(owner);
        }
        assert_eq!(writer.list_active().await.unwrap().len(), 2);
        let first = &owners[0];
        let request = request_withdrawal(
            &repo,
            first,
            false,
            "operator",
            "alice",
            "icmp code 1".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let frozen = request.flowspec_rule().unwrap();
        assert_eq!(frozen.nlri.icmp_type, Some(8));
        assert_eq!(frozen.nlri.icmp_code, Some(1));
        assert_eq!(request.ownership_key().unwrap(), first.scope_hash);
        execute_withdrawal(
            &repo,
            &writer,
            false,
            &request,
            None,
            RetryPolicy::Durable,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap();
        let remaining = writer.list_active().await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].nlri.icmp_code, Some(2));
        assert_eq!(
            remaining[0].nlri_hash(),
            mitigation_rule(&owners[1]).unwrap().nlri_hash()
        );
        let left = FlowSpecNlri::from(&owners[0].match_criteria);
        let right = FlowSpecNlri::from(&owners[1].match_criteria);
        assert!(!writer.matches_nlri(&left, &right).unwrap());
        assert!(!writer.matches_nlri(&right, &left).unwrap());
    }

    #[tokio::test]
    async fn source_port_sets_are_canonical_and_distinct_in_every_identity() {
        let writer = MockAnnouncer::new();
        let mut criteria = amplification_criteria("192.0.2.10/32");
        criteria.src_ports = vec![123, 389];
        let mut reordered = criteria.clone();
        reordered.src_ports = vec![389, 123, 389];
        let mut other = criteria.clone();
        other.src_ports = vec![123, 53];
        let identities = |criteria: &MatchCriteria| {
            let route =
                MitigationRoute::new(ActionType::Discard, criteria, &ActionParams::default());
            [
                criteria.compute_scope_hash(),
                route.ownership_key(),
                route.into_flowspec().unwrap().nlri_hash(),
            ]
        };
        assert_eq!(identities(&reordered), identities(&criteria));
        let (rule, other_rule) = (FlowSpecNlri::from(&criteria), FlowSpecNlri::from(&other));
        assert!(writer.matches_nlri(&rule, &rule).unwrap());
        for (left, right) in identities(&criteria).iter().zip(&identities(&other)) {
            assert_ne!(left, right);
        }
        assert!(!writer.matches_nlri(&rule, &other_rule).unwrap());
        assert!(!writer.matches_nlri(&other_rule, &rule).unwrap());

        // Differing only in fragment or packet length also never compares equal.
        let mut fragment = amplification_criteria("192.0.2.10/32");
        fragment.fragment = Some(FragmentMatch::NonFirst);
        let mut longer = criteria.clone();
        longer.packet_length = Some(PacketLengthRange {
            min: 468,
            max: 65535,
        });
        let plain = FlowSpecNlri::from(&amplification_criteria("192.0.2.10/32"));
        for (left, right) in [
            (FlowSpecNlri::from(&fragment), plain.clone()),
            (FlowSpecNlri::from(&longer), rule.clone()),
        ] {
            assert_ne!(left.compute_hash(), right.compute_hash());
            assert!(!writer.matches_nlri(&left, &right).unwrap());
            assert!(!writer.matches_nlri(&right, &left).unwrap());
        }

        // A live owner of one source-port set neither owns nor blocks another set.
        let repo = MockRepository::new();
        let mut owner = mitigation("192.0.2.10/32");
        owner.match_criteria = criteria;
        owner.scope_hash = owner.match_criteria.compute_scope_hash();
        repo.insert_mitigation(&owner).await.unwrap();
        let mut candidate = owner.clone();
        candidate.match_criteria = other;
        candidate.scope_hash = candidate.match_criteria.compute_scope_hash();
        assert!(
            find_mitigation_owner(
                &repo,
                "test",
                &MitigationRoute::of(&candidate),
                &candidate.scope_hash
            )
            .await
            .unwrap()
            .is_none()
        );
        assert_eq!(
            find_mitigation_owner(
                &repo,
                "test",
                &MitigationRoute::of(&owner),
                &owner.scope_hash
            )
            .await
            .unwrap()
            .map(|found| found.mitigation_id),
            Some(owner.mitigation_id)
        );
    }

    /// Speakers read source ports back ascending, so a rule built from an unsorted
    /// list with duplicates must still match its read-back and be stored canonically.
    #[test]
    fn source_ports_are_stored_canonically_and_match_ascending_read_back() {
        let writer = MockAnnouncer::new();
        let mut criteria = amplification_criteria("192.0.2.10/32");
        criteria.src_ports = vec![389, 123, 123];
        let rule = MitigationRoute::new(ActionType::Discard, &criteria, &ActionParams::default())
            .into_flowspec()
            .unwrap();
        let read_back = FlowSpecNlri {
            src_ports: vec![123, 389],
            ..FlowSpecNlri::from(&amplification_criteria("192.0.2.10/32"))
        };
        assert_eq!(rule.nlri_hash(), read_back.compute_hash());
        assert!(writer.matches_nlri(&rule.nlri, &read_back).unwrap());
        assert!(writer.matches_nlri(&read_back, &rule.nlri).unwrap());
        let mut raw = read_back.clone();
        raw.src_ports = vec![389, 123, 123];
        assert!(writer.matches_nlri(&raw, &read_back).unwrap());

        let stored = serde_json::to_string(&criteria).unwrap();
        assert_eq!(
            stored,
            r#"{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[],"src_ports":[123,389]}"#
        );
        assert!(
            serde_json::to_string(&rule)
                .unwrap()
                .contains(r#""src_ports":[123,389]"#)
        );
        let parsed: MatchCriteria = serde_json::from_str(
            r#"{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[],"src_ports":[389,123,123]}"#,
        )
        .unwrap();
        assert_eq!(parsed.src_ports, [123, 389]);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), stored);
    }

    /// Legacy rows written by earlier releases; none has a new key.
    #[test]
    fn legacy_rows_round_trip_byte_for_byte_and_unknown_keys_fail_closed() {
        for json in [
            r#"{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[53,123]}"#,
            r#"{"dst_prefix":"2001:db8::1/128","protocol":null,"dst_ports":[]}"#,
        ] {
            let criteria: MatchCriteria = serde_json::from_str(json).unwrap();
            assert_eq!(serde_json::to_string(&criteria).unwrap(), json);
        }
        for json in [
            r#"{"nlri":{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[53]},"actions":[{"action_type":"discard"}]}"#,
            r#"{"nlri":{"dst_prefix":"2001:db8::1/128","protocol":6,"dst_ports":[443,80]},"actions":[{"action_type":"police","rate_bps":8000000}]}"#,
        ] {
            let mut request = WithdrawalRequest::new(
                &mitigation("192.0.2.10/32"),
                false,
                "operator",
                "alice",
                "test".into(),
                true,
            )
            .unwrap();
            request.rule_json = json.into();
            let rule = request.flowspec_rule().unwrap();
            assert_eq!(serde_json::to_string(&rule).unwrap(), json);
        }
        // Extended rules round-trip in their canonical form.
        for json in [
            r#"{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[],"src_ports":[123,389],"packet_length":{"min":468,"max":65535}}"#,
            r#"{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[],"fragment":"non_first"}"#,
            r#"{"dst_prefix":"192.0.2.10/32","protocol":1,"dst_ports":[],"icmp_type":8,"icmp_code":0}"#,
            r#"{"dst_prefix":"192.0.2.10/32","protocol":1,"dst_ports":[],"icmp_type":0}"#,
        ] {
            let criteria: MatchCriteria = serde_json::from_str(json).unwrap();
            assert_eq!(serde_json::to_string(&criteria).unwrap(), json);
            let nlri: FlowSpecNlri = serde_json::from_str(json).unwrap();
            assert_eq!(serde_json::to_string(&nlri).unwrap(), json);
        }
        // An unknown key would widen the rule if ignored.
        for json in [
            r#"{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[],"icmp_type":256}"#,
            r#"{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[],"icmp_code":-1}"#,
            r#"{"dst_prefix":"192.0.2.10/32","protocol":1,"dst_ports":[],"icmp_type_extra":8}"#,
            r#"{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[],"src_ports":[123],"packet_length":{"min":468,"max":65535,"step":1}}"#,
            r#"{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[],"fragment":"first"}"#,
        ] {
            assert!(serde_json::from_str::<MatchCriteria>(json).is_err());
            assert!(serde_json::from_str::<FlowSpecNlri>(json).is_err());
        }
        let mut request = WithdrawalRequest::new(
            &mitigation("192.0.2.10/32"),
            false,
            "operator",
            "alice",
            "test".into(),
            true,
        )
        .unwrap();
        request.rule_json = r#"{"nlri":{"dst_prefix":"192.0.2.10/32","protocol":17,"dst_ports":[53],"src_ports_v3":[123]},"actions":[{"action_type":"discard"}]}"#.into();
        assert!(request.flowspec_rule().is_err());
    }

    #[tokio::test]
    async fn blackhole_and_any_protocol_flowspec_on_one_host_have_distinct_identities() {
        let repo = MockRepository::new();
        assert_eq!(
            MitigationRoute::of(&blackhole("2001:0DB8::1/128")).ownership_key(),
            MitigationRoute::of(&blackhole("2001:db8::1/128")).ownership_key(),
        );
        let flowspec = any_protocol_discard("192.0.2.1/32");
        let host_route = blackhole("192.0.2.1/32");
        assert_ne!(flowspec.scope_hash, host_route.scope_hash);
        assert_ne!(
            MitigationRoute::of(&flowspec).ownership_key(),
            MitigationRoute::of(&host_route).ownership_key()
        );
        // The blackhole row does not own, or block, the FlowSpec rule on its host.
        repo.insert_mitigation(&host_route).await.unwrap();
        assert!(
            find_mitigation_owner(
                &repo,
                "test",
                &MitigationRoute::of(&flowspec),
                &flowspec.scope_hash
            )
            .await
            .unwrap()
            .is_none()
        );
        // Two blackhole rows on one host are ambiguous owners, named by route kind.
        let twin = blackhole("192.0.2.1/32");
        repo.insert_mitigation(&twin).await.unwrap();
        assert!(matches!(
            find_mitigation_owner(
                &repo,
                "test",
                &MitigationRoute::of(&twin),
                &twin.scope_hash
            )
            .await,
            Err(PrefixdError::Conflict { message, .. }) if message == "blackhole route has multiple active owners"
        ));
    }

    #[tokio::test]
    async fn withdrawal_refuses_unencodable_components_before_any_rpc() {
        let repo = MockRepository::new();
        let mut extended = mitigation("192.0.2.1/32");
        extended.match_criteria.dst_ports.clear();
        extended.match_criteria.fragment = Some(FragmentMatch::NonFirst);
        extended.scope_hash = extended.match_criteria.compute_scope_hash();
        repo.insert_mitigation(&extended).await.unwrap();
        let rule = mitigation_rule(&extended).unwrap();
        let request = request_withdrawal(
            &repo,
            &extended,
            false,
            "operator",
            "alice",
            "test".into(),
            true,
            None,
        )
        .await
        .unwrap();
        // The rule is installed; a refused delete leaves it and the pending intent intact.
        let unsupported = MockAnnouncer::without_match_support();
        unsupported
            .announce(&rule, crate::fence::fixture::auth())
            .await
            .unwrap();
        let error = execute_withdrawal(
            &repo,
            &unsupported,
            false,
            &request,
            None,
            RetryPolicy::Durable,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot encode the fragment match")
        );
        assert_eq!(unsupported.announced_count().await, 1);
        assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
        // Control: a speaker that encodes the component completes the same request.
        let supported = MockAnnouncer::new();
        supported
            .announce(&rule, crate::fence::fixture::auth())
            .await
            .unwrap();
        execute_withdrawal(
            &repo,
            &supported,
            false,
            &request,
            None,
            RetryPolicy::Durable,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap();
        assert_eq!(supported.announced_count().await, 0);
    }

    #[tokio::test]
    async fn blackhole_rows_fail_closed_on_flowspec_paths_without_rpc() {
        let repo = MockRepository::new();
        let speaker = MockAnnouncer::new();
        // The FlowSpec rule a coerced blackhole would become is live on the speaker.
        let flowspec = any_protocol_discard("192.0.2.1/32");
        repo.insert_mitigation(&flowspec).await.unwrap();
        speaker
            .announce(
                &mitigation_rule(&flowspec).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        let blackhole = blackhole("192.0.2.1/32");
        repo.insert_mitigation(&blackhole).await.unwrap();

        assert!(mitigation_rule(&blackhole).is_err());
        // Kind-aware ownership finds the blackhole row, never the FlowSpec rule.
        assert_eq!(
            find_mitigation_owner(
                &repo,
                "test",
                &MitigationRoute::of(&blackhole),
                &blackhole.scope_hash
            )
            .await
            .unwrap()
            .map(|owner| owner.mitigation_id),
            Some(blackhole.mitigation_id)
        );
        // A row without its frozen route cannot form withdrawal intent.
        assert!(
            request_withdrawal(
                &repo,
                &blackhole,
                false,
                "operator",
                "alice",
                "test".into(),
                true,
                None
            )
            .await
            .is_err()
        );
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());

        // Persisted blackhole intent never reaches the FlowSpec deletion RPC.
        let mut request =
            WithdrawalRequest::new(&flowspec, false, "operator", "alice", "test".into(), true)
                .unwrap();
        request.rule_kind = "blackhole".into();
        let request = repo.begin_withdrawal(&request, None).await.unwrap();
        assert!(
            execute_withdrawal(
                &repo,
                &speaker,
                false,
                &request,
                None,
                RetryPolicy::Durable,
                crate::fence::fixture::turn()
            )
            .await
            .is_err()
        );
        assert_eq!(speaker.announced_count().await, 1);
        for id in [flowspec.mitigation_id, blackhole.mitigation_id] {
            assert!(repo.get_mitigation(id).await.unwrap().unwrap().is_active());
        }
    }
}
