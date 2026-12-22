//! Observe mode (ADR 044): record what an observing playbook would have done,
//! after the real ban has its answer and the lifecycle lock is free. Nothing
//! here can create, extend, refuse or delay a real rule.
use super::super::*;
use crate::config::Playbooks;
use crate::correlation::{ConfidenceTriple, CorrelationEngine};
use crate::db::{DbBudget, RepositoryTrait};
use crate::domain::{ObservedResult, ObservedRule, ObservedUnban, WithdrawalRequest};
use crate::observability::metrics;
use crate::policy::{ObservedPlaybook, PolicyDecision};
use tokio::time::{Duration, Instant};

/// Everything after the real answer is decided: reads, checks and the write.
const OBSERVE_LIMIT: Duration = Duration::from_secs(1);
/// After a failure, skip instead of waiting again: the events of a batch run one
/// after another, so each wait would hold back the real rules of the next.
const RETRY_AFTER: Duration = Duration::from_secs(10);
/// Keep a slower observation, but skip the ones that follow it as after a failure.
const SLOW: Duration = Duration::from_millis(250);

/// One observation at a time uses at most one pool connection, so observing
/// cannot take the connections a real ban needs.
pub(crate) struct ObserverGate {
    slot: tokio::sync::Semaphore,
    pub(in crate::api::handlers) limit: Duration,
    pub(in crate::api::handlers) retry_at: std::sync::Mutex<Option<Instant>>,
}

impl Default for ObserverGate {
    fn default() -> Self {
        Self {
            slot: tokio::sync::Semaphore::new(1),
            limit: OBSERVE_LIMIT,
            retry_at: Default::default(),
        }
    }
}

/// What the real ban read and decided, for the same decision here.
pub(in crate::api::handlers) struct Observing {
    /// Every playbook, from the read that gave the ban its enforced ones.
    pub playbooks: Playbooks,
    pub policy: Arc<BanPolicy>,
    pub event: AttackEvent,
    pub context: Option<crate::config::IpContext>,
    /// The signal group's scores and source count, when the ban read them.
    pub evidence: Option<(Vec<ConfidenceTriple>, i32)>,
    /// What really happened, also when no event was stored.
    pub outcome: EventOutcome,
    pub mitigation_ids: Vec<Uuid>,
}

/// Best effort within [`OBSERVE_LIMIT`]. A failure is logged and counted.
async fn bounded<T, F>(
    state: &AppState,
    turn: &Turn,
    work: impl FnOnce(Arc<dyn RepositoryTrait>) -> F,
) -> Option<T>
where
    F: Future<Output = crate::error::Result<T>>,
{
    turn.ensure().ok()?;
    let gate = &state.observer;
    let started = Instant::now();
    if gate.retry_at.lock().unwrap().is_some_and(|at| started < at) {
        metrics::OBSERVATION_FAILURES.inc();
        return None;
    }
    let deadline = started + gate.limit;
    let result = tokio::time::timeout_at(deadline, async {
        let _slot = gate.slot.acquire().await;
        let budget = DbBudget::new(Some(started..deadline), Duration::ZERO);
        work(state.repo.clone().for_lifecycle(budget)?).await
    })
    .await;
    let pause = || *gate.retry_at.lock().unwrap() = Some(Instant::now() + RETRY_AFTER);
    let error = match result {
        Ok(Ok(value)) => {
            if started.elapsed() > SLOW {
                pause();
                tracing::warn!("a slow observation; skipping the next for 10 seconds");
            }
            return Some(value);
        }
        // The controller that holds the fence now answers the resend.
        Ok(Err(PrefixdError::Standby | PrefixdError::FenceLost)) => return None,
        Ok(Err(error)) => error.to_string(),
        Err(_) => "deadline elapsed".into(),
    };
    pause();
    metrics::OBSERVATION_FAILURES.inc();
    tracing::warn!(%error,
        "observation not recorded, skipping the next for 10 seconds; real rules are unaffected");
    None
}

/// Judge and store what each observing playbook would have done. `created` are
/// the rules this event really created. Empty when nothing was stored.
pub(in crate::api::handlers) async fn record_observations(
    state: &AppState,
    observing: &Observing,
    created: &[Uuid],
    turn: &Turn,
) -> Vec<ObservedRule> {
    let found = crate::policy::observe(
        &observing.playbooks,
        &state.settings,
        &observing.event,
        observing.context.as_ref(),
    );
    if found.is_empty() {
        return Vec::new();
    }
    let rows = bounded(state, turn, |repo| async move {
        let live = Live::read(state, repo.as_ref(), observing, created).await?;
        let mut rows: Vec<ObservedRule> = found
            .into_iter()
            .flat_map(|found| judge(state, observing, &live, found))
            .collect();
        let added = repo.insert_observed_rules(&rows, Some(turn.held())).await?;
        rows.retain(|row| added.contains(&row.observation_id));
        Ok(rows)
    })
    .await
    .unwrap_or_default();
    for row in &rows {
        metrics::OBSERVED_RULES
            .with_label_values(&[row.result.as_str()])
            .inc();
    }
    rows
}

pub(in crate::api::handlers) async fn mark_observed_unban(
    state: &AppState,
    unban: &ObservedUnban,
    turn: &Turn,
) {
    bounded(state, turn, |repo| async move {
        repo.mark_observed_unban(unban, Some(turn.held())).await
    })
    .await;
}

/// Live state, read once for every observing playbook. The counts leave out
/// what this event really created: with an observing playbook switched to
/// enforce, its rules would have been created instead.
struct Live {
    pending: Vec<WithdrawalRequest>,
    active: Vec<Mitigation>,
    created: Vec<Uuid>,
    safelisted: bool,
    customer: Option<u32>,
    pop: u32,
    global: u32,
    prefix: Option<u32>,
    recent: u32,
}

impl Live {
    async fn read(
        state: &AppState,
        repo: &dyn RepositoryTrait,
        observing: &Observing,
        created: &[Uuid],
    ) -> crate::error::Result<Self> {
        let event = &observing.event;
        let pop = state.settings.pop.as_str();
        let customer = observing.context.as_ref().map(|c| c.customer_id.as_str());
        let pending = repo.pending_withdrawals(Some(pop)).await?;
        let active = repo.active_mitigations_for_pop(pop).await?;
        let own = active.iter().filter(|rule| {
            created.contains(&rule.mitigation_id) && rule.action_type != ActionType::Blackhole
        });
        let own = own.count() as u32;
        let is_prefix = crate::domain::is_prefix_destination(&event.victim_ip);
        // With no room at all the check always answers with the count it read.
        let recent = match repo.check_new_mitigation_rate(pop, 0).await {
            Err(PrefixdError::GuardrailViolation(GuardrailError::NewMitigationRateExceeded {
                current,
                ..
            })) => current,
            Err(error) => return Err(error),
            Ok(()) => 0,
        };
        Ok(Self {
            safelisted: repo.is_safelisted(&event.victim_ip).await?,
            customer: match customer {
                Some(id) => Some(
                    repo.count_active_flowspec_by_customer(id)
                        .await?
                        .saturating_sub(own),
                ),
                None => None,
            },
            pop: repo
                .count_active_flowspec_by_pop(pop)
                .await?
                .saturating_sub(own),
            global: repo
                .count_active_flowspec_global()
                .await?
                .saturating_sub(own),
            prefix: match customer {
                Some(id) if is_prefix => Some(
                    repo.count_active_detector_prefix_by_customer(id)
                        .await?
                        .saturating_sub(own),
                ),
                _ => None,
            },
            recent: recent.saturating_sub(created.len() as u32),
            pending,
            active,
            created: created.to_vec(),
        })
    }

    /// The live owner a rule would extend, as `rule_owner` decides it.
    fn owner(
        &self,
        state: &AppState,
        intent: &MitigationIntent,
    ) -> crate::error::Result<Option<&Mitigation>> {
        let route = MitigationRoute::new(
            intent.action_type,
            &intent.match_criteria,
            &intent.action_params,
        );
        let scope_hash = intent.match_criteria.scope_hash_for(intent.action_type);
        let owner = crate::domain::select_mitigation_owner(
            &self.pending,
            &self.active,
            &route,
            &scope_hash,
        )
        .map_err(detector_admission_error)?;
        if let Some(owner) = owner {
            check_rule_owner(state, owner)?;
        }
        Ok(owner)
    }
}

type Verdict = Result<(), PrefixdError>;

/// One playbook's rows, in admission order.
fn judge(
    state: &AppState,
    observing: &Observing,
    live: &Live,
    found: ObservedPlaybook<'_>,
) -> Vec<ObservedRule> {
    let event = &observing.event;
    let blank = ObservedRule {
        observation_id: Uuid::nil(),
        pop: state.settings.pop.clone(),
        event_id: event.event_id,
        external_event_id: event.external_event_id.clone(),
        source: event.source.clone(),
        victim_ip: crate::domain::canonical_destination(&event.victim_ip)
            .unwrap_or_else(|_| event.victim_ip.clone()),
        vector: event.attack_vector(),
        observed_at: state.clock.now(),
        playbook: found.playbook.name.clone(),
        playbook_hash: found.playbook.policy_hash(),
        selection: None,
        scope_hash: String::new(),
        match_criteria: None,
        action_type: None,
        rate_bps: None,
        ttl_seconds: 0,
        unban_hold_seconds: 0,
        result: ObservedResult::WouldApply,
        code: None,
        reason: None,
        live_mitigation_id: None,
        event_outcome: observing.outcome,
        event_mitigation_ids: observing.mitigation_ids.clone(),
        unbanned_at: None,
    };
    let row = || ObservedRule {
        observation_id: Uuid::new_v4(),
        ..blank.clone()
    };
    let decision = match found.result {
        Ok(decision) => decision,
        Err(error) => {
            let mut row = row();
            refuse(&mut row, &error);
            if found.too_large {
                row.result = ObservedResult::NotEvaluated;
            }
            return vec![row];
        }
    };
    let owners: Vec<_> = decision
        .intents
        .iter()
        .map(|selected| live.owner(state, &selected.intent))
        .collect();
    let holders: Vec<Option<Uuid>> = owners
        .iter()
        .map(|owner| owner.as_ref().ok().copied().flatten())
        .map(|owner| owner.map(|owner| owner.mitigation_id))
        .collect();
    // A rule this event created would not exist, so it is nobody's owner.
    let owners: Vec<_> = owners
        .into_iter()
        .map(|owner| owner.map(|o| o.filter(|o| !live.created.contains(&o.mitigation_id))))
        .collect();
    let gate = found.playbook.correlation.as_ref();
    let verdicts = match whole_event(state, event, live, &decision, &owners) {
        Err(error) => Err((
            ObservedResult::Refused,
            error.code(),
            error.public_message(),
        )),
        Ok(()) if owners.iter().all(Result::is_err) => Ok(owners
            .into_iter()
            .map(|owner| owner.map(|_| ()))
            .collect::<Vec<Verdict>>()),
        Ok(()) => match unmet_gate(observing, gate) {
            Some(reason) => Err((
                ObservedResult::AwaitingCorroboration,
                ApiErrorCode::ValidationFailed,
                reason,
            )),
            None => Ok(admit_each(state, event, live, &decision, owners)),
        },
    };
    let vector = decision.vector;
    let mut rows = Vec::with_capacity(decision.intents.len());
    for (i, selected) in decision.intents.into_iter().enumerate() {
        let intent = selected.intent;
        let mut row = ObservedRule {
            vector,
            selection: Some(selected.selection),
            scope_hash: intent.match_criteria.scope_hash_for(intent.action_type),
            action_type: Some(intent.action_type),
            rate_bps: intent.action_params.rate_bps,
            ttl_seconds: intent.ttl_seconds,
            unban_hold_seconds: intent.unban_hold_seconds.min(intent.ttl_seconds),
            match_criteria: Some(intent.match_criteria),
            live_mitigation_id: holders[i],
            ..row()
        };
        match &verdicts {
            Ok(verdicts) => match &verdicts[i] {
                Err(error) => refuse(&mut row, error),
                Ok(()) if intent.action_type == ActionType::Blackhole => {
                    row.reason = Some("blackhole quotas were not checked".into());
                }
                Ok(()) => {}
            },
            Err((result, code, reason)) => {
                row.result = *result;
                row.code = (*result == ObservedResult::Refused).then_some(*code);
                row.reason = Some(reason.clone());
            }
        }
        rows.push(row);
    }
    rows
}

/// A refusal enforce mode would give, or a rule that cannot be judged now.
fn refuse(row: &mut ObservedRule, error: &PrefixdError) {
    row.result = if error.status_code().is_server_error() {
        ObservedResult::NotEvaluated
    } else {
        ObservedResult::Refused
    };
    row.code = Some(error.code());
    row.reason = Some(error.public_message());
}

/// What ingest checks before it stores the event. A failure refuses every rule.
fn whole_event(
    state: &AppState,
    event: &AttackEvent,
    live: &Live,
    decision: &PolicyDecision,
    owners: &[crate::error::Result<Option<&Mitigation>>],
) -> Verdict {
    let intents = || decision.intents.iter().map(|selected| &selected.intent);
    if intents().any(|intent| intent.action_type == ActionType::Blackhole) {
        crate::guardrails::check_detector_source(&state.settings.blackhole, &event.source)?;
    }
    if !crate::domain::is_prefix_destination(&event.victim_ip) || owners.iter().all(Result::is_err)
    {
        return Ok(());
    }
    let guardrails = guardrails(state);
    let extends = owners.iter().any(|owner| matches!(owner, Ok(Some(_))));
    for (intent, owner) in intents().zip(owners) {
        let Ok(owner) = owner else { continue };
        if let Some(owner) = owner {
            same_customer(owner, intent)?;
        }
        guardrails.validate_rule(intent, live.safelisted)?;
        if let Some(owner) = owner {
            crate::guardrails::check_prefix_l4(owner.action_type, &owner.match_criteria)?;
        } else if !extends {
            guardrails.check_counts(live.customer, live.pop, live.global)?;
            if let Some(prefix) = live.prefix {
                guardrails.check_prefix_count(prefix)?;
            }
        }
    }
    Ok(())
}

fn guardrails(state: &AppState) -> Guardrails {
    let settings = &state.settings;
    Guardrails::with_timers(
        settings.guardrails.clone(),
        settings.quotas.clone(),
        &settings.timers,
    )
}

fn same_customer(owner: &Mitigation, intent: &MitigationIntent) -> Verdict {
    if owner.customer_id == intent.customer_id {
        return Ok(());
    }
    Err(PrefixdError::conflict(
        ConflictCause::OwnershipChanged,
        "prefix ownership changed before mitigation extension",
    ))
}

/// Why the playbook's own thresholds are not met, on the evidence the real ban
/// read. An event refused before that is judged alone. Never a stored pass.
fn unmet_gate(
    observing: &Observing,
    gate: Option<&crate::correlation::PlaybookCorrelationOverride>,
) -> Option<String> {
    let (event, config) = (&observing.event, &observing.policy.1);
    if !config.enabled {
        return None;
    }
    let alone;
    let (scores, sources) = match &observing.evidence {
        Some((scores, sources)) => (scores, *sources),
        None => {
            alone = vec![(
                event.confidence,
                config.source_weight(&event.source),
                Some(event.ingested_at),
            )];
            (&alone, 1)
        }
    };
    let confidence = CorrelationEngine::compute_derived_confidence_decayed(
        scores,
        Utc::now(),
        config.effective_decay_half_life(gate),
    );
    if CorrelationEngine::check_corroboration(sources, confidence, config, gate) {
        return None;
    }
    let score = match event.confidence {
        Some(_) => ConfidenceInput::Present,
        None => ConfidenceInput::Missing,
    };
    let reason = corroboration_reason(
        score,
        confidence,
        config.effective_confidence_threshold(gate),
        sources as u32,
        config.effective_min_sources(gate),
    );
    Some(reason.trim_start_matches("No mitigation: ").into())
}

/// The checks of admission, rule by rule and in its order. An earlier rule of
/// the same playbook and event takes quota from a later one.
fn admit_each(
    state: &AppState,
    event: &AttackEvent,
    live: &Live,
    decision: &PolicyDecision,
    owners: Vec<crate::error::Result<Option<&Mitigation>>>,
) -> Vec<Verdict> {
    let mut placed = 0;
    let mut verdicts = Vec::with_capacity(owners.len());
    for (selected, owner) in decision.intents.iter().zip(owners) {
        let intent = &selected.intent;
        let takes_quota = matches!(owner, Ok(None)) && intent.action_type != ActionType::Blackhole;
        let verdict = owner.and_then(|owner| match owner {
            Some(owner) => extend(state, event, live, intent, owner),
            None if intent.action_type == ActionType::Blackhole => blackhole(state, live, intent),
            None => create(state, event, live, decision.vector, intent, placed),
        });
        placed += u32::from(takes_quota && verdict.is_ok());
        verdicts.push(verdict);
    }
    verdicts
}

fn extend(
    state: &AppState,
    event: &AttackEvent,
    live: &Live,
    intent: &MitigationIntent,
    owner: &Mitigation,
) -> Verdict {
    if crate::domain::is_prefix_destination(&event.victim_ip) {
        same_customer(owner, intent)?;
        guardrails(state).validate_rule(intent, live.safelisted)?;
    }
    let mut extended = owner.clone();
    let now = state.clock.now();
    if owner.action_type == ActionType::Blackhole {
        return crate::guardrails::extend_blackhole(
            &state.settings.blackhole,
            &mut extended,
            intent.ttl_seconds,
            event.event_id,
            now,
            intent.unban_hold_seconds,
        );
    }
    extended.extend_ttl(
        intent.ttl_seconds,
        event.event_id,
        now,
        intent.unban_hold_seconds,
    );
    if extended.expires_at > owner.expires_at {
        crate::guardrails::validate_total_lifetime(
            extended.expires_at - extended.created_at,
            state.settings.guardrails.max_lifetime_seconds,
        )?;
    }
    Ok(())
}

/// The blackhole checks before its quotas, which need the admission lock.
fn blackhole(state: &AppState, live: &Live, intent: &MitigationIntent) -> Verdict {
    let config = &state.settings.blackhole;
    if !config.enabled {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::BlackholeDisabled,
        ));
    }
    crate::guardrails::check_blackhole_intent(config, intent)?;
    if live.safelisted {
        let ip = intent.match_criteria.dst_prefix.clone();
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::Safelisted { ip },
        ));
    }
    check_rate(state, live, 0)
}

fn create(
    state: &AppState,
    event: &AttackEvent,
    live: &Live,
    vector: crate::domain::AttackVector,
    intent: &MitigationIntent,
    placed: u32,
) -> Verdict {
    let guardrails = guardrails(state);
    guardrails.validate_rule(intent, live.safelisted)?;
    guardrails.check_counts(
        live.customer.map(|count| count + placed),
        live.pop + placed,
        live.global + placed,
    )?;
    let mut rule = Mitigation::from_intent_at(
        intent.clone(),
        event.victim_ip.clone(),
        vector,
        state.clock.now(),
    );
    crate::guardrails::validate_total_lifetime(
        rule.expires_at - rule.created_at,
        state.settings.guardrails.max_lifetime_seconds,
    )?;
    flowspec_rule_for_admission(state, &mut rule)?;
    if let Some(prefix) = live.prefix {
        guardrails.check_prefix_count(prefix + placed)?;
    }
    check_rate(state, live, placed)
}

fn check_rate(state: &AppState, live: &Live, placed: u32) -> Verdict {
    let current = live.recent + placed;
    let max = state.settings.quotas.max_new_per_minute;
    if current >= max {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::NewMitigationRateExceeded { current, max },
        ));
    }
    Ok(())
}
