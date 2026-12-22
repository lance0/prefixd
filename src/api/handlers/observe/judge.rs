//! What enforce mode would have done with one ban, for each observing playbook
//! alone. Pure: the live state was read before, in one snapshot.
use super::super::*;
use super::record::{Evidence, ObservedBan};
use crate::correlation::CorrelationEngine;
use crate::domain::{
    ObservationSnapshot, ObservedEffect, ObservedResult, ObservedRule, RefusalScope,
    WithdrawalRequest,
};
use crate::policy::{ObservedPlaybook, PolicyDecision};
use std::collections::{BTreeSet, HashMap};

/// The rows to store. `live` is `None` for a ban that waited too long.
pub(super) fn judge(
    state: &AppState,
    ban: &ObservedBan,
    live: Option<(ObservationSnapshot, DateTime<Utc>)>,
) -> Vec<ObservedRule> {
    let checked_at = live.as_ref().map(|(_, at)| *at);
    let snapshot = live.map(|(snapshot, _)| without_this_ban(snapshot, ban));
    let live = snapshot.as_ref().map(Live::index);
    crate::policy::observe(
        &ban.observing.playbooks,
        &state.settings,
        &ban.event,
        ban.observing.context.as_ref(),
    )
    .into_iter()
    .flat_map(|found| judge_playbook(state, ban, live.as_ref(), checked_at, found))
    .collect()
}

/// With an observing playbook switched to enforce, what this ban really created
/// and extended would not have happened. Each count loses only rows it counted.
fn without_this_ban(mut live: ObservationSnapshot, ban: &ObservedBan) -> ObservationSnapshot {
    let is_own = |rule: &mut Mitigation| rule.triggering_event_id == ban.event.event_id;
    let own: Vec<_> = live.active.extract_if(.., is_own).collect();
    live.pending
        .retain(|request| (own.iter()).all(|rule| rule.mitigation_id != request.mitigation_id));
    let customer = ban.observing.context.as_ref().map(|c| &c.customer_id);
    for rule in &own {
        if rule.action_type == ActionType::Blackhole {
            continue;
        }
        live.pop = live.pop.saturating_sub(1);
        live.global = live.global.saturating_sub(1);
        if customer.is_some() && rule.customer_id.as_ref() == customer {
            live.customer = live.customer.map(|count| count.saturating_sub(1));
            if crate::domain::is_prefix_destination(&rule.match_criteria.dst_prefix) {
                live.prefix = live.prefix.map(|count| count.saturating_sub(1));
            }
        }
    }
    for rule in &mut live.active {
        let before = &ban.observing.before;
        if let Some(times) = (before.iter()).find(|t| t.mitigation_id == rule.mitigation_id) {
            rule.expires_at = times.expires_at;
            rule.unban_hold_until = times.unban_hold_until;
        }
    }
    live
}

/// The live rules, indexed once for every playbook and rule of a ban.
struct Live<'a> {
    now: &'a ObservationSnapshot,
    by_key: HashMap<String, Vec<usize>>,
    /// A withdrawal whose saved rule is unreadable has no key and blocks all.
    pending: Vec<(Option<String>, &'a WithdrawalRequest)>,
}

impl<'a> Live<'a> {
    fn index(now: &'a ObservationSnapshot) -> Self {
        let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, rule) in now.active.iter().enumerate() {
            for key in [
                rule.scope_hash.clone(),
                rule.match_criteria.scope_hash_for(rule.action_type),
                MitigationRoute::of(rule).ownership_key(),
            ] {
                by_key.entry(key).or_default().push(i);
            }
        }
        let pending = now.pending.iter();
        Self {
            now,
            by_key,
            pending: pending.map(|p| (p.ownership_key().ok(), p)).collect(),
        }
    }

    /// The live owner a rule would extend. The index only narrows what
    /// `rule_owner`'s own decision then looks at.
    fn owner(
        &self,
        state: &AppState,
        intent: &MitigationIntent,
    ) -> crate::error::Result<Option<&'a Mitigation>> {
        let route = MitigationRoute::new(
            intent.action_type,
            &intent.match_criteria,
            &intent.action_params,
        );
        let key = route.ownership_key();
        let scope_hash = intent.match_criteria.scope_hash_for(intent.action_type);
        let found = [&key, &scope_hash].map(|key| self.by_key.get(key));
        let owners: BTreeSet<usize> = found.into_iter().flatten().flatten().copied().collect();
        let owners: Vec<_> = owners.into_iter().map(|i| &self.now.active[i]).collect();
        let pending = self.pending.iter().filter(|(pending, request)| {
            pending.as_ref().is_none_or(|pending| *pending == key)
                || (owners.iter()).any(|owner| owner.mitigation_id == request.mitigation_id)
        });
        let owner = crate::domain::select_mitigation_owner(
            pending.map(|(_, request)| *request),
            owners.iter().copied(),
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

type Verdict<T = ()> = Result<T, PrefixdError>;

/// What would have been stored for one rule.
struct Applied {
    effect: ObservedEffect,
    rule: Mitigation,
}

/// Why a whole event gets no rule.
enum Stopped {
    Refused(PrefixdError),
    Waiting(String),
    Unknown(&'static str),
}

/// One playbook's rows, in admission order.
fn judge_playbook(
    state: &AppState,
    ban: &ObservedBan,
    live: Option<&Live>,
    checked_at: Option<DateTime<Utc>>,
    found: ObservedPlaybook<'_>,
) -> Vec<ObservedRule> {
    let event = &ban.event;
    let blank = ObservedRule {
        sequence: 0,
        observation_id: Uuid::nil(),
        pop: state.settings.pop.clone(),
        event_id: event.event_id,
        external_event_id: event.external_event_id.clone(),
        source: event.source.clone(),
        victim_ip: crate::domain::canonical_destination(&event.victim_ip)
            .unwrap_or_else(|_| event.victim_ip.clone()),
        vector: event.attack_vector(),
        observed_at: ban.decided_at,
        checked_at,
        playbook: found.playbook.name.clone(),
        playbook_hash: found.playbook.policy_hash(),
        selection: None,
        scope_hash: String::new(),
        match_criteria: None,
        action_type: None,
        rate_bps: None,
        ttl_seconds: 0,
        unban_hold_seconds: 0,
        result: ObservedResult::NotEvaluated,
        refusal_scope: None,
        code: None,
        reason: None,
        effect: None,
        live_mitigation_id: None,
        effective_action_type: None,
        effective_rate_bps: None,
        effective_expires_at: None,
        effective_unban_hold_until: None,
        event_outcome: ban.outcome,
        event_mitigation_ids: ban.mitigation_ids.clone(),
        unbanned_at: None,
    };
    let row = || ObservedRule {
        observation_id: Uuid::new_v4(),
        ..blank.clone()
    };
    const STALE: Stopped = Stopped::Unknown(
        "recording was more than 10 seconds behind, so live rules and quotas were not compared",
    );
    let decision = match found.result {
        Ok(decision) => decision,
        Err(error) => {
            let mut row = row();
            stop(
                &mut row,
                &match live {
                    None => STALE,
                    // A limit of trials, not a refusal of enforce mode.
                    _ if found.too_large => {
                        Stopped::Unknown("the playbook makes more than 256 rules for this event")
                    }
                    _ => Stopped::Refused(error),
                },
            );
            return vec![row];
        }
    };
    let verdicts = match live {
        None => Err(STALE),
        Some(live) => admit(
            state,
            ban,
            live,
            &decision,
            found.playbook.correlation.as_ref(),
        ),
    };
    let vector = decision.vector;
    let mut rows: Vec<_> = decision
        .intents
        .into_iter()
        .map(|selected| {
            let intent = selected.intent;
            ObservedRule {
                vector,
                selection: Some(selected.selection),
                scope_hash: intent.match_criteria.scope_hash_for(intent.action_type),
                action_type: Some(intent.action_type),
                rate_bps: intent.action_params.rate_bps,
                ttl_seconds: intent.ttl_seconds,
                unban_hold_seconds: intent.unban_hold_seconds.min(intent.ttl_seconds),
                match_criteria: Some(intent.match_criteria),
                ..row()
            }
        })
        .collect();
    match verdicts {
        Err(stopped) => rows.iter_mut().for_each(|row| stop(row, &stopped)),
        Ok(verdicts) => {
            for (row, verdict) in rows.iter_mut().zip(verdicts) {
                match verdict {
                    Err(error) => refuse(row, &error, RefusalScope::Rule),
                    Ok(applied) => apply(row, applied),
                }
            }
        }
    }
    rows
}

fn apply(row: &mut ObservedRule, Applied { effect, rule }: Applied) {
    row.result = ObservedResult::WouldApply;
    row.effect = Some(effect);
    if effect == ObservedEffect::Extend {
        row.live_mitigation_id = Some(rule.mitigation_id);
    } else if rule.action_type == ActionType::Blackhole {
        row.reason = Some("blackhole quotas were not checked".into());
    }
    row.effective_action_type = Some(rule.action_type);
    row.effective_rate_bps = rule.action_params.rate_bps;
    row.effective_expires_at = Some(rule.expires_at);
    row.effective_unban_hold_until = rule.unban_hold_until;
}

fn stop(row: &mut ObservedRule, stopped: &Stopped) {
    match stopped {
        Stopped::Refused(error) => refuse(row, error, RefusalScope::Event),
        Stopped::Waiting(reason) => {
            row.result = ObservedResult::AwaitingCorroboration;
            row.reason = Some(reason.clone());
        }
        Stopped::Unknown(reason) => row.reason = Some((*reason).into()),
    }
}

/// A refusal enforce mode would give, or a rule that cannot be judged now.
fn refuse(row: &mut ObservedRule, error: &PrefixdError, scope: RefusalScope) {
    if !error.status_code().is_server_error() {
        row.result = ObservedResult::Refused;
        row.refusal_scope = Some(scope);
    }
    row.code = Some(error.code());
    row.reason = Some(error.public_message());
}

/// Everything after the playbook was selected, in ingest's order.
fn admit(
    state: &AppState,
    ban: &ObservedBan,
    live: &Live,
    decision: &PolicyDecision,
    gate: Option<&crate::correlation::PlaybookCorrelationOverride>,
) -> Result<Vec<Verdict<Applied>>, Stopped> {
    let intents = || decision.intents.iter().map(|selected| &selected.intent);
    // Policy itself refuses a blackhole for a prefix.
    if intents().any(|intent| intent.action_type == ActionType::Blackhole) {
        crate::guardrails::check_detector_source(&state.settings.blackhole, &ban.event.source)
            .map_err(Stopped::Refused)?;
    }
    let mut owners: Vec<_> = intents().map(|intent| live.owner(state, intent)).collect();
    if owners.iter().all(Result::is_err) {
        // The answer of ingest, which then stores no event.
        let first = owners.drain(..).filter_map(Result::err);
        return Err(match first.min_by_key(ban_failure_rank) {
            Some(error) => Stopped::Refused(error),
            None => Stopped::Unknown("policy produced no rules"),
        });
    }
    whole_prefix(state, ban, live, decision, &owners).map_err(Stopped::Refused)?;
    unmet_gate(ban, gate)?;
    // An earlier rule of the same playbook and event takes quota from a later one.
    let mut placed = 0;
    let admitted = intents().zip(owners).map(|(intent, owner)| {
        let takes_quota = matches!(owner, Ok(None)) && intent.action_type != ActionType::Blackhole;
        let verdict = owner.and_then(|owner| match owner {
            Some(owner) => extend(state, ban, live, intent, owner),
            None if intent.action_type == ActionType::Blackhole => {
                blackhole(state, ban, live, decision.vector, intent)
            }
            None => create(state, ban, live, decision.vector, intent, placed),
        });
        placed += u32::from(takes_quota && verdict.is_ok());
        verdict
    });
    Ok(admitted.collect())
}

/// What ingest checks for a prefix before it stores the event. One failure
/// refuses every rule, and earlier rules take no quota here.
fn whole_prefix(
    state: &AppState,
    ban: &ObservedBan,
    live: &Live,
    decision: &PolicyDecision,
    owners: &[crate::error::Result<Option<&Mitigation>>],
) -> Verdict {
    if !crate::domain::is_prefix_destination(&ban.event.victim_ip) {
        return Ok(());
    }
    let guardrails = guardrails(state);
    let live = live.now;
    let extends = owners.iter().any(|owner| matches!(owner, Ok(Some(_))));
    for (selected, owner) in decision.intents.iter().zip(owners) {
        let intent = &selected.intent;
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

/// The playbook's own thresholds and decay, on the evidence and at the instant
/// of the real gate. A ban that ended before it is judged alone. Never a stored
/// pass.
fn unmet_gate(
    ban: &ObservedBan,
    gate: Option<&crate::correlation::PlaybookCorrelationOverride>,
) -> Result<(), Stopped> {
    let (event, config) = (&ban.event, &ban.policy.1);
    if !config.enabled {
        return Ok(());
    }
    let alone = Evidence {
        scores: Arc::new(vec![(
            event.confidence,
            config.source_weight(&event.source),
            Some(event.ingested_at),
        )]),
        sources: 1,
        at: event.ingested_at,
    };
    let Evidence {
        scores,
        sources,
        at,
    } = ban.observing.evidence.as_ref().unwrap_or(&alone);
    if scores.is_empty() {
        return Err(Stopped::Unknown(
            "the signal group had more than 1000 signals",
        ));
    }
    let half_life = config.effective_decay_half_life(gate);
    let confidence = CorrelationEngine::compute_derived_confidence_decayed(scores, *at, half_life);
    if CorrelationEngine::check_corroboration(*sources, confidence, config, gate) {
        return Ok(());
    }
    let score = match event.confidence {
        Some(_) => ConfidenceInput::Present,
        None => ConfidenceInput::Missing,
    };
    let reason = corroboration_reason(
        score,
        confidence,
        config.effective_confidence_threshold(gate),
        *sources as u32,
        config.effective_min_sources(gate),
    );
    let reason = reason.trim_start_matches("No mitigation: ");
    Err(Stopped::Waiting(reason.into()))
}

fn extend(
    state: &AppState,
    ban: &ObservedBan,
    live: &Live,
    intent: &MitigationIntent,
    owner: &Mitigation,
) -> Verdict<Applied> {
    let event = &ban.event;
    if crate::domain::is_prefix_destination(&event.victim_ip) {
        same_customer(owner, intent)?;
        guardrails(state).validate_rule(intent, live.now.safelisted)?;
    }
    let mut rule = owner.clone();
    if owner.action_type == ActionType::Blackhole {
        crate::guardrails::extend_blackhole(
            &state.settings.blackhole,
            &mut rule,
            intent.ttl_seconds,
            event.event_id,
            ban.decided_at,
            intent.unban_hold_seconds,
        )?;
    } else {
        rule.extend_ttl(
            intent.ttl_seconds,
            event.event_id,
            ban.decided_at,
            intent.unban_hold_seconds,
        );
        if rule.expires_at > owner.expires_at {
            crate::guardrails::validate_total_lifetime(
                rule.expires_at - rule.created_at,
                state.settings.guardrails.max_lifetime_seconds,
            )?;
        }
    }
    Ok(Applied {
        effect: ObservedEffect::Extend,
        rule,
    })
}

fn new_rule(
    ban: &ObservedBan,
    vector: crate::domain::AttackVector,
    intent: &MitigationIntent,
) -> Mitigation {
    Mitigation::from_intent_at(
        intent.clone(),
        ban.event.victim_ip.clone(),
        vector,
        ban.decided_at,
    )
}

/// The blackhole checks before its quotas, which need the admission lock.
fn blackhole(
    state: &AppState,
    ban: &ObservedBan,
    live: &Live,
    vector: crate::domain::AttackVector,
    intent: &MitigationIntent,
) -> Verdict<Applied> {
    let config = &state.settings.blackhole;
    if !config.enabled {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::BlackholeDisabled,
        ));
    }
    crate::guardrails::check_blackhole_intent(config, intent)?;
    if live.now.safelisted {
        let ip = intent.match_criteria.dst_prefix.clone();
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::Safelisted { ip },
        ));
    }
    check_rate(state, live, 0)?;
    Ok(Applied {
        effect: ObservedEffect::Create,
        rule: new_rule(ban, vector, intent),
    })
}

fn create(
    state: &AppState,
    ban: &ObservedBan,
    live: &Live,
    vector: crate::domain::AttackVector,
    intent: &MitigationIntent,
    placed: u32,
) -> Verdict<Applied> {
    let guardrails = guardrails(state);
    guardrails.validate_rule(intent, live.now.safelisted)?;
    guardrails.check_counts(
        live.now.customer.map(|count| count + placed),
        live.now.pop + placed,
        live.now.global + placed,
    )?;
    let mut rule = new_rule(ban, vector, intent);
    crate::guardrails::validate_total_lifetime(
        rule.expires_at - rule.created_at,
        state.settings.guardrails.max_lifetime_seconds,
    )?;
    flowspec_rule_for_admission(state, &mut rule)?;
    if crate::domain::is_prefix_destination(&ban.event.victim_ip)
        && let Some(prefix) = live.now.prefix
    {
        guardrails.check_prefix_count(prefix + placed)?;
    }
    check_rate(state, live, placed)?;
    Ok(Applied {
        effect: ObservedEffect::Create,
        rule,
    })
}

fn check_rate(state: &AppState, live: &Live, placed: u32) -> Verdict {
    let current = live.now.recent + placed;
    let max = state.settings.quotas.max_new_per_minute;
    if current >= max {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::NewMitigationRateExceeded { current, max },
        ));
    }
    Ok(())
}
