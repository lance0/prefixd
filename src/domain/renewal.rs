//! ADR 045 §5. A listing that protects against unban need not authorize renewal.
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use jiff::{SignedDuration, Timestamp};
use tokio::sync::RwLockReadGuard;
use tokio::time::Instant;
use uuid::Uuid;

use super::{ActionType, AttackEvent, Mitigation, MitigationRoute, WithdrawalRequest};
use crate::AppState;
use crate::config::{Inventory, PlaybookAction, Playbooks, Settings};
use crate::correlation::CorrelationConfig;
use crate::error::{PrefixdError, Result};
use crate::fence::Turn;
use crate::policy::{PolicyEngine, apply_default_scope, check_candidates, resolve_inventory};
use crate::state::ConfigVersion;

/// One deadline from the first read through COMMIT. PostgreSQL reserves
/// 500 ms for connection release, leaving up to one second for the work.
pub(crate) const RENEWAL_ATTEMPT_MS: i32 = 1_500;

const LIMIT: usize = 100;

/// Only the initial step runs. A multi-rule step shares one TTL and cannot
/// contain a blackhole. Preserve half seconds for odd TTLs.
pub(crate) fn renewal_window(books: &Playbooks) -> Option<SignedDuration> {
    books
        .playbooks
        .iter()
        .filter(|book| !book.is_observing())
        .filter_map(|book| book.steps.first())
        .filter(|step| step.action != Some(PlaybookAction::Blackhole))
        .map(|step| step.ttl_seconds)
        .max()
        .map(|ttl| SignedDuration::from_millis(i64::from(ttl) * 500))
}

/// The successful, immutable reports read before the row locks. A newly
/// visible report must veto this rule, not lose a tie to a stale selection.
pub(crate) struct RenewalRule<'a> {
    pub rule: &'a Mitigation,
    pub bans: Vec<&'a AttackEvent>,
}

/// Prepared under the lifecycle lock. Only the scheduler constructs a batch.
pub struct RenewalBatch<'a> {
    pub(crate) state: &'a AppState,
    pub(crate) turn: &'a Turn,
    pub(crate) deadline: Instant,
    pub(crate) sampled_at: Timestamp,
    pub(crate) rules: Vec<RenewalRule<'a>>,
}

impl RenewalBatch<'_> {
    pub(crate) fn ensure(&self) -> Result<()> {
        self.turn.ensure_for(&self.state.fence)?;
        if self.state.is_shutting_down() {
            return Err(PrefixdError::ShuttingDown);
        }
        if Instant::now() >= self.deadline {
            return Err(PrefixdError::DatabaseBudgetExceeded);
        }
        Ok(())
    }
}

/// Keep the same snapshot through the decision statement, not through COMMIT.
pub(crate) struct RenewalPolicy<'a> {
    settings: &'a Settings,
    books: RwLockReadGuard<'a, ConfigVersion<Playbooks>>,
    pub sources: RwLockReadGuard<'a, ConfigVersion<CorrelationConfig>>,
    inventory: RwLockReadGuard<'a, Inventory>,
    engine: PolicyEngine,
}

impl<'a> RenewalPolicy<'a> {
    pub async fn read(state: &'a AppState) -> Self {
        let books = state.playbooks.read().await;
        let sources = state.correlation_config.read().await;
        let inventory = state.inventory.read().await;
        let engine = PolicyEngine::for_detector(books.value.clone().enforced(), &state.settings);
        Self {
            settings: &state.settings,
            books,
            sources,
            inventory,
            engine,
        }
    }

    pub fn window(&self) -> Option<SignedDuration> {
        renewal_window(&self.books)
    }

    /// Rebuild the ban, not the triggering event of the rule. The current
    /// enforced playbook may now choose another match or a different rate.
    pub fn step(&self, m: &Mitigation, ban: &AttackEvent) -> Option<u32> {
        if !self.sources.reports_end(&ban.source)
            || !super::same_victim(&m.victim_ip, &ban.victim_ip)
        {
            return None;
        }
        let destination = super::parse_flowspec_destination(&ban.victim_ip).ok()?;
        if destination.prefix_len() != destination.max_prefix_len() {
            crate::guardrails::check_detector_prefix(&self.settings.guardrails, &ban.source)
                .ok()?;
        }
        let (context, owned) =
            resolve_inventory(&self.inventory, &destination, &ban.victim_ip).ok()?;
        if !owned {
            return None;
        }
        let mut decision = self.engine.evaluate(ban, context.as_ref()).ok()?;
        if decision.vector != m.vector {
            return None;
        }
        apply_default_scope(self.settings, ban, Some(&mut decision)).ok()?;
        let checks = check_candidates(self.settings, ban, &decision);
        decision
            .intents
            .iter()
            .zip(checks)
            .filter_map(|(selected, refusal)| {
                let i = &selected.intent;
                (refusal.is_none()
                    && i.customer_id == m.customer_id
                    && i.service_id == m.service_id
                    && i.match_criteria == m.match_criteria
                    && i.action_type == m.action_type
                    && i.action_params.rate_bps == m.action_params.rate_bps
                    && i.action_params.dscp == m.action_params.dscp)
                    .then_some(i.ttl_seconds)
            })
            .min()
    }
}

pub(crate) fn next_deadline(
    settings: &Settings,
    rule: &Mitigation,
    now: Timestamp,
    votes: impl Iterator<Item = (Uuid, Timestamp, u32)>,
) -> Option<Timestamp> {
    let ages = settings.timers.open_attack_max_age_seconds;
    let age = match rule.action_type {
        ActionType::Police => ages.police,
        ActionType::Discard => ages.discard,
        _ => return None,
    };
    let (_, received, ttl) =
        votes.max_by_key(|&(id, received, ttl)| (received, Reverse(ttl), Reverse(id)))?;
    let seconds = |value: u32| SignedDuration::from_secs(value.into());
    let remaining = rule.expires_at - now;
    if remaining <= SignedDuration::ZERO
        || remaining > SignedDuration::from_millis(i64::from(ttl) * 500)
    {
        return None;
    }
    let mut end = received
        .checked_add(seconds(age))
        .ok()?
        .min(now.checked_add(seconds(ttl)).ok()?);
    if let Some(life) = settings.guardrails.max_lifetime_seconds {
        end = end.min(rule.created_at.checked_add(seconds(life)).ok()?);
    }
    (end > rule.expires_at && end - now >= seconds(settings.timers.min_ttl_seconds)).then_some(end)
}

/// Same three ownership identities as select_mitigation_owner, indexed once
/// for the entire inventory. A pending delete can block a replacement too.
pub(crate) fn renewal_candidates<'a>(
    state: &AppState,
    policy: &RenewalPolicy<'_>,
    now: Timestamp,
    events: &'a [AttackEvent],
    active: &'a [Mitigation],
    pending: &[WithdrawalRequest],
    safelist: &[crate::db::SafelistEntry],
) -> Result<Vec<RenewalRule<'a>>> {
    // A reload may have shortened the longest step during the preliminary
    // read. A longer step can bring additional rows into the next tick.
    let Some(window) = policy.window() else {
        return Ok(Vec::new());
    };
    let cutoff = now + window;
    let mut links: HashMap<Uuid, Vec<&AttackEvent>> = HashMap::new();
    for ban in events {
        for &id in &ban.outcome.outcome_mitigation_ids {
            links.entry(id).or_default().push(ban);
        }
    }
    let mut keys = HashMap::new();
    let mut scopes = HashMap::new();
    let mut blocked = HashSet::new();
    for request in pending {
        blocked.insert(request.mitigation_id);
        keys.insert(request.ownership_key()?, None);
    }
    let mut ordered = Vec::new();
    for rule in active {
        let id = rule.mitigation_id;
        keys.entry(MitigationRoute::of(rule).ownership_key())
            .and_modify(|v| *v = None)
            .or_insert(Some(id));
        let canonical = rule.match_criteria.scope_hash_for(rule.action_type);
        let canonical_scope = canonical == rule.scope_hash;
        if !canonical_scope {
            scopes
                .entry(canonical)
                .and_modify(|v| *v = None)
                .or_insert(Some(id));
        }
        scopes
            .entry(rule.scope_hash.clone())
            .and_modify(|v| *v = None)
            .or_insert(Some(id));
        if canonical_scope
            && rule.expires_at > now
            && rule.expires_at <= cutoff
            && links.contains_key(&id)
            && !blocked.contains(&id)
            && rule.is_active()
            && rule.withdrawn_at.is_none()
            && rule.deferred_by.is_none()
            && rule.pop == state.settings.pop
            && rule.origin_mode == Some(state.settings.mode)
            && matches!(rule.action_type, ActionType::Police | ActionType::Discard)
            && rule.policy_record().is_some()
            && !rule.triggering_event_id.is_nil()
            && rule.action_params.blackhole.is_none()
            && (rule.action_params.injection_owner.is_empty()
                || state
                    .lease
                    .as_ref()
                    .is_some_and(|lease| super::leased_by(rule, lease.owner())))
        {
            ordered.push(rule);
        }
    }
    ordered.sort_unstable_by_key(|m| (m.expires_at, m.mitigation_id));
    let protected = state
        .settings
        .safelist
        .prefixes
        .iter()
        .map(String::as_str)
        .chain(safelist.iter().map(|entry| entry.prefix.as_str()))
        .map(|s| {
            crate::config::safelist_network(s)
                .ok_or_else(|| PrefixdError::Config("invalid safelist prefix".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut batch = Vec::new();
    for rule in ordered {
        let id = rule.mitigation_id;
        if scopes[&rule.scope_hash] != Some(id)
            || keys[&MitigationRoute::of(rule).ownership_key()] != Some(id)
            || crate::guardrails::check_detector_discard_scope(
                rule.action_type,
                &rule.match_criteria,
            )
            .is_err()
        {
            continue;
        }
        let Ok(dst) = super::parse_flowspec_destination(&rule.match_criteria.dst_prefix) else {
            continue;
        };
        if protected
            .iter()
            .any(|p| p.contains(&dst) || dst.contains(p))
        {
            continue;
        }
        let bans = links.remove(&id).expect("only linked rules are ordered");
        let votes = bans
            .iter()
            .filter_map(|e| Some((e.event_id, e.ingested_at, policy.step(rule, e)?)));
        if next_deadline(&state.settings, rule, now, votes).is_some() {
            batch.push(RenewalRule { rule, bans });
            if batch.len() == LIMIT {
                break;
            }
        }
    }
    Ok(batch)
}
