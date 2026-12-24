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

/// One deadline from lifecycle lock acquisition through COMMIT. PostgreSQL reserves
/// 500 ms for connection release, leaving up to one second for the work.
pub(crate) const RENEWAL_ATTEMPT_MS: i32 = 1_500;

const LIMIT: usize = 500;

/// Upper bounds for scheduling, never authority to renew. Keys are the
/// stored rates, including the shares of a split destination-port rule.
#[derive(Default)]
pub struct RenewalWindows {
    pub(crate) police: HashMap<u64, u32>,
    pub(crate) discard: Option<u32>,
    pub(crate) sources: Vec<String>,
}

impl RenewalWindows {
    pub(crate) fn new(books: &Playbooks, max_ports: usize, sources: Vec<String>) -> Self {
        let mut windows = Self {
            sources,
            ..Self::default()
        };
        for step in books
            .playbooks
            .iter()
            .filter(|b| !b.is_observing())
            .filter_map(|b| b.steps.first())
        {
            let mut include = |action, rate| match (action, rate) {
                (PlaybookAction::Discard, None) => {
                    windows.discard = windows.discard.max(Some(step.ttl_seconds));
                }
                (PlaybookAction::Police, Some(rate)) => {
                    let ttl = windows.police.entry(rate).or_default();
                    *ttl = (*ttl).max(step.ttl_seconds);
                }
                _ => {}
            };
            if let Some(action) = step.action {
                include(action, step.rate_bps);
                // With a zero port cap only an unsplit wildcard can pass.
                if max_ports > 0
                    && let Some(rate) = step.rate_bps
                {
                    for count in 2..=crate::policy::MAX_DETECTOR_DESTINATIONS.div_ceil(max_ports) {
                        include(action, Some(crate::policy::police_share(rate, count)));
                    }
                }
            }
            for rule in &step.rules {
                include(rule.action, rule.rate_bps);
            }
        }
        windows
    }

    pub(crate) fn due(&self, m: &Mitigation, now: Timestamp) -> bool {
        let ttl = match (m.action_type, m.action_params.rate_bps) {
            (ActionType::Police, Some(rate)) => self.police.get(&rate).copied(),
            (ActionType::Discard, None) => self.discard,
            _ => None,
        };
        ttl.is_some_and(|ttl| {
            m.expires_at - now <= SignedDuration::from_millis(i64::from(ttl) * 500)
        })
    }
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
    pub(crate) rules: &'a [RenewalRule<'a>],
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
    _books: RwLockReadGuard<'a, ConfigVersion<Playbooks>>,
    pub sources: RwLockReadGuard<'a, ConfigVersion<CorrelationConfig>>,
    inventory: RwLockReadGuard<'a, Inventory>,
    engine: PolicyEngine,
}

impl<'a> RenewalPolicy<'a> {
    pub async fn read(state: &'a AppState) -> Self {
        let books = state.playbooks.read().await;
        let sources = state.correlation_config.read().await;
        let inventory = state.inventory.read().await;
        let engine = PolicyEngine::for_detector(books.value.clone().enforced(), &state.settings)
            .without_dropped_port_log();
        Self {
            settings: &state.settings,
            _books: books,
            sources,
            inventory,
            engine,
        }
    }

    /// Rebuild the ban, not the triggering event of the rule. The current
    /// enforced playbook may now choose another match or a different rate. The
    /// vector may differ: admission extends a rule for any ban with its match.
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
                    && i.match_criteria == m.match_criteria
                    && i.action_type == m.action_type
                    && i.action_params.rate_bps == m.action_params.rate_bps
                    && i.action_params.dscp == m.action_params.dscp)
                    .then_some(i.ttl_seconds)
            })
            .min()
    }
}

/// A reason to intervene, not the ordinary wait until half-time or a final step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RenewalBlockedReason {
    Blackhole,
    WithdrawalWaiting,
    Paused,
    Safelisted,
    OwnershipConflict,
    PolicyChanged,
    NoRenewingAttack,
    LimitReached,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RenewalDecision {
    pub stop: Timestamp,
    pub blocked: Option<RenewalBlockedReason>,
    pub next: Option<Timestamp>,
}

impl RenewalDecision {
    fn fixed(rule: &Mitigation, blocked: Option<RenewalBlockedReason>) -> Self {
        Self {
            stop: rule.expires_at,
            blocked,
            next: None,
        }
    }
}

pub(crate) fn next_deadline(
    settings: &Settings,
    rule: &Mitigation,
    now: Timestamp,
    votes: impl Iterator<Item = (Uuid, Timestamp, u32)>,
) -> Option<Timestamp> {
    grant(settings, rule, now, votes)?.next
}

fn grant(
    settings: &Settings,
    rule: &Mitigation,
    now: Timestamp,
    votes: impl Iterator<Item = (Uuid, Timestamp, u32)>,
) -> Option<RenewalDecision> {
    let ages = settings.timers.open_attack_max_age_seconds;
    let age = match rule.action_type {
        ActionType::Police => ages.police,
        ActionType::Discard => ages.discard,
        _ => return None,
    };
    let (_, received, ttl) =
        votes.max_by_key(|&(id, received, ttl)| (received, Reverse(ttl), Reverse(id)))?;
    let seconds = |value: u32| SignedDuration::from_secs(value.into());
    let mut stop = received.checked_add(seconds(age)).ok()?;
    if let Some(life) = settings.guardrails.max_lifetime_seconds {
        stop = stop.min(rule.created_at.checked_add(seconds(life)).ok()?);
    }
    if stop == rule.expires_at {
        return Some(RenewalDecision::fixed(rule, None));
    }
    let half = SignedDuration::from_millis(i64::from(ttl) * 500);
    let earliest = now.max(rule.expires_at.checked_sub(half).ok()?);
    let minimum = seconds(settings.timers.min_ttl_seconds);
    if rule.expires_at <= now
        || stop < rule.expires_at
        || stop - earliest < minimum
        || seconds(ttl) < minimum
    {
        return Some(RenewalDecision::fixed(
            rule,
            Some(RenewalBlockedReason::LimitReached),
        ));
    }
    let next = if now == earliest {
        Some(stop.min(now.checked_add(seconds(ttl)).ok()?))
    } else {
        None
    };
    Some(RenewalDecision {
        stop,
        blocked: None,
        next,
    })
}

/// The same three identities as select_mitigation_owner. A pending delete
/// can block a replacement even when its ID differs.
pub(crate) struct RenewalIndex<'a> {
    links: HashMap<Uuid, Vec<&'a AttackEvent>>,
    conflicts: HashSet<Uuid>,
    pending: HashSet<Uuid>,
    protected: Vec<ipnet::IpNet>,
}

impl<'a> RenewalIndex<'a> {
    pub fn new(
        state: &AppState,
        events: &'a [AttackEvent],
        active: &[Mitigation],
        pending: &[WithdrawalRequest],
        safelist: &[crate::db::SafelistEntry],
    ) -> Result<Self> {
        let mut links: HashMap<Uuid, Vec<&AttackEvent>> = HashMap::new();
        for ban in events {
            for &id in &ban.outcome.outcome_mitigation_ids {
                links.entry(id).or_default().push(ban);
            }
        }
        let mut keys = HashMap::new();
        let mut scopes = HashMap::new();
        let mut blocked = HashSet::new();
        let mut conflicts = HashSet::new();
        for request in pending {
            blocked.insert(request.mitigation_id);
            keys.insert(request.ownership_key()?, request.mitigation_id);
        }
        for rule in active {
            let id = rule.mitigation_id;
            if let Some(other) = keys.insert(MitigationRoute::of(rule).ownership_key(), id) {
                conflicts.extend([id, other]);
            }
            let canonical = rule.match_criteria.scope_hash_for(rule.action_type);
            if canonical != rule.scope_hash {
                conflicts.insert(id);
                if let Some(other) = scopes.insert(canonical, id) {
                    conflicts.insert(other);
                }
            }
            if let Some(other) = scopes.insert(rule.scope_hash.clone(), id) {
                conflicts.extend([id, other]);
            }
        }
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
        Ok(Self {
            links,
            conflicts,
            pending: blocked,
            protected,
        })
    }

    pub fn is_pending(&self, id: Uuid) -> bool {
        self.pending.contains(&id)
    }

    pub fn decision(
        &self,
        state: &AppState,
        policy: &RenewalPolicy<'_>,
        rule: &Mitigation,
        now: Timestamp,
        paused: bool,
    ) -> RenewalDecision {
        use RenewalBlockedReason::*;
        let blocked = |reason| RenewalDecision::fixed(rule, Some(reason));
        let id = rule.mitigation_id;
        if rule.action_type == ActionType::Blackhole || rule.action_params.blackhole.is_some() {
            return blocked(Blackhole);
        }
        if rule.deferred_by.is_some() || self.pending.contains(&id) || rule.withdrawn_at.is_some() {
            return blocked(WithdrawalWaiting);
        }
        if paused {
            return blocked(Paused);
        }
        if self.conflicts.contains(&id)
            || rule.pop != state.settings.pop
            || (!rule.action_params.injection_owner.is_empty()
                && !state
                    .lease
                    .as_ref()
                    .is_some_and(|lease| super::leased_by(rule, lease.owner())))
        {
            return blocked(OwnershipConflict);
        }
        let Ok(dst) = super::parse_flowspec_destination(&rule.match_criteria.dst_prefix) else {
            return blocked(PolicyChanged);
        };
        if self
            .protected
            .iter()
            .any(|p| p.contains(&dst) || dst.contains(p))
        {
            return blocked(Safelisted);
        }
        let Some(bans) = self.links.get(&id) else {
            return blocked(NoRenewingAttack);
        };
        if !bans
            .iter()
            .any(|ban| policy.sources.reports_end(&ban.source))
            || rule.triggering_event_id.is_nil()
            || rule.origin_mode != Some(state.settings.mode)
        {
            return blocked(NoRenewingAttack);
        }
        // A reduced lifetime can invalidate the whole first step at policy
        // validation. The stored deadline still stands; no grant can beat it.
        if state
            .settings
            .guardrails
            .max_lifetime_seconds
            .is_some_and(|limit| {
                rule.expires_at - rule.created_at > SignedDuration::from_secs(limit.into())
            })
        {
            return blocked(LimitReached);
        }
        if rule.policy_record().is_none()
            || crate::guardrails::check_detector_discard_scope(
                rule.action_type,
                &rule.match_criteria,
            )
            .is_err()
        {
            return blocked(PolicyChanged);
        }
        let votes = bans
            .iter()
            .filter_map(|e| Some((e.event_id, e.ingested_at, policy.step(rule, e)?)));
        grant(&state.settings, rule, now, votes).unwrap_or_else(|| blocked(PolicyChanged))
    }
}

pub(crate) fn renewal_candidates<'a>(
    state: &AppState,
    policy: &RenewalPolicy<'_>,
    now: Timestamp,
    events: &'a [AttackEvent],
    active: &'a [Mitigation],
    pending: &[WithdrawalRequest],
    safelist: &[crate::db::SafelistEntry],
) -> Result<Vec<RenewalRule<'a>>> {
    let mut index = RenewalIndex::new(state, events, active, pending, safelist)?;
    let mut ordered: Vec<_> = active
        .iter()
        .filter(|m| {
            m.is_active() && m.expires_at > now && index.links.contains_key(&m.mitigation_id)
        })
        .collect();
    ordered.sort_unstable_by_key(|m| (m.expires_at, m.mitigation_id));
    let mut batch = Vec::new();
    for rule in ordered {
        if index
            .decision(state, policy, rule, now, false)
            .next
            .is_some()
        {
            let bans = index
                .links
                .remove(&rule.mitigation_id)
                .expect("only linked rules are ordered");
            batch.push(RenewalRule { rule, bans });
            if batch.len() == LIMIT {
                break;
            }
        }
    }
    Ok(batch)
}
