//! Blackhole guardrails (ADR 027). Stricter than FlowSpec and independent of the
//! FlowSpec prefix bounds, which can be widened.

use std::net::IpAddr;

use uuid::Uuid;

use crate::bgp::{AddOutcome, FlowSpecAnnouncer, RetryPolicy};
use crate::config::{
    BlackholeConfig, Inventory, MAX_UPSTREAM_TTL_SECONDS, OperationMode, PlaybookAction, Playbooks,
    Settings, UpstreamConfig,
};
use crate::db::RepositoryTrait;
use crate::domain::{
    ActionType, AttackVector, BlackholeAnnouncement, BlackholeRule, LeaseKeeper, Mitigation,
    MitigationIntent, MitigationRoute, PolicyDecisionRecord, UpstreamIntent,
    VerifiedSpeakerBinding, announce_blackhole, complete_local_withdrawal, find_mitigation_owner,
    refuse_untracked_route, request_withdrawal_at,
};
use crate::error::{ConflictCause, GuardrailError, PrefixdError, Result};
use crate::fence::Turn;
use crate::observability::CreationActor;

fn refused(reason: impl Into<String>) -> PrefixdError {
    PrefixdError::GuardrailViolation(GuardrailError::InvalidBlackhole {
        reason: reason.into(),
    })
}

/// Startup refusals that need the selected speaker and the safelist. They
/// apply in dry-run and enforced modes alike; a disabled feature checks nothing.
pub async fn check_blackhole_startup(
    settings: &Settings,
    speaker: &dyn FlowSpecAnnouncer,
    repo: &dyn RepositoryTrait,
) -> Result<()> {
    let config = &settings.blackhole;
    if !config.enabled {
        return Ok(());
    }
    if speaker.blackhole().is_none() {
        return Err(PrefixdError::Config(format!(
            "blackhole.enabled requires a speaker backend with the blackhole capability; {} has none",
            speaker.backend()
        )));
    }
    // A standby defers its configured entries until it owns the fence.
    if settings.safelist.prefixes.is_empty() && repo.list_safelist().await?.is_empty() {
        return Err(PrefixdError::Config(
            "blackhole.enabled requires a nonempty safelist".into(),
        ));
    }
    // A leased configuration never runs unleased.
    if config.leased && !speaker.capabilities().blackhole_lease {
        return Err(PrefixdError::Config(format!(
            "blackhole.leased requires the rustbgpd injection lease, which the {} speaker does not provide",
            speaker.backend()
        )));
    }
    check_upstream_markers(config, repo, &settings.pop).await
}

/// Refuse a configured provider marker on a route whose row does not record it
/// for that provider (ADR 029): the edge router would send that blackhole to a
/// provider nobody selected. Active rows are read before pending withdrawals,
/// as in `read_ledger`. A simulation never had a route. An unreadable pending
/// withdrawal is refused by `check_lease_startup`, because providers need the
/// lease.
async fn check_upstream_markers(
    config: &BlackholeConfig,
    repo: &dyn RepositoryTrait,
    pop: &str,
) -> Result<()> {
    if config.upstreams.is_empty() {
        return Ok(());
    }
    let active = repo.active_mitigations_for_pop(pop).await?;
    let mut routes: Vec<_> = active
        .iter()
        .filter_map(|row| {
            let rule = row.action_params.blackhole.clone()?;
            Some((row.mitigation_id, rule, Some(row.clone())))
        })
        .collect();
    for request in repo.pending_withdrawals(Some(pop)).await? {
        if let Some(rule) = request.blackhole_rule() {
            let row = repo.get_mitigation(request.mitigation_id).await?;
            routes.push((request.mitigation_id, rule, row));
        }
    }
    let mut conflicts = std::collections::BTreeSet::new();
    for upstream in &config.upstreams {
        let marker = crate::domain::LargeCommunity::try_from(upstream.marker.clone())
            .map_err(|error| PrefixdError::Config(error.into()))?;
        for (id, rule, row) in &routes {
            let recorded =
                row.as_ref()
                    .and_then(|row| row.upstreams.as_ref())
                    .is_some_and(|stored| {
                        stored.providers.iter().any(|provider| {
                            provider.name == upstream.name && provider.marker == marker
                        })
                    });
            if rule.large_communities.contains(&marker.0)
                && !recorded
                && !row.as_ref().is_some_and(Mitigation::is_dry_run_origin)
            {
                conflicts.insert(format!("{id} (provider {})", upstream.name));
            }
        }
    }
    if conflicts.is_empty() {
        return Ok(());
    }
    Err(PrefixdError::Config(format!(
        "blackhole.upstreams: the marker of a provider is on active blackholes, or blackholes \
         awaiting withdrawal, that do not record this provider: {}. Give the provider a marker that \
         was never used, or start with the previous configuration until they are withdrawn",
        conflicts.into_iter().collect::<Vec<_>>().join(", ")
    )))
}

/// The POP's active blackhole and FlowSpec ledger intent, plus pending
/// withdrawals of either kind, by identity and recorded owner.
struct LedgerOwners {
    blackhole: Vec<(String, String)>,
    flowspec: Vec<(String, String)>,
}

fn ledger_from_rows(
    active: &[Mitigation],
    pending: &[crate::domain::WithdrawalRequest],
) -> LedgerOwners {
    let mut owners = LedgerOwners {
        blackhole: Vec::new(),
        flowspec: Vec::new(),
    };
    for mitigation in active {
        // A row without a frozen route has no recorded owner; reconciliation reports it.
        if mitigation.action_type == ActionType::Blackhole
            && let Ok(rule) = crate::domain::blackhole_rule(mitigation)
        {
            owners.blackhole.push((rule.identity(), rule.owner));
        }
        if let MitigationRoute::FlowSpec(rule) = MitigationRoute::of(mitigation) {
            owners.flowspec.push((rule.nlri_hash(), rule.owner));
        }
    }
    for request in pending {
        if let Some(rule) = request.blackhole_rule() {
            owners.blackhole.push((rule.identity(), rule.owner));
        }
        if let Ok(rule) = request.flowspec_rule() {
            owners.flowspec.push((rule.nlri_hash(), rule.owner));
        }
    }
    owners
}

/// Read the POP's active rows, then its pending withdrawals, in that order: a
/// row that moves from active to withdrawing between the two reads is seen in
/// one of them. Where leased intent can exist, an unreadable pending
/// withdrawal fails closed: its owner might make the lease settings unsafe.
async fn read_ledger(
    repo: &dyn RepositoryTrait,
    pop: &str,
    require_readable: bool,
) -> Result<(Vec<Mitigation>, LedgerOwners)> {
    let active = repo.active_mitigations_for_pop(pop).await?;
    let pending = repo.pending_withdrawals(Some(pop)).await?;
    if require_readable {
        pending.iter().try_for_each(readable)?;
    }
    let ledger = ledger_from_rows(&active, &pending);
    Ok((active, ledger))
}

/// Leased intent that is live or awaiting withdrawal needs its lease setting,
/// or nothing renews it.
fn check_ledger_lease_settings(
    ledger: &LedgerOwners,
    config: &BlackholeConfig,
    leased_flowspec: bool,
    pop: &str,
) -> Result<()> {
    let leased = ledger
        .blackhole
        .iter()
        .filter(|(_, owner)| !owner.is_empty())
        .count();
    if leased > 0 && !(config.enabled && config.leased) {
        return Err(PrefixdError::Config(format!(
            "{leased} leased blackhole(s) at POP {pop} are active or awaiting withdrawal; \
             keep blackhole.enabled and blackhole.leased until they are withdrawn or expire"
        )));
    }
    let leased_rules = ledger
        .flowspec
        .iter()
        .filter(|(_, owner)| !owner.is_empty())
        .count();
    if leased_rules > 0 && !leased_flowspec {
        return Err(PrefixdError::Config(format!(
            "{leased_rules} leased FlowSpec rule(s) at POP {pop} are active or awaiting withdrawal; \
             set bgp.rustbgpd.leased_flowspec back to true and keep it until they are withdrawn \
             or expire. While startup is refused nothing renews the lease, so rustbgpd withdraws \
             them within one lease"
        )));
    }
    Ok(())
}

/// A pending withdrawal whose recorded route cannot be read might hold leased
/// intent: refuse rather than validate the lease settings without it.
fn readable(request: &crate::domain::WithdrawalRequest) -> Result<()> {
    request.ownership_key().map(drop).map_err(|error| {
        PrefixdError::Config(format!(
            "pending withdrawal {} (mitigation {}) at POP {} has an unreadable recorded rule ({error}), \
             so its injection owner is unknown; repair or complete it before changing lease settings",
            request.operation_id, request.mitigation_id, request.pop
        ))
    })
}

/// rustbgpd's cap on keys one injection owner may hold, unicast and FlowSpec
/// together (rustbgpd ADR-0141 §7). A leased add past it is refused.
pub const MAX_KEYS_PER_OWNER: u32 = 16_384;

/// Whether a terminal blackhole row of `pop` left `route` behind, which
/// reconciliation's orphan cleanup deletes. Same match as
/// `ReconciliationLoop::withdraw_orphan`, over the newest 100 rows per victim.
async fn is_terminal_leftover(
    repo: &dyn RepositoryTrait,
    pop: &str,
    route: &crate::bgp::BlackholeRoute,
) -> Result<bool> {
    Ok(repo
        .list_mitigations_by_ip(&route.prefix().addr().to_string(), 100)
        .await?
        .iter()
        .any(|row| row.pop == pop && crate::domain::is_terminal_leftover(row, route)))
}

/// Lease refusals at startup (ADR 027, "Owner and lease"). Leased intent that
/// is live or awaiting withdrawal needs its lease setting (`blackhole.leased`
/// or `bgp.rustbgpd.leased_flowspec`), or nothing renews it. Leased FlowSpec
/// needs the speaker's lease. With a lease on, the speaker must not hold live
/// routes or rules under this controller's owner that the ledger neither
/// desires nor is withdrawing: that is a second controller with the same POP
/// against this speaker.
pub async fn check_lease_startup(
    settings: &Settings,
    speaker: &dyn FlowSpecAnnouncer,
    repo: &dyn RepositoryTrait,
    owner: &str,
) -> Result<()> {
    check_lease_startup_snapshot(settings, speaker, repo, owner)
        .await
        .map(|_| ())
}

/// [`check_lease_startup`] returning the POP's active mitigation snapshot read
/// once, so renewal can seed from the same inventory without another query.
pub async fn check_lease_startup_snapshot(
    settings: &Settings,
    speaker: &dyn FlowSpecAnnouncer,
    repo: &dyn RepositoryTrait,
    owner: &str,
) -> Result<Vec<Mitigation>> {
    let (config, pop) = (&settings.blackhole, settings.pop.as_str());
    let leased_flowspec = settings
        .bgp
        .rustbgpd
        .as_ref()
        .is_some_and(|rustbgpd| rustbgpd.leased_flowspec);
    // Every leased key counts against one owner's cap, so the quotas of the
    // leased kinds must fit under it.
    let blackholes_leased = config.enabled && config.leased;
    let keys = u32::from(leased_flowspec) * settings.quotas.max_active_per_pop
        + u32::from(blackholes_leased) * config.max_active_per_pop;
    if keys > MAX_KEYS_PER_OWNER {
        return Err(PrefixdError::Config(format!(
            "leased intent at POP {pop} can reach {keys} keys (quotas.max_active_per_pop for leased \
             FlowSpec plus blackhole.max_active_per_pop for leased blackholes), above rustbgpd's \
             {MAX_KEYS_PER_OWNER} keys per injection owner; lower the quotas"
        )));
    }
    // Where leased intent can exist, an unreadable pending withdrawal fails
    // closed: its owner might make the settings below unsafe to change.
    let require_readable =
        speaker.injection_leases().is_some() || blackholes_leased || leased_flowspec;
    let (active, ledger) = read_ledger(repo, pop, require_readable).await?;
    check_ledger_lease_settings(&ledger, config, leased_flowspec, pop)?;
    let lease = speaker.capabilities().blackhole_lease;
    if leased_flowspec && !lease {
        return Err(PrefixdError::Config(format!(
            "bgp.rustbgpd.leased_flowspec requires the rustbgpd injection lease (0.88.0 or later), \
             which the {} speaker does not provide",
            speaker.backend()
        )));
    }
    let mut flowspec_unexplained = Vec::new();
    if leased_flowspec && let Some(reader) = speaker.reader() {
        // A failed read refuses startup; it is never an empty speaker.
        for rule in reader.list_active().await? {
            if rule.owner != owner
                || ledger
                    .flowspec
                    .iter()
                    .any(|(identity, recorded)| recorded == owner && *identity == rule.nlri_hash())
            {
                continue;
            }
            flowspec_unexplained.push((rule.nlri_hash(), rule.nlri.dst_prefix));
        }
    }
    let mut blackhole_unexplained = Vec::new();
    if config.enabled
        && config.leased
        && lease
        && let Some(blackholes) = speaker.blackhole()
    {
        // A failed read refuses startup; it is never an empty speaker.
        for route in blackholes.list_blackholes().await?.routes {
            if route.owner() != owner {
                continue;
            }
            let identity = crate::domain::blackhole_identity(&route.prefix().to_string());
            if ledger
                .blackhole
                .iter()
                .any(|(recorded_identity, recorded)| {
                    recorded == owner && *recorded_identity == identity
                })
                || is_terminal_leftover(repo, pop, &route).await?
            {
                continue;
            }
            blackhole_unexplained.push((identity, route));
        }
    }
    if flowspec_unexplained.is_empty() && blackhole_unexplained.is_empty() {
        return Ok(active);
    }
    // A rule committed after the first ledger read can be announced before the
    // speaker list. Re-read active rows, then pending withdrawals, once, and
    // hold the fresh ledger to the same lease settings and terminal-leftover
    // rule; only what it still cannot explain is an owner collision. A failed
    // re-read refuses startup.
    let (active, fresh_ledger) = read_ledger(repo, pop, require_readable).await?;
    check_ledger_lease_settings(&fresh_ledger, config, leased_flowspec, pop)?;
    flowspec_unexplained.retain(|(identity, _)| {
        !fresh_ledger
            .flowspec
            .iter()
            .any(|(recorded_identity, recorded)| recorded == owner && recorded_identity == identity)
    });
    let mut routes = Vec::new();
    for (identity, route) in blackhole_unexplained {
        if fresh_ledger
            .blackhole
            .iter()
            .any(|(recorded_identity, recorded)| {
                recorded == owner && *recorded_identity == identity
            })
            || is_terminal_leftover(repo, pop, &route).await?
        {
            continue;
        }
        routes.push(route.prefix().to_string());
    }
    let mut held = Vec::new();
    if !flowspec_unexplained.is_empty() {
        let rules: Vec<_> = flowspec_unexplained
            .into_iter()
            .map(|(_, prefix)| prefix)
            .collect();
        held.push(format!("FlowSpec rules for {}", rules.join(", ")));
    }
    if !routes.is_empty() {
        held.push(format!("routes {}", routes.join(", ")));
    }
    if !held.is_empty() {
        return Err(PrefixdError::Config(format!(
            "the speaker holds {} under injection owner {owner} that this controller's ledger \
             neither desires nor is withdrawing, still unexplained after re-reading the ledger; \
             another controller with POP {pop} may be using this speaker. Stop it, or let its \
             lease expire",
            held.join(" and ")
        )));
    }
    Ok(active)
}

/// Playbook refusals (ADR 027 §2) at startup and on every playbook reload or
/// save. A blackhole step needs the feature enabled and a TTL within the cap. In
/// enforced mode it also needs `blackhole.leased` and a speaker providing the
/// rustbgpd injection lease, unless the operator opted into unleased detector
/// blackholes with a nonempty `blackhole.detector_sources`. Dry-run is not
/// gated by the lease.
pub fn check_blackhole_playbooks(
    settings: &Settings,
    blackhole_lease: bool,
    playbooks: &Playbooks,
) -> Result<()> {
    match blackhole_playbook_errors(settings, blackhole_lease, playbooks)
        .into_iter()
        .next()
    {
        Some(message) => Err(PrefixdError::Config(message)),
        None => Ok(()),
    }
}

/// Refusals for each playbook with a blackhole step that its settings or the
/// speaker's lease capability refuse, in playbook order. Each independent
/// violation is reported and an identical refusal is kept once.
pub fn blackhole_playbook_errors(
    settings: &Settings,
    blackhole_lease: bool,
    playbooks: &Playbooks,
) -> Vec<String> {
    let config = &settings.blackhole;
    let mut errors = Vec::new();
    let mut push = |error: String| {
        if !errors.contains(&error) {
            errors.push(error);
        }
    };
    for playbook in &playbooks.playbooks {
        let name = &playbook.name;
        for step in &playbook.steps {
            if step.action != Some(PlaybookAction::Blackhole) {
                continue;
            }
            if !config.enabled {
                push(format!(
                    "playbook {name:?} has a blackhole step, but blackhole.enabled is false"
                ));
            }
            if step.ttl_seconds > config.max_ttl_seconds {
                push(format!(
                    "playbook {name:?} blackhole step ttl_seconds {} exceeds blackhole.max_ttl_seconds {}",
                    step.ttl_seconds, config.max_ttl_seconds
                ));
            }
            if settings.mode == OperationMode::Enforced
                && !(config.leased && blackhole_lease)
                && config.detector_sources.is_empty()
            {
                push(format!(
                    "playbook {name:?} has a blackhole step, but enforced blackholes need blackhole.leased \
                     and a speaker providing the rustbgpd injection lease; enable blackhole.leased or list \
                     the detectors in blackhole.detector_sources to run detector blackholes unleased"
                ));
            }
        }
    }
    errors
}

/// Enforced detector blackholes may run without the injection lease: the lease
/// setting is off or the speaker lacks support, and the operator opted into
/// unleased detectors. A controller stopped for longer than a blackhole's TTL
/// leaves those routes announced until the controller returns or an operator
/// withdraws them.
pub fn detector_unleased(settings: &Settings, blackhole_lease: bool) -> bool {
    settings.mode == OperationMode::Enforced
        && settings.blackhole.enabled
        && !settings.blackhole.detector_sources.is_empty()
        && !(settings.blackhole.leased && blackhole_lease)
}

/// Only an allowlisted event `source` may reach a blackhole step (ADR 027 §2).
pub fn check_detector_source(config: &BlackholeConfig, source: &str) -> Result<()> {
    if config
        .detector_sources
        .iter()
        .any(|allowed| allowed == source)
    {
        return Ok(());
    }
    Err(PrefixdError::GuardrailViolation(
        GuardrailError::BlackholeSourceNotAllowed {
            source_name: source.into(),
        },
    ))
}

/// Shape, TTL, address and next-hop checks that need no inventory or database.
pub(crate) fn check_intent(config: &BlackholeConfig, intent: &MitigationIntent) -> Result<IpAddr> {
    if intent.action_type != ActionType::Blackhole {
        return Err(refused("intent is not a blackhole"));
    }
    // The blackhole identity hashes only the prefix, so any other term would be dropped.
    let criteria = &intent.match_criteria;
    if criteria.src_prefix.is_some()
        || criteria.protocol.is_some()
        || !criteria.dst_ports.is_empty()
        || !criteria.src_ports.is_empty()
        || criteria.fragment.is_some()
        || criteria.packet_length.is_some()
        || criteria.tcp_flags.is_some()
        || criteria.icmp_type.is_some()
        || criteria.icmp_code.is_some()
    {
        return Err(refused("a blackhole matches only the host prefix"));
    }
    if intent.action_params.rate_bps.is_some() {
        return Err(refused("a blackhole takes no rate"));
    }
    if intent.ttl_seconds == 0 {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::TtlRequired,
        ));
    }
    if intent.ttl_seconds > config.max_ttl_seconds {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::TtlOutOfBounds {
                ttl: intent.ttl_seconds,
                min: 1,
                max: config.max_ttl_seconds,
            },
        ));
    }
    let prefix: ipnet::IpNet = intent
        .match_criteria
        .dst_prefix
        .parse()
        .map_err(|_| refused("victim must be an IPv4 /32 or IPv6 /128"))?;
    if prefix.prefix_len() != prefix.max_prefix_len() {
        return Err(refused("victim must be an IPv4 /32 or IPv6 /128"));
    }
    let victim = prefix.addr();
    let unusable = victim.is_unspecified()
        || victim.is_loopback()
        || victim.is_multicast()
        || match victim {
            IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
            IpAddr::V6(ip) => ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some(),
        };
    if unusable {
        return Err(refused(format!("{victim} is not a usable host address")));
    }
    if [config.next_hop_ipv4, config.next_hop_ipv6].contains(&Some(victim)) {
        return Err(refused(format!(
            "{victim} is a configured blackhole next hop"
        )));
    }
    if config.next_hop_for(victim).is_none() {
        return Err(refused(format!(
            "no blackhole next hop is configured for the IPv{} family",
            if victim.is_ipv4() { 4 } else { 6 }
        )));
    }
    Ok(victim)
}

pub(crate) fn check_upstream_ttl(config: &BlackholeConfig, ttl: u32) -> Result<()> {
    let max = config.max_ttl_seconds.min(MAX_UPSTREAM_TTL_SECONDS);
    if ttl == 0 {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::TtlRequired,
        ));
    }
    if ttl > max {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::TtlOutOfBounds { ttl, min: 1, max },
        ));
    }
    Ok(())
}

/// Only new providers need confirmation, even when a request repeats an existing name.
pub(crate) fn select_upstreams<'a>(
    config: &'a BlackholeConfig,
    names: &[String],
    mut confirmed: Vec<String>,
    victim: IpAddr,
    existing: Option<&UpstreamIntent>,
) -> Result<Vec<&'a UpstreamConfig>> {
    let mut selected = Vec::new();
    for name in names {
        let quoted = || format!("{:?}", name.chars().take(64).collect::<String>());
        let Some(upstream) = config.upstreams.iter().find(|known| known.name == *name) else {
            return Err(PrefixdError::InvalidRequest(format!(
                "upstreams: unknown provider {}",
                quoted()
            )));
        };
        if selected
            .iter()
            .any(|known: &&UpstreamConfig| known.name == *name)
        {
            return Err(PrefixdError::InvalidRequest(format!(
                "upstreams: provider {} twice",
                quoted()
            )));
        }
        selected.push(upstream);
    }
    if let Some(stored) = existing {
        selected.retain(|u| !stored.providers.iter().any(|p| p.name == u.name));
    }
    let mut untested: Vec<_> = selected
        .iter()
        .filter(|upstream| !upstream.is_tested(victim))
        .map(|upstream| upstream.name.clone())
        .collect();
    untested.sort_unstable();
    confirmed.sort_unstable();
    if confirmed != untested {
        return Err(PrefixdError::UntestedProviders(untested));
    }
    Ok(selected)
}

pub(crate) async fn check_blackhole_target(
    repo: &dyn RepositoryTrait,
    inventory: &Inventory,
    address: IpAddr,
    upstreams: &[&UpstreamConfig],
) -> Result<String> {
    let victim = address.to_string();
    let Some(owner) = inventory.lookup_ip(&victim) else {
        return Err(PrefixdError::GuardrailViolation(GuardrailError::NotOwned {
            ip: victim,
        }));
    };
    for upstream in upstreams {
        if !upstream.prefixes.iter().any(|net| net.contains(&address)) {
            return Err(refused(format!(
                "{victim} is outside the prefixes that provider {} accepts",
                upstream.name
            )));
        }
    }
    if repo.is_safelisted(&victim).await? {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::Safelisted { ip: victim },
        ));
    }
    Ok(owner.customer_id)
}

/// The result of `admit_blackhole`.
#[derive(Debug)]
pub struct BlackholeAdmission {
    pub mitigation: Mitigation,
    /// Enforced intent was committed, but this request did not see the add
    /// accepted: the add failed, the safelist lookup failed, or the victim was
    /// safelisted meanwhile and the row withdrawn. Reconciliation retries a
    /// retained row. Always false in dry-run, which sends nothing.
    pub unconfirmed: bool,
}

/// Shared manual and detector blackhole admission: the caller holds the
/// lifecycle mutex and has already authorized the request (a detector source is
/// checked against `blackhole.detector_sources` before this call). The victim must be owned in inventory and not
/// safelisted; quotas are enforced inside `admit_mitigation`. A live owner, a
/// pending withdrawal or (in enforced mode) an untracked local route at the
/// prefix returns `409` before persistence. The configured next hop and
/// communities are frozen into the row. Dry-run persists the row with its audit
/// entry and sends nothing; enforced mode persists first, then rechecks the
/// safelist and adds the route. `turn` began before the caller's first read;
/// losing it is `Standby` only until the row commits, then unconfirmed.
#[allow(
    clippy::too_many_arguments,
    reason = "Detector admission records the event vector and policy decision with the row"
)]
pub async fn admit_blackhole(
    repo: &dyn RepositoryTrait,
    settings: &Settings,
    inventory: &Inventory,
    intent: MitigationIntent,
    vector: AttackVector,
    policy_decision: Option<Box<PolicyDecisionRecord>>,
    actor: &CreationActor,
    announcer: &dyn FlowSpecAnnouncer,
    binding: Option<&VerifiedSpeakerBinding>,
    lease: Option<&LeaseKeeper>,
    clock: &dyn crate::clock::Clock,
    turn: &Turn,
) -> Result<BlackholeAdmission> {
    // Detectors never select a provider (ADR 029).
    admit_blackhole_with(
        repo,
        settings,
        inventory,
        &[],
        intent,
        vector,
        policy_decision,
        actor,
        announcer,
        binding,
        lease,
        clock,
        turn,
        None,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Manual admission shares the guarded blackhole path and records no detector decision"
)]
pub(crate) async fn admit_manual_blackhole(
    repo: &dyn RepositoryTrait,
    settings: &Settings,
    inventory: &Inventory,
    upstreams: &[&UpstreamConfig],
    intent: MitigationIntent,
    vector: AttackVector,
    actor: &CreationActor,
    announcer: &dyn FlowSpecAnnouncer,
    binding: Option<&VerifiedSpeakerBinding>,
    lease: Option<&LeaseKeeper>,
    clock: &dyn crate::clock::Clock,
    turn: &Turn,
) -> Result<BlackholeAdmission> {
    admit_blackhole_with(
        repo,
        settings,
        inventory,
        upstreams,
        intent,
        vector,
        None,
        actor,
        announcer,
        binding,
        lease,
        clock,
        turn,
        Some(crate::error::manual_saved_unconfirmed),
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Shared blackhole admission implementation"
)]
async fn admit_blackhole_with(
    repo: &dyn RepositoryTrait,
    settings: &Settings,
    inventory: &Inventory,
    upstreams: &[&UpstreamConfig],
    mut intent: MitigationIntent,
    vector: AttackVector,
    policy_decision: Option<Box<PolicyDecisionRecord>>,
    actor: &CreationActor,
    announcer: &dyn FlowSpecAnnouncer,
    binding: Option<&VerifiedSpeakerBinding>,
    lease: Option<&LeaseKeeper>,
    clock: &dyn crate::clock::Clock,
    turn: &Turn,
    saved_error: Option<fn(Uuid) -> PrefixdError>,
) -> Result<BlackholeAdmission> {
    let config = &settings.blackhole;
    if !config.enabled {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::BlackholeDisabled,
        ));
    }
    let address = check_intent(config, &intent)?;
    if !upstreams.is_empty() {
        check_upstream_ttl(config, intent.ttl_seconds)?;
    }
    let victim = address.to_string();
    intent.customer_id = Some(check_blackhole_target(repo, inventory, address, upstreams).await?);
    // Canonical spelling, so stored match and victim agree with the identity hash.
    let prefix = ipnet::IpNet::from(address);
    intent.match_criteria.dst_prefix = prefix.to_string();
    let route = MitigationRoute::new(
        intent.action_type,
        &intent.match_criteria,
        &intent.action_params,
    );
    let scope_hash = intent.match_criteria.scope_hash_for(ActionType::Blackhole);
    if find_mitigation_owner(repo, &intent.pop, &route, &scope_hash)
        .await?
        .is_some()
    {
        return Err(PrefixdError::conflict(
            ConflictCause::ActiveMitigation,
            "blackhole route already has an active owner",
        ));
    }
    let mut rule = BlackholeRule::from_config(config, prefix)?;
    let upstreams = UpstreamIntent::select(upstreams, &mut rule)?;
    let enforced = settings.mode == OperationMode::Enforced;
    if enforced {
        let speaker = announcer.blackhole().ok_or_else(|| {
            PrefixdError::Config(format!(
                "{} speaker has no blackhole capability",
                announcer.backend()
            ))
        })?;
        if config.leased {
            // The daemon checks ownership atomically in the add, so no pre-read.
            rule.owner = lease
                .ok_or_else(|| {
                    PrefixdError::Config("blackhole.leased needs the controller's lease".into())
                })?
                .owner()
                .into();
        } else {
            // A failed or interrupted inventory read can recover on resend.
            // A confirmed route conflict still refuses the ban.
            refuse_untracked_route(speaker, prefix).await.map_err(|error| {
                if matches!(actor, CreationActor::Detector { .. })
                    && error.code() == crate::error::ApiErrorCode::InternalError
                {
                    tracing::warn!(%prefix, "blackhole inventory unavailable before detector admission");
                    PrefixdError::BlackholeInventoryUnavailable
                } else {
                    error
                }
            })?;
        }
    }
    turn.ensure()?;
    intent.action_params.blackhole = Some(rule);
    // Sampled after the reads above, so a slow one does not shorten the TTL.
    let now = clock.now();
    let mut mitigation = Mitigation::from_intent_at(intent, victim, vector, now);
    if let Some(decision) = policy_decision {
        mitigation.record_policy(decision);
    }
    mitigation.activate_at(now);
    mitigation.origin_mode = Some(settings.mode);
    mitigation.upstreams = upstreams;
    repo.admit_mitigation(
        &mitigation,
        &settings.quotas,
        config,
        actor,
        Some(turn.held()),
    )
    .await?;
    if let Some(lease) = lease {
        lease.observe_leased_write(&mitigation);
    }
    if !enforced {
        return Ok(BlackholeAdmission {
            mitigation,
            unconfirmed: false,
        });
    }
    Ok(
        match announce_blackhole(
            repo,
            announcer,
            &mitigation,
            binding,
            lease,
            RetryPolicy::Bounded,
            clock,
            turn,
        )
        .await
        {
            Ok(BlackholeAnnouncement::Announced(outcome)) => {
                // The unleased pre-read found no local route, so a replace means
                // another tool's route at the prefix was overwritten (ADR 027 §5).
                let unleased = mitigation
                    .action_params
                    .blackhole
                    .as_ref()
                    .is_some_and(|rule| rule.owner.is_empty());
                if unleased && outcome == AddOutcome::Replaced {
                    crate::observability::metrics::BLACKHOLE_REPLACED
                        .with_label_values(&[&mitigation.pop])
                        .inc();
                    tracing::error!(mitigation_id = %mitigation.mitigation_id, %prefix,
                        "blackhole add replaced an untracked local route at the prefix");
                }
                BlackholeAdmission {
                    mitigation,
                    unconfirmed: false,
                }
            }
            Ok(BlackholeAnnouncement::Withdrawn(mitigation)) => BlackholeAdmission {
                mitigation: *mitigation,
                unconfirmed: true,
            },
            Ok(BlackholeAnnouncement::Expired) => BlackholeAdmission {
                mitigation,
                unconfirmed: true,
            },
            // Another owner, or none, holds the key: nothing was added. Retire the
            // row locally with an audit entry and no delete; never retry unleased.
            Err(PrefixdError::InjectionOwnerMismatch { reason, .. }) => {
                tracing::warn!(mitigation_id = %mitigation.mitigation_id, reason = reason.as_str(),
                    "untracked local route at the blackhole prefix; retiring the new row");
                let retired = async {
                    let request = request_withdrawal_at(
                        repo,
                        &mitigation,
                        false,
                        "system",
                        "admission",
                        format!("{UNTRACKED_AT_ADMISSION} ({reason})"),
                        false,
                        binding,
                        clock.now(),
                        Some(turn.held()),
                    )
                    .await?;
                    complete_local_withdrawal(repo, &request, binding, Some(turn.held())).await
                }
                .await;
                match retired {
                    Ok(_) => {}
                    Err(error) => match turn.refuse(error) {
                        // The row is committed. It is still active, or the
                        // controller that took over settles its retirement.
                        PrefixdError::Standby | PrefixdError::FenceLost => {
                            return Ok(BlackholeAdmission {
                                mitigation,
                                unconfirmed: true,
                            });
                        }
                        error => {
                            if let Some(saved_error) = saved_error {
                                tracing::warn!(mitigation_id = %mitigation.mitigation_id, error = %error,
                                    "local blackhole retirement after admission failed");
                                return Err(saved_error(mitigation.mitigation_id));
                            }
                            return Err(error);
                        }
                    },
                }
                return Err(PrefixdError::RetiredAtAdmission(format!(
                    "untracked local route for {prefix} ({reason}); nothing was added"
                )));
            }
            Err(error) => {
                tracing::warn!(mitigation_id = %mitigation.mitigation_id, error = %error,
                    "blackhole intent retained after unconfirmed announcement");
                BlackholeAdmission {
                    mitigation,
                    unconfirmed: true,
                }
            }
        },
    )
}

/// Audit reason for a new row retired because the speaker refused its add.
pub const UNTRACKED_AT_ADMISSION: &str = "untracked local route at admission";

/// Extends a blackhole to at most `now + max_ttl_seconds`, whatever TTL the
/// extending event asks for.
pub fn extend_blackhole(
    config: &BlackholeConfig,
    mitigation: &mut Mitigation,
    ttl_seconds: u32,
    event_id: Uuid,
    now: jiff::Timestamp,
    unban_hold_seconds: u32,
) -> Result<()> {
    if mitigation.action_type != ActionType::Blackhole {
        return Err(refused("mitigation is not a blackhole"));
    }
    if ttl_seconds == 0 {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::TtlRequired,
        ));
    }
    mitigation.extend_ttl(
        ttl_seconds.min(config.max_ttl_seconds),
        event_id,
        now,
        unban_hold_seconds,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::{BlackholeSpeaker, FaultyBlackholes, FlowSpecWriter};
    use crate::config::Customer;
    use crate::db::MockRepository;
    use crate::domain::{ActionParams, MatchCriteria, MitigationStatus};
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;

    fn settings() -> Settings {
        let settings: Settings = crate::config::parse_yaml(
            "pop: pop-a\nhttp: {listen: '127.0.0.1:0', auth: {mode: none}}\n\
             bgp: {backend: mock, local_asn: 65010, router_id: 192.0.2.1}\n\
             guardrails: {}\nquotas: {}\ntimers: {}\nobservability: {}\n\
             storage: {connection_string: 'postgres://unused'}\n\
             blackhole: {enabled: true, next_hop_ipv4: 192.0.2.66, next_hop_ipv6: '2001:db8:ffff::66'}\n",
        )
        .unwrap();
        settings.blackhole.validate().unwrap();
        settings
    }

    fn inventory(prefixes: &[&str]) -> Inventory {
        Inventory::new(vec![Customer {
            customer_id: "customer-a".into(),
            name: "Customer A".into(),
            prefixes: prefixes.iter().map(|prefix| prefix.to_string()).collect(),
            services: vec![],
        }])
    }

    fn intent(prefix: &str) -> MitigationIntent {
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "pop-a".into(),
            match_criteria: MatchCriteria {
                dst_prefix: prefix.into(),
                ..Default::default()
            },
            action_type: ActionType::Blackhole,
            action_params: ActionParams::default(),
            ttl_seconds: 600,
            unban_hold_seconds: 0,
            reason: "manual blackhole".into(),
        }
    }

    fn actor() -> CreationActor {
        CreationActor::Operator("admin".into())
    }

    async fn admit(
        repo: &MockRepository,
        settings: &Settings,
        inventory: &Inventory,
        intent: MitigationIntent,
    ) -> Result<Mitigation> {
        let speaker = crate::bgp::MockAnnouncer::new();
        admit_blackhole(
            repo,
            settings,
            inventory,
            intent,
            AttackVector::Unknown,
            None,
            &actor(),
            &speaker,
            None,
            None,
            &crate::clock::SystemClock,
            crate::fence::fixture::turn(),
        )
        .await
        .map(|admission| admission.mitigation)
    }

    fn reason(error: PrefixdError) -> String {
        match error {
            PrefixdError::GuardrailViolation(GuardrailError::InvalidBlackhole { reason }) => reason,
            error => panic!("expected a blackhole refusal, got {error}"),
        }
    }

    /// The rejected intent saves no row or audit entry; the admitted intent, with
    /// only the rejected condition removed, then succeeds (negative control).
    async fn rejected_then_admitted(
        rejected: (&Settings, &Inventory, MitigationIntent),
        admitted: (&Settings, &Inventory, MitigationIntent),
    ) -> PrefixdError {
        let repo = MockRepository::new();
        let (settings, inventory, intent) = rejected;
        let error = admit(&repo, settings, inventory, intent).await.unwrap_err();
        assert_eq!(repo.count_active_global().await.unwrap(), 0, "{error}");
        assert!(
            repo.list_audit(&crate::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .is_empty()
        );
        let (settings, inventory, intent) = admitted;
        admit(&repo, settings, inventory, intent).await.unwrap();
        error
    }

    #[tokio::test]
    async fn dry_run_persists_an_audited_row_without_a_speaker() {
        let repo = MockRepository::new();
        let owned = inventory(&["203.0.113.0/24", "2001:db8::/48"]);
        for (prefix, canonical) in [
            ("203.0.113.10/32", "203.0.113.10/32"),
            ("2001:DB8:0::10/128", "2001:db8::10/128"),
        ] {
            // Admission takes no speaker, so it cannot send an RPC.
            let mitigation = admit(&repo, &settings(), &owned, intent(prefix))
                .await
                .unwrap();
            let stored = repo
                .get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.action_type, ActionType::Blackhole);
            assert_eq!(stored.status, MitigationStatus::Active);
            assert_eq!(stored.origin_mode, Some(OperationMode::DryRun));
            assert_eq!(stored.match_criteria.dst_prefix, canonical);
            assert_eq!(stored.customer_id.as_deref(), Some("customer-a"));
            assert_eq!(
                stored.scope_hash,
                stored.match_criteria.scope_hash_for(ActionType::Blackhole)
            );
        }
        let audit = repo
            .list_audit(&crate::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(audit.len(), 2);
    }

    fn enforced() -> Settings {
        let mut settings = settings();
        settings.mode = OperationMode::Enforced;
        settings.blackhole.communities = vec!["64512:1".into()];
        settings
    }

    async fn admit_enforced(
        repo: &MockRepository,
        speaker: &FaultyBlackholes,
        intent: MitigationIntent,
    ) -> Result<BlackholeAdmission> {
        let owned = inventory(&["203.0.113.0/24", "2001:db8::/48"]);
        admit_blackhole(
            repo,
            &enforced(),
            &owned,
            intent,
            AttackVector::Unknown,
            None,
            &actor(),
            speaker,
            None,
            None,
            &crate::clock::SystemClock,
            crate::fence::fixture::turn(),
        )
        .await
    }

    /// A speaker without the blackhole capability is refused before the
    /// safelist lookup can persist a withdrawal intent.
    #[tokio::test]
    async fn speaker_without_blackhole_support_is_refused_before_any_database_write() {
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let admission = admit_enforced(&repo, &speaker, intent("203.0.113.10/32"))
            .await
            .unwrap();
        repo.insert_safelist("203.0.113.10/32", "test", None)
            .await
            .unwrap();
        let no_blackhole = crate::bgp::MuteFlowSpec::default();
        let error = announce_blackhole(
            &repo,
            &no_blackhole,
            &admission.mitigation,
            None,
            None,
            RetryPolicy::Durable,
            &crate::clock::SystemClock,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("speaker does not support blackhole routes"),
            "{error}"
        );
        assert!(
            repo.pending_withdrawals(None).await.unwrap().is_empty(),
            "the unsupported speaker must be checked before a withdrawal is persisted"
        );
    }

    #[tokio::test]
    async fn enforced_admission_persists_then_adds_the_frozen_route() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        for (prefix, next_hop) in [
            ("203.0.113.10/32", "192.0.2.66"),
            ("2001:db8::10/128", "2001:db8:ffff::66"),
        ] {
            let admission = admit_enforced(&repo, &speaker, intent(prefix))
                .await
                .unwrap();
            assert!(!admission.unconfirmed);
            let stored = repo
                .get_mitigation(admission.mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.origin_mode, Some(OperationMode::Enforced));
            let frozen = crate::domain::blackhole_rule(&stored).unwrap();
            assert_eq!(frozen.next_hop.to_string(), next_hop);
            assert_eq!(
                frozen.communities,
                [(64512 << 16) | 1, crate::bgp::BLACKHOLE_COMMUNITY]
            );
            assert_eq!(frozen.owner, "");
            assert!(speaker.routes().await.contains(&frozen.route().unwrap()));
        }
        assert_eq!(speaker.adds.load(SeqCst), 2);
        // A failed add keeps the desired row for reconciliation and reports it unconfirmed.
        speaker.fail_adds.store(true, SeqCst);
        let admission = admit_enforced(&repo, &speaker, intent("203.0.113.11/32"))
            .await
            .unwrap();
        assert!(admission.unconfirmed);
        assert!(
            repo.get_mitigation(admission.mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
        assert_eq!(speaker.routes().await.len(), 2);
    }

    #[tokio::test]
    async fn replacement_counter_only_counts_unleased_replaced_admissions() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let counter = crate::observability::metrics::BLACKHOLE_REPLACED
            .with_label_values(&["replacement-counter"]);
        let owned = inventory(&["203.0.113.0/24"]);
        let lease_owner = "prefixd.replacement-counter.0123456789abcdef";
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
            let repo = MockRepository::new();
            let speaker = FaultyBlackholes::default();
            let mut settings = enforced();
            settings.pop = "replacement-counter".into();
            settings.blackhole.leased = leased;
            let mut candidate = intent("203.0.113.10/32");
            candidate.pop.clone_from(&settings.pop);
            let lease = LeaseKeeper::new(lease_owner.into(), 60);
            if matches!(outcome, Some(AddOutcome::Unchanged | AddOutcome::Replaced)) {
                let mut raced = BlackholeRule::from_config(
                    &settings.blackhole,
                    "203.0.113.10/32".parse().unwrap(),
                )
                .unwrap();
                if leased {
                    raced.owner = lease_owner.into();
                }
                if outcome == Some(AddOutcome::Replaced) {
                    raced.next_hop = "192.0.2.99".parse().unwrap();
                }
                *speaker.before_add.lock().unwrap() = Some(raced.route().unwrap());
            }
            speaker.fail_adds.store(outcome.is_none(), SeqCst);
            let admission = admit_blackhole(
                &repo,
                &settings,
                &owned,
                candidate,
                AttackVector::Unknown,
                None,
                &actor(),
                &speaker,
                None,
                leased.then_some(&lease),
                &crate::clock::SystemClock,
                crate::fence::fixture::turn(),
            )
            .await
            .unwrap();
            assert_eq!(admission.unconfirmed, outcome.is_none(), "{name}");
            let increment = if !leased && outcome == Some(AddOutcome::Replaced) {
                1.0
            } else {
                0.0
            };
            assert_eq!(counter.get(), before + increment, "{name}");
            assert_eq!(repo.count_active_global().await.unwrap(), 1, "{name}");
            let expected_audit = match outcome {
                Some(AddOutcome::Created) => vec!["created"],
                Some(AddOutcome::Replaced) => vec!["replaced"],
                _ => vec![],
            };
            assert_eq!(
                announce_outcomes(&repo, &admission.mitigation).await,
                expected_audit,
                "{name}"
            );
            let expected_routes = if outcome.is_some() {
                vec![
                    crate::domain::blackhole_rule(&admission.mitigation)
                        .unwrap()
                        .route()
                        .unwrap(),
                ]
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
            assert_eq!(speaker.deletes.load(SeqCst), 0, "{name}");
        }
    }

    #[tokio::test]
    async fn untracked_local_route_returns_409_before_persistence_or_add() {
        use crate::bgp::{BlackholeRoute, BlackholeSpeaker, UnrecognizedRoute};
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let replacements =
            crate::observability::metrics::BLACKHOLE_REPLACED.with_label_values(&["pop-a"]);
        let before = replacements.get();
        let prefix: ipnet::IpNet = "203.0.113.10/32".parse().unwrap();
        for case in [
            "recognized",
            "nonzero path_id",
            "unexpected path attributes",
        ] {
            let repo = MockRepository::new();
            let speaker = FaultyBlackholes::default();
            if case == "recognized" {
                let route =
                    BlackholeRoute::new(prefix, "192.0.2.99".parse().unwrap(), vec![], vec![])
                        .unwrap();
                speaker
                    .inner
                    .announce_blackhole(&route, crate::fence::fixture::auth())
                    .await
                    .unwrap();
            } else {
                speaker
                    .unrecognized
                    .lock()
                    .unwrap()
                    .push(UnrecognizedRoute {
                        prefix,
                        reason: case,
                    });
            }
            let existing = speaker.routes().await;
            let error = admit_enforced(&repo, &speaker, intent("203.0.113.10/32"))
                .await
                .unwrap_err();
            assert!(
                matches!(error, PrefixdError::Conflict { .. }),
                "{case}: {error}"
            );
            assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
            assert_eq!(repo.count_active_global().await.unwrap(), 0, "{case}");
            assert_eq!(speaker.adds.load(SeqCst), 0, "{case}");
            assert_eq!(speaker.routes().await, existing, "{case}");
            assert_eq!(replacements.get(), before, "{case}");
            // Negative control: another prefix is admitted and added.
            admit_enforced(&repo, &speaker, intent("203.0.113.12/32"))
                .await
                .unwrap();
            assert_eq!(speaker.adds.load(SeqCst), 1, "{case}");
        }
        // A failed pre-read is never an empty speaker: nothing persisted or added.
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        speaker.fail_reads.store(true, SeqCst);
        assert!(
            admit_enforced(&repo, &speaker, intent("203.0.113.10/32"))
                .await
                .is_err()
        );
        assert_eq!(repo.count_active_global().await.unwrap(), 0);
        assert_eq!(speaker.adds.load(SeqCst), 0);
        assert_eq!(replacements.get(), before);
    }

    /// The unleased pre-read runs under the lifecycle mutex. A speaker that
    /// never answers it refuses the admission within the interactive deadline:
    /// an unanswered read is never an empty inventory.
    #[tokio::test(start_paused = true)]
    async fn a_mute_pre_read_refuses_admission_within_the_deadline() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        speaker.mute_reads.store(true, SeqCst);
        let started = tokio::time::Instant::now();
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            admit_enforced(&repo, &speaker, intent("203.0.113.10/32")),
        )
        .await
        .expect("the pre-read is bounded")
        .unwrap_err();
        assert!(
            started.elapsed()
                <= crate::bgp::GUARDED_RPC_DEADLINE + std::time::Duration::from_millis(10),
            "{:?}",
            started.elapsed()
        );
        assert!(
            matches!(&error, PrefixdError::BgpAnnouncementFailed(message)
                if message.contains("nothing was added")),
            "{error}"
        );
        assert_eq!(repo.count_active_global().await.unwrap(), 0);
        assert_eq!(speaker.adds.load(SeqCst), 0);
        // Control: the same speaker answering admits and adds the route.
        speaker.mute_reads.store(false, SeqCst);
        admit_enforced(&repo, &speaker, intent("203.0.113.10/32"))
            .await
            .unwrap();
        assert_eq!(speaker.adds.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn live_owner_and_pending_withdrawal_return_409_without_add() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let first = admit_enforced(&repo, &speaker, intent("203.0.113.10/32"))
            .await
            .unwrap()
            .mitigation;
        let error = admit_enforced(&repo, &speaker, intent("203.0.113.10/32"))
            .await
            .unwrap_err();
        assert!(matches!(error, PrefixdError::Conflict { .. }), "{error}");
        assert!(error.to_string().contains("active owner"), "{error}");
        speaker.withdraw_fault.store(1, SeqCst);
        let request = crate::domain::request_withdrawal(
            &repo,
            &first,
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
            crate::domain::execute_withdrawal(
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
        let error = admit_enforced(&repo, &speaker, intent("203.0.113.10/32"))
            .await
            .unwrap_err();
        assert!(
            matches!(error, PrefixdError::PendingWithdrawal { .. }),
            "{error}"
        );
        assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
        assert_eq!(
            error.to_string(),
            "conflict: blackhole route has a pending withdrawal"
        );
        assert_eq!(speaker.adds.load(SeqCst), 1);
        assert_eq!(repo.count_active_global().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn disabled_feature_refuses() {
        let owned = inventory(&["203.0.113.0/24"]);
        let mut disabled = settings();
        disabled.blackhole.enabled = false;
        let error = rejected_then_admitted(
            (&disabled, &owned, intent("203.0.113.10/32")),
            (&settings(), &owned, intent("203.0.113.10/32")),
        )
        .await;
        assert!(matches!(
            error,
            PrefixdError::GuardrailViolation(GuardrailError::BlackholeDisabled)
        ));
    }

    #[tokio::test]
    async fn ttl_is_required_and_capped_on_creation() {
        let owned = inventory(&["203.0.113.0/24"]);
        let settings = settings();
        let with_ttl = |ttl| MitigationIntent {
            ttl_seconds: ttl,
            unban_hold_seconds: 0,
            ..intent("203.0.113.10/32")
        };
        let error = rejected_then_admitted(
            (&settings, &owned, with_ttl(0)),
            (&settings, &owned, with_ttl(1)),
        )
        .await;
        assert!(matches!(
            error,
            PrefixdError::GuardrailViolation(GuardrailError::TtlRequired)
        ));
        let error = rejected_then_admitted(
            (&settings, &owned, with_ttl(3601)),
            (&settings, &owned, with_ttl(3600)),
        )
        .await;
        assert!(matches!(
            error,
            PrefixdError::GuardrailViolation(GuardrailError::TtlOutOfBounds {
                ttl: 3601,
                min: 1,
                max: 3600
            })
        ));
        // The FlowSpec TTL bounds (max 1800 by default) do not cap a blackhole.
        assert_eq!(settings.timers.max_ttl_seconds, 1800);
    }

    #[tokio::test]
    async fn only_a_bare_host_route_is_accepted() {
        let owned = inventory(&["203.0.113.0/24"]);
        let settings = settings();
        let base = || intent("203.0.113.10/32");
        let mut flowspec = base();
        flowspec.action_type = ActionType::Discard;
        let mut protocol = base();
        protocol.match_criteria.protocol = Some(17);
        let mut ports = base();
        ports.match_criteria.dst_ports = vec![53];
        let mut src_ports = base();
        src_ports.match_criteria.src_ports = vec![123];
        let mut src_prefix = base();
        src_prefix.match_criteria.src_prefix = Some("198.51.100.0/24".into());
        let mut fragment = base();
        fragment.match_criteria.fragment = Some(crate::domain::FragmentMatch::NonFirst);
        let mut packet_length = base();
        packet_length.match_criteria.packet_length =
            Some(crate::domain::PacketLengthRange { min: 1, max: 1500 });
        let mut tcp_flags = base();
        tcp_flags.match_criteria.tcp_flags = Some(crate::domain::TcpFlagsMatch {
            set: [crate::domain::TcpFlag::Syn].into(),
            not_set: Default::default(),
        });
        let mut icmp_type = base();
        icmp_type.match_criteria.icmp_type = Some(8);
        let mut icmp_code = base();
        icmp_code.match_criteria.icmp_code = Some(0);
        let mut rate = base();
        rate.action_params.rate_bps = Some(1_000_000);
        for rejected in [
            flowspec,
            protocol,
            ports,
            src_ports,
            src_prefix,
            fragment,
            packet_length,
            tcp_flags,
            icmp_type,
            icmp_code,
            rate,
            intent("203.0.113.0/24"),
            intent("203.0.113.10/31"),
            intent("not-an-address"),
        ] {
            let error =
                rejected_then_admitted((&settings, &owned, rejected), (&settings, &owned, base()))
                    .await;
            reason(error);
        }
    }

    #[tokio::test]
    async fn victim_must_be_a_usable_host_address() {
        // Inventory owns everything, so only the address check can refuse.
        let everything = inventory(&["0.0.0.0/0", "::/0"]);
        let settings = settings();
        for (victim, refusal) in [
            ("0.0.0.0/32", "usable host address"),
            ("127.0.0.1/32", "usable host address"),
            ("224.0.0.1/32", "usable host address"),
            ("169.254.1.1/32", "usable host address"),
            ("255.255.255.255/32", "usable host address"),
            ("::/128", "usable host address"),
            ("::1/128", "usable host address"),
            ("ff02::1/128", "usable host address"),
            ("fe80::1/128", "usable host address"),
            ("::ffff:203.0.113.10/128", "usable host address"),
            ("192.0.2.66/32", "configured blackhole next hop"),
            ("2001:db8:ffff::66/128", "configured blackhole next hop"),
        ] {
            let error = rejected_then_admitted(
                (&settings, &everything, intent(victim)),
                (&settings, &everything, intent("203.0.113.10/32")),
            )
            .await;
            assert!(reason(error).contains(refusal), "{victim}");
        }
    }

    #[tokio::test]
    async fn victim_family_needs_a_configured_next_hop() {
        let owned = inventory(&["2001:db8::/48"]);
        let mut ipv4_only = settings();
        ipv4_only.blackhole.next_hop_ipv6 = None;
        let error = rejected_then_admitted(
            (&ipv4_only, &owned, intent("2001:db8::10/128")),
            (&settings(), &owned, intent("2001:db8::10/128")),
        )
        .await;
        assert!(reason(error).contains("IPv6"));
    }

    #[tokio::test]
    async fn victim_must_be_owned_even_for_manual_requests() {
        let settings = settings();
        let error = rejected_then_admitted(
            (
                &settings,
                &inventory(&["198.51.100.0/24"]),
                intent("203.0.113.10/32"),
            ),
            (
                &settings,
                &inventory(&["203.0.113.0/24"]),
                intent("203.0.113.10/32"),
            ),
        )
        .await;
        assert!(matches!(
            error,
            PrefixdError::GuardrailViolation(GuardrailError::NotOwned { .. })
        ));
    }

    #[tokio::test]
    async fn safelisted_victim_is_refused() {
        let owned = inventory(&["203.0.113.0/24"]);
        let settings = settings();
        let repo = MockRepository::new();
        repo.insert_safelist("203.0.113.0/28", "test", None)
            .await
            .unwrap();
        let error = admit(&repo, &settings, &owned, intent("203.0.113.10/32"))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            PrefixdError::GuardrailViolation(GuardrailError::Safelisted { .. })
        ));
        assert_eq!(repo.count_active_global().await.unwrap(), 0);
        // Negative control: outside the safelisted range, and after removal.
        admit(&repo, &settings, &owned, intent("203.0.113.20/32"))
            .await
            .unwrap();
        repo.remove_safelist("203.0.113.0/28").await.unwrap();
        admit(&repo, &settings, &owned, intent("203.0.113.10/32"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn blackhole_quotas_are_separate_from_flowspec() {
        let owned = inventory(&["203.0.113.0/24"]);
        for (quota_type, per_pop, global) in [("blackhole_pop", 1, 5), ("blackhole_global", 5, 1)] {
            let mut settings = settings();
            settings.blackhole.max_active_per_pop = per_pop;
            settings.blackhole.max_active_global = global;
            // A full customer, POP and global FlowSpec budget must still allow
            // a blackhole. Before quota separation this fails at customer.
            settings.quotas.max_active_per_customer = 1;
            settings.quotas.max_active_per_pop = 1;
            settings.quotas.max_active_global = 1;
            let repo = MockRepository::new();
            // A FlowSpec row never uses a blackhole slot.
            let mut flowspec = Mitigation::from_intent(
                MitigationIntent {
                    action_type: ActionType::Discard,
                    match_criteria: MatchCriteria {
                        dst_prefix: "203.0.113.9/32".into(),
                        protocol: Some(17),
                        dst_ports: vec![53],
                        ..Default::default()
                    },
                    unban_hold_seconds: 0,
                    ..intent("203.0.113.9/32")
                },
                "203.0.113.9".into(),
                AttackVector::UdpFlood,
            );
            flowspec.customer_id = Some("customer-a".into());
            flowspec.activate();
            repo.admit_mitigation(
                &flowspec,
                &settings.quotas,
                &settings.blackhole,
                &actor(),
                None,
            )
            .await
            .unwrap();
            admit(&repo, &settings, &owned, intent("203.0.113.10/32"))
                .await
                .unwrap();
            // Another POP has its own per-POP slot but shares the global one.
            let mut other_settings = settings.clone();
            other_settings.pop = "pop-b".into();
            let other_pop = MitigationIntent {
                pop: "pop-b".into(),
                unban_hold_seconds: 0,
                ..intent("203.0.113.11/32")
            };
            let result = admit(&repo, &other_settings, &owned, other_pop).await;
            assert_eq!(result.is_ok(), quota_type == "blackhole_pop", "{result:?}");
            let error = admit(&repo, &settings, &owned, intent("203.0.113.12/32"))
                .await
                .unwrap_err();
            match error {
                PrefixdError::GuardrailViolation(GuardrailError::QuotaExceeded {
                    quota_type: observed,
                    current: 1,
                    max: 1,
                }) => assert_eq!(observed, quota_type),
                error => panic!("expected {quota_type}, got {error}"),
            }
            // Negative control: another FlowSpec rule still hits its own full
            // budget, while a released FlowSpec slot ignores the blackholes.
            let mut second = flowspec.clone();
            second.mitigation_id = Uuid::new_v4();
            second.match_criteria.dst_prefix = "203.0.113.8/32".into();
            second.scope_hash = second.match_criteria.compute_scope_hash();
            assert!(matches!(
                repo.admit_mitigation(
                    &second,
                    &settings.quotas,
                    &settings.blackhole,
                    &actor(),
                    None
                )
                .await,
                Err(PrefixdError::GuardrailViolation(
                    GuardrailError::QuotaExceeded { .. }
                ))
            ));
            flowspec.withdraw(Some("release FlowSpec slot".into()));
            repo.update_mitigation(&flowspec).await.unwrap();
            repo.admit_mitigation(
                &second,
                &settings.quotas,
                &settings.blackhole,
                &actor(),
                None,
            )
            .await
            .unwrap();
        }
    }

    #[test]
    fn extension_is_capped_at_now_plus_max_ttl() {
        use jiff::{SignedDuration, Timestamp};
        let config = settings().blackhole;
        let mut mitigation = Mitigation::from_intent(
            intent("203.0.113.10/32"),
            "203.0.113.10".into(),
            AttackVector::Unknown,
        );
        let event = Uuid::new_v4();
        extend_blackhole(
            &config,
            &mut mitigation,
            86_400,
            event,
            jiff::Timestamp::now(),
            0,
        )
        .unwrap();
        let cap = Timestamp::now() + SignedDuration::from_secs(3600);
        assert!(mitigation.expires_at <= cap);
        assert!(mitigation.expires_at > cap - SignedDuration::from_secs(5));
        assert_eq!(mitigation.last_event_id, event);
        // Negative control: a TTL inside the cap is honored as asked.
        let mut short = mitigation.clone();
        short.expires_at = Timestamp::now();
        extend_blackhole(&config, &mut short, 60, event, jiff::Timestamp::now(), 0).unwrap();
        assert!(short.expires_at <= Timestamp::now() + SignedDuration::from_secs(60));
        assert!(short.expires_at > Timestamp::now() + SignedDuration::from_secs(55));
        assert!(matches!(
            extend_blackhole(
                &config,
                &mut mitigation,
                0,
                event,
                jiff::Timestamp::now(),
                0
            ),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::TtlRequired
            ))
        ));
        let mut flowspec = mitigation.clone();
        flowspec.action_type = ActionType::Discard;
        reason(
            extend_blackhole(&config, &mut flowspec, 60, event, jiff::Timestamp::now(), 0)
                .unwrap_err(),
        );
    }

    #[tokio::test]
    async fn startup_refuses_without_capability_or_safelist() {
        let mut config = settings();
        let mock = crate::bgp::MockAnnouncer::new();
        let gobgp = crate::bgp::GoBgpAnnouncer::new("http://127.0.0.1:1".into());
        let empty = MockRepository::new();
        let safelisted = MockRepository::new();
        safelisted
            .insert_safelist("192.0.2.0/24", "config", None)
            .await
            .unwrap();
        check_blackhole_startup(&config, &mock, &safelisted)
            .await
            .unwrap();
        let error = check_blackhole_startup(&config, &gobgp, &safelisted)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("blackhole capability") && error.contains("gobgp"),
            "{error}"
        );
        let error = check_blackhole_startup(&config, &mock, &empty)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("nonempty safelist"), "{error}");
        // Disabled checks nothing, so FlowSpec-only deployments are unaffected.
        config.blackhole.enabled = false;
        check_blackhole_startup(&config, &gobgp, &empty)
            .await
            .unwrap();
        // A speaker with the lease RPCs supports leased blackholes.
        let mut leased = settings();
        leased.blackhole.leased = true;
        check_blackhole_startup(&leased, &mock, &safelisted)
            .await
            .unwrap();
        // Backend support, not a successful listing: a blackhole speaker
        // without the lease RPCs still refuses leased configuration.
        struct NoLease(crate::bgp::MockAnnouncer);
        impl FlowSpecAnnouncer for NoLease {
            fn backend(&self) -> &'static str {
                "mock"
            }
            fn blackhole(&self) -> Option<&dyn BlackholeSpeaker> {
                self.0.blackhole()
            }
        }
        #[async_trait::async_trait]
        impl crate::bgp::FlowSpecWriter for NoLease {
            async fn announce(
                &self,
                _: &crate::domain::FlowSpecRule,
                _: crate::bgp::AddAuth<'_>,
            ) -> Result<()> {
                unreachable!()
            }
            async fn withdraw(
                &self,
                _: &crate::domain::FlowSpecRule,
                _: &crate::fence::Turn,
            ) -> Result<()> {
                unreachable!()
            }
        }
        let no_lease = NoLease(crate::bgp::MockAnnouncer::new());
        assert!(
            !(&no_lease as &dyn FlowSpecAnnouncer)
                .capabilities()
                .blackhole_lease
        );
        let error = check_blackhole_startup(&leased, &no_lease, &safelisted)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("rustbgpd injection lease"), "{error}");
    }

    /// A live blackhole whose route also carries `communities` and whose row
    /// records `providers`.
    fn marked_row(communities: &[[u32; 3]], providers: &[(&str, [u32; 3])]) -> Mitigation {
        let mut intent = intent("203.0.113.10/32");
        let mut rule =
            BlackholeRule::from_config(&settings().blackhole, "203.0.113.10/32".parse().unwrap())
                .unwrap();
        rule.large_communities = communities.to_vec();
        intent.action_params.blackhole = Some(rule);
        let mut row = Mitigation::from_intent(intent, "203.0.113.10".into(), AttackVector::Unknown);
        row.activate();
        row.origin_mode = Some(OperationMode::Enforced);
        row.upstreams = (!providers.is_empty()).then(|| crate::domain::UpstreamIntent {
            providers: providers
                .iter()
                .map(|(name, marker)| crate::domain::UpstreamProvider {
                    name: (*name).into(),
                    marker: crate::domain::LargeCommunity(*marker),
                })
                .collect(),
            earlier_large_communities: vec![],
            withdrawn_not_established: vec![],
        });
        row
    }

    #[tokio::test]
    async fn startup_refuses_a_provider_marker_on_a_row_without_that_provider() {
        const A: [u32; 3] = [64500, 900, 1];
        const B: [u32; 3] = [64500, 900, 2];
        let mut config = settings();
        config.blackhole.leased = true;
        config.blackhole.upstreams = crate::config::parse_yaml(
            "[{name: transit-a, marker: '64500:900:1', prefixes: [203.0.113.0/24], edge_routers: [198.51.100.9]},
              {name: transit-b, marker: '64500:900:2', prefixes: [203.0.113.0/24], edge_routers: [198.51.100.9]}]",
        )
        .unwrap();
        config.blackhole.validate().unwrap();
        let speaker = crate::bgp::MockAnnouncer::new();
        let mut simulated = marked_row(&[A], &[]);
        simulated.origin_mode = Some(OperationMode::DryRun);
        let mut elsewhere = marked_row(&[A], &[]);
        elsewhere.pop = "pop-b".into();
        for (case, row, conflict) in [
            (
                "local without a marker",
                marked_row(&[[64500, 1, 1]], &[]),
                None,
            ),
            (
                "recorded",
                marked_row(&[A, B], &[("transit-a", A), ("transit-b", B)]),
                None,
            ),
            // The provider left the configuration or got another marker.
            (
                "other marker",
                marked_row(&[[64500, 800, 1]], &[("transit-a", [64500, 800, 1])]),
                None,
            ),
            ("simulation", simulated, None),
            ("other POP", elsewhere, None),
            ("local", marked_row(&[A], &[]), Some("transit-a")),
            (
                "other provider",
                marked_row(&[A], &[("transit-c", A)]),
                Some("transit-a"),
            ),
            (
                "one of two",
                marked_row(&[A, B], &[("transit-a", A)]),
                Some("transit-b"),
            ),
            (
                "swapped",
                marked_row(&[A, B], &[("transit-a", B), ("transit-b", A)]),
                Some("transit-a"),
            ),
        ] {
            let repo = MockRepository::new();
            repo.insert_safelist("192.0.2.0/24", "config", None)
                .await
                .unwrap();
            repo.insert_mitigation(&row).await.unwrap();
            let result = check_blackhole_startup(&config, &speaker, &repo).await;
            let Some(provider) = conflict else {
                result.unwrap_or_else(|error| panic!("{case}: {error}"));
                continue;
            };
            let error = result.expect_err(case).to_string();
            assert!(
                error.contains(&format!("{} (provider {provider})", row.mitigation_id)),
                "{case}: {error}"
            );
            assert!(!error.contains("64500"), "{case}: {error}");

            // The pending withdrawal alone is enough: its row is no longer live.
            crate::domain::request_withdrawal(
                &repo,
                &row,
                false,
                "operator",
                "alice",
                "over".into(),
                true,
                None,
            )
            .await
            .unwrap();
            let mut ended = row.clone();
            ended.status = MitigationStatus::Withdrawn;
            repo.update_mitigation(&ended).await.unwrap();
            assert!(
                repo.active_mitigations_for_pop("pop-a")
                    .await
                    .unwrap()
                    .is_empty()
            );
            let error = check_blackhole_startup(&config, &speaker, &repo)
                .await
                .expect_err(case)
                .to_string();
            assert!(
                error.contains(&row.mitigation_id.to_string()),
                "{case}: {error}"
            );

            // Without configured providers nothing is checked.
            let mut without = config.clone();
            without.blackhole.upstreams.clear();
            check_blackhole_startup(&without, &speaker, &repo)
                .await
                .unwrap();
        }
    }

    /// A late add can leave the route with the communities it had before a
    /// change; startup knows it as our own, and nothing that differs elsewhere.
    #[tokio::test]
    async fn a_terminal_leftover_matches_final_and_earlier_large_communities() {
        const FINAL: [[u32; 3]; 2] = [[64500, 1, 1], [64500, 900, 1]];
        let mut row = marked_row(&FINAL, &[("transit-a", FINAL[1])]);
        row.status = MitigationStatus::Withdrawn;
        row.upstreams.as_mut().unwrap().earlier_large_communities =
            vec![vec![crate::domain::LargeCommunity(FINAL[0])], vec![]];
        let repo = MockRepository::new();
        repo.insert_mitigation(&row).await.unwrap();
        let rule = crate::domain::blackhole_rule(&row).unwrap();
        let route = |edit: &dyn Fn(&mut BlackholeRule)| {
            let mut rule = rule.clone();
            edit(&mut rule);
            rule.route().unwrap()
        };
        for (case, route, expected) in [
            ("final", route(&|_| {}), true),
            (
                "earlier",
                route(&|rule| rule.large_communities = vec![FINAL[0]]),
                true,
            ),
            (
                "earliest",
                route(&|rule| rule.large_communities = vec![]),
                true,
            ),
            (
                "never",
                route(&|rule| rule.large_communities = vec![FINAL[1]]),
                false,
            ),
            (
                "next hop",
                route(&|rule| rule.next_hop = "192.0.2.67".parse().unwrap()),
                false,
            ),
            (
                "communities",
                route(&|rule| rule.communities.push(1)),
                false,
            ),
            ("owner", route(&|rule| rule.owner = OWNER.into()), false),
            (
                "earlier with another owner",
                route(&|rule| {
                    rule.large_communities = vec![FINAL[0]];
                    rule.owner = OWNER.into();
                }),
                false,
            ),
        ] {
            assert_eq!(
                is_terminal_leftover(&repo, "pop-a", &route).await.unwrap(),
                expected,
                "{case}"
            );
        }
        // A live row owns its route; it left nothing behind.
        row.status = MitigationStatus::Active;
        repo.update_mitigation(&row).await.unwrap();
        assert!(
            !is_terminal_leftover(&repo, "pop-a", &route(&|_| {}))
                .await
                .unwrap()
        );
    }

    fn blackhole_playbooks(ttl_seconds: u32) -> Playbooks {
        crate::config::parse_yaml(&format!(
            "playbooks:\n  - name: rtbh\n    match: {{vector: udp_flood}}\n    steps:\n      - {{action: blackhole, ttl_seconds: {ttl_seconds}}}\n"
        ))
        .unwrap()
    }

    /// The enforced lease gate (startup, reload and save share this check).
    #[test]
    fn enforced_blackhole_steps_need_the_lease_or_an_unleased_opt_in() {
        let playbooks = blackhole_playbooks(1800);
        let dry_run = settings();
        let mut enforced = enforced();
        // Dry-run is not gated by the lease.
        check_blackhole_playbooks(&dry_run, false, &playbooks).unwrap();
        assert!(!detector_unleased(&dry_run, false));
        // Enforced without the lease and without an opt-in is refused, naming the lease.
        let error = check_blackhole_playbooks(&enforced, false, &playbooks)
            .unwrap_err()
            .to_string();
        assert!(error.contains("rustbgpd injection lease"), "{error}");
        assert!(!detector_unleased(&enforced, false));
        // Backend support alone, such as a leased FlowSpec setup with
        // blackhole.leased off, still leaves blackholes unleased and is refused.
        let error = check_blackhole_playbooks(&enforced, true, &playbooks)
            .unwrap_err()
            .to_string();
        assert!(error.contains("blackhole.leased"), "{error}");
        assert!(!detector_unleased(&enforced, true));
        // blackhole.leased with backend support passes and is not unleased.
        enforced.blackhole.leased = true;
        check_blackhole_playbooks(&enforced, true, &playbooks).unwrap();
        assert!(!detector_unleased(&enforced, true));
        // Without backend support it is unleased and reported, but the opt-in admits it.
        enforced.blackhole.leased = false;
        enforced.blackhole.detector_sources = vec!["fastnetmon".into()];
        check_blackhole_playbooks(&enforced, true, &playbooks).unwrap();
        assert!(detector_unleased(&enforced, true));
        check_blackhole_playbooks(&enforced, false, &playbooks).unwrap();
        assert!(detector_unleased(&enforced, false));
        // With both blackhole.leased and backend support the opt-in is leased.
        enforced.blackhole.leased = true;
        assert!(!detector_unleased(&enforced, true));
        assert!(detector_unleased(&enforced, false));
        // A disabled feature refuses the step in either mode.
        for mut settings in [dry_run, enforced.clone()] {
            settings.blackhole.enabled = false;
            let error = check_blackhole_playbooks(&settings, true, &playbooks)
                .unwrap_err()
                .to_string();
            assert!(error.contains("blackhole.enabled is false"), "{error}");
            assert!(!detector_unleased(&settings, false));
        }
        // The step TTL is bounded by the cap.
        let error = check_blackhole_playbooks(&enforced, true, &blackhole_playbooks(3601))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("exceeds blackhole.max_ttl_seconds 3600"),
            "{error}"
        );
        // FlowSpec-only playbooks are unaffected.
        let flowspec: Playbooks = crate::config::parse_yaml(
            "playbooks:\n  - name: d\n    match: {vector: udp_flood}\n    steps:\n      - {action: discard, ttl_seconds: 60}\n",
        )
        .unwrap();
        let mut bare = enforced;
        bare.blackhole = BlackholeConfig::default();
        check_blackhole_playbooks(&bare, false, &flowspec).unwrap();
    }

    #[test]
    fn blackhole_step_violations_are_all_collected() {
        let mut settings = enforced();
        settings.blackhole.max_ttl_seconds = 300;
        let errors = blackhole_playbook_errors(&settings, false, &blackhole_playbooks(450));
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors.iter().any(
                |error| error.contains("ttl_seconds 450 exceeds blackhole.max_ttl_seconds 300")
            ),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|error| error.contains("injection lease")),
            "{errors:?}"
        );

        // A second blackhole step with a different violation is not hidden.
        settings.blackhole.leased = true;
        let two_steps: Playbooks = crate::config::parse_yaml(
            "playbooks:\n  - name: rtbh\n    match: {vector: udp_flood}\n    steps:\n      - {action: blackhole, ttl_seconds: 450}\n      - {action: blackhole, ttl_seconds: 550}\n",
        )
        .unwrap();
        let errors = blackhole_playbook_errors(&settings, true, &two_steps);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors.iter().any(|error| error.contains("450"))
                && errors.iter().any(|error| error.contains("550")),
            "{errors:?}"
        );
    }

    #[test]
    fn only_allowlisted_detector_sources_reach_a_blackhole() {
        let mut config = settings().blackhole;
        assert!(matches!(
            check_detector_source(&config, "fastnetmon"),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::BlackholeSourceNotAllowed { .. }
            ))
        ));
        config.detector_sources = vec!["fastnetmon".into()];
        check_detector_source(&config, "fastnetmon").unwrap();
        for refused in ["radware", "FastNetMon", "fastnetmon ", ""] {
            assert!(
                check_detector_source(&config, refused).is_err(),
                "{refused}"
            );
        }
    }

    /// The leased seam: a route recorded under an injection owner is never sent
    /// through the unleased add.
    #[tokio::test]
    async fn a_leased_route_never_falls_back_to_an_unleased_add() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let mut mitigation = admit_enforced(&repo, &speaker, intent("203.0.113.10/32"))
            .await
            .unwrap()
            .mitigation;
        assert_eq!(speaker.adds.load(SeqCst), 1);
        mitigation.action_params.blackhole.as_mut().unwrap().owner =
            "prefixd.pop-a.0123456789abcdef".into();
        let error = announce_blackhole(
            &repo,
            &speaker,
            &mitigation,
            None,
            None,
            RetryPolicy::Durable,
            &crate::clock::SystemClock,
            crate::fence::fixture::turn(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("leased"), "{error}");
        assert_eq!(speaker.adds.load(SeqCst), 1);
        assert_eq!(speaker.leased_adds.load(SeqCst), 0);
    }

    const OWNER: &str = "prefixd.pop-a.0123456789abcdef";

    async fn admit_leased(
        repo: &MockRepository,
        speaker: &FaultyBlackholes,
        lease: Option<&LeaseKeeper>,
        prefix: &str,
    ) -> Result<BlackholeAdmission> {
        let mut settings = enforced();
        settings.blackhole.leased = true;
        admit_blackhole(
            repo,
            &settings,
            &inventory(&["203.0.113.0/24", "2001:db8::/48"]),
            intent(prefix),
            AttackVector::Unknown,
            None,
            &actor(),
            speaker,
            None,
            lease,
            &crate::clock::SystemClock,
            crate::fence::fixture::turn(),
        )
        .await
    }

    /// Leased admission snapshots the owner, adds only through `AddLeasedPath`
    /// and adopts the returned generation; a failed leased add stays
    /// unconfirmed and is never retried through `AddPath`.
    #[tokio::test]
    async fn leased_admission_records_the_owner_and_never_falls_back() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let lease = LeaseKeeper::new(OWNER.into(), 60);
        let admission = admit_leased(&repo, &speaker, Some(&lease), "203.0.113.10/32")
            .await
            .unwrap();
        assert!(!admission.unconfirmed);
        let rule = crate::domain::blackhole_rule(&admission.mitigation).unwrap();
        assert_eq!(rule.owner, OWNER);
        assert!(speaker.routes().await.contains(&rule.route().unwrap()));
        assert_eq!(speaker.routes().await[0].owner(), OWNER);
        assert_eq!(
            (speaker.adds.load(SeqCst), speaker.leased_adds.load(SeqCst)),
            (0, 1)
        );
        assert!(lease.generation().is_some());
        // The committed row bounds renewal at once, before any reconcile read.
        assert_eq!(
            lease.health().renew_until,
            Some(admission.mitigation.expires_at)
        );
        assert_eq!(*speaker.lease_seconds.lock().unwrap(), [60]);

        // An older daemon answers UNIMPLEMENTED: nothing is installed, the row
        // stays unconfirmed, and no plain AddPath is sent.
        speaker.fail_adds.store(true, SeqCst);
        let admission = admit_leased(&repo, &speaker, Some(&lease), "203.0.113.11/32")
            .await
            .unwrap();
        assert!(admission.unconfirmed);
        assert!(
            repo.get_mitigation(admission.mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
        assert_eq!(
            (speaker.adds.load(SeqCst), speaker.leased_adds.load(SeqCst)),
            (0, 2)
        );
        assert_eq!(speaker.routes().await.len(), 1);
        speaker.fail_adds.store(false, SeqCst);

        // The lease is configured but this controller has none: refuse, send nothing.
        let error = admit_leased(&repo, &speaker, None, "203.0.113.12/32")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("lease"), "{error}");
        assert_eq!(speaker.leased_adds.load(SeqCst), 2);

        // Every delete passes the owner recorded in rule_json, never the configuration.
        let request = crate::domain::request_withdrawal(
            &repo,
            &repo
                .get_mitigation(admission.mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap(),
            false,
            "operator",
            "alice",
            "attack over".into(),
            true,
            None,
        )
        .await
        .unwrap();
        assert_eq!(request.blackhole_rule().unwrap().owner, OWNER);
        crate::domain::execute_withdrawal(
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
        assert_eq!(*speaker.delete_owners.lock().unwrap(), [OWNER]);
    }

    /// Outcomes of `announce` audit entries for one mitigation, oldest first.
    async fn announce_outcomes(repo: &MockRepository, mitigation: &Mitigation) -> Vec<String> {
        let mut entries: Vec<_> = repo
            .list_audit(&crate::db::ListParams {
                limit: 1000,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_iter()
            .filter(|e| {
                e.action == "announce" && e.target_id == Some(mitigation.mitigation_id.to_string())
            })
            .collect();
        entries.sort_by_key(|e| e.timestamp);
        entries
            .iter()
            .map(|e| e.details["outcome"].as_str().unwrap().to_string())
            .collect()
    }

    /// Each accepted add that changed the speaker's route audits its outcome. A
    /// re-add of a route it still holds, as on every pass of a retried leased
    /// re-add, is `unchanged` and writes no entry, so retries cannot flood the log.
    #[tokio::test]
    async fn every_accepted_add_audits_the_speaker_outcome() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let unleased = admit_enforced(&repo, &speaker, intent("203.0.113.10/32"))
            .await
            .unwrap()
            .mitigation;
        for _ in 0..3 {
            let readd = announce_blackhole(
                &repo,
                &speaker,
                &unleased,
                None,
                None,
                RetryPolicy::Durable,
                &crate::clock::SystemClock,
                crate::fence::fixture::turn(),
            )
            .await;
            assert!(matches!(
                readd,
                Ok(BlackholeAnnouncement::Announced(AddOutcome::Unchanged))
            ));
        }
        assert_eq!(announce_outcomes(&repo, &unleased).await, ["created"]);
        let lease = LeaseKeeper::new(OWNER.into(), 60);
        let leased = admit_leased(&repo, &speaker, Some(&lease), "203.0.113.11/32")
            .await
            .unwrap()
            .mitigation;
        for _ in 0..3 {
            let readd = announce_blackhole(
                &repo,
                &speaker,
                &leased,
                None,
                Some(&lease),
                RetryPolicy::Durable,
                &crate::clock::SystemClock,
                crate::fence::fixture::turn(),
            )
            .await;
            assert!(matches!(
                readd,
                Ok(BlackholeAnnouncement::Announced(AddOutcome::Unchanged))
            ));
        }
        assert_eq!(announce_outcomes(&repo, &leased).await, ["created"]);
        let entry = repo
            .list_audit(&crate::db::ListParams {
                limit: 1000,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_iter()
            .find(|e| {
                e.action == "announce" && e.target_id == Some(leased.mitigation_id.to_string())
            })
            .unwrap();
        assert_eq!(entry.actor_id.as_deref(), Some("speaker"));
        assert_eq!(entry.details["prefix"], "203.0.113.11/32");
        assert_eq!(entry.details["owner"], OWNER);
        // A failed add audits nothing.
        speaker.fail_adds.store(true, SeqCst);
        assert!(
            announce_blackhole(
                &repo,
                &speaker,
                &unleased,
                None,
                None,
                RetryPolicy::Durable,
                &crate::clock::SystemClock,
                crate::fence::fixture::turn()
            )
            .await
            .is_err()
        );
        assert_eq!(announce_outcomes(&repo, &unleased).await.len(), 1);
    }

    /// A key another owner, or no owner, holds refuses the leased add. The new
    /// row is retired locally with an audit entry and no delete, and the
    /// request gets the untracked-route 409.
    #[tokio::test]
    async fn leased_add_on_an_untracked_key_retires_the_row_without_a_delete() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let replacements =
            crate::observability::metrics::BLACKHOLE_REPLACED.with_label_values(&["pop-a"]);
        let before = replacements.get();
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let lease = LeaseKeeper::new(OWNER.into(), 60);
        let untracked = crate::bgp::BlackholeRoute::new(
            "203.0.113.20/32".parse().unwrap(),
            "192.0.2.99".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap();
        speaker
            .inner
            .announce_blackhole(&untracked, crate::fence::fixture::auth())
            .await
            .unwrap();
        let error = admit_leased(&repo, &speaker, Some(&lease), "203.0.113.20/32")
            .await
            .unwrap_err();
        assert!(
            matches!(error, PrefixdError::RetiredAtAdmission(_)),
            "{error}"
        );
        assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
        assert!(error.to_string().contains("key_unowned"), "{error}");
        assert_eq!(repo.count_active_global().await.unwrap(), 0);
        let retired = repo
            .list_mitigations_by_ip("203.0.113.20", 10)
            .await
            .unwrap();
        assert_eq!(retired.len(), 1);
        assert_eq!(
            retired[0].status,
            crate::domain::MitigationStatus::Withdrawn
        );
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        let audit = repo
            .list_audit(&crate::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(audit.iter().any(|entry| entry.action == "withdraw"
            && entry.details["reason"] == format!("{UNTRACKED_AT_ADMISSION} (key_unowned)")));
        // The untracked route is untouched, and nothing was retried unleased.
        assert_eq!(speaker.routes().await, [untracked]);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert_eq!(speaker.adds.load(SeqCst), 0);
        assert_eq!(replacements.get(), before);
    }

    fn lease_settings(config: &BlackholeConfig) -> Settings {
        let mut settings = enforced();
        settings.blackhole = config.clone();
        settings
    }

    fn leased_flowspec_settings() -> Settings {
        let mut settings = enforced();
        settings.blackhole.leased = false;
        settings.bgp.rustbgpd = Some(crate::config::RustBgpdConfig {
            leased_flowspec: true,
            ..Default::default()
        });
        settings
    }

    fn leased_blackhole_settings() -> Settings {
        let mut config = enforced().blackhole;
        config.leased = true;
        lease_settings(&config)
    }

    fn leased_flowspec_row(prefix: &str) -> Mitigation {
        let mut row = Mitigation::from_intent(
            MitigationIntent {
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.into(),
                    protocol: Some(17),
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                unban_hold_seconds: 0,
                ..intent(prefix)
            },
            prefix.split('/').next().unwrap().into(),
            AttackVector::UdpFlood,
        );
        row.action_params.injection_owner = OWNER.into();
        row.activate();
        row
    }

    fn owned_blackhole_route(prefix: &str) -> crate::bgp::BlackholeRoute {
        crate::bgp::BlackholeRoute::new(
            prefix.parse().unwrap(),
            "192.0.2.99".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap()
        .with_owner(OWNER)
    }

    #[derive(Clone, Copy, Debug)]
    enum StartupRuleKind {
        Flowspec,
        Blackhole,
    }

    fn startup_settings(kind: StartupRuleKind) -> Settings {
        match kind {
            StartupRuleKind::Flowspec => leased_flowspec_settings(),
            StartupRuleKind::Blackhole => leased_blackhole_settings(),
        }
    }

    async fn announce_unexplained(kind: StartupRuleKind, speaker: &FaultyBlackholes, prefix: &str) {
        match kind {
            StartupRuleKind::Flowspec => {
                let rule = crate::domain::mitigation_rule(&leased_flowspec_row(prefix)).unwrap();
                speaker
                    .announce_leased(&rule, 60, crate::fence::fixture::auth())
                    .await
                    .unwrap();
            }
            StartupRuleKind::Blackhole => {
                speaker
                    .inner
                    .announce_leased_blackhole(
                        &owned_blackhole_route(prefix),
                        60,
                        crate::fence::fixture::auth(),
                    )
                    .await
                    .unwrap();
            }
        }
    }

    /// Runs `then` after the next `skip` POP active-mitigation reads.
    fn after_owner_read(repo: &Arc<MockRepository>, skip: usize, then: Box<dyn FnOnce() + Send>) {
        let hook: Box<dyn FnOnce() + Send> = if skip == 0 {
            then
        } else {
            let next = repo.clone();
            Box::new(move || after_owner_read(&next, skip - 1, then))
        };
        *repo.on_owner_read.lock().unwrap() = Some(hook);
    }

    /// Startup refuses to drop the lease under outstanding leased intent, and
    /// refuses routes under this owner that the ledger cannot explain.
    #[tokio::test]
    async fn lease_startup_refuses_disabling_and_unexplained_owner_routes() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let mut config = enforced().blackhole;
        config.leased = true;
        check_lease_startup(&lease_settings(&config), &speaker, &repo, OWNER)
            .await
            .unwrap();
        let lease = LeaseKeeper::new(OWNER.into(), 60);
        let admission = admit_leased(&repo, &speaker, Some(&lease), "203.0.113.10/32")
            .await
            .unwrap();
        // Desired intent explains the route; another owner's and unowned rows are not ours.
        let route = |prefix: &str| {
            crate::bgp::BlackholeRoute::new(
                prefix.parse().unwrap(),
                "192.0.2.99".parse().unwrap(),
                vec![],
                vec![],
            )
            .unwrap()
        };
        speaker
            .inner
            .announce_leased_blackhole(
                &route("203.0.113.30/32").with_owner("other.owner"),
                60,
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        speaker
            .inner
            .announce_blackhole(&route("203.0.113.31/32"), crate::fence::fixture::auth())
            .await
            .unwrap();
        check_lease_startup(&lease_settings(&config), &speaker, &repo, OWNER)
            .await
            .unwrap();
        for disabled in [
            BlackholeConfig {
                leased: false,
                ..config.clone()
            },
            BlackholeConfig {
                enabled: false,
                ..config.clone()
            },
        ] {
            let error = check_lease_startup(&lease_settings(&disabled), &speaker, &repo, OWNER)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("blackhole.leased"), "{error}");
        }
        // Still refused while the withdrawal is pending.
        let request = crate::domain::request_withdrawal(
            &repo,
            &admission.mitigation,
            false,
            "operator",
            "alice",
            "attack over".into(),
            true,
            None,
        )
        .await
        .unwrap();
        let disabled = BlackholeConfig {
            leased: false,
            ..config.clone()
        };
        assert!(
            check_lease_startup(&lease_settings(&disabled), &speaker, &repo, OWNER)
                .await
                .is_err()
        );
        crate::domain::execute_withdrawal(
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
        check_lease_startup(&lease_settings(&disabled), &speaker, &repo, OWNER)
            .await
            .unwrap();
        // Our own leftover of a terminal row is an orphan for reconciliation,
        // not a collision: a withdrawal completed locally left the route.
        let leftover = admit_leased(&repo, &speaker, Some(&lease), "203.0.113.41/32")
            .await
            .unwrap()
            .mitigation;
        let request = crate::domain::request_withdrawal(
            &repo,
            &leftover,
            false,
            "system",
            "test",
            "local only".into(),
            false,
            None,
        )
        .await
        .unwrap();
        crate::domain::complete_local_withdrawal(&repo, &request, None, None)
            .await
            .unwrap();
        assert!(
            speaker
                .routes()
                .await
                .iter()
                .any(|route| route.prefix().to_string() == "203.0.113.41/32")
        );
        check_lease_startup(&lease_settings(&config), &speaker, &repo, OWNER)
            .await
            .unwrap();
        // A route under this owner that no row desires or withdraws: a collision.
        speaker
            .inner
            .announce_leased_blackhole(
                &route("203.0.113.40/32").with_owner(OWNER),
                60,
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        let error = check_lease_startup(&lease_settings(&config), &speaker, &repo, OWNER)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("203.0.113.40/32"), "{error}");
        // A failed read refuses rather than looking empty.
        speaker.inner.expire_lease(OWNER).await;
        speaker.fail_reads.store(true, SeqCst);
        assert!(
            check_lease_startup(&lease_settings(&config), &speaker, &repo, OWNER)
                .await
                .is_err()
        );
    }

    /// Startup pauses after the first active ledger read; a concurrent writer
    /// commits and announces an owned leased FlowSpec rule before the speaker
    /// list. The fresh ledger explains it and startup succeeds.
    #[tokio::test]
    async fn startup_recheck_accepts_leased_flowspec_committed_after_the_first_active_read() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let settings = leased_flowspec_settings();
        let pause = Arc::new(crate::db::MockPause::default());
        *repo.after_active_read.lock().unwrap() = Some(pause.clone());
        let task = {
            let repo = repo.clone();
            let speaker = speaker.clone();
            let settings = settings.clone();
            tokio::spawn(async move {
                check_lease_startup_snapshot(&settings, speaker.as_ref(), repo.as_ref(), OWNER)
                    .await
            })
        };
        pause.entered.notified().await;
        let committed = leased_flowspec_row("203.0.113.10/32");
        repo.insert_mitigation(&committed).await.unwrap();
        let rule = crate::domain::mitigation_rule(&committed).unwrap();
        speaker
            .announce_leased(&rule, 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        pause.release.notify_one();
        let active = task.await.unwrap().unwrap();
        assert_eq!(repo.active_pop_reads.load(SeqCst), 2);
        assert!(
            active
                .iter()
                .any(|row| row.mitigation_id == committed.mitigation_id)
        );
    }

    /// Same interleaving for a leased blackhole: the row commits and the route
    /// is announced after the first active read, before the speaker list.
    #[tokio::test]
    async fn startup_recheck_accepts_leased_blackhole_committed_after_the_first_active_read() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let settings = leased_blackhole_settings();
        let pause = Arc::new(crate::db::MockPause::default());
        *repo.after_active_read.lock().unwrap() = Some(pause.clone());
        let task = {
            let repo = repo.clone();
            let speaker = speaker.clone();
            let settings = settings.clone();
            tokio::spawn(async move {
                check_lease_startup_snapshot(&settings, speaker.as_ref(), repo.as_ref(), OWNER)
                    .await
            })
        };
        pause.entered.notified().await;
        let lease = LeaseKeeper::new(OWNER.into(), 60);
        let admission = admit_leased(
            repo.as_ref(),
            speaker.as_ref(),
            Some(&lease),
            "203.0.113.10/32",
        )
        .await
        .unwrap();
        let reads_before_recheck = repo.active_pop_reads.load(SeqCst);
        pause.release.notify_one();
        let active = task.await.unwrap().unwrap();
        assert_eq!(repo.active_pop_reads.load(SeqCst), reads_before_recheck + 1);
        assert!(
            active
                .iter()
                .any(|row| row.mitigation_id == admission.mitigation.mitigation_id)
        );
        assert!(
            speaker
                .routes()
                .await
                .iter()
                .any(|route| route.prefix().to_string() == "203.0.113.10/32")
        );
    }

    /// A rule or route the fresh ledger still cannot explain is refused after
    /// exactly one recheck.
    #[tokio::test]
    async fn startup_recheck_refuses_rules_and_routes_still_unexplained() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for (kind, prefix) in [
            (StartupRuleKind::Flowspec, "203.0.113.20/32"),
            (StartupRuleKind::Blackhole, "203.0.113.40/32"),
        ] {
            let repo = MockRepository::new();
            let speaker = FaultyBlackholes::default();
            let settings = startup_settings(kind);
            announce_unexplained(kind, &speaker, prefix).await;
            let error = check_lease_startup(&settings, &speaker, &repo, OWNER)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(prefix), "{kind:?}: {error}");
            assert_eq!(repo.active_pop_reads.load(SeqCst), 2, "{kind:?}");
        }
    }

    /// A failed active or pending ledger re-read refuses startup; it never
    /// counts as explaining the rule.
    #[tokio::test]
    async fn failed_startup_reread_refuses_instead_of_explaining_owned_rules() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for (kind, prefix) in [
            (StartupRuleKind::Flowspec, "203.0.113.20/32"),
            (StartupRuleKind::Blackhole, "203.0.113.40/32"),
        ] {
            for failure in ["active", "pending"] {
                let repo = Arc::new(MockRepository::new());
                let speaker = FaultyBlackholes::default();
                let settings = startup_settings(kind);
                announce_unexplained(kind, &speaker, prefix).await;
                let hooks = repo.clone();
                after_owner_read(
                    &repo,
                    usize::from(failure == "pending"),
                    Box::new(move || match failure {
                        "active" => hooks.fail_active_reads.store(true, SeqCst),
                        "pending" => hooks.fail_pending_reads.store(true, SeqCst),
                        _ => unreachable!(),
                    }),
                );
                let error = check_lease_startup(&settings, &speaker, repo.as_ref(), OWNER)
                    .await
                    .unwrap_err()
                    .to_string();
                let expected = if failure == "active" {
                    "mitigation inventory unavailable"
                } else {
                    "withdrawal ledger unavailable"
                };
                assert!(error.contains(expected), "{kind:?} {failure}: {error}");
                assert_eq!(repo.active_pop_reads.load(SeqCst), 2, "{kind:?} {failure}");
            }
        }
    }

    /// The recheck holds the fresh ledger to the lease settings. Startup pauses
    /// after the first active read; the triggering rule commits and is
    /// announced, and leased intent of the other kind that this configuration
    /// rejects commits too. The fresh ledger explains the trigger, but the
    /// newly visible leased intent refuses startup.
    #[tokio::test]
    async fn startup_recheck_refuses_newly_visible_leased_intent_the_settings_reject() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut blackholes_disabled = leased_flowspec_settings();
        blackholes_disabled.blackhole.enabled = false;
        blackholes_disabled.blackhole.leased = true;
        let mut refusals = Vec::new();
        for (case, kind, settings, expected) in [
            (
                "blackhole.leased off",
                StartupRuleKind::Flowspec,
                leased_flowspec_settings(),
                "leased blackhole(s)",
            ),
            (
                "blackhole.enabled off",
                StartupRuleKind::Flowspec,
                blackholes_disabled,
                "leased blackhole(s)",
            ),
            (
                "leased_flowspec off",
                StartupRuleKind::Blackhole,
                leased_blackhole_settings(),
                "leased FlowSpec rule(s)",
            ),
        ] {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let pause = Arc::new(crate::db::MockPause::default());
            *repo.after_active_read.lock().unwrap() = Some(pause.clone());
            let task = {
                let repo = repo.clone();
                let speaker = speaker.clone();
                tokio::spawn(async move {
                    check_lease_startup(&settings, speaker.as_ref(), repo.as_ref(), OWNER).await
                })
            };
            pause.entered.notified().await;
            let lease = LeaseKeeper::new(OWNER.into(), 60);
            let flowspec = leased_flowspec_row(match kind {
                StartupRuleKind::Flowspec => "203.0.113.10/32",
                StartupRuleKind::Blackhole => "203.0.113.30/32",
            });
            repo.insert_mitigation(&flowspec).await.unwrap();
            let blackhole = match kind {
                StartupRuleKind::Flowspec => "203.0.113.30/32",
                StartupRuleKind::Blackhole => "203.0.113.10/32",
            };
            admit_leased(repo.as_ref(), speaker.as_ref(), Some(&lease), blackhole)
                .await
                .unwrap();
            if let StartupRuleKind::Flowspec = kind {
                let rule = crate::domain::mitigation_rule(&flowspec).unwrap();
                speaker
                    .announce_leased(&rule, 60, crate::fence::fixture::auth())
                    .await
                    .unwrap();
            }
            // Admission reads the POP's active rows too.
            let reads_before_recheck = repo.active_pop_reads.load(SeqCst);
            pause.release.notify_one();
            let outcome = task.await.unwrap().map_err(|error| error.to_string());
            let rechecks = repo.active_pop_reads.load(SeqCst) - reads_before_recheck;
            refusals.push((
                case,
                outcome.is_err_and(|error| error.contains(expected)),
                rechecks,
            ));
        }
        // Every case is reported before any assertion fails.
        assert!(
            refusals
                .iter()
                .all(|&(_, refused, rechecks)| refused && rechecks == 1),
            "{refusals:?}"
        );
    }

    /// A route that is unexplained on the first pass, then left behind by a
    /// local withdrawal before the recheck, is a terminal leftover for
    /// reconciliation in the recheck too, not a collision.
    #[tokio::test]
    async fn startup_recheck_accepts_a_terminal_leftover_completed_before_the_reread() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let settings = leased_blackhole_settings();
        let first = Arc::new(crate::db::MockPause::default());
        *repo.after_active_read.lock().unwrap() = Some(first.clone());
        let task = {
            let repo = repo.clone();
            let speaker = speaker.clone();
            tokio::spawn(async move {
                check_lease_startup_snapshot(&settings, speaker.as_ref(), repo.as_ref(), OWNER)
                    .await
            })
        };
        first.entered.notified().await;
        let lease = LeaseKeeper::new(OWNER.into(), 60);
        let admitted = admit_leased(
            repo.as_ref(),
            speaker.as_ref(),
            Some(&lease),
            "203.0.113.10/32",
        )
        .await
        .unwrap()
        .mitigation;
        let reread = Arc::new(crate::db::MockPause::default());
        *repo.before_active_read.lock().unwrap() = Some(reread.clone());
        first.release.notify_one();
        // The first pass listed the route while its row was still active.
        reread.entered.notified().await;
        let request = crate::domain::request_withdrawal(
            repo.as_ref(),
            &admitted,
            false,
            "system",
            "test",
            "local only".into(),
            false,
            None,
        )
        .await
        .unwrap();
        crate::domain::complete_local_withdrawal(repo.as_ref(), &request, None, None)
            .await
            .unwrap();
        let reads_before_recheck = repo.active_pop_reads.load(SeqCst);
        reread.release.notify_one();
        let active = task.await.unwrap().unwrap();
        assert_eq!(repo.active_pop_reads.load(SeqCst), reads_before_recheck + 1);
        assert!(active.is_empty());
        assert!(
            speaker
                .routes()
                .await
                .iter()
                .any(|route| route.prefix().to_string() == "203.0.113.10/32")
        );
    }

    /// The recheck reads active rows before pending withdrawals. Startup pauses
    /// between the two re-reads; a row that commits and enters withdrawal
    /// there is missing from the active snapshot but explained by the pending
    /// re-read that follows.
    #[tokio::test]
    async fn startup_recheck_reads_active_rows_before_pending_withdrawals() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let settings = leased_flowspec_settings();
        announce_unexplained(StartupRuleKind::Flowspec, &speaker, "203.0.113.20/32").await;
        let between = Arc::new(crate::db::MockPause::default());
        {
            let next = repo.clone();
            let between = between.clone();
            after_owner_read(
                &repo,
                0,
                Box::new(move || *next.after_active_read.lock().unwrap() = Some(between)),
            );
        }
        let task = {
            let repo = repo.clone();
            let speaker = speaker.clone();
            tokio::spawn(async move {
                check_lease_startup(&settings, speaker.as_ref(), repo.as_ref(), OWNER).await
            })
        };
        between.entered.notified().await;
        assert_eq!(repo.active_pop_reads.load(SeqCst), 2);
        assert_eq!(repo.lifecycle_read_counts().1, 1, "pending not yet re-read");
        let row = leased_flowspec_row("203.0.113.20/32");
        repo.insert_mitigation(&row).await.unwrap();
        crate::domain::request_withdrawal(
            repo.as_ref(),
            &row,
            false,
            "operator",
            "alice",
            "attack over".into(),
            true,
            None,
        )
        .await
        .unwrap();
        between.release.notify_one();
        task.await.unwrap().unwrap();
        assert_eq!(repo.lifecycle_read_counts().1, 2);
    }

    /// An unreadable pending withdrawal first seen in the re-read refuses
    /// startup. The row and its withdrawal commit after the first pass read
    /// the pending withdrawals and before the re-read, so only the re-read's
    /// readability check can see it.
    #[tokio::test]
    async fn startup_recheck_refuses_an_unreadable_withdrawal_first_seen_in_the_reread() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let settings = leased_flowspec_settings();
        announce_unexplained(StartupRuleKind::Flowspec, &speaker, "203.0.113.20/32").await;
        let reread = Arc::new(crate::db::MockPause::default());
        {
            let next = repo.clone();
            let reread = reread.clone();
            after_owner_read(
                &repo,
                0,
                Box::new(move || *next.before_active_read.lock().unwrap() = Some(reread)),
            );
        }
        let task = {
            let repo = repo.clone();
            let speaker = speaker.clone();
            tokio::spawn(async move {
                check_lease_startup(&settings, speaker.as_ref(), repo.as_ref(), OWNER).await
            })
        };
        reread.entered.notified().await;
        assert_eq!(repo.lifecycle_read_counts().1, 1, "first pass read pending");
        let row = leased_flowspec_row("203.0.113.20/32");
        repo.insert_mitigation(&row).await.unwrap();
        let mut request = crate::domain::WithdrawalRequest::new(
            &row,
            false,
            "operator",
            "alice",
            "attack over".into(),
            true,
        )
        .unwrap();
        request.rule_json = "{not json".into();
        repo.begin_withdrawal(&request, None).await.unwrap();
        reread.release.notify_one();
        let error = task.await.unwrap().unwrap_err().to_string();
        assert!(error.contains("unreadable"), "{error}");
        assert_eq!(repo.lifecycle_read_counts().1, 2);
    }

    /// main.rs order: the guardrail snapshot, then renewal seeded from it.
    async fn start_like_main(
        settings: &Settings,
        speaker: &std::sync::Arc<FaultyBlackholes>,
        repo: &MockRepository,
        keeper: &std::sync::Arc<LeaseKeeper>,
    ) -> Result<()> {
        let rows = check_lease_startup_snapshot(settings, speaker.as_ref(), repo, OWNER).await?;
        crate::domain::start_lease_renewals_from_rows(keeper.clone(), speaker.clone(), &rows);
        Ok(())
    }

    /// Yield until the spawned renewal task has run its first tick.
    async fn settle() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    /// A recovered live lease whose stored leased row is in the startup
    /// snapshot renews at once; a snapshot with no active leased rows, here
    /// only a terminal row's leftover route, sends no renewal.
    #[tokio::test(start_paused = true)]
    async fn startup_snapshot_seeds_renewal() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut config = enforced().blackhole;
        config.leased = true;
        let settings = lease_settings(&config);
        for matching in [true, false] {
            let repo = MockRepository::new();
            let speaker = std::sync::Arc::new(FaultyBlackholes::default());
            let previous = LeaseKeeper::new(OWNER.into(), 60);
            let admitted = admit_leased(&repo, &speaker, Some(&previous), "203.0.113.10/32")
                .await
                .unwrap()
                .mitigation;
            if !matching {
                let request = crate::domain::request_withdrawal(
                    &repo,
                    &admitted,
                    false,
                    "system",
                    "test",
                    "local only".into(),
                    false,
                    None,
                )
                .await
                .unwrap();
                crate::domain::complete_local_withdrawal(&repo, &request, None, None)
                    .await
                    .unwrap();
            }
            let keeper = std::sync::Arc::new(LeaseKeeper::new(OWNER.into(), 60));
            keeper.recover(speaker.as_ref()).await.unwrap();
            assert!(keeper.generation().is_some(), "matching={matching}");
            let before = speaker.renewals.load(SeqCst);
            let started = tokio::time::Instant::now();
            start_like_main(&settings, &speaker, &repo, &keeper)
                .await
                .unwrap();
            settle().await;
            assert_eq!(started.elapsed(), std::time::Duration::ZERO);
            if matching {
                assert_eq!(speaker.renewals.load(SeqCst), before + 1, "renews at once");
                assert_eq!(keeper.health().renew_until, Some(admitted.expires_at));
                assert_eq!(keeper.health().renewal_stopped, None);
            } else {
                assert_eq!(speaker.renewals.load(SeqCst), before, "nothing to renew");
                assert_eq!(keeper.health().has_leased_intent, Some(false));
                assert_eq!(keeper.health().renewal_stopped, Some("ttl_bound"));
                tokio::time::advance(std::time::Duration::from_secs(60)).await;
                settle().await;
                assert_eq!(speaker.renewals.load(SeqCst), before);
            }
        }
    }

    /// A failed startup snapshot read fails startup with the storage error,
    /// like the other startup checks, before anything is seeded or spawned.
    #[tokio::test(start_paused = true)]
    async fn failed_startup_snapshot_seeds_and_spawns_nothing() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut config = enforced().blackhole;
        config.leased = true;
        let repo = MockRepository::new();
        let speaker = std::sync::Arc::new(FaultyBlackholes::default());
        let previous = LeaseKeeper::new(OWNER.into(), 60);
        admit_leased(&repo, &speaker, Some(&previous), "203.0.113.10/32")
            .await
            .unwrap();
        let keeper = std::sync::Arc::new(LeaseKeeper::new(OWNER.into(), 60));
        keeper.recover(speaker.as_ref()).await.unwrap();
        assert!(keeper.generation().is_some());
        repo.fail_active_reads.store(true, SeqCst);
        let before = speaker.renewals.load(SeqCst);
        let error = start_like_main(&lease_settings(&config), &speaker, &repo, &keeper)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("mitigation inventory unavailable"),
            "{error}"
        );
        assert_eq!(keeper.health().renew_until, None, "nothing seeded");
        settle().await;
        tokio::time::advance(std::time::Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(speaker.renewals.load(SeqCst), before, "nothing spawned");
    }

    /// Leased FlowSpec: refused without the speaker's lease, refused when
    /// disabled under outstanding leased rules, and refused for an owned rule
    /// the ledger cannot explain.
    #[tokio::test]
    async fn leased_flowspec_startup_refusals() {
        use crate::bgp::{FlowSpecReader, FlowSpecWriter};
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let mut settings = enforced();
        settings.bgp.rustbgpd = Some(crate::config::RustBgpdConfig {
            leased_flowspec: true,
            ..Default::default()
        });
        // A speaker without the lease RPCs: leased startup is refused.
        let gobgp = crate::bgp::GoBgpAnnouncer::new("http://127.0.0.1:1".into());
        let error = check_lease_startup(&settings, &gobgp, &repo, OWNER)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("0.88.0"), "{error}");
        check_lease_startup(&settings, &speaker, &repo, OWNER)
            .await
            .unwrap();
        let mut row = Mitigation::from_intent(
            MitigationIntent {
                match_criteria: MatchCriteria {
                    dst_prefix: "203.0.113.10/32".into(),
                    protocol: Some(17),
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                unban_hold_seconds: 0,
                ..intent("203.0.113.10/32")
            },
            "203.0.113.10".into(),
            AttackVector::UdpFlood,
        );
        row.action_params.injection_owner = OWNER.into();
        row.activate();
        repo.insert_mitigation(&row).await.unwrap();
        let rule = crate::domain::mitigation_rule(&row).unwrap();
        speaker
            .announce_leased(&rule, 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        check_lease_startup(&settings, &speaker, &repo, OWNER)
            .await
            .unwrap();
        let mut disabled = settings.clone();
        disabled.bgp.rustbgpd = Some(Default::default());
        let error = check_lease_startup(&disabled, &speaker, &repo, OWNER)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("leased_flowspec back to true"), "{error}");
        assert!(error.contains("withdraws them within one lease"), "{error}");
        // An owned rule no row desires or withdraws: a second controller.
        let mut stray = rule.clone();
        stray.nlri.dst_prefix = "203.0.113.20/32".into();
        speaker
            .announce_leased(&stray, 60, crate::fence::fixture::auth())
            .await
            .unwrap();
        assert_eq!(speaker.list_active().await.unwrap().len(), 2);
        let error = check_lease_startup(&settings, &speaker, &repo, OWNER)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("203.0.113.20/32"), "{error}");
    }

    /// Leasing refuses quotas that could exceed rustbgpd's per-owner key cap.
    #[tokio::test]
    async fn lease_startup_refuses_quotas_above_the_owner_key_cap() {
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let mut settings = enforced();
        settings.blackhole.leased = true;
        settings.bgp.rustbgpd = Some(crate::config::RustBgpdConfig {
            leased_flowspec: true,
            ..Default::default()
        });
        settings.quotas.max_active_per_pop =
            MAX_KEYS_PER_OWNER - settings.blackhole.max_active_per_pop;
        check_lease_startup(&settings, &speaker, &repo, OWNER)
            .await
            .unwrap();
        settings.quotas.max_active_per_pop += 1;
        let error = check_lease_startup(&settings, &speaker, &repo, OWNER)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("16384"), "{error}");
        // Only the leased kinds count.
        settings.bgp.rustbgpd = Some(Default::default());
        check_lease_startup(&settings, &speaker, &repo, OWNER)
            .await
            .unwrap();
    }

    /// An unreadable pending withdrawal might hold leased intent, so lease
    /// startup refuses with or without the setting instead of failing open.
    #[tokio::test]
    async fn an_unreadable_pending_withdrawal_refuses_lease_startup() {
        let repo = MockRepository::new();
        let speaker = FaultyBlackholes::default();
        let mut row = Mitigation::from_intent(
            MitigationIntent {
                match_criteria: MatchCriteria {
                    dst_prefix: "203.0.113.10/32".into(),
                    protocol: Some(17),
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                unban_hold_seconds: 0,
                ..intent("203.0.113.10/32")
            },
            "203.0.113.10".into(),
            AttackVector::UdpFlood,
        );
        row.action_params.injection_owner = OWNER.into();
        row.activate();
        repo.insert_mitigation(&row).await.unwrap();
        let mut request = crate::domain::WithdrawalRequest::new(
            &row,
            false,
            "operator",
            "alice",
            "attack over".into(),
            true,
        )
        .unwrap();
        request.rule_json = "{not json".into();
        repo.begin_withdrawal(&request, None).await.unwrap();
        let settings = enforced();
        for leased_flowspec in [false, true] {
            let mut settings = settings.clone();
            settings.bgp.rustbgpd = Some(crate::config::RustBgpdConfig {
                leased_flowspec,
                ..Default::default()
            });
            let error = check_lease_startup(&settings, &speaker, &repo, OWNER)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("unreadable"), "{error}");
        }
        // A backend that cannot hold leased intent skips the readability check
        // (the live leased row still refuses, for its own reason).
        let other = crate::bgp::GoBgpAnnouncer::new("http://127.0.0.1:1".into());
        let error = check_lease_startup(&settings, &other, &repo, OWNER)
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains("unreadable"), "{error}");
    }

    /// The TTL runs from the moment the row is created, after the admission's
    /// reads. A row that expired during the last read before the add is kept
    /// for expiry and never sent.
    #[tokio::test]
    async fn admission_times_the_row_at_creation_and_never_adds_an_expired_route() {
        use crate::clock::ManualClock;
        use jiff::{SignedDuration, Timestamp};
        use std::sync::Arc;
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for (last_read, adds) in [(599, 1), (600, 0)] {
            let start = Timestamp::now();
            let repo = Arc::new(MockRepository::new());
            let speaker = FaultyBlackholes::default();
            let clock = Arc::new(ManualClock::new(start));
            // The first lookup takes 30 s, and the one before the add `last_read`.
            let (hooks, time) = (repo.clone(), clock.clone());
            *repo.on_safelist_read.lock().unwrap() = Some(Box::new(move || {
                time.advance(SignedDuration::from_secs(30));
                *hooks.on_safelist_read.lock().unwrap() = Some(Box::new(move || {
                    time.advance(SignedDuration::from_secs(last_read))
                }));
            }));
            let admission = admit_blackhole(
                repo.as_ref(),
                &enforced(),
                &inventory(&["203.0.113.0/24"]),
                intent("203.0.113.10/32"),
                AttackVector::Unknown,
                None,
                &actor(),
                &speaker,
                None,
                None,
                clock.as_ref(),
                crate::fence::fixture::turn(),
            )
            .await
            .unwrap();
            let created = start + SignedDuration::from_secs(30);
            assert_eq!(admission.mitigation.created_at, created);
            assert_eq!(
                admission.mitigation.expires_at,
                created + SignedDuration::from_secs(600)
            );
            assert_eq!(admission.unconfirmed, adds == 0);
            assert_eq!(speaker.adds.load(SeqCst), adds);
            assert_eq!(
                repo.active_mitigations_for_pop("pop-a")
                    .await
                    .unwrap()
                    .len(),
                1
            );
        }
    }
}
