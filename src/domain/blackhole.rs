//! Blackhole lifecycle (ADR 027): the frozen route, the unleased pre-read and
//! the safelist recheck before every add.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::bgp::{
    AddAuth, AddOutcome, BlackholeRoute, BlackholeSpeaker, FlowSpecAnnouncer, GUARDED_RPC_DEADLINE,
    RetryPolicy,
};
use crate::config::BlackholeConfig;
use crate::db::RepositoryTrait;
use crate::error::{ConflictCause, PrefixdError, Result};
use crate::fence::Turn;

use super::{ActionType, LeaseKeeper, Mitigation, VerifiedSpeakerBinding, execute_withdrawal};

/// Reason recorded on the system withdrawal that replaces an add.
pub const SAFELISTED_AFTER_ADMISSION: &str = "safelisted after admission";
/// The system actor recorded on a safelist-driven withdrawal.
pub const SAFELIST_RECHECK_ACTOR: &str = "safelist-recheck";

/// The route a blackhole was admitted with. It is stored in the row's action
/// parameters and as the `rule_json` of its withdrawal intent; repair and
/// deletion use it, never the current configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlackholeRule {
    pub prefix: ipnet::IpNet,
    pub next_hop: IpAddr,
    /// Canonical, including BLACKHOLE.
    pub communities: Vec<u32>,
    pub large_communities: Vec<[u32; 3]>,
    /// Injection owner the route was added under; `""` for an unleased route.
    pub owner: String,
}

impl BlackholeRule {
    /// Snapshot of the configured next hop and communities for `prefix`.
    pub fn from_config(config: &BlackholeConfig, prefix: ipnet::IpNet) -> Result<Self> {
        let next_hop = config.next_hop_for(prefix.addr()).ok_or_else(|| {
            PrefixdError::Config("no blackhole next hop for the victim's family".into())
        })?;
        let route = BlackholeRoute::new(
            prefix,
            next_hop,
            config.parsed_communities()?,
            config.parsed_large_communities()?,
        )?;
        Ok(Self {
            prefix: route.prefix(),
            next_hop: route.next_hop(),
            communities: route.communities().to_vec(),
            large_communities: route.large_communities().to_vec(),
            owner: String::new(),
        })
    }

    /// The route as the speaker holds it, under its recorded owner.
    pub fn route(&self) -> Result<BlackholeRoute> {
        Ok(BlackholeRoute::new(
            self.prefix,
            self.next_hop,
            self.communities.clone(),
            self.large_communities.clone(),
        )?
        .with_owner(self.owner.clone()))
    }

    /// Kind-discriminated identity, equal to the row's ownership key.
    pub fn identity(&self) -> String {
        super::blackhole_identity(&self.prefix.to_string())
    }
}

/// The frozen route of a blackhole row; a missing or mismatched route fails closed.
pub fn blackhole_rule(mitigation: &Mitigation) -> Result<BlackholeRule> {
    if mitigation.match_criteria.src_prefix.is_some() {
        return Err(PrefixdError::Internal(
            "blackhole mitigation contains a source prefix".into(),
        ));
    }
    if mitigation.action_type != ActionType::Blackhole {
        return Err(PrefixdError::Internal(
            "FlowSpec mitigation has no blackhole route".into(),
        ));
    }
    let rule = mitigation.action_params.blackhole.clone().ok_or_else(|| {
        PrefixdError::Internal(format!(
            "blackhole mitigation {} has no frozen route",
            mitigation.mitigation_id
        ))
    })?;
    if rule.identity() != super::blackhole_identity(&mitigation.match_criteria.dst_prefix) {
        return Err(PrefixdError::Internal(format!(
            "blackhole mitigation {} route does not match its prefix",
            mitigation.mitigation_id
        )));
    }
    Ok(rule)
}

/// A large community in its text form, `global:local1:local2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LargeCommunity(pub [u32; 3]);

impl TryFrom<String> for LargeCommunity {
    type Error = &'static str;

    fn try_from(text: String) -> std::result::Result<Self, Self::Error> {
        crate::config::parse_community_parts(&text)
            .map(Self)
            .ok_or("a large community must be global:local1:local2")
    }
}

impl From<LargeCommunity> for String {
    fn from(LargeCommunity([global, first, second]): LargeCommunity) -> Self {
        format!("{global}:{first}:{second}")
    }
}

/// The providers of one blackhole row, stored in `mitigations.upstreams`
/// (ADR 029). A row without this object is local. The route itself, markers
/// included, stays in [`BlackholeRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamIntent {
    /// Nonempty and sorted by unique name.
    pub providers: Vec<UpstreamProvider>,
    /// Large communities the route had before each change, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier_large_communities: Vec<Vec<LargeCommunity>>,
    /// Edge routers that may still have the route, saved with the end.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withdrawn_not_established: Vec<UnreachedRouter>,
}

/// A selected provider with the marker its edge router matched at that time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamProvider {
    pub name: String,
    pub marker: LargeCommunity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnreachedRouter {
    pub provider: String,
    /// It had no session at that time. Absent: the sessions could not be read or
    /// did not tell which peer it is, the provider was no longer in the
    /// configuration, or the rule ended in dry-run mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<IpAddr>,
}

/// Where a stored blackhole route cannot be read. serde quotes the value that it
/// does not accept, which can be the marker of a provider.
pub(crate) fn stored_route_error(error: &serde_json::Error) -> String {
    format!("invalid value at column {}", error.column())
}

impl UpstreamIntent {
    /// Freezes the selected providers and puts their markers on the route.
    /// `None` without a provider: the blackhole is local.
    pub(crate) fn select(
        upstreams: &[&crate::config::UpstreamConfig],
        rule: &mut BlackholeRule,
    ) -> Result<Option<Self>> {
        if upstreams.is_empty() {
            return Ok(None);
        }
        let mut providers = upstreams
            .iter()
            .map(|upstream| {
                Ok(UpstreamProvider {
                    name: upstream.name.clone(),
                    marker: LargeCommunity::try_from(upstream.marker.clone())
                        .map_err(|error| PrefixdError::Config(error.into()))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        providers.sort_by(|a, b| a.name.cmp(&b.name));
        rule.large_communities
            .extend(providers.iter().map(|provider| provider.marker.0));
        // The order in which the speaker reports them.
        rule.large_communities.sort_unstable();
        Ok(Some(Self {
            providers,
            earlier_large_communities: Vec::new(),
            withdrawn_not_established: Vec::new(),
        }))
    }

    /// The stored object. Anything else is an error, never a local row. The
    /// error is logged, so it never quotes the value: that can be a marker.
    pub(super) fn from_stored(value: serde_json::Value) -> std::result::Result<Self, &'static str> {
        let stored: Self =
            serde_json::from_value(value).map_err(|_| "not an object of the expected form")?;
        if stored.providers.is_empty() {
            return Err("no provider");
        }
        if !stored.providers.is_sorted_by(|a, b| a.name < b.name) {
            return Err("providers are not sorted by unique name");
        }
        Ok(stored)
    }

    pub fn has_marker(&self, community: [u32; 3]) -> bool {
        self.providers
            .iter()
            .any(|provider| provider.marker.0 == community)
    }
}

/// Large communities of `route` for people, without the provider markers that
/// `upstreams` records: markers are internal (ADR 029).
pub fn public_large_communities(
    large_communities: &[[u32; 3]],
    upstreams: Option<&UpstreamIntent>,
) -> Vec<String> {
    large_communities
        .iter()
        .filter(|community| !upstreams.is_some_and(|stored| stored.has_marker(**community)))
        .map(|community| LargeCommunity(*community).into())
        .collect()
}

/// Whether prefixd left `route` behind for `row`, a terminal, enforced-origin
/// blackhole: same prefix, next hop, owner and standard communities, and large
/// communities equal to the row's final set or to one it had before (ADR 029).
/// Startup and the orphan cleanup share this match.
pub(crate) fn is_terminal_leftover(row: &Mitigation, route: &BlackholeRoute) -> bool {
    use super::MitigationStatus::{Expired, Withdrawn};
    if row.action_type != ActionType::Blackhole
        || !matches!(row.status, Withdrawn | Expired)
        || row.is_dry_run_origin()
    {
        return false;
    }
    let Ok(rule) = blackhole_rule(row) else {
        return false;
    };
    let earlier = row
        .upstreams
        .iter()
        .flat_map(|stored| &stored.earlier_large_communities)
        .map(|set| set.iter().map(|community| community.0).collect());
    std::iter::once(rule.large_communities.clone())
        .chain(earlier)
        .any(|large_communities| {
            BlackholeRule {
                large_communities,
                ..rule.clone()
            }
            .route()
            .is_ok_and(|frozen| frozen == *route)
        })
}

/// Unleased pre-read before the first add (ADR 027 §5). The caller has found
/// no owner in the ledger, so any local route at the prefix is untracked:
/// prefixd-shaped or unrecognized, including another `path_id`. A failed read
/// is an error, never an empty speaker. The caller holds the lifecycle mutex,
/// so the read shares the interactive deadline, and a read that does not
/// answer in time refuses the admission rather than proving absence.
pub async fn refuse_untracked_route(
    speaker: &dyn BlackholeSpeaker,
    prefix: ipnet::IpNet,
) -> Result<()> {
    let inventory = tokio::time::timeout(GUARDED_RPC_DEADLINE, speaker.list_blackholes())
        .await
        .map_err(|_| {
            PrefixdError::BgpAnnouncementFailed(format!(
                "local route read for {prefix} did not answer within {} s; nothing was added",
                GUARDED_RPC_DEADLINE.as_secs()
            ))
        })??;
    if inventory
        .routes
        .iter()
        .chain(&inventory.expired)
        .any(|route| route.prefix() == prefix)
        || inventory
            .unrecognized
            .iter()
            .any(|row| row.prefix == prefix)
    {
        return Err(PrefixdError::conflict(
            ConflictCause::UntrackedRoute,
            format!("untracked local route for {prefix}; nothing was added"),
        ));
    }
    Ok(())
}

/// What `announce_blackhole` did instead of failing.
#[derive(Debug)]
pub enum BlackholeAnnouncement {
    /// The speaker accepted the add (local RPC acceptance, not router enforcement).
    Announced(AddOutcome),
    /// The victim is safelisted now: nothing was added and the row was withdrawn.
    Withdrawn(Box<Mitigation>),
    /// The row expired before the add: nothing was sent, and expiry withdraws it.
    Expired,
}

/// Caller holds the lifecycle mutex, runs in enforced mode and has re-read
/// `mitigation`. Rechecks the safelist immediately before the add: a failed
/// lookup sends nothing, and a now-safelisted victim gets an audited system
/// withdrawal through the immutable withdrawal path instead. A row whose
/// deadline passed during that last read adds nothing. The recorded
/// owner picks the add: `AddLeasedPath` under the controller's lease for an
/// owned route, `AddPath` for an unleased one. A failure never switches between them.
/// `turn` is the one `mitigation` was read in. Once it has ended, nothing is
/// added, withdrawn or recorded, whatever the safelist says.
#[allow(
    clippy::too_many_arguments,
    reason = "Announce one route with its verified target, lease, clock and turn"
)]
pub async fn announce_blackhole(
    repo: &dyn RepositoryTrait,
    announcer: &dyn FlowSpecAnnouncer,
    mitigation: &Mitigation,
    binding: Option<&VerifiedSpeakerBinding>,
    lease: Option<&LeaseKeeper>,
    policy: RetryPolicy,
    clock: &dyn crate::clock::Clock,
    turn: &Turn,
) -> Result<BlackholeAnnouncement> {
    let rule = blackhole_rule(mitigation)?;
    let route = rule.route()?;
    announcer.blackhole().ok_or_else(|| {
        PrefixdError::Internal("speaker does not support blackhole routes".into())
    })?;
    let safelisted = repo
        .is_safelisted(&route.prefix().addr().to_string())
        .await?;
    // Another controller may have withdrawn this row during that read.
    turn.ensure()?;
    if safelisted {
        let withdrawn =
            withdraw_safelisted(repo, announcer, false, mitigation, binding, policy, turn).await?;
        return Ok(BlackholeAnnouncement::Withdrawn(Box::new(withdrawn)));
    }
    Ok(
        match add_checked_blackhole(
            repo, announcer, mitigation, &rule, &route, lease, policy, clock, turn,
        )
        .await?
        {
            Some(outcome) => BlackholeAnnouncement::Announced(outcome),
            None => BlackholeAnnouncement::Expired,
        },
    )
}

/// The caller checked this frozen route against the safelist under the lifecycle lock.
#[allow(
    clippy::too_many_arguments,
    reason = "Share the checked route and the original lease, clock and turn between admission and repair"
)]
pub(crate) async fn add_checked_blackhole(
    repo: &dyn RepositoryTrait,
    announcer: &dyn FlowSpecAnnouncer,
    mitigation: &Mitigation,
    rule: &BlackholeRule,
    route: &BlackholeRoute,
    lease: Option<&LeaseKeeper>,
    policy: RetryPolicy,
    clock: &dyn crate::clock::Clock,
    turn: &Turn,
) -> Result<Option<AddOutcome>> {
    let speaker = announcer.blackhole().ok_or_else(|| {
        PrefixdError::Internal("speaker does not support blackhole routes".into())
    })?;
    // The speaker checks again before each attempt. This one names the reason.
    if mitigation.expires_at <= clock.now() {
        tracing::warn!(mitigation_id = %mitigation.mitigation_id,
            "blackhole expired before its announcement; add skipped");
        return Ok(None);
    }
    let auth = AddAuth::new(turn, mitigation.expires_at, clock);
    let start = std::time::Instant::now();
    let outcome = if rule.owner.is_empty() {
        let added = match policy {
            RetryPolicy::Bounded => speaker.announce_blackhole_bounded(route, auth).await,
            RetryPolicy::Durable => speaker.announce_blackhole(route, auth).await,
        };
        turn.ensure()?;
        added?
    } else {
        let lease = lease
            .filter(|lease| lease.owner() == rule.owner)
            .ok_or_else(|| {
                PrefixdError::Config(format!(
                    "blackhole {} was added under injection owner {}, which this controller does not renew; \
                     it needs blackhole.leased and the same POP and speaker target",
                    rule.prefix, rule.owner
                ))
            })?;
        let started = tokio::time::Instant::now();
        let added = match policy {
            RetryPolicy::Bounded => {
                speaker
                    .announce_leased_blackhole_bounded(route, lease.lease_seconds(), auth)
                    .await
            }
            RetryPolicy::Durable => {
                speaker
                    .announce_leased_blackhole(route, lease.lease_seconds(), auth)
                    .await
            }
        };
        turn.ensure()?;
        let (generation, outcome) = added?;
        lease.observe_add_at(generation, started);
        outcome
    };
    let backend = crate::observability::metrics::backend_label(announcer.backend());
    crate::observability::metrics::ANNOUNCEMENTS_TOTAL
        .with_label_values(&[backend, "announced"])
        .inc();
    crate::observability::metrics::ANNOUNCEMENTS_LATENCY
        .with_label_values(&[backend])
        .observe(start.elapsed().as_secs_f64());
    record_announcement(repo, mitigation, rule, outcome, turn).await;
    Ok(Some(outcome))
}

/// Audits what the add did at the speaker's local route. An `unchanged` re-add
/// changed nothing and is only logged: a leased re-add that keeps retrying
/// re-adds every held route each pass and would otherwise flood the audit log.
/// The route is already accepted: a failed audit write is logged, not returned.
async fn record_announcement(
    repo: &dyn RepositoryTrait,
    mitigation: &Mitigation,
    rule: &BlackholeRule,
    outcome: AddOutcome,
    turn: &Turn,
) {
    tracing::info!(mitigation_id = %mitigation.mitigation_id, prefix = %rule.prefix, ?outcome,
        "blackhole route accepted by the speaker");
    if outcome == AddOutcome::Unchanged {
        return;
    }
    let entry = crate::observability::AuditEntry::new(
        crate::observability::ActorType::System,
        Some("speaker".into()),
        "announce",
        Some("mitigation"),
        Some(mitigation.mitigation_id.to_string()),
        serde_json::json!({
            "prefix": rule.prefix.to_string(),
            "next_hop": rule.next_hop.to_string(),
            "owner": rule.owner,
            "outcome": outcome,
        }),
    );
    if let Err(error) = repo
        .insert_speaker_audit(&entry, mitigation.mitigation_id, turn.held())
        .await
    {
        tracing::warn!(mitigation_id = %mitigation.mitigation_id, error = %error,
            "blackhole add accepted but audit not confirmed");
    }
}

/// Caller holds the lifecycle mutex. Audited system withdrawal of a mitigation
/// whose destination overlaps the safelist, through the immutable withdrawal path. A
/// simulation, or any row in dry-run, is retired locally without an RPC.
pub async fn withdraw_safelisted(
    repo: &dyn RepositoryTrait,
    announcer: &dyn FlowSpecAnnouncer,
    dry_run: bool,
    mitigation: &Mitigation,
    binding: Option<&VerifiedSpeakerBinding>,
    policy: RetryPolicy,
    turn: &Turn,
) -> Result<Mitigation> {
    let request = request_safelisted_withdrawal(repo, dry_run, mitigation, binding, turn).await?;
    tracing::warn!(mitigation_id = %mitigation.mitigation_id, operation_id = %request.operation_id,
        "mitigation destination safelisted after admission; withdrawing");
    let withdrawn =
        execute_withdrawal(repo, announcer, dry_run, &request, binding, policy, turn).await?;
    // The completion stands; a controller whose turn ended does not count it.
    if turn.ensure().is_ok() {
        crate::observability::metrics::MITIGATIONS_WITHDRAWN
            .with_label_values(&[withdrawn.action_type.as_str(), &withdrawn.pop, "safelisted"])
            .inc();
    }
    Ok(withdrawn)
}

/// Build the immutable safelist withdrawal intent without persisting it.
pub(crate) fn safelisted_withdrawal_request(
    mitigation: &Mitigation,
    dry_run: bool,
    binding: Option<&VerifiedSpeakerBinding>,
) -> Result<super::WithdrawalRequest> {
    let mut request = super::WithdrawalRequest::new(
        mitigation,
        false,
        "system",
        SAFELIST_RECHECK_ACTOR,
        SAFELISTED_AFTER_ADMISSION.into(),
        !dry_run && !mitigation.is_dry_run_origin(),
    )?;
    request.target_id = binding.map(VerifiedSpeakerBinding::target_id);
    if let Some(binding) = binding {
        binding.validate_request(&request.pop, request.target_id)?;
    }
    Ok(request)
}

/// Records the audited safelist withdrawal intent without a speaker call, for a
/// caller that leaves the delete to reconciliation.
pub async fn request_safelisted_withdrawal(
    repo: &dyn RepositoryTrait,
    dry_run: bool,
    mitigation: &Mitigation,
    binding: Option<&VerifiedSpeakerBinding>,
    turn: &Turn,
) -> Result<super::WithdrawalRequest> {
    let now = jiff::Timestamp::now();
    let request = safelisted_withdrawal_request(mitigation, dry_run, binding)?;
    super::persist_withdrawal_at(repo, request, None, binding, now, Some(turn.held())).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ActionParams;

    #[test]
    fn frozen_route_is_stored_beside_unchanged_flowspec_params() {
        // FlowSpec rows serialize exactly as before the frozen route existed.
        for (params, json) in [
            (ActionParams::default(), "{}"),
            (
                ActionParams {
                    rate_bps: Some(8),
                    ..Default::default()
                },
                r#"{"rate_bps":8}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&params).unwrap(), json);
            let parsed: ActionParams = serde_json::from_str(json).unwrap();
            assert!(parsed.blackhole.is_none());
        }
        let config = BlackholeConfig {
            enabled: true,
            next_hop_ipv4: Some("192.0.2.66".parse().unwrap()),
            communities: vec!["64512:1".into()],
            ..Default::default()
        };
        let rule = BlackholeRule::from_config(&config, "203.0.113.10/32".parse().unwrap()).unwrap();
        assert_eq!(
            serde_json::to_string(&rule).unwrap(),
            r#"{"prefix":"203.0.113.10/32","next_hop":"192.0.2.66","communities":[4227858433,4294902426],"large_communities":[],"owner":""}"#
        );
        // An unknown key in a persisted route fails closed.
        assert!(
            serde_json::from_str::<BlackholeRule>(
                r#"{"prefix":"203.0.113.10/32","next_hop":"192.0.2.66","communities":[],"large_communities":[],"owner":"","path_id":7}"#
            )
            .is_err()
        );
    }

    #[test]
    fn the_stored_providers_parse_strictly() {
        let stored = serde_json::json!({
            "providers": [
                {"name": "transit-a", "marker": "64500:900:1"},
                {"name": "transit-b", "marker": "64500:900:2"},
            ],
            "earlier_large_communities": [["64500:1:1"], []],
            "withdrawn_not_established": [{"provider": "transit-a", "router": "198.51.100.9"}],
        });
        let parsed = UpstreamIntent::from_stored(stored.clone()).unwrap();
        assert_eq!(parsed.providers[1].marker, LargeCommunity([64500, 900, 2]));
        assert_eq!(serde_json::to_value(&parsed).unwrap(), stored);
        let one = |name: &str| serde_json::json!({"name": name, "marker": "64500:900:1"});
        for (case, value) in [
            ("null", serde_json::Value::Null),
            ("empty object", serde_json::json!({})),
            ("no provider", serde_json::json!({"providers": []})),
            (
                "unsorted",
                serde_json::json!({"providers": [one("b"), one("a")]}),
            ),
            (
                "duplicate",
                serde_json::json!({"providers": [one("a"), one("a")]}),
            ),
            (
                "marker",
                serde_json::json!({"providers": [{"name": "a", "marker": "64500:900"}]}),
            ),
            (
                "unknown key",
                serde_json::json!({"providers": [one("a")], "scope": "x"}),
            ),
        ] {
            assert!(UpstreamIntent::from_stored(value).is_err(), "{case}");
        }
    }
}
