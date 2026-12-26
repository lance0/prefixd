//! Add transit providers or set a new end on a live leased blackhole (ADR 029).
use super::{
    ActionType, BlackholeAnnouncement, LargeCommunity, Mitigation, MitigationRoute,
    UnbanCommitGuard, UpstreamIntent,
};
use crate::AppState;
use crate::bgp::RetryPolicy;
use crate::config::OperationMode;
use crate::error::{ConflictCause, GuardrailError, PrefixdError, Result};
use crate::fence::Turn;
use crate::guardrails::{check_blackhole_target, check_upstream_ttl, select_upstreams};
use crate::observability::{ActorType, AuditEntry};
use jiff::{SignedDuration, Timestamp};
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeUpstreamsRequest {
    /// Add these names. An empty list keeps all current providers.
    pub upstreams: Vec<String>,
    /// Remaining seconds from the change, required for the first provider.
    #[schema(minimum = 1, maximum = 3600)]
    pub ttl_seconds: Option<u32>,
    /// The updated_at returned by the last read of this mitigation.
    pub expected_updated_at: Timestamp,
    /// Nonblank explanation, at most 1,024 UTF-8 bytes without NUL.
    pub reason: String,
    /// Exactly the new providers not tested for the victim's address family.
    #[serde(default)]
    pub confirm_untested_providers: Vec<String>,
}

/// Only the admission checks below can construct a change for the repository.
pub struct UpstreamChange<'a> {
    pub(crate) expected: &'a Mitigation,
    pub(crate) target_id: Option<Uuid>,
    pub(crate) deadline: Instant,
    pub(crate) clock: &'a dyn crate::clock::Clock,
    additions: Option<(super::BlackholeRule, UpstreamIntent)>,
    ttl: Option<u32>,
    reason: String,
    actor: &'a str,
}

fn refused(reason: &str) -> PrefixdError {
    PrefixdError::GuardrailViolation(GuardrailError::InvalidBlackhole {
        reason: reason.into(),
    })
}

pub(crate) fn upstream_conflict() -> PrefixdError {
    PrefixdError::conflict(
        ConflictCause::LifetimeState,
        "expected an unchanged live leased blackhole on this POP; refresh the mitigation",
    )
}

impl UpstreamChange<'_> {
    /// Decide from the locked row, after waits. No update, audit or deferral clear for a no-op.
    pub(crate) fn apply(&self, current: &mut Mitigation, now: Timestamp) -> Result<bool> {
        if current != self.expected || current.expires_at <= now {
            return Err(upstream_conflict());
        }
        let end = self.ttl.map_or(current.expires_at, |ttl| {
            now + SignedDuration::from_secs(ttl.into())
        });
        if end < current.expires_at && !(current.upstreams.is_none() && self.additions.is_some()) {
            return Err(refused(
                "a blackhole end cannot move earlier except when adding its first provider",
            ));
        }
        if let Some((replacement, additions)) = &self.additions {
            let rule = current
                .action_params
                .blackhole
                .as_mut()
                .ok_or_else(upstream_conflict)?;
            let stored = current.upstreams.get_or_insert_with(|| UpstreamIntent {
                providers: Vec::new(),
                earlier_large_communities: Vec::new(),
                withdrawn_not_established: Vec::new(),
            });
            stored.earlier_large_communities.push(
                rule.large_communities
                    .iter()
                    .copied()
                    .map(LargeCommunity)
                    .collect(),
            );
            stored.providers.extend_from_slice(&additions.providers);
            stored.providers.sort_by(|a, b| a.name.cmp(&b.name));
            rule.large_communities
                .clone_from(&replacement.large_communities);
        } else if end == current.expires_at {
            return Ok(false);
        }
        current.expires_at = end;
        current.updated_at = now.max(current.updated_at + SignedDuration::from_micros(1));
        current.deferred_by = None;
        Ok(true)
    }

    pub(crate) fn audits(&self, row: &Mitigation) -> impl Iterator<Item = AuditEntry> {
        fn names(row: &Mitigation) -> Vec<&str> {
            row.upstreams
                .iter()
                .flat_map(|s| &s.providers)
                .map(|p| p.name.as_str())
                .collect()
        }
        let mut audit = AuditEntry::new(
            ActorType::Operator,
            Some(self.actor.into()),
            "change_upstreams",
            Some("mitigation"),
            Some(row.mitigation_id.to_string()),
            serde_json::json!({
                "pop": row.pop, "victim_ip": row.victim_ip, "reason": self.reason,
                "previous_upstreams": names(self.expected), "upstreams": names(row),
                "previous_expires_at": self.expected.expires_at, "expires_at": row.expires_at,
            }),
        );
        audit.timestamp = row.updated_at;
        std::iter::once(audit).chain(self.expected.deferred_by.as_ref().map(|deferred| {
            AuditEntry::unban_deferral_cleared(
                row,
                deferred,
                ActorType::Operator,
                self.actor,
                "change_upstreams",
            )
        }))
    }
}

pub(crate) enum ChangeOutcome {
    Unchanged,
    Confirmed,
    Unconfirmed,
}

/// The caller holds mitigation_lock through publication. Only confirmed commits reach the speaker.
pub(crate) async fn change_blackhole(
    state: &AppState,
    id: Uuid,
    request: ChangeUpstreamsRequest,
    actor: &str,
    turn: &Turn,
) -> Result<(Mitigation, ChangeOutcome)> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let repo = state.repo.clone().for_bounded_reads(deadline)?;
    let binding = state.verified_speaker_binding()?;
    let config = &state.settings.blackhole;
    let row = repo
        .get_mitigation(id)
        .await?
        .ok_or(PrefixdError::MitigationNotFound(id))?;
    if state.is_dry_run()
        || row.origin_mode != Some(OperationMode::Enforced)
        || !row.is_active()
        || row.withdrawn_at.is_some()
        || row.expires_at <= state.clock.now()
        || row.pop != state.settings.pop
        || row.action_type != ActionType::Blackhole
        || !config.enabled
        || !config.leased
        || row.updated_at.as_microsecond() != request.expected_updated_at.as_microsecond()
    {
        return Err(upstream_conflict());
    }
    let lease = state.lease.as_deref().ok_or_else(upstream_conflict)?;
    let mut rule = super::blackhole_rule(&row)?;
    if rule.owner.is_empty()
        || rule.owner != lease.owner()
        || binding.is_some_and(|b| b.owner() != rule.owner)
    {
        return Err(upstream_conflict());
    }
    let owner = super::find_mitigation_owner(
        repo.as_ref(),
        &row.pop,
        &MitigationRoute::of(&row),
        &row.scope_hash,
    )
    .await?;
    if owner.as_ref() != Some(&row) {
        return Err(upstream_conflict());
    }
    let victim = rule.prefix.addr();
    let mut selected = Vec::new();
    for provider in row.upstreams.iter().flat_map(|s| &s.providers) {
        let known = config.upstreams.iter().find(|u| {
            u.name == provider.name
                && LargeCommunity::try_from(u.marker.clone()) == Ok(provider.marker)
        });
        selected.push(known.ok_or_else(|| PrefixdError::conflict(ConflictCause::OwnershipChanged,
            "a selected provider is missing or its marker changed; withdraw the whole rule to remove it"))?);
    }
    let new = select_upstreams(
        config,
        &request.upstreams,
        request.confirm_untested_providers,
        victim,
        row.upstreams.as_ref(),
    )?;
    if let Some(ttl) = request.ttl_seconds {
        check_upstream_ttl(config, ttl)?;
    } else if row.upstreams.is_none() && !new.is_empty() {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::TtlRequired,
        ));
    }
    let additions = UpstreamIntent::select(&new, &mut rule)?;
    if rule.large_communities.len() > crate::config::MAX_BLACKHOLE_LARGE_COMMUNITIES {
        return Err(refused(
            "the frozen route and selected providers exceed the large community limit",
        ));
    }
    rule.route()?;
    let additions = additions.map(|providers| (rule, providers));
    selected.extend(new);
    let inventory = state.inventory.read().await.clone();
    let customer = check_blackhole_target(repo.as_ref(), &inventory, victim, &selected).await?;
    if row.customer_id.as_ref() != Some(&customer) {
        return Err(PrefixdError::conflict(
            ConflictCause::OwnershipChanged,
            "blackhole victim changed customer",
        ));
    }
    let change = UpstreamChange {
        expected: &row,
        target_id: binding.map(|b| b.target_id()),
        deadline,
        clock: state.clock.as_ref(),
        additions,
        ttl: request.ttl_seconds,
        reason: request.reason,
        actor,
    };
    let (fence, epoch) = turn.held();
    let guard = UnbanCommitGuard::new(fence, epoch);
    let result =
        tokio::time::timeout_at(deadline, state.repo.change_upstreams(&change, &guard)).await;
    // A lost COMMIT reply can hide a shorter deadline. Invalidate pre-change inventory reads
    // and bound renewal for the entire owner, not just this blackhole, as for deferred unbans.
    if let Some(active) = guard.sent().filter(|rows| !rows.is_empty()) {
        lease.observe_deferred_expiry(super::leased_expiry(active, lease.owner()));
    }
    let updated = result.map_err(|_| {
        if guard.sent().is_some() {
            PrefixdError::CreationCommitUnknown(sqlx::Error::Io(
                std::io::ErrorKind::TimedOut.into(),
            ))
        } else {
            PrefixdError::DatabaseBudgetExceeded
        }
    })??;
    let Some(updated) = updated else {
        return Ok((row, ChangeOutcome::Unchanged));
    };
    if updated.expires_at > row.expires_at {
        lease.observe_leased_write(&updated);
    }
    let writer = state
        .repo
        .clone()
        .for_lifecycle(crate::db::DbBudget::new(None, Duration::from_secs(1)));
    let Ok(writer) = writer else {
        return Ok((updated, ChangeOutcome::Unconfirmed));
    };
    match super::announce_blackhole(
        writer.as_ref(),
        state.announcer.as_ref(),
        &updated,
        binding,
        Some(lease),
        RetryPolicy::Bounded,
        state.clock.as_ref(),
        turn,
    )
    .await
    {
        Ok(BlackholeAnnouncement::Announced(_)) => Ok((updated, ChangeOutcome::Confirmed)),
        Ok(BlackholeAnnouncement::Withdrawn(ended)) => Ok((*ended, ChangeOutcome::Unconfirmed)),
        Ok(BlackholeAnnouncement::Expired) => Ok((updated, ChangeOutcome::Unconfirmed)),
        Err(error) => {
            tracing::warn!(mitigation_id = %id, code = ?error.code(),
                "blackhole change saved, add not confirmed");
            Ok((updated, ChangeOutcome::Unconfirmed))
        }
    }
}
