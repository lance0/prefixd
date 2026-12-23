use super::*;
use crate::config::{Inventory, Settings};
use crate::domain::{IpVersion, VpnScopeSnapshot};
use crate::error::ApiErrorCode;

pub(crate) fn resolve_inventory(
    inventory: &Inventory,
    destination: &ipnet::IpNet,
    victim: &str,
) -> Result<(Option<IpContext>, bool)> {
    if EventScope::for_destination(destination) == EventScope::Prefix {
        let context = inventory.lookup_prefix(destination)?;
        let owned = context.is_some();
        return Ok((context, owned));
    }
    let context = inventory.lookup_ip(victim);
    let owned = context.is_some() || inventory.is_owned(victim);
    Ok((context, owned))
}

impl PolicyEngine {
    pub(crate) fn selected_gate(
        &self,
        position: usize,
    ) -> Option<&crate::correlation::PlaybookCorrelationOverride> {
        self.playbooks.playbooks[position - 1].correlation.as_ref()
    }

    pub(crate) fn for_detector(playbooks: Playbooks, settings: &Settings) -> Self {
        Self::new(
            playbooks,
            settings.pop.clone(),
            settings.timers.default_ttl_seconds,
        )
        .with_amplification(
            settings.amplification.library_ports(),
            settings.guardrails.max_ports,
        )
        .with_unban_hold(settings.timers.unban_hold_seconds)
    }
}

pub(crate) fn apply_default_scope(
    settings: &Settings,
    event: &AttackEvent,
    decision: Option<&mut PolicyDecision>,
) -> Result<Option<VpnScopeSnapshot>> {
    let scope = settings
        .bgp
        .resolve_default_scope_for(if event.victim_ip.contains(':') {
            IpVersion::V6
        } else {
            IpVersion::V4
        })?;
    if let (Some(scope), Some(decision)) = (&scope, decision) {
        if decision
            .intents
            .iter()
            .any(|s| s.intent.action_type == ActionType::Blackhole)
        {
            return Err(PrefixdError::InvalidRequest(
                "VPN default scope cannot originate a global blackhole".into(),
            ));
        }
        for selected in &mut decision.intents {
            selected.intent.match_criteria.scope = Some(scope.clone());
        }
    }
    Ok(scope)
}

/// Each rule's configuration checks, as a new rule. Host rules stand alone; a
/// prefix event is refused whole, so its first refusal applies to every rule.
/// Live ownership, safelist and quotas are not inferred.
pub(crate) fn check_candidates(
    settings: &Settings,
    event: &AttackEvent,
    decision: &PolicyDecision,
) -> Vec<Option<ApiErrorCode>> {
    use crate::guardrails;
    let limits = guardrails::Guardrails::with_timers(
        settings.guardrails.clone(),
        settings.quotas.clone(),
        &settings.timers,
    );
    let check = |intent: &MitigationIntent| -> Result<()> {
        if intent.action_type == ActionType::Blackhole {
            guardrails::check_detector_source(&settings.blackhole, &event.source)?;
            if !settings.blackhole.enabled {
                return Err(PrefixdError::GuardrailViolation(
                    GuardrailError::BlackholeDisabled,
                ));
            }
            guardrails::check_blackhole_intent(&settings.blackhole, intent)?;
        } else {
            limits.validate_rule(intent, false)?;
            guardrails::validate_total_lifetime(
                jiff::SignedDuration::from_secs(intent.ttl_seconds.into()),
                settings.guardrails.max_lifetime_seconds,
            )?;
        }
        Ok(())
    };
    let mut codes: Vec<_> = decision
        .intents
        .iter()
        .map(|selected| check(&selected.intent).err().map(|error| error.code()))
        .collect();
    if crate::domain::is_prefix_destination(&event.victim_ip)
        && let Some(first) = codes.iter().flatten().next().copied()
    {
        codes.fill(Some(first));
    }
    codes
}
