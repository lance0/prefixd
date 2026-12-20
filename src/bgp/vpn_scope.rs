//! Startup checks for configured and retained VPN scope.
use std::collections::HashSet;

use crate::config::BgpConfig;
use crate::db::RepositoryTrait;
use crate::domain::{VpnFlowSpecIdentity, VpnScopeSnapshot};
use crate::error::{PrefixdError, Result};

use super::FlowSpecAnnouncer;

fn retained_scope(
    config: &BgpConfig,
    identity: &VpnFlowSpecIdentity,
    targets: &[String],
) -> Result<()> {
    for (name, policy) in &config.vpn_scopes {
        let configured = policy.snapshot(name)?;
        if &configured.identity == identity && configured.route_targets == targets {
            return Ok(());
        }
    }
    Err(PrefixdError::Config(
        "drain outstanding VPN intent and withdrawals before removing or changing its RD/RT scope"
            .into(),
    ))
}

/// Reads retained intent before lease recovery or reconciliation can mutate a speaker.
pub async fn check_vpn_startup(
    config: &BgpConfig,
    pop: &str,
    speaker: &dyn FlowSpecAnnouncer,
    repo: &dyn RepositoryTrait,
) -> Result<()> {
    config.validate_vpn_scopes()?;
    let mut identities = HashSet::new();
    for (name, policy) in &config.vpn_scopes {
        identities.insert(policy.snapshot(name)?.identity);
    }
    for mitigation in repo.active_mitigations_for_pop(pop).await? {
        if let Some(saved) = mitigation.match_criteria.scope {
            check_named_snapshot(config, &saved)?;
            identities.insert(saved.identity);
        }
    }
    for operation in repo.pending_withdrawals(Some(pop)).await? {
        if operation.rule_kind == "flowspec" {
            let rule = operation.flowspec_rule()?;
            if let Some(identity) = rule.nlri.scope {
                retained_scope(config, &identity, &rule.route_targets)?;
                identities.insert(identity);
            }
        }
    }
    for diversion in repo.list_diversions(pop).await? {
        if diversion.status.outstanding()
            && let Some(identity) = diversion.rule.nlri.scope
        {
            retained_scope(config, &identity, &diversion.rule.route_targets)?;
            identities.insert(identity);
        }
    }
    for identity in identities {
        speaker.register_scope(Some(&identity))?;
        speaker.validate_scope(Some(&identity)).await?;
    }
    Ok(())
}

fn check_named_snapshot(config: &BgpConfig, saved: &VpnScopeSnapshot) -> Result<()> {
    match config.resolve_scope(&saved.name)? {
        Some(configured) if configured == *saved => Ok(()),
        _ => Err(PrefixdError::Config(format!(
            "drain outstanding VPN mitigation on scope {} before changing its scope snapshot",
            saved.name
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        FlowSpecAction, FlowSpecNlri, FlowSpecRule, VpnFlowSpecFamily, WithdrawalRequest,
    };

    fn config() -> BgpConfig {
        crate::config::parse_yaml(
            "backend: mock\nlocal_asn: 65000\nrouter_id: 192.0.2.1\nvpn_scopes:\n  TRANSIT:\n    family: ipv4\n    rd: '64500:40'\n    route_targets: ['64500:777']\n",
        )
        .unwrap()
    }

    #[test]
    fn retained_scope_requires_the_original_wire_attributes() {
        let mut config = config();
        let saved = config.resolve_scope("TRANSIT").unwrap().unwrap();
        assert!(check_named_snapshot(&config, &saved).is_ok());
        config.vpn_scopes.get_mut("TRANSIT").unwrap().rd = "64500:41".into();
        assert!(retained_scope(&config, &saved.identity, &saved.route_targets).is_err());
        config.vpn_scopes.get_mut("TRANSIT").unwrap().rd = "64500:40".into();
        config.vpn_scopes.get_mut("TRANSIT").unwrap().route_targets = vec!["64500:778".into()];
        assert!(check_named_snapshot(&config, &saved).is_err());
        config.vpn_scopes.clear();
        assert!(check_named_snapshot(&config, &saved).is_err());
    }

    #[test]
    fn retained_scope_accepts_matching_rt_and_rejects_rt_only_change() {
        let config = config();
        let saved = config.resolve_scope("TRANSIT").unwrap().unwrap();
        assert!(retained_scope(&config, &saved.identity, &saved.route_targets).is_ok());
        assert!(retained_scope(&config, &saved.identity, &["64500:778".into()]).is_err());
        let other = VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:41").unwrap();
        assert!(retained_scope(&config, &other, &saved.route_targets).is_err());
    }

    #[tokio::test]
    async fn startup_validation_refuses_an_invalid_scope_before_speaker_reads() {
        let mut config = config();
        config.vpn_scopes.get_mut("TRANSIT").unwrap().rd = "0x0003000000000001".into();
        let repo = crate::db::mock::MockRepository::new();
        let speaker = crate::bgp::MockAnnouncer::new();
        assert!(
            check_vpn_startup(&config, "pop", &speaker, &repo)
                .await
                .is_err()
        );
    }

    /// The 0.29.0 upgrade trap: a scope recorded on 0.28.0 with 33 targets,
    /// then shortened to the 32-target cap, refuses startup and mutates nothing.
    #[tokio::test]
    async fn startup_refuses_a_live_scope_shortened_to_the_route_target_cap() {
        use crate::bgp::FlowSpecReader;
        use crate::domain::{
            ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
        };
        let targets = |count: usize| (0..count).map(|n| format!("64500:{n}")).collect::<Vec<_>>();
        let mut config = config();
        config.vpn_scopes.get_mut("TRANSIT").unwrap().route_targets = targets(32);
        let recorded: VpnScopeSnapshot = serde_json::from_value(serde_json::json!({
            "name": "TRANSIT",
            "identity": {"family": "ipv4", "rd": "64500:40"},
            "route_targets": targets(33),
        }))
        .unwrap();
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "pop".into(),
                match_criteria: MatchCriteria {
                    scope: Some(recorded),
                    dst_prefix: "192.0.2.1/32".into(),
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
            "192.0.2.1".into(),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        let repo = crate::db::mock::MockRepository::new();
        repo.insert_mitigation(&mitigation).await.unwrap();
        let speaker = crate::bgp::MockAnnouncer::new();

        let error = check_vpn_startup(&config, "pop", &speaker, &repo)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("scope TRANSIT"), "{error}");

        let stored = repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.is_active());
        assert_eq!(stored.match_criteria, mitigation.match_criteria);
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert!(speaker.list_active().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn startup_refuses_a_pending_flow_spec_after_rt_change() {
        let config = config();
        let repo = crate::db::mock::MockRepository::new();
        let speaker = crate::bgp::MockAnnouncer::new();
        let identity = config.resolve_scope("TRANSIT").unwrap().unwrap().identity;
        let rule = FlowSpecRule::new(
            FlowSpecNlri {
                scope: Some(identity),
                dst_prefix: "192.0.2.1/32".into(),
                ..Default::default()
            },
            FlowSpecAction::discard(),
        )
        .with_route_targets(vec!["64500:778".into()]);
        repo.insert_withdrawal_for_test(WithdrawalRequest {
            operation_id: uuid::Uuid::new_v4(),
            mitigation_id: uuid::Uuid::new_v4(),
            pop: "pop".into(),
            nlri_hash: rule.nlri_hash(),
            rule_kind: "flowspec".into(),
            rule_json: serde_json::to_string(&rule).unwrap(),
            mitigation_updated_at: chrono::Utc::now(),
            terminal_status: "withdrawn".into(),
            speaker_delete_required: true,
            actor_type: "operator".into(),
            actor: "test".into(),
            reason: "test".into(),
            requested_at: chrono::Utc::now(),
            completed_at: None,
            target_id: None,
            detector_source: None,
        });
        assert!(
            check_vpn_startup(&config, "pop", &speaker, &repo)
                .await
                .is_err()
        );
    }
}
