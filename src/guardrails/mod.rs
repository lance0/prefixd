mod source_only;
pub(crate) use source_only::{source_only_policy, validate_source_only};

mod blackhole;

pub use blackhole::{
    BlackholeAdmission, UNTRACKED_AT_ADMISSION, admit_blackhole, check_blackhole_playbooks,
    check_blackhole_startup, check_detector_source, check_lease_startup,
    check_lease_startup_snapshot, detector_unleased, extend_blackhole,
};
pub(crate) use blackhole::{
    admit_manual_blackhole, blackhole_playbook_errors, check_blackhole_target,
    check_intent as check_blackhole_intent, check_upstream_ttl, select_upstreams,
};

use std::net::IpAddr;

use crate::config::{GuardrailsConfig, QuotasConfig, TimersConfig};
use crate::db::RepositoryTrait;
use crate::domain::{
    ActionType, FlowSpecAction, FlowSpecNlri, MatchCriteria, Mitigation, MitigationIntent,
};
use crate::error::{GuardrailError, PrefixdError, Result};

/// Refuse a detector prefix event unless the feature and its source allowlist
/// are both configured. Host events never call this.
pub fn check_detector_prefix(config: &GuardrailsConfig, source: &str) -> Result<()> {
    if !config.allow_detector_prefix {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::DetectorPrefixNotAllowed,
        ));
    }
    if !config
        .detector_prefix_sources
        .iter()
        .any(|allowed| allowed == source)
    {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::DetectorPrefixSourceNotAllowed {
                source_name: source.into(),
            },
        ));
    }
    Ok(())
}

/// A detector prefix rule needs a destination port unless it polices UDP by
/// protocol alone or by reflector source ports (ADR 033): no prefix discard
/// without a destination port, no portless TCP police and no fragment match.
pub fn check_prefix_l4(action_type: ActionType, criteria: &MatchCriteria) -> Result<()> {
    let portless_ok = action_type == ActionType::Police
        && criteria.protocol == Some(17)
        && criteria.fragment.is_none();
    if criteria.dst_ports.is_empty() && !portless_ok {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::PrefixMatchRequiresPorts,
        ));
    }
    Ok(())
}

/// Detectors cannot create or prolong a discard of an entire TCP/UDP protocol.
pub(crate) fn check_detector_discard_scope(
    action_type: ActionType,
    criteria: &MatchCriteria,
) -> Result<()> {
    if action_type == ActionType::Discard
        && matches!(criteria.protocol, Some(6 | 17))
        && matches_whole_protocol(criteria)
    {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::DestinationPortsRequired,
        ));
    }
    Ok(())
}

/// Beside `check_detector_discard_scope`, a detector cannot prolong an operator's
/// discard of all traffic (ADR 012). It can extend the one that a playbook made.
/// A rule without a readable policy decision counts as an operator's.
pub(crate) fn check_detector_extension_scope(rule: &Mitigation) -> Result<()> {
    if rule.action_type == ActionType::Discard
        && rule.match_criteria.protocol.is_none()
        && matches_whole_protocol(&rule.match_criteria)
        && rule.policy_record().is_none()
    {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::DestinationPortsRequired,
        ));
    }
    check_detector_discard_scope(rule.action_type, &rule.match_criteria)
}

/// Whether nothing narrows the match beside its destination and protocol.
fn matches_whole_protocol(criteria: &MatchCriteria) -> bool {
    criteria.dst_ports.is_empty()
        && criteria.src_ports.is_empty()
        && criteria.src_prefix.is_none()
        && criteria.fragment.is_none()
        && criteria.packet_length.is_none()
        && criteria.tcp_flags.is_none()
        && criteria.icmp_type.is_none()
        && criteria.icmp_code.is_none()
}

pub(crate) fn validate_total_lifetime(
    lifetime: jiff::SignedDuration,
    max_seconds: Option<u32>,
) -> Result<()> {
    if let Some(max_seconds) = max_seconds
        && lifetime > jiff::SignedDuration::from_secs(max_seconds.into())
    {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::LifetimeCapExceeded { max_seconds },
        ));
    }
    Ok(())
}

pub(crate) struct TtlBounds {
    min: u32,
    max: u32,
}

impl TtlBounds {
    pub(crate) fn from_timers(timers: &TimersConfig) -> Self {
        Self {
            min: timers.min_ttl_seconds,
            max: timers.max_ttl_seconds,
        }
    }

    pub(crate) fn validate(&self, ttl: u32) -> Result<()> {
        if ttl > 0 && (ttl < self.min || ttl > self.max) {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::TtlOutOfBounds {
                    ttl,
                    min: self.min,
                    max: self.max,
                },
            ));
        }
        Ok(())
    }
}

pub struct Guardrails {
    config: GuardrailsConfig,
    quotas: QuotasConfig,
    ttl: TtlBounds,
}

impl Guardrails {
    pub fn with_timers(
        config: GuardrailsConfig,
        quotas: QuotasConfig,
        timers: &TimersConfig,
    ) -> Self {
        Self {
            ttl: TtlBounds::from_timers(timers),
            config,
            quotas,
        }
    }

    pub async fn validate(
        &self,
        intent: &MitigationIntent,
        repo: &dyn RepositoryTrait,
        is_safelisted: bool,
    ) -> Result<()> {
        self.validate_rule(intent, is_safelisted)?;
        self.validate_quotas(intent, repo).await
    }

    /// Pure admission checks reused when an operator increases an existing rule's
    /// exposure. Quota and new-admission accounting belong to creation alone.
    pub fn validate_rule(&self, intent: &MitigationIntent, is_safelisted: bool) -> Result<()> {
        (FlowSpecAction {
            dscp: intent.action_params.dscp,
            action_type: intent.action_type,
            rate_bps: intent.action_params.rate_bps,
        })
        .validate()
        .map_err(|error| PrefixdError::GuardrailViolation(GuardrailError::InvalidAction(error)))?;
        if intent.action_type == crate::domain::ActionType::Mark
            && (intent.match_criteria.scope.is_none()
                || intent.match_criteria.dst_prefix.is_empty())
        {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::InvalidAction(
                    crate::domain::FlowSpecActionError::MarkRequiresVpnDestination,
                ),
            ));
        }

        // Check safelist
        if is_safelisted {
            let ip = if intent.match_criteria.dst_prefix.is_empty() {
                intent.match_criteria.src_prefix.as_deref().unwrap_or("")
            } else {
                &intent.match_criteria.dst_prefix
            };
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::Safelisted { ip: ip.into() },
            ));
        }

        // Check TTL
        self.validate_ttl(intent.ttl_seconds)?;

        // Check prefix length
        if !intent.match_criteria.dst_prefix.is_empty() {
            self.validate_prefix_length(&intent.match_criteria)?;
        }

        // Check port count
        self.validate_port_count(&intent.match_criteria)?;

        // Check ADR 028 match invariants and opt-ins
        self.validate_match(&intent.match_criteria)?;

        Ok(())
    }

    fn validate_ttl(&self, ttl: u32) -> Result<()> {
        if self.config.require_ttl && ttl == 0 {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::TtlRequired,
            ));
        }

        self.ttl.validate(ttl)
    }

    pub(crate) fn validate_remaining_ttl(&self, remaining: jiff::SignedDuration) -> Result<()> {
        if remaining <= jiff::SignedDuration::ZERO
            || remaining < jiff::SignedDuration::from_secs(self.ttl.min.into())
            || remaining > jiff::SignedDuration::from_secs(self.ttl.max.into())
        {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::TtlOutOfBounds {
                    ttl: u32::try_from(remaining.as_secs()).unwrap_or_default(),
                    min: self.ttl.min,
                    max: self.ttl.max,
                },
            ));
        }
        Ok(())
    }

    fn validate_prefix_length(&self, criteria: &MatchCriteria) -> Result<()> {
        // Use proper IP address parsing instead of contains(':') heuristic
        // This correctly handles IPv4-mapped IPv6 and invalid strings
        let is_v6 = criteria
            .dst_prefix
            .split('/')
            .next()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .map(|addr| addr.is_ipv6())
            .unwrap_or(false);
        let prefix_len = extract_prefix_length(&criteria.dst_prefix, is_v6);

        // Use IPv6-specific limits if configured, otherwise default to /128
        let (min, max) = if is_v6 {
            (
                self.config.dst_prefix_minlen_v6.unwrap_or(128),
                self.config.dst_prefix_maxlen_v6.unwrap_or(128),
            )
        } else {
            (self.config.dst_prefix_minlen, self.config.dst_prefix_maxlen)
        };

        if prefix_len < min || prefix_len > max {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::PrefixLengthViolation {
                    len: prefix_len,
                    min,
                    max,
                },
            ));
        }

        Ok(())
    }

    /// `max_ports` caps each port list separately (ADR 028), refusing rather than
    /// truncating. Source ports count once each, as the encoders see them.
    fn validate_port_count(&self, criteria: &MatchCriteria) -> Result<()> {
        let max = self.config.max_ports;
        if criteria.dst_ports.len() > max {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::TooManyPorts {
                    count: criteria.dst_ports.len(),
                    max,
                },
            ));
        }
        let count = crate::domain::canonical_ports(&criteria.src_ports).len();
        if count > max {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::TooManySourcePorts { count, max },
            ));
        }
        Ok(())
    }

    /// Match invariants, then the source-prefix, fragment, packet-length and TCP flags opt-ins.
    /// Mode-independent, so dry run refuses exactly as enforced mode does.
    fn validate_match(&self, criteria: &MatchCriteria) -> Result<()> {
        let refuse = |error| Err(PrefixdError::GuardrailViolation(error));
        if let Err(reason) = FlowSpecNlri::from(criteria).validate() {
            return refuse(GuardrailError::InvalidMatch { reason });
        }
        if criteria.src_prefix.is_some() && !self.config.allow_src_prefix_match {
            return refuse(GuardrailError::SrcPrefixNotAllowed);
        }
        if criteria.fragment.is_some() && !self.config.allow_fragment_match {
            return refuse(GuardrailError::FragmentMatchNotAllowed);
        }
        if criteria.packet_length.is_some() && !self.config.allow_packet_length_match {
            return refuse(GuardrailError::PacketLengthMatchNotAllowed);
        }
        if criteria.tcp_flags.is_some() && !self.config.allow_tcp_flags_match {
            return refuse(GuardrailError::TcpFlagsMatchNotAllowed);
        }
        if (criteria.icmp_type.is_some() || criteria.icmp_code.is_some())
            && !self.config.allow_icmp_type_code_match
        {
            return refuse(GuardrailError::IcmpTypeCodeMatchNotAllowed);
        }
        Ok(())
    }

    /// The separate detector prefix budget (ADR 033). Detector admission alone
    /// calls this; manual CIDRs neither check nor consume it.
    pub async fn validate_detector_prefix_quota(
        &self,
        intent: &MitigationIntent,
        repo: &dyn RepositoryTrait,
    ) -> Result<()> {
        let Some(cid) = &intent.customer_id else {
            return Ok(());
        };
        if !crate::domain::is_prefix_destination(&intent.match_criteria.dst_prefix) {
            return Ok(());
        }
        self.check_prefix_count(repo.count_active_detector_prefix_by_customer(cid).await?)
    }

    pub(crate) fn check_prefix_count(&self, current: u32) -> Result<()> {
        let max = self.quotas.max_active_prefix_per_customer;
        check_quota("prefix_customer", current, max)
    }

    async fn validate_quotas(
        &self,
        intent: &MitigationIntent,
        repo: &dyn RepositoryTrait,
    ) -> Result<()> {
        // Customer quota
        if let Some(ref cid) = intent.customer_id {
            let count = repo.count_active_flowspec_by_customer(cid).await?;
            check_quota("customer", count, self.quotas.max_active_per_customer)?;
        }

        // POP quota
        let pop_count = repo.count_active_flowspec_by_pop(&intent.pop).await?;
        check_quota("pop", pop_count, self.quotas.max_active_per_pop)?;

        // Global quota
        let global_count = repo.count_active_flowspec_global().await?;
        check_quota("global", global_count, self.quotas.max_active_global)
    }

    /// The comparisons of [`Self::validate`] on counts read once for many rules.
    pub(crate) fn check_counts(&self, customer: Option<u32>, pop: u32, global: u32) -> Result<()> {
        if let Some(customer) = customer {
            check_quota("customer", customer, self.quotas.max_active_per_customer)?;
        }
        check_quota("pop", pop, self.quotas.max_active_per_pop)?;
        check_quota("global", global, self.quotas.max_active_global)
    }
}

fn check_quota(quota_type: &str, current: u32, max: u32) -> Result<()> {
    if current >= max {
        return Err(PrefixdError::GuardrailViolation(
            GuardrailError::QuotaExceeded {
                quota_type: quota_type.into(),
                current,
                max,
            },
        ));
    }
    Ok(())
}

fn extract_prefix_length(prefix: &str, is_v6: bool) -> u8 {
    let default = if is_v6 { 128 } else { 32 };
    prefix
        .split('/')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn action_validation_precedes_admission() {
        use crate::domain::{ActionParams, ActionType};
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);
        let repo = crate::db::MockRepository::new();
        let mut intent = MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test".into(),
            match_criteria: MatchCriteria {
                dst_prefix: "192.0.2.1/32".into(),
                protocol: None,
                dst_ports: vec![],
                ..Default::default()
            },
            action_type: ActionType::Police,
            action_params: ActionParams::default(),
            ttl_seconds: 60,
            reason: "action validation".into(),

            unban_hold_seconds: 0,
        };
        for rate in [None, Some(0), Some(16_777_217), Some(u64::MAX)] {
            intent.action_params.rate_bps = rate;
            assert!(matches!(
                guardrails.validate(&intent, &repo, false).await,
                Err(PrefixdError::GuardrailViolation(
                    GuardrailError::InvalidAction(_)
                ))
            ));
        }
        for rate in [1, 7, 8, 9, 1_000_000] {
            intent.action_params.rate_bps = Some(rate);
            guardrails.validate(&intent, &repo, false).await.unwrap();
        }
        intent.action_type = ActionType::Discard;
        assert!(matches!(
            guardrails.validate(&intent, &repo, false).await,
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::InvalidAction(_)
            ))
        ));
        intent.action_params.rate_bps = None;
        guardrails.validate(&intent, &repo, false).await.unwrap();
    }

    fn intent_for(match_criteria: MatchCriteria) -> MitigationIntent {
        use crate::domain::{ActionParams, ActionType};
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test".into(),
            match_criteria,
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 60,
            unban_hold_seconds: 0,
            reason: "amplification guardrails".into(),
        }
    }

    /// ADR 012 by hand: `R` is refused, `-` allowed. A policer is never refused.
    #[test]
    fn detector_discard_scope_per_protocol_and_match_component() {
        use crate::domain::{
            AttackVector, FragmentMatch, PacketLengthRange, StoredPolicyDecision, TcpFlag,
            TcpFlagsMatch,
        };
        let narrow: [fn(&mut MatchCriteria); 7] = [
            |_| {},
            |m| m.dst_ports = vec![80],
            |m| m.src_ports = vec![53],
            |m| m.src_prefix = Some("198.51.100.0/24".into()),
            |m| m.fragment = Some(FragmentMatch::NonFirst),
            |m| m.packet_length = Some(PacketLengthRange { min: 100, max: 200 }),
            |m| {
                m.tcp_flags = Some(TcpFlagsMatch {
                    set: [TcpFlag::Syn].into(),
                    not_set: Default::default(),
                })
            },
        ];
        let made_by_playbook = StoredPolicyDecision::Recorded(Box::new(
            serde_json::from_value(serde_json::json!({
                "version": "v1",
                "selection": {
                    "playbook": "any", "step_index": 0, "rule_index": null, "chunk_index": 0,
                    "original_vector": "unknown", "effective_vector": "unknown",
                    "fallback_reason": null
                },
                "correlation": {"status": "disabled"}
            }))
            .unwrap(),
        ));
        let unreadable = StoredPolicyDecision::Unreadable(serde_json::json!({"version": "v9"}));
        // Columns: nothing else, destination ports, source ports, source prefix,
        // fragment, packet length, TCP flags.
        for (protocol, create, extend_manual, extend_own) in [
            (None, "-------", "R------", "-------"),
            (Some(1), "-------", "-------", "-------"),
            (Some(6), "R------", "R------", "R------"),
            (Some(17), "R------", "R------", "R------"),
            (Some(58), "-------", "-------", "-------"),
        ] {
            let seen = |verdict: &dyn Fn(MatchCriteria) -> Result<()>| -> String {
                narrow
                    .iter()
                    .map(|narrow| {
                        let mut criteria = MatchCriteria {
                            dst_prefix: "192.0.2.1/32".into(),
                            protocol,
                            ..Default::default()
                        };
                        narrow(&mut criteria);
                        match verdict(criteria) {
                            Ok(()) => '-',
                            Err(PrefixdError::GuardrailViolation(
                                GuardrailError::DestinationPortsRequired,
                            )) => 'R',
                            Err(error) => panic!("{error}"),
                        }
                    })
                    .collect()
            };
            let extend = |action, decision: Option<&StoredPolicyDecision>| {
                seen(&|criteria| {
                    let mut rule = Mitigation::from_intent(
                        intent_for(criteria),
                        "192.0.2.1".into(),
                        AttackVector::Unknown,
                    );
                    rule.action_type = action;
                    rule.policy_decision = decision.cloned();
                    check_detector_extension_scope(&rule)
                })
            };
            use ActionType::{Discard, Police};
            let created = |action| seen(&|m| check_detector_discard_scope(action, &m));
            assert_eq!(created(Discard), create, "{protocol:?}");
            assert_eq!(extend(Discard, None), extend_manual, "{protocol:?}");
            let unread = extend(Discard, Some(&unreadable));
            assert_eq!(unread, extend_manual, "{protocol:?}");
            let own = extend(Discard, Some(&made_by_playbook));
            assert_eq!(own, extend_own, "{protocol:?}");
            assert_eq!(created(Police), "-------");
            assert_eq!(extend(Police, None), "-------");
        }
    }

    fn udp(src_ports: Vec<u16>) -> MatchCriteria {
        MatchCriteria {
            dst_prefix: "192.0.2.1/32".into(),
            protocol: Some(17),
            src_ports,
            ..Default::default()
        }
    }

    async fn check(config: &GuardrailsConfig, criteria: MatchCriteria) -> Result<()> {
        let (_, quotas) = test_config();
        test_guardrails(config.clone(), quotas)
            .validate(
                &intent_for(criteria),
                &crate::db::MockRepository::new(),
                false,
            )
            .await
    }

    fn refused(result: Result<()>) -> GuardrailError {
        match result {
            Err(PrefixdError::GuardrailViolation(error)) => error,
            other => panic!("expected a guardrail refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn source_prefix_match_needs_explicit_opt_in_for_both_families() {
        let (mut config, _) = test_config();
        for (destination, source) in [
            ("192.0.2.1/32", "0.0.0.0/0"),
            ("2001:db8::1/128", "2001:db8:1::/48"),
        ] {
            let criteria = MatchCriteria {
                dst_prefix: destination.into(),
                src_prefix: Some(source.into()),
                protocol: Some(6),
                ..Default::default()
            };
            config.allow_src_prefix_match = false;
            assert!(matches!(
                refused(check(&config, criteria.clone()).await),
                GuardrailError::SrcPrefixNotAllowed
            ));
            config.allow_src_prefix_match = true;
            check(&config, criteria).await.unwrap();
        }
    }

    #[tokio::test]
    async fn fragment_match_needs_allow_fragment_match() {
        use crate::domain::FragmentMatch;
        let (mut config, _) = test_config();
        for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
            let criteria = MatchCriteria {
                dst_prefix: prefix.into(),
                fragment: Some(FragmentMatch::NonFirst),
                ..udp(vec![])
            };
            config.allow_fragment_match = false;
            assert!(matches!(
                refused(check(&config, criteria.clone()).await),
                GuardrailError::FragmentMatchNotAllowed
            ));
            config.allow_fragment_match = true;
            check(&config, criteria).await.unwrap();
        }
    }

    #[tokio::test]
    async fn packet_length_match_needs_allow_packet_length_match() {
        use crate::domain::PacketLengthRange;
        let (mut config, _) = test_config();
        let criteria = MatchCriteria {
            packet_length: Some(PacketLengthRange {
                min: 468,
                max: 65535,
            }),
            ..udp(vec![123])
        };
        assert!(matches!(
            refused(check(&config, criteria.clone()).await),
            GuardrailError::PacketLengthMatchNotAllowed
        ));
        // Enabling the other flag does not admit it.
        config.allow_fragment_match = true;
        assert!(matches!(
            refused(check(&config, criteria.clone()).await),
            GuardrailError::PacketLengthMatchNotAllowed
        ));
        config.allow_packet_length_match = true;
        check(&config, criteria).await.unwrap();
    }

    #[tokio::test]
    async fn tcp_flags_match_needs_opt_in_and_tcp() {
        let (mut config, _) = test_config();
        for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
            let criteria: MatchCriteria = serde_json::from_value(serde_json::json!({
                "dst_prefix": prefix, "protocol": 6, "dst_ports": [],
                "tcp_flags": {"set": ["syn"], "not_set": ["ack"]}
            }))
            .unwrap();
            config.allow_tcp_flags_match = false;
            assert!(matches!(
                refused(check(&config, criteria.clone()).await),
                GuardrailError::TcpFlagsMatchNotAllowed
            ));
            config.allow_tcp_flags_match = true;
            check(&config, criteria.clone()).await.unwrap();
            // The opt-in never admits flags on another protocol.
            let udp = MatchCriteria {
                protocol: Some(17),
                ..criteria
            };
            assert!(matches!(
                refused(check(&config, udp).await),
                GuardrailError::InvalidMatch {
                    reason: crate::domain::FlowSpecMatchError::TcpFlagsRequireTcp
                }
            ));
        }
    }

    #[tokio::test]
    async fn icmp_type_code_match_needs_opt_in_protocol_family_and_no_conflicts() {
        use crate::domain::FlowSpecMatchError;
        let (mut config, _) = test_config();
        for (prefix, protocol, icmp_type, icmp_code) in [
            ("192.0.2.1/32", 1, 0, None),
            ("192.0.2.1/32", 1, 8, Some(0)),
            ("2001:db8::1/128", 58, 128, Some(0)),
        ] {
            let criteria = MatchCriteria {
                dst_prefix: prefix.into(),
                protocol: Some(protocol),
                icmp_type: Some(icmp_type),
                icmp_code,
                ..Default::default()
            };
            config.allow_icmp_type_code_match = false;
            assert!(matches!(
                refused(check(&config, criteria.clone()).await),
                GuardrailError::IcmpTypeCodeMatchNotAllowed
            ));
            config.allow_tcp_flags_match = true;
            assert!(matches!(
                refused(check(&config, criteria.clone()).await),
                GuardrailError::IcmpTypeCodeMatchNotAllowed
            ));
            config.allow_icmp_type_code_match = true;
            check(&config, criteria).await.unwrap();
        }
        let ipv4 = |icmp_type: Option<u8>, icmp_code| MatchCriteria {
            dst_prefix: "192.0.2.1/32".into(),
            protocol: Some(1),
            icmp_type,
            icmp_code,
            ..Default::default()
        };
        for (criteria, expected) in [
            (
                ipv4(None, Some(0)),
                FlowSpecMatchError::IcmpCodeRequiresType,
            ),
            (
                MatchCriteria {
                    protocol: Some(17),
                    ..ipv4(Some(8), None)
                },
                FlowSpecMatchError::IcmpRequiresProtocol,
            ),
            (
                MatchCriteria {
                    protocol: Some(58),
                    ..ipv4(Some(8), None)
                },
                FlowSpecMatchError::IcmpRequiresProtocol,
            ),
            (
                MatchCriteria {
                    dst_prefix: "2001:db8::1/128".into(),
                    protocol: Some(1),
                    ..ipv4(Some(8), None)
                },
                FlowSpecMatchError::IcmpRequiresProtocol,
            ),
            (
                MatchCriteria {
                    dst_ports: vec![80],
                    ..ipv4(Some(8), None)
                },
                FlowSpecMatchError::IcmpWithOtherMatch("destination ports"),
            ),
            (
                MatchCriteria {
                    src_ports: vec![53],
                    ..ipv4(Some(8), None)
                },
                FlowSpecMatchError::IcmpWithOtherMatch("source ports"),
            ),
            (
                MatchCriteria {
                    fragment: Some(crate::domain::FragmentMatch::NonFirst),
                    ..ipv4(Some(8), None)
                },
                FlowSpecMatchError::IcmpWithOtherMatch("fragment match"),
            ),
            (
                MatchCriteria {
                    packet_length: Some(crate::domain::PacketLengthRange { min: 100, max: 200 }),
                    ..ipv4(Some(8), None)
                },
                FlowSpecMatchError::IcmpWithOtherMatch("packet length"),
            ),
        ] {
            let error = refused(check(&config, criteria).await);
            assert!(
                matches!(
                    error,
                    GuardrailError::InvalidMatch { ref reason } if *reason == expected
                ),
                "{expected:?}: {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn max_ports_caps_each_port_list_separately() {
        // At the shipped default: FRR resets the session on a component with
        // more than five values.
        let (mut config, _) = test_config();
        config.max_ports = crate::config::parse_yaml::<GuardrailsConfig>("{}")
            .unwrap()
            .max_ports;
        // Five per list passes, ten in total.
        let full = MatchCriteria {
            dst_ports: (1..=5).collect(),
            ..udp((11..=15).collect())
        };
        check(&config, full.clone()).await.unwrap();
        assert!(matches!(
            refused(check(&config, udp((11..=16).collect())).await),
            GuardrailError::TooManySourcePorts { count: 6, max: 5 }
        ));
        assert!(matches!(
            refused(
                check(
                    &config,
                    MatchCriteria {
                        dst_ports: (1..=6).collect(),
                        ..full.clone()
                    }
                )
                .await
            ),
            GuardrailError::TooManyPorts { count: 6, max: 5 }
        ));
        // Duplicates count once, as the encoders see them.
        check(&config, udp([53; 6].into())).await.unwrap();
    }

    #[tokio::test]
    async fn match_invariants_run_in_the_guardrail_path() {
        use crate::domain::{FlowSpecMatchError, FragmentMatch, PacketLengthRange};
        // Every opt-in on and wide prefix bounds, so only the invariants refuse.
        let (config, _) = relaxed_config();
        let length = |min, max| Some(PacketLengthRange { min, max });
        for (criteria, expected) in [
            (
                MatchCriteria {
                    protocol: Some(6),
                    ..udp(vec![123])
                },
                FlowSpecMatchError::RequiresUdp,
            ),
            (
                MatchCriteria {
                    fragment: Some(FragmentMatch::NonFirst),
                    ..udp(vec![123])
                },
                FlowSpecMatchError::SourcePortsWithFragment,
            ),
            (
                MatchCriteria {
                    packet_length: length(468, 1500),
                    ..udp(vec![])
                },
                FlowSpecMatchError::PacketLengthWithoutSourcePorts,
            ),
            (
                MatchCriteria {
                    packet_length: length(28, 1500),
                    ..udp(vec![123])
                },
                FlowSpecMatchError::InvalidPacketLength {
                    min: 28,
                    max: 1500,
                    floor: 28,
                },
            ),
            (
                MatchCriteria {
                    dst_prefix: "192.0.2.1/24".into(),
                    ..udp(vec![123])
                },
                FlowSpecMatchError::InvalidDestinationPrefix,
            ),
        ] {
            assert!(
                matches!(
                    refused(check(&config, criteria.clone()).await),
                    GuardrailError::InvalidMatch { ref reason } if *reason == expected
                ),
                "{criteria:?}"
            );
        }
        // Controls: the well-formed shapes pass.
        check(&config, udp(vec![123])).await.unwrap();
        check(
            &config,
            MatchCriteria {
                packet_length: length(29, 1500),
                ..udp(vec![123])
            },
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rules_without_new_components_are_unaffected() {
        // Shipped defaults: both opt-ins off. Legacy shapes pass as before.
        let (config, _) = test_config();
        for (protocol, dst_ports) in [
            (Some(17), (1..=8).collect()),
            (Some(6), vec![80, 443]),
            (None, vec![]),
        ] {
            check(
                &config,
                MatchCriteria {
                    dst_prefix: "192.0.2.1/32".into(),
                    protocol,
                    dst_ports,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        // A legacy /24 under relaxed bounds is not held to the extended host-prefix invariant.
        let (relaxed, _) = relaxed_config();
        check(
            &relaxed,
            MatchCriteria {
                dst_prefix: "192.0.2.0/24".into(),
                protocol: Some(6),
                dst_ports: vec![80],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }

    /// The detector prefix budget is per customer and only for prefix
    /// destinations; a host or customerless intent never consumes it.
    #[tokio::test]
    async fn detector_prefix_quota_counts_only_customer_prefix_intent() {
        use crate::domain::{ActionParams, ActionType, AttackEvent, AttackVector, Mitigation};
        let (config, mut quotas) = test_config();
        quotas.max_active_prefix_per_customer = 1;
        let guardrails = test_guardrails(config, quotas);
        let repo = crate::db::MockRepository::new();
        let intent = |customer: Option<&str>, prefix: &str| MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: customer.map(Into::into),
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
        };
        let quota = |result: Result<()>| {
            matches!(result, Err(PrefixdError::GuardrailViolation(
                GuardrailError::QuotaExceeded { quota_type, current: 1, max: 1 }
            )) if quota_type == "prefix_customer")
        };
        let first = intent(Some("cust_a"), "203.0.113.0/24");
        guardrails
            .validate_detector_prefix_quota(&first, &repo)
            .await
            .unwrap();
        repo.insert_event(&AttackEvent {
            event_id: first.event_id,
            external_event_id: None,
            source: "fastnetmon".into(),
            event_timestamp: jiff::Timestamp::now(),
            ingested_at: jiff::Timestamp::now(),
            victim_ip: "203.0.113.0/24".into(),
            vector: "udp_flood".into(),
            protocol: Some(17),
            bps: None,
            pps: None,
            top_dst_ports_json: "[53]".into(),
            top_src_ports_json: None,
            confidence: None,
            action: "ban".into(),
            raw_details: None,
            outcome: Default::default(),
            ban_admission_pop: None,
            attack_mode: None,
            customer_id: None,
            sent_bps: None,
            sent_pps: None,
        })
        .await
        .unwrap();
        let mut held = Mitigation::from_intent(
            first.clone(),
            "203.0.113.0/24".into(),
            AttackVector::UdpFlood,
        );
        held.activate();
        repo.insert_mitigation(&held).await.unwrap();
        assert!(quota(
            guardrails
                .validate_detector_prefix_quota(&intent(Some("cust_a"), "203.0.113.128/25"), &repo)
                .await
        ));
        for free in [
            intent(Some("cust_b"), "203.0.113.0/24"),
            intent(Some("cust_a"), "203.0.113.7/32"),
            intent(None, "203.0.113.0/24"),
        ] {
            guardrails
                .validate_detector_prefix_quota(&free, &repo)
                .await
                .unwrap();
        }
    }

    fn test_guardrails(config: GuardrailsConfig, quotas: QuotasConfig) -> Guardrails {
        let timers: TimersConfig = crate::config::parse_yaml("{}").unwrap();
        Guardrails::with_timers(config, quotas, &timers)
    }

    fn test_config() -> (GuardrailsConfig, QuotasConfig) {
        (
            GuardrailsConfig {
                require_ttl: true,
                max_lifetime_seconds: None,
                dst_prefix_minlen: 32,
                dst_prefix_maxlen: 32,
                dst_prefix_minlen_v6: None,
                dst_prefix_maxlen_v6: None,
                max_ports: 8,
                allow_src_prefix_match: false,
                allow_tcp_flags_match: false,
                allow_icmp_type_code_match: false,
                allow_fragment_match: false,
                allow_packet_length_match: false,
                allow_detector_prefix: false,
                detector_prefix_sources: Vec::new(),
            },
            QuotasConfig {
                source_only_limit: None,
                max_active_per_customer: 5,
                max_active_per_pop: 200,
                max_active_global: 500,
                max_new_per_minute: 30,
                max_announcements_per_peer: 100,
                max_active_prefix_per_customer: 5,
            },
        )
    }

    #[test]
    fn prefix_l4_allows_portless_udp_police_only() {
        let criteria = |protocol, ports: &[u16]| MatchCriteria {
            dst_prefix: "203.0.113.0/24".into(),
            protocol: Some(protocol),
            dst_ports: ports.to_vec(),
            ..Default::default()
        };
        assert!(check_prefix_l4(ActionType::Police, &criteria(17, &[])).is_ok());
        for (action, protocol) in [
            (ActionType::Police, 6),
            (ActionType::Discard, 17),
            (ActionType::Discard, 6),
        ] {
            assert!(matches!(
                check_prefix_l4(action, &criteria(protocol, &[])),
                Err(PrefixdError::GuardrailViolation(
                    GuardrailError::PrefixMatchRequiresPorts
                ))
            ));
            assert!(check_prefix_l4(action, &criteria(protocol, &[53])).is_ok());
        }
    }

    /// Source ports narrow UDP prefix police but never permit a prefix discard,
    /// and a fragment match is not a port (ADR 033 source-port amendment).
    #[test]
    fn prefix_l4_source_ports_permit_police_only() {
        let reflected = MatchCriteria {
            dst_prefix: "203.0.113.0/24".into(),
            protocol: Some(17),
            src_ports: vec![53, 123],
            ..Default::default()
        };
        assert!(check_prefix_l4(ActionType::Police, &reflected).is_ok());
        let fragments = MatchCriteria {
            src_ports: Vec::new(),
            fragment: Some(crate::domain::FragmentMatch::NonFirst),
            ..reflected.clone()
        };
        for (action, criteria) in [
            (ActionType::Discard, &reflected),
            (ActionType::Police, &fragments),
            (ActionType::Discard, &fragments),
        ] {
            assert!(
                matches!(
                    check_prefix_l4(action, criteria),
                    Err(PrefixdError::GuardrailViolation(
                        GuardrailError::PrefixMatchRequiresPorts
                    ))
                ),
                "{action} {criteria:?}"
            );
        }
    }

    #[test]
    fn detector_prefix_requires_both_the_flag_and_an_exact_source_allowlist() {
        let (mut config, _) = test_config();
        assert!(matches!(
            check_detector_prefix(&config, "fastnetmon"),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::DetectorPrefixNotAllowed
            ))
        ));
        config.allow_detector_prefix = true;
        assert!(matches!(
            check_detector_prefix(&config, "fastnetmon"),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::DetectorPrefixSourceNotAllowed { .. }
            ))
        ));
        config.detector_prefix_sources = vec!["fastnetmon".into()];
        assert!(check_detector_prefix(&config, "fastnetmon").is_ok());
        assert!(matches!(
            check_detector_prefix(&config, "other"),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::DetectorPrefixSourceNotAllowed { .. }
            ))
        ));
    }

    #[test]
    fn remaining_lifetime_respects_precise_ttl_boundaries() {
        use jiff::SignedDuration;
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);
        for remaining in [
            SignedDuration::from_secs(30),
            SignedDuration::from_secs(1800),
        ] {
            assert!(guardrails.validate_remaining_ttl(remaining).is_ok());
        }
        for remaining in [
            SignedDuration::from_secs(-1),
            SignedDuration::ZERO,
            SignedDuration::from_secs(30) - SignedDuration::from_nanos(1),
            SignedDuration::from_secs(1800) + SignedDuration::from_nanos(1),
        ] {
            assert!(matches!(
                guardrails.validate_remaining_ttl(remaining),
                Err(PrefixdError::GuardrailViolation(
                    GuardrailError::TtlOutOfBounds { .. }
                ))
            ));
        }
    }

    #[test]
    fn total_lifetime_cap_is_optional_and_has_a_precise_boundary() {
        use jiff::SignedDuration;
        assert!(validate_total_lifetime(SignedDuration::from_secs(600), Some(600)).is_ok());
        assert!(matches!(
            validate_total_lifetime(
                SignedDuration::from_secs(600) + SignedDuration::from_nanos(1),
                Some(600)
            ),
            Err(PrefixdError::GuardrailViolation(
                GuardrailError::LifetimeCapExceeded { max_seconds: 600 }
            ))
        ));
        assert!(validate_total_lifetime(SignedDuration::from_hours(24 * 365), None).is_ok());
    }

    fn relaxed_config() -> (GuardrailsConfig, QuotasConfig) {
        (
            GuardrailsConfig {
                require_ttl: false,
                max_lifetime_seconds: None,
                dst_prefix_minlen: 24,
                dst_prefix_maxlen: 32,
                dst_prefix_minlen_v6: Some(64),
                dst_prefix_maxlen_v6: Some(128),
                max_ports: 16,
                allow_src_prefix_match: true,
                allow_tcp_flags_match: true,
                allow_icmp_type_code_match: true,
                allow_fragment_match: true,
                allow_packet_length_match: true,
                allow_detector_prefix: false,
                detector_prefix_sources: Vec::new(),
            },
            QuotasConfig {
                source_only_limit: None,
                max_active_per_customer: 100,
                max_active_per_pop: 1000,
                max_active_global: 5000,
                max_new_per_minute: 100,
                max_announcements_per_peer: 500,
                max_active_prefix_per_customer: 5,
            },
        )
    }

    // ==========================================================================
    // Prefix Length Extraction Tests
    // ==========================================================================

    #[test]
    fn test_prefix_length_extraction_ipv4() {
        assert_eq!(extract_prefix_length("192.168.1.1/32", false), 32);
        assert_eq!(extract_prefix_length("192.168.1.0/24", false), 24);
        assert_eq!(extract_prefix_length("10.0.0.0/8", false), 8);
        assert_eq!(extract_prefix_length("0.0.0.0/0", false), 0);
    }

    #[test]
    fn test_prefix_length_extraction_ipv4_no_cidr() {
        // Should default to /32 for IPv4
        assert_eq!(extract_prefix_length("192.168.1.1", false), 32);
        assert_eq!(extract_prefix_length("10.0.0.1", false), 32);
    }

    #[test]
    fn test_prefix_length_extraction_ipv6() {
        assert_eq!(extract_prefix_length("2001:db8::1/128", true), 128);
        assert_eq!(extract_prefix_length("2001:db8::/64", true), 64);
        assert_eq!(extract_prefix_length("2001:db8::/48", true), 48);
        assert_eq!(extract_prefix_length("::/0", true), 0);
    }

    #[test]
    fn test_prefix_length_extraction_ipv6_no_cidr() {
        // Should default to /128 for IPv6
        assert_eq!(extract_prefix_length("2001:db8::1", true), 128);
        assert_eq!(extract_prefix_length("::1", true), 128);
    }

    // ==========================================================================
    // TTL Validation Tests
    // ==========================================================================

    #[test]
    fn test_validate_ttl_required_with_zero() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        let result = guardrails.validate_ttl(0);
        assert!(result.is_err());
        match result.unwrap_err() {
            PrefixdError::GuardrailViolation(GuardrailError::TtlRequired) => {}
            _ => panic!("Expected TtlRequired error"),
        }
    }

    #[test]
    fn test_validate_ttl_required_with_value() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        // Valid TTLs within bounds (30-1800)
        assert!(guardrails.validate_ttl(60).is_ok());
        assert!(guardrails.validate_ttl(30).is_ok()); // min
        assert!(guardrails.validate_ttl(1800).is_ok()); // max
    }

    #[test]
    fn test_validate_ttl_out_of_bounds() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        // Below minimum (30)
        let result = guardrails.validate_ttl(10);
        assert!(result.is_err());
        match result.unwrap_err() {
            PrefixdError::GuardrailViolation(GuardrailError::TtlOutOfBounds { ttl, min, max }) => {
                assert_eq!(ttl, 10);
                assert_eq!(min, 30);
                assert_eq!(max, 1800);
            }
            _ => panic!("Expected TtlOutOfBounds error"),
        }

        // Above maximum (1800)
        let result = guardrails.validate_ttl(3600);
        assert!(result.is_err());
        match result.unwrap_err() {
            PrefixdError::GuardrailViolation(GuardrailError::TtlOutOfBounds { ttl, min, max }) => {
                assert_eq!(ttl, 3600);
                assert_eq!(min, 30);
                assert_eq!(max, 1800);
            }
            _ => panic!("Expected TtlOutOfBounds error"),
        }
    }

    #[test]
    fn test_validate_ttl_not_required() {
        let (config, quotas) = relaxed_config();
        let guardrails = test_guardrails(config, quotas);

        // Zero TTL should be allowed when not required
        assert!(guardrails.validate_ttl(0).is_ok());
        // Optional TTL still bounds any positive duration.
        assert!(guardrails.validate_ttl(60).is_ok());
        assert!(guardrails.validate_ttl(29).is_err());
        assert!(guardrails.validate_ttl(1801).is_err());
    }

    // ==========================================================================
    // Prefix Length Validation Tests
    // ==========================================================================

    #[test]
    fn test_validate_prefix_length_ipv4_valid() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        let valid = MatchCriteria {
            dst_prefix: "203.0.113.10/32".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        assert!(guardrails.validate_prefix_length(&valid).is_ok());
    }

    #[test]
    fn test_validate_prefix_length_ipv4_too_short() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        let invalid = MatchCriteria {
            dst_prefix: "203.0.113.0/24".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        let result = guardrails.validate_prefix_length(&invalid);
        assert!(result.is_err());
        match result.unwrap_err() {
            PrefixdError::GuardrailViolation(GuardrailError::PrefixLengthViolation {
                len,
                min,
                max,
            }) => {
                assert_eq!(len, 24);
                assert_eq!(min, 32);
                assert_eq!(max, 32);
            }
            _ => panic!("Expected PrefixLengthViolation error"),
        }
    }

    #[test]
    fn test_validate_prefix_length_ipv4_relaxed() {
        let (config, quotas) = relaxed_config();
        let guardrails = test_guardrails(config, quotas);

        // /24 should be allowed with relaxed config (min=24, max=32)
        let valid_24 = MatchCriteria {
            dst_prefix: "203.0.113.0/24".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        assert!(guardrails.validate_prefix_length(&valid_24).is_ok());

        // /32 should still be valid
        let valid_32 = MatchCriteria {
            dst_prefix: "203.0.113.10/32".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        assert!(guardrails.validate_prefix_length(&valid_32).is_ok());

        // /16 should fail (below min)
        let invalid = MatchCriteria {
            dst_prefix: "203.0.0.0/16".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        assert!(guardrails.validate_prefix_length(&invalid).is_err());
    }

    #[test]
    fn test_validate_prefix_length_ipv6_default() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        // Default IPv6 is /128 only
        let valid = MatchCriteria {
            dst_prefix: "2001:db8::1/128".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        assert!(guardrails.validate_prefix_length(&valid).is_ok());

        let invalid = MatchCriteria {
            dst_prefix: "2001:db8::/64".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        assert!(guardrails.validate_prefix_length(&invalid).is_err());
    }

    #[test]
    fn test_validate_prefix_length_ipv6_relaxed() {
        let (config, quotas) = relaxed_config();
        let guardrails = test_guardrails(config, quotas);

        // /64 should be allowed with relaxed config
        let valid_64 = MatchCriteria {
            dst_prefix: "2001:db8::/64".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        assert!(guardrails.validate_prefix_length(&valid_64).is_ok());

        // /128 should still be valid
        let valid_128 = MatchCriteria {
            dst_prefix: "2001:db8::1/128".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        assert!(guardrails.validate_prefix_length(&valid_128).is_ok());

        // /48 should fail (below min of 64)
        let invalid = MatchCriteria {
            dst_prefix: "2001:db8::/48".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        assert!(guardrails.validate_prefix_length(&invalid).is_err());
    }

    // ==========================================================================
    // Port Count Validation Tests
    // ==========================================================================

    #[test]
    fn test_validate_port_count_within_limit() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        let valid = MatchCriteria {
            dst_prefix: "203.0.113.10/32".to_string(),
            protocol: Some(17),
            dst_ports: vec![53, 80, 443, 8080],
            ..Default::default()
        };
        assert!(guardrails.validate_port_count(&valid).is_ok());
    }

    #[test]
    fn test_validate_port_count_at_limit() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        let valid = MatchCriteria {
            dst_prefix: "203.0.113.10/32".to_string(),
            protocol: Some(17),
            dst_ports: vec![1, 2, 3, 4, 5, 6, 7, 8], // exactly 8
            ..Default::default()
        };
        assert!(guardrails.validate_port_count(&valid).is_ok());
    }

    #[test]
    fn test_validate_port_count_exceeds_limit() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        let invalid = MatchCriteria {
            dst_prefix: "203.0.113.10/32".to_string(),
            protocol: Some(17),
            dst_ports: vec![1, 2, 3, 4, 5, 6, 7, 8, 9], // 9 ports
            ..Default::default()
        };
        let result = guardrails.validate_port_count(&invalid);
        assert!(result.is_err());
        match result.unwrap_err() {
            PrefixdError::GuardrailViolation(GuardrailError::TooManyPorts { count, max }) => {
                assert_eq!(count, 9);
                assert_eq!(max, 8);
            }
            _ => panic!("Expected TooManyPorts error"),
        }
    }

    #[test]
    fn test_validate_port_count_empty() {
        let (config, quotas) = test_config();
        let guardrails = test_guardrails(config, quotas);

        let valid = MatchCriteria {
            dst_prefix: "203.0.113.10/32".to_string(),
            protocol: Some(17),
            dst_ports: vec![],
            ..Default::default()
        };
        assert!(guardrails.validate_port_count(&valid).is_ok());
    }

    #[test]
    fn test_validate_port_count_relaxed_limit() {
        let (config, quotas) = relaxed_config();
        let guardrails = test_guardrails(config, quotas);

        let valid = MatchCriteria {
            dst_prefix: "203.0.113.10/32".to_string(),
            protocol: Some(17),
            dst_ports: (1..=16).collect(), // 16 ports
            ..Default::default()
        };
        assert!(guardrails.validate_port_count(&valid).is_ok());

        let invalid = MatchCriteria {
            dst_prefix: "203.0.113.10/32".to_string(),
            protocol: Some(17),
            dst_ports: (1..=17).collect(), // 17 ports
            ..Default::default()
        };
        assert!(guardrails.validate_port_count(&invalid).is_err());
    }

    // ==========================================================================
    // IPv6 Detection Tests
    // ==========================================================================

    #[test]
    fn test_ipv6_detection() {
        // Test IpAddr parsing for IPv6 detection (used in validate_prefix_length)
        // These should parse as IPv6
        assert!("2001:db8::1".parse::<IpAddr>().unwrap().is_ipv6());
        assert!("::1".parse::<IpAddr>().unwrap().is_ipv6());

        // These should parse as IPv4
        assert!("192.168.1.1".parse::<IpAddr>().unwrap().is_ipv4());
        assert!("10.0.0.1".parse::<IpAddr>().unwrap().is_ipv4());

        // IPv4-mapped IPv6 parses as IPv6 but represents IPv4
        // Our code handles this by checking .is_ipv6() on the parsed address
        let mapped = "::ffff:192.168.1.1".parse::<IpAddr>().unwrap();
        assert!(mapped.is_ipv6()); // It's technically IPv6
    }
}
