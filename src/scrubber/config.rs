use crate::bgp::{GuardedRule, validate_redirect_target};
use crate::error::{PrefixdError, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrubberConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub profiles: Vec<ScrubberProfile>,
    #[serde(default)]
    pub readiness_ca_cert: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrubberProfile {
    pub id: String,
    pub revision: String,
    #[serde(default = "global_scope", skip_serializing_if = "is_global_scope")]
    pub scope: String,
    pub ipv4_target: Option<IpAddr>,
    pub ipv6_target: Option<IpAddr>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "canonical_redirect"
    )]
    pub redirect_route_target: Option<String>,
    pub destinations: Vec<ipnet::IpNet>,
    pub router_peers: Vec<String>,
    pub policy_binding: String,
    pub qualification_receipt: String,
    pub readiness_url: String,
    pub readiness_token_env: String,
    pub max_ttl_seconds: u32,
    pub max_active: u32,
    pub max_new_per_minute: u32,
    #[serde(default)]
    pub reserved_targets: Vec<ipnet::IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_leg: Option<ReturnLeg>,
}

/// The symmetric return leg of a global IP-target profile (ADR 030 R1). It
/// uses the profile's target, owner, readiness and latch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReturnLeg {
    /// Routers that receive return-leg rules.
    pub router_peers: Vec<String>,
    /// The operator's speaker export policy revision for the return leg.
    pub policy_binding: String,
    /// Standard community (`ASN:VALUE`) attached to every return-leg rule.
    #[schema(example = "64496:100")]
    pub export_community: String,
    /// Omitted, the return leg matches all of the victim's TCP traffic from
    /// the mirrored ports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<ReturnTcpFlags>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReturnTcpFlags {
    SynAck,
}

/// The return leg derived from a validated inbound leg (ADR 030 R2), or
/// `None` when the profile has none or the protocol is not TCP.
pub fn derive_return(
    inbound: &GuardedRule,
    leg: Option<&ReturnLeg>,
) -> Result<Option<GuardedRule>> {
    let Some(leg) = leg else {
        return Ok(None);
    };
    match inbound.nlri.protocol {
        None => {
            return Err(PrefixdError::InvalidRequest(
                "this profile's return leg requires an explicit protocol".into(),
            ));
        }
        Some(6) => {}
        Some(_) => return Ok(None),
    }
    if inbound.nlri.src_prefix.is_some() {
        return Err(PrefixdError::InvalidRequest(
            "a profile with a return leg refuses source-selected TCP diversion".into(),
        ));
    }
    let rule = GuardedRule {
        nlri: crate::domain::FlowSpecNlri {
            dst_prefix: String::new(),
            src_prefix: Some(inbound.nlri.dst_prefix.clone()),
            protocol: Some(6),
            src_ports: crate::domain::canonical_ports(&inbound.nlri.dst_ports),
            tcp_flags: leg
                .tcp_flags
                .map(|ReturnTcpFlags::SynAck| crate::bgp::syn_ack()),
            ..Default::default()
        },
        route_targets: vec![],
        target: inbound.target,
        redirect_route_target: None,
        owner: inbound.owner.clone(),
        revision: inbound.revision,
        export_community: Some(leg.export_community.clone()),
    };
    if inbound.nlri.scope.is_some() || inbound.redirect_route_target.is_some() {
        return Err(PrefixdError::InvalidRequest(
            "return legs require a global IP-target profile".into(),
        ));
    }
    rule.validate()?;
    Ok(Some(rule))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileSnapshot {
    pub id: String,
    pub revision: String,
    #[serde(default = "global_scope", skip_serializing_if = "is_global_scope")]
    pub scope: String,
    pub router_peers: Vec<String>,
    pub policy_binding: String,
    pub qualification_receipt: String,
    pub destinations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_route_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_leg: Option<ReturnLeg>,
}

fn canonical_redirect<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .as_deref()
        .map(crate::domain::canonical_route_target)
        .transpose()
        .map_err(serde::de::Error::custom)
}

fn global_scope() -> String {
    "global".into()
}

fn is_global_scope(scope: &str) -> bool {
    scope == "global"
}

impl ScrubberProfile {
    pub fn target(&self, ipv4: bool) -> Result<Option<IpAddr>> {
        if self.redirect_route_target.is_some() {
            return Ok(None);
        }
        (if ipv4 {
            self.ipv4_target
        } else {
            self.ipv6_target
        })
        .map(Some)
        .ok_or_else(|| {
            PrefixdError::InvalidRequest("profile does not support this target family".into())
        })
    }
    pub fn matches_target(&self, rule: &crate::bgp::GuardedRule) -> bool {
        self.redirect_route_target == rule.redirect_route_target
            && self
                .target(rule.nlri.ip_version() == crate::domain::IpVersion::V4)
                .ok()
                == Some(rule.target)
    }
    pub fn snapshot(&self) -> ProfileSnapshot {
        ProfileSnapshot {
            id: self.id.clone(),
            revision: self.revision.clone(),
            scope: self.scope.clone(),
            router_peers: self.router_peers.clone(),
            policy_binding: self.policy_binding.clone(),
            qualification_receipt: self.qualification_receipt.clone(),
            destinations: self.destinations.iter().map(ToString::to_string).collect(),
            redirect_route_target: self.redirect_route_target.clone(),
            return_leg: self.return_leg.clone(),
        }
    }
}

impl ScrubberConfig {
    /// [`Self::validate`], every VPN profile against its configured scope, and
    /// no return-leg community equals a configured blackhole community, which
    /// the speaker's export policy also matches.
    pub fn validate_with(
        &self,
        blackhole: &crate::config::BlackholeConfig,
        bgp: &crate::config::BgpConfig,
    ) -> Result<()> {
        self.validate()?;
        for profile in &self.profiles {
            let scope = bgp
                .resolve_scope(&profile.scope)
                .map_err(|error| match error {
                    PrefixdError::Config(message) => {
                        PrefixdError::Config(format!("scrubber profile {}: {message}", profile.id))
                    }
                    other => other,
                })?;
            let Some(scope) = scope else {
                continue;
            };
            let ipv4 = scope.identity.family == crate::domain::VpnFlowSpecFamily::Ipv4;
            let (family, target_field, target, other_field, other) = if ipv4 {
                (
                    "ipv4",
                    "ipv4_target",
                    profile.ipv4_target,
                    "ipv6_target",
                    profile.ipv6_target,
                )
            } else {
                (
                    "ipv6",
                    "ipv6_target",
                    profile.ipv6_target,
                    "ipv4_target",
                    profile.ipv4_target,
                )
            };
            let mismatch = if let Some(net) = profile
                .destinations
                .iter()
                .find(|net| net.addr().is_ipv4() != ipv4)
            {
                Some(format!("destination {net} is not {family}"))
            } else if profile.redirect_route_target.is_none() && target.is_none() {
                Some(format!("{target_field} is missing"))
            } else if other.is_some() {
                Some(format!("{other_field} is set"))
            } else {
                None
            };
            if let Some(mismatch) = mismatch {
                return Err(PrefixdError::Config(format!(
                    "scrubber profile {}: {mismatch}; VPN scope {} is {family}, so use a separate profile per family",
                    profile.id, profile.scope
                )));
            }
            // The scope's import RT would redirect back into the VRF that
            // imports the rule.
            if profile
                .redirect_route_target
                .as_ref()
                .is_some_and(|target| scope.route_targets.contains(target))
            {
                return Err(PrefixdError::Config(format!(
                    "scrubber profile {}: redirect_route_target must differ from the route targets of VPN scope {}",
                    profile.id, profile.scope
                )));
            }
        }
        let blackhole = blackhole.parsed_communities()?;
        if self
            .profiles
            .iter()
            .filter_map(|profile| profile.return_leg.as_ref())
            .filter_map(|leg| crate::bgp::export_community_value(&leg.export_community))
            .any(|community| blackhole.contains(&community))
        {
            return Err(PrefixdError::Config(
                "a scrubber return-leg export community must differ from every blackhole community"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.enabled && self.profiles.is_empty() {
            return Err(PrefixdError::Config(
                "enabled scrubber diversion needs at least one profile".into(),
            ));
        }
        if self.profiles.len() > 32 {
            return Err(PrefixdError::Config(
                "at most 32 scrubber profiles are allowed".into(),
            ));
        }
        let mut names = std::collections::HashSet::new();
        let mut communities = std::collections::HashSet::new();
        for (index, profile) in self.profiles.iter().enumerate() {
            for (field, value) in [
                ("id", profile.id.as_str()),
                ("revision", profile.revision.as_str()),
                ("scope", profile.scope.as_str()),
                ("policy_binding", profile.policy_binding.as_str()),
                (
                    "qualification_receipt",
                    profile.qualification_receipt.as_str(),
                ),
            ] {
                if value.contains('\0') {
                    return Err(PrefixdError::Config(format!(
                        "scrubber.profiles[{index}].{field} must not contain a NUL character"
                    )));
                }
            }
            if profile
                .return_leg
                .as_ref()
                .is_some_and(|leg| leg.policy_binding.contains('\0'))
            {
                return Err(PrefixdError::Config(format!(
                    "scrubber.profiles[{index}].return_leg.policy_binding must not contain a NUL character"
                )));
            }
            let url = reqwest::Url::parse(&profile.readiness_url)
                .map_err(|_| PrefixdError::Config("invalid scrubber readiness URL".into()))?;
            if !names.insert(&profile.id)
                || profile.id.is_empty()
                || profile.id.len() > 32
                || !profile
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                || profile.revision.is_empty()
                || profile.revision.len() > 128
                || profile.policy_binding.is_empty()
                || profile.policy_binding.len() > 256
                || profile.qualification_receipt.is_empty()
                || profile.qualification_receipt.len() > 1024
                || profile.destinations.is_empty()
                || profile.router_peers.is_empty()
                || profile.router_peers.len() > 64
                || if let Some(target) = &profile.redirect_route_target {
                    profile.scope == "global"
                        || profile.ipv4_target.is_some()
                        || profile.ipv6_target.is_some()
                        || !crate::domain::canonical_route_target(target)
                            .is_ok_and(|canonical| canonical == *target)
                } else {
                    profile.ipv4_target.is_none() && profile.ipv6_target.is_none()
                }
                || profile.ipv4_target.is_some_and(|v| !v.is_ipv4())
                || profile.ipv6_target.is_some_and(|v| !v.is_ipv6())
                || profile
                    .ipv4_target
                    .into_iter()
                    .chain(profile.ipv6_target)
                    .any(|v| {
                        // A target inside its own destinations could divert
                        // the scrubber's traffic back through itself.
                        !validate_redirect_target(v)
                            || profile.reserved_targets.iter().any(|net| net.contains(&v))
                            || profile.destinations.iter().any(|net| net.contains(&v))
                    })
                || !(5..=3600).contains(&profile.max_ttl_seconds)
                || !(1..=1000).contains(&profile.max_active)
                || !(1..=1000).contains(&profile.max_new_per_minute)
                || url.scheme() != "https"
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
                || profile.readiness_token_env.is_empty()
            {
                return Err(PrefixdError::Config(
                    "invalid scrubber profile or readiness bounds".into(),
                ));
            }
            validate_peers(&profile.router_peers)?;
            if let Some(leg) = &profile.return_leg {
                // VPN and redirect-to-VRF return legs are out of scope (R8).
                if profile.scope != "global"
                    || profile.redirect_route_target.is_some()
                    || leg.router_peers.is_empty()
                    || leg.router_peers.len() > 64
                    || leg.policy_binding.is_empty()
                    || leg.policy_binding.len() > 256
                    || crate::bgp::export_community_value(&leg.export_community).is_none()
                    // A pair holds two rules, so a smaller cap admits no TCP pair.
                    || profile.max_active < 2
                {
                    return Err(PrefixdError::Config(
                        "invalid scrubber return leg: it needs a global IP-target profile with max_active of at least 2, 1 to 64 router peers, a policy binding and a canonical ASN:VALUE export community outside 0:x and 65535:x".into(),
                    ));
                }
                validate_peers(&leg.router_peers)?;
                // Export policy tells each profile's return legs apart by community.
                if !communities.insert(&leg.export_community) {
                    return Err(PrefixdError::Config(
                        "scrubber return legs need distinct export communities".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Unique peer identities; link-local IPv6 peers need their interface.
fn validate_peers(router_peers: &[String]) -> Result<()> {
    let mut peers = std::collections::HashSet::new();
    for peer in router_peers {
        let (address, interface) = peer
            .split_once('%')
            .map_or((peer.as_str(), None), |(a, i)| (a, Some(i)));
        let address: IpAddr = address
            .parse()
            .map_err(|_| PrefixdError::Config("invalid scrubber router peer".into()))?;
        let link_local = matches!(address, IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80);
        if !peers.insert(peer)
            || link_local != interface.is_some()
            || interface.is_some_and(str::is_empty)
        {
            return Err(PrefixdError::Config(
                "ambiguous scrubber router peer identity".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> ScrubberProfile {
        ScrubberProfile {
            id: "scrub".into(),
            revision: "v1".into(),
            scope: "global".into(),
            ipv4_target: Some("192.0.2.99".parse().unwrap()),
            ipv6_target: None,
            redirect_route_target: None,
            destinations: vec!["203.0.113.0/24".parse().unwrap()],
            router_peers: vec!["192.0.2.2".into()],
            policy_binding: "policy-v1".into(),
            qualification_receipt: "receipt-v1".into(),
            readiness_url: "https://127.0.0.1:1/ready".into(),
            readiness_token_env: "PREFIXD_SCRUBBER_TOKEN".into(),
            max_ttl_seconds: 300,
            max_active: 10,
            max_new_per_minute: 20,
            reserved_targets: vec![],
            return_leg: None,
        }
    }

    #[test]
    fn nul_in_stored_profile_text_is_refused_without_echo() {
        let marker = "seed-nul-scrubber";
        let bad = format!("bad\0{marker}");
        let base = profile();
        let valid_leg = ReturnLeg {
            router_peers: vec!["192.0.2.3".into()],
            policy_binding: "return-policy".into(),
            export_community: "64500:100".into(),
            tcp_flags: None,
        };
        let mut cases: Vec<(ScrubberProfile, &str)> = Vec::new();
        for field in [
            "id",
            "revision",
            "scope",
            "policy_binding",
            "qualification_receipt",
        ] {
            let mut candidate = base.clone();
            match field {
                "id" => candidate.id = bad.clone(),
                "revision" => candidate.revision = bad.clone(),
                "scope" => candidate.scope = bad.clone(),
                "policy_binding" => candidate.policy_binding = bad.clone(),
                "qualification_receipt" => candidate.qualification_receipt = bad.clone(),
                _ => unreachable!(),
            }
            cases.push((candidate, field));
        }
        let mut return_leg = base;
        let mut leg = valid_leg;
        leg.policy_binding = bad;
        return_leg.return_leg = Some(leg);
        cases.push((return_leg, "return_leg.policy_binding"));

        for (candidate, field) in cases {
            let config = ScrubberConfig {
                enabled: true,
                profiles: vec![candidate],
                readiness_ca_cert: None,
            };
            let error = config.validate().unwrap_err().to_string();
            assert!(
                error.contains(&format!(
                    "scrubber.profiles[0].{field} must not contain a NUL character"
                )),
                "{field}: {error}"
            );
            assert!(!error.contains(marker), "{field}: {error}");
        }
    }
}
