use super::{DoctorCheck, DoctorPeers, DoctorState::*, FAMILIES, Observation};
use crate::{config::BgpConfig, domain::VpnFlowSpecFamily};
use chrono::{DateTime, Utc};

/// Scope is keyed by the session identity. Keep the speaker address for
/// disposition lookup, but emit the same spelling that --expect-peer uses.
pub(super) fn canonicalize(peers: &mut DoctorPeers) -> Observation<()> {
    use super::ReadError::Failed;
    let mut changed = false;
    for peer in &mut peers.sessions {
        let name = super::peer_identity(&peer.name).ok_or(Failed)?;
        if name != peer.name {
            if let Some(scope) = peers.families.remove(&peer.name) {
                peers.families.insert(name.clone(), scope);
            }
            peer.name = name;
            changed = true;
        }
    }
    if changed {
        let mut names = std::collections::HashSet::new();
        if peers.sessions.iter().any(|peer| !names.insert(&peer.name)) {
            return Err(Failed);
        }
    }
    Ok(())
}

pub(super) fn append(
    checks: &mut Vec<DoctorCheck>,
    peers: &Observation<DoctorPeers>,
    bgp: &BgpConfig,
    backend: &str,
    at: DateTime<Utc>,
) {
    let peers = match peers {
        Err(error) => {
            checks.push(error.row("roster"));
            checks.push(error.dependent("scope"));
            checks.push(error.dependent("family"));
            return;
        }
        Ok(peers) => peers,
    };
    let enabled = peers
        .sessions
        .iter()
        .filter(|p| !p.is_admin_disabled())
        .count();
    let (state, reason) = if peers.sessions.is_empty() {
        (Fail, "empty")
    } else if enabled == 0 {
        (Fail, "no_enabled_peers")
    } else {
        (Pass, "complete")
    };
    let mut roster = DoctorCheck::new("roster", state, reason, Some(at));
    roster.count = Some(peers.sessions.len());
    checks.push(roster);
    let mut intended = false;
    let mut complete = backend != "gobgp";
    let mut paths = [false; 4];
    let mut unknown = [false; 4];
    for peer in &peers.sessions {
        let row = |check, state, reason, family: Option<&str>| {
            let mut row = DoctorCheck::new(check, state, reason, Some(at));
            row.peer = Some(peer.name.clone());
            row.family = family.map(str::to_owned);
            row
        };
        let disabled = peer.is_admin_disabled();
        let (state, reason) = if disabled {
            (Unobserved, "admin_disabled")
        } else if peer.is_up() {
            (Pass, "established")
        } else {
            (Fail, peer.down_state())
        };
        let mut session = row("peer", state, reason, None);
        session.admin_state = Some(peer.admin_state.as_str().into());
        checks.push(session);
        if disabled {
            continue;
        }
        let families = peers.families.get(&peer.name);
        let configured = families.and_then(|f| f.configured.as_ref());
        let negotiated = families.and_then(|f| f.negotiated.as_ref());
        for (i, family) in FAMILIES.iter().copied().enumerate() {
            let Some(configured) = configured else {
                complete = false;
                checks.push(row("scope", Unobserved, "scope_unread", Some(family)));
                continue;
            };
            if !configured.iter().any(|f| f == family) {
                checks.push(row("scope", Pass, "not_configured", Some(family)));
                continue;
            }
            intended = true;
            checks.push(row("scope", Pass, "intended", Some(family)));
            let (state, reason) = match negotiated {
                _ if !peer.is_up() => (Unobserved, "not_established"),
                None => {
                    unknown[i] = true;
                    (Unobserved, "negotiation_unavailable")
                }
                Some(set) if set.iter().any(|f| f == family) => {
                    paths[i] = true;
                    (Pass, "negotiated")
                }
                Some(_) => (Fail, "family_not_negotiated"),
            };
            checks.push(row("family", state, reason, Some(family)));
        }
    }
    if !complete {
        if enabled == 0 {
            checks.push(DoctorCheck::new("scope", Unobserved, "scope_unread", None));
        }
        checks.push(DoctorCheck::new("family", Unobserved, "scope_unread", None));
    } else if !intended {
        checks.push(DoctorCheck::new(
            "family",
            Fail,
            "no_intended_peer",
            Some(at),
        ));
    }
    for (i, afi) in [(2, VpnFlowSpecFamily::Ipv4), (3, VpnFlowSpecFamily::Ipv6)] {
        if !bgp.vpn_scopes.values().any(|scope| scope.family == afi) {
            continue;
        }
        let (state, reason) = if paths[i] {
            (Pass, "negotiated")
        } else if !complete || unknown[i] {
            (Unobserved, "coverage_unknown")
        } else {
            (Fail, "no_negotiated_path")
        };
        let mut row = DoctorCheck::new("vpn_coverage", state, reason, Some(at));
        row.family = Some(FAMILIES[i].into());
        checks.push(row);
    }
}
