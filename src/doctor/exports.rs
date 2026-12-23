//! Project dispositions already read by reconciliation. Never probe per route.
use super::{
    DoctorCheck,
    DoctorState::{self, *},
    FAMILIES,
};
use crate::{
    AppState,
    bgp::{DoctorPeers, ExportDisposition, PeerStatus},
    domain::{
        ActionType, BlackholeExportEvidence, ExportObservation, IpVersion, Mitigation,
        UNEXPORTED_REASONS, mitigation_rule,
    },
};
use jiff::{SignedDuration, Timestamp};
use std::collections::HashMap;

pub(super) fn append(
    checks: &mut Vec<DoctorCheck>,
    state: &AppState,
    epoch: Option<u64>,
    peers: &DoctorPeers,
    rules: &[Mitigation],
    peer_at: Timestamp,
    now: Timestamp,
) {
    let max_age = SignedDuration::from_secs(
        2 * i64::from(state.settings.timers.reconciliation_interval_seconds),
    );
    let mut by_family: [Vec<&PeerStatus>; 4] = Default::default();
    let mut unknown = false;
    for peer in peers.sessions.iter().filter(|p| !p.is_admin_disabled()) {
        let Some(labels) = peers
            .families
            .get(&peer.name)
            .and_then(|f| f.configured.as_ref())
        else {
            unknown = true;
            continue;
        };
        for (i, label) in FAMILIES.iter().enumerate() {
            if labels.iter().any(|s| s == label) {
                by_family[i].push(peer);
            }
        }
    }
    let mut eligible = false;
    for rule in rules.iter().filter(|m| {
        m.pop == state.settings.pop
            && m.is_active()
            && !m.is_dry_run_origin()
            && m.action_type != ActionType::Blackhole
            && m.expires_at > now
    }) {
        eligible = true;
        let id = rule.mitigation_id;
        let Ok(route) = mitigation_rule(rule) else {
            let mut row = DoctorCheck::new("export", Fail, "invalid_rule", None);
            row.mitigation_id = Some(id);
            checks.push(row);
            continue;
        };
        let index = match (route.nlri.scope.is_some(), route.nlri.ip_version()) {
            (false, IpVersion::V4) => 0,
            (false, IpVersion::V6) => 1,
            (true, IpVersion::V4) => 2,
            (true, IpVersion::V6) => 3,
        };
        let intended = &by_family[index];
        let row = |status, reason, at| {
            let mut check = DoctorCheck::new("export", status, reason, at);
            check.mitigation_id = Some(id);
            check.family = Some(FAMILIES[index].into());
            check
        };
        if intended.is_empty() {
            if !unknown {
                checks.push(row(Fail, "no_intended_peer", None));
            }
            continue;
        }
        state.flowspec_export_evidence.with_route(
            id,
            epoch,
            |evidence, historical, inventory_failed| {
                let at = evidence.and_then(|e| e.observed_at);
                let common = match evidence {
                    _ if inventory_failed => Some((Fail, "read_failed")),
                    _ if historical => Some((Unobserved, "historical")),
                    None => Some((Unobserved, "not_observed")),
                    Some(e) if e.budget_exhausted() => {
                        Some((Unobserved, "export_budget_exhausted"))
                    }
                    Some(e) => observation(e, now, max_age),
                };
                let mut dispositions = HashMap::new();
                if let Some(evidence) = evidence
                    && common.is_none()
                {
                    for entry in &evidence.peers {
                        let verdict = match entry.disposition {
                            ExportDisposition::Committed => (Pass, "committed"),
                            ExportDisposition::Pending => (Unobserved, "pending"),
                            ExportDisposition::NotEstablished => (Fail, "not_established"),
                            ExportDisposition::Withheld => {
                                let code = entry.reason.split(':').next().unwrap_or_default();
                                (
                                    Fail,
                                    UNEXPORTED_REASONS
                                        .iter()
                                        .copied()
                                        .find(|&s| s == code)
                                        .unwrap_or("other"),
                                )
                            }
                        };
                        dispositions.insert(entry.peer_address.as_str(), verdict);
                    }
                }
                for peer in intended {
                    let (status, reason) = common.unwrap_or_else(|| {
                        let listed = dispositions.get(peer.address.as_str());
                        if !peer.is_up() {
                            return if listed.is_some() {
                                (Unobserved, "stale")
                            } else {
                                (Fail, "not_established")
                            };
                        }
                        let Some(age) = peer.session_age_seconds else {
                            return (Unobserved, "missing_session");
                        };
                        // Same two-second rounding allowance as the health snapshot.
                        if at.is_some_and(|time| {
                            (peer_at - time).as_millis() as f64 > (age + 2.0) * 1000.0
                        }) {
                            return (Unobserved, "stale");
                        }
                        listed.copied().unwrap_or((Unobserved, "missing_session"))
                    });
                    let mut check = row(status, reason, at);
                    check.peer = Some(peer.name.clone());
                    checks.push(check);
                }
            },
        );
    }
    if !eligible || unknown {
        checks.push(DoctorCheck::new(
            "export",
            Unobserved,
            if eligible {
                "scope_unread"
            } else {
                "no_eligible_rule"
            },
            None,
        ));
    }
}

fn observation(
    e: &BlackholeExportEvidence,
    now: Timestamp,
    max_age: SignedDuration,
) -> Option<(DoctorState, &'static str)> {
    Some(match e.status {
        ExportObservation::Error => (Fail, "read_failed"),
        ExportObservation::Unsupported => (Unobserved, "unsupported"),
        ExportObservation::NotObserved => (Unobserved, "not_observed"),
        _ if e
            .observed_at
            .is_none_or(|at| at > now || now - at > max_age) =>
        {
            (Unobserved, "stale")
        }
        ExportObservation::NoLocalRoute => (Fail, "no_local_route"),
        ExportObservation::Observed => return None,
    })
}
