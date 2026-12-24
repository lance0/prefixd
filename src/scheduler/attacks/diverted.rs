//! What outstanding scrubber diversions (ADR 030) mean for open attacks.

use std::net::IpAddr;

use uuid::Uuid;

use super::*;
use crate::alerting::Diverted;
use crate::domain::{AttackVector, FlowSpecNlri, IpVersion};

/// The attacks among `rows` whose address has an outstanding diversion here.
pub(super) async fn read(
    state: &AppState,
    turn: &Turn,
    rows: &[AttackRow],
) -> Result<HashMap<Uuid, Diverted>> {
    // Startup refuses outstanding diversions while the feature is off.
    if !state.settings.scrubber.enabled || rows.is_empty() {
        return Ok(HashMap::new());
    }
    let deadline = Instant::now() + READ_TIMEOUT;
    let read = async {
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        let diversions = repo.list_diversions(&state.settings.pop).await?;
        if diversions.is_empty() {
            return Ok(Default::default());
        }
        // After the rows: what has stopped since then counts.
        let now = state.clock.now();
        let announced = state.scrubber.announced(&diversions, turn, now).await;
        Ok((diversions, announced))
    };
    let (diversions, announced) = tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or(Err(PrefixdError::DatabaseBudgetExceeded))?;
    // An address has one outstanding diversion at most.
    let hosts: HashMap<_, _> = (diversions.iter())
        .filter_map(|row| Some((row.rule.victim()?, row)))
        .collect();
    let means = |host: IpAddr, attack: &AttackRow, exact: bool| {
        let row = hosts[&host];
        if !announced.contains(&row.id) {
            Diverted::Not(row.status)
        } else if exact && matches_attack(state, &row.rule.nlri, host, &attack.vector) {
            Diverted::All
        } else {
            Diverted::Part
        }
    };
    Ok(rows
        .iter()
        .filter_map(|attack| {
            let target = crate::domain::parse_flowspec_destination(&attack.victim_ip).ok()?;
            let diverted = if target.prefix_len() == target.max_prefix_len() {
                hosts
                    .contains_key(&target.addr())
                    .then(|| means(target.addr(), attack, true))
            } else {
                // Diversions are for single addresses: one never covers a network.
                (hosts.keys())
                    .filter(|host| target.contains(*host))
                    .map(|host| means(*host, attack, false))
                    .max_by_key(|diverted| diverted.announced())
            };
            Some((attack.event_id, diverted?))
        })
        .collect())
}

/// Whether the match takes in all that the attack is known to be: its address and
/// protocol. The report does not promise complete ports or sources, so a match on
/// those can miss traffic.
fn matches_attack(state: &AppState, nlri: &FlowSpecNlri, host: IpAddr, vector: &str) -> bool {
    let FlowSpecNlri {
        scope,
        dst_prefix: _,
        src_prefix: None,
        protocol,
        dst_ports,
        src_ports,
        fragment: None,
        packet_length: None,
        tcp_flags: None,
    } = nlri
    else {
        return false;
    };
    let family = if host.is_ipv4() {
        IpVersion::V4
    } else {
        IpVersion::V6
    };
    let attacked = vector
        .parse()
        .ok()
        .and_then(|vector: AttackVector| vector.to_protocol_for(host));
    dst_ports.is_empty()
        && src_ports.is_empty()
        && (protocol.is_none() || *protocol == attacked)
        // Detector rules go to this scope; another VRF does not carry the attack.
        && (state.settings.bgp.resolve_default_scope_for(family))
            .is_ok_and(|default| default.map(|default| default.identity) == *scope)
}
