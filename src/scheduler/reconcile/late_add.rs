//! Read-only attribution. A history match is not proof that this admission owns the route.
use super::*;
use crate::domain::VerifiedSpeakerBinding;
use std::collections::{BTreeMap, HashMap};
use tokio::time::Instant;

const HASH_LIMIT: usize = 100;
const RECHECK_MISS: Duration = Duration::from_secs(10 * 60);
// The bounded connection reserves 500 ms for release, leaving at most 300 ms for SQL.
const READ_BUDGET: Duration = Duration::from_millis(800);

pub(super) struct Snapshot {
    pub owner: String,
    pub rules: BTreeMap<String, FlowSpecRule>,
}

impl Snapshot {
    pub fn new(binding: &VerifiedSpeakerBinding) -> Self {
        Self {
            owner: binding.owner(),
            rules: BTreeMap::new(),
        }
    }
}

struct Seen {
    rule: FlowSpecRule,
    // An admission and withdrawal can both finish between inventories.
    // Retry misses only; a match stays quiet for this continuous observation.
    retry_at: Option<Instant>,
}

// At most one entry per eligible unknown in the last complete inventory.
#[derive(Default)]
pub(super) struct History {
    epoch: Option<u64>,
    seen: HashMap<String, Seen>,
    cursor: String,
}

fn same_prefix(a: &str, b: &str) -> bool {
    a == b
        || a.parse::<ipnet::IpNet>()
            .is_ok_and(|net| b.parse() == Ok(net))
}

fn same_rule(a: &FlowSpecRule, b: &FlowSpecRule) -> bool {
    // Compare the entire NLRI, including older spellings of IPv6 prefixes.
    let crate::domain::FlowSpecNlri {
        scope,
        dst_prefix,
        src_prefix,
        protocol,
        dst_ports,
        src_ports,
        fragment,
        packet_length,
        tcp_flags,
        icmp_type,
        icmp_code,
    } = &a.nlri;
    a.owner == b.owner
        && scope == &b.nlri.scope
        && same_prefix(dst_prefix, &b.nlri.dst_prefix)
        && match (src_prefix, &b.nlri.src_prefix) {
            (Some(a), Some(b)) => same_prefix(a, b),
            (None, None) => true,
            _ => false,
        }
        && protocol == &b.nlri.protocol
        && dst_ports == &b.nlri.dst_ports
        && src_ports == &b.nlri.src_ports
        && fragment == &b.nlri.fragment
        && packet_length == &b.nlri.packet_length
        && tcp_flags == &b.nlri.tcp_flags
        && icmp_type == &b.nlri.icmp_type
        && icmp_code == &b.nlri.icmp_code
        && wire_action(a).is_ok_and(|action| wire_action(b).ok() == Some(action))
        && wire_route_targets(a).is_ok_and(|targets| wire_route_targets(b).ok() == Some(targets))
}

impl ReconciliationLoop {
    pub(super) async fn report_late_adds(&self, turn: &Turn, mut snapshot: Snapshot) {
        let Ok(Some(binding)) = self.verified_speaker_binding() else {
            return;
        };
        let mut history = self.late_adds.lock().await;
        if turn.ensure().is_err() {
            return;
        }
        if history.epoch != Some(turn.epoch()) {
            history.seen.clear();
            history.epoch = Some(turn.epoch());
        }
        let now = Instant::now();
        history.seen.retain(|hash, entry| {
            entry.retry_at.is_none_or(|retry| now < retry)
                && snapshot
                    .rules
                    .get(hash)
                    .is_some_and(|rule| same_rule(&entry.rule, rule))
        });
        use std::ops::Bound::{Excluded, Unbounded};
        let after = (Excluded(&history.cursor), Unbounded);
        let mut requested = snapshot
            .rules
            .range::<String, _>(after)
            .chain(snapshot.rules.range::<String, _>(..=&history.cursor))
            .map(|(hash, _)| hash)
            .filter(|hash| !history.seen.contains_key(*hash));
        let hashes: Vec<_> = requested.by_ref().take(HASH_LIMIT).cloned().collect();
        let Some(last) = hashes.last() else { return };
        if requested.next().is_some() {
            tracing::warn!(
                limit = HASH_LIMIT,
                "FlowSpec history hash limit reached; deferring unchecked rules"
            );
        }
        history.cursor.clone_from(last);
        let deadline = Instant::now() + READ_BUDGET;
        let read = async {
            let repo = self.repo.clone().for_bounded_reads(deadline)?;
            let rows = repo
                .completed_flowspec(binding.target_id(), binding.pop(), &hashes)
                .await?;
            crate::error::Result::Ok((repo, rows))
        };
        let Ok(Ok((repo, rows))) = tokio::time::timeout_at(deadline, read).await else {
            tracing::warn!("FlowSpec withdrawal history unavailable or timed out; no attribution");
            return;
        };
        if turn.ensure().is_err() {
            return;
        }
        let mut matches = HashMap::new();
        let mut incomplete = HashSet::new();
        for row in rows {
            if row.position > 8 {
                incomplete.insert(row.nlri_hash);
                continue;
            }
            let Some(observed) = snapshot.rules.get(&row.nlri_hash) else {
                continue;
            };
            if row.pop != binding.pop()
                || row.origin_mode.as_deref() != Some("enforced")
                || row.status != row.terminal_status
                || !matches!(row.status.as_str(), "withdrawn" | "expired")
            {
                continue;
            }
            let Ok(mut frozen) = serde_json::from_str::<FlowSpecRule>(&row.rule_json) else {
                incomplete.insert(row.nlri_hash);
                continue;
            };
            frozen.nlri.dst_ports.sort_unstable();
            if same_rule(&frozen, observed) {
                matches
                    .entry(row.nlri_hash)
                    .or_insert((row.mitigation_id, row.operation_id));
            }
        }
        // An admission can land between the original ledger and speaker reads.
        // Recheck once for the batch, without taking the lifecycle mutex.
        let mut held = HashSet::new();
        if !matches.is_empty() {
            let recheck = async {
                let pop = Some(binding.pop());
                let mut keys = pending_ownership_keys(&repo.pending_withdrawals(pop).await?)?;
                for row in repo.active_mitigation_inventory(pop).await? {
                    keys.insert(MitigationRoute::of(&row).ownership_key());
                }
                crate::error::Result::Ok(keys)
            };
            let Ok(Ok(keys)) = tokio::time::timeout_at(deadline, recheck).await else {
                tracing::warn!(
                    "FlowSpec ownership recheck unavailable or timed out; no attribution"
                );
                return;
            };
            if turn.ensure().is_err() || Instant::now() >= deadline {
                return;
            }
            held = keys;
        }
        incomplete.retain(|hash| !matches.contains_key(hash));
        if !incomplete.is_empty() {
            tracing::warn!(
                hashes = incomplete.len(),
                "FlowSpec withdrawal history incomplete; newest eight per hash checked"
            );
        }
        let retry = Instant::now() + RECHECK_MISS;
        for hash in hashes {
            let rule = snapshot
                .rules
                .remove(&hash)
                .expect("requested snapshot key");
            let retry_at = if let Some(&(mitigation_id, operation_id)) = matches.get(&hash) {
                if held.contains(&ownership_key(&rule)) {
                    continue;
                }
                tracing::warn!(%mitigation_id, %operation_id, nlri_hash = %hash, "unknown FlowSpec rule: possible late add");
                None
            } else {
                Some(retry)
            };
            history.seen.insert(hash, Seen { rule, retry_at });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{FlowSpecAction, FlowSpecNlri, VpnFlowSpecFamily, VpnFlowSpecIdentity};

    #[test]
    fn late_add_compares_ipv6_prefixes_by_value() {
        let frozen = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: "2001:0db8:0:0:0:0:0:1/128".into(),
                src_prefix: Some("2001:0db8:0002::/48".into()),
                ..Default::default()
            },
            FlowSpecAction::discard(),
        );
        let mut observed = frozen.clone();
        observed.nlri.dst_prefix = "2001:db8::1/128".into();
        observed.nlri.src_prefix = Some("2001:db8:2::/48".into());
        assert_eq!(frozen.nlri_hash(), observed.nlri_hash());
        assert!(same_rule(&frozen, &observed));
        observed.nlri.src_prefix = Some("2001:db8:2::/64".into());
        assert!(!same_rule(&frozen, &observed));
        observed.nlri.src_prefix = None;
        assert!(!same_rule(&frozen, &observed));
    }

    #[test]
    fn late_add_matches_the_wire_scope_action_and_all_targets() {
        let identity = |rd| VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, rd).unwrap();
        let rule = FlowSpecRule::new(
            FlowSpecNlri {
                scope: Some(identity("64500:1")),
                dst_prefix: "192.0.2.1/32".into(),
                ..Default::default()
            },
            FlowSpecAction::police(1000),
        )
        .with_owner("owner")
        .with_route_targets(vec!["64500:1".into(), "64500:2".into()]);
        let mut observed = rule.clone();
        observed.route_targets.reverse();
        assert!(same_rule(&rule, &observed));
        for field in [
            "rd",
            "owner",
            "target",
            "rate",
            "action",
            "ports",
            "icmp_type",
            "icmp_code",
        ] {
            let mut other = observed.clone();
            match field {
                "rd" => other.nlri.scope = Some(identity("64500:2")),
                "owner" => other.owner = "foreign".into(),
                "target" => other.route_targets[0] = "64500:3".into(),
                "rate" => other.actions[0] = FlowSpecAction::police(1001),
                "action" => other.actions[0] = FlowSpecAction::discard(),
                "ports" => other.nlri.src_ports.push(53),
                "icmp_type" => other.nlri.icmp_type = Some(8),
                "icmp_code" => other.nlri.icmp_code = Some(0),
                _ => unreachable!(),
            }
            assert!(!same_rule(&rule, &other), "{field}");
        }
    }
}
