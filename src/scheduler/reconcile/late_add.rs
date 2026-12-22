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

fn same_rule(a: &FlowSpecRule, b: &FlowSpecRule) -> bool {
    a.owner == b.owner
        && a.nlri == b.nlri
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
            self.repo
                .clone()
                .for_bounded_reads(deadline)?
                .completed_flowspec(binding.target_id(), binding.pop(), &hashes)
                .await
        };
        let Ok(Ok(rows)) = tokio::time::timeout_at(deadline, read).await else {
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
        for field in ["rd", "owner", "target", "rate", "action", "ports"] {
            let mut other = observed.clone();
            match field {
                "rd" => other.nlri.scope = Some(identity("64500:2")),
                "owner" => other.owner = "foreign".into(),
                "target" => other.route_targets[0] = "64500:3".into(),
                "rate" => other.actions[0] = FlowSpecAction::police(1001),
                "action" => other.actions[0] = FlowSpecAction::discard(),
                "ports" => other.nlri.src_ports.push(53),
                _ => unreachable!(),
            }
            assert!(!same_rule(&rule, &other), "{field}");
        }
    }
}
