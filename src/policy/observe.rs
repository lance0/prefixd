use super::*;
use crate::config::Settings;

/// An observing playbook that would have answered an event.
pub(crate) struct ObservedPlaybook<'a> {
    pub playbook: &'a Playbook,
    pub result: Result<PolicyDecision>,
    /// `result` is the refusal of a preview over its rule limit, not of policy.
    pub too_large: bool,
}

/// Try each observing playbook alone: with only this one switched to enforce,
/// would it be selected, and what would it send? Ingest and preview share this,
/// so they cannot disagree. Pure: nothing is read, stored or logged.
pub(crate) fn observe<'a>(
    books: &'a Playbooks,
    settings: &Settings,
    event: &AttackEvent,
    context: Option<&IpContext>,
) -> Vec<ObservedPlaybook<'a>> {
    let mut observed = Vec::new();
    for (i, playbook) in books.playbooks.iter().enumerate() {
        if !playbook.is_observing() {
            continue;
        }
        let mut trial = books.clone();
        trial.playbooks[i].mode = None;
        let mut attempts = Vec::new();
        let mut result = PolicyEngine::for_detector(trial, settings).evaluate_with_trace(
            event,
            context,
            Some(&mut attempts),
        );
        if attempts.last().and_then(|attempt| attempt.selected) != Some(i + 1) {
            continue;
        }
        // The only such error of an evaluation; scope errors come after it.
        let too_large = matches!(result, Err(PrefixdError::InvalidRequest(_)));
        if let Ok(decision) = &mut result
            && let Err(error) = apply_default_scope(settings, event, Some(decision))
        {
            result = Err(error);
        }
        observed.push(ObservedPlaybook {
            playbook,
            result,
            too_large,
        });
    }
    observed
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOKS: &str = "
playbooks:
  - {name: amp_a, match: {vector: udp_amplification, source: a}, steps: [{action: police, rate_bps: 1000000, ttl_seconds: 60}]}
  - {name: amp_ports, match: {vector: udp_amplification, min_bps: 1000}, steps: [{ttl_seconds: 60, rules: [{match: {src_ports: from_event}, action: police, rate_bps: 1000000}]}]}
  - {name: amp_all_ports, match: {vector: udp_amplification}, steps: [{ttl_seconds: 60, rules: [{match: {src_ports: from_event}, action: discard}]}]}
  - {name: amp_all, match: {vector: udp_amplification}, steps: [{action: police, rate_bps: 1000000, ttl_seconds: 60}]}
  - {name: flood_large, match: {vector: udp_flood, min_bps: 1000}, steps: [{action: discard, ttl_seconds: 60}]}
  - {name: flood_b, match: {vector: udp_flood, source: b}, steps: [{action: police, rate_bps: 1000000, ttl_seconds: 60}]}
  - {name: flood_all, match: {vector: udp_flood, require_top_ports: false}, steps: [{action: discard, ttl_seconds: 60}]}
";

    fn event(vector: &str, source: &str, bps: Option<i64>, library_port: bool) -> AttackEvent {
        let input = serde_json::from_value(serde_json::json!({
            "timestamp": jiff::Timestamp::now(), "source": source, "victim_ip": "203.0.113.10",
            "vector": vector, "bps": bps, "top_dst_ports": [443],
            "top_src_ports": if library_port { vec![53] } else { vec![] },
        }));
        AttackEvent::from_input(input.unwrap())
    }

    /// The playbook the selector stops at, after any fallback.
    fn answers(books: &Playbooks, settings: &Settings, event: &AttackEvent) -> Option<usize> {
        let mut attempts = Vec::new();
        let engine = PolicyEngine::for_detector(books.clone(), settings);
        let _ = engine.evaluate_with_trace(event, None, Some(&mut attempts));
        attempts.last()?.selected.map(|n| n - 1)
    }

    /// Every order of up to four playbooks, every event and every switch of the
    /// playbook that answered it: its report names whatever the selector picks
    /// next, or nothing.
    #[test]
    fn a_switch_report_names_whatever_the_selector_picks_next() {
        let settings: Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        let menu: Playbooks = crate::config::parse_yaml(BOOKS).unwrap();
        let menu = menu.playbooks;
        let mut events = Vec::new();
        for vector in ["udp_amplification", "udp_flood"] {
            for (source, bps) in [("a", None), ("a", Some(5000)), ("b", Some(5000))] {
                events.push(event(vector, source, bps, false));
                if vector == "udp_amplification" {
                    events.push(event(vector, source, bps, true));
                }
            }
        }
        let mut orders: Vec<Vec<usize>> = vec![vec![]];
        let (mut checked, mut fell_back) = (0, 0);
        while let Some(order) = orders.pop() {
            if order.len() < 4 {
                let unused = (0..menu.len()).filter(|i| !order.contains(i));
                orders.extend(unused.map(|i| [order.as_slice(), &[i]].concat()));
            }
            let playbooks = order.iter().map(|i| menu[*i].clone()).collect();
            let running = Playbooks { playbooks };
            for event in &events {
                let Some(old) = answers(&running, &settings, event) else {
                    continue;
                };
                let mut new = running.clone();
                new.playbooks[old].mode = Some(crate::config::PlaybookMode::Observe);
                let changes = running.mode_changes(&new);
                let switches = running.observe_switches(&new, &changes);
                let [switch] = &switches[..] else {
                    panic!("{switches:?}");
                };
                let next = answers(&new, &settings, event).map(|i| &new.playbooks[i].name);
                let named = next.map_or(switch.may_match_nothing, |next| {
                    switch.may_take_over.iter().any(|t| t.playbook == *next)
                });
                let names: Vec<_> = running.playbooks.iter().map(|b| &b.name).collect();
                assert!(
                    named,
                    "{names:?}: {event:?} goes to {next:?}, not in {switch:?}"
                );
                checked += 1;
                fell_back += usize::from(
                    switch.playbook.starts_with("amp")
                        && next.is_some_and(|next| next.starts_with("flood")),
                );
            }
        }
        assert!(checked > 4_000 && fell_back > 500, "{checked} {fell_back}");
    }
}
