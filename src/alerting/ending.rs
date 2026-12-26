use super::{Alert, AlertEventType, AlertSeverity, AlertingService};
use crate::domain::ActionType;
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::sync::Arc;
use uuid::Uuid;

/// One rule's warning input. The scheduler decides when a rule is due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EndingWarning {
    pub mitigation_id: Uuid,
    pub victim_ip: String,
    pub vector: String,
    pub action: ActionType,
    /// The rule's automatic stop.
    pub stop: Timestamp,
    pub blocked: Option<crate::domain::RenewalBlockedReason>,
    pub lifetime_capped: bool,
    /// When the attack closes if no end arrives. `None` for a blackhole with
    /// transit providers: its end does not depend on any attack.
    pub closes_at: Option<Timestamp>,
}

/// The rules already warned for, per POP and controller tenure. A new stop
/// warns again; an unchanged stop is silent. Only live rules stay here.
#[derive(Default)]
pub(crate) struct EndingWindow {
    told: HashMap<Uuid, Timestamp>,
}

impl EndingWindow {
    /// `warnings` has at most one entry per live rule whose stop is due. `live`
    /// holds every live rule of the POP, so rules that are gone leave no state.
    pub(crate) fn notify(
        &mut self,
        alerting: &Arc<AlertingService>,
        pop: &str,
        dry_run: bool,
        mut warnings: Vec<EndingWarning>,
        live: &HashSet<Uuid>,
    ) {
        self.told.retain(|id, _| live.contains(id));
        // No destination receives `attack.ending`: remember nothing.
        if !alerting.has_any_recipient(&AlertEventType::AttackEnding) {
            return;
        }
        const LIMIT: usize = 8;
        warnings.retain(|w| {
            live.contains(&w.mitigation_id) && self.told.get(&w.mitigation_id) != Some(&w.stop)
        });
        let urgency = |w: &EndingWarning| (w.stop, w.mitigation_id);
        let more = warnings.len().saturating_sub(LIMIT);
        if more > 0 {
            warnings.select_nth_unstable_by_key(LIMIT, urgency);
            warnings.truncate(LIMIT);
        }
        warnings.sort_unstable_by_key(urgency);
        for warning in warnings {
            let mut alert = warning_alert(pop, &warning, dry_run).mark_dry_run(dry_run);
            if more > 0 {
                let noun = if more == 1 { "rule is" } else { "rules are" };
                write!(alert.message, "\n{more} more {noun} close to automatic stop at this POP; check live rules in Rules and open attack details in Reports.").unwrap();
            }
            // Mark only after a destination took it into its queue. A full
            // queue leaves it for the next pass.
            if alerting.notify(alert) {
                self.told.insert(warning.mitigation_id, warning.stop);
            }
        }
    }
}

fn warning_alert(pop: &str, warning: &EndingWarning, dry_run: bool) -> Alert {
    let message = match warning.closes_at {
        Some(closes_at) => attack_message(pop, warning, closes_at, dry_run),
        None => format!(
            "prefixd withdraws this blackhole at {}. Traffic to the address can return after \
             that. We cannot see if the attack has ended.",
            warning.stop.strftime("%H:%M UTC")
        ),
    };
    let hash = Sha256::new()
        .chain_update(pop)
        .chain_update([0])
        .chain_update(warning.mitigation_id.as_bytes())
        .chain_update([0])
        .chain_update(warning.stop.to_string())
        .finalize();
    Alert {
        event_type: AlertEventType::AttackEnding,
        severity: AlertSeverity::Warning,
        title: "Mitigation Ending".into(),
        message,
        mitigation_id: Some(warning.mitigation_id.to_string()),
        victim_ip: Some(warning.victim_ip.clone()),
        vector: Some(warning.vector.clone()),
        action_type: Some(warning.action.to_string()),
        pop: Some(pop.into()),
        incident_id: Some(format!("attack-ending-{}", hex::encode(hash))),
        ..Alert::empty()
    }
}

fn attack_message(
    pop: &str,
    warning: &EndingWarning,
    closes_at: Timestamp,
    dry_run: bool,
) -> String {
    use crate::domain::RenewalBlockedReason::*;
    let stop = utc(warning.stop);
    let closes = utc(closes_at);
    let mut message = format!(
        "Mitigation for {} ({}) at {pop}: {}, automatic stop {stop}.\n",
        warning.victim_ip,
        clip(&warning.vector),
        warning.action,
    );
    if closes_at <= warning.stop {
        write!(message, "The attack closes at {closes}; after that time prefixd treats the attack as over and sends no further alert. A continuing attack needs a fresh event ID. ").unwrap();
    } else {
        write!(
            message,
            "The attack stays open without this rule after {stop} and closes at {closes}. "
        )
        .unwrap();
    }
    let id = warning.mitigation_id;
    if let Some(reason) = warning.blocked {
        message.push_str(match reason {
            Blackhole => "Blackhole rules are not renewed. ",
            WithdrawalWaiting => {
                "An unban is waiting. A successful extension clears the deferral. "
            }
            Paused => "Automation is paused. Resume automation only if renewal can still move the deadline. ",
            Safelisted => "The address is on the safelist. Check the safelist entry. ",
            OwnershipConflict => "Rule ownership is in conflict. Check ownership before acting. ",
            PolicyChanged => {
                "Current policy no longer selects this rule. Check the playbook and inventory. "
            }
            NoRenewingAttack => "No open attack can renew this rule. Check the detector. ",
            LimitReached => "The rule has reached its renewal limit. ",
        });
    }
    if dry_run {
        write!(message, "Rule {id} is a simulation and cannot be extended. Review the result before using enforced mode.").unwrap();
    } else if warning.blocked == Some(Blackhole) {
        write!(
            message,
            "After blackhole {id} is withdrawn, an admin can request another if still needed."
        )
        .unwrap();
    } else if warning.lifetime_capped {
        write!(message, "The lifetime cap prevents a later stop. After rule {id} is withdrawn, create a new rule if still needed.").unwrap();
    } else if matches!(
        warning.blocked,
        Some(Safelisted | OwnershipConflict | PolicyChanged)
    ) {
        write!(message, "Review rule {id} before the stop.").unwrap();
    } else {
        write!(message, "If protection is still needed, extend rule {id} before expiry with a reason and an allowed remaining TTL that moves the deadline forward.").unwrap();
    }
    message
}

fn utc(at: Timestamp) -> impl std::fmt::Display {
    at.strftime("%Y-%m-%d %H:%M:%S UTC")
}

/// Detector text has no useful length of its own; one line always fits.
fn clip(text: &str) -> &str {
    super::clip_to_limit(text, 120)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerting::{discord, opsgenie, pagerduty, slack, teams, telegram};
    use crate::domain::ActionType;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn warning(id: u128, stop: &str, closes_at: &str) -> EndingWarning {
        EndingWarning {
            mitigation_id: Uuid::from_u128(id),
            victim_ip: "203.0.113.10".into(),
            vector: "udp_flood".into(),
            action: ActionType::Police,
            stop: at(stop),
            closes_at: Some(at(closes_at)),
            blocked: None,
            lifetime_capped: false,
        }
    }

    fn service(config: serde_json::Value) -> Arc<AlertingService> {
        let mut service = AlertingService::new(serde_json::from_value(config).unwrap());
        Arc::get_mut(&mut service).unwrap().http_client = None;
        service
    }

    fn one_destination() -> Arc<AlertingService> {
        service(serde_json::json!({
            "destinations": [{"type": "generic", "url": "http://127.0.0.1:9"}]
        }))
    }

    fn live(ids: &[u128]) -> HashSet<Uuid> {
        ids.iter().map(|id| Uuid::from_u128(*id)).collect()
    }

    #[test]
    fn the_last_warning_says_the_attack_closes_and_no_alert_follows() {
        let alert = warning_alert(
            "iad1",
            &warning(1, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z"),
            false,
        );
        assert_eq!(
            alert.message,
            "Mitigation for 203.0.113.10 (udp_flood) at iad1: police, automatic stop 2026-01-01 06:00:00 UTC.\n\
             The attack closes at 2026-01-01 05:50:00 UTC; after that time prefixd treats the attack as over and sends no further alert. A continuing attack needs a fresh event ID. If protection is still needed, extend rule 00000000-0000-0000-0000-000000000001 before expiry with a reason and an allowed remaining TTL that moves the deadline forward."
        );
        // Equal times are the same last-warning case.
        let equal = warning_alert(
            "iad1",
            &warning(1, "2026-01-01T06:00:00Z", "2026-01-01T06:00:00Z"),
            false,
        );
        assert!(
            equal
                .message
                .contains("The attack closes at 2026-01-01 06:00:00 UTC;")
        );
        assert!(
            equal
                .message
                .contains("prefixd treats the attack as over and sends no further alert")
        );
    }

    #[test]
    fn a_warning_when_the_attack_outlives_the_rule_says_it_stays_open() {
        let alert = warning_alert(
            "iad1",
            &warning(1, "2026-01-01T06:00:00Z", "2026-01-01T07:00:00Z"),
            false,
        );
        assert_eq!(
            alert.message,
            "Mitigation for 203.0.113.10 (udp_flood) at iad1: police, automatic stop 2026-01-01 06:00:00 UTC.\n\
             The attack stays open without this rule after 2026-01-01 06:00:00 UTC and closes at 2026-01-01 07:00:00 UTC. If protection is still needed, extend rule 00000000-0000-0000-0000-000000000001 before expiry with a reason and an allowed remaining TTL that moves the deadline forward."
        );
    }

    #[test]
    fn the_alert_is_warning_severity_with_rule_fields_and_an_incident_key() {
        let w = warning(7, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z");
        let alert = warning_alert("iad1", &w, false);
        assert_eq!(alert.event_type, AlertEventType::AttackEnding);
        assert_eq!(
            serde_json::to_value(&alert).unwrap()["event_type"],
            "attack.ending"
        );
        assert_eq!(alert.severity.label(), "warning");
        let id = w.mitigation_id.to_string();
        assert_eq!(alert.mitigation_id.as_deref(), Some(id.as_str()));
        assert_eq!(alert.victim_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(alert.vector.as_deref(), Some("udp_flood"));
        assert_eq!(alert.action_type.as_deref(), Some("police"));
        assert_eq!(alert.pop.as_deref(), Some("iad1"));
        assert!(!alert.resolves());
        assert!(
            alert
                .incident_id
                .as_deref()
                .unwrap()
                .starts_with("attack-ending-")
        );
        // The same POP, rule and stop keep the key after a restart. A moved
        // stop, another rule or another POP gets another key.
        assert_eq!(
            warning_alert("iad1", &w, false).incident_id,
            alert.incident_id
        );
        assert_ne!(
            warning_alert(
                "iad1",
                &warning(7, "2026-01-01T06:05:00Z", "2026-01-01T05:50:00Z"),
                false
            )
            .incident_id,
            alert.incident_id
        );
        assert_ne!(
            warning_alert(
                "iad2",
                &warning(7, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z"),
                false
            )
            .incident_id,
            alert.incident_id
        );
        assert_ne!(
            warning_alert(
                "iad1",
                &warning(8, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z"),
                false
            )
            .incident_id,
            alert.incident_id
        );
    }

    #[test]
    fn every_blocked_reason_says_why_and_gives_an_action_that_fits() {
        use crate::domain::RenewalBlockedReason::*;
        for (reason, phrase, action) in [
            (Blackhole, "Blackhole", "an admin"),
            (WithdrawalWaiting, "unban", "extend rule"),
            (Paused, "paused", "Resume automation"),
            (Safelisted, "safelist", "Check the safelist entry"),
            (OwnershipConflict, "ownership", "Check ownership"),
            (PolicyChanged, "policy", "playbook and inventory"),
            (NoRenewingAttack, "No open attack", "Check the detector"),
            (LimitReached, "renewal limit", "extend rule"),
        ] {
            for closes_at in ["2026-01-01T05:50:00Z", "2026-01-01T07:00:00Z"] {
                let mut w = warning(1, "2026-01-01T06:00:00Z", closes_at);
                w.blocked = Some(reason);
                let message = warning_alert("iad1", &w, false).message;
                assert!(
                    message.contains(phrase) && message.contains(action),
                    "{message}"
                );
            }
        }
        // A pause names the pause and never asks about the detector.
        let mut paused = warning(1, "2026-01-01T06:00:00Z", "2026-01-01T07:00:00Z");
        paused.blocked = Some(Paused);
        let message = warning_alert("iad1", &paused, false).message;
        assert!(message.contains("Automation is paused."));
        assert!(message.contains("Resume automation only if renewal can still move the deadline."));
        assert!(!message.contains("detector"));
    }

    #[test]
    fn text_has_whole_seconds_while_the_key_keeps_the_exact_stop() {
        let w = warning(
            7,
            "2026-01-01T06:00:00.123456Z",
            "2026-01-01T05:50:00.987654Z",
        );
        let alert = warning_alert("iad1", &w, false);
        assert!(
            alert
                .message
                .contains("automatic stop 2026-01-01 06:00:00 UTC.")
        );
        assert!(alert.message.contains("closes at 2026-01-01 05:50:00 UTC;"));
        assert!(!alert.message.contains(".123456"));
        assert!(!alert.message.contains(".987654"));

        // Same POP and rule, another exact stop in the same second: same text,
        // another key.
        let next = warning(
            7,
            "2026-01-01T06:00:00.123457Z",
            "2026-01-01T05:50:00.987654Z",
        );
        let other = warning_alert("iad1", &next, false);
        assert_eq!(alert.message, other.message);
        assert_ne!(alert.incident_id, other.incident_id);
        assert_eq!(
            warning_alert("iad1", &w, false).incident_id,
            alert.incident_id,
            "the same exact stop keeps its key"
        );
    }

    #[test]
    fn all_seven_destinations_render_the_same_fields_and_remedy() {
        use crate::domain::RenewalBlockedReason::*;
        for (closes_at, wording, blocked, phrase, action) in [
            (
                "2026-01-01T05:50:00Z",
                "prefixd treats the attack as over and sends no further alert",
                Some(Paused),
                "Automation is paused.",
                "Resume automation only if renewal can still move the deadline.",
            ),
            (
                "2026-01-01T07:00:00Z",
                "The attack stays open without this rule",
                Some(Safelisted),
                "The address is on the safelist.",
                "Check the safelist entry.",
            ),
            (
                "2026-01-01T07:00:00Z",
                "The attack stays open without this rule",
                None,
                "",
                "extend rule 00000000-0000-0000-0000-000000000001",
            ),
        ] {
            let mut w = warning(1, "2026-01-01T06:00:00Z", closes_at);
            w.blocked = blocked;
            let alert = warning_alert("iad1", &w, false);
            let incident = alert.incident_id.clone().unwrap();
            let generic_body = serde_json::to_value(&alert).unwrap();
            let pd = pagerduty::build_payload(&alert, "routing-key");
            let ops = opsgenie::build_requests(&alert, "us");
            assert_eq!(pd["event_action"], "trigger");
            assert_eq!(pd["dedup_key"], incident.as_str());
            assert_eq!(ops.len(), 1);
            assert_eq!(ops[0].action, opsgenie::Action::Create);
            assert_eq!(ops[0].payload["alias"], incident.as_str());
            assert!(ops[0].payload["message"].as_str().unwrap().chars().count() <= 130);
            let outputs = [
                slack::build_payload(&alert, None).to_string(),
                discord::build_payload(&alert).to_string(),
                teams::build_payload(&alert).to_string(),
                telegram::build_message(&alert),
                pd.to_string(),
                ops[0].payload.to_string(),
                generic_body.to_string(),
            ];
            for payload in outputs {
                for needle in [
                    "203.0.113.10",
                    "udp_flood",
                    "police",
                    "iad1",
                    "2026-01-01 06:00:00 UTC",
                    wording,
                    phrase,
                    action,
                ] {
                    if !needle.is_empty() {
                        assert!(payload.contains(needle), "{needle}: {payload}");
                    }
                }
            }
            for key in ["victim_ip", "vector", "action_type", "pop", "incident_id"] {
                assert!(generic_body[key].is_string(), "{key}");
            }
            assert_eq!(generic_body["event_type"], "attack.ending");
            assert_eq!(pd["payload"]["custom_details"]["action_type"], "police");
            assert_eq!(ops[0].payload["details"]["action_type"], "police");
        }
    }

    #[test]
    fn a_long_vector_fits_every_destination() {
        let mut w = warning(1, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z");
        w.vector = "\u{20ac}".repeat(300);
        let alert = warning_alert("iad1", &w, false);
        assert!(alert.message.contains("(\u{20ac}"));
        let slack = slack::build_payload(&alert, None).to_string();
        assert!(alert.message.len() < 3000, "{}", alert.message.len());
        assert!(slack.contains("2026-01-01 06:00:00 UTC"));
        let ops = opsgenie::build_payload(&alert);
        assert!(ops["message"].as_str().unwrap().chars().count() <= 130);
        let pd = pagerduty::build_payload(&alert, "routing-key");
        assert!(pd["payload"]["summary"].as_str().unwrap().len() <= 1024);
    }

    #[tokio::test]
    async fn one_warning_per_rule_and_unchanged_stop_never_warns_twice() {
        let service = one_destination();
        let mut window = EndingWindow::default();
        let live = live(&[1, 2]);
        let first = warning(1, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z");
        let second = warning(2, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z");
        window.notify(
            &service,
            "iad1",
            false,
            vec![first.clone(), second.clone()],
            &live,
        );
        let sent = std::mem::take(&mut *service.lock_notified());
        assert_eq!(sent.len(), 2, "one message per rule, never grouped");
        assert_ne!(sent[0].incident_id, sent[1].incident_id);

        // A renewal-like pass with the same stop sends nothing.
        window.notify(&service, "iad1", false, vec![first.clone()], &live);
        assert!(service.lock_notified().is_empty());

        // A moved stop warns again under a new key.
        let moved = warning(1, "2026-01-01T06:10:00Z", "2026-01-01T05:50:00Z");
        window.notify(&service, "iad1", false, vec![moved], &live);
        let sent = std::mem::take(&mut *service.lock_notified());
        assert_eq!(sent.len(), 1);
        assert_ne!(
            sent[0].incident_id.as_deref(),
            warning_alert("iad1", &first, false).incident_id.as_deref()
        );
    }

    #[tokio::test]
    async fn state_is_removed_when_the_rule_is_gone_and_ignores_non_live_rules() {
        let service = one_destination();
        let mut window = EndingWindow::default();
        let one = warning(1, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z");
        let live_one = live(&[1]);
        window.notify(&service, "iad1", false, vec![one.clone()], &live_one);
        assert_eq!(std::mem::take(&mut *service.lock_notified()).len(), 1);
        assert!(window.told.contains_key(&Uuid::from_u128(1)));

        // A warning for a rule absent from `live` neither sends nor grows state.
        let ghost = warning(9, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z");
        window.notify(&service, "iad1", false, vec![ghost], &live_one);
        assert!(service.lock_notified().is_empty());
        assert!(!window.told.contains_key(&Uuid::from_u128(9)));

        // Once the rule is gone, its state is removed; the same stop later is new.
        window.notify(&service, "iad1", false, Vec::new(), &HashSet::new());
        assert!(window.told.is_empty());
        window.notify(&service, "iad1", false, vec![one], &live_one);
        assert_eq!(std::mem::take(&mut *service.lock_notified()).len(), 1);
    }

    #[tokio::test]
    async fn a_full_queue_does_not_mark_the_warning_and_the_next_pass_retries() {
        let destination = serde_json::json!({"type": "generic", "url": "http://127.0.0.1:9"});
        let service = service(serde_json::json!({
            "destinations": [destination, destination]
        }));
        let fill = |index: usize| {
            let queue = service.destination_in_flight[index].clone();
            let free = u32::try_from(queue.available_permits()).unwrap();
            queue.try_acquire_many_owned(free).unwrap()
        };
        let mut window = EndingWindow::default();
        let live = live(&[1]);
        let one = warning(1, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z");
        let mut pass = || {
            window.notify(&service, "iad1", false, vec![one.clone()], &live);
            std::mem::take(&mut *service.lock_notified()).len()
        };
        let (first, second) = (fill(0), fill(1));
        assert_eq!([pass(), pass()], [1, 1], "full queues retry, never mark");
        drop(second);
        assert_eq!([pass(), pass()], [1, 0], "one queue accepted, then marked");
        drop(first);
        assert_eq!(pass(), 0);
    }

    #[tokio::test]
    async fn filtered_destinations_do_not_grow_state() {
        for config in [
            serde_json::json!({
                "events": ["mitigation.created"],
                "destinations": [{"type": "generic", "url": "http://127.0.0.1:9"}]
            }),
            serde_json::json!({
                "destinations": [{
                    "type": "generic",
                    "url": "http://127.0.0.1:9",
                    "events": ["mitigation.created"]
                }]
            }),
        ] {
            let service = service(config);
            let mut window = EndingWindow::default();
            let live = live(&[1]);
            let one = warning(1, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z");
            window.notify(&service, "iad1", false, vec![one], &live);
            assert!(service.lock_notified().is_empty());
            assert!(window.told.is_empty());
        }
    }

    #[test]
    fn attack_ending_is_filterable_and_needs_opt_in_on_explicit_lists() {
        assert!(AlertEventType::ALL.contains(&AlertEventType::AttackEnding));
        assert!(AlertEventType::ALL_STRINGS.contains(&"attack.ending"));
        assert_eq!(
            serde_json::from_value::<AlertEventType>(serde_json::json!("attack.ending")).unwrap(),
            AlertEventType::AttackEnding
        );
        assert_eq!(AlertEventType::AttackEnding.to_string(), "attack.ending");
        assert_eq!(
            serde_json::to_value(AlertEventType::AttackEnding).unwrap(),
            serde_json::json!("attack.ending")
        );

        let global_filtered = AlertingService::new(
            serde_json::from_value(serde_json::json!({
                "events": ["mitigation.created"],
                "destinations": [{"type": "generic", "url": "http://127.0.0.1:9"}]
            }))
            .unwrap(),
        );
        assert!(!global_filtered.has_any_recipient(&AlertEventType::AttackEnding));
        let (explicit, _) = crate::alerting::AlertingConfig::from_yaml(
            "destinations:\n  - type: generic\n    url: http://127.0.0.1:9\n    events: [mitigation.created]\n",
        )
        .unwrap();
        assert!(!AlertingService::new(explicit).has_any_recipient(&AlertEventType::AttackEnding));
        let (opted_in, _) = crate::alerting::AlertingConfig::from_yaml(
            "events: [mitigation.created]\ndestinations:\n  - type: generic\n    url: http://127.0.0.1:9\n    events: [attack.ending]\n",
        )
        .unwrap();
        assert!(AlertingService::new(opted_in).has_any_recipient(&AlertEventType::AttackEnding));
    }

    #[tokio::test]
    async fn dry_run_marks_the_warning_as_not_announced() {
        let service = one_destination();
        let mut window = EndingWindow::default();
        let live = live(&[1]);
        window.notify(
            &service,
            "iad1",
            true,
            vec![warning(1, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z")],
            &live,
        );
        let alert = service.lock_notified().pop().unwrap();
        assert!(alert.dry_run);
        assert_eq!(alert.title, "Dry Run: Mitigation Ending");
        assert!(alert.message.ends_with("— dry run, not announced"));
        assert_eq!(serde_json::to_value(&alert).unwrap()["dry_run"], true);
    }

    #[tokio::test]
    async fn a_restart_sends_again_under_the_same_incident_key() {
        let first_service = one_destination();
        let live = live(&[1]);
        let one = warning(1, "2026-01-01T06:00:00Z", "2026-01-01T05:50:00Z");
        let mut first = EndingWindow::default();
        first.notify(&first_service, "iad1", false, vec![one.clone()], &live);
        let sent = first_service.lock_notified().pop().unwrap();

        let second_service = one_destination();
        let mut second = EndingWindow::default();
        second.notify(&second_service, "iad1", false, vec![one], &live);
        let again = second_service.lock_notified().pop().unwrap();
        assert_eq!(sent.incident_id, again.incident_id);
        assert_eq!(
            pagerduty::build_payload(&sent, "key")["dedup_key"],
            pagerduty::build_payload(&again, "key")["dedup_key"]
        );
        assert_eq!(
            opsgenie::build_payload(&sent)["alias"],
            opsgenie::build_payload(&again)["alias"]
        );
    }
}
