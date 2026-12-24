use super::{Alert, AlertEventType, AlertSeverity, AlertingService};
use crate::domain::{AttackCoverage, AttackRow};
use crate::scrubber::DiversionStatus;
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

/// After a message, the next one for the same customer waits this long.
const QUIET: Duration = Duration::from_secs(300);
/// Each destination has a bounded queue. Customers above this wait for the next
/// pass, so an attack on many of them does not fill it.
const MESSAGES_PER_PASS: usize = 8;
const LISTED: usize = 10;
/// Slack refuses a text over 3,000 characters. This leaves room for the ending.
const LIST_BYTES: usize = 2550;

/// What an outstanding scrubber diversion for its victim means for an open attack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Diverted {
    /// It is announced and matches the attack.
    All,
    /// It is announced, but the attack can have traffic that it does not match.
    Part,
    /// It protects nothing now.
    Not(DiversionStatus),
}

impl Diverted {
    pub(crate) fn announced(self) -> bool {
        !matches!(self, Self::Not(_))
    }

    fn note(self) -> &'static str {
        match self {
            Self::All | Self::Part => "; a scrubber diversion covers only part of its traffic",
            Self::Not(DiversionStatus::Pending) => "; its scrubber diversion is not confirmed yet",
            Self::Not(DiversionStatus::Withdrawing) => {
                "; its scrubber diversion is being withdrawn"
            }
            Self::Not(_) => "; its scrubber diversion is no longer confirmed",
        }
    }
}

/// The attacks already in a message, for one tenure of the fence. It follows the
/// open attacks and has no cap of its own.
#[derive(Default)]
pub(crate) struct UnprotectedWindow {
    /// An attack that had a live rule is new again once it has none.
    told: HashSet<(Uuid, bool)>,
    /// Those with an announced diversion in the last pass that could read them.
    announced: HashSet<Uuid>,
    sent: HashMap<Option<String>, Instant>,
}

impl UnprotectedWindow {
    /// Called only after a complete pass. `diverted` is `None` when the diversions
    /// could not be read: then no attack is left out.
    pub(crate) fn notify(
        &mut self,
        alerting: &Arc<AlertingService>,
        pop: &str,
        dry_run: bool,
        customers: HashMap<Option<String>, Vec<AttackRow>>,
        diverted: Option<HashMap<Uuid, Diverted>>,
    ) {
        // An attack counts as told once a destination took the message into its
        // queue. Otherwise the next pass tries again.
        if !alerting.has_any_recipient(&AlertEventType::AttackUnprotected) {
            return;
        }
        let due = self.due(customers, diverted.as_ref());
        let diverted = diverted.unwrap_or_default();
        for (customer, attacks) in due {
            let alert =
                warning(pop, customer.as_deref(), &attacks, &diverted).mark_dry_run(dry_run);
            if alerting.notify(alert) {
                self.mark(customer, &attacks);
            }
        }
    }

    fn due(
        &mut self,
        mut customers: HashMap<Option<String>, Vec<AttackRow>>,
        diverted: Option<&HashMap<Uuid, Diverted>>,
    ) -> Vec<(Option<String>, Vec<AttackRow>)> {
        let at = Instant::now();
        self.sent.retain(|_, sent| at.duration_since(*sent) < QUIET);

        if let Some(diverted) = diverted {
            let announced: HashSet<_> = (diverted.iter())
                .filter(|(_, diverted)| diverted.announced())
                .map(|(id, _)| *id)
                .collect();
            // An attack that loses its diversion is new again.
            let before = std::mem::replace(&mut self.announced, announced);
            (self.told).retain(|(id, _)| !before.contains(id) || self.announced.contains(id));
            for attacks in customers.values_mut() {
                attacks.retain(|attack| diverted.get(&attack.event_id) != Some(&Diverted::All));
            }
        }
        if !self.told.is_empty() {
            let current: HashSet<_> = customers.values().flatten().map(key).collect();
            self.told.retain(|key| current.contains(key));
        }
        for attacks in customers.values_mut() {
            attacks.retain(|attack| !self.told.contains(&key(attack)));
            attacks.sort_by_key(urgency);
        }
        let mut due: Vec<_> = customers
            .into_iter()
            .filter(|(customer, attacks)| !self.sent.contains_key(customer) && !attacks.is_empty())
            .collect();
        due.sort_by_key(|(_, attacks)| urgency(&attacks[0]));
        due.truncate(MESSAGES_PER_PASS);
        due
    }

    fn mark(&mut self, customer: Option<String>, attacks: &[AttackRow]) {
        self.told.extend(attacks.iter().map(key));
        self.sent.insert(customer, Instant::now());
    }
}

fn key(attack: &AttackRow) -> (Uuid, bool) {
    (attack.event_id, attack.rules_live > 0)
}

fn urgency(attack: &AttackRow) -> (Timestamp, Uuid) {
    (attack.ingested_at, attack.event_id)
}

fn warning(
    pop: &str,
    customer: Option<&str>,
    attacks: &[AttackRow],
    diverted: &HashMap<Uuid, Diverted>,
) -> Alert {
    let mut message = format!(
        "{} open attack{} at {pop} without a complete set of rules, for {}.",
        attacks.len(),
        if attacks.len() == 1 { "" } else { "s" },
        customer.map_or_else(
            || "addresses outside inventory".into(),
            |id| format!("customer {}", clip(id))
        ),
    );
    let mut listed = 0;
    for attack in attacks.iter().take(LISTED) {
        let line = format!(
            "\n{} {} from {}, since {}: {}{}",
            attack.victim_ip,
            clip(&attack.vector),
            clip(&attack.source),
            utc(attack.ingested_at),
            problem(attack),
            (diverted.get(&attack.event_id)).map_or("", |diverted| diverted.note())
        );
        if message.len() + line.len() > LIST_BYTES {
            break;
        }
        message.push_str(&line);
        listed += 1;
    }
    if attacks.len() > listed {
        write!(message, "\n{} more.", attacks.len() - listed).unwrap();
    }
    message.push_str(
        "\nprefixd creates no rule for these by itself. Check the open attacks on the Reports page and create a manual mitigation where one is still needed.",
    );
    if attacks.iter().any(|a| diverted.contains_key(&a.event_id)) {
        message.push_str(
            "\nAn address with a scrubber diversion gets no other rule until the diversion is withdrawn. Check the Scrubbers page.",
        );
    }
    let hash = Sha256::new()
        .chain_update(pop)
        .chain_update([0, u8::from(customer.is_some())])
        .chain_update(customer.unwrap_or_default())
        .finalize();
    Alert {
        event_type: AlertEventType::AttackUnprotected,
        severity: AlertSeverity::Warning,
        title: "Attack Without a Rule".into(),
        message,
        customer_id: customer.map(Into::into),
        pop: Some(pop.into()),
        incident_id: Some(format!("open-attacks-{}", hex::encode(hash))),
        ..Alert::empty()
    }
}

fn problem(attack: &AttackRow) -> String {
    let reason = attack
        .outcome_reason
        .as_deref()
        .map(|reason| format!(" ({})", clip(reason)))
        .unwrap_or_default();
    match attack.coverage() {
        AttackCoverage::Unknown if attack.rules_live > 0 => {
            format!("no answer was stored for this ban; check its live rules{reason}")
        }
        AttackCoverage::Unknown => {
            format!("no answer was stored for this ban, and it has no rule{reason}")
        }
        AttackCoverage::Some => format!("some rules were refused{reason}"),
        _ if attack.rules_linked > 0 => "its rule ended".into(),
        _ => format!("no rule: {}{reason}", attack.outcome.as_str()),
    }
}

fn utc(at: Timestamp) -> impl std::fmt::Display {
    at.strftime("%Y-%m-%d %H:%M:%S UTC")
}

/// Detector text has no useful length of its own; one line always fits.
fn clip(text: &str) -> &str {
    &text[..text.floor_char_boundary(120)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::EventOutcome;

    fn attack(index: u8, text: &str) -> AttackRow {
        AttackRow {
            event_id: Uuid::from_u128(index.into()),
            source: text.into(),
            victim_ip: format!("203.0.113.{index}"),
            vector: text.into(),
            ingested_at: jiff::Timestamp::from_second(1_000_000).unwrap(),
            outcome: EventOutcome::GuardrailRejected,
            outcome_reason: Some(text.into()),
            attack_mode: "enforced".into(),
            rules_refused: 1,
            ended_at: None,
            ended_by: None,
            rules_linked: 0,
            rules_live: 0,
            live_until: None,
            rules: Vec::new(),
        }
    }

    #[test]
    fn the_longest_message_fits_every_destination() {
        let long = "\u{20ac}".repeat(300);
        let attacks: Vec<_> = (0..60).map(|index| attack(index, &long)).collect();
        let diverted = (attacks.iter())
            .map(|attack| (attack.event_id, Diverted::Part))
            .collect();
        let alert = warning("iad1", Some(&long), &attacks, &diverted);
        assert!(alert.message.contains("covers only part of its traffic"));
        assert!(alert.message.ends_with("Check the Scrubbers page."));
        assert!(alert.message.contains("\n203.0.113.0 "));
        assert!(alert.message.contains(" more.\nprefixd creates no rule"));
        let slack = crate::alerting::slack::build_payload(&alert, None).to_string();
        assert!(alert.message.len() < 3000, "{}", alert.message.len());
        assert!(slack.contains("60 open attacks at iad1"));
        let opsgenie = crate::alerting::opsgenie::build_payload(&alert.mark_dry_run(true));
        let title = opsgenie["message"].as_str().unwrap();
        assert!(title.starts_with("Dry Run: Attack Without a Rule: \u{20ac}"));
        assert!((128..=130).contains(&title.len()), "{title}");
        assert_eq!(opsgenie["details"]["customer_id"], long);

        let short: Vec<_> = (0..12).map(|index| attack(index, "udp_flood")).collect();
        let alert = warning("iad1", None, &short, &HashMap::new());
        assert!(!alert.message.contains("scrubber"));
        assert!(
            alert
                .message
                .contains("\n203.0.113.9 udp_flood from udp_flood")
        );
        assert!(alert.message.contains("for addresses outside inventory."));
        assert!(alert.message.contains("\n2 more."), "{}", alert.message);
    }

    impl UnprotectedWindow {
        /// The messages of one pass, all taken by a destination.
        fn tell(&mut self, customers: HashMap<Option<String>, Vec<AttackRow>>) -> usize {
            self.tell_diverted(customers, None)
        }

        fn tell_diverted(
            &mut self,
            customers: HashMap<Option<String>, Vec<AttackRow>>,
            diverted: Option<&HashMap<Uuid, Diverted>>,
        ) -> usize {
            let due = self.due(customers, diverted);
            for (customer, attacks) in &due {
                self.mark(customer.clone(), attacks);
            }
            due.len()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_pass_leaves_room_in_the_queue_and_tells_everyone_in_the_end() {
        let customers = || -> HashMap<_, _> {
            (0..20)
                .map(|index| (Some(format!("c{index}")), vec![attack(index, "x")]))
                .collect()
        };
        let mut window = UnprotectedWindow::default();
        let told: Vec<_> = (0..4).map(|_| window.tell(customers())).collect();
        assert_eq!(told, [8, 8, 4, 0]);
    }

    /// An attack counts as told once one destination took the message.
    #[tokio::test]
    async fn a_message_that_no_queue_takes_is_tried_again() {
        let destination = serde_json::json!({"type": "generic", "url": "http://127.0.0.1:9"});
        let config =
            serde_json::from_value(serde_json::json!({"destinations": [destination, destination]}));
        let alerting = AlertingService::new(config.unwrap());
        let fill = |index: usize| {
            let queue = alerting.destination_in_flight[index].clone();
            let free = u32::try_from(queue.available_permits()).unwrap();
            queue.try_acquire_many_owned(free).unwrap()
        };
        let mut window = UnprotectedWindow::default();
        let mut pass = || {
            let customers = HashMap::from([(None, vec![attack(1, "x")])]);
            window.notify(&alerting, "iad1", false, customers, None);
            std::mem::take(&mut *alerting.lock_notified()).len()
        };
        let (first, second) = (fill(0), fill(1));
        assert_eq!([pass(), pass()], [1, 1]);
        drop(second);
        assert_eq!([pass(), pass()], [1, 0]);
        drop(first);
        assert_eq!(pass(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_attack_is_told_again_only_when_it_loses_its_last_rule() {
        let one = |live: i64| {
            HashMap::from([(
                None,
                vec![AttackRow {
                    rules_live: live,
                    rules_linked: 1,
                    ..attack(1, "x")
                }],
            )])
        };
        let mut window = UnprotectedWindow::default();
        assert_eq!(window.tell(one(1)), 1);
        tokio::time::advance(QUIET).await;
        assert_eq!(window.tell(one(1)), 0);
        assert_eq!(window.tell(one(0)), 1);
        tokio::time::advance(QUIET).await;
        assert_eq!(window.tell(one(0)), 0);
    }

    /// Each step is one pass more than five minutes after the last one.
    #[tokio::test(start_paused = true)]
    async fn an_attack_is_told_again_when_it_loses_its_diversion() {
        use DiversionStatus::{Active, Pending, Withdrawing};
        let id = attack(1, "x").event_id;
        for (steps, name) in [
            (
                vec![
                    (Some(Some(Diverted::All)), 0),
                    (Some(Some(Diverted::Not(Withdrawing))), 1),
                    (Some(None), 0),
                ],
                "covered from the start",
            ),
            (
                vec![
                    (Some(None), 1),
                    (Some(Some(Diverted::Not(Pending))), 0),
                    (Some(Some(Diverted::All)), 0),
                    (Some(Some(Diverted::Not(Active))), 1),
                    (Some(Some(Diverted::Not(Withdrawing))), 0),
                ],
                "diverted after the alert",
            ),
            (
                vec![
                    (Some(Some(Diverted::Part)), 1),
                    (Some(Some(Diverted::Part)), 0),
                    (None, 0),
                    (Some(Some(Diverted::Part)), 0),
                    (Some(None), 1),
                    (Some(None), 0),
                ],
                "partly covered",
            ),
            (
                vec![
                    (Some(Some(Diverted::All)), 0),
                    (None, 1),
                    (Some(Some(Diverted::All)), 0),
                    (Some(None), 1),
                ],
                "one failed read",
            ),
        ] {
            let mut window = UnprotectedWindow::default();
            for (step, (read, expected)) in steps.into_iter().enumerate() {
                tokio::time::advance(QUIET).await;
                let diverted =
                    read.map(|state| state.map(|state| (id, state)).into_iter().collect());
                let customers = HashMap::from([(None, vec![attack(1, "x")])]);
                let told = window.tell_diverted(customers, diverted.as_ref());
                assert_eq!(told, expected, "{name}, step {step}");
            }
        }
    }
}
