//! ADR 045, section 6: which rules an unban ends while other attacks are open.
use super::*;

mod compare;

const OTHER: &str = "alertmanager";
const ALERTS: &str = "/v1/signals/alertmanager";

/// Room for many rules, and no hold.
fn roomy(settings: &mut Settings) {
    settings.quotas.max_active_per_customer = 1000;
    settings.quotas.max_new_per_minute = 1000;
}

fn from(source: &str, id: &str, action: &str) -> Value {
    let mut report = report(id, action);
    report["source"] = json!(source);
    report
}

/// About an address with no service, so that each port gets its own rule. 0 is none.
fn on_port(mut report: Value, port: u16) -> Value {
    report["victim_ip"] = json!("203.0.113.40");
    if port != 0 {
        report["top_dst_ports"] = json!([port]);
    }
    report
}

impl World {
    /// One report a second later, so that no two rules share an instant.
    async fn send(&self, report: Value) -> Value {
        self.advance(1);
        let (status, answer) = self.event(report).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        answer
    }

    /// An alert ends exactly its own firing.
    pub(super) async fn alert(&self, id: &str, status: &str, victim: &str) -> Value {
        self.advance(1);
        let alert = alertmanager(id, status, victim);
        let (code, mut answer) = self.call("POST", ALERTS, alert).await;
        assert_eq!(code, StatusCode::OK, "{answer}");
        answer["results"][0].take()
    }

    /// The status, and the rules by their age: `withdrawn [0], kept [1]`.
    async fn said(&self, answer: &Value) -> String {
        let rules = self.rules().await;
        let numbers = |ids: &Value| -> Vec<usize> {
            let ids = ids.as_array().cloned().unwrap_or_default();
            let mut numbers: Vec<_> = (ids.iter())
                .map(|id| {
                    let same = |rule: &crate::domain::Mitigation| json!(rule.mitigation_id) == *id;
                    rules.iter().position(same).unwrap()
                })
                .collect();
            numbers.sort_unstable();
            numbers
        };
        let targets = match &answer["mitigation_ids"] {
            // An alert names only the first.
            Value::Null => json!(
                answer["mitigation_id"]
                    .as_str()
                    .into_iter()
                    .collect::<Vec<_>>()
            ),
            ids => ids.clone(),
        };
        let status = answer["status"].as_str().unwrap_or("-");
        match numbers(&answer["kept_mitigation_ids"]) {
            kept if kept.is_empty() => format!("{status} {:?}", numbers(&targets)),
            kept => format!("{status} {:?}, kept {kept:?}", numbers(&targets)),
        }
    }

    async fn set_sources(&self, sources: &[&str]) {
        self.state.correlation_config.write().await.value = correlation(sources);
    }

    async fn stored(&self, source: &str, id: &str) -> crate::db::UnbanReplay {
        let pop = &self.state.settings.pop;
        let stored = self.state.repo.find_unban_replay(pop, source, id).await;
        stored.unwrap().unwrap()
    }

    /// The operation of each finished withdrawal.
    async fn withdrawn_by(&self) -> Vec<Value> {
        let path = "/v1/audit?limit=100";
        let audit = self.call("GET", path, Value::Null).await.1;
        let entries = audit["entries"].as_array().unwrap().iter();
        entries
            .filter(|entry| entry["action"] == "withdraw")
            .map(|entry| entry["details"]["operation_id"].clone())
            .collect()
    }

    fn deletes(&self, fail: bool) {
        self.speaker.fail_flowspec_deletes.store(fail, SeqCst);
    }

    /// Another resend: the same answer, no rule changed and no speaker call.
    async fn repeats(&self, unban: &Value, first: &Value) {
        let (rules, calls) = (self.rules().await, self.speaker.all_deletes());
        assert_eq!(&self.send(unban.clone()).await, first);
        assert_eq!(self.rules().await, rules);
        assert_eq!(self.speaker.all_deletes(), calls);
    }
}

/// The answers, the rules and the deletes of a day with holds, shared rules and
/// resends, as they were before a decision could be stored.
pub(super) async fn an_unban_with_every_source_off_is_as_it_was(db: Db) {
    let w = World::new(&db, |settings| {
        roomy(settings);
        settings.timers.unban_hold_seconds = 60;
        settings.correlation = correlation(&[]);
    });
    let start = w.clock.now();
    let mut log = Vec::new();
    // A pause in seconds, the report and its port. `-` ends, `=` is a resend.
    for (wait, step, source, id, port) in [
        (0, "+", FNM, "old", 80),
        (61, "+", FNM, "young", 53),
        (0, "+", OTHER, "shared", 53),
        (0, "-", FNM, "end", 0),
        (0, "=", FNM, "end", 0),
        // A second unban inherits the hold.
        (0, "-", FNM, "end2", 0),
        (0, "=", FNM, "end2", 0),
        // A new ban reclaims the held rule. Another source ends nothing.
        (0, "+", OTHER, "again", 53),
        (0, "=", FNM, "end", 0),
        (0, "-", OTHER, "other", 0),
        // Past the hold, with a replaced rule on the port of the first one.
        (61, "+", FNM, "new", 80),
        (0, "-", FNM, "end3", 0),
        (0, "=", FNM, "end", 0),
        (0, "=", FNM, "end3", 0),
        (0, "-", FNM, "end4", 0),
    ] {
        w.advance(wait);
        let action = if step == "+" { "ban" } else { "unban" };
        let input = on_port(from(source, id, action), port);
        let answer = w.send(input).await;
        assert_eq!(answer.get("kept_mitigation_ids"), None);
        let mut rules = Vec::new();
        for rule in w.rules().await {
            let left = rule.expires_at.duration_since(start).as_secs();
            let held = if rule.deferred_by.is_some() {
                " held"
            } else {
                ""
            };
            rules.push(format!("{}@{left}{held}", rule.status.as_str()));
        }
        log.push(format!(
            "{step}{id}: {} | {} | {}",
            w.said(&answer).await,
            rules.join(", "),
            w.speaker.all_deletes()
        ));
        if step == "-" {
            let stored = w.stored(source, id).await;
            assert_eq!(
                (stored.kept_ids, stored.deferred_operation_ids),
                (None, vec![])
            );
        }
    }
    // Recorded with the release before migration 037.
    let expected = [
        "+old: accepted [0] | active@121 | 0",
        "+young: accepted [1] | active@121, active@183 | 0",
        "+shared: extended [1] | active@121, active@184 | 0",
        "-end: unban_deferred [0, 1] | withdrawn@121, active@124 held | 1",
        "=end: unban_deferred [0, 1] | withdrawn@121, active@124 held | 1",
        "-end2: unban_deferred [1] | withdrawn@121, active@124 held | 1",
        "=end2: unban_deferred [1] | withdrawn@121, active@124 held | 1",
        "+again: extended [1] | withdrawn@121, active@189 | 1",
        "=end: withdrawn [0, 1] | withdrawn@121, active@189 | 1",
        "-other: no_active_mitigation [] | withdrawn@121, active@189 | 1",
        "+new: accepted [2] | withdrawn@121, active@189, active@253 | 1",
        "-end3: unban_deferred [1, 2] | withdrawn@121, withdrawn@189, active@193 held | 2",
        "=end: withdrawn [0, 1] | withdrawn@121, withdrawn@189, active@193 held | 2",
        "=end3: unban_deferred [1, 2] | withdrawn@121, withdrawn@189, active@193 held | 2",
        "-end4: unban_deferred [2] | withdrawn@121, withdrawn@189, active@193 held | 2",
    ];
    assert_eq!(log, expected, "{log:#?}");
}

/// Each case is a list of reports and the answers to them. `a+1` is a firing of
/// Alertmanager and `a-1` its resolve, which ends exactly that firing. `f+1` and
/// `f-1` are FastNetMon, whose unban ends all its attacks on the address. The
/// answer to `?a+1` is not stored, `!1` stores it late, `x1` ends the attack without an
/// unban, and `a+0` has no ID.
const TABLE: [(&str, &str, &[&str]); 15] = [
    ("one", "f+1 f-1", &["accepted [0]", "withdrawn [0]"]),
    (
        "same source, in order",
        "a+1 a+2 a-1 a-2",
        &[
            "accepted",
            "extended",
            "rule_kept [], kept [0]",
            "withdrawn [0]",
        ],
    ),
    (
        "same source, last first",
        "a+1 a+2 a-2 a-1",
        &[
            "accepted",
            "extended",
            "rule_kept [], kept [0]",
            "withdrawn [0]",
        ],
    ),
    (
        "three writers",
        "a+1 a+2 a+3 a-1 a-3 a-2",
        &[
            "accepted",
            "extended",
            "extended",
            "rule_kept [], kept [0]",
            "rule_kept [], kept [0]",
            "withdrawn [0]",
        ],
    ),
    (
        "one unban ends both",
        "f+1 f+2 f-3",
        &["accepted", "extended", "withdrawn [0]"],
    ),
    (
        "creator last",
        "f+1 a+1 a-1 f-1",
        &[
            "accepted",
            "extended",
            "no_active_mitigation []",
            "withdrawn [0]",
        ],
    ),
    (
        "creator first",
        "f+1 a+1 f-1 a-1",
        &[
            "accepted",
            "extended",
            "rule_kept [], kept [0]",
            "no_active_mitigation []",
        ],
    ),
    (
        "two sources, three writers",
        "f+1 a+1 a+2 a-2 f-1 a-1",
        &[
            "accepted",
            "extended",
            "extended",
            "no_active_mitigation []",
            "rule_kept [], kept [0]",
            "no_active_mitigation []",
        ],
    ),
    // The last writer keeps its TTL without an attack of its own.
    (
        "last writer without an ID",
        "a+1 a+0 a-1",
        &["accepted", "extended", "rule_kept [], kept [0]"],
    ),
    (
        "last writer ended without an unban",
        "a+1 a+2 x2 a-1",
        &["accepted", "extended", "-", "withdrawn [0]"],
    ),
    (
        "unknown last writer",
        "a+1 ?a+2 a-1 a-2",
        &[
            "accepted",
            "extended",
            "rule_kept [], kept [0]",
            "withdrawn [0]",
        ],
    ),
    (
        "unknown creator",
        "?a+1 a+2 a-2",
        &["accepted", "extended", "rule_kept [], kept [0]"],
    ),
    // An unknown attack holds nothing, so its end adds no rule to its selection.
    (
        "unknown creator last",
        "?a+1 a+2 a-2 a-1",
        &[
            "accepted",
            "extended",
            "rule_kept [], kept [0]",
            "no_active_mitigation []",
        ],
    ),
    (
        "its answer arrives late",
        "?a+1 a+2 a-2 !1 a-1",
        &[
            "accepted",
            "extended",
            "rule_kept [], kept [0]",
            "-",
            "withdrawn [0]",
        ],
    ),
    (
        "a late answer after the end",
        "a+1 ?a+2 a-2 !2 a-1",
        &[
            "accepted",
            "extended",
            "rule_kept [], kept [0]",
            "-",
            "withdrawn [0]",
        ],
    ),
];

pub(super) async fn an_unban_ends_a_rule_only_with_its_last_attack(db: Db) {
    // With one source off, it neither holds nor protects. Its unban still spares
    // the rule for the attack of the other.
    let mixed: [(&[&str], &str, &str, &[&str]); 5] = [
        (
            &[FNM],
            "the holder is off",
            "f+1 a+1 f-1",
            &["accepted", "extended", "withdrawn [0]"],
        ),
        (
            &[OTHER],
            "the creator is off",
            "f+1 a+1 f-1",
            &["accepted", "extended", "rule_kept [], kept [0]"],
        ),
        // That its source is off proves nothing, but its stored unban does.
        (
            &[OTHER],
            "the last writer is off",
            "a+1 f+1 a-1",
            &["accepted", "extended", "rule_kept [], kept [0]"],
        ),
        (
            &[OTHER],
            "the last writer is off and ended",
            "a+1 f+1 f-1 a-1",
            &[
                "accepted",
                "extended",
                "no_active_mitigation []",
                "withdrawn [0]",
            ],
        ),
        (
            &[FNM],
            "exact ends without the setting are as they were",
            "a+1 a+2 a-1 a-2",
            &[
                "accepted",
                "extended",
                "no_active_mitigation []",
                "withdrawn [0]",
            ],
        ),
    ];
    let both: &[&str] = &[FNM, OTHER];
    let table = TABLE
        .iter()
        .map(|(name, steps, said)| (both, *name, *steps, *said));
    // The same with a restart between any two reports.
    let twice = [false, true].into_iter().flat_map(|restart| {
        let cases = table.clone().chain(mixed);
        cases.map(move |case| (restart, case))
    });
    for (n, (restart, (sources, name, steps, expected))) in twice.enumerate() {
        let db = db.fresh().await;
        let tweak = |settings: &mut Settings| {
            roomy(settings);
            settings.correlation = correlation(sources);
        };
        let mut w = World::new(&db, tweak);
        let steps: Vec<_> = steps.split(' ').collect();
        assert_eq!(steps.len(), expected.len(), "{name}");
        for (step, expected) in steps.iter().zip(expected) {
            let case = format!("{name}, restart {restart}, {step}");
            if restart {
                w = World::at(&db, w.clock.clone(), tweak);
            }
            let (before, deletes) = (w.rules().await, w.speaker.all_deletes());
            let unknown = step.starts_with('?');
            let step = step.trim_start_matches('?');
            let id = format!("{n}-{}", &step[step.len() - 1..]);
            db.fail_answers_if(unknown, true).await;
            let answer = match &step[..step.len() - 1] {
                "!" => {
                    let id = format!("{id}:2026-12-22T00:00:00.000000000Z");
                    let attack = w.attack_from(OTHER, &id).await.unwrap();
                    let ended = attack.ended_by.clone();
                    let answer = crate::domain::EventOutcomeRecord::new(
                        EventOutcome::Extended,
                        None,
                        vec![before[0].mitigation_id],
                    );
                    w.state
                        .repo
                        .record_event_outcome(attack.event_id, &answer, None)
                        .await
                        .unwrap();
                    let attack = w.attack_from(OTHER, &id).await.unwrap();
                    assert!(attack.answered(), "{case}");
                    assert_eq!(attack.ended_by, ended, "{case}");
                    Value::Null
                }
                "x" => {
                    let id = format!("{id}:2026-12-22T00:00:00.000000000Z");
                    let attack = w.attack_from(OTHER, &id).await.unwrap();
                    let end = (attack.event_id, AttackEnd::Safelist, w.clock.now());
                    w.state.repo.end_attacks(&[end], None).await.unwrap();
                    Value::Null
                }
                "a+" if id.ends_with('0') => {
                    let mut report = from(OTHER, "", "ban");
                    report["event_id"] = Value::Null;
                    w.send(report).await
                }
                "a+" => w.alert(&id, "firing", VICTIM).await,
                "a-" => w.alert(&id, "resolved", VICTIM).await,
                "f+" => w.send(from(FNM, &id, "ban")).await,
                "f-" => w.send(from(FNM, &id, "unban")).await,
                step => panic!("{step}"),
            };
            db.fail_answers_if(unknown, false).await;
            let said = w.said(&answer).await;
            assert!(said.starts_with(expected), "{case}: {said}");
            if step.contains('-') {
                let ends = expected.starts_with("withdrawn");
                let deleted = w.speaker.all_deletes() - deletes;
                assert_eq!(deleted, usize::from(ends), "{case}");
                // Neither its deadline nor its last writer moved.
                assert_eq!(w.rules().await == before, !ends, "{case}");
            }
        }
        // A rule that was kept ends at its deadline.
        w.advance(130);
        w.sweep().await;
        assert!(
            !w.rules().await.iter().any(|rule| rule.is_active()),
            "{name}"
        );
    }
}

/// One unban holds a rule, deletes one and keeps one.
pub(super) async fn a_mixed_decision_is_repeated_as_it_was_stored(db: Db) {
    let tweak = |settings: &mut Settings| {
        roomy(settings);
        settings.timers.unban_hold_seconds = 60;
    };
    let w = World::new(&db, tweak);
    w.send(on_port(from(FNM, "old", "ban"), 80)).await;
    w.advance(60);
    w.send(on_port(from(FNM, "young", "ban"), 53)).await;
    w.send(on_port(from(FNM, "shared", "ban"), 443)).await;
    w.send(on_port(from(OTHER, "holder", "ban"), 443)).await;
    let shared = w.rules().await[2].clone();

    let unban = on_port(from(FNM, "end", "unban"), 0);
    let first = w.send(unban.clone()).await;
    assert_eq!(w.said(&first).await, "unban_deferred [0, 1], kept [2]");
    assert_eq!(w.speaker.all_deletes(), 1);
    let rules = w.rules().await;
    assert_eq!(rules[0].status, crate::domain::MitigationStatus::Withdrawn);
    assert_eq!(rules[2], shared, "a kept rule is not written");
    let stored = w.stored(FNM, "end").await;
    let held = rules[1].deferred_by.as_ref().unwrap();
    assert_eq!(
        stored.kept_ids.as_deref(),
        Some(&[shared.mitigation_id][..])
    );
    assert_eq!(stored.deferred_ids, [rules[1].mitigation_id]);
    assert_eq!(stored.deferred_operation_ids, [held.operation_id]);
    assert_eq!(w.ended_by("shared").await.as_deref(), Some("unban"));
    let holder = w.attack_from(OTHER, "holder").await.unwrap();
    assert_eq!(holder.ended_by, None);
    w.repeats(&unban, &first).await;

    // A second unban inherits the hold and stores the operation that it inherits.
    let second = on_port(from(FNM, "end2", "unban"), 0);
    let same_hold = w.send(second.clone()).await;
    assert_eq!(w.said(&same_hold).await, "unban_deferred [1], kept [2]");
    let stored = w.stored(FNM, "end2").await;
    assert_eq!(stored.deferred_operation_ids, [held.operation_id]);

    // The holder ends, a ban reclaims the held rule and another one replaces the
    // deleted rule.
    let end = w.send(on_port(from(OTHER, "holder-end", "unban"), 0)).await;
    assert_eq!(w.said(&end).await, "no_active_mitigation []");
    let again = w.send(on_port(from(FNM, "again", "ban"), 53)).await;
    assert_eq!(w.said(&again).await, "extended [1]");
    assert!(w.rules().await[1].deferred_by.is_none());
    let new = w.send(on_port(from(FNM, "new", "ban"), 80)).await;
    assert_eq!(w.said(&new).await, "accepted [3]");
    for (unban, first) in [(&unban, &first), (&second, &same_hold)] {
        w.repeats(unban, first).await;
    }

    // Past the hold a third unban withdraws all three, and every delete fails. The
    // operation of the rule that was held is not the one of the first unban.
    w.advance(61);
    w.deletes(true);
    let third = on_port(from(FNM, "end3", "unban"), 0);
    w.advance(1);
    let (status, error) = w.event(third.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{error}");
    assert_eq!(error["code"], "withdrawal_incomplete");
    let pop = w.state.settings.pop.as_str();
    let pending = w.state.repo.pending_withdrawals(Some(pop)).await.unwrap();
    assert_eq!(pending.len(), 3);
    assert!(
        !pending
            .iter()
            .any(|request| request.operation_id == held.operation_id)
    );
    w.repeats(&unban, &first).await;
    w.repeats(&second, &same_hold).await;
    w.deletes(false);
    w.repeats(&unban, &first).await;
    let done = w.send(third.clone()).await;
    assert_eq!(w.said(&done).await, "withdrawn [1, 2, 3]");

    // Also after a restart with every source off.
    let w = World::at(&db, w.clock.clone(), |settings| {
        tweak(settings);
        settings.correlation = correlation(&[]);
    });
    for (unban, first) in [(&unban, &first), (&second, &same_hold), (&third, &done)] {
        w.repeats(unban, first).await;
    }
    let (_, listed) = w.call("GET", "/v1/events?limit=100", Value::Null).await;
    let kept = |id: &str| {
        let events = listed["events"].as_array().unwrap();
        let event = events.iter().find(|event| event["external_event_id"] == id);
        event.unwrap()["kept_mitigation_ids"].clone()
    };
    assert_eq!(kept("end"), json!([shared.mitigation_id]));
    assert_eq!(kept("end3"), Value::Null);
}

/// Under ADR 036 the answer to a held unban changes once a ban reclaims the rule,
/// and under ADR 045 it does not. The settings of the resend change neither.
pub(super) async fn the_stored_marker_selects_the_replay(db: Db) {
    let w = World::new(&db, |settings| {
        roomy(settings);
        settings.timers.unban_hold_seconds = 60;
    });
    for (victim, then, later, resend) in [
        ("203.0.113.21", &[][..], &[FNM][..], "withdrawn"),
        ("203.0.113.22", &[FNM][..], &[][..], "unban_deferred"),
        // Another source is enough, also when nothing is kept.
        ("203.0.113.23", &[OTHER][..], &[][..], "unban_deferred"),
    ] {
        let named = |kind: &str, action: &str| {
            let mut report = report(&format!("{kind}-{victim}"), action);
            report["victim_ip"] = json!(victim);
            report
        };
        w.set_sources(then).await;
        w.send(named("ban", "ban")).await;
        let first = w.send(named("end", "unban")).await;
        assert_eq!(first["status"], "unban_deferred");
        let stored = w.stored(FNM, &format!("end-{victim}")).await;
        assert_eq!(stored.kept_ids.is_some(), !then.is_empty(), "{victim}");
        w.send(named("again", "ban")).await;
        w.set_sources(later).await;
        let again = w.send(named("end", "unban")).await;
        assert_eq!(again["status"], resend, "{victim}");
        assert_eq!(again["mitigation_ids"], first["mitigation_ids"]);
    }
}

pub(super) async fn a_failed_delete_is_retried_and_nothing_else(db: Db) {
    let tweak = |settings: &mut Settings| {
        roomy(settings);
        settings.timers.unban_hold_seconds = 60;
    };
    let mut w = World::new(&db, tweak);
    w.send(on_port(from(FNM, "old", "ban"), 80)).await;
    w.advance(60);
    w.send(on_port(from(FNM, "young", "ban"), 53)).await;
    w.send(on_port(from(FNM, "shared", "ban"), 443)).await;
    w.send(on_port(from(OTHER, "holder", "ban"), 443)).await;
    let unban = on_port(from(FNM, "end", "unban"), 0);
    w.deletes(true);
    for restart in [false, true] {
        if restart {
            w = World::at(&db, w.clock.clone(), tweak);
            w.deletes(true);
        }
        w.advance(1);
        let (status, error) = w.event(unban.clone()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{error}");
        assert_eq!(w.speaker.all_deletes(), 1);
    }
    w.deletes(false);
    let answer = w.send(unban.clone()).await;
    assert_eq!(w.said(&answer).await, "unban_deferred [0, 1], kept [2]");
    assert_eq!(w.speaker.all_deletes(), 2);
    w.repeats(&unban, &answer).await;

    // The hold ends and its own delete fails: that one belongs to the unban.
    w.advance(60);
    w.deletes(true);
    w.try_sweep().await.unwrap_err();
    let pop = w.state.settings.pop.as_str();
    let pending = w.state.repo.pending_withdrawals(Some(pop)).await.unwrap();
    let held = w.stored(FNM, "end").await.deferred_operation_ids;
    assert_eq!(
        pending.iter().map(|r| r.operation_id).collect::<Vec<_>>(),
        held
    );
    w.deletes(false);
    let deletes = w.speaker.all_deletes();
    assert_eq!(w.send(unban.clone()).await, answer);
    assert_eq!(w.speaker.all_deletes(), deletes + 1);
    w.repeats(&unban, &answer).await;
}

/// A person's withdrawal of a shared rule is not finished. The unban retries it
/// under its own identity, although an open attack lists the rule.
pub(super) async fn a_pending_withdrawal_is_not_kept(db: Db) {
    let w = World::new(&db, roomy);
    let mut other = pair("holder");
    other["source"] = json!(OTHER);
    w.send(pair("creator")).await;
    let extended = w.send(other).await;
    assert_eq!(w.said(&extended).await, "extended [0, 1]");
    let rule = w.rules().await[0].mitigation_id;
    w.deletes(true);
    let path = format!("/v1/mitigations/{rule}/withdraw");
    w.call("POST", &path, json!({"reason": "review"})).await;
    let pop = w.state.settings.pop.as_str();
    let pending = w.state.repo.pending_withdrawals(Some(pop)).await.unwrap();
    assert_eq!(pending.len(), 1);
    // The second rule is live, so both attacks are still open.
    assert_eq!(w.open().await.len(), 2);
    w.deletes(false);
    let answer = w.send(report("end", "unban")).await;
    assert_eq!(w.said(&answer).await, "withdrawn [0], kept [1]");
    let rules = w.rules().await;
    assert_eq!(rules[0].status, crate::domain::MitigationStatus::Withdrawn);
    assert!(rules[1].is_active());
    // Its reason is still that of the person.
    assert_eq!(w.withdrawn_by().await, [json!(pending[0].operation_id)]);
}

/// An unban that is outgoing does not select incoming attacks. Its own ID still ends
/// one, so that attack is no reason to keep the rule.
pub(super) async fn an_unban_never_keeps_a_rule_for_its_own_ban(db: Db) {
    for (id, said) in [
        ("same", "withdrawn [0]"),
        ("different", "rule_kept [], kept [0]"),
    ] {
        let w = World::new(&db.fresh().await, roomy);
        let mut incoming = ban("same");
        incoming["direction"] = json!("incoming");
        w.send(incoming).await;
        w.send(ban("undirected")).await;
        let mut unban = report(id, "unban");
        unban["direction"] = json!("outgoing");
        let answer = w.send(unban).await;
        assert_eq!(w.said(&answer).await, said, "{id}");
        let ended = w.ended_by("same").await;
        assert_eq!(ended.is_some(), id == "same");
    }
}

/// An unban with the ID of a ban ends it whatever vector it names, so it decides on
/// the rules of that ban too.
pub(super) async fn an_unban_decides_on_the_rule_of_its_own_id(db: Db) {
    let end = |id: &str| {
        let mut end = report(id, "unban");
        end["vector"] = json!("syn_flood");
        end
    };
    for (name, on, second, id, expected) in [
        ("alone", true, None, "own", "withdrawn [0]"),
        ("shared", true, Some(OTHER), "own", "rule_kept [], kept [0]"),
        (
            "written later",
            true,
            Some(FNM),
            "own",
            "rule_kept [], kept [0]",
        ),
        ("other ID", true, None, "end", "no_active_mitigation []"),
        ("off", false, None, "own", "no_active_mitigation []"),
    ] {
        let w = World::new(&db.fresh().await, |settings| {
            roomy(settings);
            if !on {
                settings.correlation = correlation(&[]);
            }
        });
        w.send(ban("own")).await;
        if let Some(source) = second {
            w.send(from(source, "second", "ban")).await;
        }
        let answer = w.send(end(id)).await;
        assert_eq!(w.said(&answer).await, expected, "{name}");
        w.repeats(&end(id), &answer).await;
        let ended = expected.starts_with("withdrawn");
        assert_eq!(w.rules().await[0].is_active(), !ended, "{name}");
        if on {
            let by = w.ended_by("own").await;
            assert_eq!(by.is_some(), id == "own", "{name}");
        }
    }
    // Nor does the direction of either matter: the ID names the attack.
    for (on, expected) in [(true, "withdrawn [0]"), (false, "no_active_mitigation []")] {
        let w = World::new(&db.fresh().await, |settings| {
            roomy(settings);
            if !on {
                settings.correlation = correlation(&[]);
            }
        });
        let mut incoming = ban("own");
        incoming["direction"] = json!("incoming");
        w.send(incoming).await;
        let mut end = report("own", "unban");
        end["direction"] = json!("outgoing");
        let answer = w.send(end).await;
        assert_eq!(w.said(&answer).await, expected);
    }
}

/// A person's withdrawal whose delete failed is retried by the end of any attack that
/// holds the rule, as it is by the end of the attack that wrote it last.
pub(super) async fn the_end_of_an_attack_retries_a_pending_withdrawal(db: Db) {
    let one = |id: &str| ban(id);
    // An attack with a second live rule is still open. With one rule the withdrawal
    // ended it.
    for (ban, expected) in [
        (one as fn(&str) -> Value, "withdrawn [0]"),
        (pair, "withdrawn [0], kept [1]"),
    ] {
        let w = World::new(&db.fresh().await, roomy);
        w.send(ban("first")).await;
        w.send(ban("second")).await;
        let rule = w.rules().await[0].mitigation_id;
        w.deletes(true);
        let path = format!("/v1/mitigations/{rule}/withdraw");
        w.call("POST", &path, json!({"reason": "review"})).await;
        w.deletes(false);
        let pop = w.state.settings.pop.as_str();
        let pending = w.state.repo.pending_withdrawals(Some(pop)).await.unwrap();
        assert_eq!(pending.len(), 1);
        // It selects no rule by its vector.
        let mut end = report("first", "unban");
        end["vector"] = json!("syn_flood");
        let answer = w.send(end.clone()).await;
        assert_eq!(w.said(&answer).await, expected);
        w.repeats(&end, &answer).await;
        let left = w.state.repo.pending_withdrawals(Some(pop)).await.unwrap();
        assert!(left.is_empty());
        assert_eq!(w.withdrawn_by().await, [json!(pending[0].operation_id)]);
    }
}

/// An empty ID and none are the same for a pair of ban and unban: no ID. Only a
/// real one proves that an attack ended.
pub(super) async fn an_empty_id_ends_no_ban(db: Db) {
    let with = |id: Option<&str>, action: &str| {
        let mut report = report("", action);
        match id {
            Some(id) => report["event_id"] = json!(id),
            None => _ = report.as_object_mut().unwrap().remove("event_id"),
        }
        report
    };
    for id in [Some(""), None, Some("real")] {
        let real = id == Some("real");
        let fresh = async |tweak: fn(&mut Settings)| World::new(&db.fresh().await, tweak);

        // A stored unban, before or after the ban that wrote the rule last.
        for before in [true, false] {
            let w = fresh(|settings| {
                roomy(settings);
                settings.correlation = correlation(&[OTHER]);
            })
            .await;
            if before {
                w.send(with(id, "unban")).await;
            }
            w.alert("own", "firing", VICTIM).await;
            let ban = w.send(with(id, "ban")).await;
            let ended = before && real;
            let status = if ended {
                "attack_already_ended"
            } else {
                "extended"
            };
            assert_eq!(ban["status"], status, "{id:?} {before}");
            if !before {
                let unban = w.send(with(id, "unban")).await;
                assert_eq!(unban["status"], "no_active_mitigation", "{id:?}");
            }
            let answer = w.alert("own", "resolved", VICTIM).await;
            let expected = if real {
                "withdrawn [0]"
            } else {
                "rule_kept [], kept [0]"
            };
            assert_eq!(w.said(&answer).await, expected, "{id:?} {before}");
        }

        // The unban that is being decided. An outgoing one does not select the rule
        // that an incoming report wrote last, but ends the attack that created it.
        let w = fresh(roomy).await;
        w.send(ban("creator")).await;
        let mut last = with(id, "ban");
        last["direction"] = json!("incoming");
        assert_eq!(w.send(last).await["status"], "extended", "{id:?}");
        let mut unban = with(id, "unban");
        unban["direction"] = json!("outgoing");
        let answer = w.send(unban).await;
        let expected = if real {
            "withdrawn [0]"
        } else {
            "rule_kept [], kept [0]"
        };
        assert_eq!(w.said(&answer).await, expected, "{id:?}, the same unban");

        // Whether a resolution of the last event could still end a held rule.
        let w = fresh(|settings| {
            roomy(settings);
            settings.timers.unban_hold_seconds = 60;
        })
        .await;
        w.send(with(id, "ban")).await;
        assert_eq!(w.send(with(id, "unban")).await["status"], "unban_deferred");
        let pop = &w.state.settings.pop;
        let live = (w.state.repo)
            .list_live_by_victim_and_source(VICTIM, pop, FNM, crate::db::LiveRules::Resolvable)
            .await
            .unwrap();
        assert_eq!(live.len(), usize::from(!real), "{id:?}");
    }
}

/// An attack that is older than any setting allows gets no end from an unban.
pub(super) async fn an_unban_ends_only_attacks_of_the_last_day(db: Db) {
    let w = World::new(&db, roomy);
    let report = |victim: &str, id: &str, action: &str| {
        let mut report = ban_for(id, victim);
        report["action"] = json!(action);
        report
    };
    let (young, old) = ("203.0.113.31", "203.0.113.32");
    w.send(report(young, "young", "ban")).await;
    w.send(report(old, "old", "ban")).await;
    w.send(report(young, "end", "unban")).await;
    w.advance(24 * 3600);
    w.send(report(old, "end2", "unban")).await;
    assert_eq!(w.ended_by("young").await.as_deref(), Some("unban"));
    assert_eq!(w.ended_by("old").await, None);
}

pub(super) async fn a_new_rule_does_not_inherit_the_attacks_of_the_old_one(db: Db) {
    let w = World::new(&db, roomy);
    w.alert("first", "firing", VICTIM).await;
    w.advance(130);
    w.sweep().await;
    w.alert("second", "firing", VICTIM).await;
    let rules = w.rules().await;
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].scope_hash, rules[1].scope_hash);
    // The first attack is open but lists only the rule that is gone.
    assert_eq!(w.open().await.len(), 2);
    let first = w.alert("first", "resolved", VICTIM).await;
    assert_eq!(w.said(&first).await, "no_active_mitigation []");
    assert_eq!(w.rules().await, rules);
    w.alert("third", "firing", VICTIM).await;
    let second = w.alert("second", "resolved", VICTIM).await;
    assert_eq!(w.said(&second).await, "rule_kept [], kept [1]");
    let third = w.alert("third", "resolved", VICTIM).await;
    assert_eq!(w.said(&third).await, "withdrawn [1]");
}

pub(super) async fn every_route_names_the_kept_rules(db: Db) {
    let w = World::new(&db, |settings| {
        roomy(settings);
        settings.correlation.webhook_adapters = serde_json::from_value(json!([{
            "name": "hook", "auth": {"type": "none"}, "default_vector": "udp_flood",
            "fields": {"victim_ip": "$.ip", "source_id": "$.id", "action": "$.action"}
        }]))
        .unwrap();
    });
    let hook = "/v1/signals/webhook/hook";
    let hooked = |action: &str| json!({"ip": "203.0.113.33", "id": "h", "action": action});
    w.send(ban_for("event", "203.0.113.31")).await;
    w.send(ban_for("batch", "203.0.113.32")).await;
    let (status, answer) = w.call("POST", hook, hooked("ban")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    w.alert("alert", "firing", "203.0.113.34").await;
    for n in 31..=34 {
        let mut holder = ban_for(&format!("holder-{n}"), &format!("203.0.113.{n}"));
        holder["source"] = json!(OTHER);
        assert_eq!(w.send(holder).await["status"], "extended");
    }
    let before = w.rules().await;
    let kept = |victim: &str| {
        let rule = before.iter().find(|rule| rule.victim_ip == victim).unwrap();
        json!([rule.mitigation_id])
    };
    let end = |id: &str, victim: &str| {
        let mut end = ban_for(id, victim);
        end["action"] = json!("unban");
        end
    };
    w.advance(1);
    let batch = json!({"events": [end("batch", "203.0.113.32")]});
    let resolved = alertmanager("alert", "resolved", "203.0.113.34");
    for (path, body, victim) in [
        ("/v1/events", end("event", "203.0.113.31"), "203.0.113.31"),
        ("/v1/events/batch", batch, "203.0.113.32"),
        (hook, hooked("unban"), "203.0.113.33"),
        (ALERTS, resolved, "203.0.113.34"),
    ] {
        for _ in ["first", "resend"] {
            let (status, answer) = w.call("POST", path, body.clone()).await;
            assert!(status.is_success(), "{path}: {answer}");
            let items = answer.get("results").and_then(|items| items.get(0));
            let item = items.unwrap_or(&answer);
            assert_eq!(item["status"], "rule_kept", "{path}: {answer}");
            assert_eq!(item["kept_mitigation_ids"], kept(victim), "{path}");
            assert_eq!(item["mitigation_id"], Value::Null, "{path}");
        }
        let query = format!("/v1/events?outcome=rule_kept&q={victim}");
        let (_, listed) = w.call("GET", &query, Value::Null).await;
        assert_eq!(listed["count"], 1, "{path}: {listed}");
        let event = &listed["events"][0];
        assert_eq!(event["kept_mitigation_ids"], kept(victim), "{path}");
        assert_eq!(event["outcome_mitigation_ids"], json!([]), "{path}");
    }
    assert_eq!(w.rules().await, before);
    assert_eq!(w.speaker.all_deletes(), 0);
}

/// The unban waits for the lock of its rule. Another transaction meanwhile links an
/// attack to the rule, or ends the one that would have kept it.
pub(super) async fn the_decision_sees_what_a_lock_wait_left(pool: &PgPool) {
    let db = Db::Postgres(pool.clone());
    for (change, said) in [
        ("links an attack", "rule_kept [], kept [0]"),
        ("ends the attack", "withdrawn [0]"),
    ] {
        reset(pool).await;
        let w = World::new(&db, roomy);
        w.send(ban("creator")).await;
        w.send(from(OTHER, "holder", "ban")).await;
        let rule = w.rules().await[0].mitigation_id;
        let holder = w.attack_from(OTHER, "holder").await.unwrap().event_id;
        if change == "links an attack" {
            // The ban exists, but it has not linked the rule yet.
            sqlx::query("UPDATE events SET outcome_mitigation_ids = '{}' WHERE event_id = $1")
                .bind(holder)
                .execute(pool)
                .await
                .unwrap();
        }
        let mut writer = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM mitigations FOR UPDATE")
            .execute(&mut *writer)
            .await
            .unwrap();
        let unban = w.send(report("end", "unban"));
        let wait = "SELECT mitigation_id FROM mitigations%FOR UPDATE%";
        let answer = while_waiting(pool, wait, unban, async {
            let sql = if change == "links an attack" {
                "UPDATE events SET outcome_mitigation_ids = ARRAY[$2] WHERE event_id = $1"
            } else {
                "INSERT INTO attack_ends (event_id, ended_at, ended_by)
                 SELECT $1, now(), 'safelist' WHERE $2::uuid IS NOT NULL"
            };
            sqlx::query(sql)
                .bind(holder)
                .bind(rule)
                .execute(&mut *writer)
                .await
                .unwrap();
            writer.commit().await.unwrap();
        })
        .await;
        assert_eq!(w.said(&answer).await, said, "{change}");
    }
}

/// A ban lists the rules it created or extended. Unbans, duplicates and refused
/// bans never list a rule, and the rule filter combines with the other filters.
pub(super) async fn reports_that_listed_a_rule(db: Db) {
    let w = World::new(&db, |settings| {
        roomy(settings);
        settings.correlation = correlation(&[FNM, OTHER]);
    });
    let created = w.send(ban("creator")).await;
    let rule = w.rules().await[0].mitigation_id;
    assert_eq!(created["mitigation_ids"], json!([rule]));

    w.advance(1);
    let (status, duplicate) = w.event(ban("creator")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");

    let extended = w.send(from(OTHER, "holder", "ban")).await;
    assert_eq!(extended["status"], "extended", "{extended}");
    assert_eq!(extended["mitigation_ids"], json!([rule]));

    w.advance(1);
    let (status, refused) = w.event(ban_for("refused", "198.51.100.1")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{refused}");
    assert_eq!(refused["status"], "accepted_no_mitigation", "{refused}");

    // Both open bans are listed before any unban.
    let open = format!("/v1/events?mitigation_id={rule}&attack=all");
    let (status, body) = w.call("GET", &open, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids = |body: &Value| -> Vec<String> {
        body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["external_event_id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(ids(&body), ["holder", "creator"], "{body}");

    // A kept unban leaves the rule for the other open attack. A second rule
    // whose only attack is withdrawn has an unban that names it; neither unban
    // is the rule's report.
    let kept = w.send(report("creator", "unban")).await;
    assert_eq!(kept["status"], "rule_kept", "{kept}");
    assert_eq!(kept["kept_mitigation_ids"], json!([rule]), "{kept}");
    let solo = w.send(ban_for("solo", "203.0.113.11")).await;
    let solo_rule = solo["mitigation_id"].as_str().unwrap().to_string();
    assert_ne!(solo_rule, rule.to_string());
    let mut solo_end = report("solo-end", "unban");
    solo_end["victim_ip"] = json!("203.0.113.11");
    let withdrawn = w.send(solo_end).await;
    assert_eq!(withdrawn["status"], "withdrawn", "{withdrawn}");
    assert_eq!(
        withdrawn["mitigation_ids"],
        json!([solo_rule.parse::<uuid::Uuid>().unwrap()]),
        "{withdrawn}"
    );
    let (status, solo_listed) = w
        .call(
            "GET",
            &format!("/v1/events?mitigation_id={solo_rule}&limit=100"),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{solo_listed}");
    assert_eq!(ids(&solo_listed), ["solo"], "{solo_listed}");

    let listed = |query: String| {
        let w = &w;
        async move {
            let (status, body) = w.call("GET", &query, Value::Null).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    let body = listed(format!("/v1/events?mitigation_id={rule}&limit=100")).await;
    assert_eq!(body["count"], 2, "{body}");
    assert_eq!(ids(&body), ["holder", "creator"], "{body}");

    let newest = listed(format!("/v1/events?mitigation_id={rule}&limit=1")).await;
    assert_eq!(ids(&newest), ["holder"], "{newest}");
    let cursor = newest["next_cursor"].as_str().unwrap();
    let older = listed(format!(
        "/v1/events?mitigation_id={rule}&limit=1&cursor={cursor}"
    ))
    .await;
    assert_eq!(ids(&older), ["creator"], "{older}");
    assert_eq!(older["has_more"], false, "{older}");

    let extended_only = listed(format!("/v1/events?mitigation_id={rule}&outcome=extended")).await;
    assert_eq!(ids(&extended_only), ["holder"], "{extended_only}");
    let creator_only = listed(format!("/v1/events?mitigation_id={rule}&source={FNM}")).await;
    assert_eq!(ids(&creator_only), ["creator"], "{creator_only}");
    let open = listed(format!("/v1/events?mitigation_id={rule}&attack=all")).await;
    assert_eq!(ids(&open), ["holder"], "{open}");

    let unknown = listed(format!("/v1/events?mitigation_id={}", uuid::Uuid::new_v4())).await;
    assert_eq!(unknown["count"], 0, "{unknown}");

    let (status, invalid) = w
        .call("GET", "/v1/events?mitigation_id=not-a-uuid", Value::Null)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
    assert!(
        invalid["error"].as_str().unwrap().contains("mitigation_id"),
        "{invalid}"
    );
}

impl Db {
    pub(super) async fn fresh(&self) -> Self {
        match self {
            Self::Mock(_) => Self::mock(),
            Self::Postgres(pool) => {
                reset(pool).await;
                Self::Postgres(pool.clone())
            }
        }
    }

    async fn fail_answers_if(&self, condition: bool, on: bool) {
        if condition {
            self.fail_answers(on).await;
        }
    }
}
