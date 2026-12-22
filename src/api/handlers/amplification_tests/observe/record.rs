//! What an observing playbook would have done is recorded, and changes nothing.
use super::super::waiting::{answer_of, post, refused, waiting};
use super::*;
use crate::clock::Clock as _;
use crate::db::turn_tests::{lock_waiter, postgres};
use crate::domain::{ObservedResult, ObservedRule};
use crate::observability::metrics::OBSERVATION_FAILURES;
use chrono::Duration;
use serde_json::{Value, json};
use std::sync::atomic::Ordering::SeqCst;

const LOOSE: &str = "
  - name: loose
    mode: observe
    match: {vector: udp_flood}
    correlation: {min_sources: 1}
    unban_hold_seconds: 30
    steps: [{action: police, rate_bps: 3000000, ttl_seconds: 100}]";
const COPY: &str = "
  - name: copy
    mode: observe
    match: {vector: udp_flood, min_bps: 1}
    correlation: {min_sources: 1}
    steps: [{action: discard, ttl_seconds: 60}]";
const REAL: &str = "
  - name: real
    match: {vector: udp_flood}
    correlation: {min_sources: 1}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]";

fn books(parts: &[&str]) -> String {
    format!("playbooks:{}\n", parts.concat())
}

fn recorded(f: &Fixture) -> Vec<ObservedRule> {
    f.repo.observed_rules.lock().unwrap().clone()
}

/// Everything a rule and its answer say, without IDs and times.
async fn real_result(f: &Fixture, answer: &EventResponse) -> Value {
    let mut answer = json!(answer);
    let answer = answer.as_object_mut().unwrap();
    for field in ["event_id", "mitigation_id", "mitigation_ids", "observed"] {
        answer.remove(field);
    }
    if let Some(rules) = answer.get_mut("rules").and_then(Value::as_array_mut) {
        for rule in rules {
            rule.as_object_mut().unwrap().remove("mitigation_id");
        }
    }
    let rules: Vec<_> = rows(f)
        .await
        .iter()
        .map(|rule| {
            json!({"scope": rule.scope_hash, "status": rule.status, "reason": rule.reason,
                "decision": rule.policy_record().unwrap().selection,
                "ttl": (rule.expires_at - rule.created_at).num_seconds()})
        })
        .collect();
    let pop = &f.state.settings.pop;
    json!({"answer": answer, "rules": rules, "calls": f.speaker.mutation_calls(),
        "used": f.repo.count_active_flowspec_by_pop(pop).await.unwrap()})
}

/// Two observing playbooks above the enforced one: both appear, and the real
/// rule, answer, speaker calls and quota equal a run without them.
#[tokio::test]
async fn real_rules_do_not_change_and_every_observer_is_recorded() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let mut expected = None;
    for observers in [&[][..], &[LOOSE, COPY]] {
        let f = loaded(&books(&[observers, &[REAL]].concat()));
        let answer = ban(&f, sized_event("e1", "a", Some(5))).await.unwrap();
        let real = real_result(&f, &answer).await;
        assert_eq!(real, *expected.get_or_insert(real.clone()));
        let seen = recorded(&f);
        assert_eq!(answer.observed, seen);
        assert_eq!(seen.len(), observers.len());
        for row in &seen {
            assert_eq!(row.event_id, answer.event_id);
            assert_eq!(row.event_outcome, EventOutcome::Mitigated);
            assert_eq!(row.event_mitigation_ids, answer.mitigation_ids);
        }
        if let [loose, copy] = &seen[..] {
            assert_eq!(loose.playbook, "loose");
            assert_eq!(loose.result, ObservedResult::WouldApply, "{loose:?}");
            // The same match as the rule that was really created.
            assert_eq!(loose.live_mitigation_id, answer.mitigation_id);
            assert_eq!(
                (loose.rate_bps, loose.ttl_seconds, loose.unban_hold_seconds),
                (Some(3_000_000), 100, 30)
            );
            assert_eq!(copy.playbook, "copy");
            assert_eq!(copy.result, ObservedResult::Refused, "{copy:?}");
            assert_eq!(
                copy.code,
                Some(crate::error::ApiErrorCode::DestinationPortsRequired)
            );
        }
    }
}

#[tokio::test]
async fn an_observe_only_match_creates_no_rule_on_any_ingest_route() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE]));
    f.state.correlation_config.write().await.value.enabled = false;
    let single = json!({"event_id": "r1", "timestamp": chrono::Utc::now(), "source": "a",
        "victim_ip": VICTIM, "vector": "udp_flood", "bps": 5});
    let mut batched = single.clone();
    batched["event_id"] = json!("r2");
    let routes = [
        ("/v1/events", single),
        ("/v1/events/batch", json!({"events": [batched]})),
        (
            "/v1/signals/fastnetmon",
            json!({"action": "ban", "ip": VICTIM, "attack_details": {
                "attack_uuid": "r3", "incoming_udp_pps": 100}}),
        ),
        (
            "/v1/signals/alertmanager",
            super::super::waiting::alert("r4", "firing", 5),
        ),
    ];
    for (i, (path, body)) in routes.into_iter().enumerate() {
        post(&f, path, body).await;
        let seen = recorded(&f);
        assert_eq!(seen.len(), i + 1, "{path}");
        let row = seen.last().unwrap();
        assert_eq!(row.result, ObservedResult::WouldApply, "{path}: {row:?}");
        assert_eq!(row.event_outcome, EventOutcome::NoPlaybook, "{path}");
        assert!(row.event_mitigation_ids.is_empty(), "{path}");
    }
    assert!(rows(&f).await.is_empty());
    assert_eq!(f.speaker.mutation_calls(), 0);
    let pop = &f.state.settings.pop;
    assert_eq!(f.repo.count_active_flowspec_by_pop(pop).await.unwrap(), 0);
}

type Verdicts = Vec<(Option<String>, Option<String>)>;

struct Refusal {
    name: &'static str,
    code: &'static str,
    victim: &'static str,
    step: &'static str,
    settings: fn(&mut Settings),
    safelist: bool,
}

impl Refusal {
    fn vector(&self) -> &'static str {
        // Only this vector can answer with several rules.
        if self.step == TWO {
            "udp_amplification"
        } else {
            "udp_flood"
        }
    }

    fn scope(&self) -> &'static str {
        if self.victim == PREFIX {
            "prefix"
        } else {
            "host"
        }
    }
}

/// One playbook meets each refusal once enforced and once observing.
async fn verdicts(case: &Refusal, mode: PlaybookMode) -> Verdicts {
    let f = fixture(OperationMode::Enforced, |settings, playbooks| {
        settings.guardrails.allow_detector_prefix = true;
        settings.guardrails.detector_prefix_sources = vec!["a".into(), "seed".into()];
        settings.blackhole.enabled = true;
        settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
        settings.guardrails.dst_prefix_minlen = 29;
        (case.settings)(settings);
        let (scope, step) = (case.scope(), case.step);
        *playbooks = Playbooks::from_yaml(&format!(
            "
playbooks:
  - name: seed
    match: {{vector: udp_flood, source: seed, scope: {scope}}}
    steps: [{POLICE}]
  - name: tried
    match: {{vector: {}, scope: {scope}}}
    steps: [{step}]
",
            case.vector()
        ))
        .unwrap();
    });
    // One live rule, so a limit of one is a count and not a constant.
    let mut seed = event("seed", "udp_flood", None);
    seed.source = "seed".into();
    seed.victim_ip = "203.0.113.200/30".into();
    if case.victim == VICTIM {
        seed.victim_ip = "203.0.113.20".into();
    }
    ban(&f, seed).await.unwrap();
    if case.safelist {
        let added = f.repo.insert_safelist(case.victim, "test", None);
        added.await.unwrap();
    }
    set_mode(&f, "tried", mode).await;
    let mut tried = event("tried", case.vector(), Some(&[53]));
    tried.source = "a".into();
    tried.victim_ip = case.victim.into();
    let answer = ban(&f, tried).await;
    if mode == PlaybookMode::Observe {
        let text = |code| json!(code).as_str().map(str::to_owned);
        return recorded(&f)
            .into_iter()
            .map(|row| {
                assert_eq!(row.result == ObservedResult::WouldApply, row.code.is_none());
                (text(row.code), row.reason)
            })
            .collect();
    }
    match answer {
        Err(error) => {
            let code = json!(error.code()).as_str().map(str::to_owned);
            vec![(code, Some(error.public_message()))]
        }
        Ok(answer) => {
            let rule = |rule: &super::super::super::EventRuleOutcome| {
                let code = json!(rule.code).as_str().map(str::to_owned);
                (code, rule.reason.clone())
            };
            answer.rules.iter().map(rule).collect()
        }
    }
}

const POLICE: &str = "{action: police, rate_bps: 1000000, ttl_seconds: 120}";
const TWO: &str = "{ttl_seconds: 120, rules: [{match: {fragment: non_first}, action: police, rate_bps: 1000000}, {match: {src_ports: from_event}, action: police, rate_bps: 1000000}]}";
const PREFIX: &str = "203.0.113.128/29";

#[tokio::test]
async fn the_same_event_gets_the_same_refusal_in_observe_and_in_enforce() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let case = |name, code, step, settings| Refusal {
        name,
        code,
        victim: VICTIM,
        step,
        settings,
        safelist: false,
    };
    let cases = [
        Refusal {
            safelist: true,
            ..case("safelist", "safelisted", POLICE, |_| {})
        },
        Refusal {
            safelist: true,
            victim: PREFIX,
            ..case("prefix safelist", "safelisted", POLICE, |_| {})
        },
        case(
            "TTL",
            "ttl_out_of_bounds",
            "{action: police, rate_bps: 1000000, ttl_seconds: 1200}",
            |s| s.guardrails.max_ttl_seconds = Some(600),
        ),
        case(
            "lifetime",
            "lifetime_cap_exceeded",
            "{action: police, rate_bps: 1000000, ttl_seconds: 900}",
            |s| {
                s.guardrails.max_lifetime_seconds = Some(600);
            },
        ),
        case(
            "ports",
            "destination_ports_required",
            "{action: discard, ttl_seconds: 120}",
            |_| {},
        ),
        Refusal {
            victim: PREFIX,
            ..case("prefix length", "prefix_length_violation", POLICE, |s| {
                s.guardrails.dst_prefix_minlen = 30;
            })
        },
        Refusal {
            victim: PREFIX,
            ..case("prefix quota", "quota_exceeded", POLICE, |s| {
                s.quotas.max_active_prefix_per_customer = 1;
            })
        },
        case("customer quota", "quota_exceeded", POLICE, |s| {
            s.quotas.max_active_per_customer = 1;
        }),
        case("POP quota", "quota_exceeded", POLICE, |s| {
            s.quotas.max_active_per_pop = 1
        }),
        case("global quota", "quota_exceeded", POLICE, |s| {
            s.quotas.max_active_global = 1
        }),
        case("second rule of an event", "quota_exceeded", TWO, |s| {
            s.quotas.max_active_per_customer = 2;
        }),
        case("rate", "new_mitigation_rate_exceeded", POLICE, |s| {
            s.quotas.max_new_per_minute = 1;
        }),
        case(
            "blackhole source",
            "blackhole_source_not_allowed",
            "{action: blackhole, ttl_seconds: 120}",
            |s| s.blackhole.detector_sources = vec!["b".into()],
        ),
        case(
            "blackhole off",
            "blackhole_disabled",
            "{action: blackhole, ttl_seconds: 120}",
            |s| {
                s.blackhole.detector_sources = vec!["a".into()];
                s.blackhole.enabled = false;
            },
        ),
    ];
    for case in &cases {
        let enforced = verdicts(case, PlaybookMode::Enforce).await;
        let observed = verdicts(case, PlaybookMode::Observe).await;
        assert_eq!(observed, enforced, "{}", case.name);
        let refused = enforced.last().and_then(|(code, _)| code.as_deref());
        assert_eq!(refused, Some(case.code), "{}: {enforced:?}", case.name);
        assert_eq!(enforced.len(), if case.step == TWO { 2 } else { 1 });
    }
}

/// The rule that this event really created would not exist, so it takes no quota.
#[tokio::test]
async fn the_events_own_real_rule_takes_no_quota_from_an_observer() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let narrow = LOOSE.replace(
        "{action: police, rate_bps: 3000000, ttl_seconds: 100}",
        "{ttl_seconds: 100, rules: [{match: {fragment: non_first}, action: police, rate_bps: 3000000}]}",
    );
    let amplified = |text: &str| text.replace("udp_flood", "udp_amplification");
    let mut f = loaded(&amplified(&books(&[&narrow, REAL])));
    Arc::get_mut(&mut f.state)
        .unwrap()
        .settings
        .quotas
        .max_active_per_customer = 1;
    let answer = ban(&f, event("e1", "udp_amplification", None))
        .await
        .unwrap();
    assert_eq!(answer.mitigation_ids.len(), 1);
    assert_eq!(answer.observed[0].result, ObservedResult::WouldApply);
    assert_eq!(answer.observed[0].live_mitigation_id, None);
    let mut other = event("e2", "udp_amplification", None);
    other.victim_ip = "203.0.113.11".into();
    assert!(ban(&f, other).await.is_err());
    let refused = recorded(&f).pop().unwrap();
    assert_eq!(refused.result, ObservedResult::Refused);
    assert_eq!(refused.event_outcome, EventOutcome::GuardrailRejected);
}

/// A larger playbook's rule is refused and the smaller one kept. The rows say
/// so, next to what the observing playbook would have done, and a resend of the
/// refused event adds nothing.
#[tokio::test]
async fn a_refused_ban_is_recorded_with_the_rule_it_kept() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let text = refused::discard_books();
    let text = text.replacen("playbooks:", &format!("playbooks:{LOOSE}"), 1);
    let (f, _clock) = waiting(&text, |_| {});
    let earned = ban(&f, sized_event("s1", "a", Some(5))).await.unwrap();
    for _ in 0..2 {
        let error = ban(&f, sized_event("l1", "a", Some(5000)))
            .await
            .unwrap_err();
        assert!(refused::split(error).1.is_some());
        let seen = recorded(&f);
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].result, ObservedResult::WouldApply, "{:?}", seen[1]);
        assert_eq!(seen[1].event_outcome, EventOutcome::GuardrailRejected);
        assert_eq!(seen[1].event_mitigation_ids, earned.mitigation_ids);
    }
    // Without a stored event, only these rows and the audit log know this one.
    let stored = f.repo.find_ban_event_by_external_id("a", "l1").await;
    assert!(stored.unwrap().is_none());
}

#[tokio::test]
async fn an_observed_gate_reads_the_groups_evidence() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let strict = LOOSE.replace("min_sources: 1", "min_sources: 2");
    // The real playbook waits throughout, so the group stays open.
    let waits = REAL.replace("min_sources: 1", "min_sources: 3");
    let f = loaded(&books(&[&strict, &waits]));
    let results = [
        ("e1", "a", ObservedResult::AwaitingCorroboration),
        ("e2", "b", ObservedResult::WouldApply),
    ];
    for (id, source, expected) in results {
        let answer = ban(&f, sized_event(id, source, Some(5))).await.unwrap();
        assert_eq!(answer.observed[0].result, expected, "{answer:?}");
        assert_eq!(answer.observed[0].code, None);
    }
}

/// A paused ban, a refused fence and an unowned victim have nothing to compare.
#[tokio::test]
async fn paused_and_unowned_events_are_not_recorded() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE, REAL]));
    let mut unowned = sized_event("u1", "a", Some(5));
    unowned.victim_ip = "198.51.100.10".into();
    ban(&f, unowned).await.unwrap();
    let pop = &f.state.settings.pop;
    let paused = f.repo.set_automation(pop, true, "admin", None, None);
    paused.await.unwrap();
    let answer = ban(&f, sized_event("p1", "a", Some(5))).await.unwrap();
    assert_eq!(answer.status, "paused");
    assert!(recorded(&f).is_empty());
}

async fn unban(f: &Fixture, id: &str, change: impl FnOnce(&mut AttackEventInput)) -> EventResponse {
    let mut input = sized_event(id, "a", None);
    input.action = "unban".into();
    change(&mut input);
    let grant = crate::api::auth::SourceGrant::for_test(&input.source);
    match handle_unban(f.state.clone(), &grant, input).await {
        Ok((_, crate::api::error::Json(answer))) => answer,
        Err(AppError(error)) => panic!("{error}"),
    }
}

/// Failing writes change no answer, are counted, and are not tried again for
/// ten seconds. Tokio's clock is stopped, so nothing here waits.
#[tokio::test(start_paused = true)]
async fn a_failed_record_changes_no_answer_and_pauses_recording() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE, REAL]));
    let lost = OBSERVATION_FAILURES.get();
    f.repo.fail_observed_writes.store(true, SeqCst);
    let answer = ban(&f, sized_event("e1", "a", Some(5))).await.unwrap();
    assert_eq!(answer.status, "accepted");
    assert!(answer.observed.is_empty());
    assert_eq!(OBSERVATION_FAILURES.get(), lost + 1.0);

    // Healthy again, but the pause still holds, also for an unban's mark.
    f.repo.fail_observed_writes.store(false, SeqCst);
    tokio::time::advance(std::time::Duration::from_millis(9_900)).await;
    let answer = ban(&f, sized_event("e2", "a", Some(5))).await.unwrap();
    assert_eq!(answer.status, "extended");
    assert!(answer.observed.is_empty());
    assert_eq!(unban(&f, "u1", |_| {}).await.status, "withdrawn");
    assert_eq!(OBSERVATION_FAILURES.get(), lost + 3.0);

    tokio::time::advance(std::time::Duration::from_millis(200)).await;
    let answer = ban(&f, sized_event("e3", "a", Some(5))).await.unwrap();
    assert_eq!(answer.observed.len(), 1);
    assert_eq!(OBSERVATION_FAILURES.get(), lost + 3.0);

    f.repo.fail_observed_writes.store(true, SeqCst);
    assert_eq!(unban(&f, "u2", |_| {}).await.status, "withdrawn");
    assert_eq!(OBSERVATION_FAILURES.get(), lost + 4.0);
    assert_eq!(recorded(&f)[0].unbanned_at, None);
}

/// Seconds after the start: an unban marks the observed rules it would have
/// reached, with its own time, and only those.
#[tokio::test]
async fn an_unban_marks_exactly_the_rules_it_would_have_ended() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    type Change = fn(&mut AttackEventInput);
    // The bans' times, the unban's time, and what each ban's row shows.
    type Case = (
        &'static str,
        &'static [i64],
        i64,
        Change,
        &'static [Option<i64>],
    );
    let cases: [Case; 9] = [
        ("after the hold", &[0], 40, |_| {}, &[Some(40)]),
        ("inside the hold", &[0], 10, |_| {}, &[Some(10)]),
        ("a repeat", &[0, 60], 90, |_| {}, &[Some(90), Some(90)]),
        (
            "the first ran out",
            &[0, 60],
            110,
            |_| {},
            &[None, Some(110)],
        ),
        ("at expiry", &[0], 100, |_| {}, &[None]),
        ("the clock stepped back", &[0], -50, |_| {}, &[Some(-50)]),
        (
            "another source",
            &[0],
            40,
            |i| i.source = "b".into(),
            &[None],
        ),
        (
            "another vector",
            &[0],
            40,
            |i| i.vector = AttackVector::SynFlood,
            &[None],
        ),
        (
            "another victim",
            &[0],
            40,
            |i| i.victim_ip = "203.0.113.11".into(),
            &[None],
        ),
    ];
    for (name, bans, end, change, expected) in cases {
        let (f, clock) = waiting(&books(&[LOOSE]), |s| s.correlation.enabled = false);
        let start = clock.now();
        for (i, at) in bans.iter().enumerate() {
            clock.set(start + Duration::seconds(*at));
            let answer = ban(&f, sized_event(&format!("b{i}"), "a", Some(5))).await;
            assert_eq!(answer.unwrap().observed.len(), 1, "{name}");
        }
        clock.set(start + Duration::seconds(end));
        let answer = unban(&f, "u1", change).await;
        assert_eq!(answer.status, "no_active_mitigation", "{name}");
        let marks: Vec<_> = recorded(&f)
            .iter()
            .map(|row| row.unbanned_at.map(|at| (at - start).num_seconds()))
            .collect();
        assert_eq!(marks, expected, "{name}");
        for (row, at) in recorded(&f).iter().zip(bans) {
            assert_eq!((row.observed_at - start).num_seconds(), *at, "{name}");
            assert_eq!((row.ttl_seconds, row.unban_hold_seconds), (100, 30));
        }
        // The same unban again never reaches a later ban.
        clock.set(start + Duration::seconds(end + 1));
        let later = ban(&f, sized_event("later", "a", Some(5))).await.unwrap();
        assert_eq!(later.observed.len(), 1, "{name}");
        unban(&f, "u1", change).await;
        assert_eq!(recorded(&f).last().unwrap().unbanned_at, None, "{name}");
    }
}

/// A resolved alert ends its own episode only.
#[tokio::test]
async fn a_resolved_alert_marks_only_its_own_firing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE]));
    let path = "/v1/signals/alertmanager";
    for (id, status) in [("one", "firing"), ("two", "firing"), ("one", "resolved")] {
        post(&f, path, super::super::waiting::alert(id, status, 5)).await;
    }
    let seen = recorded(&f);
    assert_eq!(seen.len(), 2);
    assert!(seen[0].unbanned_at.is_some(), "{:?}", seen[0]);
    assert_eq!(seen[1].unbanned_at, None);
}

/// `limit` replaces the one second where a slow host must not matter.
async fn on_postgres(
    pool: &sqlx::PgPool,
    text: &str,
    limit: Option<u64>,
) -> (Arc<AppState>, Arc<crate::db::Repository>) {
    let shape = loaded(text);
    let repo = Arc::new(crate::db::Repository::new(pool.clone()));
    let state = AppState::new(
        shape.state.settings.clone(),
        shape.state.inventory.read().await.clone(),
        shape.state.playbooks.read().await.value.clone(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    );
    let mut state = state.unwrap();
    if let Some(seconds) = limit {
        let gate = &mut Arc::get_mut(&mut state).unwrap().observer;
        gate.limit = std::time::Duration::from_secs(seconds);
    }
    (state, repo)
}

fn batch(ids: &[&str]) -> Value {
    let events: Vec<_> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            json!({"event_id": id, "timestamp": chrono::Utc::now(), "source": "a", "bps": 5,
                "victim_ip": format!("203.0.113.{}", 30 + i), "vector": "udp_flood",
                "confidence": 0.9})
        })
        .collect();
    json!({ "events": events })
}

/// A locked table: real rules and answers are as usual, the lifecycle lock is
/// free while the record waits, and a whole batch waits once.
#[tokio::test]
async fn a_stuck_table_delays_a_batch_once_outside_the_lifecycle_lock() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let (state, repo) = on_postgres(&pool, &books(&[LOOSE, REAL]), None).await;
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE observed_rules IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let lost = OBSERVATION_FAILURES.get();
    let started = std::time::Instant::now();
    let sent = {
        let state = state.clone();
        let body = batch(&["b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9"]);
        tokio::spawn(async move { answer_of(&state, "/v1/events/batch", body).await })
    };
    lock_waiter(&pool, "%INTO observed_rules%").await;
    assert!(state.mitigation_lock.try_lock().is_ok());
    assert!(!sent.is_finished());
    let pop = state.settings.pop.clone();
    assert_eq!(repo.count_active_flowspec_by_pop(&pop).await.unwrap(), 1);
    let (status, answer) = sent.await.unwrap();
    // One wait of up to a second. Ten would take longer than this.
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
    assert_eq!(status, 202, "{answer}");
    assert_eq!(answer["accepted"], 10, "{answer}");
    assert_eq!(repo.count_active_flowspec_by_pop(&pop).await.unwrap(), 10);
    assert_eq!(OBSERVATION_FAILURES.get(), lost + 10.0);
    lock.rollback().await.unwrap();
    let count = "SELECT count(*) FROM observed_rules";
    let stored: i64 = sqlx::query_scalar(count).fetch_one(&pool).await.unwrap();
    assert_eq!(stored, 0, "a record given up on does not arrive later");

    // A slow record is kept, and the next one is skipped like after a failure.
    let (state, _) = on_postgres(&pool, &books(&[LOOSE, REAL]), Some(30)).await;
    let slow = async |id: &str| {
        let single = batch(&[id])["events"][0].clone();
        answer_of(&state, "/v1/events", single).await.1
    };
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE observed_rules IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let release = async {
        lock_waiter(&pool, "%INTO observed_rules%").await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        lock.rollback().await.unwrap();
    };
    let (first, ()) = tokio::join!(slow("s1"), release);
    assert_eq!(first["observed"].as_array().unwrap().len(), 1, "{first}");
    assert!(slow("s2").await.get("observed").is_none());
}

/// PostgreSQL and the mock mark the same rows, for every difference that counts.
#[tokio::test]
async fn postgres_marks_the_rows_the_rule_selects() {
    let (_container, pool) = postgres().await;
    let repo = crate::db::Repository::new(pool.clone());
    let f = loaded(&books(&[LOOSE]));
    f.state.correlation_config.write().await.value.enabled = false;
    ban(&f, sized_event("base", "a", Some(5))).await.unwrap();
    let mut base = recorded(&f).remove(0);
    let now = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    let at = move |seconds: i64| now + Duration::seconds(seconds);
    base.observed_at = at(-50);
    type Change = Box<dyn Fn(&mut ObservedRule)>;
    let changes: Vec<Change> = vec![
        Box::new(|_| {}),
        Box::new(|r| r.pop = "elsewhere".into()),
        Box::new(|r| r.source = "b".into()),
        Box::new(|r| r.victim_ip = "203.0.113.11".into()),
        Box::new(|r| r.vector = AttackVector::SynFlood),
        Box::new(|r| r.vector = AttackVector::Unknown),
        Box::new(|r| r.result = ObservedResult::Refused),
        Box::new(|r| r.unbanned_at = Some(r.observed_at)),
        Box::new(move |r| r.observed_at = at(-100)),
        Box::new(move |r| r.observed_at = at(-99)),
        Box::new(move |r| r.observed_at = at(500)),
        Box::new(|r| r.external_event_id = None),
    ];
    let mut rows = Vec::new();
    for (i, change) in changes.iter().enumerate() {
        let mut row = base.clone();
        row.observation_id = Uuid::new_v4();
        row.external_event_id = Some(format!("e{i}"));
        change(&mut row);
        rows.push(row);
    }
    for (vector, episode, expected) in [
        (AttackVector::UdpFlood, None, 4),
        (AttackVector::Unknown, None, 6),
        (AttackVector::UdpFlood, Some("e9"), 1),
        (AttackVector::UdpFlood, Some("e2"), 0),
    ] {
        let unban = crate::domain::ObservedUnban {
            pop: base.pop.clone(),
            source: "a".into(),
            victim_ip: base.victim_ip.clone(),
            vector,
            episode: episode.map(Into::into),
            at: now,
        };
        sqlx::query("TRUNCATE observed_rules")
            .execute(&pool)
            .await
            .unwrap();
        repo.insert_observed_rules(&rows, None).await.unwrap();
        *f.repo.observed_rules.lock().unwrap() = rows.clone();
        repo.mark_observed_unban(&unban, None).await.unwrap();
        f.repo.mark_observed_unban(&unban, None).await.unwrap();
        for id in rows.iter().map(|row| row.observation_id) {
            let stored: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
                "SELECT unbanned_at FROM observed_rules WHERE observation_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            let mock = recorded(&f);
            let mock = mock.iter().find(|row| row.observation_id == id).unwrap();
            assert_eq!(stored, mock.unbanned_at, "{vector:?} {episode:?} {mock:?}");
        }
        let marked = recorded(&f);
        let marked = marked.iter().filter(|row| row.unbanned_at == Some(now));
        assert_eq!(marked.count(), expected, "{vector:?} {episode:?}");
    }
}

async fn listed(state: &Arc<AppState>, query: &str) -> Value {
    use tower::ServiceExt;
    let path = format!("/v1/playbooks/observations/rules{query}");
    let request = axum::http::Request::get(path)
        .body(axum::body::Body::empty())
        .unwrap();
    let response = crate::api::create_test_router(state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let mut body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    body["http"] = json!(status);
    body
}

/// PostgreSQL keeps what the answer said, once per event ID, apart from every
/// mitigation: no quota is used and an enforced restart starts.
#[tokio::test]
async fn postgres_keeps_records_apart_from_mitigations() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let (state, repo) = on_postgres(&pool, &books(&[LOOSE, COPY]), Some(30)).await;
    state.correlation_config.write().await.value.enabled = false;
    let pause = || *state.observer.retry_at.lock().unwrap() = None;
    let (_, answer) = answer_of(&state, "/v1/events", batch(&["e1"])["events"][0].clone()).await;
    pause();
    let said = answer["observed"].as_array().unwrap();
    assert_eq!(said.len(), 2, "{answer}");
    let page = listed(&state, "?limit=1").await;
    assert_eq!(
        (&page["count"], &page["has_more"]),
        (&json!(1), &json!(true))
    );
    assert!(
        page["not_checked"]
            .as_array()
            .unwrap()
            .contains(&json!("router"))
    );
    let cursor = page["next_cursor"].as_str().unwrap();
    let next = listed(&state, &format!("?limit=1&cursor={cursor}")).await;
    assert_eq!(next["has_more"], false);
    for row in [&page["observations"][0], &next["observations"][0]] {
        let sent = said
            .iter()
            .find(|r| r["observation_id"] == row["observation_id"]);
        let mut sent = sent.unwrap().clone();
        // PostgreSQL keeps microseconds.
        sent["observed_at"] = row["observed_at"].clone();
        assert_eq!(*row, sent);
    }
    let event = answer["event_id"].as_str().unwrap();
    for (query, count) in [
        (format!("?event_id={event}"), 2),
        (format!("?event_id={}", Uuid::new_v4()), 0),
        ("?playbook=copy".into(), 1),
        ("?result=would_apply".into(), 1),
        ("?end=2020-01-01T00:00:00Z".into(), 0),
    ] {
        let found = listed(&state, &query).await;
        assert_eq!(found["count"], count, "{query}: {found}");
    }
    for query in [
        "?cursor=e1.x",
        "?result=maybe",
        "?start=x",
        "?playbook=a%00b",
    ] {
        assert_eq!(listed(&state, query).await["http"], 400, "{query}");
    }

    // The same event refused again by the detector ID, then the unban's mark.
    let all = crate::db::ObservedListParams {
        pop: state.settings.pop.clone(),
        pagination: crate::db::ListParams {
            limit: 10,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut again = repo.list_observed_rules(&all).await.unwrap();
    for row in &mut again {
        row.observation_id = Uuid::new_v4();
        row.event_id = Uuid::new_v4();
    }
    assert!(
        repo.insert_observed_rules(&again, None)
            .await
            .unwrap()
            .is_empty()
    );
    let mut unban = batch(&["u1"])["events"][0].clone();
    unban["action"] = json!("unban");
    let (_, answer) = answer_of(&state, "/v1/events", unban).await;
    assert_eq!(answer["status"], "no_active_mitigation");
    let marked = listed(&state, "?result=would_apply").await;
    assert!(
        marked["observations"][0]["unbanned_at"].is_string(),
        "{marked}"
    );
    let refused = listed(&state, "?result=refused").await;
    assert_eq!(refused["observations"][0]["unbanned_at"], Value::Null);

    let pop = state.settings.pop.clone();
    assert_eq!(repo.count_active_flowspec_by_pop(&pop).await.unwrap(), 0);
    assert!(
        repo.active_mitigations_for_pop(&pop)
            .await
            .unwrap()
            .is_empty()
    );
    crate::domain::check_enforced_startup(&*repo, &pop)
        .await
        .unwrap();

    // Another POP on the same database sees none of it.
    let mut settings = state.settings.clone();
    settings.pop = "elsewhere".into();
    let other = AppState::new(
        settings,
        state.inventory.read().await.clone(),
        state.playbooks.read().await.value.clone(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    );
    assert_eq!(listed(&other.unwrap(), "").await["count"], 0);
}
