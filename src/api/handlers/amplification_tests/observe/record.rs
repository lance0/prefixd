//! What an observing playbook would have done is recorded, and changes nothing.
use super::super::waiting::{advance, alert, answer_of, post, refused, waiting};
use super::*;
use crate::clock::Clock as _;
use crate::domain::{ObservedEffect, ObservedResult, ObservedRule, RefusalScope};
use crate::observability::metrics::{OBSERVATION_QUEUE, OBSERVATIONS_DROPPED};
use jiff::SignedDuration;
use serde_json::{Value, json};
use std::time::Duration as Wait;

#[cfg(feature = "test-utils")]
mod postgres;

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

/// Everything recorded once the queue is empty.
pub(super) async fn seen(f: &Fixture) -> Vec<ObservedRule> {
    crate::api::handlers::observe::drain(&f.state).await;
    recorded(f)
}

fn dropped(reason: &str) -> f64 {
    OBSERVATIONS_DROPPED.with_label_values(&[reason]).get()
}

/// For a handshake that must come, also when a defect stops it.
async fn soon<T>(work: impl Future<Output = T>) -> T {
    let work = tokio::time::timeout(Wait::from_secs(30), work);
    work.await.expect("the awaited step came")
}

/// Everything a rule and its answer say, without IDs and times.
async fn real_result(f: &Fixture, answer: &EventResponse) -> Value {
    let mut answer = json!(answer);
    let answer = answer.as_object_mut().unwrap();
    for field in ["event_id", "mitigation_id", "mitigation_ids"] {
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
                "ttl": (rule.expires_at - rule.created_at).as_secs()})
        })
        .collect();
    let pop = &f.state.settings.pop;
    json!({"answer": answer, "rules": rules, "calls": f.speaker.mutation_calls(),
        "used": f.repo.count_active_flowspec_by_pop(pop).await.unwrap()})
}

#[tokio::test]
async fn outgoing_only_records_no_trial_rule() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE, REAL]));
    let mut e = sized_event("out", "a", Some(300000));
    e.direction = Some(crate::domain::Direction::Outgoing);
    e.pps = Some(300);
    e.outgoing_pps = Some(200000);
    e.outgoing_bps = Some(200000000);
    assert_eq!(ban(&f, e).await.unwrap().status, "outgoing_only");
    let trials = seen(&f).await;
    assert_eq!(trials.len(), 1);
    assert_eq!(trials[0].event_outcome, EventOutcome::OutgoingOnly);
    assert_eq!(trials[0].result, ObservedResult::NotEvaluated);
    assert!(trials[0].action_type.is_none());
    assert!(rows(&f).await.is_empty());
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
        let seen = seen(&f).await;
        assert_eq!(seen.len(), observers.len());
        for row in &seen {
            assert_eq!(row.event_id, answer.event_id);
            assert_eq!(row.event_outcome, EventOutcome::Mitigated);
            assert_eq!(row.event_mitigation_ids, answer.mitigation_ids);
        }
        // A stored event is answered before policy, so a resend decides nothing.
        ban(&f, sized_event("e1", "a", Some(5))).await.unwrap_err();
        assert_eq!(self::seen(&f).await, seen);
        if let [loose, copy] = &seen[..] {
            assert_eq!(loose.playbook, "loose");
            assert_eq!(loose.result, ObservedResult::WouldApply, "{loose:?}");
            // The rule this ban really created would not exist.
            assert_eq!(loose.effect, Some(ObservedEffect::Create));
            assert_eq!(loose.live_mitigation_id, None);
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
    let single = json!({"event_id": "r1", "timestamp": jiff::Timestamp::now(), "source": "a",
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
        ("/v1/signals/alertmanager", alert("r4", "firing", 5)),
    ];
    for (i, (path, body)) in routes.into_iter().enumerate() {
        post(&f, path, body).await;
        let seen = seen(&f).await;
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
    /// The refused event would extend a live rule.
    live: bool,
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
    let mut tried = event("tried", case.vector(), Some(&[53]));
    tried.source = "a".into();
    tried.victim_ip = case.victim.into();
    if case.live {
        let mut first = tried.clone();
        first.event_id = Some("first".into());
        ban(&f, first).await.unwrap();
    }
    if case.safelist {
        let added = f.repo.insert_safelist(case.victim, "test", None);
        added.await.unwrap();
    }
    set_mode(&f, "tried", mode).await;
    let answer = ban(&f, tried).await;
    if mode == PlaybookMode::Observe {
        let text = |code| json!(code).as_str().map(str::to_owned);
        return seen(&f)
            .await
            .into_iter()
            .map(|row| {
                assert_eq!(row.result == ObservedResult::WouldApply, row.code.is_none());
                if case.victim == PREFIX {
                    assert_eq!(row.refusal_scope, Some(RefusalScope::Event), "{row:?}");
                }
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
        live: false,
    };
    let cases = [
        Refusal {
            safelist: true,
            ..case("safelist", "safelisted", POLICE, |_| {})
        },
        Refusal {
            safelist: true,
            live: true,
            ..case("safelist, live rule", "safelisted", POLICE, |_| {})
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
            |s| s.timers.max_ttl_seconds = 600,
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
    let own = seen(&f).await.pop().unwrap();
    assert_eq!(own.result, ObservedResult::WouldApply, "{own:?}");
    assert_eq!(own.effect, Some(ObservedEffect::Create));
    let mut other = event("e2", "udp_amplification", None);
    other.victim_ip = "203.0.113.11".into();
    assert!(ban(&f, other).await.is_err());
    let refused = seen(&f).await.pop().unwrap();
    assert_eq!(refused.result, ObservedResult::Refused);
    assert_eq!(refused.event_outcome, EventOutcome::GuardrailRejected);
}

/// A larger playbook's rule is refused and the smaller one kept. The rows say
/// so, next to what the observing playbook would have done. The refused event is
/// not stored, so a resend is a new attempt with its own rows.
#[tokio::test]
async fn a_refused_ban_is_recorded_with_the_rule_it_kept() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let text = refused::discard_books();
    let text = text.replacen("playbooks:", &format!("playbooks:{LOOSE}"), 1);
    let (f, _clock) = waiting(&text, |_| {});
    let earned = ban(&f, sized_event("s1", "a", Some(5))).await.unwrap();
    for attempt in 1..3 {
        let error = ban(&f, sized_event("l1", "a", Some(5000)))
            .await
            .unwrap_err();
        assert!(refused::split(error).1.is_some());
        let seen = seen(&f).await;
        assert_eq!(seen.len(), 1 + attempt);
        let row = &seen[attempt];
        assert_eq!(row.result, ObservedResult::WouldApply, "{row:?}");
        assert_eq!(row.event_outcome, EventOutcome::GuardrailRejected);
        assert_eq!(row.event_mitigation_ids, earned.mitigation_ids);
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
        ban(&f, sized_event(id, source, Some(5))).await.unwrap();
        let row = seen(&f).await.pop().unwrap();
        assert_eq!((row.result, row.code), (expected, None), "{row:?}");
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
    let paused = f.repo.set_automation(pop, true, "admin", None, None, None);
    paused.await.unwrap();
    let answer = ban(&f, sized_event("p1", "a", Some(5))).await.unwrap();
    assert_eq!(answer.status, "paused");
    assert!(seen(&f).await.is_empty());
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

/// A failed write is tried again with the same rows, at most three times, and
/// then dropped and counted. Tokio's clock is stopped, so nothing here waits.
#[tokio::test(start_paused = true)]
async fn a_failed_write_is_retried_three_times_and_then_dropped() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE, REAL]));
    let lost = dropped("failed");
    for (id, failures, stored) in [("e1", 3, 1), ("e2", 4, 1), ("e3", 0, 2)] {
        ban(&f, sized_event(id, "a", Some(5))).await.unwrap();
        *f.repo.fail_observed_writes.lock().unwrap() = failures;
        assert_eq!(seen(&f).await.len(), stored, "{id}");
    }
    assert_eq!(dropped("failed"), lost + 1.0);
    *f.repo.fail_observed_writes.lock().unwrap() = 4;
    assert_eq!(unban(&f, "u1", |_| {}).await.status, "withdrawn");
    let rows = seen(&f).await;
    assert_eq!(dropped("failed"), lost + 2.0);
    assert!(rows.iter().all(|row| row.unban_reported_at.is_none()));
}

/// Several bans in one request, for each route that takes them.
fn many(route: &str, id: &str) -> Value {
    let victims = ["203.0.113.11", "203.0.113.12", "203.0.113.13"];
    let items = victims.iter().enumerate();
    match route {
        "/v1/events/batch" => json!({"events": items.map(|(i, ip)| {
            json!({"event_id": format!("{id}{i}"), "timestamp": jiff::Timestamp::now(), "source": "a",
                "victim_ip": ip, "vector": "udp_flood", "bps": 5, "confidence": 0.9})
        }).collect::<Vec<_>>()}),
        "/v1/signals/alertmanager" => {
            let mut body = alert(id, "firing", 5);
            let one = body["alerts"][0].clone();
            body["alerts"] = items
                .map(|(i, ip)| {
                    let mut one = one.clone();
                    one["fingerprint"] = json!(format!("{id}{i}"));
                    one["labels"]["victim_ip"] = json!(ip);
                    one
                })
                .collect();
            body
        }
        _ => json!({"items": items.map(|(i, ip)| {
            json!({"id": format!("{id}{i}"), "ip": ip, "kind": "udp_flood", "score": 0.9})
        }).collect::<Vec<_>>()}),
    }
}

/// The worker stands in its live read and the queue is full. Every item of
/// every route still gets its real rule, and only its record is lost.
#[tokio::test]
async fn a_blocked_worker_and_a_full_queue_hold_up_no_item() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let routes = [
        "/v1/events/batch",
        "/v1/signals/alertmanager",
        "/v1/signals/webhook/many",
    ];
    for path in routes {
        let f = loaded(&books(&[LOOSE, REAL]));
        f.state.correlation_config.write().await.webhook_adapters = vec![
            serde_json::from_value(json!({
                "name": "many", "enabled": true, "auth": {"type": "none"}, "root_path": "$.items[*]",
                "fields": {"victim_ip": "$.ip", "vector": "$.kind", "source_id": "$.id",
                    "confidence": "$.score"}
            }))
            .unwrap(),
        ];
        let empty = OBSERVATION_QUEUE.get();
        let pause = Arc::new(MockPause::default());
        *f.repo.before_observation.lock().unwrap() = Some(pause.clone());
        let worker = tokio::spawn(crate::api::handlers::run_observer(f.state.clone()));
        ban(&f, sized_event("first", "a", Some(5))).await.unwrap();
        soon(pause.entered.notified()).await;
        let turn = f.state.fence.begin_turn().unwrap();
        for _ in 0..256 {
            let unban = || crate::domain::ObservedUnban {
                pop: "none".into(),
                source: "a".into(),
                victim_ip: VICTIM.into(),
                vector: AttackVector::UdpFlood,
                episode: None,
                fingerprint_end: None,
                outgoing: false,
                at: jiff::Timestamp::now(),
            };
            f.state.observer.queue_unban(turn.clone(), unban);
        }
        assert_eq!(OBSERVATION_QUEUE.get(), empty + 256.0);
        let lost = dropped("queue_full");
        *f.state.observer.playbooks.lock().unwrap() = None;
        let answer = soon(post(&f, path, many(path, "m"))).await;
        for item in answer["results"].as_array().unwrap() {
            assert_eq!(item["status"], "accepted", "{path}: {answer}");
        }
        assert_eq!(rows(&f).await.len(), 4, "{path}");
        assert_eq!(f.speaker.announced_count().await, 4, "{path}");
        assert_eq!(dropped("queue_full"), lost + 3.0, "{path}");
        let copied = f.state.observer.playbooks.lock().unwrap().is_some();
        assert!(!copied, "a ban without a place copies nothing");
        assert!(recorded(&f).is_empty(), "the worker is still blocked");
        pause.release.notify_one();
        f.state.trigger_shutdown();
        soon(worker).await.unwrap();
        soon(seen(&f)).await;
        assert_eq!(OBSERVATION_QUEUE.get(), empty);
        assert_eq!(recorded(&f).len(), 1, "{path}");
    }
}

/// The client leaves while the unban's commit still runs. Then the same unban
/// is sent again: a replay, which marks nothing.
#[tokio::test]
async fn an_unban_whose_client_left_is_marked_and_a_replay_is_not() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE]));
    ban(&f, sized_event("b1", "a", Some(5))).await.unwrap();
    let pause = Arc::new(MockPause::default());
    *f.repo.after_unban_commit.lock().unwrap() = Some(pause.clone());
    let state = f.state.clone();
    let request = tokio::spawn(async move {
        let mut input = sized_event("u1", "a", None);
        input.action = "unban".into();
        let grant = crate::api::auth::SourceGrant::for_test("a");
        handle_unban(state, &grant, input).await.is_ok()
    });
    soon(pause.entered.notified()).await;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    pause.release.notify_one();
    // The detached commit holds the lock until it has queued the mark.
    drop(soon(f.state.mitigation_lock.lock()).await);
    let rows = seen(&f).await;
    assert!(rows[0].unban_reported_at.is_some(), "{rows:?}");

    ban(&f, sized_event("b2", "a", Some(5))).await.unwrap();
    unban(&f, "u1", |_| {}).await;
    let rows = seen(&f).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].unban_reported_at, None, "{:?}", rows[1]);
}

#[tokio::test]
async fn live_rules_exclude_a_recorded_trial() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, _) = waiting(&books(&[COPY, REAL]), |s| {
        s.correlation =
            crate::config::parse_yaml("enabled: false\nsources: {a: {reports_end: true}}").unwrap();
    });
    let mut input = sized_event("trial", "a", Some(5000));
    input.top_dst_ports = Some(vec![53]);
    let answer = ban(&f, input).await.unwrap();
    let trial = seen(&f).await.pop().unwrap();
    assert_eq!(trial.result, ObservedResult::WouldApply);
    assert_eq!(trial.action_type, Some(ActionType::Discard));
    let views = crate::api::handlers::attack_views(&f.state, Some(&[answer.event_id]))
        .await
        .unwrap();
    let attack = json!(views[&answer.event_id]);
    assert_eq!(
        attack["rules"],
        json!([{
            "mitigation_id": answer.mitigation_ids[0],
            "action_type": "police",
            "expires_at": attack["rule_expires_at"],
        }])
    );
}

#[tokio::test]
async fn a_retry_too_old_for_the_trial_discard_is_not_reported_as_applicable() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, clock) = waiting(&books(&[COPY, REAL]), |s| {
        s.correlation =
            crate::config::parse_yaml("enabled: false\nsources: {a: {reports_end: true}}").unwrap();
    });
    let mut input = sized_event("retry", "a", Some(5000));
    input.top_dst_ports = Some(vec![53]);
    f.repo
        .fail_safelist
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(ban(&f, input.clone()).await.is_err());
    f.repo
        .fail_safelist
        .store(false, std::sync::atomic::Ordering::SeqCst);
    advance(&clock, 3601);
    assert_eq!(ban(&f, input).await.unwrap().status, "accepted");
    let row = seen(&f).await.pop().unwrap();
    assert_eq!(row.result, ObservedResult::Refused, "{row:?}");
    assert_eq!(row.refusal_scope, Some(RefusalScope::Event));
    assert_eq!(json!(row.code), "attack_age_exceeded");
}

/// `trial` would discard, but the small rule is live with the same match. The
/// row shows what enforce mode then stores: the rule stays police.
#[tokio::test]
async fn a_trial_discard_on_a_live_police_rule_shows_the_stored_rule() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let text = "
playbooks:
  - name: trial
    mode: MODE
    match: {vector: udp_flood, min_bps: 1000}
    unban_hold_seconds: 45
    steps: [{action: discard, ttl_seconds: 600}]
  - name: real
    match: {vector: udp_flood}
    unban_hold_seconds: 10
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
";
    let grown = |id: &str, bps| {
        let mut input = sized_event(id, "a", Some(bps));
        input.top_dst_ports = Some(vec![53]);
        input
    };
    let off = |s: &mut Settings| s.correlation.enabled = false;
    let (observing, clock) = waiting(&text.replace("MODE", "observe"), off);
    let (enforcing, other) = waiting(&text.replace("MODE", "enforce"), off);
    other.set(clock.now());
    let mut live = Vec::new();
    for (f, clock) in [(&observing, &clock), (&enforcing, &other)] {
        live.push(ban(f, grown("e1", 5)).await.unwrap().mitigation_ids[0]);
        advance(clock, 20);
        assert_eq!(ban(f, grown("e2", 5000)).await.unwrap().status, "extended");
    }
    let row = seen(&observing).await.pop().unwrap();
    assert_eq!(row.action_type, Some(ActionType::Discard));
    assert_eq!(row.effect, Some(ObservedEffect::Extend), "{row:?}");
    assert_eq!(row.live_mitigation_id, Some(live[0]));
    let stored = get(&enforcing, live[1]).await;
    assert_eq!(stored.action_type, ActionType::Police);
    let effective = (
        row.effective_action_type,
        row.effective_rate_bps,
        row.effective_expires_at,
        row.effective_unban_hold_until,
    );
    let expected = (
        Some(stored.action_type),
        stored.action_params.rate_bps,
        Some(stored.expires_at),
        stored.effective_unban_hold_until(),
    );
    assert!(expected.1.is_some() && expected.3.is_some());
    assert_eq!(effective, expected);
    assert_ne!(stored.expires_at, get(&observing, live[0]).await.expires_at);
}

/// The detector chooses how many ports it sends. The real rule gets them all.
#[tokio::test]
async fn a_ban_with_long_port_lists_is_admitted_and_not_recorded() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let mut results = Vec::new();
    for observers in [&[][..], &[LOOSE]] {
        let f = loaded(&books(&[observers, &[REAL]].concat()));
        let (large, waiting) = (dropped("too_large"), OBSERVATION_QUEUE.get());
        let mut input = sized_event("e1", "a", Some(5));
        input.top_dst_ports = Some(vec![53; 6_000]);
        let answer = ban(&f, input).await.unwrap();
        assert_eq!(answer.status, "accepted");
        results.push(real_result(&f, &answer).await);
        assert_eq!(OBSERVATION_QUEUE.get(), waiting);
        assert_eq!(dropped("too_large"), large + observers.len() as f64);
        assert!(seen(&f).await.is_empty());
    }
    assert_eq!(results[0], results[1]);
}

fn with_ttl(text: &str, old: u32, new: u32) -> String {
    text.replace(
        &format!("ttl_seconds: {old}"),
        &format!("ttl_seconds: {new}"),
    )
}

#[tokio::test]
async fn repeat_ban_checks_timer_bounds_in_enforce_and_observe() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let seed = loaded(&books(&[REAL]));
    let id = ban(&seed, sized_event("first", "a", Some(5)))
        .await
        .unwrap()
        .mitigation_ids[0];
    let original = get(&seed, id).await;
    // Restart with the same rule and a narrower timer range. Startup warns
    // about a conflicting playbook but still loads it.
    for ttl in [60, 1200, 900] {
        let f = fixture_on(
            seed.repo.clone(),
            seed.speaker.clone(),
            OperationMode::Enforced,
            |s, playbooks| {
                s.timers.min_ttl_seconds = 90;
                s.timers.max_ttl_seconds = 900;
                *playbooks = Playbooks::from_yaml(&books(&[
                    &with_ttl(LOOSE, 100, ttl),
                    &with_ttl(REAL, 120, ttl),
                ]))
                .unwrap();
            },
        );
        let result = ban(&f, sized_event(&format!("repeat-{ttl}"), "a", Some(5))).await;
        let row = seen(&f).await.pop().unwrap();
        if ttl == 900 {
            assert_eq!(result.unwrap().status, "extended");
            assert_eq!(row.effect, Some(ObservedEffect::Extend));
            assert!(get(&f, id).await.expires_at > original.expires_at);
        } else {
            let code = crate::error::ApiErrorCode::TtlOutOfBounds;
            assert_eq!(result.unwrap_err().code(), code);
            assert_eq!(row.code, Some(code));
            assert_eq!(get(&f, id).await, original);
        }
    }
}

/// The real extension takes two seconds. The trial's own one, from when the ban
/// began to admit rules, still ends exactly at the lifetime cap.
#[tokio::test]
async fn a_slow_real_rule_takes_no_time_from_a_trial() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let text = books(&[&with_ttl(LOOSE, 100, 60), &with_ttl(REAL, 120, 50)]);
    let (f, clock) = waiting(&text, |s| {
        s.correlation.enabled = false;
        s.guardrails.max_lifetime_seconds = Some(100);
    });
    let start = clock.now();
    ban(&f, sized_event("e1", "a", Some(5))).await.unwrap();
    advance(&clock, 40);
    let slow = clock.clone();
    *f.repo.before_extension_commit.lock().unwrap() =
        Some(Box::new(move || slow.advance(SignedDuration::from_secs(2))));
    let answer = ban(&f, sized_event("e2", "a", Some(5))).await.unwrap();
    assert_eq!(answer.status, "extended");
    assert_eq!(clock.now(), start + SignedDuration::from_secs(42));
    let row = seen(&f).await.pop().unwrap();
    assert_eq!(row.effect, Some(ObservedEffect::Extend), "{row:?}");
    assert_eq!(row.observed_at, start + SignedDuration::from_secs(40));
    let end = start + SignedDuration::from_secs(100);
    assert_eq!(row.effective_expires_at, Some(end));
}

/// The worker is behind: a later ban extended the rule again. Only a ban's own
/// extension is undone, and only while it is the rule's current value.
#[tokio::test]
async fn a_later_extension_is_not_undone() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let text = books(&[&with_ttl(LOOSE, 100, 30), &with_ttl(REAL, 120, 50)]);
    let (f, clock) = waiting(&text, |s| s.correlation.enabled = false);
    let start = clock.now();
    for id in ["e1", "e2", "e3"] {
        ban(&f, sized_event(id, "a", Some(5))).await.unwrap();
        advance(&clock, 10);
    }
    let ends: Vec<_> = (seen(&f).await.iter())
        .map(|row| (row.effective_expires_at.unwrap() - start).as_secs())
        .collect();
    // Without any real rule, with e3's extension, and without it.
    assert_eq!(ends, [30, 70, 60]);
}

/// Later writes that move neither deadline stand too, whether they extend the
/// rule or renew it for a waiting playbook. The last ban shows that its own write
/// is still recognized.
async fn assert_a_write_without_new_times_stands(
    state: &Arc<AppState>,
    clock: &crate::clock::ManualClock,
    renewal: bool,
) {
    const WAITS: &str = "
  - name: waits
    match: {vector: udp_flood, min_bps: 1000}
    correlation: {min_sources: 9}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 900}]";
    state.correlation_config.write().await.value.enabled = renewal;
    let start = clock.now().as_microsecond();
    let start = jiff::Timestamp::from_microsecond(start).unwrap();
    let mut writes = Vec::new();
    for (i, ttl) in [60, 120, 90, 120].into_iter().enumerate() {
        let real = with_ttl(REAL, 120, ttl);
        let text = books(&[&with_ttl(LOOSE, 100, 30), WAITS, &real]);
        state.playbooks.write().await.value = Playbooks::from_yaml(&text).unwrap();
        let bps = if renewal && i > 0 { 5_000 } else { 5 };
        let event = json!({"event_id": format!("e{i}"), "timestamp": jiff::Timestamp::now(),
            "source": "a", "victim_ip": VICTIM, "vector": "udp_flood", "bps": bps,
            "confidence": 0.9});
        let (_, answer) = answer_of(state, "/v1/events", event).await;
        assert_eq!(
            answer["status"],
            if i == 0 { "accepted" } else { "extended" }
        );
        let pop = &state.settings.pop;
        let rule = state
            .repo
            .active_mitigations_for_pop(pop)
            .await
            .unwrap()
            .remove(0);
        writes.push((rule.last_event_id, (rule.expires_at - start).as_secs()));
        advance(clock, 10);
        if i > 1 {
            crate::api::handlers::observe::drain(state).await;
        }
    }
    let real: Vec<_> = writes.iter().map(|(_, end)| *end).collect();
    assert_eq!(real, [60, 130, 130, 150]);
    assert_eq!(writes[1].0 == writes[2].0, renewal);
    let params = crate::db::ObservedListParams {
        pop: state.settings.pop.clone(),
        limit: 10,
        ..Default::default()
    };
    let page = state.repo.list_observed_rules(&params).await.unwrap();
    let ends: Vec<_> = (page.rows.iter().rev())
        .map(|row| (row.effective_expires_at.unwrap() - start).as_secs())
        .collect();
    assert_eq!(ends, [30, 130, 130, 130], "renewal: {renewal}");
}

#[tokio::test]
async fn a_later_extension_with_the_same_times_is_not_undone() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, clock) = waiting(&books(&[REAL]), |_| {});
    assert_a_write_without_new_times_stands(&f.state, &clock, false).await;
}

#[tokio::test]
async fn a_later_renewal_with_the_same_times_is_not_undone() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, clock) = waiting(&books(&[REAL]), |_| {});
    assert_a_write_without_new_times_stands(&f.state, &clock, true).await;
}

/// A queued ban must not hold every source and webhook adapter.
#[tokio::test]
async fn a_queued_ban_keeps_only_the_gate_settings() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE, REAL]));
    ban(&f, sized_event("e1", "a", Some(5))).await.unwrap();
    let event = f.repo.find_ban_event_by_external_id("a", "e1").await;
    let event = event.unwrap().unwrap();
    let config: crate::correlation::CorrelationConfig = serde_json::from_value(json!({
        "enabled": true, "min_sources": 3, "confidence_threshold": 0.7,
        "confidence_decay_half_life_seconds": 40, "default_weight": 1.0,
        "sources": {"a": {"weight": 0.25}, "b": {"weight": 2.0}},
        "webhook_adapters": [{"name": "w", "enabled": true, "auth": {"type": "none"},
            "fields": {"victim_ip": "$.ip", "vector": "$.vector", "source_id": "$.id"}}],
    }))
    .unwrap();
    let place = f.state.observer.reserve(&*f.state.playbooks.read().await);
    let now = jiff::Timestamp::now();
    let place = place.unwrap();
    let kept = crate::api::handlers::observe::Observing::begin(place, &event, None, &config, now);
    let kept = kept.unwrap().correlation;
    assert!(kept.sources.is_empty() && kept.webhook_adapters.is_empty());
    assert_eq!(kept.source_weight("a"), 0.25);
    assert!(kept.enabled);
    assert_eq!(kept.effective_min_sources(None), 3);
    assert_eq!(kept.effective_confidence_threshold(None), 0.7);
    assert_eq!(kept.effective_decay_half_life(None), 40);
}

/// The wait for the live read counts too, and `checked_at` is after it.
#[tokio::test(start_paused = true)]
async fn a_slow_live_read_makes_a_job_late() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE, REAL]));
    for (waited, expected) in [
        (0, ObservedResult::WouldApply),
        (9, ObservedResult::NotEvaluated),
    ] {
        ban(&f, sized_event(&format!("e{waited}"), "a", Some(5)))
            .await
            .unwrap();
        tokio::time::advance(Wait::from_secs(waited)).await;
        let pause = Arc::new(MockPause::default());
        *f.repo.before_observation.lock().unwrap() = Some(pause.clone());
        let slow = async {
            pause.entered.notified().await;
            tokio::time::advance(Wait::from_secs(2)).await;
            let read = jiff::Timestamp::now();
            pause.release.notify_one();
            read
        };
        let (rows, read) = tokio::join!(seen(&f), slow);
        let row = rows.last().unwrap();
        assert_eq!(row.result, expected, "{row:?}");
        assert_eq!(row.checked_at.is_some(), waited == 0);
        assert!(row.checked_at.is_none_or(|at| at >= read), "{row:?}");
    }
}

/// The hold is the playbook's own, also when the rule ends before it.
#[tokio::test]
async fn a_row_keeps_the_proposed_hold() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let text = with_ttl(LOOSE, 100, 60).replace("    unban_hold_seconds: 30\n", "");
    let f = fixture(OperationMode::Enforced, |settings, playbooks| {
        settings.timers.unban_hold_seconds = 90;
        *playbooks = Playbooks::from_yaml(&books(&[&text])).unwrap();
    });
    ban(&f, sized_event("e1", "a", Some(5))).await.unwrap();
    let row = seen(&f).await.remove(0);
    assert_eq!((row.ttl_seconds, row.unban_hold_seconds), (60, 90));
    assert_eq!(row.effective_unban_hold_until, row.effective_expires_at);
}

/// Rows from a clock that was ahead do not keep an older one.
async fn assert_age_ignores_storage_order(repo: &dyn RepositoryTrait) {
    let f = loaded(&books(&[LOOSE]));
    ban(&f, sized_event("base", "a", Some(5))).await.unwrap();
    let base = seen(&f).await.remove(0);
    let now = base.observed_at;
    let mut rows = vec![base.clone(); 1_002];
    for (i, row) in rows.iter_mut().enumerate() {
        row.observation_id = Uuid::new_v4();
        row.observed_at = now + SignedDuration::from_hours(if i < 1_000 { 24 } else { -24 });
    }
    rows[1_001].pop = "elsewhere".into();
    for rows in [&rows[..1_001], &rows[1_001..]] {
        repo.insert_observed_rules(rows, None, None).await.unwrap();
    }
    for expected in [1, 0] {
        let removed = repo.prune_observed_rules(&base.pop, now, None).await;
        assert_eq!(removed.unwrap(), expected);
    }
    let params = crate::db::ObservedListParams {
        pop: "elsewhere".into(),
        limit: 10,
        ..Default::default()
    };
    assert_eq!(
        repo.list_observed_rules(&params).await.unwrap().rows.len(),
        1
    );
}

#[tokio::test]
async fn the_mock_keeps_the_same_limits() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let repo = MockRepository::new();
    assert_age_ignores_storage_order(&repo).await;
    let mut stored = std::mem::take(&mut *repo.observed_rules.lock().unwrap());
    let other = stored.pop().unwrap();
    let row = stored.remove(0);
    drop(stored);
    let full = crate::domain::MAX_OBSERVED_RULES;
    let mut all = vec![other];
    all.extend((1..=full).map(|sequence| ObservedRule {
        sequence,
        ..row.clone()
    }));
    *repo.observed_rules.lock().unwrap() = all;
    let added: [_; 3] = std::array::from_fn(|_| ObservedRule {
        observation_id: Uuid::new_v4(),
        ..row.clone()
    });
    for _ in 0..2 {
        let kept = repo.insert_observed_rules(&added, Some(full), None).await;
        assert_eq!(kept.unwrap(), full);
        let stored = repo.observed_rules.lock().unwrap();
        assert_eq!(stored.len() as i64, full + 1, "the other POP's stays");
        assert_eq!(
            (stored[1].sequence, stored.last().unwrap().sequence),
            (4, full + 3)
        );
    }
}

/// A job that waited too long is not compared with live state that moved on.
#[tokio::test(start_paused = true)]
async fn a_late_job_and_a_too_large_group_are_not_evaluated() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let waits = REAL.replace("min_sources: 1", "min_sources: 3");
    let f = loaded(&books(&[LOOSE, &waits]));
    ban(&f, sized_event("late", "a", Some(5))).await.unwrap();
    tokio::time::advance(Wait::from_millis(10_001)).await;
    let late = seen(&f).await.remove(0);
    assert_eq!(late.result, ObservedResult::NotEvaluated);
    assert_eq!(
        (late.checked_at, late.code, late.effect),
        (None, None, None)
    );
    assert!(late.reason.unwrap().contains("more than 10 seconds"));

    for i in 0..1_000 {
        let sent = ban(&f, sized_event(&format!("s{i}"), "a", Some(5))).await;
        assert_eq!(sent.unwrap().status, "awaiting_corroboration");
        if i % 200 == 199 {
            seen(&f).await;
        }
    }
    let rows = seen(&f).await;
    let [.., within, over] = &rows[..] else {
        panic!("{rows:?}")
    };
    assert_eq!(within.result, ObservedResult::WouldApply, "{within:?}");
    assert_eq!(over.result, ObservedResult::NotEvaluated, "{over:?}");
    assert!(over.checked_at.is_some());
    assert!(over.reason.as_ref().unwrap().contains("1000 signals"));
}

#[tokio::test]
async fn a_refusal_says_whether_it_met_the_event_or_the_rule() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE, COPY]));
    let host = format!("{VICTIM}/32");
    let safe = f.repo.insert_safelist(&host, "test", None);
    safe.await.unwrap();
    ban(&f, sized_event("e1", "a", Some(5))).await.unwrap();
    let rows = seen(&f).await;
    let scopes: Vec<_> = rows.iter().map(|row| row.refusal_scope).collect();
    // The safelist met the rule, the missing ports the whole event.
    let expected = [RefusalScope::Rule, RefusalScope::Event].map(Some);
    assert_eq!(scopes, expected);
    for row in rows {
        assert_eq!((row.effect, row.effective_expires_at), (None, None));
    }
}

/// An unban or a ban queued in a turn that ended writes nothing, also when this
/// controller has the fence again.
#[tokio::test]
async fn a_lost_and_regained_fence_writes_nothing_from_before() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE, REAL]));
    ban(&f, sized_event("b1", "a", Some(5))).await.unwrap();
    assert_eq!(seen(&f).await.len(), 1);
    let stale = dropped("stale_turn");
    ban(&f, sized_event("b2", "a", Some(5))).await.unwrap();
    unban(&f, "u1", |_| {}).await;
    f.state.fence.set(false);
    f.state.fence.set(true);
    let rows = seen(&f).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].unban_reported_at, None);
    assert_eq!(dropped("stale_turn"), stale + 2.0);

    // Lost while the live state is read: after the check at the start.
    ban(&f, sized_event("b3", "a", Some(5))).await.unwrap();
    let pause = Arc::new(MockPause::default());
    *f.repo.before_observation.lock().unwrap() = Some(pause.clone());
    let lose = async {
        soon(pause.entered.notified()).await;
        f.state.fence.set(false);
        f.state.fence.set(true);
        pause.release.notify_one();
    };
    let (rows, ()) = tokio::join!(seen(&f), lose);
    assert_eq!(rows.len(), 1);
    assert_eq!(dropped("stale_turn"), stale + 3.0);

    ban(&f, sized_event("b4", "a", Some(5))).await.unwrap();
    assert_eq!(seen(&f).await.len(), 2, "the new turn records");
}

/// A stored ban without an outcome or a rule is tried again by a resend. It
/// keeps its event ID and is a new decision with its own rows.
#[tokio::test]
async fn a_retry_of_a_failed_event_gets_its_own_rows() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE]));
    for fails in [true, false] {
        f.repo
            .fail_event_outcomes
            .store(fails, std::sync::atomic::Ordering::SeqCst);
        ban(&f, sized_event("e1", "a", Some(5))).await.unwrap();
    }
    let rows = seen(&f).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].event_id, rows[1].event_id);
    assert_ne!(rows[0].observation_id, rows[1].observation_id);
}

/// Old rows go while no event arrives. Both clocks are set by hand.
#[tokio::test(start_paused = true)]
async fn old_rows_go_while_idle() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, clock) = waiting(&books(&[LOOSE]), |s| s.correlation.enabled = false);
    ban(&f, sized_event("e1", "a", Some(5))).await.unwrap();
    assert_eq!(seen(&f).await.len(), 1);
    let worker = tokio::spawn(crate::api::handlers::run_observer(f.state.clone()));
    let tick = Wait::from_secs(61);
    tokio::time::sleep(tick).await;
    assert_eq!(recorded(&f).len(), 1, "a young row stays");
    clock.advance(SignedDuration::from_hours(24 * 30) + SignedDuration::from_secs(1));
    tokio::time::sleep(tick).await;
    assert!(recorded(&f).is_empty());
    f.state.trigger_shutdown();
    soon(worker).await.unwrap();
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
    let cases: [Case; 10] = [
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
            "it stepped back twice",
            &[0, -20],
            -50,
            |_| {},
            &[Some(-50), Some(-50)],
        ),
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
            clock.set(start + SignedDuration::from_secs(*at));
            let answer = ban(&f, sized_event(&format!("b{i}"), "a", Some(5))).await;
            assert_eq!(answer.unwrap().status, "accepted_no_playbook", "{name}");
        }
        clock.set(start + SignedDuration::from_secs(end));
        let answer = unban(&f, "u1", change).await;
        assert_eq!(answer.status, "no_active_mitigation", "{name}");
        // Queued before the unban is recorded, and with a clock behind it.
        clock.set(start + SignedDuration::from_secs(end - 1));
        ban(&f, sized_event("later", "a", Some(5))).await.unwrap();
        let rows = seen(&f).await;
        let marks: Vec<_> = rows
            .iter()
            .map(|row| row.unban_reported_at.map(|at| (at - start).as_secs()))
            .collect();
        assert_eq!(marks.split_last(), Some((&None, expected)), "{name}");
        for (row, at) in rows.iter().zip(bans) {
            assert_eq!((row.observed_at - start).as_secs(), *at, "{name}");
            assert_eq!((row.ttl_seconds, row.unban_hold_seconds), (100, 30));
        }
    }
}

/// A resolved alert ends its own episode only.
#[tokio::test]
async fn a_resolved_alert_marks_only_its_own_firing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&books(&[LOOSE]));
    let path = "/v1/signals/alertmanager";
    for (id, status) in [("one", "firing"), ("two", "firing"), ("one", "resolved")] {
        post(&f, path, alert(id, status, 5)).await;
    }
    let seen = seen(&f).await;
    assert_eq!(seen.len(), 2);
    assert!(seen[0].unban_reported_at.is_some(), "{:?}", seen[0]);
    assert_eq!(seen[1].unban_reported_at, None);
}
