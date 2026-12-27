//! While the playbook an event selects waits for corroboration, one live police
//! rule that the same source could extend by reporting a smaller size is renewed.
use super::*;
use crate::clock::{Clock as _, ManualClock};
use crate::domain::{AttackEvent, EventOutcome};
use crate::observability::metrics::METRICS_TEST_LOCK;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use std::sync::atomic::Ordering::SeqCst;

const BOOKS: &str = "
playbooks:
  - name: large
    match: {vector: udp_flood, min_bps: 1000}
    correlation: {min_sources: 3}
    unban_hold_seconds: 60
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 900}]
  - name: small
    match: {vector: udp_flood, min_bps: 1}
    correlation: {min_sources: 1}
    unban_hold_seconds: 30
    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]
";

/// `large` with an action whose rule never shares an identity with `small`'s.
fn blackhole_books() -> String {
    BOOKS.replace("police, rate_bps: 1000000", "blackhole")
}

pub(super) fn waiting(
    books: &str,
    tweak: impl FnOnce(&mut Settings),
) -> (Fixture, Arc<ManualClock>) {
    waiting_in(OperationMode::Enforced, books, tweak)
}

fn waiting_in(
    mode: OperationMode,
    books: &str,
    tweak: impl FnOnce(&mut Settings),
) -> (Fixture, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(Timestamp::now()));
    let mut f = fixture(mode, configured(books, tweak));
    f.state = f.state.with_clock(clock.clone()).unwrap();
    (f, clock)
}

fn configured(
    books: &str,
    tweak: impl FnOnce(&mut Settings),
) -> impl FnOnce(&mut Settings, &mut Playbooks) {
    move |settings, playbooks| {
        correlated(9)(settings, playbooks);
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.blackhole.enabled = true;
        settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
        settings.blackhole.detector_sources = vec!["a".into()];
        *playbooks = Playbooks::from_yaml(books).unwrap();
        tweak(settings);
    }
}

pub(super) fn advance(clock: &ManualClock, seconds: i64) {
    clock.advance(SignedDuration::from_secs(seconds));
}

async fn earn(f: &Fixture, id: &str, source: &str) -> Mitigation {
    let response = ban(f, sized_event(id, source, Some(5))).await.unwrap();
    assert_eq!(response.status, "accepted", "{response:?}");
    get(f, response.mitigation_ids[0]).await
}

async fn grow(f: &Fixture, id: &str, source: &str) -> EventResponse {
    ban(f, sized_event(id, source, Some(5000))).await.unwrap()
}

/// The event waits, and no row was written or created.
async fn assert_waits(f: &Fixture, id: &str, case: &str) {
    let before = rows(f).await;
    let response = grow(f, id, "a").await;
    assert_eq!(response.status, "awaiting_corroboration", "{case}");
    assert!(response.mitigation_ids.is_empty(), "{case}");
    assert!(response.reason.unwrap().starts_with("No mitigation: "));
    assert_eq!(rows(f).await, before, "{case}");
}

async fn stored(f: &Fixture, source: &str, id: &str) -> AttackEvent {
    f.repo
        .find_ban_event_by_external_id(source, id)
        .await
        .unwrap()
        .unwrap()
}

/// The attack grows past the floor: the earned rule outlives its first expiry
/// on its own timers, and the waiting playbook gains nothing.
#[tokio::test]
async fn a_growing_attack_keeps_the_rule_it_earned() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for books in [BOOKS.to_string(), blackhole_books()] {
        let (f, clock) = waiting(&books, |_| {});
        let start = clock.now();
        let earned = earn(&f, "s1", "a").await;
        let met = || {
            crate::observability::metrics::CORROBORATION_MET_TOTAL
                .with_label_values(&["udp_flood"])
                .get()
        };
        let before = met();
        for (id, at) in [("l1", 100), ("l2", 200)] {
            clock.set(start + SignedDuration::from_secs(at));
            let response = grow(&f, id, "a").await;
            assert_eq!(response.status, "extended", "{response:?}");
            assert_eq!(response.mitigation_ids, [earned.mitigation_id]);
            assert_eq!(outcomes(&response), [RuleOutcome::Extended]);
            assert_eq!(response.rules[0].rate_bps, Some(2_000_000));
            assert!(response.warning.is_none());
            let reason = format!(
                "playbook large is waiting for corroboration: 1 distinct source; minimum 3. Renewed {} under playbook small.",
                earned.mitigation_id
            );
            assert_eq!(response.reason.as_deref(), Some(reason.as_str()));
            let outcome = stored(&f, "a", id).await.outcome;
            assert_eq!(outcome.outcome, EventOutcome::Extended);
            assert_eq!(outcome.outcome_reason.as_deref(), Some(reason.as_str()));
            assert_eq!(outcome.outcome_mitigation_ids, [earned.mitigation_id]);
            let now = clock.now();
            let mut expected = earned.clone();
            expected.updated_at = now;
            expected.expires_at = now + SignedDuration::from_secs(120);
            expected.unban_hold_requested_until = Some(now + SignedDuration::from_secs(30));
            assert_eq!(rows(&f).await, [expected]);
        }
        assert_eq!(met(), before);
        let group = open_group(&f, "udp_flood").await;
        assert_eq!(group.playbook_name.as_deref(), Some("large"));
        assert!(!group.corroboration_met);
    }
}

/// Renewal never lowers a later expiry and never passes the lifetime cap.
#[tokio::test]
async fn a_renewal_keeps_the_existing_lifetime_rules() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, _) = waiting(BOOKS, |_| {});
    let mut longer = earn(&f, "s1", "a").await;
    longer.expires_at += SignedDuration::from_secs(3600);
    f.repo.update_mitigation(&longer).await.unwrap();
    assert_eq!(grow(&f, "l1", "a").await.status, "extended");
    assert_eq!(rows(&f).await[0].expires_at, longer.expires_at);

    for (cap, renews) in [(219, false), (220, true)] {
        let (f, clock) = waiting(BOOKS, |settings| {
            settings.guardrails.max_lifetime_seconds = Some(cap);
        });
        earn(&f, "s1", "a").await;
        advance(&clock, 100);
        if renews {
            assert_eq!(grow(&f, "l1", "a").await.status, "extended");
        } else {
            assert_waits(&f, "l1", "lifetime cap").await;
        }
    }
}

/// Correlation off, and playbooks that no smaller size could change.
#[tokio::test]
async fn other_configurations_answer_as_before() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, _) = waiting(&blackhole_books(), |settings| {
        settings.correlation.enabled = false;
    });
    let mut earned = earn(&f, "s1", "a").await;
    let response = grow(&f, "l1", "a").await;
    assert_eq!(outcomes(&response), [RuleOutcome::Created]);
    earned = get(&f, earned.mitigation_id).await;
    assert_eq!(earned.last_event_id, earned.triggering_event_id);

    // Two playbooks without a size: the ported one waits, its sibling's rule
    // is not renewed.
    let books = BOOKS
        .replace("min_bps: 1000", "require_top_ports: true")
        .replace(", min_bps: 1", "");
    let (f, _) = waiting(&books, |_| {});
    earn(&f, "s1", "a").await;
    let before = rows(&f).await;
    // Nor is there a new read that could fail.
    f.repo.fail_unban_reads.store(true, SeqCst);
    let mut ported = sized_event("p1", "a", Some(5000));
    ported.top_dst_ports = Some(vec![53]);
    let response = ban(&f, ported).await.unwrap();
    assert_eq!(response.status, "awaiting_corroboration");
    assert_eq!(rows(&f).await, before);
}

/// Only what current first-match policy would do for the same report with a
/// smaller size is renewed.
#[tokio::test]
async fn current_policy_must_still_reach_the_exact_rule() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let small = "  - name: small\n";
    let sibling = "  - name: special\n    match: {vector: udp_flood, source: a, min_bps: 1}\n    correlation: {min_sources: 1}\n    unban_hold_seconds: 30\n    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]\n";
    let floor = "min_bps: 1}";
    let cases: [(&str, &str, String, bool); 10] = [
        ("unchanged", "", String::new(), true),
        ("raised floor", floor, "min_bps: 900}".into(), true),
        ("earlier entry", small, format!("{sibling}{small}"), false),
        ("renamed", "name: small", "name: other".into(), false),
        (
            "rate",
            "rate_bps: 2000000",
            "rate_bps: 3000000".into(),
            false,
        ),
        (
            "now a discard",
            "police, rate_bps: 2000000",
            "discard".into(),
            false,
        ),
        (
            "now a blackhole",
            "police, rate_bps: 2000000",
            "blackhole".into(),
            false,
        ),
        (
            "other source",
            floor,
            "min_bps: 1, source: b}".into(),
            false,
        ),
        (
            "missing unit",
            floor,
            "min_bps: 1, min_pps: 10}".into(),
            false,
        ),
        (
            "tighter gate",
            "min_sources: 1}",
            "min_sources: 2}".into(),
            false,
        ),
    ];
    for (case, from, to, renews) in cases {
        let (f, _) = waiting(&blackhole_books(), |_| {});
        earn(&f, "s1", "a").await;
        let books = blackhole_books();
        let books = if from.is_empty() {
            books
        } else {
            assert_eq!(books.matches(from).count(), 1, "{case}");
            books.replace(from, &to)
        };
        f.state.playbooks.write().await.value = Playbooks::from_yaml(&books).unwrap();
        if renews {
            assert_eq!(grow(&f, "l1", "a").await.status, "extended", "{case}");
        } else {
            assert_waits(&f, "l1", case).await;
        }
    }

    // A size below the floor is not raised to it.
    let (f, _) = waiting(&blackhole_books(), |_| {});
    earn(&f, "s1", "a").await;
    let books = blackhole_books().replace(floor, "min_bps: 1, min_pps: 10}");
    f.state.playbooks.write().await.value = Playbooks::from_yaml(&books).unwrap();
    for (id, pps, status) in [
        ("below", 9, "awaiting_corroboration"),
        ("at", 10, "extended"),
    ] {
        let mut input = sized_event(id, "a", Some(5000));
        input.pps = Some(pps);
        assert_eq!(ban(&f, input).await.unwrap().status, status, "{id}");
    }

    // Other destination ports are another rule.
    let (f, _) = waiting(&blackhole_books(), |_| {});
    let before = [earn(&f, "s1", "a").await];
    let mut ported = sized_event("l1", "a", Some(5000));
    ported.top_dst_ports = Some(vec![53]);
    let response = ban(&f, ported).await.unwrap();
    assert_eq!(response.status, "awaiting_corroboration");
    assert_eq!(rows(&f).await, before);
}

/// A playbook without a floor takes every smaller size, but only those no
/// earlier entry takes. A size that was not sent is not a smaller one.
#[tokio::test]
async fn an_earlier_zero_floor_takes_every_smaller_size() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let any = "  - name: any\n    match: {vector: udp_flood, min_bps: 0}\n    correlation: {min_sources: 3}\n    steps: [{action: discard, ttl_seconds: 60}]\n  - name: small\n";
    let books = blackhole_books().replace(", min_bps: 1}", "}");
    for (books, status) in [
        (books.clone(), "extended"),
        (
            books.replace("  - name: small\n", any),
            "awaiting_corroboration",
        ),
    ] {
        let (f, _) = waiting(&books, |_| {});
        let earned = ban(&f, sized_event("s1", "a", None)).await.unwrap();
        assert_eq!(earned.status, "accepted");
        assert_eq!(grow(&f, "l1", "a").await.status, status);
    }

    // Only `pps` was sent, so the entry for any `bps` never applied.
    let books = books
        .replace("min_bps: 1000", "min_pps: 1000")
        .replace("  - name: small\n", any);
    let (f, _) = waiting(&books, |_| {});
    ban(&f, sized_event("s1", "a", None)).await.unwrap();
    let mut input = sized_event("l1", "a", None);
    input.pps = Some(5000);
    assert_eq!(ban(&f, input).await.unwrap().status, "extended");
}

/// The renewed rule covers eight of nine reported ports, and the event says so
/// as an ordinary extension does.
#[tokio::test]
async fn a_renewal_reports_the_ports_it_omits() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for books in [BOOKS.to_string(), blackhole_books()] {
        let (f, _) = waiting(&books, |s| s.guardrails.max_ports = 8);
        let ported = |id: &str, bps, last| {
            let mut input = sized_event(id, "a", Some(bps));
            // An address without a service, so every port is eligible.
            input.victim_ip = "203.0.113.30".into();
            input.top_dst_ports = Some((1..=last).collect());
            input
        };
        let earned = ban(&f, ported("s1", 5, 8)).await.unwrap();
        assert_eq!(outcomes(&earned), [RuleOutcome::Created]);
        let ordinary = ban(&f, ported("s2", 5, 9)).await.unwrap();
        assert!(ordinary.warning.is_some());
        for (id, last, warning, omitted) in [
            ("l1", 8, None, vec![]),
            ("l2", 9, ordinary.warning.clone(), vec![9]),
        ] {
            let renewed = ban(&f, ported(id, 5000, last)).await.unwrap();
            assert_eq!(renewed.status, "extended", "{id}");
            assert_eq!(renewed.mitigation_ids, earned.mitigation_ids);
            assert_eq!(renewed.warning, warning, "{id}");
            let mut reason = renewed.reason.unwrap();
            assert!(reason.ends_with("under playbook small."), "{reason}");
            if let Some(warning) = warning {
                reason = format!("{reason} {warning}");
            }
            let outcome = stored(&f, "a", id).await.outcome;
            assert_eq!(outcome.outcome_reason, Some(reason));
            let coverage = outcome.port_coverage.unwrap();
            assert_eq!(coverage.omitted, omitted, "{id}");
            assert!(coverage.refused.is_empty() && coverage.unknown.is_empty());
        }
    }
}

/// A renewal of a destination-port rule reports Port 0 once, in the warning,
/// the stored reason and the recorded coverage.
#[tokio::test]
async fn a_renewal_reports_port_zero_once() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, _) = waiting(BOOKS, |_| {});
    let ported = |id: &str, bps: i64| {
        let mut input = sized_event(id, "a", Some(bps));
        input.victim_ip = "203.0.113.30".into();
        input.top_dst_ports = Some(vec![0, 53]);
        input
    };
    let earned = ban(&f, ported("s1", 5)).await.unwrap();
    assert_eq!(earned.status, "accepted", "{earned:?}");
    let renewed = ban(&f, ported("l1", 5000)).await.unwrap();
    assert_eq!(renewed.status, "extended", "{renewed:?}");
    assert_eq!(renewed.mitigation_ids, earned.mitigation_ids);
    let warning = renewed.warning.unwrap();
    assert_eq!(
        warning
            .matches("Port 0 was reported (fragments or unknown ports)")
            .count(),
        1,
        "{warning}"
    );
    assert!(
        warning.contains("destination ports: extended [53]"),
        "{warning}"
    );
    assert!(
        warning.contains("do not cover non-first fragments"),
        "{warning}"
    );
    let outcome = stored(&f, "a", "l1").await.outcome;
    let reason = outcome.outcome_reason.unwrap();
    assert_eq!(
        reason
            .matches("Port 0 was reported (fragments or unknown ports)")
            .count(),
        1,
        "{reason}"
    );
    assert!(reason.contains(&warning), "{reason}");
    let coverage = outcome.port_coverage.unwrap();
    assert!(coverage.port_zero_reported);
    assert!(
        coverage.omitted.is_empty() && coverage.refused.is_empty() && coverage.unknown.is_empty()
    );
}

/// Each row differs from a renewable one in one respect.
#[tokio::test]
async fn only_a_live_rule_this_source_earned_is_renewed() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    fn record(m: &mut Mitigation) -> &mut crate::domain::PolicyDecisionRecord {
        match m.policy_decision.as_mut().unwrap() {
            crate::domain::StoredPolicyDecision::Recorded(record) => record,
            other => panic!("{other:?}"),
        }
    }
    type Edit = fn(&mut Mitigation, &mut AttackEvent, Timestamp);
    let cases: [(&str, Edit); 20] = [
        ("control", |_, _, _| {}),
        ("other source", |_, e, _| e.source = "b".into()),
        ("manual", |m, _, _| m.policy_decision = None),
        ("unreadable", |m, _, _| {
            m.policy_decision = Some(crate::domain::StoredPolicyDecision::Unreadable(json!({})));
        }),
        ("no gate passed", |m, _, _| {
            record(m).correlation = AdmissionCorrelation::Disabled;
        }),
        ("original vector", |m, _, _| {
            record(m).selection.original_vector = AttackVector::UdpAmplification;
        }),
        ("vector", |m, _, _| {
            m.vector = AttackVector::UdpAmplification
        }),
        ("other POP", |m, _, _| m.pop = "elsewhere".into()),
        ("other victim", |m, _, _| {
            m.victim_ip = "203.0.113.11".into();
            m.match_criteria.dst_prefix = "203.0.113.11/32".into();
            m.scope_hash = m.match_criteria.scope_hash_for(m.action_type);
        }),
        ("withdrawn", |m, _, _| {
            m.status = MitigationStatus::Withdrawn
        }),
        ("dry run", |m, _, _| {
            m.origin_mode = Some(OperationMode::DryRun)
        }),
        ("deferred", |m, e, now| {
            m.deferred_by = Some(crate::domain::DeferredUnban {
                operation_id: Uuid::new_v4(),
                event_id: e.event_id,
                source: "a".into(),
                actor_type: "detector".into(),
                actor: "a".into(),
                reason: "unban".into(),
                deferred_at: now,
            });
        }),
        ("due", |m, _, now| m.expires_at = now),
        ("successor", |m, _, now| {
            m.created_at = now + SignedDuration::from_secs(60);
        }),
        ("discard", |m, _, _| m.action_type = ActionType::Discard),
        ("rate", |m, _, _| m.action_params.rate_bps = Some(1)),
        ("marking", |m, _, _| m.action_params.dscp = Some(8)),
        ("packet length", |m, _, _| {
            m.match_criteria.packet_length =
                Some(serde_json::from_value(json!({"min": 100, "max": 200})).unwrap());
        }),
        ("customer", |m, _, _| m.customer_id = Some("former".into())),
        ("service", |m, _, _| m.service_id = None),
    ];
    for (case, edit) in cases {
        let (source, _) = waiting(&blackhole_books(), |_| {});
        let mut row = earn(&source, "s1", "a").await;
        let mut event = stored(&source, "a", "s1").await;
        let (f, clock) = waiting(&blackhole_books(), |_| {});
        edit(&mut row, &mut event, clock.now());
        f.repo.insert_event(&event).await.unwrap();
        f.repo.insert_mitigation(&row).await.unwrap();
        if case == "control" {
            assert_eq!(grow(&f, "l1", "a").await.status, "extended");
        } else {
            assert_waits(&f, "l1", case).await;
        }
    }

    // A pending withdrawal, and a second owner of the same rule.
    let (f, _) = waiting(&blackhole_books(), |_| {});
    let row = earn(&f, "s1", "a").await;
    let request = crate::domain::WithdrawalRequest::new(
        &row,
        false,
        "operator",
        "admin",
        "done".into(),
        true,
    )
    .unwrap();
    f.repo.begin_withdrawal(&request, None).await.unwrap();
    assert_waits(&f, "l1", "pending withdrawal").await;
    let (f, _) = waiting(&blackhole_books(), |_| {});
    let mut twin = earn(&f, "s1", "a").await;
    twin.mitigation_id = Uuid::new_v4();
    twin.policy_decision = None;
    f.repo.insert_mitigation(&twin).await.unwrap();
    assert_waits(&f, "l1", "ambiguous owner").await;
}

/// `small` needs its own evidence again in every new window. A pass of another
/// playbook, an extension of the row or the group's stored pass is not that.
#[tokio::test]
async fn the_earning_gate_must_pass_on_current_evidence() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let books = blackhole_books().replace("min_sources: 1}", "min_sources: 2}");
    let (f, _) = waiting(&books, |s| s.blackhole.detector_sources.push("b".into()));
    ban(&f, sized_event("s1", "b", Some(5))).await.unwrap();
    earn(&f, "s2", "a").await;
    assert_waits(&f, "l1", "one of two sources").await;
    // The second source is evidence, but it did not create the rule.
    let before = rows(&f).await;
    let other = grow(&f, "l2", "b").await;
    assert_eq!(other.status, "awaiting_corroboration");
    assert_eq!(rows(&f).await, before);
    assert_eq!(grow(&f, "l3", "a").await.status, "extended");

    // `middle` extends the rule `small` earned, in a window where `small` has
    // one source of two.
    let middle = "  - name: middle\n    match: {vector: udp_flood, min_bps: 100}\n    correlation: {min_sources: 1}\n    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 60}]\n  - name: small\n";
    let books = books.replace("  - name: small\n", middle);
    let (f, _) = waiting(&books, |_| {});
    ban(&f, sized_event("s1", "b", Some(5))).await.unwrap();
    earn(&f, "s2", "a").await;
    let extended = ban(&f, sized_event("m1", "a", Some(100))).await.unwrap();
    assert_eq!(extended.status, "extended");
    assert_waits(&f, "l1", "extended under another playbook").await;

    // The group's stored pass under `small` does not outlive a tighter gate.
    let (f, _) = waiting(&blackhole_books(), |_| {});
    earn(&f, "s1", "a").await;
    let extended = ban(&f, sized_event("s2", "a", Some(5))).await.unwrap();
    assert_eq!(extended.status, "extended");
    let group = open_group(&f, "udp_flood").await;
    assert!(group.corroboration_met && group.playbook_name.as_deref() == Some("small"));
    f.state
        .correlation_config
        .write()
        .await
        .confidence_threshold = 0.95;
    assert_waits(&f, "l1", "stored pass").await;
}

/// Reconciliation leaves host FlowSpec for a safelisted destination alone, so
/// the renewal itself must stop.
#[tokio::test]
async fn a_safelisted_victim_is_not_renewed() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, _) = waiting(BOOKS, |_| {});
    earn(&f, "s1", "a").await;
    f.repo
        .insert_safelist("203.0.113.0/28", "test", None)
        .await
        .unwrap();
    assert_waits(&f, "l1", "safelisted").await;
    // An entry that lands after the first read stops the write.
    let (f, _) = waiting(BOOKS, |_| {});
    let row = earn(&f, "s1", "a").await;
    f.repo
        .insert_safelist("203.0.113.0/28", "test", None)
        .await
        .unwrap();
    let mut renewed = row.clone();
    renewed.expires_at += SignedDuration::from_secs(60);
    let event = stored(&f, "a", "s1").await.event_id;
    let actor = crate::observability::CreationActor::Operator("test".into());
    for (waiting, safelisted) in [(Some(event), true), (None, true), (None, false)] {
        if !safelisted {
            f.repo.remove_safelist("203.0.113.0/28").await.unwrap();
        }
        let result = f
            .repo
            .extend_mitigation_for_event(&row, &renewed, waiting, &actor, None)
            .await;
        let code = result.err().map(|error| error.code());
        let expected = match (safelisted, waiting) {
            (false, _) => None,
            (_, Some(_)) => Some(crate::error::ApiErrorCode::BanAdmissionChanged),
            (_, None) => Some(crate::error::ApiErrorCode::Safelisted),
        };
        assert_eq!(code, expected);
        assert_eq!(rows(&f).await[0] == renewed, !safelisted);
    }
}

/// A failed read or write is never the final `awaiting_corroboration`: the same
/// event ID renews once the storage answers.
#[tokio::test]
async fn a_failure_keeps_the_event_retryable() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for case in ["rules", "safelist", "fence"] {
        let (f, clock) = waiting(BOOKS, |_| {});
        let before = [earn(&f, "s1", "a").await];
        advance(&clock, 60);
        match case {
            "rules" => f.repo.fail_unban_reads.store(true, SeqCst),
            "safelist" => f.repo.fail_safelist.store(true, SeqCst),
            _ => {
                let fence = f.state.fence.clone();
                *f.repo.before_extension_commit.lock().unwrap() =
                    Some(Box::new(move || fence.set(false)));
            }
        }
        let error = ban(&f, sized_event("l1", "a", Some(5000)))
            .await
            .unwrap_err();
        assert!(error.status_code().is_server_error(), "{case}: {error}");
        assert_eq!(rows(&f).await, before, "{case}");
        let outcome = stored(&f, "a", "l1").await.outcome;
        assert!(
            matches!(
                outcome.outcome,
                EventOutcome::Failed | EventOutcome::NotRecorded
            ),
            "{case}: {outcome:?}"
        );
        assert!(outcome.outcome_mitigation_ids.is_empty(), "{case}");
        f.repo.fail_unban_reads.store(false, SeqCst);
        f.repo.fail_safelist.store(false, SeqCst);
        f.state.fence.set(true);
        assert_eq!(grow(&f, "l1", "a").await.status, "extended", "{case}");
        let after = rows(&f).await;
        assert!(after[0].expires_at > before[0].expires_at, "{case}");
        let duplicate = ban(&f, sized_event("l1", "a", Some(5000)))
            .await
            .unwrap_err();
        assert!(matches!(duplicate, PrefixdError::DuplicateEvent { .. }));
        assert_eq!(rows(&f).await, after, "{case}");
    }
}

/// A dry run answers `extended` and stores `dry_run`, as other extensions do.
#[tokio::test]
async fn a_dry_run_renews_its_own_rows() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, _) = waiting_in(OperationMode::DryRun, &blackhole_books(), |_| {});
    let earned = earn(&f, "s1", "a").await;
    let response = grow(&f, "l1", "a").await;
    assert_eq!(response.status, "extended");
    let outcome = stored(&f, "a", "l1").await.outcome;
    assert_eq!(outcome.outcome, EventOutcome::DryRun);
    assert_eq!(outcome.outcome_mitigation_ids, [earned.mitigation_id]);
    assert_eq!(f.speaker.announced_count().await, 0);

    let (f, _) = waiting_in(OperationMode::DryRun, &blackhole_books(), |_| {});
    let mut enforced = earned;
    enforced.origin_mode = Some(OperationMode::Enforced);
    let mut event = AttackEvent::from_input(sized_event("s1", "a", Some(5)));
    event.event_id = enforced.triggering_event_id;
    f.repo.insert_event(&event).await.unwrap();
    f.repo.insert_mitigation(&enforced).await.unwrap();
    assert_waits(&f, "l1", "enforced row in a dry run").await;
}

const AMPLIFIED: &str = "
playbooks:
  - name: large
    match: {vector: udp_amplification, min_bps: 1000}
    correlation: {min_sources: 3}
    steps:
      - ttl_seconds: 300
        rules:
          - {match: {src_ports: from_event}, action: discard}
          - {match: {fragment: non_first}, action: police, rate_bps: 20000000}
  - name: small
    match: {vector: udp_flood}
    correlation: {min_sources: 1}
    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]
";

/// A smaller amplification event falls back to the police rule, so a larger one
/// keeps it. A refused rule of the waiting playbook stops the renewal, and so
/// do a pause and an event no playbook selects.
#[tokio::test]
async fn a_fallback_rule_is_renewed_but_not_after_a_refusal() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let amplified = |id: &str, bps| {
        let mut input = event(id, "udp_amplification", Some(&[53]));
        input.source = "a".into();
        input.bps = bps;
        input
    };
    let (f, _) = waiting(AMPLIFIED, |_| {});
    let earned = ban(&f, amplified("s1", Some(5))).await.unwrap();
    assert_eq!(outcomes(&earned), [RuleOutcome::Created]);
    let renewed = ban(&f, amplified("l1", Some(5000))).await.unwrap();
    assert_eq!(renewed.status, "extended");
    assert_eq!(renewed.mitigation_ids, earned.mitigation_ids);

    // A dry-run simulation owns one of the two rules `large` would create.
    let (simulated, _) = waiting_in(OperationMode::DryRun, AMPLIFIED, |settings| {
        settings.correlation.enabled = false;
    });
    ban(&simulated, amplified("l1", Some(5000))).await.unwrap();
    f.repo
        .insert_mitigation(&rows(&simulated).await[0])
        .await
        .unwrap();
    let before = rows(&f).await;
    let refused = ban(&f, amplified("l2", Some(5000))).await.unwrap();
    assert_eq!(refused.status, "awaiting_corroboration");
    assert_eq!(rows(&f).await, before);

    let (f, _) = waiting(BOOKS, |_| {});
    let before = [earn(&f, "s1", "a").await];
    let unsized_event = ban(&f, sized_event("none", "a", None)).await.unwrap();
    assert_eq!(unsized_event.status, "awaiting_corroboration");
    let pop = &f.state.settings.pop;
    f.repo
        .set_automation(pop, true, "admin", None, None, None)
        .await
        .unwrap();
    assert_eq!(grow(&f, "l1", "a").await.status, "paused");
    assert_eq!(rows(&f).await, before);
}

/// A `discard` and a rule of a `rules` step are never renewed, even when the
/// smaller event would extend them.
#[tokio::test]
async fn only_a_single_police_step_is_renewed() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let discard = blackhole_books().replace("police, rate_bps: 2000000", "discard");
    let one_rule = AMPLIFIED
        .replace(
            "match: {vector: udp_flood}",
            "match: {vector: udp_amplification}",
        )
        .replace(
            "steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]",
            "steps: [{ttl_seconds: 120, rules: [{match: {src_ports: [53]}, action: police, rate_bps: 2000000}]}]",
        );
    for (books, vector) in [(discard, "udp_flood"), (one_rule, "udp_amplification")] {
        let sized = |id: &str, bps| {
            let mut input = event(id, vector, Some(&[53]));
            input.source = "a".into();
            input.top_dst_ports = (vector == "udp_flood").then(|| vec![53]);
            input.bps = Some(bps);
            input
        };
        let (f, _) = waiting(&books, |_| {});
        let earned = ban(&f, sized("s1", 5)).await.unwrap();
        assert_eq!(outcomes(&earned), [RuleOutcome::Created], "{vector}");
        // Control: the smaller size does extend it.
        let again = ban(&f, sized("s2", 5)).await.unwrap();
        assert_eq!(again.mitigation_ids, earned.mitigation_ids, "{vector}");
        let before = rows(&f).await;
        let grown = ban(&f, sized("l1", 5000)).await.unwrap();
        assert_eq!(grown.status, "awaiting_corroboration", "{vector}");
        assert_eq!(rows(&f).await, before, "{vector}");
    }
}

/// The playbooks stay locked while the correlation settings are read, so an
/// edit cannot land between the two.
#[tokio::test]
async fn one_decision_reads_one_configuration() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, _) = waiting(BOOKS, |_| {});
    let books = f.state.playbooks.write().await;
    let grown = grow(&f, "l1", "a");
    tokio::pin!(grown);
    assert!(futures_util::poll!(&mut grown).is_pending());
    let correlation = f.state.correlation_config.write().await;
    drop(books);
    assert!(futures_util::poll!(&mut grown).is_pending());
    assert!(f.state.playbooks.try_write().is_err());
    drop(correlation);
    assert_eq!(grown.await.status, "awaiting_corroboration");
}

/// Settings that change after the snapshot belong to the next decision.
#[tokio::test]
async fn a_later_correlation_edit_does_not_change_the_gate() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, _) = waiting(&blackhole_books(), |_| {});
    earn(&f, "s1", "a").await;
    let pause = Arc::new(crate::db::MockPause::default());
    *f.repo.after_active_read.lock().unwrap() = Some(pause.clone());
    let edit = async {
        pause.entered.notified().await;
        f.state
            .correlation_config
            .write()
            .await
            .confidence_threshold = 0.95;
        pause.release.notify_one();
    };
    let both = async { tokio::join!(grow(&f, "l1", "a"), edit) };
    let (grown, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), both)
        .await
        .expect("the owner read is held and released");
    assert_eq!(grown.status, "extended");
    assert_waits(&f, "l2", "the next decision").await;
}

pub(super) async fn post(f: &Fixture, path: &str, body: Value) -> Value {
    post_to(&f.state, path, body).await
}

async fn post_to(state: &Arc<AppState>, path: &str, body: Value) -> Value {
    let (status, answer) = answer_of(state, path, body).await;
    assert!(status.is_success(), "{path}: {status} {answer}");
    answer
}

pub(super) async fn answer_of(
    state: &Arc<AppState>,
    path: &str,
    body: Value,
) -> (axum::http::StatusCode, Value) {
    use tower::ServiceExt;
    let request = axum::http::Request::post(path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let response = crate::api::create_test_router(state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

pub(super) fn alert(id: &str, status: &str, bps: i64) -> Value {
    vector_alert(id, status, "udp_flood", bps)
}

fn vector_alert(id: &str, status: &str, vector: &str, bps: i64) -> Value {
    json!({"version": "4", "status": status, "groupLabels": {}, "commonLabels": {},
        "commonAnnotations": {}, "externalURL": "https://alertmanager.example.com",
        "alerts": [{"status": status, "fingerprint": id, "startsAt": "2026-11-16T00:00:00Z",
            "labels": {"victim_ip": VICTIM, "vector": vector, "severity": "critical"},
            "annotations": {"bps": bps.to_string()}}]})
}

type Body = Box<dyn Fn(&str, i64) -> Value>;

/// Every ingest route, with a ban of the given ID and size.
fn ingest_routes() -> [(&'static str, Body); 5] {
    let single = |id: &str, bps: i64| {
        json!({"event_id": id, "timestamp": Timestamp::now(), "source": "a", "victim_ip": VICTIM,
            "vector": "udp_flood", "bps": bps, "confidence": 0.9})
    };
    [
        ("/v1/events", Box::new(single)),
        (
            "/v1/events/batch",
            Box::new(move |id, bps| json!({"events": [single(id, bps)]})),
        ),
        (
            "/v1/signals/fastnetmon",
            Box::new(|id, bps| {
                json!({"action": "ban", "ip": VICTIM, "attack_details": {"attack_uuid": id,
                    "incoming_udp_pps": 100, "total_incoming_traffic_bits": bps}})
            }),
        ),
        (
            "/v1/signals/alertmanager",
            Box::new(|id, bps| alert(id, "firing", bps)),
        ),
        (
            "/v1/signals/webhook/mapped",
            Box::new(
                |id, bps| json!({"id": id, "ip": VICTIM, "kind": "udp_flood", "bps": bps, "score": 0.9}),
            ),
        ),
    ]
}

async fn map_webhook(f: &Fixture) {
    f.state.correlation_config.write().await.webhook_adapters = vec![
        serde_json::from_value(json!({
            "name": "mapped", "enabled": true, "auth": {"type": "none"},
            "fields": {"victim_ip": "$.ip", "vector": "$.kind", "source_id": "$.id",
                "bps": "$.bps", "confidence": "$.score"}
        }))
        .unwrap(),
    ];
}

/// Every ingest route renews, and answers with the reason.
#[tokio::test]
async fn every_ingest_route_renews_and_says_why() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (path, body) in ingest_routes() {
        let (f, _) = waiting(BOOKS, |_| {});
        map_webhook(&f).await;
        post(&f, path, body("s1", 5)).await;
        let earned = rows(&f).await;
        assert_eq!(earned.len(), 1, "{path}");
        let answer = post(&f, path, body("l1", 5000)).await;
        let result = answer.get("results").map_or(&answer, |all| &all[0]);
        assert_eq!(result["status"], "extended", "{path}: {answer}");
        assert_eq!(
            result["mitigation_id"],
            earned[0].mitigation_id.to_string(),
            "{path}"
        );
        let reason = result["reason"].as_str().unwrap();
        assert!(
            reason.contains("playbook large is waiting") && reason.contains("under playbook small"),
            "{path}: {reason}"
        );
        assert_eq!(rows(&f).await.len(), 1, "{path}");
    }
}

/// A waiting alert renews the rule but does not take over its episode: its own
/// resolution leaves the rule to the alert that earned it.
#[tokio::test]
async fn a_waiting_alert_leaves_the_episode_alone() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let books = BOOKS
        .replace("unban_hold_seconds: 60", "unban_hold_seconds: 0")
        .replace("unban_hold_seconds: 30", "unban_hold_seconds: 0");
    let (f, _) = waiting(&books, |_| {});
    let path = "/v1/signals/alertmanager";
    for (id, status, bps, expected) in [
        ("small", "firing", 5, "accepted"),
        ("large", "firing", 5000, "extended"),
        ("large", "resolved", 5000, "no_active_mitigation"),
        ("small", "resolved", 5, "withdrawn"),
    ] {
        let answer = post(&f, path, alert(id, status, bps)).await;
        assert_eq!(answer["results"][0]["status"], expected, "{id}: {answer}");
    }
    assert_eq!(rows(&f).await[0].status, MitigationStatus::Withdrawn);
}

/// Once another source extended the rule last, no alert of the source that
/// created it withdraws it any more, so its waiting alerts do not prolong it.
#[tokio::test]
async fn a_rule_another_source_extended_last_is_not_renewed() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let books = BOOKS
        .replace("unban_hold_seconds: 60", "unban_hold_seconds: 0")
        .replace("unban_hold_seconds: 30", "unban_hold_seconds: 0");
    let (f, clock) = waiting(&books, |_| {});
    let (alerts, events) = ("/v1/signals/alertmanager", "/v1/events");
    let other = |action: &str| {
        json!({"event_id": "b1", "timestamp": Timestamp::now(), "source": "b", "victim_ip": VICTIM,
            "vector": "udp_flood", "bps": 5, "confidence": 0.9, "action": action})
    };
    let mut before = Vec::new();
    for (path, body, expected) in [
        (alerts, alert("first", "firing", 5), "accepted"),
        (events, other("ban"), "extended"),
        (
            alerts,
            alert("first", "resolved", 5),
            "no_active_mitigation",
        ),
        (events, other("unban"), "no_active_mitigation"),
        (
            alerts,
            alert("second", "firing", 5000),
            "awaiting_corroboration",
        ),
        (
            alerts,
            alert("second", "resolved", 5000),
            "no_active_mitigation",
        ),
    ] {
        if expected == "awaiting_corroboration" {
            before = rows(&f).await;
            advance(&clock, 60);
        }
        let answer = post(&f, path, body).await;
        let result = answer.get("results").map_or(&answer, |all| &all[0]);
        assert_eq!(result["status"], expected, "{answer}");
    }
    assert_eq!(rows(&f).await, before);
    assert_eq!(before[0].status, MitigationStatus::Active);
}

/// SYN and ACK rules have the same match, so an ACK alert can extend a SYN rule,
/// but its resolution selects only ACK rules. Nothing then ends the rule early,
/// so a waiting SYN alert does not prolong it, before or after they resolve.
#[tokio::test]
async fn a_rule_extended_last_for_another_vector_is_not_renewed() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ack = "  - name: ack\n    match: {vector: ack_flood}\n    correlation: {min_sources: 1}\n    unban_hold_seconds: 0\n    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]\n";
    let books = BOOKS
        .replace("udp_flood", "syn_flood")
        .replace("unban_hold_seconds: 60", "unban_hold_seconds: 0")
        .replace("unban_hold_seconds: 30", "unban_hold_seconds: 0")
        + ack;
    let path = "/v1/signals/alertmanager";
    for other_source in [false, true] {
        let (f, clock) = waiting(&books, |_| {});
        let send = async |id: &str, status: &str, vector: &str, bps, expected: &str| {
            let answer = post(&f, path, vector_alert(id, status, vector, bps)).await;
            let status = &answer["results"][0]["status"];
            assert_eq!(status, expected, "{id}, {other_source}: {answer}");
        };
        send("syn", "firing", "syn_flood", 5, "accepted").await;
        send("early", "firing", "syn_flood", 5000, "extended").await;
        if other_source {
            let mut input = event("b1", "syn_flood", None);
            input.source = "b".into();
            input.bps = Some(5);
            assert_eq!(ban(&f, input).await.unwrap().status, "extended");
        }
        send("ack", "firing", "ack_flood", 5, "extended").await;
        let before = rows(&f).await;
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].vector, AttackVector::SynFlood);
        advance(&clock, 30);
        let waits = "awaiting_corroboration";
        send("while-firing", "firing", "syn_flood", 5000, waits).await;
        for (id, vector) in [("syn", "syn_flood"), ("ack", "ack_flood")] {
            send(id, "resolved", vector, 5, "no_active_mitigation").await;
        }
        advance(&clock, 30);
        send("resolved", "firing", "syn_flood", 5000, waits).await;
        assert_eq!(rows(&f).await, before);
    }
}

/// An operator extension clears an unban's deferral but not the last event,
/// whose alert has resolved: a repeat of that unban selects nothing.
async fn assert_a_resolved_rule_is_not_renewed(state: &Arc<AppState>) {
    let path = "/v1/signals/alertmanager";
    let mut id = String::new();
    for (name, status, bps, expected) in [
        ("small", "firing", 5, "accepted"),
        ("large", "firing", 5000, "extended"),
        ("small", "resolved", 5, "unban_deferred"),
    ] {
        let answer = post_to(state, path, alert(name, status, bps)).await;
        let result = &answer["results"][0];
        assert_eq!(result["status"], expected, "{answer}");
        id = result["mitigation_id"].as_str().unwrap().into();
    }
    let body = json!({"ttl_seconds": 600, "reason": "watching"});
    let answer = post_to(state, &format!("/v1/mitigations/{id}/extend"), body).await;
    assert_eq!(answer["extended"], true, "{answer}");
    let id = id.parse().unwrap();
    let before = state.repo.get_mitigation(id).await.unwrap().unwrap();
    assert!(before.deferred_by.is_none() && before.is_active());
    let answer = post_to(state, path, alert("later", "firing", 5000)).await;
    assert_eq!(
        answer["results"][0]["status"], "awaiting_corroboration",
        "{answer}"
    );
    let after = state.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(after, before);
}

#[tokio::test]
async fn an_operator_extension_does_not_reopen_a_resolved_episode() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (f, _) = waiting(BOOKS, |_| {});
    assert_a_resolved_rule_is_not_renewed(&f.state).await;
}

#[cfg(feature = "test-utils")]
mod postgres;
pub(super) mod refused;
