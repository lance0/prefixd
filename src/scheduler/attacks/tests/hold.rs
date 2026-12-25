//! ADR 036, amendment 2026-12-24: a hold that is longer than the step's TTL
//! follows the expiry that renewal and extensions move, up to its own end.
use super::renewal::{advance, check, only, past, send};
use super::renewal_lease::leased_with;
use super::renewal_ticks::scheduler;
use super::*;
use crate::domain::{Mitigation, MitigationStatus};
use crate::observability::AuditEntry;
use crate::observability::metrics::METRICS_TEST_LOCK;

const HOLD: SignedDuration = SignedDuration::from_secs(300);

/// Leased rules with a step of 120 seconds and an inherited hold of 300.
fn world(db: &Db, clock: Arc<ManualClock>) -> World {
    leased_with(db, clock, PLAYBOOKS, |s| {
        s.timers.unban_hold_seconds = HOLD.as_secs() as u32;
    })
}

fn held(db: &Db) -> World {
    world(db, Arc::new(ManualClock::new(now())))
}

fn unban(id: &str) -> Value {
    report(id, "unban")
}

/// The only rule. The list and the detail show its effective hold and nothing
/// of the stored request.
async fn shown(w: &World) -> Mitigation {
    let rule = only(w).await;
    let end = rule
        .unban_hold_requested_until
        .map(|hold| crate::time::rfc3339(hold.min(rule.expires_at)));
    let path = format!("/v1/mitigations/{}", rule.mitigation_id);
    let (status, detail) = w.call("GET", &path, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let (_, list) = w.call("GET", "/v1/mitigations", Value::Null).await;
    for body in [&detail, &list["mitigations"][0]] {
        assert_eq!(body["unban_hold_until"], json!(end), "{body}");
        assert!(!body.to_string().contains("unban_hold_requested"), "{body}");
    }
    rule
}

async fn audits(w: &World, action: &str) -> Vec<AuditEntry> {
    let all = everything().pagination;
    let mut entries = w.state.repo.list_audit(&all).await.unwrap();
    entries.retain(|entry| entry.action == action);
    entries
}

async fn extend(w: &World, rule: &Mitigation, seconds: u32) -> Value {
    let path = format!("/v1/mitigations/{}/extend", rule.mitigation_id);
    let body = json!({"ttl_seconds": seconds, "reason": "attack goes on"});
    let (status, answer) = w.call("POST", &path, body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    answer
}

fn operation(rule: &Mitigation) -> Uuid {
    rule.deferred_by.as_ref().unwrap().operation_id
}

fn bound(w: &World) -> Option<Timestamp> {
    w.state.lease.as_ref().unwrap().health().renew_until
}

/// The deferral ends exactly at `end`, under its own operation.
async fn ends_at(w: &World, end: Timestamp) {
    let held = only(w).await;
    w.clock.set(end - SignedDuration::from_micros(1));
    w.sweep().await;
    assert_eq!(only(w).await, held);
    assert_eq!(w.speaker.all_deletes(), 0);
    w.clock.set(end);
    w.sweep().await;
    assert_eq!(only(w).await.status, MitigationStatus::Withdrawn);
    assert_eq!(w.speaker.all_deletes(), 1);
    let done = audits(w, "withdraw").await;
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].details["operation_id"], json!(operation(&held)));
}

/// Hold 300, step 120, renewals at 60 and 120, unban at 130: the rule stays to
/// 240 instead of ending at once.
async fn a_renewed_rule_keeps_its_unban_hold(db: Db) {
    let w = held(&db);
    let start = w.clock.now();
    let mut updates = w.state.ws_broadcast.subscribe();
    send(&w, ban("held")).await;
    let first = shown(&w).await;
    assert_eq!(first.expires_at, start + SignedDuration::from_secs(120));
    assert_eq!(first.unban_hold_requested_until, Some(start + HOLD));
    for _ in 0..2 {
        advance(&db, &w, 60).await;
        check(&w, 1).await;
        shown(&w).await;
    }
    advance(&db, &w, 10).await;
    let before = only(&w).await;
    if let Db::Mock(_) = db {
        assert_eq!(before.expires_at, start + SignedDuration::from_secs(240));
    }
    assert!(before.unban_hold_requested_until > Some(before.expires_at));

    assert_eq!(send(&w, unban("held")).await["status"], "unban_deferred");
    let after = shown(&w).await;
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(
        after.unban_hold_requested_until,
        before.unban_hold_requested_until
    );
    let audit = audits(&w, "unban_deferred").await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].details["hold_until"], json!(before.expires_at));
    assert_eq!(audit[0].details["operation_id"], json!(operation(&after)));
    assert_eq!(bound(&w), Some(before.expires_at));

    let mut frames = 0;
    while let Ok(message) = updates.try_recv() {
        if let crate::ws::WsMessage::MitigationUpdated { mitigation } = message {
            frames += 1;
            assert_eq!(mitigation.unban_hold_until, Some(mitigation.expires_at));
        }
    }
    assert_eq!(frames, 3, "two renewals and the deferral");

    // Due for renewal by its age, but a deferred expiry does not move.
    advance(&db, &w, 60).await;
    check(&w, 0).await;
    let end = only(&w).await.expires_at;
    ends_at(&w, end).await;
}

/// Four renewals move the expiry to 360. The hold still ends at 300.
async fn an_unban_uses_what_is_left_of_the_hold(db: Db) {
    for (second, status) in [
        (299, "unban_deferred"),
        (300, "withdrawn"),
        (301, "withdrawn"),
    ] {
        let db = db.fresh().await;
        let w = held(&db);
        send(&w, ban("held")).await;
        for _ in 0..4 {
            advance(&db, &w, 60).await;
            check(&w, 1).await;
        }
        let before = shown(&w).await;
        let hold = before.unban_hold_requested_until.unwrap();
        assert!(hold < before.expires_at);
        w.clock.set(hold - HOLD + SignedDuration::from_secs(second));
        assert_eq!(send(&w, unban("held")).await["status"], status, "{second}");
        if status == "unban_deferred" {
            assert_eq!(shown(&w).await.expires_at, hold);
            ends_at(&w, hold).await;
        } else {
            let after = only(&w).await;
            assert_eq!(after.status, MitigationStatus::Withdrawn, "{second}");
            assert!(after.deferred_by.is_none(), "{second}");
            assert_eq!(w.speaker.all_deletes(), 1, "{second}");
        }
    }
}

/// An expired rule that no sweep has seen yet has no hold left, although the
/// ban's hold itself is still running.
async fn an_expired_rule_is_never_deferred(db: Db) {
    for late in [0, 1] {
        let db = db.fresh().await;
        let w = held(&db);
        send(&w, ban("held")).await;
        let rule = only(&w).await;
        w.clock
            .set(rule.expires_at + SignedDuration::from_secs(late));
        send(&w, unban("held")).await;
        let after = only(&w).await;
        assert!(after.deferred_by.is_none(), "{late}: {after:?}");
        assert_eq!(after.status, MitigationStatus::Withdrawn, "{late}");
        assert_eq!(after.expires_at, rule.expires_at, "{late}");
        assert!(audits(&w, "unban_deferred").await.is_empty(), "{late}");
    }
}

/// The step, the attack age, the lifetime and the blackhole TTL each end the
/// rule before its hold. The hold spends time that was granted, never more.
async fn a_hold_never_moves_a_limit(db: Db) {
    let step = |ttl: u32| PLAYBOOKS.replacen("ttl_seconds: 120", &format!("ttl_seconds: {ttl}"), 1);
    let hole = PLAYBOOKS.replacen("police, rate_bps: 5000000", "blackhole", 1);
    for (case, books, hold, renewed, ends) in [
        ("step", step(120), 300, None, 120),
        ("age", step(7200), 5400, None, 3600),
        ("lifetime", step(120), 300, Some(1), 180),
        ("blackhole", hole, 300, Some(0), 120),
    ] {
        let db = db.fresh().await;
        let w = leased_with(&db, past(100), &books, |s| {
            s.timers.unban_hold_seconds = hold;
            s.timers.max_ttl_seconds = 7200;
            s.timers.open_attack_max_age_seconds.police = 3600;
            s.blackhole.enabled = true;
            s.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
            s.blackhole.detector_sources = vec![FNM.into()];
            if case == "lifetime" {
                s.guardrails.max_lifetime_seconds = Some(180);
            }
        });
        let start = w.clock.now();
        assert_eq!(send(&w, ban("held")).await["status"], "accepted", "{case}");
        if let Some(renewed) = renewed {
            w.advance(100);
            check(&w, renewed).await;
        }
        let before = shown(&w).await;
        let at = |seconds| start + SignedDuration::from_secs(seconds);
        assert_eq!(before.expires_at, at(ends), "{case}");
        assert_eq!(
            before.unban_hold_requested_until,
            Some(at(hold.into())),
            "{case}"
        );
        let answer = send(&w, unban("held")).await;
        assert_eq!(answer["status"], "unban_deferred", "{case}: {answer}");
        let after = shown(&w).await;
        assert_eq!(after.expires_at, before.expires_at, "{case}");
        assert!(after.deferred_by.is_some(), "{case}");
    }
}

/// Only a ban sets the hold: from its own time, with the policy of that moment,
/// also when a later expiry stands and also to none.
async fn only_a_ban_replaces_the_hold(db: Db) {
    let w = held(&db);
    send(&w, ban("first")).await;
    let first = only(&w).await;
    extend(&w, &first, 600).await;
    let longer = shown(&w).await;
    assert_eq!(
        longer.unban_hold_requested_until,
        first.unban_hold_requested_until
    );
    w.advance(60);
    assert_eq!(send(&w, ban("second")).await["status"], "extended");
    let second = shown(&w).await;
    assert_eq!(second.expires_at, longer.expires_at);
    assert_eq!(
        second.unban_hold_requested_until,
        Some(w.clock.now() + HOLD)
    );
    assert_eq!(w.event(ban("second")).await.0, StatusCode::CONFLICT);
    assert_eq!(only(&w).await, second);

    let off = PLAYBOOKS.replace("name: flood", "name: flood\n    unban_hold_seconds: 0");
    w.state.playbooks.write().await.value = Playbooks::from_yaml(&off).unwrap();
    assert_eq!(shown(&w).await, second);
    assert_eq!(send(&w, ban("third")).await["status"], "extended");
    assert_eq!(shown(&w).await.unban_hold_requested_until, None);
    for id in ["first", "second", "third"] {
        send(&w, unban(id)).await;
    }
    assert_eq!(only(&w).await.status, MitigationStatus::Withdrawn);
    assert!(audits(&w, "unban_deferred").await.is_empty());
}

/// A changed policy moves neither the hold nor what renewal leaves of it.
async fn renewal_after_a_reload_keeps_the_hold_of_the_ban(db: Db) {
    let w = held(&db);
    send(&w, ban("held")).await;
    for hold in [0, 30] {
        let books = format!("name: flood\n    unban_hold_seconds: {hold}");
        let books = PLAYBOOKS.replace("name: flood", &books);
        w.state.playbooks.write().await.value = Playbooks::from_yaml(&books).unwrap();
        advance(&db, &w, 60).await;
        check(&w, 1).await;
    }
    let before = only(&w).await;
    assert_eq!(send(&w, unban("held")).await["status"], "unban_deferred");
    let after = shown(&w).await;
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(
        after.unban_hold_requested_until,
        before.unban_hold_requested_until
    );
}

/// A larger report renews the earned rule while its own playbook waits or is
/// refused. That is a ban: the earned playbook's hold runs again from now, not
/// the larger one's, and the rule keeps its last event.
async fn an_optional_renewal_uses_the_earned_hold(db: Db) {
    let books = "
playbooks:
  - name: large
    match: {vector: udp_flood, min_bps: 1000000}
    correlation: {min_sources: SOURCES}
    unban_hold_seconds: 60
    steps: [{action: ACTION, ttl_seconds: 120}]
  - name: small
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
";
    let sized = |id: &str, bps: u64| {
        let mut body = ban(id);
        body["bps"] = json!(bps);
        body["top_dst_ports"] = json!([53]);
        body
    };
    for (case, sources, action) in [
        ("waiting", "2", "police, rate_bps: 1000000"),
        ("refused", "1", "blackhole"),
    ] {
        let db = db.fresh().await;
        let books = books.replace("SOURCES", sources).replace("ACTION", action);
        let clock = Arc::new(ManualClock::new(now()));
        let w = leased_with(&db, clock, &books, |s| {
            s.timers.unban_hold_seconds = 300;
            s.correlation = correlation(&[]);
            s.blackhole.enabled = false;
            s.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
            s.blackhole.detector_sources = vec![FNM.into()];
            s.correlation.enabled = true;
            s.correlation.min_sources = 1;
            s.correlation.confidence_threshold = 0.1;
        });
        assert_eq!(send(&w, sized("small", 1000)).await["status"], "accepted");
        let first = only(&w).await;
        w.advance(60);
        let (status, answer) = w.event(sized("large", 2_000_000)).await;
        match case {
            "waiting" => assert_eq!(answer["status"], "extended", "{answer}"),
            _ => {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
                assert_eq!(answer["code"], "blackhole_disabled", "{answer}");
                assert_eq!(answer["details"]["renewed"]["playbook"], "small");
            }
        }
        let renewed = shown(&w).await;
        let at = w.clock.now();
        assert_eq!(renewed.expires_at, at + SignedDuration::from_secs(120));
        assert_eq!(
            renewed.unban_hold_requested_until,
            Some(at + HOLD),
            "{case}"
        );
        assert_eq!(renewed.last_event_id, first.last_event_id, "{case}");

        // A deferred rule is not renewed for a report that did not earn it.
        assert_eq!(send(&w, unban("small")).await["status"], "unban_deferred");
        let deferred = only(&w).await;
        w.advance(1);
        w.event(sized("larger", 2_000_000)).await;
        assert_eq!(only(&w).await, deferred, "{case}");
    }
}

/// The answer to an extension that ends before the hold shows the new expiry.
async fn a_short_extension_answers_with_the_capped_hold(db: Db) {
    let w = held(&db);
    send(&w, ban("held")).await;
    let rule = only(&w).await;
    let answer = extend(&w, &rule, 180).await;
    assert_eq!(answer["extended"], true, "{answer}");
    let after = shown(&w).await;
    assert!(after.expires_at > rule.expires_at);
    assert!(after.unban_hold_requested_until > Some(after.expires_at));
    let end = json!(crate::time::rfc3339(after.expires_at));
    assert_eq!(answer["mitigation"]["unban_hold_until"], end, "{answer}");
}

/// An extension leaves the hold alone, before and after a deferral, so a new
/// unban can use what the TTL had cut. A stored one is only repeated.
async fn an_extension_exposes_the_rest_of_the_hold(db: Db) {
    let early = held(&db);
    send(&early, ban("early")).await;
    let rule = only(&early).await;
    let hold = rule.unban_hold_requested_until.unwrap();
    let answer = extend(&early, &rule, 600).await;
    let end = json!(crate::time::rfc3339(hold));
    assert_eq!(answer["mitigation"]["unban_hold_until"], end);
    send(&early, unban("early")).await;
    assert_eq!(shown(&early).await.expires_at, hold);

    // With `reports_end` off everywhere, `unban_kept_ids` is not stored and the
    // rule's present state decides a resend.
    for attacks in [true, false] {
        let db = db.fresh().await;
        let clock = Arc::new(ManualClock::new(now()));
        let w = leased_with(&db, clock, PLAYBOOKS, |s| {
            s.timers.unban_hold_seconds = 300;
            if !attacks {
                s.correlation = correlation(&[]);
            }
        });
        send(&w, ban("held")).await;
        w.advance(10);
        let first = send(&w, unban("one")).await;
        assert_eq!(first["status"], "unban_deferred");
        let deferred = shown(&w).await;
        let hold = deferred.unban_hold_requested_until.unwrap();
        assert!(deferred.expires_at < hold);

        assert_eq!(extend(&w, &deferred, 30).await["extended"], false);
        assert_eq!(only(&w).await, deferred);
        assert!(audits(&w, "unban_deferral_cleared").await.is_empty());

        let answer = extend(&w, &deferred, 600).await;
        assert_eq!(answer["extended"], true, "{answer}");
        let end = json!(crate::time::rfc3339(hold));
        assert_eq!(answer["mitigation"]["unban_hold_until"], end);
        let longer = shown(&w).await;
        assert!(longer.deferred_by.is_none() && longer.expires_at > hold);
        assert_eq!(longer.unban_hold_requested_until, Some(hold));
        let cleared = audits(&w, "unban_deferral_cleared").await;
        assert_eq!(cleared.len(), 1);
        assert_eq!(
            cleared[0].details["operation_id"],
            json!(operation(&deferred))
        );

        let again = send(&w, unban("one")).await;
        let expected = if attacks {
            "unban_deferred"
        } else {
            "withdrawn"
        };
        assert_eq!(again["status"], expected, "{again}");
        assert_eq!(again["mitigation_ids"], first["mitigation_ids"]);
        assert_eq!(only(&w).await, longer, "a resend selects nothing");
        assert_eq!(w.speaker.all_deletes(), 0);

        // Two new unbans: the first one's deferral stands for both.
        assert_eq!(send(&w, unban("two")).await["status"], "unban_deferred");
        let last = shown(&w).await;
        assert_eq!(last.expires_at, hold);
        assert_ne!(operation(&last), operation(&deferred));
        for id in ["three", "one", "two", "three"] {
            w.advance(1);
            assert_eq!(send(&w, unban(id)).await["status"], "unban_deferred");
            assert_eq!(only(&w).await, last, "{id}");
        }
        assert_eq!(audits(&w, "unban_deferred").await.len(), 2);
        ends_at(&w, hold).await;
    }
}

/// The hold decides only when no other attack holds the rule, and a stored
/// withdrawal stands before it.
async fn a_shared_rule_and_a_pending_delete_keep_their_decisions(db: Db) {
    let other = |action| {
        let mut body = report("other", action);
        body["source"] = json!("alertmanager");
        body
    };
    for creator_first in [true, false] {
        let db = db.fresh().await;
        let w = held(&db);
        send(&w, ban("creator")).await;
        w.advance(10);
        assert_eq!(send(&w, other("ban")).await["status"], "extended");
        let shared = only(&w).await;
        let hold = w.clock.now() + HOLD;
        assert_eq!(shared.unban_hold_requested_until, Some(hold));
        if creator_first {
            assert_eq!(send(&w, unban("creator")).await["status"], "rule_kept");
            assert_eq!(only(&w).await, shared);
            continue;
        }
        let ended = send(&w, other("unban")).await;
        assert_eq!(ended["status"], "no_active_mitigation", "{ended}");
        assert_eq!(only(&w).await, shared);
        let ended = send(&w, unban("creator")).await;
        assert_eq!(ended["status"], "unban_deferred", "{ended}");
        assert_eq!(shown(&w).await.expires_at, shared.expires_at);
    }

    let db = db.fresh().await;
    let w = held(&db);
    send(&w, ban("held")).await;
    let rule = only(&w).await;
    w.speaker.withdraw_fault.store(1, SeqCst);
    let path = format!("/v1/mitigations/{}/withdraw", rule.mitigation_id);
    let (status, answer) = w.call("POST", &path, json!({"reason": "done"})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let pending = w.state.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 1);
    let (status, answer) = w.event(unban("held")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(only(&w).await, rule);
    let after = w.state.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].operation_id, pending[0].operation_id);
    w.speaker.withdraw_fault.store(0, SeqCst);
    assert_eq!(send(&w, unban("held")).await["status"], "withdrawn");
    let done = audits(&w, "withdraw").await;
    assert_eq!(done.len(), 1);
    assert_eq!(
        done[0].details["operation_id"],
        json!(pending[0].operation_id)
    );
}

/// A controller without open attacks deferred the creator's unban. One that has
/// them on takes over: the other source's attack still lists the rule, and its
/// renewal does not move the deferral.
async fn an_open_attack_does_not_renew_a_deferred_rule(db: Db) {
    let w = world(&db, past(72));
    send(&w, ban("creator")).await;
    let mut other = ban("other");
    other["source"] = json!("alertmanager");
    assert_eq!(send(&w, other).await["status"], "extended");
    let off = leased_with(&db, w.clock.clone(), PLAYBOOKS, |s| {
        s.timers.unban_hold_seconds = 300;
        s.correlation = correlation(&[]);
    });
    assert_eq!(
        send(&off, unban("creator")).await["status"],
        "unban_deferred"
    );
    w.advance(72);
    let rule = check(&w, 0).await.remove(0);
    assert!(rule.deferred_by.is_some());
    // The attack is open and the rule due: only the deferral stops it.
    let answer = extend(&w, &rule, 50).await;
    assert_eq!(answer["extended"], true, "{answer}");
    check(&w, 1).await;
}

/// A restarted or second controller reads the deferral and its expiry. It never
/// rebuilds either from the hold, announces the rule late or takes a new
/// operation for a delete that failed.
async fn a_takeover_ends_the_deferral_at_its_expiry(db: Db) {
    for overdue in [false, true] {
        let db = db.fresh().await;
        let w = held(&db);
        send(&w, ban("held")).await;
        advance(&db, &w, 60).await;
        check(&w, 1).await;
        send(&w, ban_for("neighbor", "203.0.113.11")).await;
        let mut end = unban("neighbor");
        end["victim_ip"] = json!("203.0.113.11");
        for body in [unban("held"), end] {
            assert_eq!(send(&w, body).await["status"], "unban_deferred");
        }
        advance(&db, &w, 60).await;
        w.state.fence.set(false);

        let next = world(&db, Arc::new(ManualClock::new(w.clock.now())));
        let rules = next.rules().await;
        assert_eq!(rules.len(), 2);
        let due = rules.iter().map(|rule| rule.expires_at).max();
        assert!(
            rules
                .iter()
                .all(|rule| rule.unban_hold_requested_until > due)
        );
        let keeper = next.state.lease.as_ref().unwrap();
        keeper.seed_from_active_rows(&rules);
        assert_eq!(bound(&next), due);
        if overdue {
            next.clock.set(due.unwrap());
        }
        let turn = next.turn();
        let renewed = crate::scheduler::renewal::renew_due(&next.state, &turn).await;
        assert_eq!(renewed.unwrap(), 0);
        if !overdue {
            next.sweep().await;
            assert_eq!(next.rules().await, rules);
            assert_eq!(next.speaker.all_deletes(), 0);
        }
        next.clock.set(due.unwrap());
        next.speaker.withdraw_fault.store(1, SeqCst);
        let operations = async || {
            let mut pending = next.state.repo.pending_withdrawals(None).await.unwrap();
            pending.sort_by_key(|request| request.operation_id);
            pending
                .into_iter()
                .map(|request| request.operation_id)
                .collect::<Vec<_>>()
        };
        let mut expected: Vec<_> = rules.iter().map(operation).collect();
        expected.sort_unstable();
        for _ in 0..2 {
            // The error of a failed delete ends the pass.
            let _ = scheduler(&next).reconcile().await;
        }
        assert!(operations().await.iter().all(|id| expected.contains(id)));
        assert!(!operations().await.is_empty());
        next.speaker.withdraw_fault.store(0, SeqCst);
        for _ in 0..2 {
            scheduler(&next).reconcile().await.unwrap();
        }
        let ended = next.rules().await;
        assert!(
            ended
                .iter()
                .all(|rule| rule.status == MitigationStatus::Withdrawn)
        );
        let mut done: Vec<Uuid> = audits(&next, "withdraw")
            .await
            .iter()
            .map(|entry| serde_json::from_value(entry.details["operation_id"].clone()).unwrap())
            .collect();
        done.sort_unstable();
        assert_eq!(done, expected);
        assert_eq!(next.speaker.all_adds(), 0, "no late add");
    }
}

/// The commit of a deferral landed and its reply was lost. Of two leased rules
/// the later expiry bounds the lease, not either hold.
#[tokio::test]
async fn a_lost_reply_bounds_the_lease_by_expiry() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let db = Db::Mock(repo.clone());
    let w = held(&db);
    send(&w, ban("held")).await;
    w.advance(60);
    check(&w, 1).await;
    w.advance(10);
    send(&w, ban_for("neighbor", "203.0.113.11")).await;
    let later = w.rules().await[1].expires_at;
    repo.lose_unban_ack.store(true, SeqCst);
    let (status, answer) = w.event(unban("held")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    let landed = w.rules().await.remove(0);
    assert!(landed.expires_at < later);
    assert!(landed.unban_hold_requested_until > Some(later));
    assert_eq!(bound(&w), Some(later));
    repo.lose_unban_ack.store(false, SeqCst);
    assert_eq!(send(&w, unban("held")).await["status"], "unban_deferred");
    assert_eq!(w.rules().await.remove(0), landed);
}

/// Two controllers, one at the row's COMMIT while the other arrives.
mod interleaved {
    use super::super::renewal_races::{AT_COMMIT, block};
    use super::*;
    use crate::db::turn_tests::postgres;
    use crate::scheduler::renewal::renew_due;

    async fn due(pool: &PgPool) -> (World, World, Mitigation) {
        let db = Db::Postgres(pool.clone());
        let w = world(&db, past(70));
        send(&w, ban("held")).await;
        w.advance(70);
        let peer = world(&db, w.clock.clone());
        let rule = only(&w).await;
        (w, peer, rule)
    }

    #[tokio::test]
    async fn an_unban_waits_for_a_renewal_and_uses_its_expiry() {
        let _metrics = METRICS_TEST_LOCK.lock().await;
        let (_database, pool) = postgres().await;
        let (w, peer, before) = due(&pool).await;
        let barrier = block(&pool, AT_COMMIT).await;
        let turn = w.turn();
        let renewal = renew_due(&w.state, &turn);
        let unban = async {
            let unban = peer.event(unban("held"));
            while_waiting(&pool, "SELECT mitigation_id%FOR UPDATE%", unban, async {
                barrier.rollback().await.unwrap();
            })
            .await
        };
        let answer = std::cell::RefCell::new(None);
        let renewed = while_waiting(&pool, "COMMIT%", renewal, async {
            *answer.borrow_mut() = Some(unban.await);
        })
        .await;
        assert_eq!(renewed.unwrap(), 1);
        let (_, answer) = answer.into_inner().unwrap();
        assert_eq!(answer["status"], "unban_deferred", "{answer}");
        let after = shown(&w).await;
        assert!(after.expires_at > before.expires_at + SignedDuration::from_secs(60));
        let audit = audits(&w, "unban_deferred").await;
        assert_eq!(audit[0].details["hold_until"], json!(after.expires_at));
    }

    #[tokio::test]
    async fn a_renewal_does_not_move_a_deferral_that_is_committing() {
        let _metrics = METRICS_TEST_LOCK.lock().await;
        let (_database, pool) = postgres().await;
        let (w, peer, before) = due(&pool).await;
        let barrier = block(&pool, AT_COMMIT).await;
        let (_, answer) = while_waiting(&pool, "COMMIT%", w.event(unban("held")), async {
            // The renewal skips the locked row.
            assert_eq!(renew_due(&peer.state, &peer.turn()).await.unwrap(), 0);
            barrier.rollback().await.unwrap();
        })
        .await;
        assert_eq!(answer["status"], "unban_deferred", "{answer}");
        let deferred = shown(&peer).await;
        assert_eq!(deferred.expires_at, before.expires_at);
        check(&peer, 0).await;
        assert_eq!(only(&peer).await, deferred);
    }
}

super::crossings::stores!(
    a_renewed_rule_keeps_its_unban_hold,
    an_unban_uses_what_is_left_of_the_hold,
    an_expired_rule_is_never_deferred,
    a_hold_never_moves_a_limit,
    only_a_ban_replaces_the_hold,
    renewal_after_a_reload_keeps_the_hold_of_the_ban,
    an_optional_renewal_uses_the_earned_hold,
    a_short_extension_answers_with_the_capped_hold,
    an_extension_exposes_the_rest_of_the_hold,
    a_shared_rule_and_a_pending_delete_keep_their_decisions,
    an_open_attack_does_not_renew_a_deferred_rule,
    a_takeover_ends_the_deferral_at_its_expiry,
);
