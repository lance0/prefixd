//! ADR 045 §§5–6. The controller clock drives the mock. For PostgreSQL start
//! the clock in the past, or move the deadline relative to the database clock.
use super::*;
use crate::domain::{
    ActionType, Mitigation, SpeakerTarget, VerifiedSpeakerBinding, WithdrawalRequest,
};
use crate::observability::metrics::{ATTACK_RULES_RENEWED, METRICS_TEST_LOCK};
use crate::scheduler::renewal::renew_due;
use crate::test_support::{CapturedLogs, capture};

pub(super) fn past(seconds: i64) -> Arc<ManualClock> {
    Arc::new(ManualClock::new(now() - SignedDuration::from_secs(seconds)))
}

pub(super) async fn send(w: &World, body: Value) -> Value {
    let (status, answer) = w.event(body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    answer
}

pub(super) async fn only(w: &World) -> Mitigation {
    let mut rules = w.rules().await;
    assert_eq!(rules.len(), 1, "{rules:?}");
    rules.pop().unwrap()
}

async fn activity(w: &World) -> (usize, usize, usize, usize) {
    let repo = &w.state.repo;
    (
        repo.list_audit(&ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap()
        .len(),
        repo.list_events_filtered(&everything())
            .await
            .unwrap()
            .len(),
        w.speaker.inner.mutation_calls(),
        w.speaker.all_deletes(),
    )
}

/// The complete row, including the hold, policy evidence, last writer and
/// original report, must compare equal apart from these two timestamps.
pub(super) async fn check(w: &World, count: usize) -> Vec<Mitigation> {
    let before = w.rules().await;
    let quiet = activity(w).await;
    let counter = ATTACK_RULES_RENEWED.get();
    assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), count);
    assert_eq!(ATTACK_RULES_RENEWED.get() - counter, count as f64);
    assert_eq!(activity(w).await, quiet);
    let after = w.rules().await;
    assert_eq!(after.len(), before.len());
    let mut moved = 0;
    for (mut old, new) in before.into_iter().zip(&after) {
        if new.expires_at != old.expires_at {
            assert!(new.expires_at > old.expires_at && new.updated_at > old.updated_at);
            old.expires_at = new.expires_at;
            old.updated_at = new.updated_at;
            moved += 1;
        }
        assert_eq!(&old, new);
    }
    assert_eq!(moved, count);
    after
}

pub(super) async fn advance(db: &Db, w: &World, seconds: i64) {
    match db {
        Db::Mock(_) => w.advance(seconds),
        Db::Postgres(pool) => {
            sqlx::query(
                "UPDATE mitigations SET expires_at = expires_at - make_interval(secs => $1),
                     unban_hold_requested_until =
                         unban_hold_requested_until - make_interval(secs => $1)",
            )
            .bind(seconds as f64)
            .execute(pool)
            .await
            .unwrap();
        }
    }
}

async fn one_rule_lasts_1900_seconds_with_exactly_31_moves(db: Db) {
    let w = World::new(&db, |_| {});
    send(&w, ban("long")).await;
    let first = only(&w).await;
    assert_eq!(
        first.expires_at,
        w.clock.now() + SignedDuration::from_secs(120)
    );
    assert!(first.policy_record().is_some());
    let before = activity(&w).await;
    for _ in 0..31 {
        advance(&db, &w, 50).await;
        check(&w, 0).await;
        advance(&db, &w, 10).await;
        let renewed = &check(&w, 1).await[0];
        assert_eq!(
            renewed.expires_at - renewed.updated_at,
            SignedDuration::from_secs(120)
        );
    }
    advance(&db, &w, 40).await;
    check(&w, 0).await;
    assert_eq!(activity(&w).await, before);
    assert_eq!(
        send(&w, report("long", "unban")).await["status"],
        "withdrawn"
    );
    assert!(!only(&w).await.is_active());
}

async fn latest_stop_wins_before_lifetime_then_the_shortest_step(db: Db) {
    // Both votes hit the same lifetime cap. Ranking after that cap would
    // always pick the short step, even when the later vote is the long one.
    let clock = past(80);
    let w = World::at(&db, clock, |s| {
        s.guardrails.max_lifetime_seconds = Some(300)
    });
    let start = w.clock.now();
    send(&w, ban("first")).await;
    let mut second = ban("second");
    second["source"] = json!("alertmanager");
    send(&w, second).await;
    w.state.playbooks.write().await.value = Playbooks::from_yaml(
        "
playbooks:
  - name: long
    match: {vector: udp_flood, source: alertmanager}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 300}]
  - name: short
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 121}]
",
    )
    .unwrap();
    w.advance(70);
    let tied = &check(&w, 1).await[0];
    assert_eq!(
        tied.expires_at - tied.updated_at,
        SignedDuration::from_secs(121)
    );
    w.advance(1);
    let mut last = ban("last");
    last["source"] = json!("alertmanager");
    // Re-ban under the original 120-second policy; changing policy alone
    // cannot mutate the row. The late report now wins over both older ones.
    let books = w.state.playbooks.read().await.value.clone();
    w.state.playbooks.write().await.value = Playbooks::from_yaml(PLAYBOOKS).unwrap();
    send(&w, last).await;
    w.state.playbooks.write().await.value = books;
    w.advance(9);
    assert_eq!(
        check(&w, 1).await[0].expires_at,
        start + SignedDuration::from_secs(300)
    );
}

async fn shared_rule_keeps_its_writer_and_hold_until_the_last_end(db: Db) {
    let w = World::at(&db, past(72), |s| s.timers.unban_hold_seconds = 60);
    send(&w, ban("creator")).await;
    w.advance(10);
    let other = |action| {
        let mut body = report("other", action);
        body["source"] = json!("alertmanager");
        body
    };
    assert_eq!(send(&w, other("ban")).await["status"], "extended");
    w.advance(62);
    let before = only(&w).await;
    assert_ne!(before.last_event_id, before.triggering_event_id);
    assert!(before.unban_hold_requested_until.is_some());
    check(&w, 1).await;
    assert_eq!(
        send(&w, report("creator", "unban")).await["status"],
        "rule_kept"
    );
    advance(&db, &w, 60).await;
    check(&w, 1).await;
    assert_eq!(
        send(&w, other("unban")).await["status"],
        "no_active_mitigation"
    );
    advance(&db, &w, 60).await;
    assert!(check(&w, 0).await[0].is_active());
}

fn tcp(vector: &str, action: &str) -> Value {
    let mut body = report(vector, action);
    body["vector"] = json!(vector);
    body
}

/// Leave only the ACK attack holding the rule created by the SYN attack.
pub(super) async fn transfer_tcp_rule(w: &World) {
    w.state.playbooks.write().await.value = Playbooks::from_yaml(
        "
playbooks:
  - name: syn
    match: {vector: syn_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
  - name: ack
    match: {vector: ack_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
",
    )
    .unwrap();
    send(w, tcp("syn_flood", "ban")).await;
    assert_eq!(send(w, tcp("ack_flood", "ban")).await["status"], "extended");
    assert_eq!(
        send(w, tcp("syn_flood", "unban")).await["status"],
        "rule_kept"
    );
}

/// The rule keeps the vector of the ban that created it. Any ban that earns the
/// same match, action and rate holds it.
async fn an_attack_with_another_vector_renews_and_ends_a_shared_rule(db: Db) {
    let w = World::at(&db, past(70), |_| {});
    transfer_tcp_rule(&w).await;
    w.advance(70);
    let renewed = &check(&w, 1).await[0];
    assert_eq!(renewed.vector.as_str(), "syn_flood");
    assert_eq!(
        renewed.expires_at - renewed.updated_at,
        SignedDuration::from_secs(120)
    );
    assert_eq!(
        send(&w, tcp("ack_flood", "unban")).await["status"],
        "withdrawn"
    );
    assert!(!only(&w).await.is_active());
}

async fn only_admission_logs_dropped_source_ports(db: Db) {
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let w = World::at(&db, past(70), |_| {});
    w.state.playbooks.write().await.value = Playbooks::from_yaml(
        "
playbooks:
  - name: reflectors
    match: {vector: udp_amplification}
    steps:
      - ttl_seconds: 120
        rules: [{match: {src_ports: from_event}, action: discard}]
",
    )
    .unwrap();
    let mut body = ban("ports");
    body["vector"] = json!("udp_amplification");
    body["top_src_ports"] = json!([53, 9999]);
    send(&w, body).await;
    let lines = || {
        logs.text()
            .matches("reflector-port library dropped")
            .count()
    };
    assert_eq!(lines(), 1, "{}", logs.text());
    w.advance(70);
    check(&w, 1).await;
    assert_eq!(lines(), 1, "{}", logs.text());
}

async fn the_current_enforced_step_and_inventory_must_still_select_this_rule(db: Db) {
    let w = World::at(&db, past(70), |_| {});
    send(&w, ban("policy")).await;
    w.advance(70);
    for control in ["pause", "resume"] {
        let (status, body) = w
            .call(
                "POST",
                &format!("/v1/automation/{control}"),
                json!({"reason":"test"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if control == "pause" {
            check(&w, 0).await;
        }
    }
    for sources in [&["alertmanager"][..], &[]] {
        w.state.correlation_config.write().await.value = correlation(sources);
        check(&w, 0).await;
    }
    w.state.correlation_config.write().await.value = correlation(&[FNM]);
    let original = w.state.inventory.read().await.customers.clone();
    let mut changed = original.clone();
    changed[0].customer_id = "different".into();
    for customers in [vec![], changed] {
        *w.state.inventory.write().await = Inventory::new(customers);
        check(&w, 0).await;
    }
    *w.state.inventory.write().await = Inventory::new(original);
    for yaml in [
        PLAYBOOKS.replace("5000000", "6000000"),
        PLAYBOOKS.replace("police, rate_bps: 5000000", "discard"),
        PLAYBOOKS.replace("name: flood", "name: flood\n    mode: observe"),
        PLAYBOOKS.replace("udp_flood", "syn_flood"),
    ] {
        w.state.playbooks.write().await.value = Playbooks::from_yaml(&yaml).unwrap();
        check(&w, 0).await;
    }
    w.state.playbooks.write().await.value =
        Playbooks::from_yaml(&PLAYBOOKS.replace("120", "300")).unwrap();
    let new = &check(&w, 1).await[0];
    assert_eq!(
        new.expires_at - new.updated_at,
        SignedDuration::from_secs(300)
    );
}

async fn a_service_label_alone_does_not_end_protection(db: Db) {
    let w = World::at(&db, past(70), |_| {});
    send(&w, ban("service")).await;
    w.advance(70);
    let mut customers = w.state.inventory.read().await.customers.clone();
    let service = &mut customers[0].services[0];
    assert_eq!(
        only(&w).await.service_id.as_deref(),
        Some(service.service_id.as_str())
    );
    service.service_id = "renamed".into();
    *w.state.inventory.write().await = Inventory::new(customers);
    // A service selector still matters; the label is not part of the route.
    w.state.playbooks.write().await.value = Playbooks::from_yaml(&PLAYBOOKS.replace(
        "vector: udp_flood",
        "vector: udp_flood, service_id: svc_dns",
    ))
    .unwrap();
    check(&w, 0).await;
    w.state.playbooks.write().await.value = Playbooks::from_yaml(PLAYBOOKS).unwrap();
    check(&w, 1).await;
}

pub(super) async fn store_unban(w: &World, id: &str) {
    let input = serde_json::from_value(report(id, "unban")).unwrap();
    let mut event = crate::domain::AttackEvent::from_input(input);
    event.ingested_at = w.clock.now();
    w.state
        .repo
        .insert_legacy_unban_for_test(&event, &w.state.settings.pop, &[])
        .await
        .unwrap();
}

async fn a_stored_matching_unban_without_an_end_vetoes_renewal(db: Db) {
    let w = World::at(&db, past(70), |_| {});
    send(&w, ban("paired")).await;
    send(&w, ban_for("other", "203.0.113.11")).await;
    w.advance(70);
    let before = w.rules().await;
    store_unban(&w, "paired").await;
    let after = check(&w, 1).await;
    for (old, new) in before.iter().zip(after) {
        assert_eq!(old.expires_at == new.expires_at, old.victim_ip == VICTIM);
    }
}

async fn changed_match_skips_only_that_sibling(db: Db) {
    let w = World::at(&db, past(155), |_| {});
    send(&w, pair("ports")).await;
    w.advance(155);
    w.state.playbooks.write().await.value =
        Playbooks::from_yaml(&PLAYBOOKS.replace("[53]", "[123]")).unwrap();
    let rows = check(&w, 1).await;
    assert_eq!(
        rows.iter()
            .max_by_key(|m| m.expires_at)
            .unwrap()
            .action_type,
        ActionType::Police
    );
}

async fn dry_run_does_not_cross_modes(db: Db) {
    let w = World::at(&db, past(155), |s| s.mode = OperationMode::DryRun);
    send(&w, pair("dry")).await;
    w.advance(155);
    let enforced = World::at(&db, w.clock.clone(), |_| {});
    check(&enforced, 0).await;
    assert!(check(&w, 2).await.iter().all(Mitigation::is_dry_run_origin));
    assert_eq!(w.speaker.inner.mutation_calls(), 0);
}

async fn an_earlier_stop_caps_the_grant_and_cannot_repeat(db: Db) {
    let w = World::at(&db, past(2550), |s| {
        s.timers.max_ttl_seconds = 3000;
        s.timers.open_attack_max_age_seconds.police = 3600;
    });
    w.state.playbooks.write().await.value =
        Playbooks::from_yaml(&PLAYBOOKS.replace("120", "3000")).unwrap();
    let stop = w.clock.now() + SignedDuration::from_secs(3600);
    send(&w, ban("age")).await;
    w.advance(2550);
    assert_eq!(check(&w, 1).await[0].expires_at, stop);
    check(&w, 0).await;
}

async fn short_final_grant_reaches_the_stop_without_revival(db: Db) {
    let w = World::at(&db, past(35), |s| {
        alerting(s);
        s.timers.min_ttl_seconds = 60;
        s.guardrails.max_lifetime_seconds = Some(70);
    });
    w.state.playbooks.write().await.value =
        Playbooks::from_yaml(&PLAYBOOKS.replace("120", "60")).unwrap();
    let stop = w.clock.now() + SignedDuration::from_secs(70);
    send(&w, ban("short")).await;
    w.advance(35);
    let mut window = AttackWindow::default();
    w.pass(&mut window).await;
    let alerts = w.attack_alerts().await;
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0]
            .message
            .contains(&stop.strftime("%Y-%m-%d %H:%M:%S UTC").to_string())
    );
    assert_eq!(check(&w, 1).await[0].expires_at, stop);
    check(&w, 0).await;
    w.pass(&mut window).await;
    assert!(w.attack_alerts().await.is_empty());
    advance(&db, &w, 36).await;
    let uncapped = World::at(&db, w.clock.clone(), |_| {});
    check(&uncapped, 0).await;
}

async fn unknown_refused_and_partial_answers_are_distinct(db: Db) {
    let w = World::at(&db, past(70), |s| s.quotas.max_active_per_customer = 2);
    db.fail_answers(true).await;
    send(&w, ban("unknown")).await;
    db.fail_answers(false).await;
    let mut partial = pair("partial");
    partial["victim_ip"] = json!("203.0.113.11");
    send(&w, partial).await;
    w.event(ban_for("refused", "203.0.113.12")).await;
    assert_eq!(
        w.attack("unknown").await.unwrap().outcome,
        EventOutcome::NotRecorded
    );
    assert_eq!(
        w.attack("partial").await.unwrap().coverage(),
        AttackCoverage::Some
    );
    assert_eq!(
        w.attack("refused").await.unwrap().coverage(),
        AttackCoverage::None
    );
    w.advance(70);
    check(&w, 0).await;
    advance(&db, &w, 85).await;
    assert_eq!(check(&w, 1).await.len(), 2);
}

async fn pending_safelisted_and_deferred_rules_do_not_move(db: Db) {
    let w = World::at(&db, past(70), |s| s.timers.unban_hold_seconds = 100);
    for (id, ip) in [
        ("pending", VICTIM),
        ("safe", "203.0.113.11"),
        ("hold", "203.0.113.12"),
    ] {
        send(&w, ban_for(id, ip)).await;
    }
    let row = w
        .rules()
        .await
        .into_iter()
        .find(|m| m.victim_ip == VICTIM)
        .unwrap();
    let request =
        WithdrawalRequest::new(&row, false, "system", "scheduler", "test".into(), true).unwrap();
    w.state.repo.begin_withdrawal(&request, None).await.unwrap();
    let mut end = report("hold", "unban");
    end["victim_ip"] = json!("203.0.113.12");
    send(&w, end).await;
    w.advance(70);
    let entry = "203.0.113.11/32";
    db.exempt(entry, true).await;
    let rules = check(&w, 0).await;
    assert!(rules.iter().any(|m| m.deferred_by.is_some()));
    db.exempt(entry, false).await;
    check(&w, 1).await;
}

async fn manual_and_blackhole_rules_are_not_renewed(db: Db) {
    let w = World::at(&db, past(70), |s| {
        s.blackhole.enabled = true;
        s.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
        s.blackhole.detector_sources = vec![FNM.into()];
    });
    let manual = json!({"victim_ip":"203.0.113.11", "protocol":"udp", "dst_ports":[53],
        "action":"police", "rate_bps":1000000, "ttl_seconds":120, "reason":"manual"});
    let (status, answer) = w.call("POST", "/v1/mitigations", manual).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    w.state.playbooks.write().await.value =
        Playbooks::from_yaml(&PLAYBOOKS.replace("police, rate_bps: 5000000", "blackhole")).unwrap();
    send(&w, ban("blackhole")).await;
    w.advance(70);
    let rows = check(&w, 0).await;
    assert!(rows.iter().any(|m| m.action_type == ActionType::Blackhole));
    assert!(rows.iter().any(|m| m.policy_record().is_none()));
}

async fn another_speaker_target_cannot_extend_the_row(db: Db) {
    let base = settings();
    let target = SpeakerTarget::from_config(&base.bgp).unwrap();
    let binding = db
        .repo()
        .register_speaker_target(&base.pop, &target, false)
        .await
        .unwrap();
    let mut w = World::at(&db, past(70), |_| {});
    w.state = w.state.with_speaker_binding(binding).unwrap();
    send(&w, ban("bound")).await;
    w.advance(70);
    let before = only(&w).await;
    let mut wrong = World::at(&db, w.clock.clone(), |_| {});
    let other = VerifiedSpeakerBinding::new(base.pop, Uuid::new_v4(), target);
    wrong.state = wrong.state.with_speaker_binding(other).unwrap();
    assert_eq!(
        renew_due(&wrong.state, &wrong.turn())
            .await
            .unwrap_err()
            .to_string(),
        crate::domain::binding_mismatch().to_string()
    );
    assert_eq!(only(&w).await, before);
    check(&w, 1).await;
}

macro_rules! stores {
    ($($case:ident),+ $(,)?) => {
        $(#[tokio::test]
        async fn $case() {
            let _metrics = super::METRICS_TEST_LOCK.lock().await;
            super::$case(super::Db::mock()).await;
            let (_database, pool) = crate::db::turn_tests::postgres().await;
            super::$case(super::Db::Postgres(pool)).await;
        })+
    };
}

pub(super) use stores;

mod lifecycle;

mod both {
    stores!(
        one_rule_lasts_1900_seconds_with_exactly_31_moves,
        latest_stop_wins_before_lifetime_then_the_shortest_step,
        shared_rule_keeps_its_writer_and_hold_until_the_last_end,
        an_attack_with_another_vector_renews_and_ends_a_shared_rule,
        only_admission_logs_dropped_source_ports,
        the_current_enforced_step_and_inventory_must_still_select_this_rule,
        a_service_label_alone_does_not_end_protection,
        a_stored_matching_unban_without_an_end_vetoes_renewal,
        changed_match_skips_only_that_sibling,
        dry_run_does_not_cross_modes,
        an_earlier_stop_caps_the_grant_and_cannot_repeat,
        short_final_grant_reaches_the_stop_without_revival,
        unknown_refused_and_partial_answers_are_distinct,
        pending_safelisted_and_deferred_rules_do_not_move,
        manual_and_blackhole_rules_are_not_renewed,
        another_speaker_target_cannot_extend_the_row,
    );
}
