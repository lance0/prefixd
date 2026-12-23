//! ADR 045 section 4: admission by attack age.
use super::*;

pub(super) async fn a_waiting_retry_skips_an_earned_rule_that_no_longer_fits(db: Db) {
    let books = "
playbooks:
  - name: large
    match: {vector: udp_flood, min_bps: 1000000000}
    correlation: {min_sources: 2}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
  - name: small
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 1800}]
";
    let w = World::with_playbooks(&db, books, |s| {
        s.timers.open_attack_max_age_seconds.police = 3600;
        s.correlation.enabled = true;
        s.correlation.min_sources = 1;
        s.correlation.confidence_threshold = 0.1;
    });
    let sized = |id, bps| {
        let mut body = ban(id);
        body["bps"] = json!(bps);
        body
    };
    assert_eq!(w.event(sized("old", 1000)).await.1["status"], "accepted");
    w.advance(1);
    let late = sized("late", 2_000_000_000);
    db.fail_bans(true).await;
    assert!(w.event(late.clone()).await.0.is_server_error());
    db.fail_bans(false).await;
    // Keep the smaller rule live until the retry has only 1799 seconds left.
    w.advance(1000);
    assert_eq!(w.event(sized("again", 1000)).await.1["status"], "extended");
    w.advance(801);
    let before = w.rules().await;
    let (status, answer) = w.event(late).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "awaiting_corroboration");
    assert_eq!(w.rules().await, before);
    assert_eq!(
        w.attack("late").await.unwrap().outcome,
        EventOutcome::AwaitingCorroboration
    );
}

pub(super) async fn an_unowned_retry_has_no_deadline_to_check(db: Db) {
    let w = World::new(&db, |s| {
        alerting(s);
        s.timers.open_attack_max_age_seconds.police = 3600;
    });
    let input = ban_for("unowned", "198.51.100.9");
    db.fail_answers(true).await;
    assert_eq!(
        w.event(input.clone()).await.1["status"],
        "accepted_no_mitigation"
    );
    db.fail_answers(false).await;
    w.advance(3500);
    let (status, answer) = w.event(input).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "accepted_no_mitigation");
    assert_eq!(
        w.attack("unowned").await.unwrap().outcome,
        EventOutcome::NotOwned
    );
    let service = w.state.alerting.read().await;
    assert_eq!(
        service
            .lock_notified()
            .iter()
            .filter(|a| a.event_type == AlertEventType::NotOwned)
            .count(),
        1
    );
    assert!(w.rules().await.is_empty());
}

/// The first step fits exactly when the detector reports.
const LONG_PLAYBOOKS: &str = "
playbooks:
  - name: flood
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 7200}]
";

fn clock_playbooks(settings: &mut Settings) {
    settings.timers.max_ttl_seconds = 7200;
    settings.timers.open_attack_max_age_seconds.police = 3600;
    settings.timers.open_attack_max_age_seconds.discard = 3600;
    settings.quotas.max_active_per_customer = 100;
    settings.quotas.max_new_per_minute = 100;
}

fn old_ban(id: &str, victim: &str) -> Value {
    let mut body = ban_for(id, victim);
    // The report's timestamp is not the controller's first receipt.
    body["timestamp"] = json!("2020-01-01T00:00:00Z");
    body
}

/// A new tracked report's deadline is min(now + TTL, first receipt + age).
pub(super) async fn a_new_tracked_report_caps_its_deadline_at_the_action_age(db: Db) {
    #[derive(Debug)]
    struct Processing(ManualClock);
    impl crate::clock::Clock for Processing {
        fn now(&self) -> Timestamp {
            let at = self.0.now();
            self.0.advance(SignedDuration::from_millis(250));
            at
        }
    }
    let mut w = World::with_playbooks(&db, LONG_PLAYBOOKS, |settings| {
        clock_playbooks(settings);
        settings.timers.open_attack_max_age_seconds.police = 7200;
    });
    let start = w.clock.now();
    w.state = w
        .state
        .with_clock(Arc::new(Processing(ManualClock::new(start))))
        .unwrap();
    let (status, answer) = w.event(old_ban("capped", "203.0.113.31")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "accepted", "{answer}");
    let attack = w.attack("capped").await.unwrap();
    assert_eq!(attack.ingested_at, start);
    let rules = w.rules().await;
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].victim_ip, "203.0.113.31");
    assert!(rules[0].created_at > start);
    assert_eq!(
        rules[0].expires_at,
        start + SignedDuration::from_secs(7200),
        "a new tracked rule must stop at its action age"
    );
}

/// A known recoverable retry compares now + TTL with the stored first receipt
/// plus the action age. The exact boundary is accepted; one microsecond later
/// is a guardrail rejection that changes no rule or speaker call.
pub(super) async fn a_recoverable_retry_is_accepted_at_the_limit_and_refused_one_microsecond_after(
    db: Db,
) {
    let w = World::new(&db, |settings| {
        settings.timers.open_attack_max_age_seconds.police = 3600;
        settings.timers.open_attack_max_age_seconds.discard = 3600;
        settings.quotas.max_active_per_customer = 100;
        settings.quotas.max_new_per_minute = 100;
    });
    let age = SignedDuration::from_secs(3600);
    let ttl = SignedDuration::from_secs(120);
    let start = w.clock.now();
    let exact = old_ban("retry-exact", "203.0.113.31");
    let late = old_ban("retry-late", "203.0.113.32");
    db.fail_bans(true).await;
    let (status, _) = w.event(exact.clone()).await;
    assert!(status.is_server_error(), "{status}");
    let (status, _) = w.event(late.clone()).await;
    assert!(status.is_server_error(), "{status}");
    db.fail_bans(false).await;
    assert!(w.rules().await.is_empty());
    let first_exact = w.attack("retry-exact").await.unwrap();
    let first_late = w.attack("retry-late").await.unwrap();
    assert_eq!(first_exact.ingested_at, start);
    assert_eq!(first_late.ingested_at, start);

    // Exactly at the age limit: accepted and ending at the limit.
    w.clock.set(first_exact.ingested_at + age - ttl);
    let (status, answer) = w.event(exact).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "accepted", "{answer}");
    let rules = w.rules().await;
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert_eq!(rules[0].victim_ip, "203.0.113.31");
    assert_eq!(rules[0].expires_at, first_exact.ingested_at + age);

    // One microsecond past the limit: refused, never truncated. An existing
    // rule of the same scope stays exactly as it was.
    let late_at = first_late.ingested_at + age - ttl + SignedDuration::from_micros(1);
    w.clock.set(late_at);
    let (status, answer) = w.event(ban_for("warm", "203.0.113.32")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let before = w.rules().await;
    let calls = w.speaker.inner.mutation_calls();
    let events = w
        .state
        .repo
        .list_events_filtered(&everything())
        .await
        .unwrap();
    let (status, answer) = w.event(late).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["code"], "attack_age_exceeded", "{answer}");
    assert_eq!(w.rules().await, before, "a refused retry mutated a rule");
    assert_eq!(w.speaker.inner.mutation_calls(), calls);
    let after = w
        .state
        .repo
        .list_events_filtered(&everything())
        .await
        .unwrap();
    assert_eq!(after.len(), events.len(), "a refused retry stored an event");
    let refused = w.attack("retry-late").await.unwrap();
    assert_eq!(refused.ingested_at, first_late.ingested_at);
    assert_eq!(refused.ended_by, None);
    assert_eq!(refused.rules_live, 0);
    assert_eq!(refused.rules_linked, 0);
}

pub(super) async fn the_shorter_discard_age_stops_a_retry_before_either_rule(db: Db) {
    let w = World::new(&db, |_| {});
    let input = pair("short");
    db.fail_bans(true).await;
    assert!(w.event(input.clone()).await.0.is_server_error());
    db.fail_bans(false).await;
    let calls = w.speaker.inner.mutation_calls();
    w.advance(3600 - 300 + 1);
    let (status, answer) = w.event(input.clone()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["code"], "attack_age_exceeded");
    assert!(answer["error"].as_str().unwrap().contains("discard"));
    assert!(w.rules().await.is_empty());
    assert_eq!(w.speaker.inner.mutation_calls(), calls);
    let (status, duplicate) = w.event(input).await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");
    assert_eq!(duplicate["event_outcome"]["outcome"], "guardrail_rejected");
}

async fn interrupt(db: &Db, w: &World, input: &Value) {
    db.fail_bans(true).await;
    assert!(w.event(input.clone()).await.0.is_server_error());
    db.fail_bans(false).await;
}

pub(super) async fn a_retry_checks_both_rules_once_before_the_first_write(db: Db) {
    let w = World::new(&db, clock_playbooks);
    let exact = pair("exact");
    let mut late = pair("late");
    late["victim_ip"] = json!("203.0.113.31");
    let limit = w.clock.now() + SignedDuration::from_secs(3600);
    interrupt(&db, &w, &exact).await;
    interrupt(&db, &w, &late).await;
    w.advance(3300);
    w.speaker.block_flowspec_adds.store(true, SeqCst);
    let delay = async {
        w.speaker.flowspec_add_entered.notified().await;
        w.clock.advance(SignedDuration::from_micros(1));
        w.speaker.release_flowspec_add.notify_one();
    };
    let (status, answer) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(w.event(exact), delay).0
    })
    .await
    .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let rules = w.rules().await;
    assert_eq!(rules.len(), 2, "{answer}");
    assert!(rules.iter().all(|rule| rule.expires_at == limit));
    let calls = w.speaker.inner.mutation_calls();
    let (status, answer) = w.event(late).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["code"], "attack_age_exceeded");
    assert_eq!(w.rules().await, rules);
    assert_eq!(w.speaker.inner.mutation_calls(), calls);
    assert_eq!(w.attack("late").await.unwrap().rules_linked, 0);
}

const OWNERS: &str = "
playbooks:
  - name: discard
    match: {vector: udp_amplification, min_bps: 1000}
    steps:
      - ttl_seconds: 300
        rules:
          - {match: {src_ports: [53]}, action: discard}
  - name: police
    match: {vector: udp_amplification}
    steps:
      - ttl_seconds: 300
        rules:
          - {match: {src_ports: [123]}, action: police, rate_bps: 1000000}
          - {match: {src_ports: [53]}, action: police, rate_bps: 1000000}
";

fn discard(id: &str) -> Value {
    let mut body = pair(id);
    body["bps"] = json!(2000);
    body
}

pub(super) async fn a_retry_extends_police_even_when_discard_would_be_too_old(db: Db) {
    let w = World::with_playbooks(&db, OWNERS, |_| {});
    let retry = discard("retry");
    interrupt(&db, &w, &retry).await;
    w.advance(3601);
    assert_eq!(w.event(pair("owner")).await.0, StatusCode::ACCEPTED);
    let calls = w.speaker.inner.mutation_calls();
    w.advance(1);
    let (status, answer) = w.event(retry).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "extended");
    let rules = w.rules().await;
    let extended = rules
        .iter()
        .find(|r| r.expires_at == w.clock.now() + SignedDuration::from_secs(300))
        .unwrap();
    assert_eq!(extended.action_type, crate::domain::ActionType::Police);
    assert_eq!(w.speaker.inner.mutation_calls(), calls);
}

pub(super) async fn a_retry_checks_the_discard_owner_before_adding_a_police_sibling(db: Db) {
    let w = World::with_playbooks(&db, OWNERS, |_| {});
    let retry = pair("retry");
    interrupt(&db, &w, &retry).await;
    w.advance(3601);
    assert_eq!(w.event(discard("owner")).await.0, StatusCode::ACCEPTED);
    let rules = w.rules().await;
    let calls = w.speaker.inner.mutation_calls();
    w.advance(1);
    let (status, answer) = w.event(retry).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["code"], "attack_age_exceeded");
    assert_eq!(w.rules().await, rules);
    assert_eq!(w.speaker.inner.mutation_calls(), calls);
    assert_eq!(w.attack("retry").await.unwrap().rules_linked, 0);
}

/// Every ingest route refuses an aged recoverable ban with the age guardrail.
pub(super) async fn every_ingest_route_refuses_an_aged_recoverable_ban(db: Db) {
    let mut host: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/fastnetmon/outgoing-host-ban.json"
    ))
    .unwrap();
    host["ip"] = json!("203.0.113.33");
    host["attack_details"]["attack_uuid"] = json!("fastnetmon-age");
    host["attack_details"]["attack_detection_threshold_direction"] = json!("incoming");
    let routes = [
        ("/v1/events", old_ban("direct-age", "203.0.113.31")),
        (
            "/v1/events/batch",
            json!({"events": [old_ban("batch-age", "203.0.113.32")]}),
        ),
        ("/v1/signals/fastnetmon", host),
        (
            "/v1/signals/alertmanager",
            alertmanager("am-age", "firing", "203.0.113.34"),
        ),
        (
            "/v1/signals/webhook/hook",
            json!({"id": "hook-age", "ip": "203.0.113.35", "vector": "udp_flood",
                "action": "ban"}),
        ),
    ];
    for (path, body) in routes {
        let route_db = match &db {
            Db::Mock(_) => Db::mock(),
            Db::Postgres(pool) => {
                reset(pool).await;
                Db::Postgres(pool.clone())
            }
        };
        let w = World::new(&route_db, |settings| {
            clock_playbooks(settings);
            settings.timers.max_ttl_seconds = 1800;
            settings.correlation = correlation(&[FNM, "alertmanager", "hook"]);
            settings.correlation.webhook_adapters = vec![
                serde_json::from_value(json!({
                    "name": "hook", "enabled": true, "auth": {"type": "none"},
                    "fields": {"victim_ip": "$.ip", "vector": "$.vector",
                        "source_id": "$.id", "action": "$.action"}
                }))
                .unwrap(),
            ];
        });
        let start = w.clock.now();
        route_db.fail_bans(true).await;
        let (_, first) = w.call("POST", path, body.clone()).await;
        route_db.fail_bans(false).await;
        assert!(w.rules().await.is_empty(), "{path}: {first}");
        let events = w
            .state
            .repo
            .list_events_filtered(&everything())
            .await
            .unwrap();
        assert_eq!(events.len(), 1, "{path}: {first}");
        let receipt = events[0].ingested_at;
        assert_eq!(receipt, start, "{path}: {first}");

        w.clock.set(
            receipt + SignedDuration::from_secs(3600) - SignedDuration::from_secs(120)
                + SignedDuration::from_micros(1),
        );
        let calls = w.speaker.inner.mutation_calls();
        let (status, answer) = w.call("POST", path, body).await;
        let result = answer
            .get("results")
            .and_then(|results| results.get(0))
            .unwrap_or(&answer);
        assert_eq!(
            result["code"], "attack_age_exceeded",
            "{path}: {status} {answer}"
        );
        assert!(w.rules().await.is_empty(), "{path}: {answer}");
        assert_eq!(w.speaker.inner.mutation_calls(), calls, "{path}");
        let after = w
            .state
            .repo
            .list_events_filtered(&everything())
            .await
            .unwrap();
        assert_eq!(
            after.len(),
            1,
            "{path}: a refused retry stored another event"
        );
        assert_eq!(after[0].event_id, events[0].event_id, "{path}");
        assert_eq!(after[0].ingested_at, receipt, "{path}");
    }
}

/// With the source off, without an ID, and for a duplicate final event the age
/// guardrail does not apply and deadlines are not capped.
pub(super) async fn off_untracked_and_duplicate_reports_ignore_the_action_age(db: Db) {
    // Source off: no cap, and a failed retry past the age is accepted.
    let off = World::with_playbooks(&db, LONG_PLAYBOOKS, |settings| {
        clock_playbooks(settings);
        settings.correlation = correlation(&[]);
    });
    let off_start = off.clock.now();
    db.fail_bans(true).await;
    let (status, _) = off.event(old_ban("off-retry", "203.0.113.41")).await;
    assert!(status.is_server_error(), "{status}");
    db.fail_bans(false).await;
    assert!(off.rules().await.is_empty());
    let later = off_start + SignedDuration::from_secs(3601);
    off.clock.set(later);
    let (status, answer) = off.event(old_ban("off-retry", "203.0.113.41")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let rules = off.rules().await;
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert_eq!(rules[0].victim_ip, "203.0.113.41");
    assert_eq!(
        rules[0].expires_at,
        later + SignedDuration::from_secs(7200),
        "an untracked report keeps its full TTL"
    );

    // No ID while the source is on: untracked and not capped.
    let untracked = World::with_playbooks(&db, LONG_PLAYBOOKS, clock_playbooks);
    let untracked_start = untracked.clock.now();
    let mut no_id = old_ban("ignored", "203.0.113.42");
    no_id["event_id"] = Value::Null;
    let (status, answer) = untracked.event(no_id).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let rules = untracked.rules().await;
    let no_id_rule = rules
        .iter()
        .find(|rule| rule.victim_ip == "203.0.113.42")
        .unwrap();
    assert_eq!(
        no_id_rule.expires_at,
        untracked_start + SignedDuration::from_secs(7200),
        "a report without an ID keeps its full TTL"
    );

    // A duplicate final event is still a duplicate after the age.
    let (status, answer) = untracked.event(ban_for("dup", "203.0.113.43")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let before = untracked.rules().await;
    let calls = untracked.speaker.inner.mutation_calls();
    untracked
        .clock
        .set(untracked_start + SignedDuration::from_secs(3601));
    let (status, answer) = untracked.event(ban_for("dup", "203.0.113.43")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "duplicate_event", "{answer}");
    assert_eq!(untracked.rules().await, before);
    assert_eq!(untracked.speaker.inner.mutation_calls(), calls);
    let dup = untracked.attack("dup").await.unwrap();
    assert_eq!(dup.ingested_at, untracked_start);
    assert_eq!(dup.ended_by, None);
}
