//! Compare the event detail, scheduler deadlines and warnings on one clock.
use super::*;
use crate::alerting::{Alert, AlertEventType};
use crate::scheduler::renewal::renew_due;

fn flood(ttl: u32) -> String {
    format!(
        "playbooks:
  - name: flood
    match: {{vector: udp_flood}}
    steps: [{{action: police, rate_bps: 5000000, ttl_seconds: {ttl}}}]"
    )
}

fn drop(ttl: u32) -> String {
    format!(
        "playbooks:
  - name: drop
    match: {{vector: udp_flood}}
    steps: [{{action: discard, ttl_seconds: {ttl}}}]"
    )
}

fn hole(ttl: u32) -> String {
    format!(
        "playbooks:
  - name: hole
    match: {{vector: udp_flood}}
    steps: [{{action: blackhole, ttl_seconds: {ttl}}}]"
    )
}

fn blackhole(settings: &mut Settings) {
    alerting(settings);
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    settings.blackhole.detector_sources = vec![FNM.into()];
}

async fn admit(w: &World, body: Value) {
    let (status, answer) = w.event(body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
}

async fn renew(w: &World) -> usize {
    renew_due(&w.state, &w.turn()).await.unwrap()
}

/// The one event detail and its attack, as the API returns it.
async fn detail(w: &World, id: &str) -> Value {
    let event_id = w.attack(id).await.unwrap().event_id;
    let (status, body) = w
        .call("GET", &format!("/v1/events/{event_id}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

/// The automatic stop of the one live rule in an event detail.
async fn stop_at(w: &World, id: &str) -> Value {
    let body = detail(w, id).await;
    let rules = body["attack"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1, "{body}");
    rules[0]["automatic_stop_at"].clone()
}

fn endings(alerts: &[Alert]) -> Vec<&Alert> {
    alerts
        .iter()
        .filter(|a| a.event_type == AlertEventType::AttackEnding)
        .collect()
}

fn unprotected(alerts: &[Alert]) -> Vec<&Alert> {
    alerts
        .iter()
        .filter(|a| a.event_type == AlertEventType::AttackUnprotected)
        .collect()
}

fn utc(at: Timestamp) -> String {
    at.strftime("%Y-%m-%d %H:%M:%S UTC").to_string()
}

fn check_warning(alert: &Alert, stop: Timestamp, closes_at: Timestamp, action: &str) {
    assert_eq!(alert.action_type.as_deref(), Some(action));
    assert!(
        alert
            .message
            .contains(&format!("automatic stop {}", utc(stop))),
        "{}",
        alert.message
    );
    assert!(
        alert
            .message
            .contains(&format!("closes at {}", utc(closes_at)))
    );
    assert_eq!(
        alert.message.contains("sends no further alert"),
        closes_at <= stop
    );
    assert_eq!(
        alert.message.contains("stays open without this rule"),
        closes_at > stop
    );
}
/// Exercise the operation advertised in the warning, including the cases
/// where admission must wait until the original owner has gone.
#[tokio::test]
async fn the_operator_can_follow_each_warning_through_the_api() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    for case in [
        "final",
        "age",
        "lifetime",
        "reduced lifetime",
        "simulation",
        "blackhole",
        "withdrawal_waiting",
        "paused",
        "safelisted",
        "ownership_conflict",
        "policy_changed",
        "no_renewing_attack",
    ] {
        let db = Db::mock();
        let books = if case == "blackhole" {
            hole(120)
        } else {
            flood(120)
        };
        let configure = |s: &mut Settings| {
            alerting(s);
            match case {
                "blackhole" => blackhole(s),
                "simulation" => {
                    s.mode = OperationMode::DryRun;
                    s.timers.open_attack_max_age_seconds.police = 120;
                }
                "withdrawal_waiting" => s.timers.unban_hold_seconds = 100,
                "lifetime" => s.guardrails.max_lifetime_seconds = Some(120),
                "final" => s.timers.open_attack_max_age_seconds.police = 120,
                _ => (),
            }
        };
        let w = World::with_playbooks(&db, &books, configure);
        if case == "no_renewing_attack" {
            db.fail_answers(true).await;
            w.event(ban("live")).await;
        } else {
            admit(&w, ban("live")).await;
        }
        let mut rule = w.rules().await.pop().unwrap();
        let id = rule.mitigation_id;
        let path = format!("/v1/mitigations/{id}");
        match case {
            "withdrawal_waiting" => {
                // A rule inherited from before shared holders vetoed deferral.
                rule.deferred_by = Some(crate::domain::DeferredUnban {
                    operation_id: Uuid::new_v4(),
                    event_id: Uuid::new_v4(),
                    source: FNM.into(),
                    actor_type: "detector".into(),
                    actor: FNM.into(),
                    reason: "unban".into(),
                    deferred_at: w.clock.now(),
                });
                let Db::Mock(repo) = &db else { unreachable!() };
                repo.update_mitigation(&rule).await.unwrap();
            }
            "paused" => assert_eq!(
                w.call(
                    "POST",
                    "/v1/automation/pause",
                    json!({"reason":"maintenance"})
                )
                .await
                .0,
                StatusCode::OK
            ),
            "ownership_conflict" => {
                rule.scope_hash = "legacy".into();
                let Db::Mock(repo) = &db else { unreachable!() };
                repo.update_mitigation(&rule).await.unwrap();
            }
            _ => (),
        }
        let w = match case {
            "age" | "reduced lifetime" | "safelisted" => World::at(&db, w.clock.clone(), |s| {
                alerting(s);
                match case {
                    "age" => s.timers.open_attack_max_age_seconds.police = 90,
                    "reduced lifetime" => s.guardrails.max_lifetime_seconds = Some(90),
                    "safelisted" => s.safelist.prefixes.push(format!("{VICTIM}/32")),
                    _ => (),
                }
            }),
            _ => w,
        };
        if case == "policy_changed" {
            w.state.playbooks.write().await.value =
                Playbooks::from_yaml(&flood(120).replace("5000000", "6000000")).unwrap();
        }
        w.advance(60);
        // An unanswered ban is visible in detail only after the pass has
        // observed it outside the admission lock.
        w.pass(&mut AttackWindow::default()).await;
        let response = detail(&w, "live").await;
        let reason = &response["attack"]["rules"][0]["renewal_blocked_reason"];
        match case {
            "final" | "simulation" | "lifetime" => assert!(reason.is_null(), "{case}: {response}"),
            "age" | "reduced lifetime" => assert_eq!(reason, "limit_reached"),
            _ => assert_eq!(reason, case),
        }
        let all = w.attack_alerts().await;
        let alerts = endings(&all);
        assert_eq!(alerts.len(), 1, "{case}: {alerts:?}");
        let message = &alerts[0].message;
        assert!(message.contains(&id.to_string()), "{case}: {message}");
        let (status, current) = w.call("GET", &path, Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{case}: {current}");
        assert_eq!(current["status"], "active", "{case}");
        let extend = async || {
            w.call(
                "POST",
                &format!("{path}/extend"),
                json!({"reason":"attack continues", "ttl_seconds":600}),
            )
            .await
        };
        match case {
            "final" | "age" | "withdrawal_waiting" | "no_renewing_attack" => {
                assert!(
                    message.contains(&format!("extend rule {id}")),
                    "{case}: {message}"
                );
                let (status, result) = extend().await;
                assert_eq!(status, StatusCode::OK, "{case}: {result}");
                assert_eq!(result["extended"], true);
                assert_eq!(result["mitigation"]["mitigation_id"], json!(id));
                assert!(w.rules().await[0].deferred_by.is_none());
            }
            "paused" => {
                assert!(message.contains("Resume automation"));
                assert_eq!(
                    w.call(
                        "POST",
                        "/v1/automation/resume",
                        json!({"reason":"reviewed"})
                    )
                    .await
                    .0,
                    StatusCode::OK
                );
                assert_eq!(renew(&w).await, 1);
            }
            "safelisted" | "ownership_conflict" | "policy_changed" => {
                assert!(message.contains(&format!("Review rule {id}")));
                assert_eq!(current["mitigation_id"], json!(id));
                if case == "safelisted" {
                    assert_eq!(extend().await.0, StatusCode::UNPROCESSABLE_ENTITY);
                }
            }
            "simulation" => {
                assert!(message.contains("simulation and cannot be extended"));
                assert_eq!(extend().await.0, StatusCode::CONFLICT);
                assert_eq!(w.speaker.inner.mutation_calls(), 0);
            }
            "lifetime" | "reduced lifetime" | "blackhole" => {
                let bh = case == "blackhole";
                assert!(message.contains("is withdrawn"), "{case}: {message}");
                assert!(!message.contains("extend rule"));
                assert_eq!(
                    extend().await.0,
                    if bh {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::UNPROCESSABLE_ENTITY
                    }
                );
                let request = if bh {
                    json!({"action":"blackhole", "victim_ip":VICTIM, "confirm_victim_ip":VICTIM, "ttl_seconds":60, "reason":"attack continues"})
                } else {
                    json!({"action":"police", "victim_ip":VICTIM, "protocol":"udp", "rate_bps":5000000, "ttl_seconds":60, "reason":"attack continues"})
                };
                assert_eq!(
                    w.call("POST", "/v1/mitigations", request.clone()).await.0,
                    StatusCode::CONFLICT,
                    "{case}"
                );
                w.advance(60);
                w.sweep().await;
                let (status, saved) = w.call("POST", "/v1/mitigations", request).await;
                assert!(status.is_success(), "{case}: {status} {saved}");
                assert!(saved["mitigation_id"].is_string(), "{saved}");
                assert_ne!(saved["mitigation_id"], json!(id));
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn a_lost_unban_warns_once_at_five_forty_five_and_ends_by_max_age() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::new(&db, alerting);
    let start = w.clock.now();
    admit(&w, ban("lost")).await;
    let stop = start + SignedDuration::from_secs(21_600);
    let mut window = AttackWindow::default();
    let mut seen = Vec::new();
    for _ in 1..=344 {
        w.advance(60);
        assert_eq!(renew(&w).await, 1);
    }
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert!(endings(&seen).is_empty(), "too early at 5:44");

    w.advance(60);
    assert_eq!(renew(&w).await, 1);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    let end = endings(&seen);
    assert_eq!(end.len(), 1);
    assert_eq!(end[0].title, "Mitigation Ending");
    check_warning(end[0], stop, stop, "police");
    assert!(unprotected(&seen).is_empty());

    // The last deadline is 6:00, reached at 5:58 and kept through 5:59.
    for _ in 0..13 {
        w.advance(60);
        assert_eq!(renew(&w).await, 1);
    }
    assert_eq!(w.clock.now(), start + SignedDuration::from_secs(21_480));
    assert_eq!(w.rules().await[0].expires_at, stop);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert_eq!(endings(&seen).len(), 1, "the same stop is not warned again");
    w.advance(60);
    assert_eq!(renew(&w).await, 0);
    assert_eq!(w.rules().await[0].expires_at, stop);

    w.advance(60);
    assert_eq!(renew(&w).await, 0);
    w.sweep().await;
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert_eq!(endings(&seen).len(), 1);
    assert!(
        unprotected(&seen).is_empty(),
        "age close sends no unprotected"
    );
    assert_eq!(
        w.attack("lost").await.unwrap().ended_by.as_deref(),
        Some("max_age")
    );
    assert!(w.open().await.is_empty());
    assert!(!w.rules().await[0].is_active());
}

#[tokio::test]
async fn a_blackhole_rule_warns_at_half_its_grant_and_not_after_an_unban() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::with_playbooks(&db, &hole(120), blackhole);
    let start = w.clock.now();
    admit(&w, ban("hole")).await;
    let stop = start + SignedDuration::from_secs(120);
    let closes_at = start + SignedDuration::from_secs(21_600);
    let body = detail(&w, "hole").await;
    let rule = &body["attack"]["rules"][0];
    assert_eq!(rule["action_type"], "blackhole");
    assert_eq!(rule["automatic_stop_at"], json!(stop));
    assert_eq!(rule["renewal_blocked_reason"], "blackhole");
    let mut window = AttackWindow::default();
    w.advance(59);
    w.pass(&mut window).await;
    assert!(
        endings(&w.attack_alerts().await).is_empty(),
        "59 s is early"
    );
    w.advance(1);
    w.pass(&mut window).await;
    let alerts = w.attack_alerts().await;
    let end = endings(&alerts);
    assert_eq!(end.len(), 1);
    check_warning(end[0], stop, closes_at, "blackhole");
    assert!(unprotected(&alerts).is_empty());
    assert_eq!(w.attack("hole").await.unwrap().ended_by, None);

    let w = World::with_playbooks(&Db::mock(), &hole(120), blackhole);
    admit(&w, ban("gone")).await;
    let mut window = AttackWindow::default();
    w.advance(50);
    let (status, answer) = w.event(report("gone", "unban")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    w.advance(10);
    w.sweep().await;
    w.pass(&mut window).await;
    let alerts = w.attack_alerts().await;
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[tokio::test]
async fn three_hundred_renewals_with_the_same_stop_warn_once() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::new(&db, |s| {
        alerting(s);
        s.timers.open_attack_max_age_seconds.police = 18_300;
        s.timers.open_attack_max_age_seconds.discard = 3600;
    });
    let start = w.clock.now();
    admit(&w, ban("same")).await;
    let stop = start + SignedDuration::from_secs(18_300);
    assert_eq!(stop_at(&w, "same").await, json!(stop));
    let mut window = AttackWindow::default();
    let mut seen = Vec::new();
    for minute in 1..=300u32 {
        w.advance(60);
        assert_eq!(renew(&w).await, 1, "renewal {minute}");
        if minute == 289 {
            w.pass(&mut window).await;
            seen.extend(w.attack_alerts().await);
            assert!(endings(&seen).is_empty(), "before 4:50");
        }
        if minute == 290 {
            w.pass(&mut window).await;
            seen.extend(w.attack_alerts().await);
            let end = endings(&seen);
            assert_eq!(end.len(), 1);
            check_warning(end[0], stop, stop, "police");
        }
    }
    assert_eq!(stop_at(&w, "same").await, json!(stop));
    w.advance(60);
    assert_eq!(renew(&w).await, 1);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert_eq!(endings(&seen).len(), 1, "no repeat after 300 moves");
}

#[tokio::test(start_paused = true)]
async fn unknown_holders_do_not_spend_the_six_hour_warning() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::with_playbooks(&db, &flood(1800), alerting);
    let mut window = AttackWindow::default();
    let start = w.clock.now();
    admit(&w, ban("known")).await;
    for tick in 1..=23 {
        w.advance(900);
        tokio::time::advance(Duration::from_secs(900)).await;
        if matches!(tick, 4 | 5) {
            let name = if tick == 4 { "unknown-b" } else { "unknown-c" };
            db.fail_answers(true).await;
            w.event(ban(name)).await;
            db.fail_answers(false).await;
            assert_eq!(
                w.attack(name).await.unwrap().coverage(),
                AttackCoverage::Unknown
            );
            assert_eq!(w.rules().await.len(), 1);
            assert_eq!(
                w.rules().await[0].expires_at,
                w.clock.now() + SignedDuration::from_secs(1800)
            );
        } else {
            renew(&w).await;
        }
        w.pass(&mut window).await;
        let alerts = w.attack_alerts().await;
        match tick {
            4 | 5 => {
                assert_eq!(alerts.len(), 1);
                assert_eq!(alerts[0].event_type, AlertEventType::AttackUnprotected);
                assert!(alerts[0].message.contains("check its live rules"));
            }
            23 => {
                assert_eq!(alerts.len(), 1);
                assert_eq!(alerts[0].event_type, AlertEventType::AttackEnding);
                assert!(
                    alerts[0]
                        .message
                        .contains(&utc(start + SignedDuration::from_hours(6)))
                );
            }
            _ => assert!(alerts.is_empty(), "tick {tick}: {alerts:?}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_partial_refusal_joins_an_already_warned_rule() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let w = World::new(&Db::mock(), |s| {
        alerting(s);
        s.quotas.max_active_per_customer = 1;
        s.guardrails.max_lifetime_seconds = Some(300);
    });
    w.event(pair("first")).await;
    w.advance(150);
    let mut window = AttackWindow::default();
    w.pass(&mut window).await;
    let first = w.attack_alerts().await;
    assert_eq!(endings(&first).len(), 1);
    w.state.playbooks.write().await.value =
        Playbooks::from_yaml(&PLAYBOOKS.replace("300", "150")).unwrap();
    w.event(pair("second")).await;
    let joined = w.attack("second").await.unwrap();
    assert_eq!((joined.rules_live, joined.rules_refused), (1, 1));
    assert_eq!(
        first.last().unwrap().mitigation_id,
        Some(joined.rules[0].mitigation_id.to_string())
    );
    tokio::time::advance(Duration::from_secs(301)).await;
    w.pass(&mut window).await;
    let alerts = w.attack_alerts().await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].event_type, AlertEventType::AttackUnprotected);
    assert!(alerts[0].message.starts_with("1 open attack at"));
    assert!(alerts[0].message.contains("some rules were refused"));
}

#[tokio::test]
async fn a_twenty_minute_last_step_warns_fifteen_minutes_before_stop() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let w = World::with_playbooks(&Db::mock(), &flood(1200), |s| {
        alerting(s);
        s.timers.open_attack_max_age_seconds.police = 3600;
    });
    let stop = w.clock.now() + SignedDuration::from_hours(1);
    admit(&w, ban("twenty")).await;
    for _ in 0..4 {
        w.advance(600);
        assert_eq!(renew(&w).await, 1);
    }
    assert_eq!(w.rules().await[0].expires_at, stop);
    let mut window = AttackWindow::default();
    w.advance(299);
    w.pass(&mut window).await;
    assert!(w.attack_alerts().await.is_empty());
    w.advance(1);
    w.pass(&mut window).await;
    let alerts = w.attack_alerts().await;
    assert_eq!(alerts.len(), 1);
    check_warning(&alerts[0], stop, stop, "police");
}

#[tokio::test]
async fn the_short_last_renewal_preserves_the_advertised_lifetime() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let w = World::with_playbooks(&Db::mock(), &flood(60), |s| {
        alerting(s);
        s.timers.min_ttl_seconds = 60;
        s.guardrails.max_lifetime_seconds = Some(190);
    });
    let start = w.clock.now();
    let stop = start + SignedDuration::from_secs(190);
    let mut window = AttackWindow::default();
    admit(&w, ban("capped")).await;
    assert_eq!(stop_at(&w, "capped").await, json!(stop));
    for deadline in [90, 120, 150, 180, 190] {
        w.advance(30);
        assert_eq!(renew(&w).await, 1);
        assert_eq!(
            w.rules().await[0].expires_at,
            start + SignedDuration::from_secs(deadline)
        );
        assert_eq!(stop_at(&w, "capped").await, json!(stop));
        w.pass(&mut window).await;
        let alerts = w.attack_alerts().await;
        if deadline == 180 {
            assert_eq!(alerts.len(), 1);
            assert!(alerts[0].message.contains(&utc(stop)));
        } else {
            assert!(alerts.is_empty(), "{deadline}: {alerts:?}");
        }
    }
    w.advance(40);
    w.sweep().await;
    assert!(!w.rules().await[0].is_active());
}

#[tokio::test]
async fn a_newer_attack_moves_the_warning_to_the_new_stop() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::with_playbooks(&db, &flood(1800), |s| {
        alerting(s);
        s.timers.open_attack_max_age_seconds.police = 3600;
    });
    let start = w.clock.now();
    admit(&w, ban("first")).await;
    let mut window = AttackWindow::default();
    let mut seen = Vec::new();
    for _ in 0..2 {
        w.advance(900);
        assert_eq!(renew(&w).await, 1);
    }
    w.advance(900);
    assert_eq!(renew(&w).await, 0);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    let old = start + SignedDuration::from_secs(3600);
    let end = endings(&seen);
    assert_eq!(end.len(), 1);
    check_warning(end[0], old, old, "police");

    let second = start + SignedDuration::from_secs(2700);
    let new = second + SignedDuration::from_secs(3600);
    admit(&w, ban("new")).await;
    assert_eq!(stop_at(&w, "new").await, json!(new));

    w.advance(900);
    assert_eq!(renew(&w).await, 1);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert_eq!(endings(&seen).len(), 1, "no warning before the new stop");
    w.advance(900);
    assert_eq!(renew(&w).await, 1);
    w.advance(899);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert_eq!(endings(&seen).len(), 1);
    w.advance(1);
    assert_eq!(renew(&w).await, 0);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    let end = endings(&seen);
    assert_eq!(end.len(), 2);
    check_warning(end[1], new, new, "police");
    assert_ne!(end[0].incident_id, end[1].incident_id);
}

#[tokio::test]
async fn a_restart_that_shortens_the_limit_warns_again_for_the_new_stop() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let aged = |s: &mut Settings| {
        alerting(s);
        s.timers.open_attack_max_age_seconds.police = 3600;
    };
    let w = World::new(&db, aged);
    let start = w.clock.now();
    admit(&w, ban("limit")).await;
    let mut window = AttackWindow::default();
    let mut seen = Vec::new();
    for _ in 0..45 {
        w.advance(60);
        assert_eq!(renew(&w).await, 1);
    }
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    let old = start + SignedDuration::from_secs(3600);
    let end = endings(&seen);
    assert_eq!(end.len(), 1);
    check_warning(end[0], old, old, "police");

    w.advance(1);
    let restarted = World::at(&db, w.clock.clone(), |s| {
        aged(s);
        s.guardrails.max_lifetime_seconds = Some(3500);
    });
    let new = start + SignedDuration::from_secs(3500);
    assert_eq!(stop_at(&restarted, "limit").await, json!(new));
    let mut window = AttackWindow::default();
    restarted.pass(&mut window).await;
    let more = restarted.attack_alerts().await;
    let end = endings(&more);
    assert_eq!(end.len(), 1);
    check_warning(end[0], new, old, "police");
    assert_ne!(end[0].incident_id, seen[0].incident_id);
}

#[tokio::test]
async fn a_reban_that_only_moves_updated_at_delays_the_warning() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::with_playbooks(&db, &hole(300), blackhole);
    let start = w.clock.now();
    admit(&w, ban("hole")).await;
    let first = w.rules().await[0].clone();
    assert_eq!(first.expires_at, start + SignedDuration::from_secs(300));
    assert_eq!(first.updated_at, start);
    let mut window = AttackWindow::default();
    w.advance(10);
    w.state.playbooks.write().await.value = Playbooks::from_yaml(&hole(120)).unwrap();
    admit(&w, ban("second")).await;
    let after = w.rules().await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].mitigation_id, first.mitigation_id);
    assert_eq!(
        after[0].expires_at, first.expires_at,
        "expiry must not move"
    );
    assert_eq!(after[0].updated_at, start + SignedDuration::from_secs(10));

    w.advance(140);
    w.pass(&mut window).await;
    assert!(endings(&w.attack_alerts().await).is_empty(), "old halfway");
    w.advance(4);
    w.pass(&mut window).await;
    assert!(
        endings(&w.attack_alerts().await).is_empty(),
        "one second early"
    );
    w.advance(1);
    w.pass(&mut window).await;
    let alerts = w.attack_alerts().await;
    let end = endings(&alerts);
    assert_eq!(end.len(), 1);
    assert!(
        end[0]
            .message
            .contains(&format!("automatic stop {}", utc(first.expires_at))),
        "{}",
        end[0].message
    );
}

#[tokio::test]
async fn the_advertised_stop_is_where_renewal_ends_the_rule() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::new(&db, |s| {
        alerting(s);
        s.timers.open_attack_max_age_seconds.police = 3600;
    });
    let start = w.clock.now();
    admit(&w, ban("api")).await;
    let stop = start + SignedDuration::from_secs(3600);
    assert_eq!(stop_at(&w, "api").await, json!(stop));
    let mut window = AttackWindow::default();
    let mut seen = Vec::new();
    for minute in 1..=59u32 {
        w.advance(60);
        let renewed = renew(&w).await;
        if minute <= 58 {
            assert_eq!(renewed, 1, "minute {minute}");
        } else {
            assert_eq!(renewed, 0, "no renewal past the stop");
        }
        if minute == 45 {
            w.pass(&mut window).await;
            seen.extend(w.attack_alerts().await);
            let end = endings(&seen);
            assert_eq!(end.len(), 1);
            check_warning(end[0], stop, stop, "police");
        }
    }
    assert_eq!(w.rules().await[0].expires_at, stop);
    assert_eq!(stop_at(&w, "api").await, json!(stop));
    w.advance(60);
    assert_eq!(renew(&w).await, 0);
    w.sweep().await;
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert_eq!(endings(&seen).len(), 1);
    assert!(unprotected(&seen).is_empty());
    assert_eq!(
        w.attack("api").await.unwrap().ended_by.as_deref(),
        Some("max_age")
    );
    assert!(!w.rules().await[0].is_active());
}

#[tokio::test]
async fn a_police_rule_of_six_hours_with_discard_seven_hours_alerts_unprotected_once() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::with_playbooks(&db, &flood(1800), |s| {
        alerting(s);
        s.timers.open_attack_max_age_seconds.discard = 25_200;
    });
    let start = w.clock.now();
    admit(&w, ban("outlives")).await;
    let stop = start + SignedDuration::from_secs(21_600);
    let closes_at = start + SignedDuration::from_secs(25_200);
    let mut window = AttackWindow::default();
    let mut seen = Vec::new();
    for _ in 0..22 {
        w.advance(900);
        assert_eq!(renew(&w).await, 1);
    }
    assert_eq!(w.clock.now(), start + SignedDuration::from_secs(19_800));
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert!(endings(&seen).is_empty(), "before 5:45");

    w.advance(900);
    assert_eq!(renew(&w).await, 0);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    let end = endings(&seen);
    assert_eq!(end.len(), 1);
    check_warning(end[0], stop, closes_at, "police");

    w.advance(900);
    w.sweep().await;
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert_eq!(endings(&seen).len(), 1);
    let open = unprotected(&seen);
    assert_eq!(open.len(), 1);
    assert!(open[0].message.starts_with("1 open attack at iad1"));
    assert_eq!(w.attack("outlives").await.unwrap().ended_by, None);
}

#[tokio::test]
async fn a_default_discard_rule_warns_at_forty_five_minutes_and_alerts_unprotected_at_one_hour() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::with_playbooks(&db, &drop(1800), alerting);
    let start = w.clock.now();
    let mut report = ban("drop");
    report["top_dst_ports"] = json!([53]);
    admit(&w, report).await;
    let stop = start + SignedDuration::from_secs(3600);
    let closes_at = start + SignedDuration::from_secs(21_600);
    let mut window = AttackWindow::default();
    let mut seen = Vec::new();
    w.advance(900);
    assert_eq!(renew(&w).await, 1);
    w.advance(900);
    assert_eq!(renew(&w).await, 1);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert!(endings(&seen).is_empty(), "at 30 min");

    w.advance(900);
    assert_eq!(renew(&w).await, 0);
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    let end = endings(&seen);
    assert_eq!(end.len(), 1);
    check_warning(end[0], stop, closes_at, "discard");

    w.advance(900);
    w.sweep().await;
    w.pass(&mut window).await;
    seen.extend(w.attack_alerts().await);
    assert_eq!(endings(&seen).len(), 1);
    let open = unprotected(&seen);
    assert_eq!(open.len(), 1);
    assert!(open[0].message.starts_with("1 open attack at iad1"));
    assert_eq!(w.attack("drop").await.unwrap().ended_by, None);
}
