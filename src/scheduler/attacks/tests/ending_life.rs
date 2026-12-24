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
    at.strftime("%Y-%m-%d %H:%M:%S%.f UTC").to_string()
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
        alert.message.contains("stays open without a rule"),
        closes_at > stop
    );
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
