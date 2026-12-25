use super::*;

async fn rule(w: &World, id: &str) -> Value {
    let uuid = w.attack(id).await.unwrap().event_id;
    let (status, answer) = w
        .call("GET", &format!("/v1/events/{uuid}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let rules = answer["attack"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1, "{answer}");
    rules[0].clone()
}

async fn blocked(w: &World, id: &str, why: &str) {
    let r = rule(w, id).await;
    assert_eq!(r["renewal_blocked_reason"], why, "{r}");
    assert_eq!(r["automatic_stop_at"], r["expires_at"]);
}

pub(super) async fn detail_explains_every_renewal_block(db: Db) {
    let w = World::new(&db, |s| s.timers.unban_hold_seconds = 100);
    assert_eq!(w.event(ban("first")).await.0, StatusCode::ACCEPTED);
    let original = w.rules().await.pop().unwrap();
    for op in ["pause", "resume"] {
        assert_eq!(
            w.call(
                "POST",
                &format!("/v1/automation/{op}"),
                json!({"reason":"maintenance"})
            )
            .await
            .0,
            StatusCode::OK
        );
        if op == "pause" {
            blocked(&w, "first", "paused").await;
        }
    }
    let entry = format!("{VICTIM}/32");
    db.exempt(&entry, true).await;
    blocked(&w, "first", "safelisted").await;
    db.exempt(&entry, false).await;
    let shorter = World::at(&db, w.clock.clone(), |s| {
        s.guardrails.max_lifetime_seconds = Some(90)
    });
    blocked(&shorter, "first", "limit_reached").await;
    let changed = World::with_playbooks(&db, &PLAYBOOKS.replace("5000000", "6000000"), |_| {});
    blocked(&changed, "first", "policy_changed").await;
    let off = World::at(&db, w.clock.clone(), |s| s.correlation = correlation(&[]));
    blocked(&off, "first", "no_renewing_attack").await;
    assert_eq!(
        w.event(ban_for("hold", "203.0.113.11")).await.0,
        StatusCode::ACCEPTED
    );
    let mut end = report("hold", "unban");
    end["victim_ip"] = json!("203.0.113.11");
    w.event(end).await;
    blocked(&w, "hold", "withdrawal_waiting").await;
    let bh = World::with_playbooks(
        &db,
        &PLAYBOOKS.replace("police, rate_bps: 5000000", "blackhole"),
        |s| {
            s.blackhole.enabled = true;
            s.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
            s.blackhole.detector_sources = vec![FNM.into()];
        },
    );
    assert_eq!(
        bh.event(ban_for("hole", "203.0.113.12")).await.0,
        StatusCode::ACCEPTED
    );
    blocked(&bh, "hole", "blackhole").await;
    let mut legacy = original;
    legacy.scope_hash = "legacy".into();
    match &db {
        Db::Mock(repo) => repo.update_mitigation(&legacy).await.unwrap(),
        Db::Postgres(pool) => {
            sqlx::query("UPDATE mitigations SET scope_hash='legacy' WHERE mitigation_id=$1")
                .bind(legacy.mitigation_id)
                .execute(pool)
                .await
                .unwrap();
        }
    }
    blocked(&w, "first", "ownership_conflict").await;
}

pub(super) async fn alternate_ipv6_owner_blocks_detail_and_warning(db: Db) {
    let w = World::new(&db, alerting);
    *w.state.inventory.write().await = Inventory::new(vec![crate::config::Customer {
        customer_id: "v6".into(),
        name: "IPv6".into(),
        prefixes: vec!["2001:db8::/48".into()],
        services: vec![],
    }]);
    assert_eq!(
        w.event(ban_for("v6", "2001:db8::1")).await.0,
        StatusCode::ACCEPTED
    );
    let mut other = w.rules().await.pop().unwrap();
    let first = other.mitigation_id;
    assert_eq!(other.match_criteria.dst_prefix, "2001:db8::1/128");
    let original = other.scope_hash;
    other.mitigation_id = Uuid::new_v4();
    other.match_criteria.dst_prefix = "2001:0DB8:0:0:0:0:0:1/128".into();
    other.scope_hash = other.match_criteria.scope_hash_for(other.action_type);
    assert_ne!(original, other.scope_hash);
    w.state.repo.insert_mitigation(&other).await.unwrap();
    w.advance(60);
    blocked(&w, "v6", "ownership_conflict").await;
    w.pass(&mut AttackWindow::default()).await;
    let alerts = w.attack_alerts().await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].mitigation_id, Some(first.to_string()));
    assert!(alerts[0].message.contains("ownership is in conflict"));
}

pub(super) async fn outlook_failure_skips_only_endings(db: Db) {
    let w = World::new(&db, |s| {
        alerting(s);
        s.guardrails.max_lifetime_seconds = Some(120);
    });
    let mut window = AttackWindow::default();
    w.event(ban("first")).await;
    w.advance(1);
    w.event(ban_for("second", "203.0.113.11")).await;
    w.advance(59);
    w.pass(&mut window).await;
    let first = w.attack_alerts().await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].victim_ip.as_deref(), Some(VICTIM));

    // Safelist reads fail for admission and outlook, not the open attack read.
    db.fail_bans(true).await;
    assert!(
        w.event(ban_for("unprotected", "203.0.113.12"))
            .await
            .0
            .is_server_error()
    );
    w.advance(1);
    w.pass(&mut window).await;
    let summary = w.attack_alerts().await;
    assert_eq!(summary.len(), 1, "{summary:?}");
    assert_eq!(summary[0].event_type, AlertEventType::AttackUnprotected);
    assert!(summary[0].message.contains("203.0.113.12"));

    db.fail_bans(false).await;
    w.pass(&mut window).await;
    let resumed = w.attack_alerts().await;
    assert_eq!(resumed.len(), 1, "{resumed:?}");
    assert_eq!(resumed[0].event_type, AlertEventType::AttackEnding);
    assert_eq!(resumed[0].victim_ip.as_deref(), Some("203.0.113.11"));
}

pub(super) async fn detail_reads_all_holders_without_a_lifecycle_lock(db: Db) {
    let w = World::new(&db, |s| s.mode = OperationMode::DryRun);
    w.event(ban("first")).await;
    w.advance(10);
    w.event(ban("last")).await;
    let before = w.rules().await;
    assert_eq!(
        w.call("GET", "/v1/events/not-a-uuid", Value::Null).await.0,
        StatusCode::BAD_REQUEST
    );
    let _guard = w.state.mitigation_lock.lock().await;
    let first = tokio::time::timeout(Duration::from_secs(5), rule(&w, "first"))
        .await
        .unwrap();
    assert_eq!(
        first["automatic_stop_at"],
        json!(w.clock.now() + SignedDuration::from_hours(6))
    );
    assert!(first.get("renewal_blocked_reason").is_none());
    let list = w.call("GET", "/v1/events", Value::Null).await.1;
    let r = &list["events"][0]["attack"]["rules"][0];
    assert_eq!(r["mitigation_id"], first["mitigation_id"]);
    assert!(r.get("automatic_stop_at").is_none() && r.get("renewal_blocked_reason").is_none());
    assert_eq!(w.rules().await, before);
    assert_eq!(
        w.call(
            "GET",
            &format!("/v1/events/{}", Uuid::new_v4()),
            Value::Null
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

pub(super) async fn detail_and_ending_follow_the_remaining_attack_type(db: Db) {
    let w = World::new(&db, |s| {
        alerting(s);
        s.guardrails.max_lifetime_seconds = Some(180);
    });
    renewal::transfer_tcp_rule(&w).await;
    let stored = w.rules().await.pop().unwrap();
    assert_eq!(stored.vector.as_str(), "syn_flood");
    let stop = stored.created_at + SignedDuration::from_secs(180);
    let detail = rule(&w, "ack_flood").await;
    assert_eq!(detail["mitigation_id"], json!(stored.mitigation_id));
    assert_eq!(detail["automatic_stop_at"], json!(stop));
    assert!(stop > stored.expires_at);
    assert!(detail.get("renewal_blocked_reason").is_none(), "{detail}");

    w.advance(90);
    w.pass(&mut AttackWindow::default()).await;
    let alerts = w.attack_alerts().await;
    assert_eq!(alerts.len(), 1);
    let warning = &alerts[0];
    assert_eq!(warning.event_type, AlertEventType::AttackEnding);
    assert_eq!(
        warning.mitigation_id,
        Some(stored.mitigation_id.to_string())
    );
    assert_eq!(warning.vector.as_deref(), Some("ack_flood"));
    assert!(
        warning.message.contains(&format!(
            "(ack_flood) at iad1: police, automatic stop {}",
            stop.strftime("%Y-%m-%d %H:%M:%S UTC")
        )),
        "{}",
        warning.message
    );
}

pub(super) async fn partial_refusal_and_ending_are_independent(db: Db) {
    let w = World::new(&db, |s| {
        alerting(s);
        s.quotas.max_active_per_customer = 1;
        s.guardrails.max_lifetime_seconds = Some(300);
    });
    w.event(pair("partial")).await;
    let attack = w.attack("partial").await.unwrap();
    assert_eq!((attack.rules_live, attack.rules_refused), (1, 1));
    let mut window = AttackWindow::default();
    w.advance(150);
    w.pass(&mut window).await;
    let warnings = w.attack_alerts().await;
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert_eq!(warnings[0].event_type, AlertEventType::AttackUnprotected);
    assert_eq!(warnings[1].event_type, AlertEventType::AttackEnding);
    w.pass(&mut window).await;
    assert!(w.attack_alerts().await.is_empty());
}

#[tokio::test]
async fn unprotected_only_filters_skip_outlook_and_keep_partial_and_unknown_alerts() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    for unknown in [false, true] {
        let db = Db::mock();
        let w = World::new(&db, |s| {
            alerting(s);
            s.alerting.events = vec![AlertEventType::AttackUnprotected];
            s.quotas.max_active_per_customer = 1;
            s.guardrails.max_lifetime_seconds = Some(600);
        });
        if unknown {
            db.fail_answers(true).await;
            w.event(ban("unknown")).await;
        } else {
            w.event(pair("partial")).await;
        }
        // An outlook read would fail. The legacy summary needs only the
        // original attack read, even in the last 15 minutes.
        let Db::Mock(repo) = &db else { unreachable!() };
        repo.fail_active_reads.store(true, SeqCst);
        w.pass(&mut AttackWindow::default()).await;
        let alerts = w.attack_alerts().await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].event_type, AlertEventType::AttackUnprotected);
        assert!(alerts[0].message.contains(if unknown {
            "check its live rules"
        } else {
            "some rules were refused"
        }));
    }
}

#[tokio::test(start_paused = true)]
async fn a_partial_attack_stays_told_across_a_pause_and_ending() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let w = World::new(&Db::mock(), |s| {
        alerting(s);
        s.quotas.max_active_per_customer = 1;
    });
    w.event(pair("partial")).await;
    let mut window = AttackWindow::default();
    w.pass(&mut window).await;
    assert_eq!(
        w.attack_alerts().await[0].event_type,
        AlertEventType::AttackUnprotected
    );
    w.advance(151);
    for op in ["pause", "resume"] {
        assert_eq!(
            w.call(
                "POST",
                &format!("/v1/automation/{op}"),
                json!({"reason":"maintenance"})
            )
            .await
            .0,
            StatusCode::OK
        );
        tokio::time::advance(Duration::from_secs(301)).await;
        w.pass(&mut window).await;
        let alerts = w.attack_alerts().await;
        if op == "pause" {
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0].event_type, AlertEventType::AttackEnding);
            assert!(alerts[0].message.contains("Automation is paused."));
        } else {
            assert!(alerts.is_empty(), "{alerts:?}");
        }
    }
}

#[tokio::test]
async fn even_unknown_rules_skip_the_outlook_before_the_last_fifteen_minutes() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let db = Db::mock();
    let w = World::with_playbooks(
        &db,
        &PLAYBOOKS.replace("ttl_seconds: 120", "ttl_seconds: 1800"),
        alerting,
    );
    assert_eq!(w.event(ban("far")).await.0, StatusCode::ACCEPTED);
    db.fail_bans(true).await;
    assert!(
        w.event(ban_for("loose", "203.0.113.11"))
            .await
            .0
            .is_server_error()
    );
    db.fail_bans(false).await;
    db.fail_answers(true).await;
    w.event(ban_for("unknown", "203.0.113.12")).await;
    assert_eq!(w.attack("unknown").await.unwrap().rules_live, 1);
    let Db::Mock(repo) = &db else { unreachable!() };
    repo.fail_active_reads.store(true, SeqCst);
    w.pass(&mut AttackWindow::default()).await;
    let alerts = w.attack_alerts().await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].event_type, AlertEventType::AttackUnprotected);
    assert!(alerts[0].message.contains("203.0.113.11"));
    assert!(alerts[0].message.contains("203.0.113.12"));
}

#[tokio::test]
async fn a_thousand_endings_leave_room_for_other_alerts() {
    use super::renewal_load::{all_rules, controller_on, seed_mock};
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let repo = Arc::new(MockRepository::new());
    let w = controller_on(&Db::Mock(repo.clone()), 60).await;
    seed_mock(&repo, &w, 1001, 60).await;
    let mut rules = all_rules(&w, 1001).await;
    let mut gone = rules.pop().unwrap();
    gone.expires_at = w.clock.now();
    repo.update_mitigation(&gone).await.unwrap();
    // Interleave two stops in reverse ID order so neither stop nor ID
    // ordering alone can pick the right eight.
    rules.sort_unstable_by_key(|r| r.mitigation_id);
    for rule in rules.iter_mut().rev().take(12) {
        rule.expires_at -= SignedDuration::from_secs(1);
        repo.update_mitigation(rule).await.unwrap();
    }
    rules.sort_unstable_by_key(|r| (r.expires_at, r.mitigation_id));
    assert_eq!(
        w.call(
            "POST",
            "/v1/automation/pause",
            json!({"reason":"maintenance"})
        )
        .await
        .0,
        StatusCode::OK
    );
    w.advance(16);
    let service = crate::alerting::AlertingService::new(serde_json::from_value(json!({"destinations":[{"type":"generic","url":"http://127.0.0.1:9", "operations":true}]})).unwrap());
    w.state.alerting.write().await.value = service.clone();
    let mut window = AttackWindow::default();
    for first in [0, 8] {
        w.pass(&mut window).await;
        let mut alerts = w.attack_alerts().await.into_iter();
        if first == 0 {
            assert_eq!(
                alerts.next().unwrap().event_type,
                AlertEventType::AttackUnprotected
            );
        }
        assert_eq!(alerts.len(), 8);
        for (alert, rule) in alerts.zip(&rules[first..]) {
            assert_eq!(alert.mitigation_id, Some(rule.mitigation_id.to_string()));
            assert!(
                alert
                    .message
                    .contains(&format!("{} more rules", 992 - first)),
                "{}",
                alert.message
            );
        }
        for kind in [
            AlertEventType::MitigationCreated,
            AlertEventType::OperationsDegraded,
        ] {
            let mut alert = Alert::test_alert();
            alert.event_type = kind;
            assert!(service.notify(alert));
        }
    }
}

fn owner(id: &str, prefix: &str) -> crate::config::Customer {
    crate::config::Customer {
        customer_id: id.into(),
        name: id.into(),
        prefixes: vec![prefix.into()],
        services: vec![],
    }
}

fn endings_here(alerts: &[Alert]) -> Vec<&Alert> {
    alerts
        .iter()
        .filter(|alert| alert.event_type == AlertEventType::AttackEnding)
        .collect()
}

fn unprotected_here(alerts: &[Alert]) -> Vec<&Alert> {
    alerts
        .iter()
        .filter(|alert| alert.event_type == AlertEventType::AttackUnprotected)
        .collect()
}

pub(super) async fn a_host_owner_change_warns_before_stop_and_recovers_under_the_new_owner(db: Db) {
    let w = World::new(&db, alerting);
    *w.state.inventory.write().await = Inventory::new(vec![owner("owner-a", "203.0.113.0/24")]);
    let victim = "203.0.113.200";
    let (status, answer) = w.event(ban_for("once", victim)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let before = w.rules().await;
    assert_eq!(before.len(), 1);
    let original_id = before[0].mitigation_id;
    assert_eq!(before[0].customer_id.as_deref(), Some("owner-a"));
    assert_eq!(w.speaker.inner.announced_count().await, 1);
    assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 1);

    // A more specific customer now owns the host.
    *w.state.inventory.write().await = Inventory::new(vec![
        owner("owner-a", "203.0.113.0/24"),
        owner("owner-b", "203.0.113.128/25"),
    ]);
    crate::scheduler::ReconciliationLoop::new(
        w.state.repo.clone(),
        w.state.announcer.clone(),
        30,
        w.state.is_dry_run(),
        w.state.fence.clone(),
    )
    .with_app_state(w.state.clone())
    .sync_announcements()
    .await
    .unwrap();
    assert_eq!(w.rules().await, before);
    assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 1);
    let mut window = AttackWindow::default();
    w.pass(&mut window).await;
    assert!(w.attack_alerts().await.is_empty());
    assert_eq!(w.rules().await, before);
    assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 1);
    assert_eq!(w.speaker.inner.announced_count().await, 1);

    w.advance(60);
    assert_eq!(
        crate::scheduler::renewal::renew_due(&w.state, &w.turn())
            .await
            .unwrap(),
        0
    );
    assert_eq!(w.rules().await, before);
    assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 1);
    w.pass(&mut window).await;
    let alerts = w.attack_alerts().await;
    let warnings = endings_here(&alerts);
    assert_eq!(warnings.len(), 1, "{alerts:?}");
    assert!(
        warnings[0].message.contains(
            "Current policy no longer selects this rule. Check the playbook and inventory."
        ),
        "{}",
        warnings[0].message
    );
    assert!(
        warnings[0]
            .message
            .contains(&format!("Review rule {original_id}")),
        "{}",
        warnings[0].message
    );
    assert!(unprotected_here(&alerts).is_empty(), "{alerts:?}");
    let event_id = w.attack("once").await.unwrap().event_id;
    let (status, detail) = w
        .call("GET", &format!("/v1/events/{event_id}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["attack"]["rules"][0]["renewal_blocked_reason"],
        "policy_changed"
    );

    // The rule reaches its deadline; the open attack still has no rule.
    w.advance(60);
    w.sweep().await;
    assert!(w.rules().await.iter().all(|rule| !rule.is_active()));
    w.pass(&mut window).await;
    let alerts = w.attack_alerts().await;
    let open = unprotected_here(&alerts);
    assert_eq!(open.len(), 1, "{alerts:?}");
    assert!(open[0].message.contains(victim), "{}", open[0].message);
    let attack = w.attack("once").await.unwrap();
    assert_eq!(attack.ended_by, None);
    assert_eq!(attack.rules_live, 0);

    // The next report protects the host under the new owner.
    let (status, answer) = w.event(ban_for("again", victim)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let rules = w.rules().await;
    let active: Vec<_> = rules.iter().filter(|rule| rule.is_active()).collect();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].customer_id.as_deref(), Some("owner-b"));
    assert_ne!(active[0].mitigation_id, original_id);
    assert_eq!(w.speaker.inner.announced_count().await, 1);
    assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 2);
}

pub(super) async fn a_host_owner_change_keeps_unban_and_withdrawal_working(db: Db) {
    let w = World::new(&db, |_| {});
    *w.state.inventory.write().await = Inventory::new(vec![owner("owner-a", "203.0.113.0/24")]);
    let (status, answer) = w.event(ban_for("unban-me", "203.0.113.200")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let (status, answer) = w.event(ban_for("withdraw-me", "203.0.113.201")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let rules = w.rules().await;
    assert_eq!(rules.len(), 2);
    assert!(
        rules
            .iter()
            .all(|rule| rule.customer_id.as_deref() == Some("owner-a"))
    );
    assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 2);

    *w.state.inventory.write().await = Inventory::new(vec![
        owner("owner-a", "203.0.113.0/24"),
        owner("owner-b", "203.0.113.128/25"),
    ]);
    let mut end = report("unban-me", "unban");
    end["victim_ip"] = json!("203.0.113.200");
    let (status, answer) = w.event(end).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let rules = w.rules().await;
    let unbanned = rules
        .iter()
        .find(|rule| rule.victim_ip == "203.0.113.200")
        .unwrap();
    assert!(!unbanned.is_active());
    let target = rules
        .iter()
        .find(|rule| rule.victim_ip == "203.0.113.201" && rule.is_active())
        .expect("one active rule");
    assert_eq!(target.customer_id.as_deref(), Some("owner-a"));
    let path = format!("/v1/mitigations/{}/withdraw", target.mitigation_id);
    let (status, answer) = w
        .call("POST", &path, json!({"reason": "owner changed"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(w.rules().await.iter().all(|rule| !rule.is_active()));
    assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 2);
}

#[tokio::test]
async fn observe_trials_warn_for_no_rule() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let books = PLAYBOOKS.replace("name: flood", "name: flood\n    mode: observe");
    let w = World::with_playbooks(&Db::mock(), &books, alerting);
    let (status, body) = w.event(ban("trial")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(w.rules().await.is_empty());
    w.advance(60);
    w.pass(&mut AttackWindow::default()).await;
    assert!(w.attack_alerts().await.is_empty());
}

#[tokio::test]
async fn a_failed_outlook_or_lost_turn_sends_nothing_and_forgets_nothing() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let repo = Arc::new(MockRepository::new());
    let w = World::new(&Db::Mock(repo.clone()), |s| {
        alerting(s);
        s.guardrails.max_lifetime_seconds = Some(120);
    });
    let mut window = AttackWindow::default();
    w.event(ban("first")).await;
    w.advance(1);
    w.event(ban_for("second", "203.0.113.11")).await;
    w.advance(59);
    w.pass(&mut window).await;
    assert_eq!(w.attack_alerts().await.len(), 1);
    w.advance(1);
    let second = w.attack("second").await.unwrap().event_id;
    repo.fail_active_reads.store(true, SeqCst);
    assert!(
        w.call("GET", &format!("/v1/events/{second}"), Value::Null)
            .await
            .0
            .is_server_error()
    );
    w.pass(&mut window).await;
    assert!(w.attack_alerts().await.is_empty());
    repo.fail_active_reads.store(false, SeqCst);
    let pause = Arc::new(crate::db::MockPause::default());
    *repo.after_attack_read.lock().unwrap() = Some(pause.clone());
    let turn = w.turn();
    tokio::join!(pass(&w.state, &turn, &mut window), async {
        pause.entered.notified().await;
        w.state.fence.set(false);
        w.state.fence.set(true);
        pause.release.notify_one();
    });
    assert!(w.attack_alerts().await.is_empty());
    w.pass(&mut window).await;
    let more = w.attack_alerts().await;
    assert_eq!(more.len(), 1);
    assert_eq!(more[0].victim_ip.as_deref(), Some("203.0.113.11"));
}
