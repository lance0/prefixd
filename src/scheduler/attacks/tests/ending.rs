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
    let safe = World::at(&db, w.clock.clone(), |s| {
        s.safelist.prefixes.push(format!("{VICTIM}/32"))
    });
    blocked(&safe, "first", "safelisted").await;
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

pub(super) async fn detail_reads_all_holders_without_a_lifecycle_lock(db: Db) {
    let w = World::new(&db, |s| s.mode = OperationMode::DryRun);
    w.event(ban("first")).await;
    w.advance(10);
    w.event(ban("last")).await;
    let before = w.rules().await;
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

pub(super) async fn partial_refusal_never_duplicates_an_ending(db: Db) {
    let w = World::new(&db, |s| {
        alerting(s);
        s.quotas.max_active_per_customer = 1;
        s.guardrails.max_lifetime_seconds = Some(600);
    });
    w.event(pair("partial")).await;
    let attack = w.attack("partial").await.unwrap();
    assert_eq!((attack.rules_live, attack.rules_refused), (1, 1));
    let mut window = AttackWindow::default();
    w.pass(&mut window).await;
    let warnings = w.attack_alerts().await;
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].event_type, AlertEventType::AttackEnding);
    w.pass(&mut window).await;
    assert!(w.attack_alerts().await.is_empty());
    w.advance(301);
    w.pass(&mut window).await;
    let loss = w.attack_alerts().await;
    assert_eq!(loss.len(), 1);
    assert_eq!(loss[0].event_type, AlertEventType::AttackUnprotected);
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
        s.guardrails.max_lifetime_seconds = Some(600);
    });
    let mut window = AttackWindow::default();
    w.event(ban("first")).await;
    w.pass(&mut window).await;
    assert_eq!(w.attack_alerts().await.len(), 1);
    w.event(ban_for("second", "203.0.113.11")).await;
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
