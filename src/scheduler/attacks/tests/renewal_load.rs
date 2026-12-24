//! Synchronized deadlines, changing link sets and expiry priority (ADR 045 §5).
use super::renewal_ticks::scheduler;
use super::*;
use crate::domain::{MitigationStatus, WithdrawalRequest};
use crate::observability::metrics::METRICS_TEST_LOCK;
use crate::scheduler::renewal::{LOCK_HELD, renew_due};

async fn controller(pool: &PgPool, ttl: i32) -> World {
    let yaml = format!(
        "playbooks:
  - name: load
    match: {{vector: udp_flood}}
    steps: [{{action: police, rate_bps: 5000000, ttl_seconds: {ttl}}}]"
    );
    let w = World::with_playbooks(&Db::Postgres(pool.clone()), &yaml, |_| {});
    *w.state.inventory.write().await = Inventory::new(vec![crate::config::Customer {
        customer_id: "load".into(),
        name: "Load".into(),
        prefixes: vec!["2001:db8::/48".into()],
        services: vec![],
    }]);
    w
}

/// Copy the actual admission's complete rows, changing only identity, match
/// and deadline. Optional earlier rows have a stale rate but successful links:
/// taking a page before policy evaluation would starve every eligible rule.
async fn seed(pool: &PgPool, w: &World, count: i32, ttl: i32, skipped: i32) {
    let (status, answer) = w.event(ban_for("template", "2001:db8::1")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let mut rule = w.rules().await.pop().unwrap();
    let mut copies = Vec::new();
    for n in 0..count + skipped {
        let victim = format!("2001:db8::{:x}", n + 2);
        rule.match_criteria.dst_prefix = format!("{victim}/128");
        copies.push(json!({
            "victim_ip": victim, "mitigation_id": Uuid::new_v4(), "event_id": Uuid::new_v4(),
            "match_json": serde_json::to_string(&rule.match_criteria).unwrap(),
            "scope_hash": rule.match_criteria.scope_hash_for(rule.action_type), "skip": n < skipped,
        }));
    }
    sqlx::query("WITH rows AS MATERIALIZED (
        SELECT *, statement_timestamp() + make_interval(secs => $2::float8 / 2) AS deadline
        FROM jsonb_to_recordset($1) x(victim_ip text, mitigation_id uuid, event_id uuid,
                                      match_json text, scope_hash text, skip boolean)
    ), reports AS (
        INSERT INTO events SELECT (jsonb_populate_record(e, jsonb_build_object(
            'event_id', r.event_id, 'external_event_id', r.event_id::text, 'victim_ip', r.victim_ip,
            'outcome_mitigation_ids', ARRAY[r.mitigation_id]))).*
        FROM events e CROSS JOIN rows r WHERE e.event_id = $3
    )
    INSERT INTO mitigations SELECT (jsonb_populate_record(m, jsonb_build_object(
        'victim_ip', r.victim_ip, 'scope_hash', r.scope_hash, 'match_json', r.match_json,
        'mitigation_id', r.mitigation_id, 'triggering_event_id', r.event_id, 'last_event_id', r.event_id,
        'action_params_json', CASE WHEN r.skip THEN
            jsonb_set(m.action_params_json::jsonb, '{rate_bps}', '6000000')::text ELSE m.action_params_json END,
        'expires_at', CASE WHEN r.skip THEN r.deadline - interval '1 second' ELSE r.deadline END))).*
    FROM mitigations m CROSS JOIN rows r WHERE m.mitigation_id = $4")
        .bind(Value::Array(copies)).bind(f64::from(ttl)).bind(rule.triggering_event_id)
        .bind(rule.mitigation_id).execute(pool).await.unwrap();
    // Leave the template out of the workload, including on a slow host.
    sqlx::query("UPDATE mitigations SET expires_at = clock_timestamp() + interval '1 hour' WHERE mitigation_id = $1")
        .bind(rule.mitigation_id).execute(pool).await.unwrap();
}

async fn measure(w: &World, expected: usize) -> (Duration, Option<Duration>) {
    let turn = w.turn();
    let (result, held, elapsed) = LOCK_HELD
        .scope(std::cell::Cell::new(None), async {
            let start = std::time::Instant::now();
            let result = renew_due(&w.state, &turn).await;
            (
                result,
                LOCK_HELD.with(std::cell::Cell::get),
                start.elapsed(),
            )
        })
        .await;
    println!("due={expected} attempt={elapsed:?} lifecycle={held:?} result={result:?}");
    assert_eq!(result.unwrap(), expected);
    (elapsed, held)
}

#[tokio::test]
async fn postgres_twenty_thousand_open_attacks_with_zero_then_one_hundred_due() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let version: String = sqlx::query_scalar("SHOW server_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    println!(
        "PostgreSQL {version}, debug assertions: {}",
        cfg!(debug_assertions)
    );
    let w = controller(&pool, 60).await;
    seed(&pool, &w, 999, 60, 0).await;
    // Exactly twenty successful open bans per rule, including the template.
    Db::sql(
        &pool,
        "INSERT INTO events
        SELECT (jsonb_populate_record(e, jsonb_build_object(
            'event_id', gen_random_uuid(), 'external_event_id', e.external_event_id || '-' || n))).*
        FROM events e CROSS JOIN generate_series(1,19) n;
        UPDATE mitigations SET expires_at = statement_timestamp() + interval '60 seconds';
        ANALYZE events; ANALYZE mitigations",
    )
    .await;
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(DISTINCT outcome_mitigation_ids[1])
        FROM events WHERE attack_mode='enforced' AND ban_admission_pop=$1 AND outcome='mitigated'",
    )
    .bind(&w.state.settings.pop)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(counts, (20_000, 1_000));

    // Neither a busy ban nor a locked events table may delay an idle check.
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let guard = w.state.mitigation_lock.lock().await;
    let (_, held) = measure(&w, 0).await;
    assert_eq!(held, None);
    drop(guard);
    barrier.rollback().await.unwrap();

    Db::sql(&pool, "UPDATE mitigations SET expires_at = statement_timestamp() + interval '30 seconds'
        WHERE mitigation_id IN (SELECT mitigation_id FROM mitigations ORDER BY mitigation_id LIMIT 100)").await;
    let (attempt, held) = measure(&w, 100).await;
    assert!(attempt < Duration::from_millis(500), "attempt: {attempt:?}");
    assert!(
        held.unwrap() < Duration::from_millis(300),
        "lifecycle: {held:?}"
    );
}

#[tokio::test]
async fn postgres_a_locked_rule_is_skipped_without_waiting_and_renews_next_tick() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let w = controller(&pool, 60).await;
    seed(&pool, &w, 100, 60, 0).await;
    let mut barrier = pool.begin().await.unwrap();
    let id: Uuid = sqlx::query_scalar(
        "SELECT mitigation_id FROM mitigations ORDER BY expires_at LIMIT 1 FOR UPDATE",
    )
    .fetch_one(&mut *barrier)
    .await
    .unwrap();
    let held = w.state.repo.get_mitigation(id).await.unwrap().unwrap();
    let (attempt, _) = measure(&w, 99).await;
    assert!(attempt < Duration::from_millis(500), "attempt: {attempt:?}");
    assert_eq!(
        w.state
            .repo
            .get_mitigation(held.mitigation_id)
            .await
            .unwrap(),
        Some(held.clone())
    );
    let changed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mitigations WHERE updated_at > created_at AND mitigation_id <> $1",
    )
    .bind(held.mitigation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(changed, 99);
    barrier.rollback().await.unwrap();
    assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 1);
    let renewed = w
        .state
        .repo
        .get_mitigation(held.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert!(renewed.expires_at > held.expires_at && renewed.updated_at > held.updated_at);
}

#[tokio::test]
async fn a_half_second_first_read_still_renews_one_hundred_rules() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let w = controller(&pool, 60).await;
    seed(&pool, &w, 100, 60, 0).await;
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let (elapsed, _) = while_waiting(
        &pool,
        "WITH timing AS MATERIALIZED%",
        measure(&w, 100),
        async {
            // Start the delay only once PostgreSQL reports the first read waiting.
            sqlx::query("SELECT pg_sleep(0.5)")
                .execute(&mut *barrier)
                .await
                .unwrap();
            barrier.rollback().await.unwrap();
        },
    )
    .await;
    assert!(elapsed >= Duration::from_millis(500));
}

#[tokio::test]
async fn a_blocked_decision_releases_reload_and_new_ban() {
    use super::renewal_races::{DECISION, ON_UPDATE, block};
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let dir = config_dir();
    write_sources(&dir, &[FNM, "alertmanager"]);
    let w = World::in_dir(
        &Db::Postgres(pool.clone()),
        Arc::new(ManualClock::new(now() - SignedDuration::from_secs(90))),
        dir.path().into(),
        |_| {},
    );
    assert_eq!(w.event(ban("due")).await.0, StatusCode::ACCEPTED);
    w.advance(90);
    let barrier = block(&pool, ON_UPDATE).await;
    let turn = w.turn();
    let writer = renew_due(&w.state, &turn);
    tokio::pin!(writer);
    tokio::select! {
        result = &mut writer => panic!("decision never blocked: {result:?}"),
        _ = lock_waiter(&pool, DECISION) => {}
    }
    assert!(w.state.mitigation_lock.try_lock().is_err());
    let start = std::time::Instant::now();
    let (failed, reload, ban) = tokio::join!(
        &mut writer,
        async {
            let (status, answer) = w.call("POST", "/v1/config/reload", json!({})).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            start.elapsed()
        },
        async {
            let (status, answer) = w.event(ban_for("new", "203.0.113.11")).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
            start.elapsed()
        }
    );
    barrier.rollback().await.unwrap();
    assert!(failed.is_err());
    println!("blocked decision: reload={reload:?} ban={ban:?}");
    assert!(reload.max(ban) < Duration::from_millis(crate::domain::RENEWAL_ATTEMPT_MS as u64));
}

#[tokio::test]
async fn postgres_synchronized_deadlines_with_a_slow_pass_and_restart() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    for (count, ttl, stalled) in [(1000, 60, 18), (500, 30, 8)] {
        reset(&pool).await;
        let mut w = controller(&pool, ttl).await;
        seed(&pool, &w, count, ttl, 150).await;
        let mut longest = Duration::ZERO;
        let mut longest_hold = Duration::ZERO;
        let mut calls = w.speaker.inner.mutation_calls();
        let audit = || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log");
        let before = audit().fetch_one(&pool).await.unwrap();
        for tick in 0..count / 100 {
            // Spend the initial slow repair and each following second on the
            // still-due cohort, without sleeping or moving PostgreSQL's clock.
            let elapsed = if tick == 0 { stalled } else { 1 };
            sqlx::query(
                "UPDATE mitigations SET expires_at = expires_at - make_interval(secs => $1)
                         WHERE updated_at = created_at AND victim_ip <> '2001:db8::1'",
            )
            .bind(f64::from(elapsed))
            .execute(&pool)
            .await
            .unwrap();
            if tick == 2 {
                assert_eq!(calls, w.speaker.inner.mutation_calls());
                drop(w);
                w = controller(&pool, ttl).await;
                calls = 0;
            }
            let (attempt, held) = measure(&w, 100).await;
            longest = longest.max(attempt);
            longest_hold = longest_hold.max(held.unwrap());
        }
        println!(
            "{count} × {ttl}s: longest attempt {longest:?}, longest lifecycle hold {longest_hold:?}"
        );
        assert!(longest < Duration::from_millis(500));
        assert!(longest_hold < Duration::from_millis(300));
        assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 0);
        let changed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mitigations
            WHERE expires_at > clock_timestamp() AND updated_at > created_at
              AND (action_params_json::jsonb->>'rate_bps')::bigint = 5000000",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(changed, i64::from(count));
        assert_eq!(calls, w.speaker.inner.mutation_calls());
        assert_eq!(audit().fetch_one(&pool).await.unwrap(), before);
    }
}

/// Alternate two due rules. A fresh link on one must not veto the other.
/// Each tick after the first is the previous veto's first chance to recover.
async fn arrivals(db: Db) {
    let w = World::new(&db, |_| {});
    for (name, ip) in [("a", VICTIM), ("b", "203.0.113.11")] {
        assert_eq!(w.event(ban_for(name, ip)).await.0, StatusCode::ACCEPTED);
    }
    let repo = &w.state.repo;
    let template = repo
        .list_events_filtered(&everything())
        .await
        .unwrap()
        .pop()
        .unwrap();
    let rows = w.rules().await;
    w.advance(60);
    for tick in 0..300 {
        let target = &rows[tick % 2];
        if let Db::Postgres(pool) = &db {
            sqlx::query(
                "UPDATE mitigations SET expires_at = clock_timestamp() + interval '40 seconds'
                         WHERE mitigation_id = $1 OR $2",
            )
            .bind(target.mitigation_id)
            .bind(tick == 0)
            .execute(pool)
            .await
            .unwrap();
        } else {
            let mut due = repo
                .get_mitigation(target.mitigation_id)
                .await
                .unwrap()
                .unwrap();
            due.expires_at = w.clock.now() + SignedDuration::from_secs(40);
            repo.update_mitigation(&due).await.unwrap();
        }
        let before = w.rules().await;
        let mut event = template.clone();
        event.event_id = Uuid::new_v4();
        event.external_event_id = Some(format!("link-{tick}"));
        event.victim_ip.clone_from(&target.victim_ip);
        event.attack_mode = Some(OperationMode::Enforced);
        event.ban_admission_pop = Some(w.state.settings.pop.clone());
        let outcome = crate::domain::EventOutcomeRecord::new(
            EventOutcome::Extended,
            None,
            vec![target.mitigation_id],
        );
        event.outcome = Default::default();
        let arrive = async {
            repo.insert_event(&event).await.unwrap();
            repo.record_event_outcome(event.event_id, &outcome, None)
                .await
                .unwrap();
        };
        let turn = w.turn();
        let writer = renew_due(&w.state, &turn);
        let moved = match &db {
            Db::Mock(repo) => {
                let pause = Arc::new(crate::db::MockPause::default());
                *repo.after_attack_read.lock().unwrap() = Some(pause.clone());
                tokio::pin!(writer);
                tokio::select! {
                    result = &mut writer => panic!("missed preliminary read: {result:?}"),
                    _ = pause.entered.notified() => {}
                }
                arrive.await;
                pause.release.notify_one();
                writer.await
            }
            Db::Postgres(pool) => {
                let barrier = super::renewal_races::lock_control(pool, &w.state.settings.pop).await;
                while_waiting(pool, "%automation_controls%FOR SHARE%", writer, async {
                    arrive.await;
                    barrier.rollback().await.unwrap();
                })
                .await
            }
        };
        assert_eq!(moved.unwrap(), 1, "tick {tick}");
        let after = w.rules().await;
        assert_eq!(after[tick % 2], before[tick % 2]);
        assert!(after[1 - tick % 2].expires_at > before[1 - tick % 2].expires_at);
        w.advance(1);
    }
    assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 1);
    assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 0);
}

#[tokio::test]
async fn three_hundred_links_one_per_tick_never_stall_a_retry() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    arrivals(Db::mock()).await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    arrivals(Db::Postgres(pool)).await;
}

async fn priority(db: Db, enabled: bool) {
    let clock = Arc::new(ManualClock::new(now() - SignedDuration::from_secs(121)));
    let w = World::at(&db, clock, |s| {
        if !enabled {
            s.correlation = correlation(&[])
        }
    });
    assert_eq!(w.event(ban("expire")).await.0, StatusCode::ACCEPTED);
    w.advance(50);
    assert_eq!(
        w.event(ban_for("withdraw", "203.0.113.11")).await.0,
        StatusCode::ACCEPTED
    );
    w.advance(1);
    assert_eq!(
        w.event(ban_for("renew", "203.0.113.12")).await.0,
        StatusCode::ACCEPTED
    );
    w.advance(70);
    let before = w.rules().await;
    let request =
        WithdrawalRequest::new(&before[1], false, "operator", "alice", "test".into(), true)
            .unwrap();
    w.state.repo.begin_withdrawal(&request, None).await.unwrap();
    let reconciler = scheduler(&w);
    let pass = reconciler.reconcile();
    tokio::pin!(pass);
    for _ in 0..2 {
        w.speaker.block_deletes.store(true, SeqCst);
        tokio::select! {
            result = &mut pass => panic!("missed delete: {result:?}"),
            _ = w.speaker.delete_entered.notified() => {}
        }
        assert_eq!(
            w.rules().await[2],
            before[2],
            "both deletes precede renewal"
        );
        w.speaker.release_delete.notify_one();
    }
    pass.await.unwrap();
    let after = w.rules().await;
    assert_eq!(after[0].status, MitigationStatus::Expired);
    assert_eq!(after[1].status, MitigationStatus::Withdrawn);
    assert_eq!(after[2].expires_at > before[2].expires_at, enabled);
    assert_eq!(w.speaker.all_deletes(), 2);
    assert!(
        w.state
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn expiry_and_withdrawal_run_first_with_or_without_renewal() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    for enabled in [false, true] {
        priority(Db::mock(), enabled).await;
        reset(&pool).await;
        priority(Db::Postgres(pool.clone()), enabled).await;
    }
}
