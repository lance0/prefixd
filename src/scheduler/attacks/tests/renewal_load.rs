//! Synchronized deadlines, changing link sets and independent expiry/renewal (ADR 045 §5).
use super::renewal_ticks::scheduler;
use super::*;
use crate::domain::{MitigationStatus, WithdrawalRequest};
use crate::observability::metrics::METRICS_TEST_LOCK;
use crate::scheduler::renewal::{LOCK_HELD, renew_due};

async fn controller_on(db: &Db, ttl: i32) -> World {
    let yaml = format!(
        "playbooks:
  - name: load
    match: {{vector: udp_flood}}
    steps: [{{action: police, rate_bps: 5000000, ttl_seconds: {ttl}}}]"
    );
    let w = World::with_playbooks(db, &yaml, |_| {});
    *w.state.inventory.write().await = Inventory::new(vec![crate::config::Customer {
        customer_id: "load".into(),
        name: "Load".into(),
        prefixes: vec!["2001:db8::/48".into()],
        services: vec![],
    }]);
    w
}

async fn controller(pool: &PgPool, ttl: i32) -> World {
    controller_on(&Db::Postgres(pool.clone()), ttl).await
}

/// The same workload on the in-memory store, with every event and rule intact.
async fn seed_mock(repo: &MockRepository, w: &World, count: i32, ttl: i32) {
    let (status, answer) = w.event(ban_for("template", "2001:db8::1")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let template_event = repo
        .list_events_filtered(&everything())
        .await
        .unwrap()
        .pop()
        .unwrap();
    let template_rule = w.rules().await.pop().unwrap();
    let now = w.clock.now();
    let deadline = now + SignedDuration::from_millis(i64::from(ttl) * 500);
    let mut first = template_rule.clone();
    first.expires_at = deadline;
    repo.update_mitigation(&first).await.unwrap();
    for n in 1..count {
        let victim = format!("2001:db8::{:x}", n + 1);
        let event_id = Uuid::new_v4();
        let mut rule = template_rule.clone();
        rule.mitigation_id = Uuid::new_v4();
        rule.victim_ip.clone_from(&victim);
        rule.match_criteria.dst_prefix = format!("{victim}/128");
        rule.scope_hash = rule.match_criteria.scope_hash_for(rule.action_type);
        rule.triggering_event_id = event_id;
        rule.last_event_id = event_id;
        rule.created_at = now;
        rule.updated_at = now;
        rule.expires_at = deadline;
        repo.insert_mitigation(&rule).await.unwrap();
        let mut event = template_event.clone();
        event.event_id = event_id;
        event.external_event_id = Some(format!("seed-{n}"));
        event.victim_ip = victim;
        event.outcome = crate::domain::EventOutcomeRecord::new(
            crate::domain::EventOutcome::Mitigated,
            None,
            vec![rule.mitigation_id],
        );
        repo.insert_event(&event).await.unwrap();
    }
}

async fn all_rules(w: &World, limit: u32) -> Vec<crate::domain::Mitigation> {
    let params = MitigationListParams {
        limit,
        ..Default::default()
    };
    w.state
        .repo
        .list_mitigations(None, None, None, None, &params)
        .await
        .unwrap()
}

async fn renewed_count(w: &World, limit: u32) -> usize {
    all_rules(w, limit)
        .await
        .iter()
        .filter(|rule| rule.updated_at > rule.created_at)
        .count()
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

/// One failed first attempt is a real 1.5 s timeout. The next check starts one
/// second after its completion, and one second after each successful batch's
/// completion, so every rule is renewed before its half-step deadline.
#[tokio::test(start_paused = true)]
async fn failed_first_attempt_client_timeout_then_one_second_from_completion() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let failures = &*crate::observability::metrics::ATTACK_RENEWAL_FAILURES;
    let renewed = &*crate::observability::metrics::ATTACK_RULES_RENEWED;
    let attempt_ms = crate::domain::RENEWAL_ATTEMPT_MS as u64;
    for (count, ttl) in [(500, 30), (1000, 60)] {
        let limit = u32::try_from(count).unwrap() + 1;
        let repo = Arc::new(MockRepository::new());
        let w = controller_on(&Db::Mock(repo.clone()), ttl).await;
        seed_mock(repo.as_ref(), &w, count, ttl).await;
        let pause = Arc::new(crate::db::MockPause::default());
        *repo.after_attack_read.lock().unwrap() = Some(pause.clone());
        let failures_before = failures.get();
        let renewed_before = renewed.get();
        let run = crate::scheduler::run_attack_renewals(w.state.clone());
        tokio::pin!(run);
        // The first check is immediate. Its preflight succeeds and the fresh
        // read under the lifecycle lock is held until the real client timeout.
        tokio::select! {
            _ = &mut run => panic!("renewal task stopped during the first attempt"),
            _ = pause.entered.notified() => {}
        }
        advance(&w, attempt_ms + 1).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert_eq!(
            failures.get() - failures_before,
            1.0,
            "actual attempt timeout"
        );
        assert_eq!(renewed.get(), renewed_before);
        assert_eq!(renewed_count(&w, limit).await, 0);

        // The retry is not a fixed tick: it starts one second after the failed
        // attempt completed.
        advance(&w, 999).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert_eq!(renewed_count(&w, limit).await, 0);
        advance(&w, 1).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert_eq!(renewed_count(&w, limit).await, 100);
        assert_eq!(failures.get() - failures_before, 1.0);

        // Hold the second successful batch. The third batch follows one second
        // after its completion, not one second after its start.
        let hold = Arc::new(crate::db::MockPause::default());
        *repo.after_attack_read.lock().unwrap() = Some(hold.clone());
        advance(&w, 1_000).await;
        tokio::select! {
            _ = &mut run => panic!("renewal task stopped before the second batch"),
            _ = hold.entered.notified() => {}
        }
        advance(&w, 400).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        hold.release.notify_one();
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert_eq!(renewed_count(&w, limit).await, 200);

        for batch in 3..=count / 100 {
            advance(&w, 999).await;
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert_eq!(
                renewed_count(&w, limit).await,
                usize::try_from((batch - 1) * 100).unwrap()
            );
            advance(&w, 1).await;
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert_eq!(
                renewed_count(&w, limit).await,
                usize::try_from(batch * 100).unwrap()
            );
        }
        assert_eq!(
            renewed_count(&w, limit).await,
            usize::try_from(count).unwrap()
        );
        assert_eq!(renewed.get() - renewed_before, f64::from(count));
        let now = w.clock.now();
        let rules = all_rules(&w, limit).await;
        assert!(
            rules
                .iter()
                .all(|rule| rule.updated_at > rule.created_at && rule.expires_at > now)
        );
        w.state.trigger_shutdown();
        run.await;
    }
}

async fn advance(w: &World, millis: u64) {
    w.clock
        .advance(SignedDuration::from_millis(i64::try_from(millis).unwrap()));
    tokio::time::advance(Duration::from_millis(millis)).await;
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
async fn a_half_second_locked_read_still_renews_one_hundred_rules() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let w = controller(&pool, 60).await;
    seed(&pool, &w, 100, 60, 0).await;
    // The due-ID preflight reads mitigations and stays cheap. Only the fresh
    // bans read under the lifecycle lock waits, and it keeps its 1.5 s budget.
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let (elapsed, held) = while_waiting(&pool, "%FROM events%", measure(&w, 100), async {
        // Start the delay only once PostgreSQL reports the fresh read waiting.
        sqlx::query("SELECT pg_sleep(0.5)")
            .execute(&mut *barrier)
            .await
            .unwrap();
        barrier.rollback().await.unwrap();
    })
    .await;
    assert!(elapsed >= Duration::from_millis(500));
    assert!(held.unwrap() >= Duration::from_millis(500));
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
                    result = &mut writer => panic!("missed fresh locked read: {result:?}"),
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

/// Expiry/withdrawal and renewal are independent; either may run first.
async fn priority(db: Db, enabled: bool, renewal_first: bool) {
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
    if renewal_first {
        let renewed = renew_due(&w.state, &w.turn()).await.unwrap();
        assert_eq!(renewed, usize::from(enabled));
        scheduler(&w).reconcile().await.unwrap();
    } else {
        scheduler(&w).reconcile().await.unwrap();
        let renewed = renew_due(&w.state, &w.turn()).await.unwrap();
        assert_eq!(renewed, usize::from(enabled));
    }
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
async fn expiry_withdrawal_and_renewal_are_independent() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    for enabled in [false, true] {
        for renewal_first in [false, true] {
            priority(Db::mock(), enabled, renewal_first).await;
            reset(&pool).await;
            priority(Db::Postgres(pool.clone()), enabled, renewal_first).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn one_thousand_repair_candidates_finish_while_renewal_fails() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let w = controller_on(&Db::Mock(repo.clone()), 60).await;
    seed_mock(repo.as_ref(), &w, 1_000, 60).await;
    // The admission of the template reached the speaker; start with every one
    // of the 1,000 active rules missing, so each is a repair candidate.
    w.speaker.inner.restart().await;
    let adds_before = w.speaker.flowspec_adds.load(SeqCst);
    let failures = &*crate::observability::metrics::ATTACK_RENEWAL_FAILURES;
    let before = failures.get();
    let run = crate::scheduler::run_attack_renewals(w.state.clone());
    tokio::pin!(run);
    let reconciler = scheduler(&w);
    let pass = reconciler.reconcile();
    tokio::pin!(pass);
    let start = tokio::time::Instant::now();
    w.speaker.block_flowspec_adds.store(true, SeqCst);
    // Each repair takes 10 ms. Force every concurrent renewal to exhaust
    // its locked budget. Drive both tasks on the same paused clock.
    for _ in 0..1_000 {
        *repo.after_attack_read.lock().unwrap() = Some(Arc::default());
        tokio::select! {
            biased;
            _ = &mut run => panic!("renewal stopped"),
            result = &mut pass => panic!("repair ended early: {result:?}"),
            _ = w.speaker.flowspec_add_entered.notified() => {}
        }
        advance(&w, 10).await;
        w.speaker.block_flowspec_adds.store(true, SeqCst);
        w.speaker.release_flowspec_add.notify_one();
    }
    tokio::select! {
        _ = &mut run => panic!("renewal stopped"),
        result = &mut pass => result.unwrap(),
    }
    let elapsed = start.elapsed();
    let attempts = failures.get() - before;
    println!("1000 repairs: {elapsed:?}, {attempts} renewal timeouts");
    assert_eq!(w.speaker.flowspec_adds.load(SeqCst) - adds_before, 1_000);
    assert!((9.0..=11.0).contains(&attempts));
    assert!(
        elapsed <= Duration::from_secs(27),
        "repair pass: {elapsed:?}"
    );
}
