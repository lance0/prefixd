use super::*;
use crate::domain::next_deadline;
use crate::scheduler::{ReconciliationLoop, run_attack_renewals};

pub(super) fn scheduler(w: &World) -> ReconciliationLoop {
    ReconciliationLoop::new(
        w.state.repo.clone(),
        w.state.announcer.clone(),
        120,
        w.state.is_dry_run(),
        w.state.fence.clone(),
    )
    .with_app_state(w.state.clone())
}

async fn failed_delete(outage: bool) {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let w = World::new(&Db::mock(), |_| {});
    assert_eq!(w.event(ban("old")).await.0, StatusCode::ACCEPTED);
    w.advance(60);
    assert_eq!(
        w.event(ban_for("live", "203.0.113.11")).await.0,
        StatusCode::ACCEPTED
    );
    w.speaker.fail_flowspec_deletes.store(true, SeqCst);
    if outage {
        w.speaker.fail_flowspec_reads.store(true, SeqCst);
        w.speaker.fail_adds.store(true, SeqCst);
        w.speaker.inner.expire_lease("").await;
        assert_eq!(w.speaker.inner.announced_count().await, 0);
    }
    w.advance(60);
    let reconciler = scheduler(&w);
    assert!(reconciler.reconcile().await.is_err());
    let renewal = run_attack_renewals(w.state.clone());
    tokio::pin!(renewal);
    let (stop, rx) = tokio::sync::broadcast::channel(1);
    let run = reconciler.run(rx);
    tokio::pin!(run);
    for step in 0..=6 {
        if step > 0 {
            w.advance(60);
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(futures_util::poll!(renewal.as_mut()).is_pending());
        let rules = w.rules().await;
        let pending = w.state.repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].mitigation_id, rules[0].mitigation_id);
        assert_eq!(
            rules[1].expires_at,
            w.clock.now() + SignedDuration::from_secs(120),
            "step {step}"
        );
        assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 2);
    }
    stop.send(()).unwrap();
    run.await;
    if outage {
        w.speaker.fail_flowspec_deletes.store(false, SeqCst);
        w.speaker.fail_flowspec_reads.store(false, SeqCst);
        w.speaker.fail_adds.store(false, SeqCst);
        reconciler.reconcile().await.unwrap();
        assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 3);
        assert_eq!(w.speaker.inner.announced_count().await, 1);
        assert!(
            w.state
                .repo
                .pending_withdrawals(None)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_delete_does_not_stop_other_rules_across_three_ttls() {
    failed_delete(false).await;
}

#[tokio::test(start_paused = true)]
async fn an_unreachable_speaker_gets_the_renewed_rule_on_recovery() {
    failed_delete(true).await;
}

#[tokio::test(start_paused = true)]
async fn a_due_read_timeout_does_not_cost_a_thirty_second_rule() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let repo = Arc::new(MockRepository::new());
    let w = World::with_playbooks(
        &Db::Mock(repo.clone()),
        &PLAYBOOKS.replace("120", "30"),
        |_| {},
    );
    assert_eq!(w.event(ban("short")).await.0, StatusCode::ACCEPTED);
    let reconciler = scheduler(&w);
    let (stop, rx) = tokio::sync::broadcast::channel(1);
    let run = reconciler.run(rx);
    tokio::pin!(run);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    let pause = Arc::new(crate::db::MockPause::default());
    *repo.before_expiry_read.lock().unwrap() = Some(pause.clone());
    w.advance(15);
    tokio::time::advance(Duration::from_secs(15)).await;
    tokio::select! {
        _ = &mut run => panic!("scheduler stopped"),
        _ = pause.entered.notified() => {}
    }
    tokio::time::advance(Duration::from_millis(800)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    let renewal = run_attack_renewals(w.state.clone());
    tokio::pin!(renewal);
    let reads = repo.expiry_reads.load(SeqCst);
    for tick in 0..=2 {
        if tick > 0 {
            w.advance(15);
            tokio::time::advance(Duration::from_secs(15)).await;
            assert!(futures_util::poll!(run.as_mut()).is_pending());
        }
        assert!(futures_util::poll!(renewal.as_mut()).is_pending());
        assert_eq!(repo.expiry_reads.load(SeqCst), reads);
        assert_eq!(
            w.rules().await[0].expires_at,
            w.clock.now() + SignedDuration::from_secs(30)
        );
    }
    stop.send(()).unwrap();
    run.await;
}

#[tokio::test]
async fn a_stale_expiry_conflict_still_renews_the_next_rule() {
    use super::renewal_races::{AT_COMMIT, block};
    use crate::scheduler::renewal::renew_due;
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let (_db, pool) = crate::db::turn_tests::postgres().await;
    let db = Db::Postgres(pool.clone());
    let t = now();
    let first = World::at(
        &db,
        Arc::new(ManualClock::new(t - SignedDuration::from_secs(90))),
        |_| {},
    );
    assert_eq!(first.event(ban("first")).await.0, StatusCode::ACCEPTED);
    first.advance(90);
    let barrier = block(&pool, AT_COMMIT).await;
    let result = while_waiting(
        &pool,
        "COMMIT%",
        renew_due(&first.state, &first.turn()),
        async {
            let next = World::at(
                &db,
                Arc::new(ManualClock::new(t - SignedDuration::from_secs(70))),
                |_| {},
            );
            assert_eq!(
                next.event(ban_for("second", "203.0.113.11")).await.0,
                StatusCode::ACCEPTED
            );
            let before = next.rules().await;
            next.advance(101);
            let reconciler = scheduler(&next);
            let result = while_waiting(
                &pool,
                "%mitigations%FOR UPDATE%",
                reconciler.reconcile(),
                async {
                    barrier.rollback().await.unwrap();
                },
            )
            .await;
            assert!(matches!(
                result.unwrap_err().downcast_ref::<PrefixdError>(),
                Some(PrefixdError::Conflict { .. })
            ));
            assert_eq!(renew_due(&next.state, &next.turn()).await.unwrap(), 1);
            let after = next.rules().await;
            assert!(after[0].expires_at > before[0].expires_at);
            assert!(after[1].expires_at > before[1].expires_at);
            assert!(
                next.state
                    .repo
                    .pending_withdrawals(None)
                    .await
                    .unwrap()
                    .is_empty()
            );
        },
    )
    .await;
    assert_eq!(result.unwrap(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_slow_repair_pass_renews_before_the_first_repair() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let w = World::new(&Db::mock(), |_| {});
    assert_eq!(w.event(ban("slow")).await.0, StatusCode::ACCEPTED);
    let before = w.rules().await.pop().unwrap();
    w.advance(59);
    w.speaker.block_flowspec_read.store(true, SeqCst);
    let reconciler = scheduler(&w);
    let pass = reconciler.reconcile();
    tokio::pin!(pass);
    tokio::select! {
        result = &mut pass => panic!("inventory did not wait: {result:?}"),
        _ = w.speaker.flowspec_read_entered.notified() => {}
    }
    assert_eq!(w.rules().await[0].expires_at, before.expires_at);
    w.advance(1);
    tokio::time::advance(Duration::from_secs(1)).await;
    let renewal = run_attack_renewals(w.state.clone());
    tokio::pin!(renewal);
    assert!(futures_util::poll!(renewal.as_mut()).is_pending());
    w.speaker.release_flowspec_read.notify_one();
    pass.await.unwrap();
    assert_eq!(
        w.rules().await[0].expires_at,
        before.expires_at + SignedDuration::from_secs(60)
    );
    assert_eq!(w.speaker.flowspec_adds.load(SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_failed_renewal_does_not_suspend_expiry_or_the_next_renewal() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let repo = Arc::new(MockRepository::new());
    let w = World::new(&Db::Mock(repo.clone()), |_| {});
    assert_eq!(w.event(ban("first")).await.0, StatusCode::ACCEPTED);
    w.advance(30);
    assert_eq!(
        w.event(ban_for("second", "203.0.113.11")).await.0,
        StatusCode::ACCEPTED
    );
    let before = w.rules().await;
    w.advance(89);
    let failures = &*crate::observability::metrics::ATTACK_RENEWAL_FAILURES;
    repo.fail_attack_reads.store(true, SeqCst);
    let reconciler = scheduler(&w);
    let (stop, rx) = tokio::sync::broadcast::channel(1);
    let run = reconciler.run(rx);
    tokio::pin!(run);
    assert!(futures_util::poll!(&mut run).is_pending());
    let renewal = run_attack_renewals(w.state.clone());
    tokio::pin!(renewal);
    assert!(futures_util::poll!(renewal.as_mut()).is_pending());
    assert_eq!(w.rules().await, before);
    let startup_failures = failures.get();
    // The normal pass interval has not elapsed. Expiry must still run even
    // though every attempt to read holders fails.
    w.advance(1);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures_util::poll!(&mut run).is_pending());
    let during = w.rules().await;
    assert!(!during[0].is_active());
    assert_eq!(during[1].expires_at, before[1].expires_at);
    assert!(futures_util::poll!(renewal.as_mut()).is_pending());
    assert_eq!(failures.get(), startup_failures + 1.0);
    repo.fail_attack_reads.store(false, SeqCst);
    w.advance(1);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures_util::poll!(renewal.as_mut()).is_pending());
    assert!(futures_util::poll!(&mut run).is_pending());
    let after = w.rules().await;
    assert!(!after[0].is_active());
    assert_eq!(
        after[1].expires_at,
        w.clock.now() + SignedDuration::from_secs(120)
    );
    stop.send(()).unwrap();
    run.await;
}

#[tokio::test(start_paused = true)]
async fn a_pass_due_during_a_stuck_tick_withdraws_and_expires_immediately() {
    use crate::domain::{MitigationStatus, WithdrawalRequest};
    use crate::observability::metrics::{ATTACK_RENEWAL_FAILURES, METRICS_TEST_LOCK};
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let w = World::new(&Db::Mock(repo.clone()), |_| {});
    assert_eq!(w.event(ban("expire")).await.0, StatusCode::ACCEPTED);
    w.advance(50);
    assert_eq!(
        w.event(ban_for("withdraw", "203.0.113.11")).await.0,
        StatusCode::ACCEPTED
    );
    let before = w.rules().await;
    let reconciler = ReconciliationLoop::new(
        w.state.repo.clone(),
        w.state.announcer.clone(),
        2,
        false,
        w.state.fence.clone(),
    )
    .with_app_state(w.state.clone());
    let (stop, rx) = tokio::sync::broadcast::channel(1);
    let run = reconciler.run(rx);
    tokio::pin!(run);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    let pause = Arc::new(crate::db::MockPause::default());
    *repo.after_attack_read.lock().unwrap() = Some(pause.clone());
    let failures = ATTACK_RENEWAL_FAILURES.get();
    w.advance(69);
    tokio::time::advance(Duration::from_secs(1)).await;
    let renewal = run_attack_renewals(w.state.clone());
    tokio::pin!(renewal);
    tokio::select! {
        _ = &mut renewal => panic!("renewal stopped"),
        _ = pause.entered.notified() => {}
    }
    // At t=2 both the next full pass and an expiry tick are ready.
    w.advance(1);
    tokio::time::advance(Duration::from_secs(1)).await;
    let request =
        WithdrawalRequest::new(&before[1], false, "operator", "alice", "test".into(), true)
            .unwrap();
    w.state.repo.begin_withdrawal(&request, None).await.unwrap();
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert_eq!(w.speaker.all_deletes(), 0);
    assert_eq!(ATTACK_RENEWAL_FAILURES.get(), failures);
    tokio::time::advance(Duration::from_millis(500)).await;
    let instant = tokio::time::Instant::now();
    assert!(futures_util::poll!(renewal.as_mut()).is_pending());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert_eq!(ATTACK_RENEWAL_FAILURES.get(), failures + 1.0);
    let after = w.rules().await;
    assert_eq!(after[0].status, MitigationStatus::Expired);
    assert_eq!(after[1].status, MitigationStatus::Withdrawn);
    assert_eq!(w.speaker.all_deletes(), 2);
    assert_eq!(tokio::time::Instant::now(), instant);
    stop.send(()).unwrap();
    run.await;
}

#[tokio::test(start_paused = true)]
async fn a_thirty_second_rule_gets_a_retry_after_ten_failures_and_logs_only_transitions() {
    use crate::observability::metrics::{ATTACK_RENEWAL_FAILURES, METRICS_TEST_LOCK};
    use crate::test_support::{CapturedLogs, capture};

    let _metrics = METRICS_TEST_LOCK.lock().await;
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let repo = Arc::new(MockRepository::new());
    let w = World::with_playbooks(
        &Db::Mock(repo.clone()),
        "
playbooks:
  - name: short
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 30}]
",
        |_| {},
    );
    let initial = ATTACK_RENEWAL_FAILURES.get();
    assert_eq!(w.event(ban("outage")).await.0, StatusCode::ACCEPTED);
    let before = w.rules().await.pop().unwrap();
    w.advance(15);
    let run = run_attack_renewals(w.state.clone());
    tokio::pin!(run);
    repo.fail_attack_reads.store(true, SeqCst);
    for attempt in 1..=10 {
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert_eq!(ATTACK_RENEWAL_FAILURES.get() - initial, f64::from(attempt));
        w.advance(1);
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    assert_eq!(w.rules().await[0], before);
    assert_eq!(logs.text().matches("open attack renewal failed").count(), 1);
    assert!(!logs.text().contains("open attack renewal recovered"));

    repo.fail_attack_reads.store(false, SeqCst);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    let after = w.rules().await.pop().unwrap();
    assert!(after.is_active());
    assert_eq!(
        after.expires_at,
        before.created_at + SignedDuration::from_secs(55)
    );
    assert_eq!(ATTACK_RENEWAL_FAILURES.get() - initial, 10.0);
    assert_eq!(
        logs.text().matches("open attack renewal recovered").count(),
        1
    );
    w.state.trigger_shutdown();
    run.await;
}

#[tokio::test]
async fn an_idle_selection_finishes_even_while_a_ban_holds_the_lock() {
    let repo = Arc::new(MockRepository::new());
    let w = World::new(&Db::Mock(repo.clone()), |_| {});
    assert_eq!(w.event(ban("idle")).await.0, StatusCode::ACCEPTED);
    // The unrelated 300s step must not cause even a ban read.
    repo.fail_attack_reads.store(true, SeqCst);
    let _guard = w.state.mitigation_lock.lock().await;
    let turn = w.turn();
    let idle = crate::scheduler::renewal::renew_due(&w.state, &turn);
    tokio::pin!(idle);
    assert!(matches!(
        futures_util::poll!(idle.as_mut()),
        std::task::Poll::Ready(Ok(0))
    ));
}

#[tokio::test(start_paused = true)]
async fn a_stuck_selection_has_its_own_deadline_and_holds_no_lifecycle_lock() {
    use crate::observability::metrics::{ATTACK_RENEWAL_FAILURES, METRICS_TEST_LOCK};
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let w = World::new(&Db::mock(), |_| {});
    assert_eq!(w.event(ban("probe")).await.0, StatusCode::ACCEPTED);
    w.advance(60);
    let books = w.state.playbooks.write().await;
    let failures = ATTACK_RENEWAL_FAILURES.get();
    let run = run_attack_renewals(w.state.clone());
    tokio::pin!(run);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert!(w.state.mitigation_lock.try_lock().is_ok());
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert_eq!(ATTACK_RENEWAL_FAILURES.get(), failures);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert_eq!(ATTACK_RENEWAL_FAILURES.get(), failures + 1.0);
    drop(books);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert_eq!(
        w.rules().await[0].expires_at,
        w.clock.now() + SignedDuration::from_secs(120)
    );
}

#[tokio::test(start_paused = true)]
async fn a_long_queue_wait_is_not_a_failed_attempt_and_uses_fresh_time() {
    for wait in [1, 5] {
        use crate::observability::metrics::{ATTACK_RENEWAL_FAILURES, METRICS_TEST_LOCK};
        use crate::test_support::{CapturedLogs, capture};
        let _metrics = METRICS_TEST_LOCK.lock().await;
        let logs = CapturedLogs::default();
        let _capture = capture(tracing_subscriber::fmt().with_writer(logs.clone()).finish());
        let w = World::new(&Db::mock(), |_| {});
        assert_eq!(w.event(ban("waiting")).await.0, StatusCode::ACCEPTED);
        w.advance(wait);
        let (status, _) = w.event(ban_for("next", "203.0.113.11")).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        // The second rule becomes due only during the lock wait.
        w.advance(60 - wait);
        let failures = ATTACK_RENEWAL_FAILURES.get();
        let guard = w.state.mitigation_lock.lock().await;
        let run = run_attack_renewals(w.state.clone());
        tokio::pin!(run);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        w.advance(wait);
        tokio::time::advance(Duration::from_secs(wait as u64)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        drop(guard);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert_eq!(ATTACK_RENEWAL_FAILURES.get(), failures);
        assert!(!logs.text().contains("open attack renewal failed"));
        assert!(!logs.text().contains("waiting for lifecycle lock"));
        let rules = w.rules().await;
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules[0].expires_at,
            w.clock.now() + SignedDuration::from_secs(120)
        );
        // Only a short wait leaves newly due IDs for the next selection.
        assert_eq!(
            rules[1].expires_at,
            w.clock.now() + SignedDuration::from_secs(if wait <= 1 { 60 } else { 120 })
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert_eq!(
            w.rules().await[1].expires_at,
            w.clock.now() + SignedDuration::from_secs(120)
        );
        w.state.trigger_shutdown();
        assert!(futures_util::poll!(run.as_mut()).is_ready());
    }
}

#[tokio::test(start_paused = true)]
async fn a_wait_warns_once_at_ten_seconds_without_losing_its_place() {
    use crate::test_support::{CapturedLogs, capture};
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let logs = CapturedLogs::default();
    let _capture = capture(tracing_subscriber::fmt().with_writer(logs.clone()).finish());
    let w = World::new(&Db::mock(), |_| {});
    assert_eq!(w.event(ban("slow")).await.0, StatusCode::ACCEPTED);
    w.advance(60);
    let guard = w.state.mitigation_lock.lock().await;
    let turn = w.turn();
    let renewal = crate::scheduler::renewal::renew_due(&w.state, &turn);
    let next = w.state.mitigation_lock.lock();
    tokio::pin!(renewal, next);
    assert!(futures_util::poll!(renewal.as_mut()).is_pending());
    assert!(futures_util::poll!(next.as_mut()).is_pending());
    for (seconds, count) in [(9, 0), (1, 1), (11, 1)] {
        w.advance(seconds);
        tokio::time::advance(Duration::from_secs(seconds as u64)).await;
        assert!(futures_util::poll!(renewal.as_mut()).is_pending());
        assert_eq!(
            logs.text().matches("waiting for lifecycle lock").count(),
            count
        );
    }
    drop(guard);
    assert!(matches!(
        futures_util::poll!(renewal.as_mut()),
        std::task::Poll::Ready(Ok(1))
    ));
    assert!(futures_util::poll!(next.as_mut()).is_ready());
}

#[tokio::test(start_paused = true)]
async fn loss_and_shutdown_leave_the_queue_and_takeover_checks_immediately() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let w = World::new(&Db::mock(), |_| {});
    assert_eq!(w.event(ban("turn")).await.0, StatusCode::ACCEPTED);
    let before = w.rules().await;
    let run = run_attack_renewals(w.state.clone());
    tokio::pin!(run);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    w.advance(60);
    let guard = w.state.mitigation_lock.lock().await;
    w.state.fence.set(false);
    w.state.fence.set(true);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    let waiter = w.state.mitigation_lock.lock();
    tokio::pin!(waiter);
    assert!(futures_util::poll!(waiter.as_mut()).is_pending());
    w.state.fence.set(false);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    drop(guard);
    // A lost turn must vacate its queue position without acquiring the lock.
    let std::task::Poll::Ready(next) = futures_util::poll!(waiter.as_mut()) else {
        panic!("lost turn still queued");
    };
    drop(next);
    assert_eq!(w.rules().await, before);
    w.state.fence.set(true);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert_eq!(
        w.rules().await[0].expires_at,
        before[0].expires_at + SignedDuration::from_secs(60)
    );
    let _guard = w.state.mitigation_lock.lock().await;
    w.advance(60);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    w.state.trigger_shutdown();
    assert!(futures_util::poll!(run.as_mut()).is_ready());
}

#[tokio::test(start_paused = true)]
async fn expiry_while_waiting_cannot_be_revived() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let w = World::new(&Db::mock(), |_| {});
    assert_eq!(w.event(ban("expires")).await.0, StatusCode::ACCEPTED);
    let before = w.rules().await;
    w.advance(60);
    let guard = w.state.mitigation_lock.lock().await;
    let turn = w.turn();
    let check = crate::scheduler::renewal::renew_due(&w.state, &turn);
    tokio::pin!(check);
    assert!(futures_util::poll!(check.as_mut()).is_pending());
    w.clock.set(before[0].expires_at);
    drop(guard);
    assert_eq!(check.await.unwrap(), 0);
    assert_eq!(w.rules().await, before);
    w.sweep().await;
    assert_eq!(
        w.rules().await[0].status,
        crate::domain::MitigationStatus::Expired
    );
}

#[tokio::test(start_paused = true)]
async fn withdrawal_while_waiting_keeps_its_request_and_deadline() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let w = World::new(&Db::mock(), |_| {});
    assert_eq!(w.event(ban("withdraw")).await.0, StatusCode::ACCEPTED);
    let before = w.rules().await;
    w.advance(60);
    let guard = w.state.mitigation_lock.lock().await;
    let turn = w.turn();
    let check = crate::scheduler::renewal::renew_due(&w.state, &turn);
    tokio::pin!(check);
    assert!(futures_util::poll!(check.as_mut()).is_pending());
    let request = crate::domain::WithdrawalRequest::new(
        &before[0],
        false,
        "operator",
        "alice",
        "test".into(),
        true,
    )
    .unwrap();
    w.state.repo.begin_withdrawal(&request, None).await.unwrap();
    drop(guard);
    assert_eq!(check.await.unwrap(), 0);
    assert_eq!(w.rules().await, before);
    let pending = w.state.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending[0].operation_id, request.operation_id);
}

#[tokio::test(start_paused = true)]
async fn the_pause_starts_after_timeout_not_before_the_check() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let repo = Arc::new(MockRepository::new());
    let w = World::new(&Db::Mock(repo.clone()), |_| {});
    assert_eq!(w.event(ban("pause")).await.0, StatusCode::ACCEPTED);
    let before = w.rules().await;
    w.advance(60);
    let pause = Arc::new(crate::db::MockPause::default());
    *repo.after_attack_read.lock().unwrap() = Some(pause);
    let run = run_attack_renewals(w.state.clone());
    tokio::pin!(run);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert!(w.state.mitigation_lock.try_lock().is_err());
    tokio::time::advance(Duration::from_millis(1500)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert!(w.state.mitigation_lock.try_lock().is_ok());
    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert_eq!(w.rules().await, before);
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert_eq!(
        w.rules().await[0].expires_at,
        before[0].expires_at + SignedDuration::from_secs(60)
    );
}

#[test]
fn the_window_uses_only_enforced_initial_flowspec_steps() {
    let windows = |books: &Playbooks| crate::domain::RenewalWindows::new(books, 5, Vec::new());
    let mut books = Playbooks::from_yaml(PLAYBOOKS).unwrap();
    let mixed = windows(&books);
    assert_eq!(mixed.discard, Some(300));
    assert_eq!(mixed.police[&20_000_000], 300);
    assert_eq!(mixed.police[&5_000_000], 120);
    assert_eq!(mixed.police[&2_500_000], 120);
    let wildcard = crate::domain::RenewalWindows::new(&books, 0, Vec::new());
    assert_eq!(wildcard.police[&5_000_000], 120);
    assert!(!wildcard.police.contains_key(&2_500_000));
    assert!(!mixed.police.contains_key(&10_000_000));
    let later = books.playbooks.pop().unwrap().steps.remove(0);
    books.playbooks[0].steps.push(later);
    books.playbooks[0].steps[0].ttl_seconds = 121;
    let mut second = books.playbooks[0].clone();
    second.steps[0].ttl_seconds = 60;
    books.playbooks.push(second);
    assert_eq!(windows(&books).police[&5_000_000], 121);
    assert_eq!(windows(&books).discard, None);
    let off = Playbooks::from_yaml(
        "
playbooks:
  - name: trial
    mode: observe
    match: {vector: udp_flood}
    steps: [{action: discard, ttl_seconds: 1200}]
  - name: host
    match: {vector: syn_flood}
    steps: [{action: blackhole, ttl_seconds: 900}]
",
    )
    .unwrap();
    assert!(windows(&off).police.is_empty());
    assert_eq!(windows(&off).discard, None);
}

#[tokio::test]
async fn the_winning_step_controls_both_half_time_and_the_capped_deadline() {
    let w = World::new(&Db::mock(), |_| {});
    assert_eq!(w.event(ban("step")).await.0, StatusCode::ACCEPTED);
    let mut m = w.rules().await.pop().unwrap();
    let t = m.created_at;
    let mut settings = settings();
    settings.timers.min_ttl_seconds = 30;
    let seconds = SignedDuration::from_secs;
    let early = (Uuid::from_u128(1), t - seconds(1), 60);
    let late = (Uuid::from_u128(3), t, 121);
    let tied = (Uuid::from_u128(2), t, 180);
    let votes = [tied, early, late];
    let deadline = |settings: &Settings, now| next_deadline(settings, &m, now, votes.into_iter());
    let half = t + SignedDuration::from_millis(59_500);
    assert_eq!(
        deadline(&settings, half - SignedDuration::from_micros(1)),
        None
    );
    assert_eq!(deadline(&settings, half), Some(half + seconds(121)));
    // Neither a short final grant nor an age cap should mask revival.
    assert_eq!(deadline(&settings, m.expires_at), None);
    settings.guardrails.max_lifetime_seconds = Some(125);
    assert_eq!(deadline(&settings, half), Some(t + seconds(125)));
    settings.guardrails.max_lifetime_seconds = None;
    settings.timers.open_attack_max_age_seconds.police = 122;
    assert_eq!(deadline(&settings, t + seconds(92)), Some(t + seconds(122)));
    assert_eq!(deadline(&settings, t + seconds(93)), Some(t + seconds(122)));
    m.expires_at = t + seconds(123);
    assert_eq!(
        next_deadline(&settings, &m, t + seconds(90), votes.into_iter()),
        None
    );
}
