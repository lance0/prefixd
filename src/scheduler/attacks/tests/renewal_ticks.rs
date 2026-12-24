use super::*;
use crate::domain::next_deadline;
use crate::scheduler::ReconciliationLoop;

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
    assert_eq!(failures.get() - startup_failures, 1.0);
    repo.fail_attack_reads.store(false, SeqCst);
    w.advance(1);
    tokio::time::advance(Duration::from_secs(1)).await;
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
    tokio::select! {
        _ = &mut run => panic!("scheduler stopped"),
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
async fn a_thirty_second_rule_survives_ten_failed_ticks_and_logs_only_transitions() {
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
    assert_eq!(w.event(ban("outage")).await.0, StatusCode::ACCEPTED);
    let before = w.rules().await.pop().unwrap();
    w.advance(14);
    let reconciler = scheduler(&w);
    let (stop, rx) = tokio::sync::broadcast::channel(1);
    let run = reconciler.run(rx);
    tokio::pin!(run);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    let initial = ATTACK_RENEWAL_FAILURES.get();
    repo.fail_attack_reads.store(true, SeqCst);
    // Seconds 15–24: every renewal read fails, but expiry reads still work.
    for tick in 1..=10 {
        w.advance(1);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert_eq!(ATTACK_RENEWAL_FAILURES.get() - initial, f64::from(tick));
    }
    assert_eq!(w.rules().await[0], before);
    assert_eq!(logs.text().matches("open attack renewal failed").count(), 1);
    assert!(!logs.text().contains("open attack renewal recovered"));

    repo.fail_attack_reads.store(false, SeqCst);
    for _ in 0..2 {
        w.advance(1);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
    }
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
    stop.send(()).unwrap();
    run.await;
}

#[test]
fn the_window_uses_only_enforced_initial_flowspec_steps() {
    use crate::domain::renewal_window;
    let mut books = Playbooks::from_yaml(PLAYBOOKS).unwrap();
    assert_eq!(renewal_window(&books), Some(SignedDuration::from_secs(150)));
    let later = books.playbooks.pop().unwrap().steps.remove(0);
    books.playbooks[0].steps.push(later);
    books.playbooks[0].steps[0].ttl_seconds = 121;
    assert_eq!(
        renewal_window(&books),
        Some(SignedDuration::from_millis(60_500))
    );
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
    assert_eq!(renewal_window(&off), None);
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
    assert_eq!(deadline(&settings, t + seconds(93)), None);
    m.expires_at = t + seconds(123);
    assert_eq!(
        next_deadline(&settings, &m, t + seconds(90), votes.into_iter()),
        None
    );
}
