//! Renewal runs in its own task: speaker stalls and lifecycle turns do not
//! starve a live rule, and queued writes still get their turn.
use super::renewal_ticks::scheduler;
use super::*;
use crate::bgp::FlowSpecReader as _;
use crate::domain::MitigationStatus;
use crate::observability::metrics::METRICS_TEST_LOCK;
use crate::scheduler::run_attack_renewals;

fn live_rule<'a>(
    rules: &'a [crate::domain::Mitigation],
    victim: &str,
) -> &'a crate::domain::Mitigation {
    rules
        .iter()
        .find(|rule| rule.victim_ip == victim)
        .unwrap_or_else(|| panic!("no rule for {victim}"))
}

/// Three 30 s speaker deletes each hold the lifecycle lock. Renewal must take
/// its fair turn between them, before the original 120 s deadline of the live
/// rule passes.
#[tokio::test(start_paused = true)]
async fn three_thirty_second_deletes_do_not_starve_a_live_renewal() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let w = World::new(&Db::mock(), |_| {});
    for victim in [VICTIM, "203.0.113.11", "203.0.113.12"] {
        assert_eq!(
            w.event(ban_for(victim, victim)).await.0,
            StatusCode::ACCEPTED
        );
    }
    w.advance(60);
    assert_eq!(
        w.event(ban_for("live", "203.0.113.13")).await.0,
        StatusCode::ACCEPTED
    );
    // The old rules expired at t=120; the live rule expires at t=180 and is
    // due for renewal from t=120.
    w.advance(61);
    let before = live_rule(&w.rules().await, "203.0.113.13").clone();
    assert_eq!(
        before.expires_at,
        before.created_at + SignedDuration::from_secs(120)
    );

    let reconciler = scheduler(&w);
    let pass = reconciler.reconcile();
    tokio::pin!(pass);
    let renewals = run_attack_renewals(w.state.clone());
    tokio::pin!(renewals);

    w.speaker.mute_flowspec_deletes.store(true, SeqCst);
    for attempt in 1..=3 {
        assert!(futures_util::poll!(pass.as_mut()).is_pending());
        assert_eq!(w.speaker.all_deletes(), attempt);
        assert!(futures_util::poll!(renewals.as_mut()).is_pending());
        if attempt == 1 {
            assert_eq!(
                live_rule(&w.rules().await, "203.0.113.13").expires_at,
                before.expires_at
            );
        }
        w.advance(30);
        tokio::time::advance(Duration::from_secs(30)).await;
        if attempt == 1 {
            assert!(futures_util::poll!(pass.as_mut()).is_pending());
            assert_eq!(w.speaker.all_deletes(), 1, "queued renewal is next");
            assert!(futures_util::poll!(renewals.as_mut()).is_pending());
            assert_eq!(
                live_rule(&w.rules().await, "203.0.113.13").expires_at,
                w.clock.now() + SignedDuration::from_secs(120)
            );
        }
    }
    assert!(pass.await.is_err());
    assert_eq!(w.speaker.all_deletes(), 3);
    assert_eq!(
        w.state.repo.pending_withdrawals(None).await.unwrap().len(),
        3
    );
    assert!(w.clock.now() > before.expires_at);
    let rules = w.rules().await;
    let live = live_rule(&rules, "203.0.113.13");
    assert!(live.is_active() && live.expires_at > w.clock.now());
}

#[tokio::test(start_paused = true)]
async fn staggered_sixty_second_rules_renew_between_three_deletes() {
    use super::renewal_load::{all_rules, controller_on, seed_mock};
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let w = controller_on(&Db::Mock(repo.clone()), 60).await;
    seed_mock(&repo, &w, 33, 60).await;
    let start = w.clock.now();
    for (i, mut rule) in all_rules(&w, 33).await.into_iter().enumerate() {
        // Three expired rules, then one rule coming due each second.
        rule.expires_at = if i < 3 {
            start
        } else {
            start + SignedDuration::from_secs(i as i64 + 28)
        };
        repo.update_mitigation(&rule).await.unwrap();
    }
    w.speaker.mute_flowspec_deletes.store(true, SeqCst);
    let reconciler = scheduler(&w);
    let pass = reconciler.expire_mitigations();
    tokio::pin!(pass);
    let renewals = run_attack_renewals(w.state.clone());
    tokio::pin!(renewals);
    for attempt in 1..=3 {
        assert!(futures_util::poll!(pass.as_mut()).is_pending());
        assert_eq!(w.speaker.all_deletes(), attempt);
        // At T+1 just one is due. The next turns renew the whole cohort.
        w.advance(1);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures_util::poll!(renewals.as_mut()).is_pending());
        // On later turns the previous extension isn't due until T+30.
        w.advance(29);
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(futures_util::poll!(renewals.as_mut()).is_pending());
        if attempt < 3 {
            assert!(futures_util::poll!(pass.as_mut()).is_pending());
        } else {
            assert!(pass.as_mut().await.is_err());
        }
        assert!(futures_util::poll!(renewals.as_mut()).is_pending());
        let deadline = w.clock.now() + SignedDuration::from_secs(60);
        assert_eq!(
            all_rules(&w, 33)
                .await
                .iter()
                .filter(|r| r.expires_at == deadline)
                .count(),
            30,
            "delete {attempt}"
        );
    }
    w.state.trigger_shutdown();
    assert!(futures_util::poll!(renewals.as_mut()).is_ready());
}

/// Between two 30 s speaker deletes, renewal gets one lifecycle turn. The
/// unlocked selection keeps up to 500 due rules, and the chunks commit under
/// that one lock acquisition instead of yielding a turn per hundred rules.
#[tokio::test(start_paused = true)]
async fn one_turn_between_two_thirty_second_deletes_renews_three_hundred_rules() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    use super::renewal_load::{all_rules, controller_on, seed_mock};
    let w = controller_on(&Db::Mock(repo.clone()), 120).await;
    seed_mock(&repo, &w, 502, 120).await;
    let start = w.clock.now();
    let rules = all_rules(&w, 502).await;
    assert_eq!(rules.len(), 502);
    for mut old in rules.into_iter().take(2) {
        old.expires_at = start;
        repo.update_mitigation(&old).await.unwrap();
    }
    let first_deadline = start + SignedDuration::from_secs(60);

    let reconciler = scheduler(&w);
    let pass = reconciler.expire_mitigations();
    tokio::pin!(pass);
    let renewals = run_attack_renewals(w.state.clone());
    tokio::pin!(renewals);

    w.speaker.mute_flowspec_deletes.store(true, SeqCst);
    assert!(futures_util::poll!(pass.as_mut()).is_pending());
    assert_eq!(w.speaker.all_deletes(), 1);
    // Renewal selects outside the lifecycle lock and waits behind the delete.
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());
    assert!(
        all_rules(&w, 502)
            .await
            .iter()
            .all(|r| r.expires_at <= first_deadline)
    );

    w.clock.advance(SignedDuration::from_secs(30));
    tokio::time::advance(Duration::from_secs(30)).await;
    // The delete times out and the pass queues for the lock behind renewal.
    assert!(futures_util::poll!(pass.as_mut()).is_pending());
    assert_eq!(w.speaker.all_deletes(), 1);
    // One renewal turn covers more than one chunk and keeps the lock to the
    // end, so the second delete cannot start between its chunks.
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());
    let between = all_rules(&w, 502)
        .await
        .iter()
        .filter(|r| r.expires_at > first_deadline)
        .count();
    println!("{between} renewed between two unanswered deletes");
    assert!(
        between >= 300,
        "only {between} rules renewed in the turn between two deletes"
    );
    assert_eq!(w.speaker.all_deletes(), 1);
    assert!(futures_util::poll!(pass.as_mut()).is_pending());
    assert_eq!(w.speaker.all_deletes(), 2);

    w.clock.advance(SignedDuration::from_secs(30));
    tokio::time::advance(Duration::from_secs(30)).await;
    assert!(pass.await.is_err());
    assert_eq!(w.speaker.all_deletes(), 2);
    assert_eq!(
        w.state.repo.pending_withdrawals(None).await.unwrap().len(),
        2
    );
    assert_eq!(
        all_rules(&w, 502)
            .await
            .iter()
            .filter(|r| r.expires_at > w.clock.now())
            .count(),
        between
    );

    w.state.trigger_shutdown();
    assert!(futures_util::poll!(renewals.as_mut()).is_ready());
}

/// A FlowSpec inventory read stalled for 90 s must not hold back renewal.
#[tokio::test(start_paused = true)]
async fn a_ninety_second_inventory_read_does_not_starve_a_live_renewal() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let w = World::new(&Db::mock(), |_| {});
    assert_eq!(w.event(ban("live")).await.0, StatusCode::ACCEPTED);
    w.advance(61);
    let before = live_rule(&w.rules().await, VICTIM).clone();
    assert_eq!(
        before.expires_at,
        before.created_at + SignedDuration::from_secs(120)
    );

    let reconciler = scheduler(&w);
    let pass = reconciler.reconcile();
    tokio::pin!(pass);
    let renewals = run_attack_renewals(w.state.clone());
    tokio::pin!(renewals);

    w.speaker.block_flowspec_read.store(true, SeqCst);
    assert!(futures_util::poll!(pass.as_mut()).is_pending());
    assert!(
        !w.speaker.block_flowspec_read.load(SeqCst),
        "the pass reached the stalled inventory read"
    );
    // The first check is immediate while the pass is stuck in its read.
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());
    let first = live_rule(&w.rules().await, VICTIM).clone();
    assert_eq!(
        first.expires_at,
        w.clock.now() + SignedDuration::from_secs(120)
    );

    for _ in 0..3 {
        w.advance(30);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(futures_util::poll!(renewals.as_mut()).is_pending());
        assert!(futures_util::poll!(pass.as_mut()).is_pending());
    }
    // 90 s have passed since the read started, past the original t=120 end,
    // but the separate renewal task kept the rule alive.
    assert!(w.clock.now() > before.expires_at);
    let during = live_rule(&w.rules().await, VICTIM).clone();
    assert!(during.is_active());
    assert!(during.expires_at > w.clock.now());
    assert_eq!(w.speaker.inner.announced_count().await, 1);

    w.speaker.release_flowspec_read.notify_one();
    pass.await.unwrap();
    w.state.trigger_shutdown();
    assert!(futures_util::poll!(renewals.as_mut()).is_ready());
    let after = live_rule(&w.rules().await, VICTIM).clone();
    assert!(after.is_active());
    assert!(after.expires_at > w.clock.now());
}

/// A renewal stuck in its locked read gives the lifecycle lock back at its
/// 1.5 s budget. A queued ban, operator withdrawal and speaker repair must
/// each finish their turn before the next renewal attempt starts.
#[tokio::test(start_paused = true)]
async fn ban_withdrawal_and_repair_take_turns_before_the_next_stalled_attempt() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let w = World::new(&Db::Mock(repo.clone()), |_| {});
    for victim in [VICTIM, "203.0.113.11", "203.0.113.12"] {
        assert_eq!(
            w.event(ban_for(victim, victim)).await.0,
            StatusCode::ACCEPTED
        );
    }
    w.advance(61);
    let ruled = w.rules().await;
    let withdraw_id = live_rule(&ruled, "203.0.113.11").mitigation_id;
    assert_eq!(w.speaker.inner.announced_count().await, 3);
    // Lose every speaker rule: the next pass must repair c (and a).
    w.speaker.inner.restart().await;
    assert_eq!(w.speaker.inner.announced_count().await, 0);

    let first = Arc::new(crate::db::MockPause::default());
    *repo.after_attack_read.lock().unwrap() = Some(first.clone());
    let renewals = run_attack_renewals(w.state.clone());
    tokio::pin!(renewals);
    // Preliminary selection is lock-free; the fresh bans read under the
    // lifecycle lock reaches the seeded pause.
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());
    assert!(repo.after_attack_read.lock().unwrap().is_none());

    // Queue a real ban, a real operator withdrawal and a real repair pass.
    let ban_call = w.call("POST", "/v1/events", ban_for("queued", "203.0.113.13"));
    tokio::pin!(ban_call);
    assert!(futures_util::poll!(ban_call.as_mut()).is_pending());
    let path = format!("/v1/mitigations/{withdraw_id}/withdraw");
    let withdraw_call = w.call("POST", &path, json!({"reason": "queued"}));
    tokio::pin!(withdraw_call);
    assert!(futures_util::poll!(withdraw_call.as_mut()).is_pending());
    let read = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let read = read.clone();
        w.speaker
            .before_flowspec_read
            .set(move || read.store(true, SeqCst));
    }
    let reconciler = scheduler(&w);
    let repair = reconciler.reconcile();
    tokio::pin!(repair);
    assert!(futures_util::poll!(repair.as_mut()).is_pending());
    assert!(
        read.load(SeqCst),
        "the repair reached its inventory read and lock"
    );

    // None has progressed while renewal still holds the lifecycle lock.
    assert_eq!(w.speaker.inner.announced_count().await, 0);
    let pending_rules = w.rules().await;
    assert!(
        pending_rules
            .iter()
            .all(|rule| !rule.victim_ip.contains("203.0.113.13")),
        "the queued ban did not run under the held lock"
    );
    assert!(live_rule(&pending_rules, "203.0.113.11").is_active());

    // The locked fresh read spends its 1.5 s budget and releases the lock.
    w.clock.advance(SignedDuration::from_millis(1500));
    tokio::time::advance(Duration::from_millis(1500)).await;
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());

    // Turns are granted in queue order; all three finish before the next
    // renewal attempt one second after the failed attempt completed.
    let start = tokio::time::Instant::now();
    let ((status, answer), (withdrawn, result), repaired) =
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(ban_call, withdraw_call, repair)
        })
        .await
        .expect("queued operations missed the pause");
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(withdrawn, StatusCode::OK, "{result}");
    repaired.unwrap();
    assert_eq!(tokio::time::Instant::now(), start);
    let rules = w.rules().await;
    assert!(live_rule(&rules, "203.0.113.13").is_active());
    assert_eq!(
        live_rule(&rules, "203.0.113.11").status,
        MitigationStatus::Withdrawn
    );
    let prefixes: Vec<_> = w
        .speaker
        .inner
        .list_active()
        .await
        .unwrap()
        .into_iter()
        .map(|rule| rule.nlri.dst_prefix)
        .collect();
    assert_eq!(prefixes.len(), 3, "{prefixes:?}");
    for victim in ["203.0.113.10", "203.0.113.12", "203.0.113.13"] {
        assert!(
            prefixes.iter().any(|prefix| prefix.contains(victim)),
            "missing repair for {victim}: {prefixes:?}"
        );
    }

    // The next attempt reaches the locked read only after all queued turns.
    let second = Arc::new(crate::db::MockPause::default());
    *repo.after_attack_read.lock().unwrap() = Some(second.clone());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());
    assert!(repo.after_attack_read.lock().unwrap().is_none());
    assert_eq!(w.speaker.inner.announced_count().await, 3);

    second.release.notify_one();
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());
    w.state.trigger_shutdown();
    assert!(futures_util::poll!(renewals.as_mut()).is_ready());
}
