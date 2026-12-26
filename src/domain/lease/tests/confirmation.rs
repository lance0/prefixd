use super::*;
use crate::fence::{ControllerFence, fixture};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use tokio::sync::Notify;
use tokio::time::advance;

const PAIR: LeaseGeneration = LeaseGeneration {
    incarnation: 7,
    sequence: 1,
};
const LEASE: Duration = Duration::from_secs(60);

#[tokio::test(start_paused = true)]
async fn positive_read_before_late_renewal_cannot_restore_long_deadline() {
    for attempts in [1, 2] {
        let speaker = LostRenewal {
            before_apply: Some(Notify::new()),
            ..LostRenewal::new()
        };
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        keeper.recover(&speaker).await.unwrap();
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
        let due = Instant::now() + LEASE;
        for _ in 0..attempts {
            keeper.renew_once(&speaker).await;
            assert_eq!(keeper.health().last_renewal_result, Some("error"));
        }
        advance(due - Instant::now()).await;
        keeper.confirm_lapse(&speaker).await;
        // Only now does the server apply the first timed-out request.
        assert!(speaker.inner.renew_lease(OWNER, PAIR, 60).await.unwrap());
        let remote = speaker.observe_lease(OWNER).await.unwrap().unwrap();
        assert_eq!(remote.remaining_ms, 60_000);
        let health = keeper.health();
        assert_eq!(health.remaining_seconds, None, "attempts={attempts}");
        assert_eq!(health.state, LeaseState::Unknown);
        assert_eq!(health.confirmation_error, Some("consumed"));
        keeper.renew_once(&speaker.inner).await;
        assert_eq!(keeper.health().remaining_seconds, Some(60));
    }
}

#[tokio::test(start_paused = true)]
async fn positive_read_inside_renewal_flight_stays_under_cap() {
    let speaker = LostRenewal {
        before_apply: Some(Notify::new()),
        ..LostRenewal::new()
    };
    let keeper = LeaseKeeper::new(OWNER.into(), 60);
    keeper.recover(&speaker).await.unwrap();
    keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
    advance(Duration::from_secs(55)).await;
    let mut renewal = std::pin::pin!(keeper.renew_once(&speaker));
    assert!(futures_util::poll!(&mut renewal).is_pending());
    advance(Duration::from_secs(5)).await;
    assert_eq!(
        speaker
            .observe_lease(OWNER)
            .await
            .unwrap()
            .unwrap()
            .remaining_ms,
        120_000
    );
    keeper.confirm_lapse(&speaker).await;
    speaker.before_apply.as_ref().unwrap().notify_one();
    speaker.release.notify_one();
    renewal.await;
    assert_eq!(keeper.health().last_renewal_result, Some("error"));
    assert_eq!(keeper.health().remaining_seconds, Some(55));
}

fn active() -> LeaseKeeper {
    let keeper = LeaseKeeper::new(OWNER.into(), 60);
    keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
    keeper.observe_add(PAIR);
    keeper.take_readd();
    keeper
}

#[tokio::test(start_paused = true)]
async fn renewal_charges_reply_delay_to_countdown_and_overdue() {
    let keeper = active();
    let speaker = FaultyBlackholes::default();
    speaker.block_renewals.store(true, SeqCst);
    advance(Duration::from_secs(20)).await;
    let renewal = async {
        speaker.renewal_entered.notified().await;
        advance(Duration::from_secs(5)).await;
        speaker.release_renewal.notify_one();
    };
    tokio::join!(keeper.renew_once(&speaker), renewal);
    assert_eq!(keeper.health().last_renewal_result, Some("success"));
    assert_eq!(keeper.health().remaining_seconds, Some(55));
    advance(Duration::from_secs(35)).await;
    assert!(keeper.health().renewal_overdue);
}

#[tokio::test(start_paused = true)]
async fn delayed_leased_add_does_not_outlive_an_intervening_renewal() {
    for blackhole in [true, false] {
        let speaker = FaultyBlackholes::default();
        let keeper = LeaseKeeper::new(OWNER.into(), 60);
        let generation = speaker
            .announce_leased_blackhole(&route(), 60, fixture::auth())
            .await
            .unwrap()
            .0;
        keeper.observe_add(generation);
        keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
        speaker.delay_lease_reply.store(true, SeqCst);
        let add = async {
            if blackhole {
                let rule = crate::domain::BlackholeRule {
                    prefix: route().prefix(),
                    next_hop: route().next_hop(),
                    communities: route().communities().to_vec(),
                    large_communities: vec![],
                    owner: OWNER.into(),
                };
                crate::domain::add_checked_blackhole(
                    &crate::db::MockRepository::new(),
                    &speaker,
                    &leased_rule(600),
                    &rule,
                    &route(),
                    Some(&keeper),
                    RetryPolicy::Durable,
                    &crate::clock::SystemClock,
                    fixture::turn(),
                )
                .await
                .unwrap();
            } else {
                let rule = crate::domain::FlowSpecRule::new(
                    crate::domain::FlowSpecNlri {
                        dst_prefix: "192.0.2.1/32".into(),
                        protocol: Some(17),
                        ..Default::default()
                    },
                    crate::domain::FlowSpecAction::discard(),
                )
                .with_owner(OWNER);
                announce_flowspec(
                    &speaker,
                    &rule,
                    Some(&keeper),
                    RetryPolicy::Durable,
                    fixture::auth(),
                )
                .await
                .unwrap();
            }
        };
        let renew = async {
            speaker.lease_applied.notified().await;
            advance(Duration::from_secs(2)).await;
            keeper.renew_once(&speaker).await;
            assert_eq!(keeper.health().last_renewal_result, Some("success"));
            advance(Duration::from_secs(3)).await;
            speaker.release_lease_reply.notify_one();
        };
        tokio::time::timeout(LEASE, async { tokio::join!(add, renew) })
            .await
            .unwrap();
        assert_eq!(
            keeper.health().remaining_seconds,
            Some(57),
            "blackhole={blackhole}"
        );
        advance(Duration::from_secs(37)).await;
        assert!(keeper.renewal_overdue());
    }
}

#[tokio::test(start_paused = true)]
async fn stopped_active_rechecks_a_standby_renewed_pair_without_changing_its_bound() {
    let speaker = LostRenewal::new().inner;
    let active = LeaseKeeper::new(OWNER.into(), 60);
    let standby =
        LeaseKeeper::new(OWNER.into(), 60).with_fence(Arc::new(ControllerFence::new(false)));
    active.recover(&speaker).await.unwrap();
    // A ready writer restores the normal duration before standby adopts it.
    assert!(speaker.renew_lease(OWNER, PAIR, 60).await.unwrap());
    standby.recover(&speaker).await.unwrap();
    active.seed_from_active_rows(&[]);
    standby.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(10)));
    let bound = active.health().renew_until;
    assert_eq!(active.health().remaining_seconds, Some(180));
    advance(Duration::from_secs(40)).await;
    standby.renew_once(&speaker).await;
    advance(Duration::from_secs(20)).await;
    // First local lapse precedes the longer sample. The standby kept it live.
    active.confirm_lapse(&speaker).await;
    assert_eq!(active.health().remaining_seconds, Some(40));
    standby.renew_once(&speaker).await;
    advance(Duration::from_secs(20)).await;
    active.confirm_lapse(&speaker).await;
    assert_eq!(active.health().remaining_seconds, Some(40));
    active.renew_once(&speaker).await;
    assert_eq!(speaker.renewals.load(SeqCst), 3);
    let health = active.health();
    assert_eq!(health.state, LeaseState::Live);
    assert_eq!(health.renew_until, bound);
    assert_eq!(health.last_renewal_at, None);
    assert_eq!(health.renewal_stopped, Some(TTL_BOUND));
    assert!(health.renewal_overdue);
    standby.seed_from_active_rows(&[]);
    advance(Duration::from_secs(40)).await;
    assert_eq!(standby.health().state, LeaseState::Standby);
    assert_eq!(active.health().state, LeaseState::EstimateLapsed);
    active.confirm_lapse(&speaker).await;
    assert_eq!(active.health().state, LeaseState::Expired);
    assert_eq!(active.health().remaining_seconds, Some(0));
    assert_eq!(active.generation(), Some(PAIR));
}

#[tokio::test(start_paused = true)]
async fn before_ready_failed_reads_neither_cut_nor_outlast_the_adopted_end() {
    for active in [false, true] {
        let speaker = LostRenewal {
            read_delay: Duration::from_secs(1),
            ..LostRenewal::new()
        };
        let keeper =
            LeaseKeeper::new(OWNER.into(), 60).with_fence(Arc::new(ControllerFence::new(active)));
        keeper.recover(&speaker).await.unwrap();
        keeper.seed_from_active_rows(&[leased_rule(600)]);
        let end = speaker.inner.deadline.lock().unwrap().unwrap();
        // At the second failure exactly one lease is left.
        for (step, due) in [(60, false), (59, false), (20, true)] {
            advance(Duration::from_secs(step)).await;
            let failed = ReadGate::new(Err(PrefixdError::LeaseReadTimeout));
            failed.release.notify_one();
            keeper.confirm_lapse(&failed).await;
            assert_eq!(failed.reads.load(SeqCst), 1);
            keeper.renew_once(&speaker.inner).await;
            if !due {
                assert_eq!(*speaker.inner.deadline.lock().unwrap(), Some(end));
                assert_eq!(speaker.inner.renewals.load(SeqCst), 0);
            } else {
                assert_eq!(speaker.inner.renewals.load(SeqCst), 1);
                assert_eq!(
                    *speaker.inner.deadline.lock().unwrap(),
                    Some(Instant::now() + LEASE)
                );
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn before_ready_a_slow_read_does_not_let_the_lease_run_out() {
    let speaker = LostRenewal {
        read_delay: Duration::from_secs(10),
        ..LostRenewal::new()
    };
    let keeper =
        LeaseKeeper::new(OWNER.into(), 10).with_fence(Arc::new(ControllerFence::new(true)));
    keeper.recover(&speaker).await.unwrap();
    keeper.seed_from_active_rows(&[leased_rule(600)]);
    let end = speaker.inner.deadline.lock().unwrap().unwrap();
    while Instant::now() < end + LEASE {
        keeper.renew_once(&speaker.inner).await;
        advance(keeper.renew_interval()).await;
        let until = speaker.inner.deadline.lock().unwrap().unwrap();
        assert!(until > Instant::now(), "the lease ran out");
    }
}

#[tokio::test(start_paused = true)]
async fn before_ready_a_lease_shortened_by_another_process_is_renewed_at_once() {
    // In the second case the old end already ran below one lease by itself.
    for wait in [60, 65] {
        let speaker = LostRenewal::new().inner;
        let keeper =
            LeaseKeeper::new(OWNER.into(), 60).with_fence(Arc::new(ControllerFence::new(false)));
        keeper.recover(&speaker).await.unwrap();
        keeper.seed_from_active_rows(&[leased_rule(600)]);
        advance(LEASE).await;
        keeper.confirm_lapse(&speaker).await;
        let mut wake = std::pin::pin!(keeper.renew_requested.notified());
        assert!(
            futures_util::poll!(&mut wake).is_pending(),
            "still long enough"
        );
        advance(Duration::from_secs(wait)).await;
        assert!(speaker.renew_lease(OWNER, PAIR, 5).await.unwrap());
        keeper.confirm_lapse(&speaker).await;
        assert!(futures_util::poll!(&mut wake).is_ready(), "{wait}");
    }
}

#[tokio::test(start_paused = true)]
async fn before_ready_a_longer_read_does_not_hide_an_unfinished_renewal() {
    let speaker = LostRenewal {
        before_apply: Some(Notify::new()),
        ..LostRenewal::new()
    };
    let keeper =
        LeaseKeeper::new(OWNER.into(), 60).with_fence(Arc::new(ControllerFence::new(false)));
    keeper.recover(&speaker).await.unwrap();
    keeper.seed_from_active_rows(&[leased_rule(600)]);
    advance(Duration::from_secs(125)).await;
    let mut renewal = std::pin::pin!(keeper.renew_once(&speaker));
    assert!(futures_util::poll!(&mut renewal).is_pending());
    // Another process holds the lease longer, then the first renewal lands.
    assert!(speaker.inner.renew_lease(OWNER, PAIR, 300).await.unwrap());
    keeper.confirm_lapse(&speaker).await;
    speaker.before_apply.as_ref().unwrap().notify_one();
    speaker.release.notify_one();
    renewal.await;
    assert_eq!(keeper.health().last_renewal_result, Some("error"));
    advance(LEASE / 3).await;
    keeper.renew_once(&speaker.inner).await;
    let left = speaker.observe_lease(OWNER).await.unwrap().unwrap();
    assert_eq!(left.remaining_ms, 60_000);
}

#[tokio::test(start_paused = true)]
async fn a_standby_checks_an_adopted_longer_lease_before_a_normal_one_would_end() {
    let speaker = LostRenewal::new().inner;
    let standby =
        LeaseKeeper::new(OWNER.into(), 60).with_fence(Arc::new(ControllerFence::new(false)));
    standby.recover(&speaker).await.unwrap();
    standby.seed_from_active_rows(&[leased_rule(600)]);
    // The active controller renews to its own duration and then exits.
    assert!(speaker.renew_lease(OWNER, PAIR, 60).await.unwrap());
    let mut wake = std::pin::pin!(standby.renew_requested.notified());
    assert!(futures_util::poll!(&mut wake).is_pending());
    advance(LEASE / 3).await;
    standby.confirm_lapse(&speaker).await;
    assert!(futures_util::poll!(&mut wake).is_ready());
}

#[tokio::test(start_paused = true)]
async fn before_ready_restart_skips_immediately_then_ready_wakes_renewal() {
    let speaker = Arc::new(LostRenewal::new().inner);
    let end = *speaker.deadline.lock().unwrap();
    for active in [true, false] {
        let fence = Arc::new(ControllerFence::new(active));
        let keeper = Arc::new(LeaseKeeper::new(OWNER.into(), 60).with_fence(fence.clone()));
        keeper.recover(speaker.as_ref()).await.unwrap();
        let started = Instant::now();
        let task =
            start_lease_renewals_from_rows(keeper.clone(), speaker.clone(), &[leased_rule(600)])
                .unwrap();
        keeper.first_renewal(Duration::from_secs(2)).await;
        assert!(started.elapsed() < Duration::from_millis(10));
        assert_eq!(*speaker.deadline.lock().unwrap(), end);
        assert_eq!(keeper.health().last_renewal_at, None);
        if !active {
            fence.ready_recorded.notify_one();
            fence.set(true);
            tokio::time::timeout(Duration::from_secs(1), speaker.renewed.notified())
                .await
                .unwrap();
            assert_eq!(
                *speaker.deadline.lock().unwrap(),
                Some(Instant::now() + LEASE)
            );
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
}

struct ReadGate {
    release: Notify,
    reads: AtomicUsize,
    reply: Mutex<Result<Option<LeaseObservation>>>,
}

impl ReadGate {
    fn new(reply: Result<Option<LeaseObservation>>) -> Self {
        Self {
            release: Notify::new(),
            reads: AtomicUsize::new(0),
            reply: Mutex::new(reply),
        }
    }
}

#[async_trait::async_trait]
impl InjectionLeases for ReadGate {
    async fn incarnation(&self) -> Result<u64> {
        Ok(PAIR.incarnation + 1)
    }
    async fn observe_lease(&self, owner: &str) -> Result<Option<LeaseObservation>> {
        assert_eq!(owner, OWNER);
        self.reads.fetch_add(1, SeqCst);
        self.release.notified().await;
        std::mem::replace(&mut *self.reply.lock().unwrap(), Ok(None))
    }
    async fn renew_lease(&self, _: &str, _: LeaseGeneration, _: u32) -> Result<bool> {
        Ok(true)
    }
}

#[tokio::test(start_paused = true)]
async fn pending_owner_read_hides_long_adoption_after_local_lapse() {
    let keeper = LeaseKeeper::new(OWNER.into(), 60);
    keeper.recover(&LostRenewal::new().inner).await.unwrap();
    keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
    advance(LEASE - Duration::from_millis(1)).await;
    assert_eq!(keeper.health().remaining_seconds, Some(121));

    let speaker = ReadGate::new(Ok(Some(LeaseObservation {
        generation: PAIR,
        remaining_ms: 120_000,
    })));
    advance(Duration::from_millis(1)).await;
    let mut read = std::pin::pin!(keeper.confirm_lapse(&speaker));
    assert!(futures_util::poll!(&mut read).is_pending());
    assert_eq!(speaker.reads.load(SeqCst), 1);
    let pending = keeper.health();
    assert_eq!(pending.state, LeaseState::EstimateLapsed);
    assert_eq!(pending.remaining_seconds, None);
    assert!(pending.overdue_at_lapse);
    assert_eq!(keeper.metric_state(Some(0)), LeaseState::EstimateLapsed);

    speaker.release.notify_one();
    read.await;
    assert_eq!(keeper.health().remaining_seconds, Some(120));
    assert_eq!(keeper.metric_state(Some(0)), LeaseState::Live);
    assert!(keeper.health().renewal_overdue);
}

#[tokio::test(start_paused = true)]
async fn confirmation_worker_retries_timeout_and_failure_without_refreshing_proof() {
    let keeper = active();
    let speaker = ReadGate::new(Err(PrefixdError::Internal("unavailable".into())));
    let mut worker = std::pin::pin!(keeper.confirmations(&speaker));
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(speaker.reads.load(SeqCst), 0);
    advance(LEASE).await;
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(speaker.reads.load(SeqCst), 1);
    assert_eq!(keeper.health().state, LeaseState::EstimateLapsed);
    assert_eq!(keeper.metric_state(Some(0)), LeaseState::EstimateLapsed);
    advance(Duration::from_secs(2)).await;
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(keeper.health().confirmation_error, Some("timeout"));
    assert_eq!(keeper.health().remaining_seconds, None);
    assert_eq!(speaker.reads.load(SeqCst), 1, "no tight retry");
    speaker.release.notify_one();
    advance(Duration::from_secs(2)).await;
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(keeper.health().state, LeaseState::Unknown);
    assert_eq!(keeper.health().confirmation_error, Some("read_failed"));
    assert_eq!(keeper.metric_state(Some(0)), LeaseState::Unknown);
    *speaker.reply.lock().unwrap() = Ok(Some(LeaseObservation {
        generation: PAIR,
        remaining_ms: 9000,
    }));
    advance(Duration::from_secs(2)).await;
    assert!(futures_util::poll!(&mut worker).is_pending());
    advance(Duration::from_secs(1)).await;
    speaker.release.notify_one();
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(keeper.health().remaining_seconds, Some(8));
    assert!(keeper.health().renewal_overdue);
    advance(Duration::from_secs(8)).await;
    speaker.release.notify_one();
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(keeper.health().state, LeaseState::Expired);
    assert_eq!(keeper.metric_state(Some(0)), LeaseState::Expired);
    assert!(!keeper.take_readd());
}

#[tokio::test(start_paused = true)]
async fn late_owner_absence_cannot_overtake_writes_restart_or_fence_handoff() {
    for event in ["add", "renew", "restart", "handoff"] {
        let fence = Arc::new(ControllerFence::new(true));
        let keeper = active().with_fence(fence.clone());
        let speaker = ReadGate::new(Ok(None));
        advance(LEASE).await;
        let mut read = std::pin::pin!(keeper.confirm_lapse(&speaker));
        assert!(futures_util::poll!(&mut read).is_pending());
        let mut second = std::pin::pin!(keeper.confirm_lapse(&speaker));
        assert!(futures_util::poll!(&mut second).is_pending());
        assert_eq!(speaker.reads.load(SeqCst), 1);
        match event {
            "add" => keeper.observe_add(PAIR),
            "renew" => keeper.renew_once(&speaker).await,
            "restart" => keeper.probe_restart(&speaker).await,
            _ => {
                fence.set(false);
                fence.set(true);
            }
        }
        speaker.release.notify_one();
        read.await;
        assert_eq!(keeper.take_readd(), event == "restart");
        assert_eq!(
            keeper.health().state,
            if matches!(event, "add" | "renew") {
                LeaseState::Live
            } else {
                LeaseState::EstimateLapsed
            },
            "{event}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn consumed_samples_replacement_and_handoff_never_grant_authority() {
    let fence = Arc::new(ControllerFence::new(true));
    let keeper = active().with_fence(fence.clone());
    advance(LEASE).await;
    let speaker = ReadGate::new(Ok(Some(LeaseObservation {
        generation: PAIR,
        remaining_ms: 500,
    })));
    let mut read = std::pin::pin!(keeper.confirm_lapse(&speaker));
    assert!(futures_util::poll!(&mut read).is_pending());
    advance(Duration::from_millis(500)).await;
    speaker.release.notify_one();
    read.await;
    assert_eq!(keeper.health().confirmation_error, Some("consumed"));
    assert_eq!(keeper.health().state, LeaseState::Unknown);
    assert_eq!(keeper.health().remaining_seconds, None);
    advance(Duration::from_secs(2)).await;
    *speaker.reply.lock().unwrap() = Ok(Some(LeaseObservation {
        generation: LeaseGeneration {
            sequence: 2,
            ..PAIR
        },
        remaining_ms: 60000,
    }));
    speaker.release.notify_one();
    keeper.confirm_lapse(&speaker).await;
    assert_eq!(keeper.health().state, LeaseState::Expired);
    assert_eq!(keeper.generation(), Some(PAIR));
    assert!(!keeper.take_readd());
    fence.set(false);
    fence.set(true);
    assert_eq!(keeper.health().state, LeaseState::Unknown);
    assert_eq!(keeper.health().confirmation_error, Some("stale"));
    assert_eq!(keeper.health().remaining_seconds, None);
}
