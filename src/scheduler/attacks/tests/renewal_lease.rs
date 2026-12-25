//! The controller lease follows committed deadlines, never prepared grants.
use super::renewal_races::lock_control;
use super::renewal_ticks::scheduler;
use super::*;
use crate::bgp::FlowSpecReader;
use crate::db::postgres_server::with_frozen_client;
use crate::db::turn_tests::{
    configure_synchronous_standby, postgres, postgres_own, wait_backend_gone, wait_sync_rep,
};
use crate::domain::LeaseKeeper;
use crate::observability::metrics::METRICS_TEST_LOCK;
use crate::scheduler::renewal::renew_due;
use sqlx::postgres::PgPoolOptions;

const OWNER: &str = "prefixd.iad1.0123456789abcdef";

pub(super) fn leased(db: &Db, start: Timestamp) -> World {
    leased_with(db, Arc::new(ManualClock::new(start)), PLAYBOOKS, |_| {})
}

pub(super) fn leased_with(
    db: &Db,
    clock: Arc<ManualClock>,
    playbooks: &str,
    tweak: impl FnOnce(&mut Settings),
) -> World {
    let mut w = World::in_dir_playbooks(db, clock, ".".into(), playbooks, |settings| {
        settings.bgp.rustbgpd = Some(crate::config::RustBgpdConfig {
            leased_flowspec: true,
            ..Default::default()
        });
        tweak(settings);
    });
    let lease = LeaseKeeper::new(OWNER.into(), 60).with_fence(w.state.fence.clone());
    w.state = w.state.with_lease(Arc::new(lease)).unwrap();
    w
}

async fn admit(w: &World, body: Value) {
    let (status, response) = w.event(body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
}

#[tokio::test]
async fn an_older_inventory_cannot_erase_the_latest_of_three_committed_extensions() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let db = Db::mock();
    let w = leased(&db, now());
    admit(&w, pair("slow")).await;
    w.advance(90);
    admit(&w, ban_for("fast", "203.0.113.11")).await;
    w.advance(60);
    let lease = w.state.lease.as_ref().unwrap();
    let generation = lease.intent_generation();
    let stale = crate::domain::leased_expiry(&w.rules().await, OWNER);
    assert_eq!(stale, Some(w.clock.now() + SignedDuration::from_secs(150)));
    assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 3);
    let latest = Some(w.clock.now() + SignedDuration::from_secs(300));
    assert_eq!(lease.health().renew_until, latest);
    assert!(lease.observe_intent_expiry_if(generation, stale));
    assert_eq!(lease.health().renew_until, latest);
    assert_eq!(w.speaker.leased_flowspec_adds.load(SeqCst), 3);
    assert_eq!(w.speaker.renewals.load(SeqCst), 0);

    // A replacement starts from durable intent, not its predecessor's keeper.
    let restarted = leased(&db, w.clock.now());
    let keeper = restarted.state.lease.as_ref().unwrap();
    keeper.seed_from_active_rows(&restarted.rules().await);
    assert_eq!(keeper.health().renew_until, latest);
    restarted.state.fence.set(false);
    assert!(restarted.state.fence.begin_turn().is_err());
    restarted.advance(60);
    let before = restarted.rules().await;
    let renewals = crate::scheduler::run_attack_renewals(restarted.state.clone());
    tokio::pin!(renewals);
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());
    assert_eq!(restarted.rules().await, before);
    restarted.state.fence.set(true);
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());
    // No complete reconciliation read yet. Only the shorter step is due.
    let after = restarted.rules().await;
    assert_eq!(
        after
            .iter()
            .zip(&before)
            .filter(|(new, old)| new.expires_at > old.expires_at)
            .count(),
        1
    );
    assert_eq!(keeper.health().renew_until, latest);
    assert_eq!(restarted.speaker.leased_flowspec_adds.load(SeqCst), 0);
    scheduler(&restarted).reconcile().await.unwrap();
    assert_eq!(restarted.speaker.leased_flowspec_adds.load(SeqCst), 3);
    assert!(
        restarted
            .rules()
            .await
            .iter()
            .all(|r| r.expires_at > restarted.clock.now() + SignedDuration::from_secs(60))
    );
}

#[tokio::test]
async fn a_later_unleased_deadline_does_not_prolong_the_lease() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let db = Db::mock();
    let plain = World::new(&db, |_| {});
    admit(&plain, pair("plain")).await;
    let w = leased(&db, plain.clock.now() + SignedDuration::from_secs(90));
    admit(&w, ban_for("leased", "203.0.113.11")).await;
    w.advance(60);
    assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 3);
    let lease = w.state.lease.as_ref().unwrap();
    assert_eq!(
        lease.health().renew_until,
        Some(w.clock.now() + SignedDuration::from_secs(120))
    );
    assert_eq!(
        w.rules().await.iter().map(|m| m.expires_at).max(),
        Some(w.clock.now() + SignedDuration::from_secs(300))
    );
}

#[tokio::test(start_paused = true)]
async fn database_loss_stops_renewing_at_the_new_bound_and_recovery_expires_the_rule() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let w = leased(
        &Db::Mock(repo.clone()),
        now() - SignedDuration::from_secs(60),
    );
    admit(&w, ban("outage")).await;
    w.advance(60);
    assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 1);
    let lease = w.state.lease.as_ref().unwrap();
    let bound = w.clock.now() + SignedDuration::from_secs(120);
    assert_eq!(lease.health().renew_until, Some(bound));
    repo.fail_active_reads.store(true, SeqCst);
    repo.fail_attack_reads.store(true, SeqCst);
    for elapsed in (20..=180).step_by(20) {
        w.advance(20);
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(renew_due(&w.state, &w.turn()).await.is_err());
        lease.renew_once(w.speaker.as_ref()).await;
        assert_eq!(lease.health().renew_until, Some(bound));
        if elapsed == 140 {
            assert_eq!(w.speaker.renewals.load(SeqCst), 7);
        }
    }
    assert_eq!(lease.health().renewal_stopped, Some("ttl_bound"));
    assert!(w.speaker.renewals.load(SeqCst) <= 8);
    w.speaker.inner.expire_lease(OWNER).await;
    assert!(w.speaker.inner.list_active().await.unwrap().is_empty());
    repo.fail_active_reads.store(false, SeqCst);
    repo.fail_attack_reads.store(false, SeqCst);
    scheduler(&w).reconcile().await.unwrap();
    assert!(!w.rules().await[0].is_active());
    assert_eq!(w.speaker.leased_flowspec_adds.load(SeqCst), 1);
}

#[tokio::test]
async fn a_blocked_or_failed_write_does_not_raise_the_lease_bound() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let w = leased(
        &Db::Postgres(pool.clone()),
        now() - SignedDuration::from_secs(90),
    );
    admit(&w, ban("held")).await;
    w.advance(90);
    let before = w.rules().await;
    let lease = w.state.lease.as_ref().unwrap();
    let barrier = lock_control(&pool, &w.state.settings.pop).await;
    let result = while_waiting(
        &pool,
        "%automation_controls%FOR SHARE%",
        renew_due(&w.state, &w.turn()),
        async {},
    )
    .await;
    assert!(result.is_err());
    barrier.rollback().await.unwrap();
    assert_eq!(lease.health().renew_until, Some(before[0].expires_at));
    Db::sql(
        &pool,
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'seeded'; END $$;
        CREATE TRIGGER refuse BEFORE UPDATE ON mitigations FOR EACH ROW EXECUTE FUNCTION refuse()",
    )
    .await;
    assert!(renew_due(&w.state, &w.turn()).await.is_err());
    assert_eq!(lease.health().renew_until, Some(before[0].expires_at));
    assert_eq!(w.rules().await, before);
}

#[tokio::test]
async fn an_unknown_commit_publishes_nothing_until_a_complete_read() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, base) = postgres_own().await;
    const APP: &str = "prefixd-renewal-lease";
    let pool = PgPoolOptions::new()
        .connect_with(
            base.connect_options()
                .as_ref()
                .clone()
                .application_name(APP),
        )
        .await
        .unwrap();
    let w = leased(&Db::Postgres(pool), now() - SignedDuration::from_secs(90));
    admit(&w, ban("lost")).await;
    w.advance(90);
    let lease = w.state.lease.as_ref().unwrap();
    let old = w.rules().await[0].expires_at;
    configure_synchronous_standby(
        &base,
        "ALTER SYSTEM SET synchronous_standby_names = 'prefixd_missing_standby'",
        "prefixd_missing_standby",
    )
    .await;
    let turn = w.turn();
    let call = renew_due(&w.state, &turn);
    tokio::pin!(call);
    let pid = with_frozen_client(async {
        let pid = tokio::select! {
            result = &mut call => panic!("COMMIT did not wait: {result:?}"),
            pid = wait_sync_rep(&base, APP) => pid,
        };
        let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&base)
            .await
            .unwrap();
        assert!(terminated);
        assert!(call.await.is_err());
        pid
    })
    .await;
    wait_backend_gone(&base, pid).await;
    configure_synchronous_standby(&base, "ALTER SYSTEM RESET synchronous_standby_names", "").await;
    let committed = w.rules().await[0].expires_at;
    assert!(committed > old);
    assert_eq!(lease.health().renew_until, Some(old));
    scheduler(&w).reconcile().await.unwrap();
    assert_eq!(lease.health().renew_until, Some(committed));
}
