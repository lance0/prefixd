//! ADR 045 §5: what can change between the candidate read, decision and COMMIT.
use super::*;
use crate::db::turn_tests::{postgres, wait_backend_gone};
use crate::domain::{Mitigation, SpeakerTarget, WithdrawalRequest};
use crate::error::PrefixdError;
use crate::observability::metrics::METRICS_TEST_LOCK;
use crate::scheduler::renewal::renew_due;

pub(super) const DECISION: &str = "/* renewal decision */%";

pub(super) async fn lock_control(
    pool: &PgPool,
    pop: &str,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM automation_controls WHERE pop = $1 FOR UPDATE")
        .bind(pop)
        .execute(&mut *barrier)
        .await
        .unwrap();
    barrier
}

async fn due(pool: &PgPool) -> (World, Mitigation) {
    let start = now() - SignedDuration::from_secs(90);
    let w = World::at(
        &Db::Postgres(pool.clone()),
        Arc::new(ManualClock::new(start)),
        |_| {},
    );
    let (status, answer) = w.event(ban("due")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let rule = w.rules().await.pop().unwrap();
    w.advance(90);
    (w, rule)
}

pub(super) async fn block(
    pool: &PgPool,
    trigger: &'static str,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    Db::sql(
        pool,
        "CREATE FUNCTION block_writer() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_advisory_xact_lock(742, 31); RETURN NEW; END $$",
    )
    .await;
    Db::sql(pool, trigger).await;
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(742, 31)")
        .execute(&mut *barrier)
        .await
        .unwrap();
    barrier
}

pub(super) const ON_UPDATE: &str = "CREATE TRIGGER block_update BEFORE UPDATE ON mitigations
    FOR EACH ROW EXECUTE FUNCTION block_writer()";
pub(super) const AT_COMMIT: &str =
    "CREATE CONSTRAINT TRIGGER block_commit AFTER UPDATE ON mitigations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION block_writer()";

#[tokio::test]
async fn config_guards_are_bounded_while_the_decision_update_is_blocked() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let (w, before) = due(&pool).await;
    let barrier = block(&pool, ON_UPDATE).await;
    let state = &w.state;
    let result = while_waiting(&pool, DECISION, renew_due(state, &w.turn()), async {
        assert!(state.playbooks.try_write().is_err());
        assert!(state.correlation_config.try_write().is_err());
        assert!(state.inventory.try_write().is_err());
    })
    .await;
    assert!(result.is_err(), "blocked decision: {result:?}");
    assert!(state.playbooks.try_write().is_ok());
    assert!(state.correlation_config.try_write().is_ok());
    assert!(state.inventory.try_write().is_ok());
    barrier.rollback().await.unwrap();
    assert_eq!(w.rules().await, [before]);
}

/// Only Tokio's clock moves during the wait. The trigger reads the limit that
/// PostgreSQL applies to the decision.
#[tokio::test]
async fn a_config_wait_shortens_the_decision_or_ends_the_attempt() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    Db::sql(&pool, "CREATE TABLE decision_limit (ms int)").await;
    Db::sql(
        &pool,
        "CREATE FUNCTION keep_limit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO decision_limit SELECT setting::int FROM pg_settings
            WHERE name = 'statement_timeout';
            RETURN NEW;
        END $$",
    )
    .await;
    Db::sql(
        &pool,
        "CREATE TRIGGER keep_limit BEFORE UPDATE ON mitigations
        FOR EACH ROW EXECUTE FUNCTION keep_limit()",
    )
    .await;
    for (waited, renews) in [(400, true), (1_000, false)] {
        reset(&pool).await;
        let (w, before) = due(&pool).await;
        let state = &w.state;
        let turn = w.turn();
        let barrier = lock_control(&pool, &state.settings.pop).await;
        let renewal = renew_due(state, &turn);
        tokio::pin!(renewal);
        let pid = tokio::select! {
            result = &mut renewal => panic!("no control wait: {result:?}"),
            pid = lock_waiter(&pool, "%automation_controls%FOR SHARE%") => pid,
        };
        let books = state.playbooks.write().await;
        barrier.rollback().await.unwrap();
        // The rows are locked and only the config lock is missing.
        tokio::select! {
            result = &mut renewal => panic!("no config wait: {result:?}"),
            _ = async {
                while !sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid)
                     WHERE pid = $1 AND l.relation = 'mitigations'::regclass
                       AND l.mode = 'RowShareLock' AND a.state = 'idle in transaction')",
                )
                .bind(pid)
                .fetch_one(&pool)
                .await
                .unwrap()
                {}
            } => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(waited)).await;
        tokio::time::resume();
        drop(books);
        let result = renewal.await;
        let limits: Vec<i32> = sqlx::query_scalar("DELETE FROM decision_limit RETURNING ms")
            .fetch_all(&pool)
            .await
            .unwrap();
        if renews {
            assert_eq!(result.unwrap(), 1);
            // 1,500 ms less the wait and the 500 ms release reserve.
            assert!(matches!(limits[..], [1..=600]), "{limits:?}");
        } else {
            assert!(
                matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)),
                "{result:?}"
            );
            assert!(limits.is_empty(), "{limits:?}");
            assert_eq!(w.rules().await, [before]);
        }
        assert!(state.playbooks.try_write().is_ok());
        assert!(state.correlation_config.try_write().is_ok());
        assert!(state.inventory.try_write().is_ok());
        // The client rolls back; the server need not end the session.
        tokio::time::timeout(
            Duration::from_secs(10),
            sqlx::query("SELECT 1 FROM mitigations FOR UPDATE").execute(&pool),
        )
        .await
        .expect("the row is free")
        .unwrap();
        let alive: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)")
                .bind(pid)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(alive, "the session was ended, not rolled back");
    }
}

#[tokio::test]
async fn the_decision_sees_changes_committed_during_the_control_wait() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    for change in [
        "end",
        "paired unban",
        "safelist",
        "policy",
        "inventory",
        "source",
        "lost",
        "regained",
    ] {
        reset(&pool).await;
        let (w, before) = due(&pool).await;
        let mut barrier = lock_control(&pool, &w.state.settings.pop).await;
        let result = while_waiting(
            &pool,
            "%automation_controls%FOR SHARE%",
            renew_due(&w.state, &w.turn()),
            async {
                match change {
                    "end" => {
                        sqlx::query("INSERT INTO attack_ends VALUES ($1, clock_timestamp(), 'unban')")
                            .bind(before.triggering_event_id).execute(&mut *barrier).await.unwrap();
                    }
                    "paired unban" => super::renewal::store_unban(&w, "due").await,
                    "safelist" => {
                        sqlx::query("INSERT INTO safelist (prefix,added_at,added_by) VALUES ($1,clock_timestamp(),'test')")
                            .bind(VICTIM).execute(&mut *barrier).await.unwrap();
                    }
                    "policy" => w.state.playbooks.write().await.value.playbooks.clear(),
                    "inventory" => *w.state.inventory.write().await = Inventory::new(vec![]),
                    "source" => w.state.correlation_config.write().await.sources.clear(),
                    "lost" => w.state.fence.set(false),
                    "regained" => {
                        w.state.fence.set(false);
                        w.state.fence.set(true);
                    }
                    _ => unreachable!(),
                }
                barrier.commit().await.unwrap();
            },
        )
        .await;
        if matches!(change, "lost" | "regained") {
            assert!(
                matches!(result, Err(PrefixdError::FenceLost)),
                "{change}: {result:?}"
            );
        } else {
            assert_eq!(result.unwrap(), 0, "{change}");
        }
        assert_eq!(w.rules().await, [before], "{change}");
    }
}

#[tokio::test]
async fn a_waiting_renewal_sees_a_pause() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let (w, before) = due(&pool).await;
    let mut barrier = pool.begin().await.unwrap();
    let changed = sqlx::query(
        "UPDATE automation_controls SET paused=true, revision=revision+1,
        paused_at=clock_timestamp(), paused_by='test', reason='pause' WHERE pop=$1",
    )
    .bind(&w.state.settings.pop)
    .execute(&mut *barrier)
    .await
    .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    let result = while_waiting(
        &pool,
        "%automation_controls%FOR SHARE%",
        renew_due(&w.state, &w.turn()),
        async {
            barrier.commit().await.unwrap();
        },
    )
    .await;
    assert_eq!(result.unwrap(), 0);
    assert_eq!(w.rules().await, [before]);
}

#[tokio::test]
async fn a_lost_and_regained_turn_aborts_before_commit() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let (w, before) = due(&pool).await;
    let barrier = block(&pool, ON_UPDATE).await;
    let result = while_waiting(&pool, DECISION, renew_due(&w.state, &w.turn()), async {
        w.state.fence.set(false);
        w.state.fence.set(true);
        barrier.rollback().await.unwrap();
    })
    .await;
    assert!(matches!(result, Err(PrefixdError::FenceLost)), "{result:?}");
    assert_eq!(w.rules().await, [before]);
}

fn expiry(rule: &Mitigation) -> WithdrawalRequest {
    WithdrawalRequest::new(
        rule,
        true,
        "system",
        "scheduler",
        "TTL expired".into(),
        false,
    )
    .unwrap()
}

#[tokio::test]
async fn a_deferred_renewal_commit_rejects_a_stale_expiry_candidate() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let (w, before) = due(&pool).await;
    let barrier = block(&pool, AT_COMMIT).await;
    let repo = &w.state.repo;
    // A successor sees the old deadline while the first controller waits
    // for its COMMIT. The application clock crosses that deadline.
    let result = while_waiting(&pool, "COMMIT%", renew_due(&w.state, &w.turn()), async {
        assert!(w.state.playbooks.try_write().is_ok());
        assert!(w.state.correlation_config.try_write().is_ok());
        assert!(w.state.inventory.try_write().is_ok());
        w.advance(31);
        let old = repo
            .get_mitigation(before.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert!(old.expires_at < w.clock.now());
        let request = expiry(&old);
        let result = while_waiting(
            &pool,
            "%mitigations%FOR UPDATE%",
            repo.begin_withdrawal(&request, None),
            async {
                barrier.rollback().await.unwrap();
            },
        )
        .await;
        assert!(
            matches!(result, Err(PrefixdError::Conflict { .. })),
            "{result:?}"
        );
    })
    .await;
    assert_eq!(result.unwrap(), 1);
    let after = w.rules().await.pop().unwrap();
    assert!(after.is_active() && after.expires_at > w.clock.now());
    assert!(after.updated_at > before.updated_at);
    assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    w.clock.set(after.expires_at);
    w.sweep().await;
    assert!(
        !repo
            .get_mitigation(after.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
}

#[tokio::test]
async fn a_pending_withdrawal_committed_during_the_control_wait_wins() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let (w, before) = due(&pool).await;
    let barrier = block(
        &pool,
        "CREATE CONSTRAINT TRIGGER block_commit AFTER INSERT ON withdrawal_requests
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION block_writer()",
    )
    .await;
    let control = lock_control(&pool, &w.state.settings.pop).await;
    let request = expiry(&before);
    let repo = &w.state.repo;
    let begin = repo.begin_withdrawal(&request, None);
    tokio::pin!(begin);
    tokio::select! {
        result = &mut begin => panic!("withdrawal COMMIT did not wait: {result:?}"),
        _ = lock_waiter(&pool, "COMMIT%") => {}
    }
    let turn = w.turn();
    let renew = renew_due(&w.state, &turn);
    tokio::pin!(renew);
    tokio::select! {
        result = &mut renew => panic!("renewal did not wait for the control row: {result:?}"),
        _ = lock_waiter(&pool, "%automation_controls%FOR SHARE%") => {}
    }
    barrier.rollback().await.unwrap();
    let result = begin.await.unwrap();
    assert_eq!(result.operation_id, request.operation_id);
    control.rollback().await.unwrap();
    let count = renew.await.unwrap();
    assert_eq!(count, 0);
    assert_eq!(
        repo.get_mitigation(before.mitigation_id).await.unwrap(),
        Some(before)
    );
}

#[tokio::test]
async fn a_binding_change_committed_during_the_control_wait_is_an_error() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let base = settings();
    let target = SpeakerTarget::from_config(&base.bgp).unwrap();
    let binding = Db::Postgres(pool.clone())
        .repo()
        .register_speaker_target(&base.pop, &target, false)
        .await
        .unwrap();
    let mut w = World::at(
        &Db::Postgres(pool.clone()),
        Arc::new(ManualClock::new(now() - SignedDuration::from_secs(90))),
        |_| {},
    );
    w.state = w.state.with_speaker_binding(binding).unwrap();
    let (status, answer) = w.event(ban("bound")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let before = w.rules().await;
    w.advance(90);
    let mut barrier = lock_control(&pool, &w.state.settings.pop).await;
    let result = while_waiting(
        &pool,
        "%automation_controls%FOR SHARE%",
        renew_due(&w.state, &w.turn()),
        async {
            sqlx::query("DELETE FROM speaker_pop_bindings WHERE pop = $1")
                .bind(&w.state.settings.pop)
                .execute(&mut *barrier)
                .await
                .unwrap();
            barrier.commit().await.unwrap();
        },
    )
    .await;
    assert_eq!(
        result.unwrap_err().to_string(),
        crate::domain::binding_mismatch().to_string()
    );
    assert_eq!(w.rules().await, before);
}

#[tokio::test]
async fn a_dropped_commit_reply_is_never_reported_as_renewed() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let (w, before) = due(&pool).await;
    let barrier = block(&pool, AT_COMMIT).await;
    let result = while_waiting(&pool, "COMMIT%", renew_due(&w.state, &w.turn()), async {
        let pid = lock_waiter(&pool, "COMMIT%").await;
        let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(terminated);
        wait_backend_gone(&pool, pid).await;
    })
    .await;
    assert!(result.is_err(), "unknown COMMIT: {result:?}");
    barrier.rollback().await.unwrap();
    assert_eq!(w.rules().await, [before]);
}
