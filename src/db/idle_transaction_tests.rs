use super::*;
use crate::db::turn_tests::postgres;

async fn single(pool: &PgPool) -> Repository {
    Repository::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap(),
    )
}

#[tokio::test]
async fn idle_limit_respects_the_phase_and_a_stricter_server_without_canceling_active_work() {
    let (_container, pool) = postgres().await;
    let repo = single(&pool).await;
    let scoped = repo.at_deadline(Instant::now() + Duration::from_secs(3));
    let mut tx = scoped.write_transaction(5000, 5000).await.unwrap();
    let idle: i32 = sqlx::query_scalar(
        "SELECT setting::int FROM pg_settings WHERE name='idle_in_transaction_session_timeout'",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!((1..=2500).contains(&idle), "{idle}");
    tx.rollback().await.unwrap();

    // Near the deadline the statement limit shrinks, but the idle limit keeps
    // its floor.
    let scoped = repo.at_deadline(Instant::now() + Duration::from_millis(700));
    let mut tx = scoped.write_transaction(5000, 5000).await.unwrap();
    let (idle, statement): (i32, i32) = sqlx::query_as(
        "SELECT max(setting::int) FILTER (WHERE name = 'idle_in_transaction_session_timeout'),
                max(setting::int) FILTER (WHERE name = 'statement_timeout')
           FROM pg_settings",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!((1..250).contains(&statement), "{statement}");
    assert_eq!(idle, 250);
    tx.rollback().await.unwrap();

    sqlx::query("SET idle_in_transaction_session_timeout = '750ms'")
        .execute(&repo.pool)
        .await
        .unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(917311)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let mut tx = repo.write_transaction(5000, 5000).await.unwrap();
    let (pid, limit): (i32, i32) = sqlx::query_as("SELECT pg_backend_pid(), setting::int FROM pg_settings WHERE name='idle_in_transaction_session_timeout'")
        .fetch_one(&mut *tx).await.unwrap();
    assert_eq!(limit, 750);
    let release = async {
        let waited = async {
            loop {
                let active: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT FROM pg_stat_activity a JOIN pg_locks l USING(pid)
                 WHERE pid=$1 AND state='active' AND locktype='advisory' AND NOT granted
                 AND clock_timestamp()-query_start > $2::int * interval '1 millisecond')",
                )
                .bind(pid)
                .bind(limit)
                .fetch_one(&pool)
                .await
                .unwrap();
                if active {
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), waited)
            .await
            .expect("the writer waits past the idle limit");
        gate.rollback().await
    };
    let wait = sqlx::query("SELECT pg_advisory_xact_lock(917311)").execute(&mut *tx);
    tokio::try_join!(wait, release).unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn idle_limit_for_origin_tagging_is_local_and_leaves_active_limits_alone() {
    let (_container, pool) = postgres().await;
    let repo = single(&pool).await;
    // Observe the real startup UPDATE even on a fresh database with no rows.
    sqlx::raw_sql(
        "SET statement_timeout = '9s'; SET lock_timeout = '7s';
         SET default_transaction_isolation = 'repeatable read';
         CREATE TEMP TABLE observed (idle int, statement_limit text, lock_limit text, isolation text);
         CREATE FUNCTION pg_temp.observe_limits() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           INSERT INTO observed SELECT setting::int, current_setting('statement_timeout'),
             current_setting('lock_timeout'), current_setting('transaction_isolation')
             FROM pg_settings WHERE name = 'idle_in_transaction_session_timeout';
           RETURN NULL;
         END $$;
         CREATE TRIGGER observe_limits AFTER UPDATE ON mitigations
         FOR EACH STATEMENT EXECUTE FUNCTION pg_temp.observe_limits();"
    ).execute(&repo.pool).await.unwrap();
    repo.tag_unknown_origin("test", crate::config::OperationMode::Enforced)
        .await
        .unwrap();
    let (idle, statement, lock, isolation, after): (i32, String, String, String, String) =
        sqlx::query_as(
            "SELECT *, current_setting('idle_in_transaction_session_timeout') FROM observed",
        )
        .fetch_one(&repo.pool)
        .await
        .unwrap();
    assert_eq!(idle, 5000);
    assert_eq!(statement, "9s");
    assert_eq!(lock, "7s");
    assert_eq!(isolation, "repeatable read");
    assert_eq!(after, "0");
}

#[test]
fn shown_milliseconds_reads_every_unit_postgres_prints() {
    for (shown, ms) in [("0", 0), ("750ms", 750), ("5s", 5_000), ("2min", 120_000)] {
        assert_eq!(shown_milliseconds(shown), Some(ms), "{shown}");
    }
    assert_eq!(shown_milliseconds("1h"), Some(3_600_000));
    assert_eq!(shown_milliseconds("24d"), Some(2_073_600_000));
    assert_eq!(shown_milliseconds("2147483647ms"), Some(2_147_483_647));
    for shown in ["", "ms", "5 s", "-1", "1.5s", "5us"] {
        assert_eq!(shown_milliseconds(shown), None, "{shown}");
    }
}

/// With a REPEATABLE READ session default, the transaction snapshot starts at
/// the first statement that takes one. Registration's setup must not take it
/// before LOCK TABLE, or the waiting registration cannot see the row the first
/// one committed and its INSERT ... ON CONFLICT fails with 40001.
#[tokio::test]
async fn concurrent_registration_under_repeatable_read_snapshots_after_the_lock() {
    let (_container, pool) = postgres().await;
    let options = pool
        .connect_options()
        .as_ref()
        .clone()
        .options([("default_transaction_isolation", "repeatable read")]);
    let repeatable = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    let isolation: String = sqlx::query_scalar("SHOW default_transaction_isolation")
        .fetch_one(&repeatable)
        .await
        .unwrap();
    assert_eq!(isolation, "repeatable read");
    let (first, second) = (
        Repository::new(repeatable.clone()),
        Repository::new(repeatable.clone()),
    );
    let target = crate::domain::SpeakerTarget {
        backend: "rustbgpd",
        endpoint: "http://192.0.2.10:50051".into(),
        namespace: "GLOBAL",
    };

    // Hold the registration lock until both registrations have begun, set
    // their limits and wait for it.
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE speaker_pop_bindings IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let release = async {
        let waiting = async {
            loop {
                let waiters: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING (pid)
                     WHERE l.relation = 'speaker_pop_bindings'::regclass AND NOT l.granted
                       AND a.wait_event_type = 'Lock'
                       AND a.query LIKE 'LOCK TABLE speaker_pop_bindings%'",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                if waiters == 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("both registrations wait for the lock");
        gate.commit().await.unwrap();
    };
    let (first, second, ()) = tokio::join!(
        first.register_speaker_target("rr-pop", &target, false),
        second.register_speaker_target("rr-pop", &target, false),
        release,
    );
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(first.target_id(), second.target_id());
}

/// After PostgreSQL ends an idle transaction, its connection is gone. The next
/// checkout from a one-connection pool gets a new backend.
#[tokio::test]
async fn pool_replaces_a_connection_the_idle_limit_ended() {
    let (_container, pool) = postgres().await;
    let repo = single(&pool).await;
    // A stricter server value also wins over the 250 ms floor.
    sqlx::query("SET idle_in_transaction_session_timeout = '200ms'")
        .execute(&repo.pool)
        .await
        .unwrap();
    let mut tx = repo.begin_startup_or_access_write().await.unwrap();
    let (pid, limit): (i32, String) = sqlx::query_as(
        "SELECT pg_backend_pid(), current_setting('idle_in_transaction_session_timeout')",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(limit, "200ms");
    let ended = async {
        loop {
            let alive: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pid = $1)")
                    .bind(pid)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            if !alive {
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), ended)
        .await
        .expect("the idle limit ends the backend");
    drop(tx);
    let next: i32 = tokio::time::timeout(
        Duration::from_secs(10),
        sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&repo.pool),
    )
    .await
    .expect("the pool hands out a connection")
    .unwrap();
    assert_ne!(next, pid);
}
