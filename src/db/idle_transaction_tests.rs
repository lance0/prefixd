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

    sqlx::query("SET idle_in_transaction_session_timeout = '750ms'")
        .execute(&repo.pool)
        .await
        .unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(4225)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let mut tx = repo.write_transaction(5000, 5000).await.unwrap();
    let (pid, limit): (i32, i32) = sqlx::query_as("SELECT pg_backend_pid(), setting::int FROM pg_settings WHERE name='idle_in_transaction_session_timeout'")
        .fetch_one(&mut *tx).await.unwrap();
    assert_eq!(limit, 750);
    let release = async {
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
        gate.rollback().await
    };
    let wait = sqlx::query("SELECT pg_advisory_xact_lock(4225)").execute(&mut *tx);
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
