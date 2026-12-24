//! Read-only observation. Never wait for a checkout or read a saved rule.
use crate::error::{PrefixdError, Result};
use sqlx::{Connection, PgConnection, PgPool};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WithdrawalBacklog {
    pub pending: i64,
    pub oldest_seconds: f64,
    pub clock_skew: bool,
}

// One database instant, even if a lock delays the SELECT. A WHERE on target_id
// would silently turn a registration mismatch into a smaller or empty queue.
async fn aggregate(
    connection: &mut PgConnection,
    pop: &str,
    target: Option<Uuid>,
) -> Result<WithdrawalBacklog> {
    let (pending, oldest_seconds, clock_skew, mismatches): (i64, f64, bool, i64) = sqlx::query_as(
        r#"SELECT count(*),
                  greatest(extract(epoch FROM now() - min(requested_at)), 0)::float8,
                  coalesce(bool_or(requested_at > now()), false),
                  count(*) FILTER (WHERE target_id IS DISTINCT FROM $2)
           FROM withdrawal_requests WHERE pop = $1 AND completed_at IS NULL"#,
    )
    .bind(pop)
    .bind(target)
    .fetch_one(connection)
    .await?;
    if mismatches != 0 {
        return Err(crate::domain::binding_mismatch());
    }
    Ok(WithdrawalBacklog {
        pending,
        oldest_seconds,
        clock_skew,
    })
}

pub(super) async fn query(
    pool: &PgPool,
    pop: &str,
    target: Option<Uuid>,
) -> Result<WithdrawalBacklog> {
    tokio::time::timeout(
        Duration::from_secs(3),
        read(pool, pop, target, Duration::from_millis(500)),
    )
    .await
    .map_err(|_| PrefixdError::DatabaseBudgetExceeded)?
}

/// A pool connection that leaves one slot free for lifecycle work. It never
/// waits for a busy pool: when no spare slot exists it fails at once.
pub(super) async fn spare_connection(
    pool: &PgPool,
    open_timeout: Duration,
) -> Result<sqlx::pool::PoolConnection<sqlx::Postgres>> {
    // Pool counters aren't reservations, so check again after checkout,
    // before starting any SQL.
    let in_use = || pool.size().saturating_sub(pool.num_idle() as u32);
    let max = pool.options().get_max_connections();
    if in_use() + 1 >= max {
        return Err(sqlx::Error::PoolTimedOut.into());
    }
    let connection = match pool.try_acquire() {
        Some(idle) => idle,
        None if pool.size() + 1 < max => {
            // Poll once to claim a free permit. Don't wait for a busy
            // pool if another checkout won the race to spare capacity.
            let mut opening = std::pin::pin!(pool.acquire());
            match futures_util::poll!(&mut opening) {
                std::task::Poll::Ready(result) => result?,
                std::task::Poll::Pending if in_use() >= max => {
                    return Err(sqlx::Error::PoolTimedOut.into());
                }
                std::task::Poll::Pending => tokio::time::timeout(open_timeout, opening)
                    .await
                    .map_err(|_| PrefixdError::DatabaseBudgetExceeded)??,
            }
        }
        None => return Err(sqlx::Error::PoolTimedOut.into()),
    };
    if in_use() >= max {
        return Err(sqlx::Error::PoolTimedOut.into());
    }
    Ok(connection)
}

async fn read(
    pool: &PgPool,
    pop: &str,
    target: Option<Uuid>,
    open_timeout: Duration,
) -> Result<WithdrawalBacklog> {
    // Leave a slot for a writer.
    let mut connection = spare_connection(pool, open_timeout).await?;
    let mut tx = connection.begin_with("BEGIN READ ONLY").await?;
    // Both pg_settings values are milliseconds. Keep stricter server limits.
    sqlx::query(
        "SELECT pg_catalog.set_config(name, least(nullif(setting::int, 0),
                CASE name WHEN 'lock_timeout' THEN 250 ELSE 1000 END)::text, true)
             FROM pg_catalog.pg_settings WHERE name IN ('lock_timeout', 'statement_timeout')",
    )
    .execute(&mut *tx)
    .await?;
    let sample = aggregate(&mut tx, pop, target).await;
    tx.rollback().await?;
    sample
}

#[cfg(all(test, feature = "test-utils"))]
mod tests {
    use super::*;
    use crate::db::{Repository, RepositoryTrait, turn_tests::postgres};
    use sqlx::postgres::PgPoolOptions;

    #[tokio::test]
    async fn pending_count_and_oldest_age_use_database_time() {
        let (_container, pool) = postgres().await;
        let mut tx = pool.begin().await.unwrap();
        let target = Uuid::new_v4();
        let other = Uuid::new_v4();
        sqlx::query("INSERT INTO speaker_targets (target_id, backend, endpoint, routing_namespace) VALUES ($1, 'mock', 'first', 'GLOBAL'), ($2, 'mock', 'other', 'GLOBAL')")
            .bind(target).bind(other).execute(&mut *tx).await.unwrap();
        // Transaction time is fixed across the seed and all aggregates.
        for (pop, age, binding, completed, local_only) in [
            ("a", 119, Some(target), false, false),
            ("a", 120, Some(target), false, true),
            ("a", 500, Some(other), true, false),
            ("b", 900, Some(other), false, false),
            ("c", -10, None, false, false),
        ] {
            sqlx::query(
                r#"WITH m AS (
                INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip, vector,
                    match_json, action_type, status, created_at, updated_at, expires_at,
                    triggering_event_id, last_event_id)
                VALUES ($1, $1::uuid::text, $2, '203.0.113.1', 'udp_flood', '{}', 'discard',
                    'active', now(), now(), now(), $1, $1) RETURNING mitigation_id)
                INSERT INTO withdrawal_requests (operation_id, mitigation_id, pop, nlri_hash,
                    rule_json, mitigation_updated_at, terminal_status, actor_type, actor, reason,
                    requested_at, completed_at, speaker_delete_required, target_id)
                SELECT $1, mitigation_id, $2, 'hash', 'not even JSON', now(), 'withdrawn',
                    'system', 'test', 'test', now() - make_interval(secs => $3),
                    CASE WHEN $4 THEN now() END, $5, $6 FROM m"#,
            )
            .bind(Uuid::new_v4())
            .bind(pop)
            .bind(f64::from(age))
            .bind(completed)
            .bind(!local_only)
            .bind(binding)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        // An unban still on hold has no withdrawal request yet.
        sqlx::query(
            r#"INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip,
            vector, match_json, action_type, status, created_at, updated_at, expires_at,
            triggering_event_id, last_event_id, unban_hold_requested_until, deferred_unban_operation_id,
            deferred_unban_event_id, deferred_unban_source, deferred_unban_actor_type,
            deferred_unban_actor, deferred_unban_reason, deferred_unban_at)
            VALUES ($1, 'held', 'a', '203.0.113.2', 'udp_flood', '{}', 'discard', 'active',
                now(), now(), now() + interval '1 hour', $1, $1, now() + interval '1 minute',
                $1, $1, 'source', 'detector', 'detector', 'held', now())"#,
        )
        .bind(Uuid::new_v4())
        .execute(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            aggregate(&mut tx, "a", Some(target)).await.unwrap(),
            WithdrawalBacklog {
                pending: 2,
                oldest_seconds: 120.0,
                clock_skew: false,
            }
        );
        assert_eq!(
            aggregate(&mut tx, "c", None).await.unwrap(),
            WithdrawalBacklog {
                pending: 1,
                oldest_seconds: 0.0,
                clock_skew: true,
            }
        );
        for (pop, binding) in [("c", Some(target)), ("a", None), ("b", Some(target))] {
            let error = aggregate(&mut tx, pop, binding).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                crate::domain::binding_mismatch().to_string()
            );
        }
    }

    async fn idle(pool: &PgPool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while pool.num_idle() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn observation_opens_spare_connections_when_none_are_idle() {
        let (_container, pool) = postgres().await;
        let sparse = PgPoolOptions::new()
            .max_connections(3)
            .connect_lazy_with(pool.connect_options().as_ref().clone());
        // Exercise the checkout policy, not how quickly CI opens a TCP connection.
        let observe = || read(&sparse, "pop", None, Duration::from_secs(15));
        assert_eq!(sparse.size(), 0);
        assert_eq!(observe().await.unwrap().pending, 0);
        idle(&sparse).await;
        let _writer = sparse.acquire().await.unwrap();
        assert_eq!((sparse.size(), sparse.num_idle()), (1, 0));
        assert_eq!(observe().await.unwrap().pending, 0);
        let _second = sparse.acquire().await.unwrap();
        assert!(matches!(
            futures_util::poll!(Box::pin(query(&sparse, "pop", None))),
            std::task::Poll::Ready(Err(PrefixdError::Database(sqlx::Error::PoolTimedOut)))
        ));
    }

    #[tokio::test]
    async fn deadline_cause_opening_a_spare_connection() {
        let (_container, pool) = postgres().await;
        let opening = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(2))
            .after_connect(|_, _| Box::pin(std::future::pending()))
            .connect_lazy_with(pool.connect_options().as_ref().clone());
        tokio::time::pause();
        assert!(matches!(
            query(&opening, "pop", None).await,
            Err(PrefixdError::DatabaseBudgetExceeded)
        ));
        // The paused clock advances only to a timer, so two seconds pin the
        // SQLx acquire timer, not an immediate refusal of a reserved slot.
        let started = tokio::time::Instant::now();
        assert!(matches!(
            spare_connection(&opening, Duration::from_secs(5)).await,
            Err(PrefixdError::Database(sqlx::Error::PoolTimedOut))
        ));
        assert!(started.elapsed() >= Duration::from_secs(2));
        tokio::time::resume();
    }

    #[tokio::test]
    async fn deadline_cause_backlog_read_after_checkout() {
        let (_container, pool) = postgres().await;
        let mut lock = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE withdrawal_requests IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await
            .unwrap();
        pool.acquire().await.unwrap().return_to_pool().await;
        let mut sample = std::pin::pin!(query(&pool, "pop", None));
        tokio::time::pause();
        assert!(futures_util::poll!(&mut sample).is_pending());
        assert_eq!(pool.num_idle(), 0);
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(matches!(
            sample.await,
            Err(PrefixdError::DatabaseBudgetExceeded)
        ));
        tokio::time::resume();
        lock.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn observation_never_queues_or_uses_the_last_slot() {
        let (_container, pool) = postgres().await;
        let small = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap();
        let repo = Repository::new(small.clone());
        let _writer = small.acquire().await.unwrap();
        let last = small.acquire().await.unwrap();
        let refused = || async {
            let result = futures_util::poll!(Box::pin(repo.withdrawal_backlog("pop", None)));
            assert!(matches!(
                result,
                std::task::Poll::Ready(Err(PrefixdError::Database(sqlx::Error::PoolTimedOut)))
            ));
        };
        refused().await;
        drop(last);
        idle(&small).await;
        refused().await;
        assert_eq!(small.num_idle(), 1);
    }

    #[tokio::test]
    async fn lock_timeout_is_local_and_does_not_create_an_empty_read() {
        let (_container, pool) = postgres().await;
        let bounded = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SET statement_timeout = '4321ms'")
                        .execute(&mut *connection)
                        .await?;
                    sqlx::query("SET lock_timeout = '5432ms'")
                        .execute(&mut *connection)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap();
        let repo = Repository::new(bounded.clone());
        let mut blocker = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE withdrawal_requests IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();
        idle(&bounded).await;
        let error = repo.withdrawal_backlog("pop", None).await.unwrap_err();
        assert!(
            matches!(&error, PrefixdError::Database(sqlx::Error::Database(db)) if db.code().as_deref() == Some("55P03")),
            "{error:?}"
        );
        blocker.rollback().await.unwrap();
        idle(&bounded).await;
        let settings: (String, String) = sqlx::query_as(
            "SELECT current_setting('statement_timeout'), current_setting('lock_timeout')",
        )
        .fetch_one(&bounded)
        .await
        .unwrap();
        assert_eq!(settings, ("4321ms".into(), "5432ms".into()));
        idle(&bounded).await;
        let result = repo
            .withdrawal_backlog("pop", Some(Uuid::new_v4()))
            .await
            .unwrap();
        assert_eq!(
            result,
            WithdrawalBacklog {
                pending: 0,
                oldest_seconds: 0.0,
                clock_skew: false
            }
        );
    }
}
