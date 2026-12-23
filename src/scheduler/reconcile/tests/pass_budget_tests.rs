use super::*;
use crate::db::{Repository, turn_tests::postgres};

// The blocked server statement may still be unwinding when the client moves
// to the next stage. Count each backend/query start only once.
async fn next_wait(pool: &sqlx::PgPool, blocker: i32, seen: &[String]) -> String {
    loop {
        let waiter = sqlx::query_scalar::<_, String>(
            "SELECT pid::text || ':' || query_start::text FROM pg_stat_activity
             WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))
               AND NOT (pid::text || ':' || query_start::text = ANY($2))",
        )
        .bind(blocker)
        .bind(seen)
        .fetch_optional(pool)
        .await
        .unwrap();
        if let Some(key) = waiter {
            return key;
        }
        tokio::task::yield_now().await;
    }
}

async fn blocked_pass(table: &str) {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let (_database, pool) = postgres().await;
    let db = Arc::new(Repository::new(pool.clone()));
    let speaker = Arc::new(FaultyBlackholes::default());
    let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
    lease.observe_intent_expiry(Some(chrono::Utc::now() + chrono::Duration::minutes(10)));
    let bound = lease.health().renew_until;
    let mut scheduler = blackhole_reconciler(db.clone(), speaker.clone(), live_config(), false)
        .with_lease(lease.clone());
    let start = chrono::Utc::now();
    let clock = Arc::new(crate::clock::ManualClock::new(start));
    let state = scheduler
        .state
        .take()
        .unwrap()
        .with_clock(clock.clone())
        .unwrap();
    scheduler.state = Some(state.clone());
    state
        .correlation_config
        .write()
        .await
        .confidence_decay_half_life_seconds = 60;
    sqlx::query(
        "INSERT INTO signal_groups (group_id, victim_ip, vector, window_expires_at)
         VALUES (gen_random_uuid(), '192.0.2.5', 'udp_flood', now() + interval '1 hour')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let live = blackhole_row("192.0.2.1");
    db.insert_mitigation(&live).await.unwrap();
    let ledger = matches!(table, "mitigations" | "withdrawal_requests");
    let due = expiry_rule("192.0.2.2", start + chrono::Duration::seconds(1));
    // A missing route would need a repair if its inventory were readable.
    if !ledger {
        speaker
            .inner
            .announce_blackhole(&frozen(&live), crate::fence::fixture::auth())
            .await
            .unwrap();
        db.insert_mitigation(&due).await.unwrap();
        speaker
            .inner
            .announce(
                &crate::domain::mitigation_rule(&due).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
    }
    let mut lock = pool.begin().await.unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"
    )))
    .execute(&mut *lock)
    .await
    .unwrap();
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let mut waits = Vec::new();
    let (stop, rx) = broadcast::channel(1);
    let mut pass = std::pin::pin!(async {
        if ledger {
            scheduler.reconcile().await.unwrap_err();
        } else {
            scheduler.run(rx).await;
        }
    });
    loop {
        tokio::select! {
            () = &mut pass => break,
            wait = tokio::time::timeout(Duration::from_secs(2), next_wait(&pool, blocker, &waits)) => {
                let key = wait.unwrap_or_else(|_| panic!("{table}: pass stalled after {waits:?}"));
                if !ledger && waits.is_empty() {
                    // Becomes due after the full pass's initial expiry sweep.
                    clock.set(due.expires_at);
                }
                waits.push(key);
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(5)).await;
                let done = futures_util::poll!(&mut pass).is_ready();
                tokio::time::resume();
                if done { break; }
            }
            () = async {
                while speaker.all_deletes() == 0 { tokio::task::yield_now().await; }
            }, if !ledger => {
                stop.send(()).unwrap();
                tokio::time::timeout(Duration::from_secs(2), &mut pass).await.unwrap();
                break;
            }
        }
    }
    assert!(!waits.is_empty(), "{table}: no observed waiter");
    assert!(
        logs.text().contains("reconciliation stage failed"),
        "{}",
        logs.text()
    );
    assert_eq!(speaker.all_adds(), 0);
    assert_eq!(speaker.all_deletes(), usize::from(!ledger));
    if table == "mitigations" {
        assert_eq!(lease.health().renew_until, bound);
        assert_eq!(lease.health().has_leased_intent, Some(true));
    }
    if !ledger {
        assert_eq!(
            db.get_mitigation(due.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
        assert!(
            speaker
                .inner
                .list_blackholes()
                .await
                .unwrap()
                .routes
                .contains(&frozen(&live))
        );
    }
    lock.rollback().await.unwrap();
}

macro_rules! locked_tables {
    ($($table:ident),*) => {$(
        #[tokio::test]
        async fn $table() {
            blocked_pass(stringify!($table)).await;
        }
    )*};
}

locked_tables!(
    mitigations,
    withdrawal_requests,
    safelist,
    signal_groups,
    signal_group_events,
    events,
    corroborating_signals
);

#[tokio::test]
async fn ten_thousand_active_rows() {
    let (_database, pool) = postgres().await;
    sqlx::raw_sql(r#"INSERT INTO mitigations (
        mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type,
        status, created_at, updated_at, expires_at, triggering_event_id, last_event_id, reason)
        SELECT gen_random_uuid(), 'live-' || g, 'test', host(ip), 'udp_flood',
               json_build_object('dst_prefix', host(ip) || '/32', 'protocol', 17, 'dst_ports', ARRAY[53])::text,
               'discard', 'active', now(), now(), now() + interval '1 hour',
               gen_random_uuid(), gen_random_uuid(), 'inventory'
        FROM (SELECT g, inet '198.18.0.0' + g AS ip FROM generate_series(1, 10000) g) AS live"#)
        .execute(&pool).await.unwrap();
    let scheduler = blackhole_reconciler(
        Arc::new(Repository::new(pool)),
        Arc::new(FaultyBlackholes::default()),
        live_config(),
        false,
    );
    let start = std::time::Instant::now();
    let rows = scheduler
        .pass_repo()
        .unwrap()
        .active_mitigation_inventory(Some("test"))
        .await
        .unwrap();
    println!("10,000 live rows including decode: {:?}", start.elapsed());
    assert_eq!(rows.len(), 10_000);
    assert!(
        rows.iter()
            .all(|m| m.is_active() && m.match_criteria.dst_ports == [53])
    );
}
