//! Scheduler receipt writes: fenced standalone speaker audits, preparation
//! failures and both lost COMMIT outcomes against PostgreSQL.
use super::*;
use crate::db::turn_tests::lock_waiter;
use crate::fence::ControllerFence;
use crate::observability::{ActorType, AuditEntry};

const SECRET: &str = "prefixd-speaker-audit-seeded-secret";

fn speaker_entry(mitigation_id: Uuid, action: &str) -> AuditEntry {
    AuditEntry::new(
        ActorType::System,
        Some("speaker".into()),
        action,
        Some("mitigation"),
        Some(mitigation_id.to_string()),
        serde_json::json!({
            "prefix": "203.0.113.10/32",
            "token": SECRET,
        }),
    )
}

async fn seed_mitigation(pool: &PgPool, host: u8) -> Uuid {
    let row = mitigation(POP, host);
    let id = row.mitigation_id;
    Repository::new(pool.clone())
        .insert_mitigation(&row)
        .await
        .unwrap();
    id
}

async fn audit_count(pool: &PgPool, audit_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE audit_id = $1")
        .bind(audit_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn assert_stored_audit(pool: &PgPool, entry: &AuditEntry) {
    let row: Option<(String, Option<String>, String)> =
        sqlx::query_as("SELECT action, target_id, details_json FROM audit_log WHERE audit_id = $1")
            .bind(entry.audit_id)
            .fetch_optional(pool)
            .await
            .unwrap();
    let (action, target_id, details) = row.expect("stored audit entry");
    assert_eq!(action, entry.action);
    assert_eq!(target_id, entry.target_id);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&details).unwrap(),
        entry.details
    );
}

fn timeout_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| line.contains("database work timed out before commit"))
        .count()
}

fn assert_no_commit_unknown_or_timeout(logs: &crate::test_support::CapturedLogs) {
    let text = logs.text();
    assert!(!text.contains("database commit outcome unknown"), "{text}");
    assert_eq!(timeout_lines(&text), 0, "{text}");
    assert!(!text.contains(SECRET), "{text}");
}

fn assert_commit_unknown(
    logs: &crate::test_support::CapturedLogs,
    mitigation_id: Uuid,
    audit_id: Uuid,
) {
    let text = logs.text();
    let mut lines = text
        .lines()
        .filter(|line| line.contains("database commit outcome unknown"));
    let line = lines
        .next()
        .unwrap_or_else(|| panic!("missing commit outcome unknown: {text}"));
    assert!(lines.next().is_none(), "duplicate commit outcome: {text}");
    for required in [
        "operation=\"insert_speaker_audit\"".to_string(),
        "phase=\"commit\"".to_string(),
        mitigation_id.to_string(),
        format!("audit_id={audit_id}"),
    ] {
        assert!(
            line.contains(required.as_str()),
            "{required} missing from {line}"
        );
    }
    assert!(
        !line.contains("operation_id"),
        "audit id must not be logged as an operation id: {line}"
    );
    assert_eq!(timeout_lines(&text), 0, "{text}");
    assert!(!text.contains(SECRET), "{text}");
}

async fn wait_backend_gone(pool: &PgPool, backend: i32) {
    let gone = async {
        loop {
            let alive: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)")
                    .bind(backend)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            if !alive {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), gone)
        .await
        .expect("terminated backend exits");
}

async fn wait_sync_rep(pool: &PgPool, application: &str) -> i32 {
    let waiting = async {
        loop {
            let waiter: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE wait_event = 'SyncRep' AND query LIKE 'COMMIT%'
                   AND application_name = $1 AND pid <> pg_backend_pid()
                 LIMIT 1",
            )
            .bind(application)
            .fetch_optional(pool)
            .await
            .unwrap();
            if let Some(pid) = waiter {
                return pid;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("COMMIT waits for the synchronous standby")
}

async fn configure_synchronous_standby(pool: &PgPool, sql: &'static str, expected: &str) {
    sqlx::raw_sql(sql).execute(pool).await.unwrap();
    let reloaded: bool = sqlx::query_scalar("SELECT pg_reload_conf()")
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(reloaded, "configuration reload requested");
    let applied = async {
        loop {
            let current: String =
                sqlx::query_scalar("SELECT current_setting('synchronous_standby_names')")
                    .fetch_one(pool)
                    .await
                    .unwrap();
            if current == expected {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), applied)
        .await
        .unwrap_or_else(|_| panic!("synchronous_standby_names did not become {expected:?}"));
}

#[tokio::test]
async fn speaker_audit_statement_cancel_logs_57014_and_rolls_back() {
    let (_container, pool) = postgres().await;
    let id = seed_mitigation(&pool, 60).await;
    let single = lifecycle_pool(&pool, APP).await;
    let entry = speaker_entry(id, "announce");
    let fence = ControllerFence::new(true);
    let epoch = fence.epoch().unwrap();
    let repo = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE audit_log IN SHARE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(repo.insert_speaker_audit(&entry, id, (&fence, epoch)));
    let pid = tokio::select! {
        result = &mut call => panic!("INSERT never blocked: {result:?}"),
        pid = lock_waiter(&pool, "%INSERT INTO audit_log%") => pid,
    };
    let cancelled: bool = sqlx::query_scalar("SELECT pg_cancel_backend($1)")
        .bind(pid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(cancelled);
    let error = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .expect("cancelled INSERT returns")
        .unwrap_err();
    assert!(
        matches!(error, PrefixdError::DatabaseBudgetExceeded),
        "{error:?}"
    );
    blocker.rollback().await.unwrap();
    wait_app_idle(&pool, APP).await;
    assert_timeout(&logs, "insert_speaker_audit", "prepare", "57014");
    let text = logs.text();
    assert!(!text.contains("database commit outcome unknown"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    assert_eq!(audit_count(&pool, entry.audit_id).await, 0);
    original_pool_settings(&single).await;
    let fresh = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    fresh
        .insert_speaker_audit(&entry, id, (&fence, epoch))
        .await
        .unwrap();
    assert_stored_audit(&pool, &entry).await;
}

#[tokio::test]
async fn speaker_audit_server_lock_timeout_logs_55p03_and_rolls_back() {
    let (_container, pool) = postgres().await;
    let id = seed_mitigation(&pool, 61).await;
    sqlx::raw_sql(
        "CREATE FUNCTION speaker_audit_short_lock() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
             PERFORM set_config('lock_timeout', '1ms', true);
             PERFORM 1 FROM mitigations WHERE mitigation_id = NEW.target_id::uuid FOR UPDATE;
             RETURN NEW;
           END $$;
         CREATE TRIGGER speaker_audit_short_lock BEFORE INSERT ON audit_log
           FOR EACH ROW EXECUTE FUNCTION speaker_audit_short_lock();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let single = lifecycle_pool(&pool, APP).await;
    let entry = speaker_entry(id, "announce");
    let fence = ControllerFence::new(true);
    let epoch = fence.epoch().unwrap();
    let repo = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (logs, _capture) = capture_timeouts();
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        repo.insert_speaker_audit(&entry, id, (&fence, epoch)),
    )
    .await
    .expect("lock timeout returns")
    .unwrap_err();
    assert!(
        matches!(error, PrefixdError::DatabaseBudgetExceeded),
        "{error:?}"
    );
    blocker.rollback().await.unwrap();
    wait_app_idle(&pool, APP).await;
    assert_timeout(&logs, "insert_speaker_audit", "prepare", "55P03");
    let text = logs.text();
    assert!(!text.contains("database commit outcome unknown"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    assert_eq!(audit_count(&pool, entry.audit_id).await, 0);
    original_pool_settings(&single).await;
    let fresh = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    fresh
        .insert_speaker_audit(&entry, id, (&fence, epoch))
        .await
        .unwrap();
    assert_stored_audit(&pool, &entry).await;
}

#[tokio::test]
async fn delayed_speaker_audit_commit_ack_survives_budget_and_post_dispatch_epoch_loss() {
    let (_container, pool) = postgres().await;
    let id = seed_mitigation(&pool, 62).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_speaker_audit_commit() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(4106, 81); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hold_speaker_audit_commit AFTER INSERT ON audit_log
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_speaker_audit_commit();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(4106, 81)")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let single = lifecycle_pool(&pool, APP).await;
    let entry = speaker_entry(id, "announce");
    let fence = ControllerFence::new(true);
    let epoch = fence.epoch().unwrap();
    let repo = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(repo.insert_speaker_audit(&entry, id, (&fence, epoch)));
    tokio::select! {
        result = &mut call => panic!("no COMMIT: {result:?}"),
        _ = lock_waiter(&pool, "COMMIT") => {}
    }
    fence.set(false);
    fence.set(true);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    let early = futures_util::poll!(&mut call);
    tokio::time::resume();
    assert!(early.is_pending(), "COMMIT was cancelled: {early:?}");
    barrier.rollback().await.unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .expect("delayed COMMIT acknowledged");
    outcome.unwrap();
    assert_no_commit_unknown_or_timeout(&logs);
    assert_stored_audit(&pool, &entry).await;
}

#[tokio::test]
async fn durable_lost_speaker_audit_commit_reply_keeps_row_after_sync_rep_termination() {
    let (_container, pool) = postgres().await;
    let id = seed_mitigation(&pool, 63).await;
    configure_synchronous_standby(
        &pool,
        "ALTER SYSTEM SET synchronous_standby_names = 'prefixd_missing_standby'",
        "prefixd_missing_standby",
    )
    .await;
    let single = lifecycle_pool(&pool, APP).await;
    let entry = speaker_entry(id, "announce");
    let fence = ControllerFence::new(true);
    let epoch = fence.epoch().unwrap();
    let repo = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(repo.insert_speaker_audit(&entry, id, (&fence, epoch)));
    let pid = tokio::select! {
        result = &mut call => panic!("COMMIT finished without waiting for SyncRep: {result:?}"),
        pid = wait_sync_rep(&pool, APP) => pid,
    };
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    let still_waiting = futures_util::poll!(&mut call);
    tokio::time::resume();
    assert!(
        still_waiting.is_pending(),
        "COMMIT was cancelled: {still_waiting:?}"
    );
    let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(terminated);
    let error = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .expect("terminated COMMIT returns")
        .unwrap_err();
    assert!(matches!(error, PrefixdError::Database(_)), "{error:?}");
    wait_backend_gone(&pool, pid).await;
    assert_commit_unknown(&logs, id, entry.audit_id);
    assert_stored_audit(&pool, &entry).await;
    configure_synchronous_standby(&pool, "ALTER SYSTEM RESET synchronous_standby_names", "").await;
    let fresh = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let next = speaker_entry(id, "withdraw");
    fresh
        .insert_speaker_audit(&next, id, (&fence, epoch))
        .await
        .unwrap();
    assert_stored_audit(&pool, &next).await;
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn rolled_back_lost_speaker_audit_commit_reply_leaves_no_row() {
    let (_container, pool) = postgres().await;
    let id = seed_mitigation(&pool, 64).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_speaker_audit_rollback_commit() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(4106, 82); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hold_speaker_audit_rollback_commit AFTER INSERT ON audit_log
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_speaker_audit_rollback_commit();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(4106, 82)")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let single = lifecycle_pool(&pool, APP).await;
    let entry = speaker_entry(id, "announce");
    let fence = ControllerFence::new(true);
    let epoch = fence.epoch().unwrap();
    let repo = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(repo.insert_speaker_audit(&entry, id, (&fence, epoch)));
    let pid = tokio::select! {
        result = &mut call => panic!("no COMMIT: {result:?}"),
        pid = lock_waiter(&pool, "COMMIT") => pid,
    };
    let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(terminated);
    let error = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .expect("terminated COMMIT returns")
        .unwrap_err();
    assert!(matches!(error, PrefixdError::Database(_)), "{error:?}");
    wait_backend_gone(&pool, pid).await;
    barrier.rollback().await.unwrap();
    assert_commit_unknown(&logs, id, entry.audit_id);
    assert_eq!(audit_count(&pool, entry.audit_id).await, 0);
    let fresh = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    fresh
        .insert_speaker_audit(&entry, id, (&fence, epoch))
        .await
        .unwrap();
    assert_stored_audit(&pool, &entry).await;
}

#[tokio::test]
async fn speaker_audit_refuses_commit_after_epoch_loss_without_unknown_log() {
    let (_container, pool) = postgres().await;
    let id = seed_mitigation(&pool, 65).await;
    let single = lifecycle_pool(&pool, APP).await;
    let entry = speaker_entry(id, "announce");
    let fence = ControllerFence::new(true);
    let epoch = fence.epoch().unwrap();
    let repo = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE audit_log IN SHARE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(repo.insert_speaker_audit(&entry, id, (&fence, epoch)));
    tokio::select! {
        result = &mut call => panic!("INSERT never blocked: {result:?}"),
        _ = lock_waiter(&pool, "%INSERT INTO audit_log%") => {}
    }
    fence.set(false);
    fence.set(true);
    blocker.rollback().await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .expect("stale epoch returns")
        .unwrap_err();
    assert!(matches!(error, PrefixdError::FenceLost), "{error:?}");
    wait_app_idle(&pool, APP).await;
    assert_no_commit_unknown_or_timeout(&logs);
    assert_eq!(audit_count(&pool, entry.audit_id).await, 0);
    let epoch = fence.epoch().unwrap();
    let fresh = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    fresh
        .insert_speaker_audit(&entry, id, (&fence, epoch))
        .await
        .unwrap();
    assert_stored_audit(&pool, &entry).await;
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn speaker_receipt_checkout_timeout_is_not_a_lost_commit() {
    let (_container, pool) = postgres().await;
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(1))
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let held = single.acquire().await.unwrap();
    let fence = ControllerFence::new(true);
    let repo = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let id = Uuid::new_v4();
    let entry = speaker_entry(id, "announce");
    let (logs, _capture) = capture_timeouts();
    let result = repo
        .insert_speaker_audit(&entry, id, (&fence, fence.epoch().unwrap()))
        .await;
    assert!(
        matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)),
        "{result:?}"
    );
    assert_timeout(&logs, "insert_speaker_audit", "prepare", "pool_timeout");
    assert!(!logs.text().contains("commit outcome unknown"));
    drop(held);
    assert_eq!(audit_count(&single, entry.audit_id).await, 0);
}
