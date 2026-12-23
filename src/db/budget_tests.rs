//! Lifecycle database budgets against PostgreSQL: client bounds, server
//! cleanup, pooled settings and the absolute lifetime deadline.
use super::postgres_server::{EVENT_WAIT, with_frozen_client};
use super::turn_tests::postgres;
use super::*;
use crate::AppState;
use crate::bgp::MockAnnouncer;
use crate::config::{AuthMode, BgpMode, Inventory, OperationMode, Playbooks, Settings};
use crate::domain::{
    ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
    WithdrawalRequest,
};
use crate::error::PrefixdError;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const APP: &str = "prefixd-budget-test";
const LIFETIME_APP: &str = "prefixd-budget-lifetime-test";
const POP: &str = "budget-pop";
const ORIGINAL_STATEMENT_TIMEOUT_MS: i64 = 4321;
const ORIGINAL_LOCK_TIMEOUT_MS: i64 = 5432;

/// Let PostgreSQL end the statement. Charge a known, nonzero interval to
/// the blocked phase so its elapsed-time log is still exercised.
async fn server_timeout<T>(pool: &PgPool, work: impl Future<Output = T>) -> T {
    with_frozen_client(async {
        tokio::pin!(work);
        tokio::select! {
            _ = &mut work => panic!("operation finished before reaching the lock"),
            _ = super::turn_tests::lock_waiter(pool, "%mitigations%") => {}
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        work.await
    })
    .await
}

async fn lifecycle_pool(main: &PgPool, application: &str) -> PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(30))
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
        .connect_with(
            main.connect_options()
                .as_ref()
                .clone()
                .application_name(application),
        )
        .await
        .unwrap()
}

fn scoped(pool: &PgPool, budget: DbBudget) -> Arc<dyn RepositoryTrait> {
    let repo = Arc::new(Repository::new(pool.clone()));
    repo.for_lifecycle(budget).unwrap()
}

fn mitigation(pop: &str, host: u8) -> Mitigation {
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: Some("owner".into()),
            service_id: None,
            pop: pop.into(),
            match_criteria: MatchCriteria {
                dst_prefix: format!("203.0.113.{host}/32"),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 120,
            reason: "budget test".into(),
            unban_hold_seconds: 0,
        },
        format!("203.0.113.{host}"),
        AttackVector::UdpFlood,
    );
    mitigation.origin_mode = Some(OperationMode::Enforced);
    mitigation.activate();
    mitigation
}

async fn original_pool_settings(pool: &PgPool) {
    let query = sqlx::query_as::<_, (i32, i64, i64)>(
        "SELECT 1,
                (SELECT setting::bigint FROM pg_settings WHERE name = 'statement_timeout'),
                (SELECT setting::bigint FROM pg_settings WHERE name = 'lock_timeout')",
    )
    .fetch_one(pool);
    let (probe, statement_timeout, lock_timeout) = tokio::time::timeout(EVENT_WAIT, query)
        .await
        .expect("the lifecycle pool must remain usable")
        .unwrap();
    assert_eq!(probe, 1);
    assert_eq!(statement_timeout, ORIGINAL_STATEMENT_TIMEOUT_MS);
    assert_eq!(lock_timeout, ORIGINAL_LOCK_TIMEOUT_MS);
}

async fn wait_on_lock(pool: &PgPool, blocker: i32, application: &str, pattern: &str) {
    let waiting = async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE $1 = ANY(pg_blocking_pids(pid))
                   AND application_name = $2 AND query LIKE $3
                   AND datname = current_database())",
            )
            .bind(blocker)
            .bind(application)
            .bind(pattern)
            .fetch_one(pool)
            .await
            .unwrap();
            if blocked {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(EVENT_WAIT, waiting)
        .await
        .unwrap_or_else(|_| panic!("no statement blocked by {blocker} matched {pattern}"));
}

async fn wait_app_idle(pool: &PgPool, application: &str) {
    let waiting = async {
        loop {
            let busy: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE application_name = $1 AND state IS DISTINCT FROM 'idle'
                   AND datname = current_database())",
            )
            .bind(application)
            .fetch_one(pool)
            .await
            .unwrap();
            if !busy {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(EVENT_WAIT, waiting)
        .await
        .unwrap_or_else(|_| panic!("server work for {application} was not cleaned up"));
}

async fn extend_audits(pool: &PgPool, mitigation_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'extend' AND target_id = $1")
        .bind(mitigation_id.to_string())
        .fetch_one(pool)
        .await
        .unwrap()
}

// Exercise both sides of checkout. The lock case needs a client error even
// though PostgreSQL would eventually stop the same statement on its own.
async fn blocked_operation(occupied: bool, write: bool) {
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, APP).await;
    let observer = Repository::new(pool.clone());
    let seed = mitigation(POP, 10);
    observer.insert_mitigation(&seed).await.unwrap();
    let id = seed.mitigation_id;
    let stored = observer.get_mitigation(id).await.unwrap().unwrap();
    let request = WithdrawalRequest::new(
        &stored,
        false,
        "operator",
        "alice",
        "withdraw".into(),
        false,
    )
    .unwrap();
    let mut blocker = if occupied {
        single.begin().await.unwrap()
    } else {
        pool.begin().await.unwrap()
    };
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    if !occupied {
        sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();
    }
    let view = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(async {
        if write {
            view.begin_withdrawal(&request, None).await.map(|_| ())
        } else {
            view.get_mitigation(id).await.map(|_| ())
        }
    });
    if occupied {
        assert!(futures_util::poll!(&mut call).is_pending());
    } else {
        let pattern = if write {
            "SELECT mitigation_id FROM mitigations%FOR UPDATE"
        } else {
            "%FROM mitigations WHERE mitigation_id = $1%"
        };
        tokio::select! {
            result = &mut call => panic!("operation never blocked: {result:?}"),
            _ = wait_on_lock(&pool,pid,APP,pattern) => {}
        }
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(4500)).await;
    let polled = futures_util::poll!(&mut call);
    tokio::time::resume();
    assert!(
        matches!(
            polled,
            std::task::Poll::Ready(Err(PrefixdError::DatabaseBudgetExceeded))
        ),
        "write={write}, occupied={occupied}: {polled:?}"
    );
    let (operation, phase) = if write {
        ("begin_withdrawal", "prepare")
    } else {
        ("get_mitigation", "read")
    };
    assert_timeout(&logs, operation, phase, "client_deadline");
    blocker.rollback().await.unwrap();
    wait_app_idle(&pool, APP).await;
    original_pool_settings(&single).await;
    assert!(
        observer
            .pending_withdrawal(request.operation_id, POP)
            .await
            .unwrap()
            .is_none()
    );
    let fresh = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    if write {
        let saved = fresh.begin_withdrawal(&request, None).await.unwrap();
        assert_eq!(saved.operation_id, request.operation_id);
    } else {
        let read = fresh.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(read.mitigation_id, id);
    }
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn lifecycle_pool_starvation_ends_at_client_deadline_and_keeps_original_gucs() {
    for write in [false, true] {
        blocked_operation(true, write).await;
    }
}

#[tokio::test]
async fn blocked_lifecycle_read_ends_at_client_deadline_and_resets_pool() {
    blocked_operation(false, false).await;
}

#[tokio::test]
async fn blocked_lifecycle_begin_ends_at_client_deadline_without_intent() {
    blocked_operation(false, true).await;
}

fn lifetime_state(pool: &PgPool) -> Arc<AppState> {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    settings.pop = POP.into();
    settings.safelist.prefixes.clear();
    settings.mode = OperationMode::Enforced;
    settings.http.auth.mode = AuthMode::None;
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    let inventory: Inventory = serde_json::from_value(serde_json::json!({
        "customers": [{
            "customer_id": "owner",
            "name": "Owner",
            "prefixes": ["203.0.113.0/24"],
            "services": []
        }]
    }))
    .unwrap();
    AppState::new(
        settings,
        inventory,
        Playbooks { playbooks: vec![] },
        Arc::new(Repository::new(pool.clone())),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
}

async fn install_write_holds(pool: &PgPool) {
    sqlx::raw_sql(
        "CREATE FUNCTION budget_hold_write() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
             IF TG_TABLE_NAME = 'mitigations' THEN
               PERFORM pg_advisory_xact_lock(742, 1);
             ELSIF TG_TABLE_NAME = 'audit_log' THEN
               PERFORM pg_advisory_xact_lock(742, 2);
             END IF;
             RETURN NEW;
           END $$;
         CREATE TRIGGER budget_hold_update BEFORE UPDATE ON mitigations
           FOR EACH ROW EXECUTE FUNCTION budget_hold_write();
         CREATE TRIGGER budget_hold_audit BEFORE INSERT ON audit_log
           FOR EACH ROW EXECUTE FUNCTION budget_hold_write();",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn lifetime_queue_and_reads_expire_at_the_absolute_deadline_without_writes() {
    let (_container, pool) = postgres().await;
    install_write_holds(&pool).await;
    let observer = Repository::new(pool.clone());
    let lifecycle = lifecycle_pool(&pool, LIFETIME_APP).await;
    let state = lifetime_state(&lifecycle);

    for (host, block) in [(40u8, "update"), (41u8, "audit")] {
        let seed = mitigation(POP, host);
        observer.insert_mitigation(&seed).await.unwrap();
        let id = seed.mitigation_id;
        let before = observer.get_mitigation(id).await.unwrap().unwrap();

        let mut read_blocker = pool.begin().await.unwrap();
        let read_blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *read_blocker)
            .await
            .unwrap();
        sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *read_blocker)
            .await
            .unwrap();

        let mut write_blocker = pool.begin().await.unwrap();
        let write_blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *write_blocker)
            .await
            .unwrap();
        let key: i32 = if block == "update" { 1 } else { 2 };
        sqlx::query("SELECT pg_advisory_xact_lock(742, $1)")
            .bind(key)
            .execute(&mut *write_blocker)
            .await
            .unwrap();

        let (logs, _capture) = capture_timeouts();
        let guard = state.mitigation_lock.lock().await;
        let mut run = Box::pin(crate::domain::extend_flowspec_lifetime(
            &state,
            id,
            600,
            "alice".into(),
            "ongoing".into(),
        ));
        assert!(
            futures_util::poll!(&mut run).is_pending(),
            "{block}: lifetime must queue behind the lifecycle mutex"
        );
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(1250)).await;
        assert!(
            futures_util::poll!(&mut run).is_pending(),
            "{block}: lifetime escaped the queue at 1.25s"
        );
        tokio::time::resume();
        drop(guard);
        tokio::select! {
            result = &mut run => panic!("{block}: lifetime escaped the read blocker: {result:?}"),
            _ = wait_on_lock(&pool, read_blocker_pid, LIFETIME_APP, "%FROM mitigations WHERE mitigation_id = $1%") => {}
        }

        // Queue and read consume 2.5 s, leaving 2 s after server headroom.
        // Another 3 s exceeds the shared cutoff, not a fresh write timer.
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(1250)).await;
        let polled = futures_util::poll!(&mut run);
        tokio::time::resume();
        assert!(
            polled.is_pending(),
            "{block}: lifetime expired during the read phase instead of at D"
        );
        read_blocker.rollback().await.unwrap();

        let write_pattern = if block == "update" {
            "%UPDATE mitigations%"
        } else {
            "%INSERT INTO audit_log%"
        };
        tokio::select! {
            result = &mut run => panic!("{block}: lifetime escaped the write blocker: {result:?}"),
            _ = wait_on_lock(&pool, write_blocker_pid, LIFETIME_APP, write_pattern) => {}
        }

        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(3000)).await;
        let polled = futures_util::poll!(&mut run);
        tokio::time::resume();
        let outcome = match polled {
            std::task::Poll::Ready(result) => result,
            std::task::Poll::Pending => panic!("{block}: write outlived the absolute deadline"),
        };
        assert!(
            matches!(outcome, Err(PrefixdError::DatabaseBudgetExceeded)),
            "{block}: {outcome:?}"
        );
        assert!(state.mitigation_lock.try_lock().is_ok());
        assert_timeout(
            &logs,
            "extend_flowspec_lifetime",
            "prepare",
            "client_deadline",
        );
        write_blocker.rollback().await.unwrap();
        wait_app_idle(&pool, LIFETIME_APP).await;

        let saved = observer.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(saved.expires_at, before.expires_at, "{block}");
        assert_eq!(saved.updated_at, before.updated_at, "{block}");
        assert_eq!(
            extend_audits(&pool, id).await,
            0,
            "{block}: timeout wrote an audit entry"
        );

        let outcome = crate::domain::extend_flowspec_lifetime(
            &state,
            id,
            600,
            "alice".into(),
            "fresh retry".into(),
        )
        .await
        .unwrap();
        assert!(outcome.extended, "{block}");
        assert_eq!(extend_audits(&pool, id).await, 1, "{block}");
    }
    lifecycle.close().await;
}

fn capture_timeouts() -> (
    crate::test_support::CapturedLogs,
    tracing::subscriber::DefaultGuard,
) {
    let logs = crate::test_support::CapturedLogs::default();
    let guard = crate::test_support::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    (logs, guard)
}

fn assert_timeout(
    logs: &crate::test_support::CapturedLogs,
    operation: &str,
    phase: &str,
    cause: &str,
) {
    assert_timeout_in(&logs.text(), operation, phase, cause);
}

/// A failed step after the admission also logs one warning that carries the
/// error text. Exactly that line may repeat the timeout.
fn assert_timeout_and_warning(
    logs: &crate::test_support::CapturedLogs,
    operation: &str,
    phase: &str,
    cause: &str,
    warning: &str,
) {
    let text = logs.text();
    let (warnings, rest): (Vec<_>, Vec<_>) = text.lines().partition(|line| line.contains(warning));
    assert_eq!(warnings.len(), 1, "{warning}: {text}");
    assert_timeout_in(&rest.join("\n"), operation, phase, cause);
}

fn assert_timeout_in(text: &str, operation: &str, phase: &str, cause: &str) {
    let mut lines = text
        .lines()
        .filter(|line| line.contains("database work timed out before commit"));
    let line = lines
        .next()
        .unwrap_or_else(|| panic!("missing timeout: {text}"));
    assert!(lines.next().is_none(), "duplicate timeout: {text}");
    for (key, value) in [("operation", operation), ("phase", phase), ("cause", cause)] {
        assert!(line.contains(&format!("{key}=\"{value}\"")), "{line}");
    }
    assert!(
        line.split_whitespace().any(|field| field
            .strip_prefix("elapsed_ms=")
            .is_some_and(|ms| ms.parse::<u64>().is_ok_and(|v| v > 0))),
        "{line}"
    );
}

#[tokio::test]
async fn deadline_cause_write_setup_logs_client_not_pool() {
    let (_container, pool) = postgres().await;
    // Leave only the release reserve, without exhausting the pool.
    let repo = scoped(&pool, DbBudget::new(None, Duration::from_millis(4500)));
    let (logs, _capture) = capture_timeouts();
    let result = repo.find_ban_event_by_external_id("test", "reserve").await;
    assert!(matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)));
    let text = logs.text();
    assert!(text.contains("phase=\"prepare\""), "{text}");
    assert!(text.contains("cause=\"client_deadline\""), "{text}");
    assert!(!text.contains("pool_timeout"), "{text}");
}

#[tokio::test]
async fn withdrawal_server_statement_timeout_is_logged_once() {
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, APP).await;
    let repo = scoped(&single, DbBudget::new(None, Duration::from_secs(1)));
    let row = mitigation(POP, 51);
    Repository::new(pool.clone())
        .insert_mitigation(&row)
        .await
        .unwrap();
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (logs, _capture) = capture_timeouts();
    let result = server_timeout(
        &pool,
        crate::domain::request_withdrawal_at(
            repo.as_ref(),
            &row,
            false,
            "operator",
            "alice",
            "withdraw".into(),
            true,
            None,
            jiff::Timestamp::now(),
            None,
        ),
    )
    .await;
    assert!(
        matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)),
        "{result:?}"
    );
    assert_timeout(&logs, "get_mitigation", "read", "57014");
    blocker.rollback().await.unwrap();
    assert!(
        Repository::new(pool)
            .pending_withdrawals(Some(POP))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn lifetime_server_lock_timeout_is_logged_once() {
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, LIFETIME_APP).await;
    let state = lifetime_state(&single);
    let row = mitigation(POP, 52);
    let id = row.mitigation_id;
    state.repo.insert_mitigation(&row).await.unwrap();
    let mut blocker = pool.begin().await.unwrap();
    // Plain SELECTs can proceed. Only the writer's FOR UPDATE has to wait.
    sqlx::query("SELECT mitigation_id FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (logs, _capture) = capture_timeouts();
    let result = server_timeout(
        &pool,
        crate::domain::extend_flowspec_lifetime(&state, id, 600, "alice".into(), "ongoing".into()),
    )
    .await;
    assert!(
        matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)),
        "{result:?}"
    );
    assert_timeout(&logs, "extend_flowspec_lifetime", "prepare", "55P03");
    blocker.rollback().await.unwrap();
    assert_eq!(extend_audits(&pool, id).await, 0);
}

#[tokio::test]
async fn lifetime_read_pool_timeout_is_logged_once() {
    let (_container, pool) = postgres().await;
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(1))
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let state = lifetime_state(&single);
    let _held = single.acquire().await.unwrap();
    let (logs, _capture) = capture_timeouts();
    let result = crate::domain::extend_flowspec_lifetime(
        &state,
        Uuid::new_v4(),
        600,
        "alice".into(),
        "ongoing".into(),
    )
    .await;
    assert!(
        matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)),
        "{result:?}"
    );
    assert_timeout(&logs, "extend_flowspec_lifetime", "read", "pool_timeout");
    assert!(state.mitigation_lock.try_lock().is_ok());
}

#[path = "ban_budget_tests.rs"]
mod ban_budget_tests;
#[path = "manual_budget_tests.rs"]
mod manual_budget_tests;
#[path = "safelist_budget_tests.rs"]
mod safelist_budget_tests;
#[path = "scheduler_receipt_tests.rs"]
mod scheduler_receipt_tests;
