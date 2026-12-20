//! Scheduler withdrawal turns against PostgreSQL: cumulative read cutoff, no
//! delete before Finish checks, rollback of a failed completion audit, and a
//! slow successful speaker delete that leaves Finish its own share.

use super::*;
use crate::db::turn_tests::postgres;
use crate::db::{ListParams, Repository, RepositoryTrait};
use crate::domain::{DeferredUnban, FlowSpecRule, WithdrawalRequest};
use crate::error::PrefixdError;
use crate::observability::metrics::METRICS_TEST_LOCK;
use crate::state::AppState;
use sqlx::postgres::PgPool;
use std::future::Future;
use std::task::Poll;
use std::time::Duration;
use uuid::Uuid;

const POP: &str = "test";
const APP: &str = "scheduler-replay-budget";
const DEFERRED_OPERATION: &str = "hold-test";

#[derive(Clone, Copy, Debug)]
enum FlowKind {
    Expiry,
    Deferred,
    Safety,
}

impl FlowKind {
    fn terminal_status(self) -> &'static str {
        match self {
            Self::Expiry => "expired",
            _ => "withdrawn",
        }
    }

    fn actor_type(self) -> &'static str {
        match self {
            Self::Deferred => "operator",
            _ => "system",
        }
    }

    fn actor(self) -> &'static str {
        match self {
            Self::Expiry => "scheduler",
            Self::Deferred => "alice",
            Self::Safety => crate::domain::SAFELIST_RECHECK_ACTOR,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Expiry => "TTL expired",
            Self::Deferred => "deferred unban",
            Self::Safety => crate::domain::SAFELISTED_AFTER_ADMISSION,
        }
    }

    fn audit_action(self) -> &'static str {
        if matches!(self, Self::Expiry) {
            "expire"
        } else {
            "withdraw"
        }
    }

    fn detector_source(self) -> Option<&'static str> {
        matches!(self, Self::Deferred).then_some(DEFERRED_OPERATION)
    }
}

struct Fixture {
    pool: PgPool,
    single: PgPool,
    observer: Repository,
    speaker: Arc<FaultyBlackholes>,
    reconciler: ReconciliationLoop,
    state: Arc<AppState>,
    kind: FlowKind,
    stored: Mitigation,
    rule: FlowSpecRule,
    expected_operation_id: Option<Uuid>,
    reads: Arc<ReadGate>,
}

fn app_state(repo: Arc<dyn RepositoryTrait>, speaker: Arc<FaultyBlackholes>) -> Arc<AppState> {
    let mut settings: crate::config::Settings =
        crate::config::parse_yaml(include_str!("../../../../configs/prefixd.yaml")).unwrap();
    settings.pop = POP.into();
    settings.mode = crate::config::OperationMode::Enforced;
    settings.http.auth.mode = crate::config::AuthMode::None;
    settings.bgp.mode = crate::config::BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.safelist.prefixes.clear();
    let inventory = crate::config::Inventory::new(vec![crate::config::Customer {
        customer_id: "prefix-owner".into(),
        name: "Prefix owner".into(),
        prefixes: vec!["203.0.112.0/22".into()],
        policy_profile: crate::config::PolicyProfile::Normal,
        services: vec![],
    }]);
    AppState::new(
        settings,
        inventory,
        crate::config::Playbooks { playbooks: vec![] },
        repo,
        speaker,
        ".".into(),
    )
    .unwrap()
}

// Pause checkout of exactly the first two reads under the guard. SQLx may
// prepare a query and execute it in separate round trips, so counting server
// lock waits cannot reliably distinguish the two reads.
#[derive(Default)]
struct ReadGate {
    lock: std::sync::OnceLock<Arc<tokio::sync::Mutex<()>>>,
    remaining: AtomicUsize,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

async fn fixture(pool: &PgPool, kind: FlowKind, host: u8) -> Fixture {
    let reads = Arc::new(ReadGate::default());
    let single = sqlx::postgres::PgPoolOptions::new()
        .before_acquire({
            let gate = reads.clone();
            move |_, _| {
                let gate = gate.clone();
                Box::pin(async move {
                    if gate.lock.get().is_some_and(|lock| lock.try_lock().is_err())
                        && gate
                            .remaining
                            .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                            .is_ok()
                    {
                        gate.entered.notify_one();
                        gate.release.notified().await;
                    }
                    Ok(true)
                })
            }
        })
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(30))
        .connect_with(
            pool.connect_options()
                .as_ref()
                .clone()
                .application_name(APP),
        )
        .await
        .unwrap();
    let observer = Repository::new(pool.clone());
    let mut expected_operation_id = None;
    let mut row = match kind {
        FlowKind::Expiry => expired_mitigation(&format!("192.0.2.{host}")),
        FlowKind::Deferred => {
            let mut row = expired_mitigation(&format!("192.0.2.{host}"));
            let operation_id = Uuid::new_v4();
            expected_operation_id = Some(operation_id);
            let deferred_at = chrono::Utc::now() - chrono::Duration::seconds(30);
            row.unban_hold_until = Some(deferred_at);
            row.deferred_by = Some(DeferredUnban {
                operation_id,
                event_id: Uuid::new_v4(),
                source: DEFERRED_OPERATION.into(),
                actor_type: kind.actor_type().into(),
                actor: kind.actor().into(),
                reason: kind.reason().into(),
                deferred_at,
            });
            row
        }
        FlowKind::Safety => destination_prefix_mitigation("203.0.112.0/22"),
    };
    row.origin_mode = Some(crate::config::OperationMode::Enforced);
    observer.insert_mitigation(&row).await.unwrap();
    let stored = observer
        .get_mitigation(row.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let speaker = Arc::new(FaultyBlackholes::default());
    let rule = crate::domain::mitigation_rule(&stored).unwrap();
    speaker
        .inner
        .announce(&rule, crate::fence::fixture::auth())
        .await
        .unwrap();
    if matches!(kind, FlowKind::Safety) {
        observer
            .insert_safelist("203.0.113.10/32", "test", None)
            .await
            .unwrap();
    }
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(single.clone()));
    let state = app_state(repo.clone(), speaker.clone());
    let reconciler = ReconciliationLoop::new(
        repo.clone(),
        speaker.clone(),
        30,
        false,
        state.fence.clone(),
    )
    .with_app_state(state.clone());
    reads.lock.set(state.mitigation_lock.clone()).unwrap();
    Fixture {
        reads,
        pool: pool.clone(),
        single,
        observer,
        speaker,
        reconciler,
        state,
        kind,
        stored,
        rule,
        expected_operation_id,
    }
}

async fn pass(reconciler: &ReconciliationLoop, kind: FlowKind) -> anyhow::Result<()> {
    match kind {
        FlowKind::Safety => reconciler.sync_announcements().await,
        _ => reconciler.expire_mitigations().await,
    }
}

fn capture_timeout() -> (CapturedLogs, tracing::subscriber::DefaultGuard) {
    let logs = CapturedLogs::default();
    let guard = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    (logs, guard)
}

fn assert_client_deadline(logs: &CapturedLogs) {
    let text = logs.text();
    let mut lines = text
        .lines()
        .filter(|line| line.contains("database work timed out before commit operation="));
    let line = lines
        .next()
        .unwrap_or_else(|| panic!("missing timeout log: {text}"));
    assert!(lines.next().is_none(), "duplicate timeout log: {text}");
    assert!(line.contains("cause=\"client_deadline\""), "{line}");
    assert!(
        line.split_whitespace().any(|field| field
            .strip_prefix("elapsed_ms=")
            .is_some_and(|ms| ms.parse::<u64>().is_ok_and(|v| v > 0))),
        "{line}"
    );
}

fn assert_budget_error(polled: Poll<anyhow::Result<()>>, name: &str) {
    let Poll::Ready(result) = polled else {
        panic!("{name}: budget did not end the wait");
    };
    let error = result.expect_err(name);
    assert!(
        matches!(
            error.downcast_ref::<PrefixdError>(),
            Some(PrefixdError::DatabaseBudgetExceeded)
        ),
        "{name}: {error:?}"
    );
}

async fn advance_blocked<F: Future + Unpin>(call: &mut F, millis: u64) -> Poll<F::Output> {
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(millis)).await;
    let result = futures_util::poll!(call);
    tokio::time::resume();
    result
}

/// Keep the pinned scheduler pass running while a test waits on the database.
async fn running<F: Future + Unpin, T>(
    call: &mut F,
    future: impl Future<Output = T>,
    what: &str,
) -> T
where
    F::Output: std::fmt::Debug,
{
    tokio::select! {
        done = &mut *call => panic!("{what}: scheduler pass finished early: {done:?}"),
        value = future => value,
    }
}

struct Locked {
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    pid: i32,
}

async fn pid_of(tx: &mut sqlx::Transaction<'static, sqlx::Postgres>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .unwrap()
}

async fn hold(pool: &PgPool, statement: &'static str) -> Locked {
    let mut tx = pool.begin().await.unwrap();
    let pid = pid_of(&mut tx).await;
    sqlx::query(statement).execute(&mut *tx).await.unwrap();
    Locked { tx, pid }
}

async fn hold_row(pool: &PgPool, id: Uuid) -> Locked {
    let mut tx = pool.begin().await.unwrap();
    let pid = pid_of(&mut tx).await;
    sqlx::query("SELECT mitigation_id FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *tx)
        .await
        .unwrap();
    Locked { tx, pid }
}

struct Queued {
    task: tokio::task::JoinHandle<(sqlx::Transaction<'static, sqlx::Postgres>, i32)>,
}

async fn wait_waiting(pool: &PgPool, pid: i32) {
    let wait = async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE pid = $1 AND wait_event_type = 'Lock')",
            )
            .bind(pid)
            .fetch_one(pool)
            .await
            .unwrap();
            if waiting {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .unwrap_or_else(|_| panic!("backend {pid} never waited for its lock"));
}

async fn queue_lock(pool: &PgPool, statement: &'static str) -> (Queued, i32) {
    let queued = pool.clone();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<i32>();
    let task = tokio::spawn(async move {
        let mut tx = queued.begin().await.unwrap();
        let pid = pid_of(&mut tx).await;
        let _ = started_tx.send(pid);
        sqlx::query(statement).execute(&mut *tx).await.unwrap();
        (tx, pid)
    });
    let pid = started_rx.await.unwrap();
    wait_waiting(pool, pid).await;
    (Queued { task }, pid)
}

async fn wait_blocked(pool: &PgPool, blocker: i32, what: &str) {
    let wait = async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE $1 = ANY(pg_blocking_pids(pid))
                   AND application_name = $2 AND wait_event_type = 'Lock')",
            )
            .bind(blocker)
            .bind(APP)
            .fetch_one(pool)
            .await
            .unwrap();
            if blocked {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .unwrap_or_else(|_| panic!("scheduler never blocked on {what} ({blocker})"));
}

async fn wait_app_idle(pool: &PgPool) {
    let wait = async {
        loop {
            let busy: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE application_name = $1 AND state IS DISTINCT FROM 'idle')",
            )
            .bind(APP)
            .fetch_one(pool)
            .await
            .unwrap();
            if !busy {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(8), wait)
        .await
        .expect("scheduler connection returned to the pool");
}

async fn request_row(pool: &PgPool, id: Uuid) -> Option<WithdrawalRequest> {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM withdrawal_requests WHERE mitigation_id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(count <= 1, "at most one persisted request per mitigation");
    sqlx::query_as::<_, WithdrawalRequest>(
        "SELECT * FROM withdrawal_requests WHERE mitigation_id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .unwrap()
}

fn assert_request_shape(f: &Fixture, request: &WithdrawalRequest) {
    assert_eq!(request.mitigation_id, f.stored.mitigation_id);
    assert_eq!(request.pop, POP);
    assert_eq!(request.rule_kind, "flowspec");
    assert_eq!(
        serde_json::to_value(request.flowspec_rule().unwrap()).unwrap(),
        serde_json::to_value(&f.rule).unwrap()
    );
    assert_eq!(request.mitigation_updated_at, f.stored.updated_at);
    assert_eq!(request.terminal_status, f.kind.terminal_status());
    assert_eq!(request.actor_type, f.kind.actor_type());
    assert_eq!(request.actor, f.kind.actor());
    assert_eq!(request.reason, f.kind.reason());
    assert_eq!(request.detector_source.as_deref(), f.kind.detector_source());
    assert!(request.speaker_delete_required);
    if let Some(id) = f.expected_operation_id {
        assert_eq!(request.operation_id, id);
    }
}

fn assert_same_intent(before: &WithdrawalRequest, after: &WithdrawalRequest) {
    assert_eq!(after.operation_id, before.operation_id);
    assert_eq!(after.mitigation_id, before.mitigation_id);
    assert_eq!(after.pop, before.pop);
    assert_eq!(after.nlri_hash, before.nlri_hash);
    assert_eq!(after.rule_kind, before.rule_kind);
    assert_eq!(after.rule_json, before.rule_json);
    assert_eq!(after.mitigation_updated_at, before.mitigation_updated_at);
    assert_eq!(after.terminal_status, before.terminal_status);
    assert_eq!(
        after.speaker_delete_required,
        before.speaker_delete_required
    );
    assert_eq!(after.actor_type, before.actor_type);
    assert_eq!(after.actor, before.actor);
    assert_eq!(after.reason, before.reason);
    assert_eq!(after.requested_at, before.requested_at);
    assert_eq!(after.target_id, before.target_id);
    assert_eq!(after.detector_source, before.detector_source);
}

async fn assert_final(f: &Fixture, deletes: usize, original: Option<&WithdrawalRequest>) {
    let id = f.stored.mitigation_id;
    let request = request_row(&f.pool, id)
        .await
        .expect("the withdrawal request was persisted");
    assert_request_shape(f, &request);
    if let Some(original) = original {
        assert_same_intent(original, &request);
    }
    assert!(
        request.completed_at.is_some(),
        "the request completed exactly once"
    );
    assert!(
        f.observer
            .pending_withdrawals(Some(POP))
            .await
            .unwrap()
            .is_empty()
    );

    let row = f.observer.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(row.status.as_str(), f.kind.terminal_status());
    assert!(!row.is_active());
    assert!(
        f.speaker.inner.list_active().await.unwrap().is_empty(),
        "the announced rule was removed"
    );
    assert_eq!(f.speaker.all_deletes(), deletes, "one delete per attempt");
    assert_eq!(f.speaker.all_adds(), 0, "pending intent blocked re-adding");

    let id_string = id.to_string();
    let audits: Vec<_> = f
        .observer
        .list_audit(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.target_id.as_deref() == Some(id_string.as_str()))
        .collect();
    let entry = match audits.as_slice() {
        [entry] => entry,
        other => panic!("expected one completion audit, got {}", other.len()),
    };
    assert_eq!(entry.action, f.kind.audit_action());
    assert_eq!(entry.actor_type.as_str(), f.kind.actor_type());
    assert_eq!(entry.actor_id.as_deref(), Some(f.kind.actor()));
    assert_eq!(entry.target_type.as_deref(), Some("mitigation"));
    assert_eq!(entry.target_id.as_deref(), Some(id_string.as_str()));
    assert_eq!(entry.details["reason"], f.kind.reason());
    assert_eq!(
        entry.details["operation_id"],
        request.operation_id.to_string()
    );
    if let Some(source) = f.kind.detector_source() {
        assert_eq!(entry.details["source"], source);
    }
    assert!(f.state.mitigation_lock.try_lock().is_ok());
    f.single.close().await;
}

async fn retry(f: &Fixture) {
    // A saved request is not re-announced; unsaved work starts again.
    f.reconciler.sync_announcements().await.unwrap();
    assert_eq!(f.speaker.all_adds(), 0, "retry must not re-add");
    f.reconciler.expire_mitigations().await.unwrap();
}

/// Spend time in the two reads before Begin, then block its row lock. The
/// cumulative allowance ends the turn at four seconds, not five.
#[tokio::test]
async fn reads_before_begin_fail_at_the_cumulative_cutoff() {
    let (_container, pool) = postgres().await;
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (kind, host) in [
        (FlowKind::Expiry, 1),
        (FlowKind::Deferred, 2),
        (FlowKind::Safety, 3),
    ] {
        let f = fixture(&pool, kind, host).await;
        let id = f.stored.mitigation_id;
        let (logs, _capture) = capture_timeout();
        let row_lock = hold_row(&pool, id).await;
        f.reads.remaining.store(2, SeqCst);
        let mut call = std::pin::pin!(pass(&f.reconciler, kind));
        for _ in 0..2 {
            running(
                &mut call,
                tokio::time::timeout(Duration::from_secs(5), f.reads.entered.notified()),
                "read before Begin",
            )
            .await
            .unwrap();
            assert!(advance_blocked(&mut call, 1000).await.is_pending());
            f.reads.release.notify_one();
        }
        running(
            &mut call,
            wait_blocked(&pool, row_lock.pid, "Begin"),
            "Begin",
        )
        .await;
        let polled = advance_blocked(&mut call, 2400).await;
        assert_budget_error(polled, &format!("{kind:?} before Begin"));
        row_lock.tx.rollback().await.unwrap();
        wait_app_idle(&pool).await;

        assert_client_deadline(&logs);
        let row = f.observer.get_mitigation(id).await.unwrap().unwrap();
        assert!(row.is_active(), "{kind:?}: no premature withdrawal");
        assert!(
            request_row(&f.pool, id).await.is_none(),
            "{kind:?}: a failed Begin stores no intent"
        );
        assert_eq!(
            f.speaker.all_deletes(),
            0,
            "{kind:?}: no delete before Begin"
        );
        assert_eq!(f.speaker.all_adds(), 0);
        assert_eq!(
            f.speaker.inner.list_active().await.unwrap().len(),
            1,
            "{kind:?}: announced rule remains"
        );
        assert!(f.state.mitigation_lock.try_lock().is_ok());

        retry(&f).await;
        assert_final(&f, 1, None).await;
    }
}

/// Begin commits, then the first Finish read blocks until the allowance runs
/// out. No delete is sent and the retry completes the same immutable request.
#[tokio::test]
async fn committed_begin_blocks_finish_before_delete() {
    let (_container, pool) = postgres().await;
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (kind, host) in [
        (FlowKind::Expiry, 11),
        (FlowKind::Deferred, 12),
        (FlowKind::Safety, 13),
    ] {
        let f = fixture(&pool, kind, host).await;
        let id = f.stored.mitigation_id;
        let (logs, _capture) = capture_timeout();
        let row_lock = hold_row(&pool, id).await;
        let call = pass(&f.reconciler, kind);
        tokio::pin!(call);
        running(
            &mut call,
            wait_blocked(&pool, row_lock.pid, "begin"),
            "after-Begin begin write",
        )
        .await;
        let (locker, locker_pid) = running(
            &mut call,
            queue_lock(&pool, "LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE"),
            "after-Begin finish lock",
        )
        .await;
        row_lock.tx.rollback().await.unwrap();
        let (locker_tx, _) = running(&mut call, locker.task, "after-Begin commit")
            .await
            .unwrap();
        running(
            &mut call,
            wait_blocked(&pool, locker_pid, "finish read before delete"),
            "after-Begin finish read",
        )
        .await;
        let polled = advance_blocked(&mut call, 4400).await;
        assert_budget_error(polled, &format!("{kind:?} after Begin"));
        locker_tx.rollback().await.unwrap();
        wait_app_idle(&pool).await;

        assert_client_deadline(&logs);
        let original = request_row(&f.pool, id)
            .await
            .expect("Begin committed before Finish failed");
        assert_request_shape(&f, &original);
        assert!(original.completed_at.is_none());
        let row = f.observer.get_mitigation(id).await.unwrap().unwrap();
        assert!(row.is_active(), "{kind:?}: Finish rolled back");
        assert_eq!(f.speaker.all_deletes(), 0, "{kind:?}: no premature delete");
        assert_eq!(f.speaker.all_adds(), 0);
        assert_eq!(
            f.speaker.inner.list_active().await.unwrap().len(),
            1,
            "{kind:?}: announced rule remains"
        );
        assert!(f.state.mitigation_lock.try_lock().is_ok());

        retry(&f).await;
        assert_final(&f, 1, Some(&original)).await;
    }
}

/// The speaker delete succeeds, but its completion audit blocks past the
/// allowance. The Finish transaction rolls back; the retry replays the exact
/// request, deletes again, and writes the single completion audit.
#[tokio::test]
async fn failed_finish_audit_rolls_back_and_replays_the_same_request() {
    let (_container, pool) = postgres().await;
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (kind, host) in [
        (FlowKind::Expiry, 21),
        (FlowKind::Deferred, 22),
        (FlowKind::Safety, 23),
    ] {
        let f = fixture(&pool, kind, host).await;
        let id = f.stored.mitigation_id;
        let (logs, _capture) = capture_timeout();
        let audit_lock = hold(&pool, "LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE").await;
        let call = pass(&f.reconciler, kind);
        tokio::pin!(call);
        running(
            &mut call,
            wait_blocked(&pool, audit_lock.pid, "finish audit"),
            "finish audit",
        )
        .await;
        assert_eq!(f.speaker.all_deletes(), 1, "{kind:?}: delete already sent");
        let polled = advance_blocked(&mut call, 5500).await;
        assert_budget_error(polled, &format!("{kind:?} finish audit"));
        audit_lock.tx.rollback().await.unwrap();
        wait_app_idle(&pool).await;

        assert_client_deadline(&logs);
        let original = request_row(&f.pool, id)
            .await
            .expect("the request survives the failed audit");
        assert_request_shape(&f, &original);
        assert!(original.completed_at.is_none());
        let row = f.observer.get_mitigation(id).await.unwrap().unwrap();
        assert!(row.is_active(), "{kind:?}: the completion rolled back");
        let id_string = id.to_string();
        let audits: Vec<_> = f
            .observer
            .list_audit(&ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_iter()
            .filter(|entry| entry.target_id.as_deref() == Some(id_string.as_str()))
            .collect();
        assert!(audits.is_empty(), "{kind:?}: no committed completion audit");
        assert!(
            f.speaker.inner.list_active().await.unwrap().is_empty(),
            "{kind:?}: the delete was observed"
        );
        assert_eq!(f.speaker.all_adds(), 0);
        assert!(f.state.mitigation_lock.try_lock().is_ok());

        retry(&f).await;
        assert_final(&f, 2, Some(&original)).await;
    }
}

/// A slow successful delete must neither be timed by the database budget nor
/// spend the share left for the Finish transaction.
#[tokio::test]
async fn slow_successful_rpc_leaves_finish_its_share() {
    let (_container, pool) = postgres().await;
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (kind, host) in [
        (FlowKind::Expiry, 31),
        (FlowKind::Deferred, 32),
        (FlowKind::Safety, 33),
    ] {
        let f = fixture(&pool, kind, host).await;
        let id = f.stored.mitigation_id;
        let (logs, _capture) = capture_timeout();
        let row_lock = hold_row(&pool, id).await;
        f.speaker
            .block_deletes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let call = pass(&f.reconciler, kind);
        tokio::pin!(call);
        running(
            &mut call,
            wait_blocked(&pool, row_lock.pid, "begin"),
            "slow RPC begin",
        )
        .await;
        assert!(
            advance_blocked(&mut call, 2000).await.is_pending(),
            "{kind:?}: Begin ended inside its pre-completion share"
        );
        row_lock.tx.rollback().await.unwrap();
        let entered =
            tokio::time::timeout(Duration::from_secs(5), f.speaker.delete_entered.notified());
        tokio::select! {
            done = &mut call => panic!("{kind:?}: pass finished before the delete: {done:?}"),
            result = entered => result.expect("the speaker delete starts"),
        }
        assert!(
            advance_blocked(&mut call, 3500).await.is_pending(),
            "{kind:?}: the slow RPC was timed or debited"
        );
        f.speaker.release_delete.notify_one();
        let result = tokio::time::timeout(Duration::from_secs(5), &mut call)
            .await
            .unwrap_or_else(|_| panic!("{kind:?}: Finish was cut off after the slow RPC"));
        result.unwrap_or_else(|error| {
            panic!("{kind:?}: Finish failed after the slow RPC: {error:?}")
        });
        let text = logs.text();
        assert!(
            !text.contains("database work timed out before commit"),
            "{kind:?}: {text}"
        );
        assert_final(&f, 1, None).await;
    }
}
