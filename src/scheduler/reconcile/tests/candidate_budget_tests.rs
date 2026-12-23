//! Hold one checkout inside the candidate's lifecycle guard. Outside-lock
//! inventory reads and other candidates use the same real PostgreSQL pool.
use super::*;
use crate::db::{Repository, turn_tests::postgres};
use crate::observability::metrics::{LEASE_READDS, RECONCILIATION_REPAIRS, UNKNOWN_LOCAL_ROUTES};
use std::sync::OnceLock;
use tokio::sync::{Mutex, Notify};

#[derive(Clone, Copy, Debug)]
enum Stage {
    Expire,
    Flow,
    Blackhole,
    Orphan,
}

async fn run(stage: Stage, scheduler: &ReconciliationLoop) -> anyhow::Result<()> {
    match stage {
        Stage::Expire => scheduler.expire_mitigations().await,
        Stage::Flow | Stage::Blackhole => scheduler.reconcile().await,
        Stage::Orphan => {
            let turn = scheduler.fence.begin_turn().unwrap();
            scheduler
                .sync_blackholes_with(&turn, &mut false, &mut false, &mut None, None)
                .await
        }
    }
}

async fn blocked_candidate(pool: &sqlx::PgPool, stage: Stage, checkout: usize, operation: &str) {
    sqlx::raw_sql("TRUNCATE mitigations, withdrawal_requests, audit_log CASCADE")
        .execute(pool)
        .await
        .unwrap();
    let db = Repository::new(pool.clone());
    let speaker = Arc::new(FaultyBlackholes::default());
    let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
    let forced = matches!(stage, Stage::Flow | Stage::Blackhole);
    for ip in ["192.0.2.1", "192.0.2.2"] {
        let auth = crate::fence::fixture::auth();
        let row = match stage {
            Stage::Expire => {
                let row = expired_mitigation(ip);
                speaker
                    .inner
                    .announce(&crate::domain::mitigation_rule(&row).unwrap(), auth)
                    .await
                    .unwrap();
                row
            }
            Stage::Flow => {
                let row = leased_rule_row(&format!("{ip}/32"));
                let rule = crate::domain::mitigation_rule(&row).unwrap();
                lease.observe_add(
                    speaker
                        .inner
                        .announce_leased(&rule, 60, auth)
                        .await
                        .unwrap(),
                );
                row
            }
            Stage::Blackhole => {
                let row = leased_row(ip);
                lease.observe_add(
                    speaker
                        .inner
                        .announce_leased_blackhole(&frozen(&row), 60, auth)
                        .await
                        .unwrap()
                        .0,
                );
                row
            }
            Stage::Orphan => {
                let mut row = blackhole_row(ip);
                row.status = MitigationStatus::Withdrawn;
                speaker
                    .inner
                    .announce_blackhole(&frozen(&row), auth)
                    .await
                    .unwrap();
                row
            }
        };
        db.insert_mitigation(&row).await.unwrap();
    }
    let lock = Arc::new(OnceLock::<Arc<Mutex<()>>>::new());
    let entered = Arc::new(Notify::new());
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .before_acquire({
            let lock = lock.clone();
            let entered = entered.clone();
            let seen = AtomicUsize::new(0);
            move |_, _| {
                if lock.get().is_some_and(|lock| lock.try_lock().is_err())
                    && seen.fetch_add(1, SeqCst) + 1 == checkout
                {
                    entered.notify_one();
                    return Box::pin(std::future::pending());
                }
                Box::pin(async { Ok(true) })
            }
        })
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let repo = Arc::new(Repository::new(single.clone()));
    let mut config = live_config();
    config.leased = matches!(stage, Stage::Blackhole);
    let scheduler = blackhole_reconciler(repo, speaker.clone(), config, false).with_lease(lease);
    let state = scheduler.state.as_ref().unwrap();
    lock.set(state.mitigation_lock.clone()).unwrap();
    let unknown = UNKNOWN_LOCAL_ROUTES.with_label_values(&["blackhole"]);
    let previous = unknown.get();
    if matches!(stage, Stage::Orphan) {
        unknown.set(7.0);
    }
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    if forced {
        scheduler.lease().unwrap().request_readd();
    }
    {
        let mut pass = std::pin::pin!(run(stage, &scheduler));
        tokio::select! {
            result = &mut pass => panic!("{stage:?} never reached {operation}: {result:?}"),
            gate = tokio::time::timeout(Duration::from_secs(5), entered.notified()) => gate.unwrap(),
        }
        let mut waiter = std::pin::pin!(state.mitigation_lock.lock());
        assert!(futures_util::poll!(&mut waiter).is_pending());
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(4400)).await;
        let pending = futures_util::poll!(&mut pass);
        let granted = futures_util::poll!(&mut waiter);
        tokio::time::resume();
        assert!(
            pending.is_pending(),
            "{stage:?}: no second turn: {pending:?}"
        );
        assert!(
            granted.is_ready(),
            "{stage:?}: first turn did not release the guard"
        );
        drop(granted);
        let error = tokio::time::timeout(Duration::from_secs(5), &mut pass)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<PrefixdError>(),
                Some(PrefixdError::DatabaseBudgetExceeded)
            ),
            "{error:?}"
        );
    }
    let text = logs.text();
    assert!(
        text.contains(&format!("operation=\"{operation}\""))
            && text.contains("cause=\"client_deadline\""),
        "{stage:?}: {text}"
    );

    if matches!(stage, Stage::Orphan) {
        let observed = unknown.get();
        unknown.set(previous);
        assert_eq!(observed, 7.0, "incomplete orphan classification");
    }
    assert_eq!(
        (speaker.all_adds(), speaker.all_deletes()),
        if forced { (1, 0) } else { (0, 1) },
        "{stage:?}: only B progresses"
    );
    run(stage, &scheduler).await.unwrap();

    assert_eq!(
        (speaker.all_adds(), speaker.all_deletes()),
        if forced { (3, 0) } else { (0, 2) },
        "{stage:?}: recovery"
    );
    single.close().await;
}

#[tokio::test]
async fn candidate_timeouts_release_the_lock_and_preserve_failed_readds() {
    let (_container, pool) = postgres().await;
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    use Stage::*;
    for (stage, phase, operation) in [
        (Expire, 1, "get_mitigation"),
        (Expire, 2, "active_mitigation_inventory"),
        (Expire, 4, "pending_withdrawal"),
        (Flow, 1, "pending_withdrawals"),
        (Flow, 2, "get_mitigation"),
        (Blackhole, 1, "pending_withdrawals"),
        (Blackhole, 2, "get_mitigation"),
        (Blackhole, 3, "is_safelisted"),
        (Orphan, 1, "pending_withdrawals"),
        (Orphan, 2, "active_mitigation_inventory"),
        (Orphan, 3, "list_mitigations_by_ip"),
    ] {
        blocked_candidate(&pool, stage, phase, operation).await;
    }
}

#[tokio::test]
async fn failed_safety_withdrawal_is_not_an_add_attempt() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    for held in [false, true] {
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let scheduler = leased_reconciler(repo.clone(), speaker.clone(), lease.clone());
        let row = leased_row("192.0.2.8");
        repo.insert_mitigation(&row).await.unwrap();
        repo.insert_safelist("192.0.2.8", "operator", None)
            .await
            .unwrap();
        if held {
            lease.observe_add(
                speaker
                    .inner
                    .announce_leased_blackhole(&frozen(&row), 60, crate::fence::fixture::auth())
                    .await
                    .unwrap()
                    .0,
            );
        }
        speaker.withdraw_fault.store(1, SeqCst);
        let errors = if held {
            &LEASE_READDS
        } else {
            &RECONCILIATION_REPAIRS
        };
        let errors = errors.with_label_values(&["error"]);
        let before = errors.get();
        let mut retry = false;
        let turn = scheduler.fence.begin_turn().unwrap();
        assert!(
            scheduler
                .sync_blackholes_with(&turn, &mut true, &mut retry, &mut None, None,)
                .await
                .is_err()
        );
        assert!(retry);
        assert_eq!(speaker.all_adds(), 0);
        assert_eq!(speaker.all_deletes(), 1);
        assert_eq!(errors.get(), before);
        assert_eq!(
            repo.pending_withdrawals(Some("test")).await.unwrap().len(),
            1
        );
    }
}

#[tokio::test]
async fn present_blackhole_requires_fresh_protection_before_delete() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(FaultyBlackholes::default());
    let scheduler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
    let row = blackhole_row("192.0.2.8");
    repo.insert_mitigation(&row).await.unwrap();
    repo.insert_safelist("192.0.2.8", "operator", None)
        .await
        .unwrap();
    speaker
        .inner
        .announce_blackhole(&frozen(&row), crate::fence::fixture::auth())
        .await
        .unwrap();
    let guard = scheduler
        .state
        .as_ref()
        .unwrap()
        .mitigation_lock
        .lock()
        .await;
    let mut pass = std::pin::pin!(scheduler.reconcile());
    assert!(futures_util::poll!(&mut pass).is_pending());
    assert!(repo.remove_safelist("192.0.2.8").await.unwrap());
    drop(guard);
    pass.await.unwrap();
    assert_eq!(speaker.all_deletes(), 0);
    assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn blocked_receipts_distinguish_orphan_delete_from_accepted_add() {
    use crate::observability::metrics::RECONCILIATION_RUNS;
    let (_container, pool) = postgres().await;
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    for orphan in [true, false] {
        let speaker = Arc::new(FaultyBlackholes::default());
        let single = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap();
        let repo = Arc::new(Repository::new(single.clone()));
        let mut row = blackhole_row(if orphan { "192.0.2.3" } else { "192.0.2.4" });
        if orphan {
            row.status = MitigationStatus::Expired;
            speaker
                .inner
                .announce_blackhole(&frozen(&row), crate::fence::fixture::auth())
                .await
                .unwrap();
        }
        repo.insert_mitigation(&row).await.unwrap();
        let scheduler = blackhole_reconciler(repo, speaker.clone(), live_config(), false);
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE audit_log IN SHARE MODE")
            .execute(&mut *tx)
            .await
            .unwrap();
        let logs = CapturedLogs::default();
        let _capture = capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .finish(),
        );
        let runs =
            RECONCILIATION_RUNS.with_label_values(&[if orphan { "error" } else { "success" }]);
        let before = runs.get();
        let mut call = std::pin::pin!(scheduler.record_run());
        tokio::select! {
            _ = &mut call => panic!("did not block receipt: {}",logs.text()),
            _ = crate::db::turn_tests::lock_waiter(&pool, "%INSERT INTO audit_log%") => {}
        }
        assert_eq!(speaker.routes().await.is_empty(), orphan);
        tokio::time::pause();
        // The audit after the speaker call may use the reserved second: it is
        // still pending at 4.2 s and ends after its five-second allowance.
        tokio::time::advance(Duration::from_millis(4200)).await;
        assert!(
            futures_util::poll!(&mut call).is_pending(),
            "the audit after the speaker call ended before the reserved second: {}",
            logs.text()
        );
        tokio::time::advance(Duration::from_millis(1300)).await;
        let done = futures_util::poll!(&mut call);
        tokio::time::resume();
        tx.rollback().await.unwrap();
        if done.is_pending() {
            call.await;
        }
        let text = logs.text();
        assert!(
            text.contains("client_deadline") && !text.contains("left untouched"),
            "{text}"
        );
        assert!(
            text.contains(if orphan {
                "orphan delete accepted but audit not confirmed"
            } else {
                "blackhole add accepted but audit not confirmed"
            }),
            "{text}"
        );
        assert_eq!(runs.get(), before + 1.0);
        scheduler.reconcile().await.unwrap();
        assert_eq!(speaker.all_adds() + speaker.all_deletes(), 1);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
            .fetch_one(&single)
            .await
            .unwrap();
        assert_eq!(count, 0);
        single.close().await;
    }
}

#[tokio::test]
async fn orphan_cleanup_audit_in_postgres_names_the_route() {
    let (_container, pool) = postgres().await;
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(Repository::new(pool.clone()));
    let speaker = Arc::new(FaultyBlackholes::default());
    let mut orphan = blackhole_row("192.0.2.7");
    orphan.status = MitigationStatus::Withdrawn;
    repo.insert_mitigation(&orphan).await.unwrap();
    speaker
        .inner
        .announce_blackhole(&frozen(&orphan), crate::fence::fixture::auth())
        .await
        .unwrap();
    // Negative control: a terminal row with no leftover route gets no audit.
    let mut gone = blackhole_row("192.0.2.8");
    gone.status = MitigationStatus::Withdrawn;
    repo.insert_mitigation(&gone).await.unwrap();
    let scheduler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
    scheduler.reconcile().await.unwrap();
    assert!(speaker.routes().await.is_empty());
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT target_id, details_json FROM audit_log WHERE action = 'withdraw' ORDER BY target_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, orphan.mitigation_id.to_string());
    let details: serde_json::Value = serde_json::from_str(&rows[0].1).unwrap();
    assert_eq!(details["reason"], ORPHANED_AFTER_DOWNTIME);
    assert!(details["operation_id"].is_null());
    assert_eq!(details["pop"], "test");
    assert_eq!(details["prefix"], "192.0.2.7/32");
    assert_eq!(details["next_hop"], "192.0.2.66");
    assert_eq!(details["owner"], "");
    assert_eq!(
        details["communities"],
        serde_json::json!(["64512:1", "65535:666"])
    );
    assert_eq!(details["large_communities"], serde_json::json!([]));
    assert!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_log WHERE action = 'withdraw' AND target_id = $1"
        )
        .bind(gone.mitigation_id.to_string())
        .fetch_one(&pool)
        .await
        .unwrap()
            == 0
    );
}

#[tokio::test]
async fn corrupt_last_history_row_prevents_orphan_verdict() {
    let (_container, pool) = postgres().await;
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(Repository::new(pool.clone()));
    let speaker = Arc::new(FaultyBlackholes::default());
    let mut row = blackhole_row("192.0.2.6");
    row.status = MitigationStatus::Expired;
    let mut old = row.clone();
    old.mitigation_id = uuid::Uuid::new_v4();
    old.created_at -= chrono::Duration::hours(1);
    repo.insert_mitigation(&old).await.unwrap();
    repo.insert_mitigation(&row).await.unwrap();
    sqlx::query("UPDATE mitigations SET match_json = 'bad' WHERE mitigation_id = $1")
        .bind(old.mitigation_id)
        .execute(&pool)
        .await
        .unwrap();
    speaker
        .inner
        .announce_blackhole(&frozen(&row), crate::fence::fixture::auth())
        .await
        .unwrap();
    let scheduler = blackhole_reconciler(repo, speaker.clone(), live_config(), false);
    let gauge = UNKNOWN_LOCAL_ROUTES.with_label_values(&["blackhole"]);
    let before = gauge.get();
    gauge.set(9.0);
    let result = scheduler.reconcile().await;
    let observed = gauge.get();
    gauge.set(before);
    assert!(result.is_err());
    assert_eq!(observed, 9.0);
    assert_eq!(speaker.all_deletes(), 0);
}

#[tokio::test]
async fn malformed_pending_key_after_inventory_blocks_forced_add() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(FaultyBlackholes::default());
    let lease = Arc::new(crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60));
    let scheduler = leased_reconciler(repo.clone(), speaker.clone(), lease);
    let row = leased_row("192.0.2.8");
    repo.insert_mitigation(&row).await.unwrap();
    let guard = scheduler
        .state
        .as_ref()
        .unwrap()
        .mitigation_lock
        .lock()
        .await;
    let mut failed = false;
    let turn = scheduler.fence.begin_turn().unwrap();
    {
        let mut forced = true;
        let mut observe = None;
        let mut pass = std::pin::pin!(scheduler.sync_blackholes_with(
            &turn,
            &mut forced,
            &mut failed,
            &mut observe,
            None
        ));
        assert!(futures_util::poll!(&mut pass).is_pending());
        for ip in ["192.0.2.9", "192.0.2.10"] {
            let mut request = WithdrawalRequest::new(
                &blackhole_row(ip),
                false,
                "system",
                "test",
                "retry".into(),
                true,
            )
            .unwrap();
            if ip == "192.0.2.10" {
                request.rule_json.clear();
            }
            repo.insert_withdrawal_for_test(request);
        }
        drop(guard);
        assert!(pass.await.is_err());
    }
    assert!(failed);
    assert_eq!(speaker.all_adds(), 0);
    assert_eq!(speaker.all_deletes(), 0);
}

#[tokio::test]
async fn queued_orphan_stops_before_ledger_reads_after_fence_takeover() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(FaultyBlackholes::default());
    let scheduler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
    for ip in ["192.0.2.1", "192.0.2.2"] {
        let mut row = blackhole_row(ip);
        row.status = MitigationStatus::Withdrawn;
        repo.insert_mitigation(&row).await.unwrap();
        speaker
            .inner
            .announce_blackhole(&frozen(&row), crate::fence::fixture::auth())
            .await
            .unwrap();
    }
    let state = scheduler.state.as_ref().unwrap();
    let guard = state.mitigation_lock.lock().await;
    let mut pass = std::pin::pin!(run(Stage::Orphan, &scheduler));
    assert!(futures_util::poll!(&mut pass).is_pending());
    let counts = repo.lifecycle_read_counts();
    state.fence.set(false);
    state.fence.set(true);
    drop(guard);
    let error = pass.await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<PrefixdError>(),
        Some(PrefixdError::FenceLost)
    ));
    assert_eq!(repo.lifecycle_read_counts(), counts);
    assert_eq!(speaker.all_deletes(), 0);
    run(Stage::Orphan, &scheduler).await.unwrap();
    assert_eq!(speaker.all_deletes(), 2);
}

/// Expiry never decodes the stored decision: a record from a newer
/// controller or a damaged value is withdrawn on time and kept as stored.
#[tokio::test]
async fn unreadable_policy_decision_never_blocks_expiry() {
    let (_container, pool) = postgres().await;
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(Repository::new(pool.clone()));
    let speaker = Arc::new(FaultyBlackholes::default());
    let stored = [
        serde_json::json!({"version": "v2", "selection": {"playbook": "future"}}),
        serde_json::json!("damaged"),
    ];
    let mut rows = Vec::new();
    for (ip, value) in ["192.0.2.7", "192.0.2.8"].into_iter().zip(&stored) {
        let row = expired_mitigation(ip);
        speaker
            .inner
            .announce(
                &crate::domain::mitigation_rule(&row).unwrap(),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap();
        repo.insert_mitigation(&row).await.unwrap();
        sqlx::query("UPDATE mitigations SET policy_decision = $2 WHERE mitigation_id = $1")
            .bind(row.mitigation_id)
            .bind(value)
            .execute(&pool)
            .await
            .unwrap();
        rows.push(row);
    }
    let scheduler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
    scheduler.expire_mitigations().await.unwrap();
    assert_eq!(speaker.all_deletes(), 2);
    for (row, value) in rows.iter().zip(&stored) {
        let after = repo
            .get_mitigation(row.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.status, MitigationStatus::Expired);
        assert_eq!(
            after.policy_decision,
            Some(crate::domain::StoredPolicyDecision::Unreadable(
                value.clone()
            ))
        );
    }
}
