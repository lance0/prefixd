use super::*;
use crate::api::auth::SourceGrant;
use crate::db::postgres_server::{EVENT_WAIT, with_frozen_client};
use crate::observability::metrics::METRICS_TEST_LOCK;
use serde_json::json;
use std::sync::atomic::Ordering::SeqCst;
use tokio::time::timeout;

const SOURCE: &str = "detector";
const VICTIM: &str = "203.0.113.50";

async fn detector(pool: &PgPool) -> Fixture {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../../../configs/prefixd.yaml")).unwrap();
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.mode = OperationMode::Enforced;
    settings.correlation.enabled = false;
    settings.timers.unban_hold_seconds = 0;
    settings.guardrails.max_ports = 1;
    settings.safelist.prefixes.clear();
    let inventory: Inventory =
        crate::config::parse_yaml(include_str!("../../../../configs/inventory.yaml")).unwrap();
    let playbooks = Playbooks::from_yaml(
        "playbooks:
          - name: drop
            match: {vector: udp_amplification}
            steps:
              - ttl_seconds: 300
                rules:
                  - match: {src_ports: from_event}
                    action: discard",
    )
    .unwrap();
    let repo = Arc::new(Repository::new(pool.clone()));
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = AppState::new(
        settings,
        Inventory::new(inventory.customers),
        playbooks,
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    state
        .correlation_config
        .write()
        .await
        .sources
        .entry(SOURCE.into())
        .or_default()
        .reports_end = Some(true);
    Fixture {
        state,
        repo,
        pool: pool.clone(),
        speaker,
    }
}

async fn ban(f: &Fixture, id: &str, victim: &str, ports: &[u16]) -> Vec<Uuid> {
    let input = serde_json::from_value(json!({
        "event_id":id, "timestamp":Timestamp::now(), "source":SOURCE, "victim_ip":victim,
        "vector":"udp_amplification", "top_src_ports":ports, "pps":80000, "confidence":0.95
    }))
    .unwrap();
    let (_, Json(answer)) = handle_ban(f.state.clone(), &SourceGrant::for_test(SOURCE), input)
        .await
        .unwrap_or_else(|AppError(e)| panic!("{e}"));
    assert_eq!(answer.mitigation_ids.len(), ports.len(), "{answer:?}");
    answer.mitigation_ids
}

async fn unban(f: &Fixture) -> crate::error::Result<EventResponse> {
    let input = serde_json::from_value(json!({
        "event_id":"end", "timestamp":Timestamp::now(), "source":SOURCE, "victim_ip":VICTIM,
        "vector":"unknown", "action":"unban"
    }))
    .unwrap();
    handle_unban(f.state.clone(), &SourceGrant::for_test(SOURCE), input)
        .await
        .map(|(_, Json(body))| body)
        .map_err(|AppError(e)| e)
}

async fn queued_reban(ports: &[u16], correlated: bool) {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    let old = ban(&f, "start", VICTIM, &[123, 389]).await;
    if correlated {
        let mut config = f.state.correlation_config.write().await;
        config.enabled = true;
        config.min_sources = 1;
        config.confidence_threshold = 0.1;
    }
    hold_withdrawal_commits(&pool).await;
    let barrier = advisory_barrier(&pool).await;
    let mut end = std::pin::pin!(unban(&f));
    tokio::select! {
        done = &mut end => panic!("missing unban plan: {done:?}"),
        _ = lock_waiter(&pool, "COMMIT") => {}
    }
    // Enter the FIFO before the first withdrawal can reacquire the mutex.
    let mut next = std::pin::pin!(ban(&f, "restart", VICTIM, ports));
    assert!(futures_util::poll!(&mut next).is_pending());
    barrier.rollback().await.unwrap();
    let (ended, fresh) = timeout(EVENT_WAIT, async { tokio::join!(&mut end, &mut next) })
        .await
        .unwrap();
    assert_eq!(ended.unwrap().status, "withdrawn");
    assert_eq!(f.speaker.all_deletes(), 2);
    assert_eq!(f.speaker.all_adds(), 4);
    for id in fresh {
        assert!(!old.contains(&id));
        let row = f.repo.get_mitigation(id).await.unwrap().unwrap();
        assert!(row.is_active());
        assert!(speaker_has_rule(&f, &crate::domain::mitigation_rule(&row).unwrap()).await);
    }
    let membership: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signal_group_events JOIN events USING (event_id)
         WHERE external_event_id = 'restart'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(membership, i64::from(correlated));
}

#[tokio::test]
async fn queued_reban_restores_both_routes() {
    queued_reban(&[123, 389], false).await;
}

#[tokio::test]
async fn queued_reban_waits_for_one_pending_sibling_before_correlation() {
    queued_reban(&[123, 1900], true).await;
}

async fn reconcile(f: &Fixture) {
    crate::scheduler::ReconciliationLoop::new(
        f.repo.clone(),
        f.speaker.clone(),
        30,
        false,
        crate::fence::fixture::fence(),
    )
    .with_app_state(f.state.clone())
    .reconcile()
    .await
    .unwrap();
}

async fn progress(f: &Fixture) {
    timeout(EVENT_WAIT, async {
        ban(f, "other", "203.0.113.51", &[123]).await;
        let manual = serde_json::from_value(json!({
            "reason":"operator", "victim_ip":"203.0.113.52", "action":"discard",
            "protocol":"udp", "dst_ports":[53], "ttl_seconds":300
        }))
        .unwrap();
        let response = create_mitigation(State(f.state.clone()), operator(), Json(manual))
            .await
            .unwrap()
            .into_response();
        assert_eq!(response.status(), StatusCode::CREATED);
        reconcile(f).await;
    })
    .await
    .expect("other mutations progress before releasing the unban");
}

async fn attack_end(pool: &PgPool) -> jiff::Timestamp {
    let ends: Vec<jiff_sqlx::Timestamp> = sqlx::query_scalar(
        "SELECT ended_at FROM attack_ends JOIN events USING (event_id)
         WHERE external_event_id = 'start' AND ended_by = 'unban'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(ends.len(), 1);
    ends[0].to_jiff()
}

async fn blocked_read(table: &'static str, query: &str) {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    let ids = ban(&f, "start", VICTIM, &[123, 389]).await;
    hold_withdrawal_commits(&pool).await;
    let barrier = advisory_barrier(&pool).await;
    let mut call = std::pin::pin!(unban(&f));
    let blocker = if table == "inventory" {
        gate_inventory(&pool, &mut call, barrier).await
    } else {
        tokio::select! {
            done = &mut call => panic!("no plan COMMIT: {done:?}"),
            _ = lock_waiter(&pool, "COMMIT") => {}
        }
        let lock = queue_exclusive(&pool, barrier, table).await;
        tokio::select! {
            done = &mut call => panic!("no {query}: {done:?}"),
            _ = lock_waiter(&pool, query) => {}
        }
        lock
    };
    // The four seconds for reads must end the turn, not just the HTTP wait.
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(4100)).await;
    tokio::time::resume();
    let answer = timeout(Duration::from_secs(1), &mut call).await.unwrap();
    assert!(
        matches!(answer, Err(PrefixdError::WithdrawalIncomplete(_))),
        "{answer:?}"
    );
    assert!(f.state.mitigation_lock.try_lock().is_ok());
    assert_eq!(f.speaker.all_deletes(), 0);
    blocker.rollback().await.unwrap();
    wait_no_lock_waiters(&pool).await;
    let end = attack_end(&pool).await;
    let pending = f.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), ids.len());
    reconcile(&f).await;
    for before in pending {
        let id = before.mitigation_id;
        assert!(ids.contains(&id));
        let after = stored_request(&pool, id).await.unwrap();
        assert!(after.completed_at.is_some());
        assert_eq!(after.operation_id, before.operation_id);
        assert_eq!(after.target_id, before.target_id);
        assert_eq!(after.rule_json, before.rule_json);
        assert_eq!(after.actor, before.actor);
        assert_eq!(after.reason, before.reason);
        assert_eq!(audit_withdrawals(&pool, id).await, 1);
    }
    assert_eq!(unban(&f).await.unwrap().status, "withdrawn");
    assert_eq!(attack_end(&pool).await, end);
    assert_eq!(f.speaker.all_deletes(), 2);
}

#[tokio::test]
async fn pending_read() {
    blocked_read(
        "withdrawal_requests",
        "%FROM withdrawal_requests WHERE operation_id%",
    )
    .await;
}

#[tokio::test]
async fn mitigation_read() {
    blocked_read("mitigations", "%FROM mitigations WHERE mitigation_id%").await;
}

#[tokio::test]
async fn ownership_read() {
    blocked_read("inventory", "").await;
}

#[tokio::test]
async fn between_turns_reconciliation_can_finish_and_a_new_owner_can_take_the_route() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    let old = ban(&f, "start", VICTIM, &[123, 389]).await;
    let mut call = std::pin::pin!(unban(&f));
    f.speaker.block_deletes.store(true, SeqCst);
    tokio::select! {
        done = &mut call => panic!("no first delete: {done:?}"),
        entered = timeout(EVENT_WAIT, f.speaker.delete_entered.notified()) => entered.unwrap(),
    }
    assert!(f.state.mitigation_lock.try_lock().is_err());
    f.speaker.release_delete.notify_one();
    // Leave the HTTP waiter unpolled after dispatching just the first turn.
    let guard = timeout(EVENT_WAIT, f.state.mitigation_lock.lock())
        .await
        .unwrap();
    let pending = f.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 1);
    let rule = pending[0].flowspec_rule().unwrap();
    drop(guard);
    progress(&f).await;
    assert!(!speaker_has_rule(&f, &rule).await);
    let fresh = ban(&f, "new", VICTIM, &[123, 389]).await;
    assert!(fresh.iter().all(|id| !old.contains(id)));
    assert_eq!(
        timeout(EVENT_WAIT, &mut call)
            .await
            .unwrap()
            .unwrap()
            .status,
        "withdrawn"
    );
    assert!(speaker_has_rule(&f, &rule).await);
    assert_eq!(f.speaker.all_deletes(), 2);
    for id in old {
        assert!(
            !f.repo
                .get_mitigation(id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
        assert_eq!(audit_withdrawals(&pool, id).await, 1);
    }
}

#[tokio::test]
async fn one_deadline_also_bounds_the_queue_for_the_next_turn() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    ban(&f, "start", VICTIM, &[123, 389]).await;
    let end = with_frozen_client(async {
        let mut call = std::pin::pin!(unban(&f));
        f.speaker.block_deletes.store(true, SeqCst);
        tokio::select! {
            done = &mut call => panic!("no first delete: {done:?}"),
            entered = timeout(EVENT_WAIT, f.speaker.delete_entered.notified()) => entered.unwrap(),
        }
        f.speaker.release_delete.notify_one();
        let guard = timeout(EVENT_WAIT, f.state.mitigation_lock.lock())
            .await
            .unwrap();
        let end = attack_end(&pool).await;
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(futures_util::poll!(&mut call).is_pending());
        tokio::time::advance(Duration::from_millis(1100)).await;
        // Still queued at the dispatch cutoff: finish without taking the lock.
        let result = call.await;
        assert!(matches!(result, Err(PrefixdError::WithdrawalIncomplete(_))));
        assert_eq!(f.speaker.all_deletes(), 1);
        drop(guard);
        end
    })
    .await;
    assert_eq!(f.repo.pending_withdrawals(None).await.unwrap().len(), 1);
    reconcile(&f).await;
    assert_eq!(f.speaker.all_deletes(), 2);
    assert_eq!(attack_end(&pool).await, end);
}

#[tokio::test]
async fn refusal_audit_is_bounded_and_does_not_block_other_writers() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    let id = ban(&f, "start", VICTIM, &[123]).await[0];
    let mut twin = f.repo.get_mitigation(id).await.unwrap().unwrap();
    twin.mitigation_id = Uuid::new_v4();
    twin.scope_hash = "legacy-scope".into();
    f.repo.insert_mitigation(&twin).await.unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION block_refusal() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_advisory_xact_lock(42, 9); RETURN NEW; END $$;
        CREATE TRIGGER block_refusal BEFORE INSERT ON audit_log
        FOR EACH ROW WHEN (NEW.action = 'reject') EXECUTE FUNCTION block_refusal();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let barrier = advisory_barrier(&pool).await;
    let mut call = std::pin::pin!(unban(&f));
    tokio::select! {
        done = &mut call => panic!("no refusal audit: {done:?}"),
        _ = lock_waiter(&pool, "%INSERT INTO audit_log%") => {}
    }
    assert!(f.state.mitigation_lock.try_lock().is_ok());
    // Remove the seeded ambiguity before asking for a clean reconciliation pass.
    sqlx::query("DELETE FROM mitigations WHERE mitigation_id = $1")
        .bind(twin.mitigation_id)
        .execute(&pool)
        .await
        .unwrap();
    progress(&f).await;
    let result = advance_blocked(&mut call, 2100).await;
    assert!(
        matches!(result, Poll::Ready(Err(PrefixdError::Conflict { .. }))),
        "{result:?}"
    );
    barrier.rollback().await.unwrap();
}

async fn stored_unban_event(f: &Fixture, external_id: &str) -> Uuid {
    let input: AttackEventInput = serde_json::from_value(json!({
        "event_id": external_id, "timestamp": Timestamp::now(), "source": SOURCE,
        "victim_ip": VICTIM, "vector": "unknown", "action": "unban"
    }))
    .unwrap();
    let event = AttackEvent::from_input(input);
    f.repo.insert_event(&event).await.unwrap();
    event.event_id
}

async fn unban_outcome(pool: &PgPool, external_id: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT outcome FROM events WHERE action = 'unban' AND external_event_id = $1",
    )
    .bind(external_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn wait_pending_count(f: &Fixture, expected: usize) {
    timeout(EVENT_WAIT, async {
        loop {
            if f.repo.pending_withdrawals(None).await.unwrap().len() == expected {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("pending withdrawal count");
}

async fn saved_withdrawal(f: &Fixture, id: Uuid) -> crate::domain::WithdrawalRequest {
    let mitigation = f.repo.get_mitigation(id).await.unwrap().unwrap();
    let request = crate::domain::WithdrawalRequest::new(
        &mitigation,
        false,
        "detector",
        "test",
        format!("Detector unban: {SOURCE}"),
        true,
    )
    .unwrap();
    f.repo.begin_withdrawal(&request, None).await.unwrap()
}

#[tokio::test]
async fn queued_target_cannot_spend_the_end_reserve() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    let ids = ban(&f, "start", VICTIM, &[123]).await;
    let request = saved_withdrawal(&f, ids[0]).await;
    let event_id = stored_unban_event(&f, "end").await;
    let turn = f.state.fence.begin_turn().unwrap();
    let guard = f.state.mitigation_lock.lock().await;
    let (_, failure) = with_frozen_client(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(13);
        let mut call = std::pin::pin!(complete_unban_targets(
            &f.state,
            event_id,
            UnbanTargets {
                ids,
                requests: vec![request.clone()],
                deferred: false,
            },
            None,
            &turn,
            deadline,
        ));
        assert!(futures_util::poll!(&mut call).is_pending());
        // A ban returns the lock inside the two seconds reserved for the outcome.
        tokio::time::advance(Duration::from_millis(11_100)).await;
        drop(guard);
        call.await.unwrap()
    })
    .await;
    assert_eq!(f.speaker.all_deletes(), 0);
    assert!(matches!(
        failure,
        Some(PrefixdError::WithdrawalIncomplete(_))
    ));
    assert_eq!(unban_outcome(&pool, "end").await.as_deref(), Some("failed"));
    let pending = f.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].operation_id, request.operation_id);
}

#[tokio::test]
async fn last_delete_finishing_after_deadline_is_success_with_outcome() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    let ids = ban(&f, "start", VICTIM, &[123]).await;
    let request = saved_withdrawal(&f, ids[0]).await;
    let event_id = stored_unban_event(&f, "end").await;
    f.speaker.block_deletes.store(true, SeqCst);
    let (completed, failure) = with_frozen_client(async {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
        let turn = f.state.fence.begin_turn().unwrap();
        let mut call = std::pin::pin!(complete_unban_targets(
            &f.state,
            event_id,
            UnbanTargets {
                ids: ids.clone(),
                requests: vec![request],
                deferred: false,
            },
            None,
            &turn,
            deadline,
        ));
        tokio::select! {
            done = &mut call => panic!("no delete entered: {done:?}"),
            _ = f.speaker.delete_entered.notified() => {}
        }
        tokio::time::advance(Duration::from_millis(2900)).await;
        f.speaker.release_delete.notify_one();
        let guard = timeout(EVENT_WAIT, f.state.mitigation_lock.lock())
            .await
            .unwrap();
        drop(guard);
        call.await.unwrap()
    })
    .await;
    assert_eq!(completed, ids);
    assert!(failure.is_none(), "{failure:?}");
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
    let row = f.repo.get_mitigation(ids[0]).await.unwrap().unwrap();
    assert!(!row.is_active());
    assert_eq!(
        unban_outcome(&pool, "end").await.as_deref(),
        Some("withdrawn")
    );
}

#[tokio::test]
async fn deadline_with_one_target_open_records_outcome_and_reconciles_once() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    let ids = ban(&f, "start", VICTIM, &[123, 389]).await;
    f.speaker.block_deletes.store(true, SeqCst);
    let (completed_id, open, end) = with_frozen_client(async {
        let mut call = std::pin::pin!(unban(&f));
        tokio::select! {
            done = &mut call => panic!("no first delete: {done:?}"),
            _ = f.speaker.delete_entered.notified() => {}
        }
        f.speaker.release_delete.notify_one();
        wait_pending_count(&f, 1).await;
        let guard = timeout(EVENT_WAIT, f.state.mitigation_lock.lock())
            .await
            .unwrap();
        let open = f.repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(open.len(), 1);
        let completed_id = ids
            .iter()
            .copied()
            .find(|id| *id != open[0].mitigation_id)
            .unwrap();
        assert_eq!(audit_withdrawals(&pool, completed_id).await, 1);
        let end = attack_end(&pool).await;
        tokio::time::advance(Duration::from_secs(13)).await;
        let result = call.await;
        assert!(
            matches!(result, Err(PrefixdError::WithdrawalIncomplete(_))),
            "{result:?}"
        );
        drop(guard);
        (completed_id, open, end)
    })
    .await;
    assert_eq!(unban_outcome(&pool, "end").await.as_deref(), Some("failed"));
    let still_open = f.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(still_open.len(), 1);
    assert_eq!(still_open[0].operation_id, open[0].operation_id);
    reconcile(&f).await;
    reconcile(&f).await;
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert_eq!(audit_withdrawals(&pool, completed_id).await, 1);
    assert_eq!(audit_withdrawals(&pool, open[0].mitigation_id).await, 1);
    assert_eq!(f.speaker.all_deletes(), 2);
    assert_eq!(attack_end(&pool).await, end);
    assert!(
        !f.repo
            .get_mitigation(open[0].mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
}

#[tokio::test]
async fn second_target_starts_under_five_seconds_and_finishes_after_deadline() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    let ids = ban(&f, "start", VICTIM, &[123, 389]).await;
    let mut requests = Vec::new();
    for id in &ids {
        requests.push(saved_withdrawal(&f, *id).await);
    }
    let event_id = stored_unban_event(&f, "end").await;
    let result = with_frozen_client(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        let turn = f.state.fence.begin_turn().unwrap();
        f.speaker.block_deletes.store(true, SeqCst);
        let mut call = std::pin::pin!(complete_unban_targets(
            &f.state,
            event_id,
            UnbanTargets {
                ids: ids.clone(),
                requests,
                deferred: false,
            },
            None,
            &turn,
            deadline,
        ));
        tokio::select! {
            done = &mut call => panic!("no first delete: {done:?}"),
            _ = f.speaker.delete_entered.notified() => {}
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        f.speaker.release_delete.notify_one();
        wait_pending_count(&f, 1).await;
        let guard = timeout(EVENT_WAIT, f.state.mitigation_lock.lock())
            .await
            .unwrap();
        drop(guard);
        assert!(
            deadline.saturating_duration_since(tokio::time::Instant::now())
                < Duration::from_secs(5)
        );
        let mut blocker = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE withdrawal_requests IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();
        f.speaker.block_deletes.store(true, SeqCst);
        tokio::select! {
            done = &mut call => panic!("second target skipped: {done:?}"),
            _ = lock_waiter(&pool, "%FROM withdrawal_requests WHERE operation_id%") => {}
        }
        tokio::time::advance(Duration::from_millis(2500)).await;
        blocker.rollback().await.unwrap();
        tokio::select! {
            done = &mut call => panic!("second delete skipped: {done:?}"),
            _ = f.speaker.delete_entered.notified() => {}
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        f.speaker.release_delete.notify_one();
        let guard = timeout(EVENT_WAIT, f.state.mitigation_lock.lock())
            .await
            .unwrap();
        drop(guard);
        call.await
    })
    .await;
    assert!(result.is_ok(), "{result:?}");
    let (_, failure) = result.unwrap();
    assert!(failure.is_none(), "{failure:?}");
    assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert_eq!(f.speaker.all_deletes(), 2);
    for id in &ids {
        let row = f.repo.get_mitigation(*id).await.unwrap().unwrap();
        let rule = crate::domain::mitigation_rule(&row).unwrap();
        assert!(!row.is_active());
        assert!(!speaker_has_rule(&f, &rule).await);
    }
}

#[tokio::test]
async fn refusal_stays_answer_when_last_delete_finishes_after_deadline() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let f = detector(&pool).await;
    let ids = ban(&f, "start", VICTIM, &[123]).await;
    let request = saved_withdrawal(&f, ids[0]).await;
    let event_id = stored_unban_event(&f, "end").await;
    let refusal = PrefixdError::conflict(
        crate::error::ConflictCause::ActiveMitigation,
        "another live mitigation owns the rule",
    );
    f.speaker.block_deletes.store(true, SeqCst);
    let (completed, failure) = with_frozen_client(async {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
        let turn = f.state.fence.begin_turn().unwrap();
        let mut call = std::pin::pin!(complete_unban_targets(
            &f.state,
            event_id,
            UnbanTargets {
                ids: ids.clone(),
                requests: vec![request],
                deferred: false,
            },
            Some(refusal),
            &turn,
            deadline,
        ));
        tokio::select! {
            done = &mut call => panic!("no delete entered: {done:?}"),
            _ = f.speaker.delete_entered.notified() => {}
        }
        tokio::time::advance(Duration::from_millis(2900)).await;
        f.speaker.release_delete.notify_one();
        let guard = timeout(EVENT_WAIT, f.state.mitigation_lock.lock())
            .await
            .unwrap();
        drop(guard);
        call.await.unwrap()
    })
    .await;
    assert_eq!(completed, ids);
    assert!(
        matches!(failure, Some(PrefixdError::Conflict { .. })),
        "{failure:?}"
    );
    assert_eq!(
        unban_outcome(&pool, "end").await.as_deref(),
        Some("conflict")
    );
}
