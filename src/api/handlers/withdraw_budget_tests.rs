//! Withdrawal database budget: one allowance per lifecycle acquisition,
//! one fence turn per bulk request, and no speaker delete after exhaustion.
use super::*;
use crate::api::auth::{AuthPrincipal, Credential, Principal};
use crate::api::handlers::withdrawal::WithdrawalJson;
use crate::bgp::{BlackholeSpeaker, FaultyBlackholes, FlowSpecReader, FlowSpecWriter};
use crate::config::{BgpMode, Inventory, OperationMode, Playbooks, Settings};
use crate::db::turn_tests::{lock_waiter, postgres};
use crate::db::{Repository, RepositoryTrait};
use crate::domain::{
    ActionParams, ActionType, AttackVector, FlowSpecRule, MatchCriteria, Mitigation,
    MitigationIntent, Operator, OperatorRole, WithdrawalRequest,
};
use sqlx::postgres::PgPool;
use std::task::Poll;
use std::time::Duration;

mod unban;

const REASON: &str = "operator review";

struct Fixture {
    state: Arc<AppState>,
    repo: Arc<Repository>,
    pool: PgPool,
    speaker: Arc<FaultyBlackholes>,
}

async fn fixture(observer: &PgPool) -> Fixture {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(
            observer
                .connect_options()
                .as_ref()
                .clone()
                .application_name("withdraw-budget"),
        )
        .await
        .unwrap();
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.mode = OperationMode::Enforced;
    settings.correlation.enabled = false;
    let repo = Arc::new(Repository::new(pool.clone()));
    let speaker = Arc::new(FaultyBlackholes::default());
    let repo_view: Arc<dyn RepositoryTrait> = repo.clone();
    let state = AppState::new(
        settings,
        Inventory::new(vec![]),
        Playbooks { playbooks: vec![] },
        repo_view,
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    Fixture {
        pool,
        state,
        repo,
        speaker,
    }
}

fn operator() -> AuthPrincipal {
    let operator = Operator {
        operator_id: Uuid::new_v4(),
        username: "alice".into(),
        password_hash: Default::default(),
        role: OperatorRole::Operator,
        created_at: Timestamp::now(),
        created_by: None,
        last_login_at: None,
    };
    AuthPrincipal(Some(Principal::Operator(operator, Credential::Token)))
}

fn row(f: &Fixture, host: u8) -> Mitigation {
    let pop = f.state.settings.pop.clone();
    let prefix = format!("192.0.2.{host}/32");
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop,
            match_criteria: MatchCriteria {
                dst_prefix: prefix.clone(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 300,
            reason: "withdraw budget".into(),
            unban_hold_seconds: 0,
        },
        prefix.split('/').next().unwrap().into(),
        AttackVector::UdpFlood,
    );
    mitigation.activate();
    mitigation.origin_mode = Some(OperationMode::Enforced);
    mitigation
}

async fn seed(f: &Fixture, host: u8) -> (Mitigation, FlowSpecRule) {
    let mitigation = row(f, host);
    f.repo.insert_mitigation(&mitigation).await.unwrap();
    let mitigation = f
        .repo
        .get_mitigation(mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let rule = crate::domain::mitigation_rule(&mitigation).unwrap();
    f.speaker
        .announce(&rule, crate::fence::fixture::auth())
        .await
        .unwrap();
    (mitigation, rule)
}

async fn withdraw_call_with_reason(
    state: Arc<AppState>,
    id: Uuid,
    reason: &str,
) -> Result<axum::response::Response, StatusCode> {
    withdraw_mitigation(
        State(state),
        operator(),
        Path(id),
        WithdrawalJson(WithdrawRequest {
            operator_id: String::new(),
            reason: reason.into(),
        }),
    )
    .await
}

async fn withdraw_call(
    state: Arc<AppState>,
    id: Uuid,
) -> Result<axum::response::Response, StatusCode> {
    withdraw_call_with_reason(state, id, REASON).await
}

async fn bulk_call_with_reason(
    state: Arc<AppState>,
    mitigation_ids: Vec<Uuid>,
    reason: &str,
) -> Result<axum::response::Response, StatusCode> {
    bulk_withdraw_mitigations(
        State(state),
        operator(),
        WithdrawalJson(BulkWithdrawRequest {
            mitigation_ids,
            operator_id: String::new(),
            reason: reason.into(),
        }),
    )
    .await
}

async fn bulk_call(
    state: Arc<AppState>,
    mitigation_ids: Vec<Uuid>,
) -> Result<axum::response::Response, StatusCode> {
    bulk_call_with_reason(state, mitigation_ids, REASON).await
}

fn result_status(result: Result<axum::response::Response, StatusCode>) -> StatusCode {
    result.map_or_else(|status| status, |response| response.status())
}

async fn bulk_result(
    call: impl Future<Output = Result<axum::response::Response, StatusCode>>,
) -> serde_json::Value {
    let response = tokio::time::timeout(Duration::from_secs(5), call)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["withdrawn"], 1);
    assert_eq!(body["failed"], 1);
    body
}

#[tokio::test]
async fn operator_withdrawal_outcomes_pin_typed_codes() {
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    let missing = Uuid::new_v4();

    let response = withdraw_call_with_reason(f.state.clone(), missing, "")
        .await
        .unwrap();
    let body = answer_body(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["code"], "invalid_reason");
    assert_eq!(body["withdrawal"], "not_saved");

    let response = bulk_call_with_reason(f.state.clone(), vec![missing], "")
        .await
        .unwrap();
    let body = answer_body(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["code"], "invalid_reason");
    assert_eq!(body["withdrawal"], "not_saved");

    let response = withdraw_call(f.state.clone(), missing).await.unwrap();
    let body = answer_body(response, StatusCode::NOT_FOUND).await;
    assert_eq!(body["code"], "not_found");
    assert_eq!(body["withdrawal"], "not_saved");

    let mut foreign = row(&f, 10);
    foreign.pop = "other-pop".into();
    f.repo.insert_mitigation(&foreign).await.unwrap();
    let response = withdraw_call(f.state.clone(), foreign.mitigation_id)
        .await
        .unwrap();
    let body = answer_body(response, StatusCode::CONFLICT).await;
    assert_eq!(body["code"], "conflict_wrong_pop");
    assert_eq!(body["withdrawal"], "not_saved");

    let mut inactive = row(&f, 11);
    inactive.status = crate::domain::MitigationStatus::Pending;
    f.repo.insert_mitigation(&inactive).await.unwrap();
    let response = withdraw_call(f.state.clone(), inactive.mitigation_id)
        .await
        .unwrap();
    let body = answer_body(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["code"], "mitigation_not_active");
    assert_eq!(body["withdrawal"], "not_saved");

    let response = bulk_call(
        f.state.clone(),
        vec![missing, foreign.mitigation_id, inactive.mitigation_id],
    )
    .await
    .unwrap();
    let body = answer_body(response, StatusCode::OK).await;
    assert_eq!(body["withdrawn"], 0);
    assert_eq!(body["failed"], 3);
    assert_eq!(body["pending"], 0);
    assert_eq!(body["unknown"], 0);
    for (index, code) in ["not_found", "conflict_wrong_pop", "mitigation_not_active"]
        .into_iter()
        .enumerate()
    {
        assert_eq!(body["results"][index]["status"], "not_saved", "{body}");
        assert_eq!(body["results"][index]["code"], code, "{body}");
    }
    assert_eq!(withdrawal_count(&pool, missing).await, 0);
    assert_eq!(withdrawal_count(&pool, foreign.mitigation_id).await, 0);
    assert_eq!(withdrawal_count(&pool, inactive.mitigation_id).await, 0);
    assert_eq!(f.speaker.all_deletes(), 0);
}

async fn speaker_has_rule(f: &Fixture, rule: &FlowSpecRule) -> bool {
    f.speaker
        .list_active()
        .await
        .unwrap()
        .iter()
        .any(|active| active.nlri_hash() == rule.nlri_hash())
}

async fn withdrawal_count(pool: &PgPool, mitigation_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM withdrawal_requests WHERE mitigation_id = $1")
        .bind(mitigation_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn stored_request(pool: &PgPool, mitigation_id: Uuid) -> Option<WithdrawalRequest> {
    sqlx::query_as::<_, WithdrawalRequest>(
        "SELECT * FROM withdrawal_requests WHERE mitigation_id = $1",
    )
    .bind(mitigation_id)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn audit_withdrawals(pool: &PgPool, mitigation_id: Uuid) -> i64 {
    sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE target_type = 'mitigation' AND target_id = $1 AND action = 'withdraw'",
        )
        .bind(mitigation_id.to_string())
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn wait_no_lock_waiters(pool: &PgPool) {
    let wait = async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE application_name = 'withdraw-budget' AND state <> 'idle' AND datname = current_database())",
                )
                .fetch_one(pool)
                .await
                .unwrap();
            if !waiting {
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("the cancelled statement ends after its blocker is released");
}

async fn hold_withdrawal_commits(pool: &PgPool) {
    sqlx::raw_sql(
            "CREATE FUNCTION hold_withdrawal_commit() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN PERFORM pg_advisory_xact_lock(42, 9); RETURN NULL; END $$;
             CREATE CONSTRAINT TRIGGER hold_withdrawal_commit AFTER INSERT OR UPDATE ON withdrawal_requests
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_withdrawal_commit();",
        )
        .execute(pool)
        .await
        .unwrap();
}

async fn advisory_barrier(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(42, 9)")
        .execute(&mut *barrier)
        .await
        .unwrap();
    barrier
}

/// Queue the next lock behind an existing blocker before releasing it.
async fn queue_exclusive(
    pool: &PgPool,
    barrier: sqlx::Transaction<'static, sqlx::Postgres>,
    table: &'static str,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut blocker = pool.begin().await.unwrap();
    let statement = match table {
        "mitigations" => "LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE",
        "withdrawal_requests" => "LOCK TABLE withdrawal_requests IN ACCESS EXCLUSIVE MODE",
        _ => unreachable!(),
    };
    {
        let lock = sqlx::query(statement).execute(&mut *blocker);
        tokio::pin!(lock);
        tokio::select! {
            result = &mut lock => panic!("{table} locked before COMMIT ended: {result:?}"),
            _ = lock_waiter(pool, statement) => {}
        }
        barrier.rollback().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), &mut lock)
            .await
            .expect("the queued table lock is granted once COMMIT ends")
            .unwrap();
    }
    blocker
}

async fn wait_completed(pool: &PgPool, mitigation_id: Uuid) {
    let wait = async {
        loop {
            let done: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM withdrawal_requests WHERE mitigation_id = $1 AND completed_at IS NOT NULL)",
                )
                .bind(mitigation_id)
                .fetch_one(pool)
                .await
                .unwrap();
            if done {
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), wait)
        .await
        .expect("the first withdrawal completion commits");
}

/// 2 s of lookup is spent from the single pre-completion allowance; a begin
/// wait past the remaining two seconds fails with no intent stored.
#[tokio::test]
async fn lookup_then_blocked_begin_exhaustion_records_no_intent() {
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    let (mitigation, rule) = seed(&f, 1).await;
    let id = mitigation.mitigation_id;

    let mut hold = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *hold)
        .await
        .unwrap();
    let withdraw = withdraw_call(f.state.clone(), id);
    tokio::pin!(withdraw);
    tokio::select! {
        done = &mut withdraw => panic!("withdrawal never read the mitigation: {}", result_status(done)),
        _ = lock_waiter(&pool, "%FROM mitigations WHERE mitigation_id%") => {}
    }
    let spent = advance_blocked(&mut withdraw, 2000).await;
    assert!(spent.is_pending(), "the lookup still waits after 2s");

    hold.rollback().await.unwrap();
    let mut row_blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *row_blocker)
        .await
        .unwrap();
    tokio::select! {
        done = &mut withdraw => panic!("withdrawal never reached begin: {}", result_status(done)),
        _ = lock_waiter(&pool, "SELECT mitigation_id FROM mitigations%FOR UPDATE%") => {}
    }
    let Poll::Ready(result) = advance_blocked(&mut withdraw, 2500).await else {
        panic!("begin ran into the completion reserve")
    };
    let body = answer_body(result.unwrap(), StatusCode::SERVICE_UNAVAILABLE).await;
    assert_eq!(body["code"], "storage_unavailable");
    assert_eq!(body["withdrawal"], "not_saved");
    assert!(f.state.mitigation_lock.try_lock().is_ok());
    row_blocker.rollback().await.unwrap();
    wait_no_lock_waiters(&pool).await;

    assert_eq!(
        withdrawal_count(&pool, id).await,
        0,
        "no intent is recorded"
    );
    let row = f.repo.get_mitigation(id).await.unwrap().unwrap();
    assert!(row.is_active(), "the mitigation is still active");
    assert!(speaker_has_rule(&f, &rule).await, "no delete was sent");
    assert_eq!(f.speaker.all_deletes(), 0);
    assert_eq!(audit_withdrawals(&pool, id).await, 0);
}

async fn exhaust_after_committed_begin(inventory: bool) {
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    let (mitigation, rule) = seed(&f, 1).await;
    let id = mitigation.mitigation_id;
    hold_withdrawal_commits(&pool).await;
    let barrier = advisory_barrier(&pool).await;

    let withdraw = withdraw_call(f.state.clone(), id);
    tokio::pin!(withdraw);
    let blocker = if inventory {
        gate_inventory(&pool, &mut withdraw, barrier).await
    } else {
        tokio::select! {
            done = &mut withdraw => panic!("withdrawal never reached COMMIT: {}", result_status(done)),
            _ = lock_waiter(&pool, "COMMIT") => {}
        }
        let lock = queue_exclusive(&pool, barrier, "withdrawal_requests").await;
        tokio::select! {
            done = &mut withdraw => panic!("no pending reread: {}", result_status(done)),
            _ = lock_waiter(&pool, "%FROM withdrawal_requests WHERE operation_id%") => {}
        }
        lock
    };
    let Poll::Ready(result) = advance_blocked(&mut withdraw, 4400).await else {
        panic!("no completion reserve")
    };
    let body = answer_body(result.unwrap(), StatusCode::ACCEPTED).await;
    assert_eq!(body["withdrawal"], "pending");
    assert!(f.state.mitigation_lock.try_lock().is_ok());
    blocker.rollback().await.unwrap();
    wait_no_lock_waiters(&pool).await;

    let pending = stored_request(&pool, id)
        .await
        .expect("the committed withdrawal intent survives");
    assert_eq!(body["operation_id"], pending.operation_id.to_string());
    assert!(pending.completed_at.is_none());
    assert_eq!(pending.actor_type, "operator");
    assert_eq!(pending.actor, "alice");
    assert_eq!(pending.reason, format!("alice: {REASON}"));
    assert_eq!(pending.terminal_status, "withdrawn");
    assert_eq!(pending.mitigation_updated_at, mitigation.updated_at);
    assert_eq!(withdrawal_count(&pool, id).await, 1);
    let row = f.repo.get_mitigation(id).await.unwrap().unwrap();
    assert!(row.is_active(), "no completion was committed");
    assert!(speaker_has_rule(&f, &rule).await, "no delete was sent");
    assert_eq!(f.speaker.all_deletes(), 0);
    assert_eq!(audit_withdrawals(&pool, id).await, 0);
}

#[tokio::test]
async fn committed_begin_pending_reread_exhaustion_sends_no_delete() {
    exhaust_after_committed_begin(false).await;
}

#[tokio::test]
async fn committed_begin_ownership_recheck_exhaustion_sends_no_delete() {
    exhaust_after_committed_begin(true).await;
}

/// The first ID exhausts its own allowance while the second gets a fresh one.
#[tokio::test]
async fn bulk_exhaustion_is_independent_per_locked_id() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    let (first, first_rule) = seed(&f, 1).await;
    let (second, second_rule) = seed(&f, 2).await;

    let mut hold = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *hold)
        .await
        .unwrap();
    let bulk = bulk_call(
        f.state.clone(),
        vec![first.mitigation_id, second.mitigation_id],
    );
    tokio::pin!(bulk);
    tokio::select! {
        done = &mut bulk => panic!("bulk never read the first mitigation: {}", result_status(done)),
        _ = lock_waiter(&pool, "%FROM mitigations WHERE mitigation_id%") => {}
    }
    {
        let waiter = f.state.mitigation_lock.lock();
        tokio::pin!(waiter);
        assert!(
            futures_util::poll!(&mut waiter).is_pending(),
            "the first item holds the lifecycle lock"
        );
        let advanced = advance_blocked(&mut bulk, 6000).await;
        assert!(
            advanced.is_pending(),
            "the next item waits on the blocked table"
        );
        let acquired = futures_util::poll!(&mut waiter);
        assert!(
            acquired.is_ready(),
            "another mutex waiter proceeds before the table lock is released"
        );
        drop(acquired);
    }
    hold.rollback().await.unwrap();
    let body = bulk_result(&mut bulk).await;
    assert_eq!(body["results"][0]["status"], "not_saved");
    assert_eq!(body["results"][0]["code"], "storage_unavailable");
    assert_eq!(body["results"][1]["status"], "withdrawn");

    wait_no_lock_waiters(&pool).await;
    let first_row = f
        .repo
        .get_mitigation(first.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert!(first_row.is_active(), "the exhausted item changed nothing");
    assert!(speaker_has_rule(&f, &first_rule).await);
    assert_eq!(withdrawal_count(&pool, first.mitigation_id).await, 0);
    assert_eq!(audit_withdrawals(&pool, first.mitigation_id).await, 0);

    let second_row = f
        .repo
        .get_mitigation(second.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!second_row.is_active(), "the second item completed");
    assert!(!speaker_has_rule(&f, &second_rule).await);
    let request = stored_request(&pool, second.mitigation_id)
        .await
        .expect("the second withdrawal was recorded");
    assert!(request.completed_at.is_some());
    assert_eq!(audit_withdrawals(&pool, second.mitigation_id).await, 1);
}

/// One bulk fence turn spans both IDs: a transfer after item one commits
/// refuses item two before any read, intent, delete or completion.
#[tokio::test]
async fn bulk_fence_transfer_between_items_blocks_the_second_write() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    let (first, first_rule) = seed(&f, 3).await;
    let (second, second_rule) = seed(&f, 4).await;

    let alerting_guard = f.state.alerting.write().await;
    let bulk = bulk_call(
        f.state.clone(),
        vec![first.mitigation_id, second.mitigation_id],
    );
    tokio::pin!(bulk);
    tokio::select! {
        done = &mut bulk => panic!("bulk finished before item completion was held: {}", result_status(done)),
        _ = wait_completed(&pool, first.mitigation_id) => {}
    }
    f.state.fence.set(false);
    f.state.fence.set(true);
    drop(alerting_guard);
    let body = bulk_result(&mut bulk).await;
    assert_eq!(body["results"][0]["status"], "withdrawn");
    assert_eq!(body["results"][1]["status"], "not_saved");
    assert_eq!(body["results"][1]["code"], "fence_lost");

    let first_row = f
        .repo
        .get_mitigation(first.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!first_row.is_active(), "the committed first item stands");
    assert!(!speaker_has_rule(&f, &first_rule).await);
    let request = stored_request(&pool, first.mitigation_id)
        .await
        .expect("the first withdrawal was completed");
    assert!(request.completed_at.is_some());
    assert_eq!(audit_withdrawals(&pool, first.mitigation_id).await, 1);

    let second_row = f
        .repo
        .get_mitigation(second.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert!(second_row.is_active(), "the second item was not touched");
    assert!(speaker_has_rule(&f, &second_rule).await, "no second delete");
    assert_eq!(withdrawal_count(&pool, second.mitigation_id).await, 0);
    assert_eq!(audit_withdrawals(&pool, second.mitigation_id).await, 0);
}

// Keep the last ownership scan in flight while spending the front allowance.
// Queue the second exclusive lock behind the already waiting point read:
// PostgreSQL grants that read first, then blocks the inventory on our lock.
async fn gate_inventory<F: Future + Unpin>(
    pool: &PgPool,
    call: &mut F,
    barrier: sqlx::Transaction<'static, sqlx::Postgres>,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    tokio::select! {
        _ = &mut *call => panic!("no intent commit"),
        _ = lock_waiter(pool, "COMMIT") => {}
    }
    let point = queue_exclusive(pool, barrier, "mitigations").await;
    tokio::select! {
        _ = &mut *call => panic!("no ownership read"),
        _ = lock_waiter(pool, "%FROM mitigations WHERE mitigation_id%") => {}
    }
    let inventory = tokio::select! {
        _ = &mut *call => panic!("no ownership scan"),
        lock = queue_exclusive(pool,point,"mitigations") => lock,
    };
    tokio::select! {
        _ = &mut *call => panic!("no inventory wait"),
        _ = lock_waiter(pool, "SELECT * FROM mitigations WHERE (%") => {}
    }
    inventory
}

async fn advance_blocked<F: Future + Unpin>(call: &mut F, millis: u64) -> Poll<F::Output> {
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(millis)).await;
    let result = futures_util::poll!(call);
    tokio::time::resume();
    result
}

#[derive(Clone, Copy, Debug)]
enum Route {
    FlowSpec,
    Blackhole,
    Local,
}

async fn seed_route(f: &Fixture, route: Route, host: u8) -> Uuid {
    let mut m = row(f, host);
    match route {
        Route::FlowSpec => return seed(f, host).await.0.mitigation_id,
        Route::Local => m.origin_mode = Some(OperationMode::DryRun),
        Route::Blackhole => {
            m.action_type = ActionType::Blackhole;
            m.match_criteria.protocol = None;
            m.match_criteria.dst_ports.clear();
            m.scope_hash = m.match_criteria.scope_hash_for(m.action_type);
            let rule = crate::domain::BlackholeRule {
                prefix: m.match_criteria.dst_prefix.parse().unwrap(),
                next_hop: "192.0.2.254".parse().unwrap(),
                communities: vec![0xffff_029a],
                large_communities: vec![],
                owner: String::new(),
            };
            f.speaker
                .announce_blackhole(&rule.route().unwrap(), crate::fence::fixture::auth())
                .await
                .unwrap();
            m.action_params.blackhole = Some(rule);
        }
    }
    f.repo.insert_mitigation(&m).await.unwrap();
    m.mitigation_id
}

#[derive(Clone, Copy, Debug)]
enum Finish {
    Prompt,
    AuditBlocked,
    PoolBlocked,
}

async fn finish_case(f: &Fixture, pool: &PgPool, route: Route, finish: Finish, host: u8) {
    let id = seed_route(f, route, host).await;
    let sends = !matches!(route, Route::Local);
    let deletes = f.speaker.all_deletes();
    f.speaker
        .block_deletes
        .store(sends, std::sync::atomic::Ordering::SeqCst);
    let mut events = f.state.ws_broadcast.subscribe();
    let barrier = advisory_barrier(pool).await;
    let mut call = std::pin::pin!(withdraw_call(f.state.clone(), id));
    let inventory = gate_inventory(pool, &mut call, barrier).await;
    let original = stored_request(pool, id).await.unwrap();
    assert_eq!(original.speaker_delete_required, sends);
    let audit = if matches!(finish, Finish::AuditBlocked) {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .unwrap();
        Some(tx)
    } else {
        None
    };
    // Leave 1.5 s before the front cutoff and 2 s before the server limit
    // on finish. Counting the 2.7 s delete would still exceed five seconds.
    assert!(advance_blocked(&mut call, 2500).await.is_pending());
    inventory.rollback().await.unwrap();
    let mut occupied = None;
    if sends {
        tokio::select! {
            done = &mut call => panic!("{route:?}: no delete: {:?}", result_status(done)),
            result = tokio::time::timeout(Duration::from_secs(2), f.speaker.delete_entered.notified()) => result.unwrap(),
        }
        if matches!(finish, Finish::PoolBlocked) {
            occupied = Some(
                tokio::time::timeout(Duration::from_secs(1), f.pool.acquire())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        assert!(advance_blocked(&mut call, 2700).await.is_pending());
        f.speaker.release_delete.notify_one();
    }
    if matches!(finish, Finish::Prompt) {
        let result = tokio::time::timeout(Duration::from_secs(2), &mut call)
            .await
            .unwrap();
        assert_eq!(result_status(result), StatusCode::OK, "{route:?}");
        assert!(events.try_recv().is_ok());
    } else {
        if audit.is_some() {
            tokio::select! {
                done = &mut call => panic!("{route:?}: no audit: {:?}", result_status(done)),
                _ = lock_waiter(pool,"INSERT INTO audit_log%") => {},
            }
        } else {
            assert!(futures_util::poll!(&mut call).is_pending());
        }
        let Poll::Ready(result) = advance_blocked(&mut call, 3000).await else {
            panic!("{route:?}: {finish:?} renewed the allowance")
        };
        let body = answer_body(result.unwrap(), StatusCode::ACCEPTED).await;
        assert_eq!(body["operation_id"], original.operation_id.to_string());
        assert!(f.state.mitigation_lock.try_lock().is_ok());
        assert!(events.try_recv().is_err());
        drop(occupied);
        if let Some(tx) = audit {
            tx.rollback().await.unwrap();
        }
        wait_no_lock_waiters(pool).await;
        assert!(
            f.repo
                .get_mitigation(id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        );
        assert_eq!(audit_withdrawals(pool, id).await, 0);
        let pending = stored_request(pool, id).await.unwrap();
        assert_eq!(pending.operation_id, original.operation_id);
        assert_eq!(pending.rule_json, original.rule_json);
        assert_eq!(pending.rule_kind, original.rule_kind);
        assert_eq!(pending.actor, original.actor);
        assert_eq!(pending.reason, original.reason);
        assert_eq!(
            pending.mitigation_updated_at,
            original.mitigation_updated_at
        );
        assert!(pending.completed_at.is_none());
        assert_eq!(f.speaker.all_deletes() - deletes, usize::from(sends));
        // Reconciliation retries the same durable operation, not a replacement.
        let turn = f.state.fence.begin_turn().unwrap();
        let _guard = f.state.mitigation_lock.lock().await;
        let sessions = SessionRead::new(&f.state.settings.blackhole);
        complete_withdrawal(&f.state, f.repo.as_ref(), &pending, &turn, &sessions)
            .await
            .unwrap();
    }
    assert_eq!(
        f.speaker.all_deletes() - deletes,
        usize::from(sends)
            * if matches!(finish, Finish::Prompt) {
                1
            } else {
                2
            }
    );
    assert!(f.speaker.list_active().await.unwrap().is_empty());
    assert!(f.speaker.routes().await.is_empty());
    let completed = stored_request(pool, id).await.unwrap();
    assert!(completed.completed_at.is_some());
    assert_eq!(completed.operation_id, original.operation_id);
    assert_eq!(audit_withdrawals(pool, id).await, 1);
}

#[tokio::test]
async fn slow_delete_does_not_spend_completion_time() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    hold_withdrawal_commits(&pool).await;
    for (host, route) in [
        (1, Route::FlowSpec),
        (2, Route::Blackhole),
        (3, Route::Local),
    ] {
        finish_case(&f, &pool, route, Finish::Prompt, host).await;
    }
}

#[tokio::test]
async fn finish_uses_only_the_remainder_and_preserves_intent_until_retry() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    hold_withdrawal_commits(&pool).await;
    for (host, route) in [
        (1, Route::FlowSpec),
        (2, Route::Blackhole),
        (3, Route::Local),
    ] {
        finish_case(&f, &pool, route, Finish::AuditBlocked, host).await;
    }
    finish_case(&f, &pool, Route::FlowSpec, Finish::PoolBlocked, 4).await;
}
// A deferred trigger is reached only after PostgreSQL has received COMMIT.
#[tokio::test]
async fn commit_is_not_timed_or_debited_and_epoch_loss_after_dispatch_cannot_undo_it() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    hold_withdrawal_commits(&pool).await;
    let (m, rule) = seed(&f, 1).await;
    let id = m.mitigation_id;
    let mut barrier = advisory_barrier(&pool).await;
    let mut call = std::pin::pin!(withdraw_call(f.state.clone(), id));
    f.speaker
        .block_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for finish in [false, true] {
        tokio::select! {
            done = &mut call => panic!("finish={finish}: no COMMIT: {:?}",result_status(done)),
            _ = lock_waiter(&pool,"COMMIT") => {}
        }
        if finish {
            f.state.fence.set(false);
            f.state.fence.set(true);
        }
        assert!(
            advance_blocked(&mut call, 6000).await.is_pending(),
            "COMMIT was cancelled"
        );
        assert!(f.state.mitigation_lock.try_lock().is_err());
        barrier.rollback().await.unwrap();
        if finish {
            break;
        }
        tokio::select! {
            done = &mut call => panic!("no time left after begin: {:?}", result_status(done)),
            result = tokio::time::timeout(Duration::from_secs(2),f.speaker.delete_entered.notified()) => result.unwrap(),
        }
        barrier = advisory_barrier(&pool).await;
        f.speaker.release_delete.notify_one();
    }
    let result = tokio::time::timeout(Duration::from_secs(3), &mut call)
        .await
        .unwrap();
    assert_eq!(result_status(result), StatusCode::OK);
    assert!(!speaker_has_rule(&f, &rule).await);
    assert!(
        stored_request(&pool, id)
            .await
            .unwrap()
            .completed_at
            .is_some()
    );
    assert_eq!(audit_withdrawals(&pool, id).await, 1);
}

#[tokio::test]
async fn epoch_loss_during_preparation_prevents_commit() {
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    let (m, rule) = seed(&f, 1).await;
    let id = m.mitigation_id;
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *gate)
        .await
        .unwrap();
    let mut call = std::pin::pin!(withdraw_call(f.state.clone(), id));
    tokio::select! {
        done = &mut call => panic!("no begin: {:?}",result_status(done)),
        _ = lock_waiter(&pool,"SELECT mitigation_id FROM mitigations%FOR UPDATE%") => {}
    }
    f.state.fence.set(false);
    f.state.fence.set(true);
    gate.rollback().await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), &mut call)
        .await
        .unwrap();
    assert_eq!(result_status(result), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(withdrawal_count(&pool, id).await, 0);
    assert!(speaker_has_rule(&f, &rule).await);
    assert_eq!(f.speaker.all_deletes(), 0);
}

async fn answer_body(
    response: axum::response::Response,
    expected: StatusCode,
) -> serde_json::Value {
    assert_eq!(response.status(), expected);
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn capture_withdrawals() -> (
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

#[tokio::test]
async fn withdrawal_logs_preparation_and_completion_causes_without_returning_them() {
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    for (host, sql, status, message, cause, code) in [
        (1, "CREATE FUNCTION fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN RAISE EXCEPTION 'audit insert refused'; END $$;
             CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION fail_audit();",
             StatusCode::ACCEPTED, "withdrawal completion unconfirmed", "audit insert refused", None),
        (2, "CREATE FUNCTION skip_intent() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN RETURN NULL; END $$;
             CREATE TRIGGER skip_intent BEFORE INSERT ON withdrawal_requests FOR EACH ROW EXECUTE FUNCTION skip_intent();",
             StatusCode::CONFLICT, "withdrawal refused", "mitigation changed before withdrawal was persisted",
             Some("conflict_withdrawal_state")),
        (3, "UPDATE mitigations SET match_json = '{' WHERE victim_ip = '192.0.2.3'",
             StatusCode::INTERNAL_SERVER_ERROR, "withdrawal failed", "invalid match_json",
             Some("internal_error")),
    ] {
        let (m, _) = seed(&f, host).await;
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
        let (logs, _capture) = capture_withdrawals();
        let response = withdraw_call(f.state.clone(), m.mitigation_id).await.unwrap();
        let body = answer_body(response, status).await;
        match code {
            Some(code) => {
                assert_eq!(body["code"], code, "{body}");
                assert_eq!(body["withdrawal"], "not_saved", "{body}");
            }
            None => {
                assert_eq!(body["withdrawal"], "pending", "{body}");
                assert!(body.get("code").is_none(), "{body}");
            }
        }
        assert!(!body.to_string().contains(cause), "{body}");
        let text = logs.text();
        assert!(text.lines().any(|line| line.contains(message)
            && line.contains(&m.mitigation_id.to_string()) && line.contains(cause)), "{text}");
    }
}

#[tokio::test]
async fn down_late_and_fenced_deletes_keep_one_operation_until_reconciliation() {
    use std::sync::atomic::Ordering::SeqCst;
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    for (host, scenario) in [(1, "down"), (2, "late"), (3, "fence")] {
        let (row, rule) = seed(&f, host).await;
        let id = row.mitigation_id;
        let (logs, _capture) = capture_withdrawals();
        f.speaker
            .fail_flowspec_deletes
            .store(scenario == "down", SeqCst);
        f.speaker.block_deletes.store(scenario == "late", SeqCst);
        if scenario == "fence" {
            *f.speaker.flicker_before_reply.lock().unwrap() = Some(f.state.fence.clone());
        }
        let mut call = std::pin::pin!(withdraw_call(f.state.clone(), id));
        let result = if scenario == "late" {
            tokio::select! {
                done = &mut call => panic!("no blocked delete: {done:?}"),
                () = f.speaker.delete_entered.notified() => {}
            }
            let Poll::Ready(answer) = advance_blocked(&mut call, 3500).await else {
                panic!("interactive delete was not bounded")
            };
            // The remote deletion may still land after the caller timed out.
            f.speaker
                .inner
                .withdraw(&rule, crate::fence::fixture::turn())
                .await
                .unwrap();
            answer
        } else {
            call.await
        };
        let body = answer_body(result.unwrap(), StatusCode::ACCEPTED).await;
        let saved = stored_request(&pool, id).await.unwrap();
        assert_eq!(body["withdrawal"], "pending");
        assert_eq!(body["status"], "active");
        assert_eq!(body["operation_id"], saved.operation_id.to_string());
        assert!(!body.to_string().contains("delete failed"));
        if scenario == "down" {
            let text = logs.text();
            assert!(
                text.lines()
                    .any(|line| line.contains("withdrawal completion unconfirmed")
                        && line.contains("BGP withdrawal failed: delete failed")
                        && line.contains(&id.to_string())),
                "{text}"
            );
        }
        assert_eq!(speaker_has_rule(&f, &rule).await, scenario == "down");
        assert_eq!(audit_withdrawals(&pool, id).await, 0);
        f.speaker.fail_flowspec_deletes.store(false, SeqCst);
        let deletes = f.speaker.all_deletes();
        let retry = bulk_call(f.state.clone(), vec![id]).await.unwrap();
        let reply = answer_body(retry, StatusCode::OK).await;
        assert_eq!(reply["pending"], 1);
        assert_eq!(reply["results"][0]["operation_id"], body["operation_id"]);
        assert_eq!(f.speaker.all_deletes(), deletes);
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
        assert_eq!(audit_withdrawals(&pool, id).await, 1);
        assert!(!speaker_has_rule(&f, &rule).await);
    }
}

#[tokio::test]
async fn lost_begin_and_finish_commit_replies_are_not_budget_refusals() {
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    hold_withdrawal_commits(&pool).await;
    let (m, _) = seed(&f, 1).await;
    let id = m.mitigation_id;
    let mut events = f.state.ws_broadcast.subscribe();
    for finish in [false, true] {
        let (logs, _capture) = capture_withdrawals();
        f.speaker
            .block_deletes
            .store(finish, std::sync::atomic::Ordering::SeqCst);
        let mut call = std::pin::pin!(withdraw_call(f.state.clone(), id));
        if finish {
            tokio::select! {
                done = &mut call => panic!("no delete: {done:?}"),
                () = f.speaker.delete_entered.notified() => {}
            }
        }
        let barrier = advisory_barrier(&pool).await;
        if finish {
            f.speaker.release_delete.notify_one();
        }
        let pid = tokio::select! {
            done = &mut call => panic!("no COMMIT: {done:?}"),
            pid = lock_waiter(&pool,"COMMIT") => pid,
        };
        let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(terminated);
        let response = tokio::time::timeout(Duration::from_secs(3), &mut call)
            .await
            .unwrap()
            .unwrap();
        barrier.rollback().await.unwrap();
        assert!(events.try_recv().is_err());
        assert_eq!(f.speaker.all_deletes(), usize::from(finish));
        assert_eq!(audit_withdrawals(&pool, id).await, 0);
        if finish {
            let body = answer_body(response, StatusCode::ACCEPTED).await;
            let saved = stored_request(&pool, id).await.unwrap();
            assert_eq!(body["operation_id"], saved.operation_id.to_string());
            assert!(saved.completed_at.is_none());
        } else {
            let body = answer_body(response, StatusCode::SERVICE_UNAVAILABLE).await;
            assert_eq!(body["code"], "withdrawal_unknown");
            assert_eq!(body["withdrawal"], "unknown");
            let text = logs.text();
            assert!(
                text.lines()
                    .any(|line| line.contains("database commit outcome unknown")
                        && line.contains("error=database error:")
                        && line.contains(&id.to_string())),
                "{text}"
            );
            assert!(
                text.lines().any(|line| line.contains("withdrawal failed")
                    && line.contains("error=withdrawal commit outcome unknown")),
                "{text}"
            );
            assert!(!body.to_string().contains("database error:"));
            assert_eq!(withdrawal_count(&pool, id).await, 0);
        }
    }
}

#[tokio::test]
async fn cancelled_commit_logs_unknown_outcome_not_preparation_timeout() {
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    hold_withdrawal_commits(&pool).await;
    let (m, _) = seed(&f, 1).await;
    let barrier = advisory_barrier(&pool).await;
    let repo = withdrawal_repo(&f.state).unwrap();
    let request =
        WithdrawalRequest::new(&m, false, "operator", "alice", REASON.into(), true).unwrap();
    let (logs, _guard) = capture_withdrawals();
    let mut call = std::pin::pin!(repo.begin_withdrawal(&request, None));
    let pid = tokio::select! {
        done = &mut call => panic!("no COMMIT: {done:?}"),
        pid = lock_waiter(&pool,"COMMIT") => pid,
    };
    // The same SQLSTATE as a statement timeout, but after commit dispatch.
    let cancelled: bool = sqlx::query_scalar("SELECT pg_cancel_backend($1)")
        .bind(pid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(cancelled);
    let error = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(&error,PrefixdError::WithdrawalCommitUnknown(sqlx::Error::Database(e)) if e.code().as_deref()==Some("57014")),
        "{error:?}"
    );
    let text = logs.text();
    assert_eq!(
        text.matches("database commit outcome unknown").count(),
        1,
        "{text}"
    );
    assert!(
        text.contains("operation=\"begin_withdrawal\"")
            && text.contains("phase=\"commit\"")
            && text.contains("sqlstate=\"57014\""),
        "{text}"
    );
    assert!(!text.contains("timed out before commit"), "{text}");
    barrier.rollback().await.unwrap();
}

/// A speaker without blackhole support cannot finish a saved blackhole
/// withdrawal. The answer is pending under the saved operation, never a
/// refusal that would claim nothing was saved.
#[tokio::test]
async fn blackhole_withdrawal_without_speaker_support_stays_pending() {
    let (_container, pool) = postgres().await;
    let f = fixture(&pool).await;
    let id = seed_route(&f, Route::Blackhole, 12).await;
    let repo: Arc<dyn RepositoryTrait> = f.repo.clone();
    let state = AppState::new(
        f.state.settings.clone(),
        Inventory::new(vec![]),
        Playbooks { playbooks: vec![] },
        repo,
        Arc::new(crate::bgp::MuteFlowSpec::default()),
        ".".into(),
    )
    .unwrap();

    let response = withdraw_call(state, id).await.unwrap();
    let body = answer_body(response, StatusCode::ACCEPTED).await;
    assert_eq!(body["withdrawal"], "pending", "{body}");
    assert_eq!(withdrawal_count(&pool, id).await, 1);
}
