//! PostgreSQL waits under the scrubber's lifecycle lock. Advance only the client
//! clock, after PostgreSQL identifies the statement waiting on our transaction.
use super::*;
use crate::db::{
    Repository,
    repository::ACTIVE_FLOWSPEC_QUOTA_READS,
    turn_tests::{lock_waiter, postgres, while_waiting},
};
use sqlx::{PgPool, Postgres, Transaction};
use std::pin::Pin;
use tower::ServiceExt;

type Blocker = Transaction<'static, Postgres>;
const INVENTORY: &str = "LOCK TABLE scrubber_diversions IN ACCESS EXCLUSIVE MODE";
const SAFELIST: &str = "LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE";
const AUDIT: &str = "LOCK TABLE audit_log IN SHARE MODE";
const AUDIT_INSERT: &str = "%INSERT INTO audit_log%";
const LIST: &str = "SELECT snapshot_json FROM scrubber_diversions WHERE pop=%";
const GET: &str = "SELECT snapshot_json FROM scrubber_diversions WHERE id=%";

async fn setup(pool: &PgPool) -> (Arc<AppState>, Arc<Fake>) {
    let repo = Arc::new(Repository::new(pool.clone()));
    let fake = Arc::new(Fake::new(repo.clone()));
    let state = state_on(OperationMode::Enforced, repo, fake.clone()).await;
    ready(&state).await;
    (state, fake)
}

async fn withdraw_http(
    state: &Arc<AppState>,
    id: Uuid,
) -> (axum::http::StatusCode, serde_json::Value) {
    let response = crate::api::create_test_router(state.clone())
        .oneshot(
            axum::http::Request::post(format!("/v1/diversions/{id}/withdraw"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(r#"{"reason":"investigated"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn active_diversion(state: &Arc<AppState>) -> Diversion {
    let request = confirmed(state, "a", 20).await;
    let row = state
        .scrubber
        .create(state, &request, "admin")
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Active);
    row
}

async fn block(pool: &PgPool, sql: &'static str) -> Blocker {
    let mut held = pool.begin().await.unwrap();
    sqlx::query(sql).execute(&mut *held).await.unwrap();
    held
}

async fn waiting<F: Future>(pool: &PgPool, mut call: Pin<&mut F>, pattern: &str) -> i32
where
    F::Output: std::fmt::Debug,
{
    tokio::select! {
        result = call.as_mut() => panic!("did not wait for {pattern}: {result:?}"),
        pid = lock_waiter(pool, pattern) => pid,
    }
}

async fn expired<T: std::fmt::Debug>(
    state: &AppState,
    call: Pin<&mut impl Future<Output = Result<T>>>,
    seconds: u64,
) {
    // Cross Tokio's millisecond timer tick even when checkout never yielded to I/O.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds) + Duration::from_millis(5)).await;
    let result = call.now_or_never();
    tokio::time::resume();
    assert!(
        matches!(result, Some(Err(PrefixdError::DatabaseBudgetExceeded))),
        "{result:?}"
    );
    assert!(state.mitigation_lock.try_lock().is_ok());
}

/// Holds the client clock still, so only `tokio::time::advance` spends a
/// turn's budget. Without it, host load spends the finishing reserve that a
/// test claims is left. A parked blocking task stops Tokio from auto-advancing
/// the paused clock to the next deadline while PostgreSQL answers. Server
/// limits still run in real time.
struct Frozen {
    _release: std::sync::mpsc::Sender<()>,
}

impl Frozen {
    fn new() -> Self {
        let (release, parked) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || parked.recv());
        tokio::time::pause();
        Self { _release: release }
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        tokio::time::resume();
    }
}

/// Past a phase that leaves the one-second reserve, across Tokio's timer tick.
const TO_RESERVE: Duration = Duration::from_millis(4005);

async fn arm(state: &AppState) -> Result<()> {
    state.scrubber.arm(state, "a", "fixture-v1", "admin").await
}

async fn unarmed(pool: &PgPool, address: std::net::SocketAddr) -> (Arc<AppState>, Arc<Fake>) {
    let (mut state, fake) = setup(pool).await;
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.scrubber.client = Some(reqwest::Client::new());
    inner.settings.scrubber.profiles[0].readiness_url = format!("http://{address}/readiness");
    inner
        .scrubber
        .runtime
        .get_mut()
        .profiles
        .get_mut("a")
        .unwrap()
        .armed = false;
    (state, fake)
}

#[tokio::test]
async fn operator_turns_bound_pool_checkout_before_any_speaker_call() {
    let (_container, pool) = postgres().await;
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(30))
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let (address, server) = readiness_server().await;
    let (state, fake) = unarmed(&single, address).await;
    let request = confirmed(&state, "a", 20).await;
    let held = single.acquire().await.unwrap();
    let mut call = std::pin::pin!(arm(&state));
    // The readiness HTTP request runs before the turn. Wait for checkout, not the probe.
    tokio::select! {
        result = &mut call => panic!("arm did not wait: {result:?}"),
        locked = tokio::time::timeout(Duration::from_secs(3), async {
            while state.mitigation_lock.try_lock().is_ok() { tokio::task::yield_now().await; }
        }) => locked.expect("arm took the lifecycle lock"),
    }
    expired(&state, call.as_mut(), 4).await;
    ready(&state).await;
    let mut create = std::pin::pin!(state.scrubber.create(&state, &request, "admin"));
    assert!(poll!(&mut create).is_pending());
    expired(&state, create.as_mut(), 4).await;
    let mut withdraw = std::pin::pin!(state.scrubber.withdraw(
        &state,
        Uuid::nil(),
        "admin",
        "cleanup".into()
    ));
    assert!(poll!(&mut withdraw).is_pending());
    expired(&state, withdraw.as_mut(), 4).await;
    assert_eq!(fake.reads.load(SeqCst), 0);
    assert_eq!(fake.writes.load(SeqCst), 0);
    drop(held);
    assert!(state.repo.list_diversions(POP).await.unwrap().is_empty());
    server.abort();
}

#[tokio::test]
async fn arm_needs_inventory_and_a_confirmed_audit_in_the_same_epoch() {
    let (_container, pool) = postgres().await;
    let (address, server) = readiness_server().await;
    let (state, fake) = unarmed(&pool, address).await;
    let held = block(&pool, INVENTORY).await;
    let mut call = std::pin::pin!(arm(&state));
    let reader = waiting(&pool, call.as_mut(), LIST).await;
    expired(&state, call.as_mut(), 4).await;
    assert_eq!(fake.reads.load(SeqCst), 0);
    // The client deadline cannot release a connection whose server is still
    // waiting. Keep the table locked until PostgreSQL's local limit fires.
    tokio::time::timeout(Duration::from_secs(6), async {
        while sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND state <> 'idle' AND datname = current_database())",
        )
        .bind(reader)
        .fetch_one(&pool)
        .await
        .unwrap()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("inventory reader still tied up by the lock");
    assert_eq!(fake.writes.load(SeqCst), 0);
    held.rollback().await.unwrap();

    for lose_fence in [false, true] {
        let (state, fake) = unarmed(&pool, address).await;
        let held = block(&pool, INVENTORY).await;
        let audit = block(&pool, AUDIT).await;
        let mut call = std::pin::pin!(arm(&state));
        waiting(&pool, call.as_mut(), LIST).await;
        commit::skip(2).await;
        held.rollback().await.unwrap();
        waiting(&pool, call.as_mut(), AUDIT_INSERT).await;
        assert_eq!(fake.writes.load(SeqCst), 1, "only window issue");
        if lose_fence {
            end(&state, true)();
            audit.rollback().await.unwrap();
            assert!(matches!(call.await, Err(PrefixdError::FenceLost)));
        } else {
            // Two seconds used, three left including the finishing reserve.
            commit::skip(2).await;
            assert!(poll!(&mut call).is_pending());
            expired(&state, call.as_mut(), 1).await;
            audit.rollback().await.unwrap();
        }
        assert!(!state.scrubber.profiles().await["a"].armed);
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action='scrubber_arm'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 0);
    }
    server.abort();
}

#[tokio::test]
async fn create_shares_preflight_and_admission_time_and_rolls_back_before_commit() {
    let (_container, pool) = postgres().await;
    let (state, fake) = setup(&pool).await;
    let request = confirmed(&state, "a", 20).await;
    let create = || state.scrubber.create(&state, &request, "admin");
    let held = block(&pool, SAFELIST).await;
    let mut call = std::pin::pin!(create());
    waiting(&pool, call.as_mut(), "%FROM safelist%").await;
    expired(&state, call.as_mut(), 4).await;
    held.rollback().await.unwrap();

    // Queue the next table lock behind the current SELECT so we can stop at
    // each successive quota read without delays or relying on pool ordering.
    const LOCK: &str = "LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE";
    // The exact shared quota SQL, so a drifted statement fails the wait.
    let [customer, pop, global] = ACTIVE_FLOWSPEC_QUOTA_READS;
    for stop in 0..=3 {
        ready(&state).await;
        let mut held = block(&pool, LOCK).await;
        let mut call = std::pin::pin!(create());
        for index in 0..=stop {
            let pattern = match index {
                0 => customer,
                1 => pop,
                2 => global,
                _ => AUDIT_INSERT,
            };
            waiting(&pool, call.as_mut(), pattern).await;
            if index == stop {
                break;
            }
            commit::skip(1).await;
            held = if index == 2 {
                let audit = block(&pool, AUDIT).await;
                held.rollback().await.unwrap();
                audit
            } else {
                // Poll the reader too: it must drop its read transaction
                // before the queued ACCESS EXCLUSIVE lock can be granted.
                tokio::select! {
                    result = &mut call => panic!("quota check ended early: {result:?}"),
                    next = while_waiting(&pool, LOCK, block(&pool, LOCK), async {
                        held.rollback().await.unwrap()
                    }) => next,
                }
            };
        }
        expired(&state, call.as_mut(), 4 - stop).await;
        held.rollback().await.unwrap();
        assert!(state.repo.list_diversions(POP).await.unwrap().is_empty());
        assert_eq!(fake.reads.load(SeqCst), 0);
        assert_eq!(fake.writes.load(SeqCst), 0);
    }
}

#[tokio::test]
async fn post_admission_inventory_and_safelist_failure_never_authorize_an_add() {
    let (_container, pool) = postgres().await;
    commit::hold_commits(&pool, "INSERT", "pending").await;
    // The last case spends the latch's reserve too, as host load can.
    for (host, table, pattern, overrun) in [
        (20, INVENTORY, LIST, Duration::ZERO),
        (
            21,
            SAFELIST,
            "SELECT prefix, added_at%FROM safelist",
            Duration::ZERO,
        ),
        (22, INVENTORY, LIST, Duration::from_secs(1)),
    ] {
        let (state, fake) = setup(&pool).await;
        let request = confirmed(&state, "a", host).await;
        let held = commit::hold(&pool).await;
        let frozen = Frozen::new();
        let mut call = std::pin::pin!(state.scrubber.create(&state, &request, "admin"));
        waiting(&pool, call.as_mut(), "COMMIT%").await;
        // The post-commit reads cannot start until we poll the caller again.
        held.rollback().await.unwrap();
        let blocker = block(&pool, table).await;
        waiting(&pool, call.as_mut(), pattern).await;
        tokio::time::advance(TO_RESERVE + overrun).await;
        // The read is past its deadline whether or not it returns now. Release
        // the lock first so the latch never waits behind it.
        blocker.rollback().await.unwrap();
        assert!(matches!(
            call.await,
            Err(PrefixdError::DatabaseBudgetExceeded)
        ));
        drop(frozen);
        assert_eq!(fake.writes.load(SeqCst), 0);
        assert_eq!(fake.reads.load(SeqCst), 0);
        assert!(!state.scrubber.profiles().await["a"].armed);
        let victim = format!("203.0.113.{host}");
        let status = async || {
            let rows = state.repo.list_diversions(POP).await.unwrap();
            rows.into_iter()
                .find(|row| row.victim() == victim)
                .unwrap()
                .status
        };
        if overrun.is_zero() {
            assert_eq!(status().await, DiversionStatus::Withdrawing);
        } else {
            // A latch save that missed its reserve leaves the admitted row
            // pending, with the profile latched in memory. The next pass
            // withdraws it and adds nothing.
            assert_eq!(status().await, DiversionStatus::Pending);
            pass(&state).await.unwrap();
            assert_eq!(status().await, DiversionStatus::Withdrawing);
        }
        assert!(fake.added.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_window_save_cannot_spend_the_latch_reserve() {
    let (_container, pool) = postgres().await;
    let (state, fake) = setup(&pool).await;
    let request = confirmed(&state, "a", 20).await;
    // Stop the window UPDATE, not its COMMIT or the subsequent latch.
    sqlx::raw_sql(
        "CREATE FUNCTION hold_window() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(4106, 2); RETURN NULL; END $$;
         CREATE TRIGGER hold_window AFTER UPDATE ON scrubber_diversions
         FOR EACH ROW WHEN (NEW.status = 'pending') EXECUTE FUNCTION hold_window();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let blocker = commit::hold(&pool).await;
    let frozen = Frozen::new();
    let mut call = std::pin::pin!(state.scrubber.create(&state, &request, "admin"));
    waiting(&pool, call.as_mut(), "UPDATE scrubber_diversions%").await;
    tokio::time::advance(TO_RESERVE).await;
    // The window save is past its deadline whether or not its UPDATE returns.
    blocker.rollback().await.unwrap();
    assert!(matches!(
        call.await,
        Err(PrefixdError::DatabaseBudgetExceeded)
    ));
    drop(frozen);
    assert!(fake.added.lock().unwrap().is_empty());
    let rows = state.repo.list_diversions(POP).await.unwrap();
    assert_eq!(rows[0].status, DiversionStatus::Withdrawing);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE action IN ('scrubber_window', 'scrubber_latched')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(actions, ["scrubber_latched"]);
}

#[tokio::test]
async fn a_slow_withdrawal_commit_leaves_the_terminal_save_its_reserve() {
    let (_container, pool) = postgres().await;
    let (state, _) = setup(&pool).await;
    let request = confirmed(&state, "a", 20).await;
    let row = state
        .scrubber
        .create(&state, &request, "admin")
        .await
        .unwrap();
    let withdraw = || {
        state
            .scrubber
            .withdraw(&state, row.id, "admin", "done".into())
    };
    assert_eq!(
        withdraw().await.unwrap().status,
        DiversionStatus::Withdrawing
    );
    commit::skip(u64::from(WINDOW_SECONDS) + 1).await;

    // The retry commits the original intent again before the final delete.
    commit::hold_commits(&pool, "UPDATE", "withdrawing").await;
    let barrier = commit::hold(&pool).await;
    let frozen = Frozen::new();
    let mut call = std::pin::pin!(withdraw());
    waiting(&pool, call.as_mut(), "COMMIT%").await;
    tokio::time::advance(Duration::from_secs(6)).await;
    barrier.rollback().await.unwrap();
    // With the caller still unpolled, the next audit can only be Withdrawn.
    let audit = block(&pool, AUDIT).await;
    waiting(&pool, call.as_mut(), AUDIT_INSERT).await;
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(poll!(&mut call).is_pending());
    audit.rollback().await.unwrap();
    assert_eq!(call.await.unwrap().status, DiversionStatus::Withdrawn);
    drop(frozen);
    let saved = state.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(saved.status, DiversionStatus::Withdrawn);
}

#[tokio::test]
async fn withdraw_timeout_is_redacted_and_a_paired_delete_needs_committed_intent() {
    let (_container, pool) = postgres().await;
    let (mut state, fake) = setup(&pool).await;
    return_leg::with_return_leg(&mut state);
    let request = confirmed(&state, "a", 20).await;
    let row = state
        .scrubber
        .create(&state, &request, "admin")
        .await
        .unwrap();
    let held = block(&pool, INVENTORY).await;
    let mut call = std::pin::pin!(
        crate::api::create_test_router(state.clone()).oneshot(
            axum::http::Request::post(format!("/v1/diversions/{}/withdraw", row.id))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(r#"{"reason":"investigated"}"#))
                .unwrap()
        )
    );
    waiting(&pool, call.as_mut(), GET).await;
    commit::skip(4).await;
    let response = tokio::time::timeout(Duration::from_secs(1), call)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        response.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({
            "code": "storage_unavailable",
            "error": "This request saved no diversion withdrawal and sent no delete. Check the diversion before retrying.",
            "withdrawal": "not_saved",
        })
    );
    assert!(state.mitigation_lock.try_lock().is_ok());
    held.rollback().await.unwrap();

    let withdraw = |actor, reason: &str| {
        state
            .scrubber
            .withdraw(&state, row.id, actor, reason.into())
    };
    let held = block(&pool, INVENTORY).await;
    let audit = block(&pool, AUDIT).await;
    let mut call = std::pin::pin!(withdraw("first", "not committed"));
    waiting(&pool, call.as_mut(), GET).await;
    commit::skip(2).await;
    held.rollback().await.unwrap();
    waiting(&pool, call.as_mut(), AUDIT_INSERT).await;
    expired(&state, call.as_mut(), 2).await;
    assert!(fake.deleted.lock().unwrap().is_empty());
    audit.rollback().await.unwrap();
    let saved = state.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(saved.status, DiversionStatus::Active);
    assert!(saved.withdrawal_actor.is_none());

    commit::hold_commits(&pool, "UPDATE", "withdrawing").await;
    let barrier = commit::hold(&pool).await;
    let mut call = std::pin::pin!(withdraw("alice", "first committed reason"));
    waiting(&pool, call.as_mut(), "COMMIT%").await;
    commit::skip(6).await;
    assert!(poll!(&mut call).is_pending());
    assert!(state.mitigation_lock.try_lock().is_err());
    assert!(fake.deleted.lock().unwrap().is_empty());
    barrier.rollback().await.unwrap();
    assert_eq!(call.await.unwrap().status, DiversionStatus::Withdrawing);
    assert_eq!(fake.deleted.lock().unwrap().len(), 2);
    commit::skip(u64::from(WINDOW_SECONDS) + 1).await;
    // Fail only the terminal save, after both exact deletes and read-back.
    // A local absence is not a committed withdrawal.
    sqlx::raw_sql(
        "DROP TRIGGER hold_commit ON scrubber_diversions;
         CREATE TRIGGER hold_final AFTER UPDATE ON scrubber_diversions
         FOR EACH ROW WHEN (NEW.status = 'withdrawn') EXECUTE FUNCTION hold_commit();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let barrier = commit::hold(&pool).await;
    let mut finish = std::pin::pin!(withdraw("bob", "retry"));
    waiting(&pool, finish.as_mut(), "UPDATE scrubber_diversions%").await;
    commit::skip(4).await;
    assert!(poll!(&mut finish).is_pending());
    expired(&state, finish.as_mut(), 1).await;
    barrier.rollback().await.unwrap();
    let pending = state.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(pending.status, DiversionStatus::Withdrawing);
    assert_eq!(pending.withdrawal_actor.as_deref(), Some("alice"));
    let done = withdraw("bob", "retry").await.unwrap();
    assert_eq!(done.status, DiversionStatus::Withdrawn);
    assert_eq!(done.withdrawal_actor.as_deref(), Some("alice"));
    assert_eq!(
        done.withdrawal_reason.as_deref(),
        Some("first committed reason")
    );
}

#[tokio::test]
async fn lost_observation_commit_does_not_overwrite_the_unknown_snapshot() {
    let (_container, pool) = postgres().await;
    commit::hold_commits(&pool, "UPDATE", "active").await;
    let (state, fake) = setup(&pool).await;
    let request = confirmed(&state, "a", 20).await;
    let barrier = commit::hold(&pool).await;
    let mut call = std::pin::pin!(state.scrubber.create(&state, &request, "admin"));
    let backend = waiting(&pool, call.as_mut(), "COMMIT%").await;
    let logs = crate::test_support::CapturedLogs::default();
    let _capture = crate::test_support::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    commit::terminate(&pool, backend).await;
    barrier.rollback().await.unwrap();
    assert!(matches!(call.await, Err(PrefixdError::Database(_))));
    let rows = state.repo.list_diversions(POP).await.unwrap();
    assert_eq!(rows[0].status, DiversionStatus::Pending);
    let text = logs.text();
    let line = text
        .lines()
        .find(|line| line.contains("database commit outcome unknown"))
        .unwrap();
    assert!(
        line.contains(&format!("diversion_id={}", rows[0].id)),
        "{line}"
    );
    assert!(
        line.contains("action=\"scrubber_observed_local\""),
        "{line}"
    );
    assert!(line.contains("error=database error:"), "{line}");
    assert!(!state.scrubber.profiles().await["a"].armed);
    assert!(fake.deleted.lock().unwrap().is_empty());
    pass(&state).await.unwrap();
    assert_eq!(fake.deleted.lock().unwrap().len(), 1);
    assert_eq!(fake.added.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn diversion_withdrawal_first_save_statement_failure_is_not_saved() {
    let (_container, pool) = postgres().await;
    let (state, fake) = setup(&pool).await;
    let row = active_diversion(&state).await;
    sqlx::raw_sql(
        "CREATE FUNCTION fail_withdraw_save() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
             IF NEW.status = 'withdrawing' THEN
               RAISE EXCEPTION 'seeded pre-commit withdrawal failure';
             END IF;
             RETURN NEW;
           END $$;
         CREATE TRIGGER fail_withdraw_save BEFORE UPDATE ON scrubber_diversions
           FOR EACH ROW EXECUTE FUNCTION fail_withdraw_save();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = withdraw_http(&state, row.id).await;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "{body}"
    );
    assert_eq!(body["code"], "storage_unavailable", "{body}");
    assert_eq!(body["withdrawal"], "not_saved", "{body}");
    assert!(
        !body
            .to_string()
            .contains("seeded pre-commit withdrawal failure"),
        "{body}"
    );
    assert!(
        crate::error::ApiErrorCode::StorageUnavailable
            .confirms_diversion_withdrawal_refusal(status)
    );
    let saved = state.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(saved.status, DiversionStatus::Active);
    assert!(saved.withdrawal_actor.is_none());
    assert!(fake.deleted.lock().unwrap().is_empty());
    assert!(state.scrubber.profiles().await["a"].armed);
}

#[tokio::test]
async fn diversion_withdrawal_first_save_commit_failure_is_unknown() {
    let (_container, pool) = postgres().await;
    let (state, fake) = setup(&pool).await;
    let row = active_diversion(&state).await;
    commit::hold_commits(&pool, "UPDATE", "withdrawing").await;
    let barrier = commit::hold(&pool).await;
    let mut call = std::pin::pin!(withdraw_http(&state, row.id));
    let backend = waiting(&pool, call.as_mut(), "COMMIT%").await;
    commit::terminate(&pool, backend).await;
    barrier.rollback().await.unwrap();
    let (status, body) = call.await;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "{body}"
    );
    assert_eq!(body["code"], "withdrawal_unknown", "{body}");
    assert_eq!(body["withdrawal"], "unknown", "{body}");
    let saved = state.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(saved.status, DiversionStatus::Active);
    assert!(fake.deleted.lock().unwrap().is_empty());
    assert!(!state.scrubber.profiles().await["a"].armed);
}

#[tokio::test]
async fn diversion_withdrawal_precommit_failure_with_lost_fence_is_not_saved() {
    let (_container, pool) = postgres().await;
    let (state, fake) = setup(&pool).await;
    let row = active_diversion(&state).await;
    sqlx::raw_sql(
        "CREATE FUNCTION fail_withdraw_after_lock() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
             IF NEW.status = 'withdrawing' THEN
               PERFORM pg_advisory_xact_lock(4106, 7);
               RAISE EXCEPTION 'seeded pre-commit withdrawal failure';
             END IF;
             RETURN NEW;
           END $$;
         CREATE TRIGGER fail_withdraw_after_lock BEFORE UPDATE ON scrubber_diversions
           FOR EACH ROW EXECUTE FUNCTION fail_withdraw_after_lock();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(4106, 7)")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let fence = state.fence.clone();
    let mut call = std::pin::pin!(withdraw_http(&state, row.id));
    waiting(&pool, call.as_mut(), "UPDATE scrubber_diversions%").await;
    fence.set(false);
    fence.set(true);
    barrier.rollback().await.unwrap();
    let (status, body) = call.await;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "{body}"
    );
    assert_eq!(body["code"], "fence_lost", "{body}");
    assert_eq!(body["withdrawal"], "not_saved", "{body}");
    let saved = state.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(saved.status, DiversionStatus::Active);
    assert!(fake.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn diversion_withdrawal_commit_failure_with_lost_fence_is_unknown() {
    let (_container, pool) = postgres().await;
    let (state, fake) = setup(&pool).await;
    let row = active_diversion(&state).await;
    commit::hold_commits(&pool, "UPDATE", "withdrawing").await;
    let barrier = commit::hold(&pool).await;
    let fence = state.fence.clone();
    let mut call = std::pin::pin!(withdraw_http(&state, row.id));
    let backend = waiting(&pool, call.as_mut(), "COMMIT%").await;
    fence.set(false);
    fence.set(true);
    commit::terminate(&pool, backend).await;
    barrier.rollback().await.unwrap();
    let (status, body) = call.await;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "{body}"
    );
    assert_eq!(body["code"], "fence_lost", "{body}");
    assert_eq!(body["withdrawal"], "unknown", "{body}");
    let saved = state.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(saved.status, DiversionStatus::Active);
    assert!(fake.deleted.lock().unwrap().is_empty());
    assert!(!state.scrubber.profiles().await["a"].armed);
}

#[tokio::test]
async fn pass_readiness_audit_has_only_the_remainder_of_the_tick() {
    let (_container, pool) = postgres().await;
    let (state, fake) = setup(&pool).await;
    let held = block(&pool, AUDIT).await;
    let id = "a".to_string();
    let probes = vec![(&id, Err(PrefixdError::Internal("no report".into())))];
    let started = Instant::now();
    commit::skip(2).await;
    let mut call = std::pin::pin!(state.scrubber.pass(&state, probes, started));
    waiting(&pool, call.as_mut(), AUDIT_INSERT).await;
    expired(&state, call.as_mut(), 2).await;
    assert!(!state.scrubber.profiles().await["b"].armed);
    assert_eq!(fake.writes.load(SeqCst), 0);
    held.rollback().await.unwrap();
}
