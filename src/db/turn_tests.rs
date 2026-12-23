//! A write belongs to the turn its inputs were read in. These run it against
//! PostgreSQL, where it can wait for a lock, for a connection or in COMMIT.
use super::postgres_server::SharedDatabase;
use super::*;
use crate::bgp::GuardedRule;
use crate::config::{BlackholeConfig, OperationMode, QuotasConfig};
use crate::domain::{
    ActionParams, ActionType, AttackEvent, AttackVector, FlowSpecNlri, MatchCriteria, Mitigation,
    MitigationIntent, SpeakerTarget, VerifiedSpeakerBinding, WithdrawalRequest,
};
use crate::error::{PrefixdError, Result};
use crate::fence::{ControllerFence, HeldEpoch};
use crate::observability::CreationActor;
use crate::scrubber::{Diversion, DiversionStatus, ScrubberProfile};
use chrono::{DateTime, Utc};
use sqlx::AssertSqlSafe;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use testcontainers::ContainerAsync;
use testcontainers_modules::postgres::Postgres;
use uuid::Uuid;

const POP: &str = "turn-pop";
const ADMISSION_LOCK: &str = "SELECT pg_advisory_xact_lock(1886545528, 1903522164)";

const SYNC_PROBE_APP: &str = "prefixd-sync-rep-probe";

#[allow(
    dead_code,
    reason = "holds the shared database or dedicated container alive until the test ends"
)]
pub(crate) enum TestPostgres {
    Shared(SharedDatabase),
    Own(Box<ContainerAsync<Postgres>>),
}

fn migrate_template(url: &str) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let url = url.to_string();
    Box::pin(async move {
        init_postgres_pool(&url).await.unwrap().close().await;
    })
}

/// A migrated database copied from the test program's shared template.
pub(crate) async fn postgres() -> (SharedDatabase, PgPool) {
    let database = crate::db::postgres_server::database(migrate_template).await;
    let pool = init_postgres_pool(database.connection_string())
        .await
        .unwrap();
    (database, pool)
}

/// A migrated container dedicated to one test that changes the whole server.
pub(crate) async fn postgres_own() -> (ContainerAsync<Postgres>, PgPool) {
    let (container, url) = crate::db::postgres_server::own_container().await;
    (container, init_postgres_pool(&url).await.unwrap())
}

/// Applies a synchronous-standby setting and proves the COMMIT path with a
/// probe write commit on the main pool. A nonempty `expected` must make a
/// probe block in `SyncRep` (the checkpointer has processed the reload and set
/// the shared flag); a probe that commits before the flag is set is resent
/// until one waits, and the waiting probe is then terminated. An empty
/// `expected` must let one probe commit return within the same bound after
/// clearing the flag.
pub(crate) async fn configure_synchronous_standby(
    pool: &PgPool,
    sql: &'static str,
    expected: &str,
) {
    if !expected.is_empty() {
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS prefixd_sync_probe (id bigserial PRIMARY KEY)")
            .execute(pool)
            .await
            .unwrap();
    }
    sqlx::raw_sql(sql).execute(pool).await.unwrap();
    let reloaded: bool = sqlx::query_scalar("SELECT pg_reload_conf()")
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(reloaded, "configuration reload requested");

    let probe_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(
            pool.connect_options()
                .as_ref()
                .clone()
                .application_name(SYNC_PROBE_APP),
        )
        .await
        .unwrap();
    let send_probe = || {
        let task_pool = probe_pool.clone();
        tokio::spawn(async move {
            let mut transaction = task_pool.begin().await?;
            sqlx::query("INSERT INTO prefixd_sync_probe DEFAULT VALUES")
                .execute(&mut *transaction)
                .await?;
            transaction.commit().await
        })
    };
    let mut probe = send_probe();

    if expected.is_empty() {
        let outcome = tokio::time::timeout(Duration::from_secs(5), &mut probe).await;
        match outcome {
            Ok(Ok(result)) => {
                probe_pool.close().await;
                result.expect("probe commit returns after resetting synchronous_standby_names");
            }
            Ok(Err(error)) => {
                probe_pool.close().await;
                panic!("probe task panicked after resetting synchronous_standby_names: {error}");
            }
            Err(_) => {
                probe.abort();
                let _ = probe.await;
                probe_pool.close().await;
                panic!(
                    "probe commit did not return within 5 s after resetting synchronous_standby_names"
                );
            }
        }
        return;
    }

    let waiting = async {
        loop {
            if probe.is_finished() {
                // Committed before the checkpointer set the shared flag.
                (&mut probe)
                    .await
                    .expect("probe task did not panic")
                    .expect("probe commit returns before the standby flag is set");
                probe = send_probe();
            }
            let waiter: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE wait_event = 'SyncRep' AND application_name = $1
                   AND pid <> pg_backend_pid() AND datname = current_database()
                 LIMIT 1",
            )
            .bind(SYNC_PROBE_APP)
            .fetch_optional(pool)
            .await
            .unwrap();
            if let Some(pid) = waiter {
                return pid;
            }
            tokio::task::yield_now().await;
        }
    };
    let pid = match tokio::time::timeout(Duration::from_secs(5), waiting).await {
        Ok(pid) => pid,
        Err(_) => {
            probe.abort();
            let _ = probe.await;
            probe_pool.close().await;
            panic!("probe commit did not wait for SyncRep within 5 s for {expected:?}");
        }
    };
    let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(terminated, "probe backend terminated");
    wait_backend_gone(pool, pid).await;
    let outcome = tokio::time::timeout(Duration::from_secs(5), &mut probe)
        .await
        .expect("terminated probe task returns")
        .expect("probe task did not panic");
    assert!(
        outcome.is_err(),
        "terminated probe commit returned {outcome:?}"
    );
    probe_pool.close().await;
}

/// Waits until a terminated backend leaves `pg_stat_activity`.
pub(crate) async fn wait_backend_gone(pool: &PgPool, backend: i32) {
    let gone = async {
        loop {
            let alive: bool =
                sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1 AND datname = current_database())",
                )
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

/// Returns the backend running a COMMIT that waits for the synchronous standby.
pub(crate) async fn wait_sync_rep(pool: &PgPool, application: &str) -> i32 {
    let waiting = async {
        loop {
            let waiter: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE wait_event = 'SyncRep' AND query LIKE 'COMMIT%'
                   AND application_name = $1 AND pid <> pg_backend_pid()
                   AND datname = current_database()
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

/// Returns the backend running a statement like `query` once it waits for a lock.
pub(crate) async fn lock_waiter(pool: &PgPool, query: &str) -> i32 {
    // Also bound by the wall clock: a test may freeze Tokio's clock.
    let started = std::time::Instant::now();
    let waiting = async {
        loop {
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "the writer waits for the lock"
            );
            let waiter: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1 AND pid <> pg_backend_pid() AND datname = current_database() LIMIT 1",
            )
            .bind(query)
            .fetch_optional(pool)
            .await
            .unwrap();
            if let Some(waiter) = waiter {
                return waiter;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(3), waiting)
        .await
        .unwrap_or_else(|_| panic!("no statement like {query:?} waited for a lock within 3s"))
}

/// Runs `meanwhile` once a statement like `query` waits for a lock, then
/// returns the writer's result. The wait is shorter than the writer's
/// five-second lock timeout; a writer that never waits fails at once.
pub(crate) async fn while_waiting<T: std::fmt::Debug>(
    pool: &PgPool,
    query: &str,
    writer: impl Future<Output = T>,
    meanwhile: impl Future<Output = ()>,
) -> T {
    tokio::pin!(writer);
    tokio::select! {
        result = &mut writer => panic!("the writer never waited for the lock: {result:?}"),
        _ = lock_waiter(pool, query) => {}
    }
    meanwhile.await;
    tokio::time::timeout(Duration::from_secs(10), writer)
        .await
        .expect("the writer finishes")
}

/// A repository whose POP is bound to a speaker, as diversions need.
async fn bound(pool: &PgPool) -> (Repository, VerifiedSpeakerBinding) {
    let repo = Repository::new(pool.clone());
    let target = SpeakerTarget {
        backend: "rustbgpd",
        endpoint: "http://127.0.0.1:50051".into(),
        namespace: "GLOBAL",
    };
    let binding = repo.register_speaker_target(POP, &target, false).await;
    (repo, binding.unwrap())
}

fn quotas() -> QuotasConfig {
    serde_json::from_value(serde_json::json!({
        "max_active_per_customer": 1000, "max_active_per_pop": 1000,
        "max_active_global": 1000, "max_new_per_minute": 1000,
    }))
    .unwrap()
}

fn profile() -> ScrubberProfile {
    ScrubberProfile {
        id: "fixture".into(),
        revision: "v1".into(),
        scope: "global".into(),
        ipv4_target: Some("192.0.2.99".parse().unwrap()),
        ipv6_target: None,
        redirect_route_target: None,
        destinations: vec!["198.51.100.0/24".parse().unwrap()],
        router_peers: vec!["192.0.2.2".into()],
        policy_binding: "fixture-policy".into(),
        qualification_receipt: "isolated persistence fixture".into(),
        readiness_url: "https://127.0.0.1:1/readiness".into(),
        readiness_token_env: "PATH".into(),
        max_ttl_seconds: 300,
        max_active: 1000,
        max_new_per_minute: 1000,
        reserved_targets: vec![],
        return_leg: None,
    }
}

fn diversion(host: u8) -> Diversion {
    Diversion {
        id: Uuid::new_v4(),
        controller_incarnation: Uuid::new_v4(),
        controller_epoch: 0,
        pop: POP.into(),
        customer_id: "cust".into(),
        profile: profile().snapshot(),
        rule: GuardedRule {
            route_targets: vec![],
            nlri: FlowSpecNlri {
                dst_prefix: format!("198.51.100.{host}/32"),
                protocol: Some(6),
                dst_ports: vec![443],
                ..Default::default()
            },
            target: Some("192.0.2.99".parse().unwrap()),
            redirect_route_target: None,
            owner: "prefixd.scrubber.fixture".into(),
            revision: 1,
            export_community: None,
        },
        created_at: Utc::now(),
        expires_at: Utc::now() + chrono::TimeDelta::seconds(60),
        actor: "fixture-admin".into(),
        reason: "isolated persistence control".into(),
        dry_run: false,
        status: DiversionStatus::Pending,
        withdrawal_reason: None,
        withdrawal_actor: None,
        windows: vec![],
        generation: None,
        last_error: None,
        export_observation: None,
        return_rule: None,
        return_export_observation: None,
    }
}

fn mitigation(event: &AttackEvent) -> Mitigation {
    let now = DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap();
    let mut mitigation = Mitigation::from_intent_at(
        MitigationIntent {
            event_id: event.event_id,
            customer_id: None,
            service_id: None,
            pop: POP.into(),
            match_criteria: MatchCriteria {
                dst_prefix: format!("{}/32", event.victim_ip),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 600,
            unban_hold_seconds: 0,
            reason: "detector ban".into(),
        },
        event.victim_ip.clone(),
        AttackVector::UdpFlood,
        now,
    );
    mitigation.origin_mode = Some(OperationMode::Enforced);
    mitigation.activate();
    mitigation
}

const WRITES: [&str; 4] = [
    "admit mitigation",
    "extend mitigation",
    "admit diversion",
    "save diversion",
];

/// Stored rows, and one prepared write of each kind.
struct Prepared {
    event: AttackEvent,
    admitted: Mitigation,
    stored: Mitigation,
    extended: Mitigation,
    diversion: Diversion,
    saved: Diversion,
}

impl Prepared {
    async fn new(repo: &Repository, case: u8) -> Self {
        let event = |host: u8| {
            AttackEvent::from_input(
                serde_json::from_value(serde_json::json!({
                    "event_id": Uuid::new_v4().to_string(), "timestamp": Utc::now(),
                    "source": "turn-test", "victim_ip": format!("203.0.113.{host}"),
                    "vector": "udp_flood",
                }))
                .unwrap(),
            )
        };
        let (first, again) = (event(2 * case), event(2 * case + 1));
        let mut stored = mitigation(&event(2 * case + 1));
        stored.last_event_id = stored.triggering_event_id;
        repo.insert_event(&first).await.unwrap();
        repo.insert_event(&again).await.unwrap();
        repo.insert_mitigation(&stored).await.unwrap();
        let stored = repo.get_mitigation(stored.mitigation_id).await.unwrap();
        let stored = stored.unwrap();
        let mut extended = stored.clone();
        let later = stored.updated_at + chrono::TimeDelta::seconds(5);
        extended.extend_ttl(900, again.event_id, later, 0);
        // The same event takes part in both mitigation writes, one per case.
        let mut admitted = mitigation(&first);
        admitted.last_event_id = again.event_id;
        let mut saved = repo
            .admit_diversion(&diversion(2 * case), &profile(), &quotas(), None)
            .await
            .unwrap();
        saved.status = DiversionStatus::Withdrawing;
        saved.withdrawal_reason = Some("fixture withdrawal".into());
        Self {
            event: again,
            admitted,
            stored,
            extended,
            diversion: diversion(2 * case + 1),
            saved,
        }
    }

    async fn write(
        &self,
        repo: &Repository,
        write: &str,
        fence: Option<HeldEpoch<'_>>,
    ) -> Result<()> {
        let actor = CreationActor::Operator("fixture".into());
        let blackhole = BlackholeConfig::default();
        match write {
            "admit mitigation" => {
                repo.admit_mitigation(&self.admitted, &quotas(), &blackhole, &actor, fence)
                    .await
            }
            "extend mitigation" => {
                repo.extend_mitigation_for_event(&self.stored, &self.extended, None, &actor, fence)
                    .await
            }
            "admit diversion" => repo
                .admit_diversion(&self.diversion, &profile(), &quotas(), fence)
                .await
                .map(|_| ()),
            _ => {
                repo.save_diversion(&self.saved, "scrubber_withdraw_requested", fence)
                    .await
            }
        }
    }

    /// Locks that stop `write` at its first wait and at its last statement, with
    /// the statement that waits.
    fn barriers(&self, write: &str) -> [(String, &'static str); 2] {
        let event = format!(
            "SELECT 1 FROM events WHERE event_id = '{}' FOR UPDATE",
            self.event.event_id
        );
        let event = (event, "UPDATE events SET outcome_mitigation_ids%");
        let audit = (
            "LOCK TABLE audit_log IN SHARE MODE".to_string(),
            "%INSERT INTO audit_log%",
        );
        let admission = (ADMISSION_LOCK.to_string(), ADMISSION_LOCK);
        match write {
            "admit mitigation" => [admission, event],
            "extend mitigation" => [
                (
                    format!(
                        "SELECT 1 FROM mitigations WHERE mitigation_id = '{}' FOR UPDATE",
                        self.stored.mitigation_id
                    ),
                    "SELECT * FROM mitigations%FOR UPDATE%",
                ),
                event,
            ],
            "admit diversion" => [admission, audit],
            _ => [
                (
                    format!(
                        "SELECT 1 FROM scrubber_diversions WHERE id = '{}' FOR UPDATE",
                        self.saved.id
                    ),
                    "UPDATE scrubber_diversions%",
                ),
                audit,
            ],
        }
    }
}

/// Every row that the four writes could touch.
async fn stored(pool: &PgPool) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
             'mitigations', (SELECT jsonb_agg(to_jsonb(t) ORDER BY mitigation_id) FROM mitigations t),
             'diversions', (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM scrubber_diversions t),
             'events', (SELECT jsonb_agg(to_jsonb(t) ORDER BY event_id) FROM events t),
             'audit', (SELECT jsonb_agg(to_jsonb(t) ORDER BY audit_id) FROM audit_log t))",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The turn ends while the write waits for a lock, before its first read or at
/// its last statement. It stores no row, event link or audit entry, also when
/// this controller holds the fence again. The next turn's write is stored.
#[tokio::test]
async fn a_write_that_waited_out_its_turn_stores_nothing() {
    let (_container, pool) = postgres().await;
    let (repo, _) = bound(&pool).await;
    let mut case = 0;
    let mut broken = vec![];
    for write in WRITES {
        for step in 0..2 {
            for regained in [false, true] {
                let prepared = Prepared::new(&repo, case).await;
                case += 1;
                let name = format!("{write}, step {step}, regained {regained}");
                let before = stored(&pool).await;
                let (lock, waiting) = &prepared.barriers(write)[step];
                let mut barrier = pool.begin().await.unwrap();
                sqlx::raw_sql(AssertSqlSafe(lock.as_str()))
                    .execute(&mut *barrier)
                    .await
                    .unwrap();
                let fence = ControllerFence::new(true);
                let held = Some((&fence, fence.epoch().unwrap()));
                let outcome =
                    while_waiting(&pool, waiting, prepared.write(&repo, write, held), async {
                        fence.set(false);
                        fence.set(regained);
                        barrier.rollback().await.unwrap();
                    })
                    .await;
                if !matches!(outcome, Err(PrefixdError::FenceLost)) || stored(&pool).await != before
                {
                    broken.push(format!("{name}: {outcome:?}"));
                    continue;
                }

                fence.set(true);
                let held = Some((&fence, fence.epoch().unwrap()));
                prepared.write(&repo, write, held).await.unwrap();
                assert_ne!(stored(&pool).await, before, "{name}");
                if write == "admit diversion" {
                    // The refused admission may have used up a revision.
                    let next = repo.get_diversion(prepared.diversion.id).await.unwrap();
                    assert!(
                        next.unwrap().rule.revision > prepared.saved.rule.revision,
                        "{name}"
                    );
                }
            }
        }
    }
    assert!(broken.is_empty(), "{broken:#?}");
}

/// No deadline of the preparation reaches COMMIT, and losing the fence once it
/// was sent changes nothing: the write is stored and reported as stored.
#[tokio::test]
async fn a_slow_commit_is_neither_timed_out_nor_refused() {
    let (_container, pool) = postgres().await;
    let (repo, _) = bound(&pool).await;
    // A deferred trigger runs inside COMMIT.
    sqlx::raw_sql(
        "CREATE FUNCTION hold_commit() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(4106, 2); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hold_commit AFTER INSERT OR UPDATE ON mitigations
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_commit();
         CREATE CONSTRAINT TRIGGER hold_commit AFTER INSERT OR UPDATE ON scrubber_diversions
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_commit();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut broken = vec![];
    for (case, write) in WRITES.into_iter().enumerate() {
        let prepared = Prepared::new(&repo, u8::try_from(case).unwrap()).await;
        let before = stored(&pool).await;
        let mut barrier = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(4106, 2)")
            .execute(&mut *barrier)
            .await
            .unwrap();
        let fence = ControllerFence::new(true);
        let writer = prepared.write(&repo, write, Some((&fence, 0)));
        tokio::pin!(writer);
        tokio::select! {
            result = &mut writer => panic!("{write} never reached COMMIT: {result:?}"),
            _ = lock_waiter(&pool, "COMMIT") => {}
        }
        fence.set(false);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(6)).await;
        let early = futures_util::poll!(&mut writer);
        tokio::time::resume();
        barrier.rollback().await.unwrap();
        if early.is_ready() {
            broken.push(format!("{write}: {early:?}"));
            continue;
        }
        writer.await.unwrap();
        assert_ne!(stored(&pool).await, before, "{write}");
    }
    assert!(broken.is_empty(), "{broken:#?}");
}

/// The lifecycle mutex is held during these writes, so none may wait longer than
/// its five seconds: not for a pool connection, and not for a row lock.
#[tokio::test]
async fn no_wait_before_commit_outlives_its_limit() {
    let (_container, pool) = postgres().await;
    let (repo, binding) = bound(&pool).await;
    let prepared = Prepared::new(&repo, 0).await;
    let before = stored(&pool).await;
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(30))
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let starved = Repository::new(single.clone());
    let occupied = single.acquire().await.unwrap();
    let mut request = WithdrawalRequest::new(
        &prepared.stored,
        false,
        "operator",
        "alice",
        "investigated".into(),
        false,
    )
    .unwrap();
    request.target_id = Some(binding.target_id());
    for (write, message) in [
        ("extend mitigation", "mitigation extension timed out"),
        ("save diversion", "scrubber save timed out"),
        ("begin withdrawal", "withdrawal request timed out"),
        ("finish withdrawal", "withdrawal completion timed out"),
    ] {
        // Only timers are left to wait for, so the paused clock runs to the first.
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let outcome = match write {
            "begin withdrawal" => starved.begin_withdrawal(&request, None).await.map(|_| ()),
            "finish withdrawal" => starved.finish_withdrawal(&request, None).await.map(|_| ()),
            _ => prepared.write(&starved, write, None).await,
        };
        let waited = started.elapsed();
        tokio::time::resume();
        assert!(
            matches!(&outcome, Err(PrefixdError::Internal(text)) if text == message),
            "{write}: {outcome:?} after {waited:?}"
        );
    }
    drop(occupied);
    assert_eq!(stored(&pool).await, before);
    let pending = async || repo.pending_withdrawals(Some(POP)).await.unwrap();
    assert!(pending().await.is_empty());
    // The rule is still active, so the next attempt records the withdrawal.
    let request = repo.begin_withdrawal(&request, None).await.unwrap();

    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
        .bind(prepared.stored.mitigation_id)
        .execute(&mut *barrier)
        .await
        .unwrap();
    let outcome = tokio::time::timeout(
        Duration::from_secs(8),
        repo.finish_withdrawal(&request, None),
    )
    .await
    .expect("the wait is bounded");
    assert!(outcome.is_err(), "{outcome:?}");
    // The caller's limit and the server's are both five seconds. Whichever ended
    // the wait, the server must not go on waiting for the row.
    let waiting = async {
        while sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database())",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(3), waiting)
        .await
        .expect("the server ends its wait too");
    barrier.rollback().await.unwrap();
    assert_eq!(stored(&pool).await, before);
    let pending = pending().await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].operation_id, request.operation_id);
}
