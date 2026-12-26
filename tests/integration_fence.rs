//! Controller fence (ADR 027): two controller instances share one disposable
//! PostgreSQL, each with its own fence connection and fake speaker.
mod common;
#[path = "common/tls.rs"]
mod test_tls;

use jiff_sqlx::ToSqlx;
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use sqlx::postgres::PgConnectOptions;
use tower::ServiceExt;

use common::{TestContext, test_inventory, test_playbooks};
use prefixd::AppState;
use prefixd::bgp::{
    FlowSpecAnnouncer, FlowSpecReader, FlowSpecWriter, MockAnnouncer, PeerObserver,
};
use prefixd::config::{AuthMode, OperationMode};
use prefixd::domain::{FlowSpecRule, SpeakerTarget, VerifiedSpeakerBinding};
use prefixd::error::{PrefixdError, Result};
use prefixd::fence::{ControllerFence, FencedAnnouncer, fence_lock_key, start_controller};
use prefixd::scheduler::ReconciliationLoop;

/// Fake speaker that counts every mutation RPC it receives.
#[derive(Default)]
struct CountingSpeaker {
    inner: MockAnnouncer,
    mutations: AtomicUsize,
}

impl FlowSpecAnnouncer for CountingSpeaker {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(&self.inner)
    }
    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        Some(&self.inner)
    }
}

#[async_trait]
impl FlowSpecWriter for CountingSpeaker {
    async fn announce(&self, rule: &FlowSpecRule, auth: prefixd::bgp::AddAuth<'_>) -> Result<()> {
        self.mutations.fetch_add(1, SeqCst);
        self.inner.announce(rule, auth).await
    }
    async fn withdraw(&self, rule: &FlowSpecRule, turn: &prefixd::fence::Turn) -> Result<()> {
        self.mutations.fetch_add(1, SeqCst);
        self.inner.withdraw(rule, turn).await
    }
}

struct Instance {
    state: Arc<AppState>,
    speaker: Arc<CountingSpeaker>,
    fence: Arc<ControllerFence>,
    reconciler: ReconciliationLoop,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Instance {
    fn mutations(&self) -> usize {
        self.speaker.mutations.load(SeqCst)
    }

    async fn ingest(&self) -> StatusCode {
        let event = r#"{
            "timestamp": "2026-01-17T10:00:00Z",
            "source": "fence_test",
            "victim_ip": "203.0.113.10",
            "vector": "syn_flood",
            "top_dst_ports": [443],
            "bps": 100000000,
            "pps": 50000,
            "confidence": 0.9
        }"#;
        prefixd::api::create_test_router(self.state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(event))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    async fn readiness(&self) -> (StatusCode, serde_json::Value) {
        let response = prefixd::api::create_test_router(self.state.clone())
            .oneshot(
                Request::builder()
                    .uri("/v1/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn wait_until(&self, active: bool, limit: Duration) -> Duration {
        let start = Instant::now();
        tokio::time::timeout(limit, self.fence.subscribe().wait_for(|a| *a == active))
            .await
            .unwrap_or_else(|_| panic!("fence did not become active={active} within {limit:?}"))
            .unwrap();
        start.elapsed()
    }
}

async fn binding(ctx: &TestContext) -> VerifiedSpeakerBinding {
    ctx.repo
        .register_speaker_target(
            &ctx.state.settings.pop,
            &SpeakerTarget::from_config(&ctx.state.settings.bgp).unwrap(),
            false,
        )
        .await
        .unwrap()
}

/// Start a controller the way `main` does. `fenced = false` is the negative
/// control: no lock acquisition, so the instance always runs active.
async fn start(ctx: &TestContext, fenced: bool, poll: Duration, check: Duration) -> Instance {
    configured(ctx, fenced, poll, check, &[]).await
}

async fn configured(
    ctx: &TestContext,
    fenced: bool,
    poll: Duration,
    check: Duration,
    prefixes: &[String],
) -> Instance {
    let binding = binding(ctx).await;
    let speaker = Arc::new(CountingSpeaker::default());
    let options =
        PgConnectOptions::from_str(&ctx.state.settings.storage.connection_string).unwrap();
    let (fence, task) = if fenced {
        let (fence, starting) = start_controller(
            options,
            &binding.owner(),
            prefixes,
            ctx.repo.clone(),
            Arc::new(test_inventory()),
            poll,
            check,
        )
        .await
        .unwrap();
        (fence, Some(starting.ready().await.unwrap()))
    } else {
        (Arc::new(ControllerFence::new(true)), None)
    };
    let mut settings = ctx.state.settings.clone();
    settings.mode = OperationMode::Enforced;
    settings.safelist.prefixes = prefixes.to_vec();
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        ctx.repo.clone(),
        Arc::new(FencedAnnouncer::new(speaker.clone(), fence.clone())),
        ".".into(),
    )
    .unwrap()
    .with_speaker_binding(binding)
    .unwrap()
    .with_fence(fence.clone())
    .unwrap();
    let reconciler = ReconciliationLoop::new(
        state.repo.clone(),
        state.announcer.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(state.clone());
    Instance {
        state,
        speaker,
        fence,
        reconciler,
        task,
    }
}

/// Backend PID holding this owner's fence, through the single-bigint lock form.
async fn fence_holder(ctx: &TestContext, owner: &str) -> Option<i32> {
    let key = fence_lock_key(owner) as u64;
    sqlx::query_scalar(
        "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted \
         AND objsubid = 1 AND classid::bigint = $1 AND objid::bigint = $2 \
         AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .bind((key >> 32) as i64)
    .bind((key & 0xffff_ffff) as i64)
    .fetch_optional(&ctx.pool)
    .await
    .unwrap()
}

const SLOW: Duration = Duration::from_secs(60);

/// Drive both instances through the same mutation opportunities: an event
/// ingest each, then a reconciliation each. Each fake speaker starts empty, so
/// any active instance repairs the persisted mitigation.
async fn exercise(first: &Instance, second: &Instance) -> (StatusCode, StatusCode) {
    let statuses = (first.ingest().await, second.ingest().await);
    let _ = first.reconciler.reconcile().await;
    let _ = second.reconciler.reconcile().await;
    statuses
}

#[tokio::test]
async fn exactly_one_controller_is_active_and_the_standby_sends_no_mutation() {
    let ctx = TestContext::new().await;
    let active = start(&ctx, true, SLOW, SLOW).await;
    let standby = start(&ctx, true, SLOW, SLOW).await;
    assert!(active.fence.is_active());
    assert!(!standby.fence.is_active());
    let owner = binding(&ctx).await.owner();
    assert!(fence_holder(&ctx, &owner).await.is_some());
    // Load balancers and detectors route by readiness, not liveness.
    assert_eq!(
        active.readiness().await,
        (StatusCode::OK, serde_json::json!({"status": "ready"}))
    );
    assert_eq!(
        standby.readiness().await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"status": "standby", "code": "standby"})
        )
    );

    let (first, second) = exercise(&active, &standby).await;
    assert_eq!(first, StatusCode::ACCEPTED);
    assert_eq!(second, StatusCode::SERVICE_UNAVAILABLE);
    assert!(active.mutations() > 0);
    assert_eq!(standby.mutations(), 0, "standby sent a mutation RPC");
    assert!(matches!(
        standby
            .reconciler
            .reconcile()
            .await
            .unwrap_err()
            .downcast_ref::<PrefixdError>(),
        Some(PrefixdError::Standby)
    ));
    assert_eq!(standby.mutations(), 0);
}

/// Negative control for the test above: without lock acquisition both
/// instances act on the same POP and both send mutation RPCs.
#[tokio::test]
async fn negative_control_without_the_fence_both_instances_mutate() {
    let ctx = TestContext::new().await;
    let first = start(&ctx, false, SLOW, SLOW).await;
    let second = start(&ctx, false, SLOW, SLOW).await;
    exercise(&first, &second).await;
    assert!(first.mutations() > 0);
    assert!(second.mutations() > 0, "both unfenced instances mutate");
}

#[tokio::test]
async fn standby_takes_over_within_the_poll_interval_when_the_active_instance_dies() {
    let ctx = TestContext::new().await;
    let poll = Duration::from_secs(1);
    let mut active = start(&ctx, true, poll, SLOW).await;
    let standby = start(&ctx, true, poll, SLOW).await;
    assert!(active.fence.is_active() && !standby.fence.is_active());

    // Killing the task drops its fence session; PostgreSQL releases the lock.
    active.task.take().unwrap().abort();
    let took = standby.wait_until(true, poll * 3).await;
    // One poll plus a connection setup allowance.
    assert!(
        took <= poll + Duration::from_millis(500),
        "takeover took {took:?}"
    );
    assert_eq!(standby.ingest().await, StatusCode::ACCEPTED);
    assert!(standby.mutations() > 0);
    assert_eq!(standby.readiness().await.0, StatusCode::OK);
}

const EXEMPT: &str = "203.0.113.10/32";

async fn open_attack(ctx: &TestContext, victim: &str) {
    sqlx::query(
        "INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip, vector,
                             action, attack_mode)
         VALUES (gen_random_uuid(), 'fence_test', now(), now(), $1, 'syn_flood', 'ban', 'enforced')",
    )
    .bind(victim)
    .execute(&ctx.pool)
    .await
    .unwrap();
}

async fn ended_by(ctx: &TestContext, victim: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT ended_by FROM events LEFT JOIN attack_ends USING (event_id)
         WHERE victim_ip = $1 AND attack_mode IS NOT NULL",
    )
    .bind(victim)
    .fetch_one(&ctx.pool)
    .await
    .unwrap()
}

/// The import waits for no event: the controller starts although one is held.
#[tokio::test]
async fn the_first_import_ends_attacks_and_waits_for_no_event() {
    let ctx = TestContext::new().await;
    open_attack(&ctx, "203.0.113.10").await;
    open_attack(&ctx, "203.0.113.11").await;
    let mut holder = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM events FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let active = configured(&ctx, true, SLOW, SLOW, &[EXEMPT.into()]).await;
    assert!(active.fence.is_active());
    assert!(ctx.repo.is_safelisted("203.0.113.10").await.unwrap());
    let end = ended_by(&ctx, "203.0.113.10").await;
    assert_eq!(end.as_deref(), Some("safelist"));
    assert_eq!(ended_by(&ctx, "203.0.113.11").await, None);
    holder.rollback().await.unwrap();
}

#[tokio::test]
async fn takeover_respects_removals_since_standby_start_only() {
    let ctx = TestContext::new().await;
    let poll = Duration::from_millis(200);
    let other = "192.0.2.1/32";
    let list = [EXEMPT.into(), other.into()];
    let mut active = configured(&ctx, true, poll, SLOW, &list).await;
    let epoch = active.fence.epoch().unwrap();
    assert!(
        ctx.repo
            .remove_safelist_fenced(other, "operator", (&active.fence, epoch))
            .await
            .unwrap()
    );
    let standby = configured(&ctx, true, poll, SLOW, &list).await;
    assert!(!standby.fence.is_active());
    assert!(
        ctx.repo
            .remove_safelist_fenced(EXEMPT, "operator", (&active.fence, epoch))
            .await
            .unwrap()
    );
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
    open_attack(&ctx, "203.0.113.10").await;
    open_attack(&ctx, "192.0.2.1").await;
    active.task.take().unwrap().abort();
    standby.wait_until(true, Duration::from_secs(8)).await;
    assert!(ctx.repo.is_safelisted("192.0.2.1").await.unwrap());
    // An imported entry ends its attack; one that was not imported again ends none.
    assert_eq!(
        ended_by(&ctx, "192.0.2.1").await.as_deref(),
        Some("safelist")
    );
    assert_eq!(ended_by(&ctx, "203.0.113.10").await, None);
    assert_eq!(standby.ingest().await, StatusCode::ACCEPTED);
    assert!(standby.mutations() > 0);
    assert!(!ctx.repo.is_safelisted("203.0.113.10").await.unwrap());
}

/// A restart imports the whole file again, also what the API deleted.
#[tokio::test]
async fn a_restart_restores_a_deleted_entry_that_is_still_configured() {
    let ctx = TestContext::new().await;
    let list = [EXEMPT.to_string()];
    let mut first = configured(&ctx, true, SLOW, SLOW, &list).await;
    let epoch = first.fence.epoch().unwrap();
    assert!(
        ctx.repo
            .remove_safelist_fenced(EXEMPT, "operator", (&first.fence, epoch))
            .await
            .unwrap()
    );
    assert!(!ctx.repo.is_safelisted("203.0.113.10").await.unwrap());
    first.task.take().unwrap().abort();
    // It may start before PostgreSQL releases the lock.
    let second = configured(&ctx, true, Duration::from_millis(200), SLOW, &list).await;
    second.wait_until(true, Duration::from_secs(8)).await;
    assert!(ctx.repo.is_safelisted("203.0.113.10").await.unwrap());
    assert_eq!(second.ingest().await, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn configured_safelist_precedes_promotion_even_after_failed_import() {
    let ctx = TestContext::new().await;
    let mut active = start(&ctx, true, SLOW, SLOW).await;
    let owner = binding(&ctx).await.owner();
    let standby = configured(
        &ctx,
        true,
        Duration::from_millis(500),
        SLOW,
        &[EXEMPT.into(), EXEMPT.into()],
    )
    .await;
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
    assert!(active.fence.is_active());

    // Hold the import at the table lock, then kill its session. Only a
    // fresh lock holder retrying the import can reach the second wait.
    let mut blocker = ctx.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE safelist IN SHARE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    active.task.take().unwrap().abort();
    let waiting = async |previous: Option<i32>| {
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let Some(waiter) = sqlx::query_scalar::<_, i32>(
                    "SELECT pid FROM pg_stat_activity WHERE datname = current_database()
                     AND $1 = ANY(pg_blocking_pids(pid)) AND pid IS DISTINCT FROM $2",
                )
                .bind(pid)
                .bind(previous)
                .fetch_optional(&ctx.pool)
                .await
                .unwrap()
                {
                    return waiter;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("import did not wait on the safelist")
    };
    let first = waiting(None).await;
    assert_eq!(fence_holder(&ctx, &owner).await, Some(first));
    assert_eq!(standby.readiness().await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1)")
            .bind(first)
            .fetch_one(&ctx.pool)
            .await
            .unwrap()
    );
    let second = waiting(Some(first)).await;
    assert_eq!(fence_holder(&ctx, &owner).await, Some(second));
    assert_eq!(standby.ingest().await, StatusCode::SERVICE_UNAVAILABLE);
    assert!(standby.reconciler.reconcile().await.is_err());
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
    blocker.commit().await.unwrap();

    standby.wait_until(true, Duration::from_secs(5)).await;
    assert!(ctx.repo.is_safelisted("203.0.113.10").await.unwrap());
    assert_eq!(standby.ingest().await, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(standby.mutations(), 0);
}

#[tokio::test]
async fn takeover_waits_for_open_safelist_delete_and_does_not_reimport() {
    let ctx = TestContext::new().await;
    let poll = Duration::from_millis(200);
    let list = vec![EXEMPT.to_string()];
    let mut active = configured(&ctx, true, SLOW, SLOW, &list).await;
    let owner = binding(&ctx).await.owner();
    assert!(active.fence.is_active());
    assert!(ctx.repo.is_safelisted("203.0.113.10").await.unwrap());

    let standby = configured(&ctx, true, poll, SLOW, &list).await;
    assert!(!standby.fence.is_active());
    assert_eq!(standby.state.settings.safelist.prefixes, list);
    assert!(ctx.repo.is_safelisted("203.0.113.10").await.unwrap());

    // A deletion still open when the leader releases the fence.
    let mut open = ctx.pool.begin().await.unwrap();
    sqlx::query("DELETE FROM safelist WHERE prefix = $1")
        .bind(EXEMPT)
        .execute(&mut *open)
        .await
        .unwrap();
    let audit = prefixd::observability::AuditEntry::safelist_removed(EXEMPT, "operator", None);
    sqlx::query(
        "INSERT INTO audit_log (audit_id, timestamp, schema_version, actor_type, actor_id,
         action, target_type, target_id, details_json)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(audit.audit_id)
    .bind(audit.timestamp.to_sqlx())
    .bind(audit.schema_version as i32)
    .bind(audit.actor_type.as_str())
    .bind(&audit.actor_id)
    .bind(&audit.action)
    .bind(&audit.target_type)
    .bind(&audit.target_id)
    .bind(serde_json::to_string(&audit.details).unwrap())
    .execute(&mut *open)
    .await
    .unwrap();

    active.task.take().unwrap().abort();
    let waiting = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(pid) = sqlx::query_scalar::<_, i32>(
                "SELECT pid FROM pg_locks
                 WHERE locktype = 'relation'
                   AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                   AND relation = 'safelist'::regclass
                   AND mode = 'ShareRowExclusiveLock'
                   AND NOT granted",
            )
            .fetch_optional(&ctx.pool)
            .await
            .unwrap()
            {
                return pid;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("promotion did not wait for the safelist table lock");
    assert_eq!(fence_holder(&ctx, &owner).await, Some(waiting));
    assert!(!standby.fence.is_active());
    assert_eq!(standby.readiness().await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(standby.ingest().await, StatusCode::SERVICE_UNAVAILABLE);

    open.commit().await.unwrap();
    standby.wait_until(true, Duration::from_secs(8)).await;
    assert!(!ctx.repo.is_safelisted("203.0.113.10").await.unwrap());
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
    assert_eq!(standby.ingest().await, StatusCode::ACCEPTED);
    assert!(standby.mutations() > 0);
}

async fn promotion_logs(already_stored: bool, invalid: bool) -> String {
    let ctx = TestContext::new().await;
    let mut active = start(&ctx, true, SLOW, SLOW).await;
    let prefix = "203.0.113.0/24";
    if already_stored {
        ctx.repo
            .insert_safelist(prefix, "operator", None)
            .await
            .unwrap();
    }
    let logs = common::log_capture::CapturedLogs::default();
    let _guard = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(logs.clone())
            .finish(),
    );
    let standby = configured(
        &ctx,
        true,
        Duration::from_millis(100),
        SLOW,
        &[prefix.into()],
    )
    .await;
    assert!(!standby.fence.is_active());
    if invalid {
        ctx.repo
            .insert_safelist("invalid", "operator", None)
            .await
            .unwrap();
    }
    active.task.take().unwrap().abort();
    standby.wait_until(true, Duration::from_secs(2)).await;
    logs.text()
}

#[tokio::test]
async fn promotion_warns_once_for_new_or_existing_customer_exemption() {
    for stored in [false, true] {
        let logs = promotion_logs(stored, false).await;
        assert_eq!(
            logs.matches("safelist covers all addresses of 1 customer")
                .count(),
            1,
            "{logs}"
        );
    }
}

#[tokio::test]
async fn promotion_warns_but_still_activates_on_invalid_stored_prefix() {
    let logs = promotion_logs(false, true).await;
    assert!(logs.contains("invalid stored safelist prefix"), "{logs}");
    assert!(
        logs.contains("customer protection coverage unknown"),
        "{logs}"
    );
}

#[tokio::test]
async fn configured_import_refuses_ipv6_prefix_length_with_leading_zero() {
    let ctx = TestContext::new().await;
    let binding = binding(&ctx).await;
    let options =
        PgConnectOptions::from_str(&ctx.state.settings.storage.connection_string).unwrap();
    let error = match start_controller(
        options,
        &binding.owner(),
        &["2001:db8::/032".into()],
        ctx.repo.clone(),
        Arc::new(test_inventory()),
        SLOW,
        SLOW,
    )
    .await
    {
        Ok(_) => panic!("the configured import must refuse the spelling"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("leading zero"), "{error}");
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
    assert!(!ctx.repo.is_safelisted("198.51.100.1").await.unwrap());
}

#[tokio::test]
async fn failed_initial_import_never_serves_a_partial_safelist() {
    let ctx = TestContext::new().await;
    let owner = binding(&ctx).await.owner();
    let options =
        PgConnectOptions::from_str(&ctx.state.settings.storage.connection_string).unwrap();
    sqlx::query(
        r#"ALTER TABLE safelist ADD CONSTRAINT "postgres://user:seed-password@db.example/db"
           CHECK (prefix <> '203.0.113.10/32')"#,
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
    let logs = common::log_capture::CapturedLogs::default();
    let guard = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    assert!(
        start_controller(
            options,
            &owner,
            &["192.0.2.1/32".into(), EXEMPT.into()],
            ctx.repo.clone(),
            Arc::new(test_inventory()),
            SLOW,
            SLOW
        )
        .await
        .is_err()
    );
    drop(guard);
    let text = logs.text();
    assert!(text.contains("sqlstate=\"23514\""), "{text}");
    assert!(text.contains("check constraint violation"), "{text}");
    assert!(!text.contains("seed-password") && !text.contains("postgres://"));
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
}

#[tokio::test]
async fn dropping_the_fence_connection_forces_standby_then_reacquires() {
    let ctx = TestContext::new().await;
    let check = Duration::from_millis(200);
    let poll = Duration::from_secs(3);
    let instance = configured(&ctx, true, poll, check, &[EXEMPT.into()]).await;
    assert_eq!(instance.ingest().await, StatusCode::UNPROCESSABLE_ENTITY);
    let epoch = instance.fence.epoch().unwrap();
    assert!(
        ctx.repo
            .remove_safelist_fenced(EXEMPT, "operator", (&instance.fence, epoch))
            .await
            .unwrap()
    );
    let owner = binding(&ctx).await.owner();
    let pid = fence_holder(&ctx, &owner).await.expect("lock held");

    let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert!(terminated);
    // Noticed within one check interval plus one check timeout.
    instance
        .wait_until(false, check * 2 + Duration::from_secs(1))
        .await;

    let before = instance.mutations();
    assert_eq!(instance.ingest().await, StatusCode::SERVICE_UNAVAILABLE);
    assert!(instance.reconciler.reconcile().await.is_err());
    let rule = prefixd::domain::FlowSpecRule::new(
        prefixd::domain::FlowSpecNlri {
            dst_prefix: "203.0.113.10/32".into(),
            protocol: Some(6),
            dst_ports: vec![80],
            ..Default::default()
        },
        prefixd::domain::FlowSpecAction::discard(),
    );
    assert!(matches!(
        instance
            .state
            .announcer
            .announce(&rule, common::authority::auth())
            .await,
        Err(PrefixdError::FenceLost)
    ));
    assert!(matches!(
        instance
            .state
            .announcer
            .withdraw(&rule, common::authority::turn())
            .await,
        Err(PrefixdError::FenceLost)
    ));
    assert_eq!(
        instance.mutations(),
        before,
        "RPC after the loss was noticed"
    );

    // With no competitor, the poll reacquires on a new session.
    instance
        .wait_until(true, poll + Duration::from_secs(2))
        .await;
    let new_pid = fence_holder(&ctx, &owner).await.expect("lock reacquired");
    assert_ne!(new_pid, pid);
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
    assert_eq!(instance.ingest().await, StatusCode::ACCEPTED);
    assert!(instance.mutations() > before);
}

#[tokio::test]
async fn standby_refuses_mutation_requests_with_503_and_reports_standby() {
    let fence = Arc::new(ControllerFence::new(false));
    let state = AppState::new(
        common::test_settings(),
        test_inventory(),
        test_playbooks(),
        Arc::new(prefixd::db::MockRepository::new()),
        Arc::new(FencedAnnouncer::new(
            Arc::new(MockAnnouncer::new()),
            fence.clone(),
        )),
        ".".into(),
    )
    .unwrap()
    .with_fence(fence)
    .unwrap();
    let app = prefixd::api::create_test_router(state);
    let send = |method: &str, uri: &str, body: &str| {
        app.clone().oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
    };
    for (method, uri, body) in [
        ("POST", "/v1/events", "{}"),
        ("POST", "/v1/mitigations", "{}"),
        ("POST", "/v1/mitigations/withdraw", "{}"),
        ("POST", "/v1/safelist", "{}"),
        ("DELETE", "/v1/safelist/192.0.2.1%2F32", ""),
        ("POST", "/v1/signals/fastnetmon", "{}"),
        ("POST", "/v1/tokens", "{}"),
        ("POST", "/v1/tokens/automation/rotate", "{}"),
        ("POST", "/v1/tokens/automation/revoke", ""),
    ] {
        let response = send(method, uri, body).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {uri}"
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(error["error"].as_str().unwrap().contains("standby"));
    }
    assert_eq!(
        send("GET", "/v1/mitigations", "").await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        send("GET", "/v1/health", "").await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        send("GET", "/v1/ready", "").await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let detail = send("GET", "/v1/health/detail", "").await.unwrap();
    assert_eq!(detail.status(), StatusCode::OK);
    let body = axum::body::to_bytes(detail.into_body(), 65536)
        .await
        .unwrap();
    let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(health["status"], "standby");
}

/// Readiness precedence: standby, then draining, then ready.
#[tokio::test]
async fn readiness_reports_standby_before_draining_before_ready() {
    async fn readiness(active: bool, shutting_down: bool) -> (StatusCode, serde_json::Value) {
        let fence = Arc::new(ControllerFence::new(active));
        let state = AppState::new(
            common::test_settings(),
            test_inventory(),
            test_playbooks(),
            Arc::new(prefixd::db::MockRepository::new()),
            Arc::new(FencedAnnouncer::new(
                Arc::new(MockAnnouncer::new()),
                fence.clone(),
            )),
            ".".into(),
        )
        .unwrap()
        .with_fence(fence)
        .unwrap();
        if shutting_down {
            state.trigger_shutdown();
        }
        let response = prefixd::api::create_test_router(state)
            .oneshot(
                Request::builder()
                    .uri("/v1/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    for (active, shutting_down, expected) in [
        (true, false, (StatusCode::OK, "ready")),
        (true, true, (unavailable, "draining")),
        (false, true, (unavailable, "standby")),
        (false, false, (unavailable, "standby")),
    ] {
        let (code, body) = readiness(active, shutting_down).await;
        assert_eq!((code, body["status"].as_str().unwrap()), expected);
    }
}

/// A port claimed between the choice and the bind makes the controller exit
/// with the bind error, and the wait says so at once instead of timing out.
#[tokio::test]
async fn a_port_claimed_after_the_probe_reports_the_bind_error_before_the_ready_wait() {
    let ctx = TestContext::new().await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = ctx.state.settings.clone();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let _competitor = std::net::TcpListener::bind(address).unwrap();
    settings.http.listen = address.to_string();
    let mut controller =
        common::controller::Controller::spawn(&mut daemon(directory.path(), &settings));
    let started = tokio::time::Instant::now();
    let status = controller
        .wait_until(
            started + Duration::from_secs(20),
            "the listener bind to report its error",
        )
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    let text = controller.output();
    assert!(!status.success(), "{text}");
    assert!(
        text.contains(&format!(
            "Error: cannot open the HTTP listener on {address}"
        )),
        "{text}"
    );
    assert!(
        text.contains("Address already in use (os error 98)"),
        "{text}"
    );
}

/// The real controller with `settings` and the shared inventory and playbooks.
fn daemon(
    directory: &std::path::Path,
    settings: &prefixd::config::Settings,
) -> tokio::process::Command {
    for (name, yaml) in [
        ("prefixd.yaml", serde_saphyr::to_string(settings).unwrap()),
        (
            "inventory.yaml",
            serde_saphyr::to_string(&test_inventory()).unwrap(),
        ),
        (
            "playbooks.yaml",
            serde_saphyr::to_string(&test_playbooks()).unwrap(),
        ),
    ] {
        common::write_yaml(directory, name, &yaml);
    }
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd"));
    command
        .arg("--config")
        .arg(directory)
        .env("DATABASE_URL", &settings.storage.connection_string)
        .kill_on_drop(true);
    command
}

/// A real SIGTERM: readiness fails with `draining` at once, while the process
/// still runs and still holds the fence; the fence is released only on exit.
#[cfg(unix)]
#[tokio::test]
async fn shutdown_signal_drains_readiness_while_the_fence_is_held() {
    let ctx = TestContext::new().await;
    let mut initial = start(&ctx, true, SLOW, SLOW).await;
    let owner = binding(&ctx).await.owner();
    let mut settings = ctx.state.settings.clone();
    common::controller::ephemeral(&mut settings);
    settings.shutdown.drain_timeout_seconds = 5;
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    settings.safelist.prefixes = vec![EXEMPT.into()];
    let directory = tempfile::tempdir().unwrap();
    let mut controller =
        common::controller::Controller::spawn(&mut daemon(directory.path(), &settings));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let address = controller.address(deadline).await;
    let url = format!("http://{address}/v1/ready");
    let readiness = async || {
        let response = reqwest::get(&url).await.ok()?;
        let code = response.status().as_u16();
        let body: serde_json::Value = response.json().await.ok()?;
        Some((code, body["status"].as_str()?.to_owned()))
    };
    let wait = async |code, status: &str| {
        while readiness().await != Some((code, status.into())) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    controller
        .until(deadline, "standby", wait(503, "standby"))
        .await;
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
    initial.task.take().unwrap().abort();
    controller
        .until(deadline, "ready", wait(200, "ready"))
        .await;

    assert!(ctx.repo.is_safelisted("203.0.113.10").await.unwrap());
    let pid = controller.id().unwrap().to_string();
    assert!(
        std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    controller
        .until(deadline, "draining", wait(503, "draining"))
        .await;
    assert!(
        controller.try_wait().unwrap().is_none(),
        "exited before draining"
    );
    assert!(
        fence_holder(&ctx, &owner).await.is_some(),
        "the fence is held through the drain"
    );

    let status = tokio::time::timeout(Duration::from_secs(20), controller.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(5);
    while fence_holder(&ctx, &owner).await.is_some() {
        assert!(Instant::now() < deadline, "fence not released on exit");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Every row of every table, read in one statement.
async fn contents(ctx: &TestContext) -> BTreeMap<String, serde_json::Value> {
    let every_table: String = sqlx::query_scalar(
        "SELECT string_agg(format('SELECT %L, coalesce(jsonb_agg(to_jsonb(t)
                 ORDER BY to_jsonb(t)::text), ''[]'') FROM %I.%I t',
             schemaname || '.' || tablename, schemaname, tablename), ' UNION ALL ')
         FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')",
    )
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    sqlx::query_as::<_, (String, serde_json::Value)>(sqlx::AssertSqlSafe(every_table))
        .fetch_all(&ctx.pool)
        .await
        .unwrap()
        .into_iter()
        .collect()
}

fn changed(
    before: &BTreeMap<String, serde_json::Value>,
    after: &BTreeMap<String, serde_json::Value>,
) -> Vec<String> {
    assert!(
        before.keys().eq(after.keys()),
        "the start changed the schema"
    );
    let mut changed: Vec<_> = before.keys().cloned().collect();
    changed.retain(|table| before[table] != after[table]);
    changed
}

/// `(version, age is under a minute)` of the owner's ready record.
async fn ready_record(ctx: &TestContext, owner: &str) -> Option<(String, bool)> {
    sqlx::query_as(
        "SELECT version, ready_at > now() - interval '1 minute' FROM controller_ready
         WHERE owner = $1",
    )
    .bind(owner)
    .fetch_optional(&ctx.pool)
    .await
    .unwrap()
}

fn this_version() -> Option<(String, bool)> {
    Some((env!("CARGO_PKG_VERSION").into(), true))
}

/// The record that an older version left.
async fn old_record(ctx: &TestContext, owner: &str) {
    sqlx::query(
        "INSERT INTO controller_ready VALUES ($1, '0.0.0', now() - interval '1 hour')
         ON CONFLICT (owner) DO UPDATE SET version = '0.0.0', ready_at = EXCLUDED.ready_at",
    )
    .bind(owner)
    .execute(&ctx.pool)
    .await
    .unwrap();
}

/// Keep the ready record from being written until the transaction ends.
async fn block_ready_record(ctx: &TestContext) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut blocker = ctx.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE controller_ready IN EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    blocker
}

/// Wait until a controller's fence session waits for a table lock.
async fn fence_session_is_blocked(ctx: &TestContext) {
    let blocked = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
                 AND application_name = 'prefixd-controller-fence' AND wait_event_type = 'Lock')",
        )
        .fetch_one(&ctx.pool)
        .await
        .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), blocked)
        .await
        .expect("the controller never reached the blocked statement");
}

/// Refuse every ready record as a read-only database does, and count the tries.
async fn refuse_ready_record(ctx: &TestContext) {
    sqlx::raw_sql(
        "CREATE SEQUENCE ready_attempts;
         CREATE FUNCTION refuse_ready() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
             PERFORM nextval('ready_attempts');
             RAISE EXCEPTION 'postgres://user:seed-password@db.example' USING ERRCODE = '25006';
         END $$;
         CREATE TRIGGER refuse_ready BEFORE INSERT ON controller_ready
             FOR EACH ROW EXECUTE FUNCTION refuse_ready()",
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
}

/// State that background work changes as soon as it runs, and that the start
/// itself may change: an expired session, and an open attack in the safelist.
async fn seed_work(ctx: &TestContext) {
    open_attack(ctx, "203.0.113.10").await;
    sqlx::query(
        "INSERT INTO tower_sessions.session (id, data, expiry_date)
         VALUES ('expired', '', now() - interval '1 day')",
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
}

/// An expired rule from before origin tracking.
async fn seed_unlabeled_rule(ctx: &TestContext) {
    binding(ctx).await;
    sqlx::query(
        r#"INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip, vector, match_json,
               action_type, action_params_json, status, created_at, updated_at, expires_at,
               triggering_event_id, last_event_id, reason)
           SELECT gen_random_uuid(), 'scope', $1, '203.0.113.20', 'unknown',
               '{"dst_prefix":"203.0.113.20/32","protocol":null,"dst_ports":[]}', 'discard', '{}',
               'active', now() - interval '1 hour', now(), now() - interval '1 minute',
               gen_random_uuid(), gen_random_uuid(), 'seed'"#,
    )
    .bind(&ctx.state.settings.pop)
    .execute(&ctx.pool)
    .await
    .unwrap();
}

async fn expired_sessions(ctx: &TestContext) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM tower_sessions.session")
        .fetch_one(&ctx.pool)
        .await
        .unwrap()
}

/// Write a loopback certificate and return its settings and a client that
/// presents it.
fn mutual_tls(directory: &std::path::Path) -> (prefixd::config::TlsConfig, reqwest::Client) {
    let (root, leaf, key) = test_tls::loopback_certificates();
    let write = |name, value: &str| {
        let path = directory.join(name);
        std::fs::write(&path, value).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let tls = prefixd::config::TlsConfig {
        cert_path: write("server.pem", &leaf),
        key_path: write("key.pem", &key),
        ca_path: Some(write("ca.pem", &root)),
    };
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(root.as_bytes()).unwrap())
        .identity(reqwest::Identity::from_pem(format!("{leaf}{key}").as_bytes()).unwrap())
        .build()
        .unwrap();
    (tls, client)
}

/// Stop the real controller at its ready record. The port is open, but nothing
/// is answered, no background work ran, and the database differs only by what
/// the configuration files say. Then the same request is answered.
#[tokio::test]
async fn a_start_records_ready_before_it_answers_or_works() {
    for (auth, mode, unlabeled) in [
        (AuthMode::None, OperationMode::DryRun, false),
        (AuthMode::Credentials, OperationMode::Enforced, true),
        (AuthMode::Mtls, OperationMode::Enforced, true),
    ] {
        let ctx = TestContext::new().await;
        seed_work(&ctx).await;
        let mut expected = vec!["public.attack_ends", "public.safelist"];
        if unlabeled {
            seed_unlabeled_rule(&ctx).await;
            old_record(&ctx, &binding(&ctx).await.owner()).await;
            expected.extend(["public.audit_log", "public.mitigations"]);
        } else {
            expected.extend(["public.speaker_pop_bindings", "public.speaker_targets"]);
        }
        expected.sort_unstable();

        let directory = tempfile::tempdir().unwrap();
        let mut settings = ctx.state.settings.clone();
        settings.mode = mode;
        common::controller::ephemeral(&mut settings);
        settings.http.auth.mode = auth;
        settings.safelist.prefixes = vec![EXEMPT.into()];
        let (scheme, client) = if auth == AuthMode::Mtls {
            let (tls, client) = mutual_tls(directory.path());
            settings.http.tls = Some(tls);
            ("https", client)
        } else {
            ("http", reqwest::Client::new())
        };

        let before = contents(&ctx).await;
        let blocker = block_ready_record(&ctx).await;
        let mut controller =
            common::controller::Controller::spawn(&mut daemon(directory.path(), &settings));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let address = controller.address(deadline).await;
        controller
            .until(
                deadline,
                "blocked ready record",
                fence_session_is_blocked(&ctx),
            )
            .await;
        let mut request = tokio::spawn(client.get(format!("{scheme}://{address}/v1/ready")).send());
        drop(tokio::net::TcpStream::connect(&address).await.unwrap());
        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut request)
                .await
                .is_err(),
            "{auth:?}: a request was answered before the record"
        );
        let after = contents(&ctx).await;
        assert_eq!(changed(&before, &after), expected, "{auth:?}");
        if unlabeled {
            let mut rule = after["public.mitigations"][0].clone();
            assert_eq!(rule["origin_mode"], mode.as_str());
            rule["origin_mode"] = serde_json::Value::Null;
            assert_eq!(rule, before["public.mitigations"][0], "only the label");
            assert_eq!(after["public.audit_log"].as_array().unwrap().len(), 1);
        }

        blocker.rollback().await.unwrap();
        let answer = controller
            .until(
                tokio::time::Instant::now() + Duration::from_secs(20),
                "waiting request",
                request,
            )
            .await
            .unwrap()
            .expect("the waiting request");
        assert_eq!(answer.status(), StatusCode::OK, "{auth:?}");
        let owner = binding(&ctx).await.owner();
        assert_eq!(ready_record(&ctx, &owner).await, this_version());
        // Positive control: background work does change this database.
        let worked = async {
            while expired_sessions(&ctx).await > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        controller
            .until(
                tokio::time::Instant::now() + Duration::from_secs(20),
                "background work",
                worked,
            )
            .await;
        controller.stop().await;
    }
}

/// A start that cannot answer, or cannot record that it is ready, ends with a
/// clear error. It keeps the record of an older version exactly, leaves none of
/// its own and did no background work.
#[tokio::test]
async fn a_start_that_never_became_ready_leaves_no_record() {
    #[derive(Debug, PartialEq)]
    enum Fault {
        BusyPort,
        BadCertificate,
        ReadOnlyDatabase,
        RefusedRecord,
    }
    for (fault, error) in [
        (Fault::BusyPort, "cannot open the HTTP listener"),
        (Fault::BadCertificate, "cannot open the HTTP listener"),
        (Fault::ReadOnlyDatabase, "read-only transaction"),
        (
            Fault::RefusedRecord,
            "controller ready record failed: database is read-only",
        ),
    ] {
        let ctx = TestContext::new().await;
        seed_work(&ctx).await;
        let owner = binding(&ctx).await.owner();
        old_record(&ctx, &owner).await;
        let records = contents(&ctx).await["public.controller_ready"].clone();
        let directory = tempfile::tempdir().unwrap();
        let mut settings = ctx.state.settings.clone();
        let _taken = if fault == Fault::BusyPort {
            let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            settings.http.listen = taken.local_addr().unwrap().to_string();
            Some(taken)
        } else {
            common::controller::ephemeral(&mut settings);
            None
        };
        settings.safelist.prefixes = vec![EXEMPT.into()];
        let (tls, _) = mutual_tls(directory.path());
        let certificate = tls.cert_path.clone();
        if fault == Fault::BadCertificate {
            settings.http.auth.mode = AuthMode::Mtls;
            settings.http.tls = Some(tls);
        }
        match fault {
            Fault::RefusedRecord => refuse_ready_record(&ctx).await,
            Fault::ReadOnlyDatabase => {
                sqlx::raw_sql(
                    "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I \
                     SET default_transaction_read_only = on', current_database()); END $$",
                )
                .execute(&ctx.pool)
                .await
                .unwrap();
            }
            _ => {}
        }

        // The start checks the certificate before it opens the database, so
        // damage the file after that: hold the start at the safelist import.
        let mut blocker = ctx.pool.begin().await.unwrap();
        if fault == Fault::BadCertificate {
            sqlx::query("LOCK TABLE safelist IN EXCLUSIVE MODE")
                .execute(&mut *blocker)
                .await
                .unwrap();
        }
        let mut controller =
            common::controller::Controller::spawn(&mut daemon(directory.path(), &settings));
        if fault == Fault::BadCertificate {
            controller
                .until(
                    tokio::time::Instant::now() + Duration::from_secs(20),
                    "blocked safelist import",
                    fence_session_is_blocked(&ctx),
                )
                .await;
            std::fs::write(certificate, "not a certificate").unwrap();
        }
        blocker.rollback().await.unwrap();

        let status = controller
            .wait_until(
                tokio::time::Instant::now() + Duration::from_secs(20),
                &format!("{fault:?} to end the start"),
            )
            .await;
        let text = controller.output();
        assert!(!status.success(), "{fault:?}: {text}");
        assert!(text.contains(error), "{fault:?}: {text}");
        assert!(!text.contains("seed-password"), "{fault:?}: {text}");
        let after = contents(&ctx).await["public.controller_ready"].clone();
        assert_eq!(after, records, "{fault:?}");
        assert_eq!(expired_sessions(&ctx).await, 1, "{fault:?}");
    }
}

/// A standby records that it is ready while it still refuses work. If it cannot,
/// it stays in standby and tries again: a takeover never ended the controller.
#[tokio::test]
async fn a_standby_records_ready_before_it_takes_over() {
    let ctx = TestContext::new().await;
    let owner = binding(&ctx).await.owner();
    let poll = Duration::from_millis(500);
    let mut active = start(&ctx, true, poll, SLOW).await;
    assert_eq!(ready_record(&ctx, &owner).await, this_version());
    let older = Some(("0.0.0".to_owned(), false));
    old_record(&ctx, &owner).await;
    let standby = start(&ctx, true, poll, Duration::from_millis(100)).await;
    assert_eq!(ready_record(&ctx, &owner).await, older, "still a standby");

    let blocker = block_ready_record(&ctx).await;
    active.task.take().unwrap().abort();
    fence_session_is_blocked(&ctx).await;
    assert!(fence_holder(&ctx, &owner).await.is_some());
    assert!(!standby.fence.is_active(), "active before the record");
    assert_eq!(standby.ingest().await, StatusCode::SERVICE_UNAVAILABLE);
    blocker.rollback().await.unwrap();
    standby.wait_until(true, Duration::from_secs(10)).await;
    assert_eq!(ready_record(&ctx, &owner).await, this_version());

    // Lose the fence. The next takeover cannot write its record.
    old_record(&ctx, &owner).await;
    refuse_ready_record(&ctx).await;
    let pid = fence_holder(&ctx, &owner).await.unwrap();
    sqlx::query("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .execute(&ctx.pool)
        .await
        .unwrap();
    let two_attempts = async {
        while sqlx::query_scalar::<_, i64>("SELECT last_value FROM ready_attempts")
            .fetch_one(&ctx.pool)
            .await
            .unwrap()
            < 2
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), two_attempts)
        .await
        .expect("the standby tries again");
    assert!(!standby.fence.is_active(), "active without a record");
    assert_eq!(standby.mutations(), 0);
    assert_eq!(ready_record(&ctx, &owner).await, older);
    sqlx::query("DROP TRIGGER refuse_ready ON controller_ready")
        .execute(&ctx.pool)
        .await
        .unwrap();
    standby.wait_until(true, Duration::from_secs(10)).await;
    assert_eq!(ready_record(&ctx, &owner).await, this_version());
}

/// A locked table ends a start, and keeps a standby in standby, after the
/// statement's 4 seconds.
#[tokio::test]
async fn a_locked_ready_record_has_a_time_limit() {
    let starting = async {
        let ctx = TestContext::new().await;
        let owner = binding(&ctx).await.owner();
        old_record(&ctx, &owner).await;
        let _blocker = block_ready_record(&ctx).await;
        let Err(error) = ready(&ctx, &owner).await else {
            panic!("became ready behind a lock");
        };
        assert!(
            error
                .to_string()
                .contains("controller ready record failed: statement canceled or timed out"),
            "{error}"
        );
        assert_eq!(ready_record(&ctx, &owner).await.unwrap().0, "0.0.0");
    };
    let takeover = async {
        let ctx = TestContext::new().await;
        let owner = binding(&ctx).await.owner();
        let poll = Duration::from_millis(200);
        let mut active = start(&ctx, true, poll, SLOW).await;
        let standby = start(&ctx, true, poll, SLOW).await;
        let blocker = block_ready_record(&ctx).await;
        active.task.take().unwrap().abort();
        fence_session_is_blocked(&ctx).await;
        let first = fence_holder(&ctx, &owner).await.unwrap();
        // Another session holds the lock: the first attempt ended and let go.
        let retried = async {
            while fence_holder(&ctx, &owner)
                .await
                .is_none_or(|holder| holder == first)
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(12), retried)
            .await
            .expect("the takeover attempt ends");
        assert!(!standby.fence.is_active());
        blocker.rollback().await.unwrap();
        standby.wait_until(true, Duration::from_secs(10)).await;
    };
    tokio::join!(starting, takeover);
}

/// Start a controller up to its ready record, as `main` does.
async fn ready(ctx: &TestContext, owner: &str) -> Result<tokio::task::JoinHandle<()>> {
    let options =
        PgConnectOptions::from_str(&ctx.state.settings.storage.connection_string).unwrap();
    let (_, starting) = start_controller(
        options,
        owner,
        &[],
        ctx.repo.clone(),
        Arc::new(test_inventory()),
        SLOW,
        SLOW,
    )
    .await?;
    starting.ready().await
}

/// A slow statement leaves a slow COMMIT its time: the record is not reported
/// as failed while the server still commits it.
#[tokio::test]
async fn a_slow_commit_of_the_ready_record_is_awaited() {
    let ctx = TestContext::new().await;
    let owner = binding(&ctx).await.owner();
    // Each part stays under the statement's limit; together they take 6 s.
    sqlx::raw_sql(
        "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
             PERFORM pg_sleep(3);
             RETURN NEW;
         END $$;
         CREATE TRIGGER slow_statement BEFORE INSERT ON controller_ready
             FOR EACH ROW EXECUTE FUNCTION slow();
         CREATE CONSTRAINT TRIGGER slow_commit AFTER INSERT ON controller_ready
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow()",
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
    let task = ready(&ctx, &owner).await.expect("the slow record");
    assert_eq!(ready_record(&ctx, &owner).await, this_version());
    task.abort();
}
