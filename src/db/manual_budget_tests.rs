//! Manual FlowSpec, VPN, source-only and blackhole creation against PostgreSQL:
//! one lifecycle budget per creation, reserve, post-admission failures and the
//! COMMIT boundary.
use super::*;
use crate::bgp::{FaultyBlackholes, FlowSpecReader, FlowSpecWriter};
use crate::config::{AuthMode, BgpMode, Inventory, OperationMode, Playbooks, Settings};
use crate::db::turn_tests::lock_waiter;
use crate::observability::metrics::{GUARDRAIL_REJECTIONS, METRICS_TEST_LOCK};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;

const MANUAL_APP: &str = "prefixd-manual-budget-test";
const ADMISSION_LOCK: &str = "SELECT pg_advisory_xact_lock(1886545528, 1903522164)";

fn manual_settings() -> Settings {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    settings.pop = POP.into();
    settings.http.auth.mode = AuthMode::None;
    settings.mode = OperationMode::Enforced;
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.bgp.vpn_scopes = serde_json::from_value(json!({
        "TRANSIT": {
            "family": "ipv4",
            "rd": "64500:40",
            "route_targets": ["64500:777"],
            "allow_source_only": true
        }
    }))
    .unwrap();
    settings.safelist.prefixes.clear();
    settings.guardrails.dst_prefix_minlen = 22;
    settings.guardrails.min_ttl_seconds = Some(1);
    settings.guardrails.allow_src_prefix_match = true;
    settings.quotas.max_new_per_minute = 100;
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    settings.blackhole.next_hop_ipv6 = Some("2001:db8:ffff::66".parse().unwrap());
    settings.blackhole.communities = vec!["64512:1".into()];
    settings
}

fn manual_inventory() -> Inventory {
    serde_json::from_value(json!({
        "customers": [{
            "customer_id": "owner",
            "name": "Owner",
            "prefixes": ["203.0.113.0/24", "2001:db8::/32"],
            "services": []
        }]
    }))
    .unwrap()
}

fn manual_state(
    pool: &PgPool,
    speaker: Arc<FaultyBlackholes>,
    settings: Settings,
) -> Arc<AppState> {
    AppState::new(
        settings,
        manual_inventory(),
        Playbooks { playbooks: vec![] },
        Arc::new(Repository::new(pool.clone())),
        speaker,
        ".".into(),
    )
    .unwrap()
}

async fn post(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, value)
}

fn flowspec_body(host: &str) -> Value {
    json!({
        "victim_ip": host,
        "protocol": "udp",
        "dst_ports": [53],
        "action": "discard",
        "ttl_seconds": 300,
        "reason": "manual budget test"
    })
}

fn blackhole_body(host: &str) -> Value {
    json!({
        "victim_ip": host,
        "action": "blackhole",
        "confirm_victim_ip": host,
        "ttl_seconds": 300,
        "reason": "manual blackhole budget test"
    })
}

fn saved_error(id: Uuid) -> String {
    format!(
        "internal error: mitigation {id} was saved and may be active; refresh the mitigation and audit before retrying"
    )
}

fn public_database_error() -> String {
    PrefixdError::DatabaseBudgetExceeded.public_message()
}

async fn table_counts(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM mitigations),
                (SELECT COUNT(*) FROM audit_log),
                (SELECT COUNT(*) FROM withdrawal_requests)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn manual_creation_blocked_reads_respect_reserve_and_release_lock() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, MANUAL_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = manual_state(&single, speaker.clone(), manual_settings());
    let app = crate::api::create_test_router(state.clone());
    let baseline_guardrail = GUARDRAIL_REJECTIONS.with_label_values(&["unknown"]).get();

    let cases = [
        (
            "flowspec",
            "/v1/mitigations",
            flowspec_body("203.0.113.40"),
            false,
        ),
        (
            "vpn",
            "/v1/vpn/mitigations",
            json!({"scope": "TRANSIT", "rule": flowspec_body("203.0.113.41")}),
            false,
        ),
        (
            "source-only",
            "/v1/vpn/source-rules",
            json!({
                "scope": "TRANSIT",
                "src_prefix": "198.51.100.99/32",
                "protocol": "any",
                "action": "discard",
                "ttl_seconds": 30,
                "reason": "manual source budget test",
                "confirm_destination_any": true
            }),
            false,
        ),
        (
            "blackhole",
            "/v1/mitigations",
            blackhole_body("203.0.113.42"),
            true,
        ),
    ];
    for (kind, path, body, reserved) in cases {
        let before = table_counts(&pool).await;
        let adds_before = speaker.all_adds();
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::query("LOCK TABLE withdrawal_requests IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&app, path, body.clone()));

        tokio::select! {
            result = &mut call => panic!("{kind}: creation never blocked: {result:?}"),
            _ = wait_on_lock(&pool, pid, MANUAL_APP, "%FROM withdrawal_requests%") => {}
        }

        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(4_100)).await;
        let at_four = futures_util::poll!(&mut call);
        let polled = if reserved {
            match at_four {
                std::task::Poll::Ready(value) => Some(value),
                std::task::Poll::Pending => {
                    panic!("{kind}: reserved second did not shorten pre-commit work")
                }
            }
        } else {
            assert!(
                matches!(at_four, std::task::Poll::Pending),
                "{kind}: zero-reserve creation expired before five seconds"
            );
            tokio::time::advance(Duration::from_millis(1_000)).await;
            match futures_util::poll!(&mut call) {
                std::task::Poll::Ready(value) => Some(value),
                std::task::Poll::Pending => None,
            }
        };
        tokio::time::resume();

        let (status, answer) =
            polled.unwrap_or_else(|| panic!("{kind}: creation outlived the five-second budget"));
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{kind}: {answer}"
        );
        assert_eq!(answer["error"], public_database_error(), "{kind}: {answer}");
        assert!(
            !answer.to_string().contains("database error"),
            "{kind}: raw database text leaked: {answer}"
        );
        assert_timeout(&logs, "pending_withdrawals", "read", "client_deadline");
        assert_eq!(
            speaker.all_adds(),
            adds_before,
            "{kind}: timeout sent an add"
        );
        assert!(
            state.mitigation_lock.try_lock().is_ok(),
            "{kind}: timeout held the lifecycle mutex"
        );

        blocker.rollback().await.unwrap();
        wait_app_idle(&pool, MANUAL_APP).await;
        original_pool_settings(&single).await;
        assert_eq!(
            table_counts(&pool).await,
            before,
            "{kind}: timeout stored a row"
        );

        let (status, answer) = post(&app, path, body).await;

        assert_eq!(status, StatusCode::CREATED, "{kind}: retry {answer}");
        let after = table_counts(&pool).await;
        assert_eq!(after.0, before.0 + 1, "{kind}: retry did not save one row");
        assert_eq!(speaker.all_adds(), adds_before + 1, "{kind}: retry add");
    }
    assert_eq!(
        GUARDRAIL_REJECTIONS.with_label_values(&["unknown"]).get(),
        baseline_guardrail,
        "a storage timeout must not count as a guardrail refusal"
    );
}

#[tokio::test]
async fn manual_creation_count_and_admission_share_one_budget() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, MANUAL_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = manual_state(&single, speaker.clone(), manual_settings());
    let app = crate::api::create_test_router(state.clone());
    let before = table_counts(&pool).await;
    let baseline_guardrail = GUARDRAIL_REJECTIONS.with_label_values(&["unknown"]).get();

    let mut read_blocker = pool.begin().await.unwrap();
    let read_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *read_blocker)
        .await
        .unwrap();
    sqlx::query("LOCK TABLE scrubber_diversions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *read_blocker)
        .await
        .unwrap();
    let mut write_blocker = pool.begin().await.unwrap();
    let write_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *write_blocker)
        .await
        .unwrap();
    sqlx::query(ADMISSION_LOCK)
        .execute(&mut *write_blocker)
        .await
        .unwrap();

    let (logs, _capture) = capture_timeouts();
    let body = flowspec_body("203.0.113.50");
    let mut call = std::pin::pin!(post(&app, "/v1/mitigations", body.clone()));
    tokio::select! {
        result = &mut call => panic!("count read never blocked: {result:?}"),
        _ = wait_on_lock(&pool, read_pid, MANUAL_APP, "%scrubber_diversions%") => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(2_500)).await;
    assert!(
        futures_util::poll!(&mut call).is_pending(),
        "the count read expired before the shared budget"
    );
    tokio::time::resume();
    read_blocker.rollback().await.unwrap();
    tokio::select! {
        result = &mut call => panic!("admission never blocked: {result:?}"),
        _ = wait_on_lock(&pool, write_pid, MANUAL_APP, "%pg_advisory_xact_lock%") => {}
    }
    tokio::time::pause();
    // 2.5 s used by the count read, then 2.6 s: a fresh five-second write
    // allowance would still be pending here.
    tokio::time::advance(Duration::from_millis(2_600)).await;
    let polled = futures_util::poll!(&mut call);
    tokio::time::resume();
    let (status, answer) = match polled {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("the write got a fresh five-second budget"),
    };
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{answer}");
    assert_eq!(answer["error"], public_database_error());
    assert_timeout(&logs, "admit_mitigation", "prepare", "client_deadline");
    assert_eq!(table_counts(&pool).await, before);
    assert_eq!(speaker.all_adds(), 0);
    assert_eq!(
        GUARDRAIL_REJECTIONS.with_label_values(&["unknown"]).get(),
        baseline_guardrail,
        "a count-read storage timeout must not count as a guardrail refusal"
    );
    assert!(state.mitigation_lock.try_lock().is_ok());
    write_blocker.rollback().await.unwrap();
    wait_app_idle(&pool, MANUAL_APP).await;
    original_pool_settings(&single).await;

    let (status, answer) = post(&app, "/v1/mitigations", body).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    assert_eq!(table_counts(&pool).await.0, before.0 + 1);
    assert_eq!(speaker.all_adds(), 1);
}

#[tokio::test]
async fn manual_creation_count_and_rate_reads_charge_the_lifecycle_budget() {
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, MANUAL_APP).await;
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE scrubber_diversions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    for operation in [
        "count_active_flowspec_by_customer",
        "count_active_flowspec_by_pop",
        "count_active_flowspec_global",
        "check_new_mitigation_rate",
    ] {
        let repo = scoped(&single, DbBudget::new(None, Duration::ZERO));
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(async {
            match operation {
                "count_active_flowspec_by_customer" => repo
                    .count_active_flowspec_by_customer("owner")
                    .await
                    .map(|_| ()),
                "count_active_flowspec_by_pop" => {
                    repo.count_active_flowspec_by_pop(POP).await.map(|_| ())
                }
                "count_active_flowspec_global" => {
                    repo.count_active_flowspec_global().await.map(|_| ())
                }
                "check_new_mitigation_rate" => {
                    repo.check_new_mitigation_rate(POP, 100).await.map(|_| ())
                }
                _ => unreachable!(),
            }
        });
        let _pid = tokio::select! {
            result = &mut call => panic!("{operation} never blocked: {result:?}"),
            pid = lock_waiter(&pool, "%scrubber_diversions%") => pid,
        };
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(5_100)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        assert!(
            matches!(
                polled,
                std::task::Poll::Ready(Err(PrefixdError::DatabaseBudgetExceeded))
            ),
            "{operation}: {polled:?}"
        );
        assert_timeout(&logs, operation, "read", "client_deadline");
        wait_app_idle(&pool, MANUAL_APP).await;
    }
    blocker.rollback().await.unwrap();
    original_pool_settings(&single).await;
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

async fn row_for(pool: &PgPool, host: &str) -> Option<(Uuid, String)> {
    sqlx::query_as(
        "SELECT mitigation_id, status FROM mitigations WHERE victim_ip = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(host)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn wait_manual_lock(pool: &PgPool) {
    let waiting = async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE application_name = $1 AND wait_event_type = 'Lock')",
            )
            .bind(MANUAL_APP)
            .fetch_one(pool)
            .await
            .unwrap();
            if blocked {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the app waits for a lock");
}

async fn actions_for(pool: &PgPool, id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT action FROM audit_log WHERE target_id = $1 ORDER BY timestamp")
        .bind(id.to_string())
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn manual_creation_post_admission_retirement_failures_report_saved_row() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (index, (kind, at_finish)) in [
        ("flowspec", false),
        ("flowspec", true),
        ("blackhole", false),
        ("blackhole", true),
    ]
    .into_iter()
    .enumerate()
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, MANUAL_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = manual_state(&single, speaker.clone(), manual_settings());
        let app = crate::api::create_test_router(state.clone());
        let host = format!("203.0.113.{}", 60 + index);
        let function = format!("manual_hold_retire_{index}");
        let trigger = format!("manual_hold_retire_trigger_{index}");
        let function_sql = format!(
            "CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN PERFORM pg_advisory_xact_lock(742, 9); RETURN NEW; END $$;"
        );
        let trigger_sql = if at_finish {
            format!(
                "CREATE TRIGGER {trigger} BEFORE UPDATE ON withdrawal_requests
                 FOR EACH ROW WHEN (OLD.completed_at IS NULL AND NEW.completed_at IS NOT NULL)
                 EXECUTE FUNCTION {function}();"
            )
        } else {
            format!(
                "CREATE TRIGGER {trigger} BEFORE INSERT ON withdrawal_requests
                 FOR EACH ROW EXECUTE FUNCTION {function}();"
            )
        };
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("{function_sql} {trigger_sql}")))
            .execute(&pool)
            .await
            .unwrap();
        let mut blocker = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(742, 9)")
            .execute(&mut *blocker)
            .await
            .unwrap();

        if kind == "flowspec" {
            let intent = MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: Some("owner".into()),
                service_id: None,
                pop: POP.into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("{host}/32"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 300,
                unban_hold_seconds: 0,
                reason: "foreign".into(),
            };
            let mitigation = Mitigation::from_intent(intent, host.clone(), AttackVector::UdpFlood);
            let rule = crate::domain::mitigation_rule(&mitigation)
                .unwrap()
                .with_owner("foreign");
            speaker
                .inner
                .announce_leased(&rule, 60, crate::fence::fixture::auth())
                .await
                .unwrap();
        } else {
            let foreign = crate::bgp::BlackholeRoute::new(
                format!("{host}/32").parse().unwrap(),
                "192.0.2.99".parse().unwrap(),
                vec![],
                vec![],
            )
            .unwrap()
            .with_owner("foreign");
            *speaker.before_add.lock().unwrap() = Some(foreign);
        }

        let body = if kind == "flowspec" {
            flowspec_body(&host)
        } else {
            blackhole_body(&host)
        };
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&app, "/v1/mitigations", body));
        tokio::select! {
            result = &mut call => panic!("{kind}/{at_finish}: retirement never blocked: {result:?}\n{}", logs.text()),
            _ = wait_manual_lock(&pool) => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(5_500)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        let (status, answer) = match polled {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => panic!("{kind}/{at_finish}: retirement outlived budget"),
        };
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{kind}/{at_finish}: {answer}"
        );
        assert!(
            !answer.to_string().contains("nothing was added"),
            "{kind}/{at_finish}: false refusal: {answer}"
        );
        let operation = if at_finish {
            "finish_withdrawal"
        } else {
            "begin_withdrawal"
        };
        assert_timeout_and_warning(
            &logs,
            operation,
            "prepare",
            "client_deadline",
            "retirement after admission failed",
        );
        assert!(!logs.text().contains("database commit outcome unknown"));
        assert!(state.mitigation_lock.try_lock().is_ok());

        blocker.rollback().await.unwrap();
        wait_app_idle(&pool, MANUAL_APP).await;
        original_pool_settings(&single).await;
        let (id, row_status) = row_for(&pool, &host)
            .await
            .unwrap_or_else(|| panic!("{kind}/{at_finish}: admitted row was lost"));
        assert_eq!(row_status, "active", "{kind}/{at_finish}");
        assert_eq!(answer["error"], saved_error(id), "{kind}/{at_finish}");
        let actions = actions_for(&pool, id).await;
        assert_eq!(
            actions
                .iter()
                .filter(|action| action.as_str() == "create")
                .count(),
            1,
            "{kind}/{at_finish}: {actions:?}"
        );
        assert!(
            !actions
                .iter()
                .any(|action| action == "withdraw" || action == "announce"),
            "{kind}/{at_finish}: {actions:?}"
        );
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM withdrawal_requests WHERE mitigation_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM withdrawal_requests WHERE mitigation_id = $1 AND completed_at IS NULL",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        if at_finish {
            assert_eq!((total, pending), (1, 1), "{kind}/{at_finish}");
        } else {
            assert_eq!(total, 0, "{kind}/{at_finish}");
        }
        assert_eq!(speaker.all_adds(), 1, "{kind}/{at_finish}");
        assert_eq!(speaker.all_deletes(), 0, "{kind}/{at_finish}");

        let reconciler = crate::scheduler::ReconciliationLoop::new(
            state.repo.clone(),
            speaker.clone(),
            30,
            false,
            state.fence.clone(),
        )
        .with_app_state(state.clone());
        let result = reconciler.reconcile().await;
        assert_foreign_route_kept(&speaker, kind).await;
        assert_eq!(speaker.all_deletes(), 0, "{kind}/{at_finish}");
        let (_, row_status) = row_for(&pool, &host).await.unwrap();
        if at_finish {
            // The saved local request completes without a speaker call.
            result.unwrap();
            assert_eq!(row_status, "withdrawn", "{kind}");
            assert_eq!(speaker.all_adds(), 1, "{kind}");
            continue;
        }
        // Nothing was requested: the row stays wanted and the pass reports the owner.
        let error = result.unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<PrefixdError>(),
                Some(PrefixdError::InjectionOwnerMismatch { .. })
            ),
            "{kind}: {error:?}"
        );
        assert_eq!(row_status, "active", "{kind}");

        // At expiry the request does name a delete, and the speaker refuses it.
        sqlx::query("UPDATE mitigations SET expires_at = now() - interval '1 second' WHERE mitigation_id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        reconciler.reconcile().await.unwrap_err();
        assert_foreign_route_kept(&speaker, kind).await;
        let mut owners = speaker.flowspec_delete_owners.lock().unwrap().clone();
        owners.extend(speaker.delete_owners.lock().unwrap().iter().cloned());
        assert_eq!(owners, [""], "{kind}: the delete must carry our own owner");
        let (_, row_status) = row_for(&pool, &host).await.unwrap();
        assert_eq!(row_status, "active", "{kind}");
        let pending = state.repo.pending_withdrawals(Some(POP)).await.unwrap();
        assert_eq!(pending.len(), 1, "{kind}");
        assert_eq!(pending[0].mitigation_id, id, "{kind}");
        assert!(pending[0].speaker_delete_required, "{kind}");
    }
}

async fn assert_foreign_route_kept(speaker: &FaultyBlackholes, kind: &str) {
    let mut owners: Vec<_> = speaker
        .inner
        .list_active()
        .await
        .unwrap()
        .into_iter()
        .map(|rule| rule.owner)
        .collect();
    owners.extend(speaker.routes().await.iter().map(|r| r.owner().to_string()));
    assert_eq!(owners, ["foreign"], "{kind}");
}

/// A controller that lost the fence while its budgeted creation waited, and even
/// took it back, stores and sends nothing.
#[tokio::test]
async fn manual_creation_that_outlives_its_fence_stores_and_sends_nothing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, MANUAL_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = manual_state(&single, speaker.clone(), manual_settings());
    let app = crate::api::create_test_router(state.clone());
    for (kind, body) in [
        ("flowspec", flowspec_body("203.0.113.65")),
        ("blackhole", blackhole_body("203.0.113.66")),
    ] {
        for (phase, hold, waiting) in [
            (
                "read",
                "LOCK TABLE withdrawal_requests IN ACCESS EXCLUSIVE MODE",
                "%FROM withdrawal_requests%",
            ),
            ("admission", ADMISSION_LOCK, "%1886545528%"),
        ] {
            let mut blocker = pool.begin().await.unwrap();
            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *blocker)
                .await
                .unwrap();
            sqlx::query(hold).execute(&mut *blocker).await.unwrap();
            let mut call = std::pin::pin!(post(&app, "/v1/mitigations", body.clone()));
            tokio::select! {
                result = &mut call => panic!("{kind}/{phase}: creation never blocked: {result:?}"),
                _ = wait_on_lock(&pool, pid, MANUAL_APP, waiting) => {}
            }
            state.fence.set(false);
            state.fence.set(true);
            blocker.rollback().await.unwrap();
            let (status, answer) = tokio::time::timeout(Duration::from_secs(5), &mut call)
                .await
                .expect("creation ends after the blocker");
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{kind}/{phase}: {answer}"
            );
            wait_app_idle(&pool, MANUAL_APP).await;
            assert_eq!(table_counts(&pool).await, (0, 0, 0), "{kind}/{phase}");
            assert_eq!(speaker.all_adds(), 0, "{kind}/{phase}");
            assert!(state.mitigation_lock.try_lock().is_ok());
        }
    }
    original_pool_settings(&single).await;
    // Control: the same request in a turn that lasts is stored and sent.
    let (status, answer) = post(&app, "/v1/mitigations", flowspec_body("203.0.113.65")).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    assert_eq!(speaker.all_adds(), 1);
}

#[tokio::test]
async fn manual_creation_retirement_database_errors_name_the_mitigation_in_one_log() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (index, kind) in ["flowspec", "blackhole"].into_iter().enumerate() {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, MANUAL_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = manual_state(&single, speaker.clone(), manual_settings());
        let app = crate::api::create_test_router(state.clone());
        let host = format!("203.0.113.{}", 95 + index);
        let marker = format!("manual-retirement-driver-failure-{kind}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE FUNCTION reject_manual_retirement() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '{marker}'; END $$; \
             CREATE TRIGGER reject_manual_retirement BEFORE INSERT ON withdrawal_requests FOR EACH ROW EXECUTE FUNCTION reject_manual_retirement();"
        )))
        .execute(&pool)
        .await
        .unwrap();
        if kind == "flowspec" {
            let intent = MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: Some("owner".into()),
                service_id: None,
                pop: POP.into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("{host}/32"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 300,
                unban_hold_seconds: 0,
                reason: "foreign".into(),
            };
            let mitigation = Mitigation::from_intent(intent, host.clone(), AttackVector::UdpFlood);
            let rule = crate::domain::mitigation_rule(&mitigation)
                .unwrap()
                .with_owner("foreign");
            speaker
                .inner
                .announce_leased(&rule, 60, crate::fence::fixture::auth())
                .await
                .unwrap();
        } else {
            let foreign = crate::bgp::BlackholeRoute::new(
                format!("{host}/32").parse().unwrap(),
                "192.0.2.99".parse().unwrap(),
                vec![],
                vec![],
            )
            .unwrap()
            .with_owner("foreign");
            *speaker.before_add.lock().unwrap() = Some(foreign);
        }
        let body = if kind == "flowspec" {
            flowspec_body(&host)
        } else {
            blackhole_body(&host)
        };
        let (logs, _capture) = capture_timeouts();
        let (status, answer) = post(&app, "/v1/mitigations", body).await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{kind}: {answer}"
        );
        assert!(
            !answer.to_string().contains(&marker),
            "{kind}: driver text leaked: {answer}"
        );
        let (id, row_status) = row_for(&pool, &host).await.unwrap();
        assert_eq!(row_status, "active", "{kind}");
        assert_eq!(answer["error"], saved_error(id), "{kind}");
        let text = logs.text();
        let lines: Vec<_> = text.lines().filter(|line| line.contains(&marker)).collect();
        assert_eq!(lines.len(), 1, "{kind}: {text}");
        assert!(
            lines[0].contains(&format!("mitigation_id={id}")),
            "{kind}: missing mitigation ID: {text}"
        );
        let withdrawals: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM withdrawal_requests WHERE mitigation_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(withdrawals, 0, "{kind}");
        assert_eq!(
            actions_for(&pool, id)
                .await
                .iter()
                .filter(|action| action.as_str() == "create")
                .count(),
            1,
            "{kind}"
        );
        assert_eq!(speaker.all_adds(), 1, "{kind}");
        assert_eq!(speaker.all_deletes(), 0, "{kind}");
    }
}

#[tokio::test]
async fn manual_blackhole_post_admission_safety_read_and_audit_failures_keep_saved_row() {
    let _metrics = METRICS_TEST_LOCK.lock().await;

    // Post-admission safelist read timeout: intent stays saved, unconfirmed 202.
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, MANUAL_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = manual_state(&single, speaker.clone(), manual_settings());
        let app = crate::api::create_test_router(state.clone());
        sqlx::raw_sql(
            "CREATE FUNCTION manual_hold_commit() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN IF NEW.action = 'create' THEN
                 PERFORM pg_advisory_xact_lock(742, 21); END IF; RETURN NULL; END $$;
             CREATE CONSTRAINT TRIGGER manual_hold_commit_trigger AFTER INSERT ON audit_log
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION manual_hold_commit();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut commit_blocker = pool.begin().await.unwrap();
        let commit_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *commit_blocker)
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(742, 21)")
            .execute(&mut *commit_blocker)
            .await
            .unwrap();
        let host = "203.0.113.80";
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&app, "/v1/mitigations", blackhole_body(host)));
        let _ = commit_pid;
        tokio::select! {
            result = &mut call => panic!("admission COMMIT never blocked: {result:?}"),
            _ = lock_waiter(&pool, "COMMIT%") => {}
        }
        let mut safelist_blocker = pool.begin().await.unwrap();
        let safelist_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *safelist_blocker)
            .await
            .unwrap();
        sqlx::query("LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *safelist_blocker)
            .await
            .unwrap();
        commit_blocker.rollback().await.unwrap();
        tokio::select! {
            result = &mut call => panic!("post-admission safelist read never blocked: {result:?}"),
            _ = wait_on_lock(&pool, safelist_pid, MANUAL_APP, "%FROM safelist%") => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(5_500)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        let (status, answer) = match polled {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => panic!("post-admission safelist read outlived the budget"),
        };
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(answer["announcement_outcome"], "unconfirmed", "{answer}");
        assert!(answer.get("error").is_none(), "{answer}");
        let id: Uuid = answer["mitigation_id"].as_str().unwrap().parse().unwrap();
        assert_timeout_and_warning(
            &logs,
            "is_safelisted",
            "read",
            "client_deadline",
            "blackhole intent retained after unconfirmed announcement",
        );
        assert!(state.mitigation_lock.try_lock().is_ok());
        safelist_blocker.rollback().await.unwrap();
        wait_app_idle(&pool, MANUAL_APP).await;
        original_pool_settings(&single).await;
        let (stored_id, status) = row_for(&pool, host).await.unwrap();
        assert_eq!((stored_id, status.as_str()), (id, "active"));
        let actions = actions_for(&pool, id).await;
        assert_eq!(
            actions
                .iter()
                .filter(|action| action.as_str() == "create")
                .count(),
            1,
            "{actions:?}"
        );
        assert!(
            !actions.iter().any(|action| action == "announce"),
            "{actions:?}"
        );
        let withdrawals: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM withdrawal_requests WHERE mitigation_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(withdrawals, 0);
        assert_eq!(speaker.all_adds(), 0);
        assert_eq!(speaker.all_deletes(), 0);
    }

    // Post-add audit timeout: the accepted add and saved row stand; no announce audit.
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, MANUAL_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = manual_state(&single, speaker.clone(), manual_settings());
        let app = crate::api::create_test_router(state.clone());
        sqlx::raw_sql(
            "CREATE FUNCTION manual_hold_announce_audit() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN IF NEW.action = 'announce' THEN
                 PERFORM pg_advisory_xact_lock(742, 22); END IF; RETURN NEW; END $$;
             CREATE TRIGGER manual_hold_announce_audit_trigger BEFORE INSERT ON audit_log
               FOR EACH ROW EXECUTE FUNCTION manual_hold_announce_audit();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(742, 22)")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let host = "203.0.113.81";
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&app, "/v1/mitigations", blackhole_body(host)));
        tokio::select! {
            result = &mut call => panic!("post-add audit never blocked: {result:?}"),
            _ = wait_on_lock(&pool, pid, MANUAL_APP, "%INSERT INTO audit_log%") => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(5_500)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        let (status, answer) = match polled {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => panic!("post-add audit outlived the budget"),
        };
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        assert!(answer.get("announcement_outcome").is_none(), "{answer}");
        let id: Uuid = answer["mitigation_id"].as_str().unwrap().parse().unwrap();
        assert_timeout_and_warning(
            &logs,
            "insert_speaker_audit",
            "prepare",
            "client_deadline",
            "blackhole add accepted but audit not confirmed",
        );
        assert!(!logs.text().contains("database commit outcome unknown"));
        assert!(state.mitigation_lock.try_lock().is_ok());
        blocker.rollback().await.unwrap();
        wait_app_idle(&pool, MANUAL_APP).await;
        original_pool_settings(&single).await;
        let (stored_id, status) = row_for(&pool, host).await.unwrap();
        assert_eq!((stored_id, status.as_str()), (id, "active"));
        let actions = actions_for(&pool, id).await;
        assert_eq!(
            actions
                .iter()
                .filter(|action| action.as_str() == "create")
                .count(),
            1,
            "{actions:?}"
        );
        assert!(
            !actions.iter().any(|action| action == "announce"),
            "{actions:?}"
        );
        assert_eq!(speaker.all_adds(), 1);
        assert_eq!(speaker.all_deletes(), 0);
    }
}

#[tokio::test]
async fn manual_blackhole_reserve_lets_the_post_add_audit_finish() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, MANUAL_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = manual_state(&single, speaker.clone(), manual_settings());
    let app = crate::api::create_test_router(state.clone());
    sqlx::raw_sql(
        "CREATE FUNCTION manual_hold_announce_audit_reserve() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF NEW.action = 'announce' THEN
             PERFORM pg_advisory_xact_lock(742, 24); END IF; RETURN NEW; END $$;
         CREATE TRIGGER manual_hold_announce_audit_reserve_trigger BEFORE INSERT ON audit_log
           FOR EACH ROW EXECUTE FUNCTION manual_hold_announce_audit_reserve();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut admission_blocker = pool.begin().await.unwrap();
    let admission_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *admission_blocker)
        .await
        .unwrap();
    sqlx::query(ADMISSION_LOCK)
        .execute(&mut *admission_blocker)
        .await
        .unwrap();
    let mut audit_blocker = pool.begin().await.unwrap();
    let audit_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *audit_blocker)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(742, 24)")
        .execute(&mut *audit_blocker)
        .await
        .unwrap();
    let host = "203.0.113.82";
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&app, "/v1/mitigations", blackhole_body(host)));
    tokio::select! {
        result = &mut call => panic!("admission never blocked: {result:?}"),
        _ = wait_on_lock(&pool, admission_pid, MANUAL_APP, "%1886545528%") => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(3_300)).await;
    assert!(
        futures_util::poll!(&mut call).is_pending(),
        "blackhole admission preparation spent its reserved second"
    );
    tokio::time::resume();
    admission_blocker.rollback().await.unwrap();
    tokio::select! {
        result = &mut call => panic!("post-add audit never blocked: {result:?}"),
        _ = wait_on_lock(&pool, audit_pid, MANUAL_APP, "%INSERT INTO audit_log%") => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(800)).await;
    assert!(
        futures_util::poll!(&mut call).is_pending(),
        "audit expired while using the reserved second"
    );
    tokio::time::resume();
    audit_blocker.rollback().await.unwrap();
    let (status, answer) = tokio::time::timeout(Duration::from_secs(5), &mut call)
        .await
        .expect("audit finishes after blocker release");
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let id: Uuid = answer["mitigation_id"].as_str().unwrap().parse().unwrap();
    assert!(
        !logs
            .text()
            .contains("database work timed out before commit")
    );
    assert!(!logs.text().contains("database commit outcome unknown"));
    wait_app_idle(&pool, MANUAL_APP).await;
    original_pool_settings(&single).await;
    let actions = actions_for(&pool, id).await;
    assert_eq!(
        actions
            .iter()
            .filter(|action| action.as_str() == "create")
            .count(),
        1,
        "{actions:?}"
    );
    assert_eq!(
        actions
            .iter()
            .filter(|action| action.as_str() == "announce")
            .count(),
        1,
        "{actions:?}"
    );
    assert_eq!(speaker.all_adds(), 1);
}

#[tokio::test]
async fn manual_admission_commit_outlives_budget_and_a_lost_reply_is_unknown() {
    let _metrics = METRICS_TEST_LOCK.lock().await;

    // COMMIT held past the budget is not canceled and is acknowledged once.
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, MANUAL_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = manual_state(&single, speaker.clone(), manual_settings());
        let app = crate::api::create_test_router(state.clone());
        sqlx::raw_sql(
            "CREATE FUNCTION manual_hold_admission_commit() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN IF NEW.action = 'create' THEN
                 PERFORM pg_advisory_xact_lock(742, 31); END IF; RETURN NULL; END $$;
             CREATE CONSTRAINT TRIGGER manual_hold_admission_commit_trigger AFTER INSERT ON audit_log
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION manual_hold_admission_commit();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut barrier = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(742, 31)")
            .execute(&mut *barrier)
            .await
            .unwrap();
        let host = "203.0.113.70";
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&app, "/v1/mitigations", flowspec_body(host)));
        tokio::select! {
            result = &mut call => panic!("admission COMMIT never waited: {result:?}"),
            _ = lock_waiter(&pool, "COMMIT%") => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(6)).await;
        let early = futures_util::poll!(&mut call);
        tokio::time::resume();
        assert!(early.is_pending(), "COMMIT was canceled: {early:?}");
        barrier.rollback().await.unwrap();
        let (status, answer) = tokio::time::timeout(Duration::from_secs(5), &mut call)
            .await
            .expect("delayed COMMIT acknowledged");
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        let text = logs.text();
        assert!(
            !text.contains("database work timed out before commit"),
            "{text}"
        );
        assert!(!text.contains("database commit outcome unknown"), "{text}");
        wait_app_idle(&pool, MANUAL_APP).await;
        original_pool_settings(&single).await;
        let (id, status) = row_for(&pool, host).await.unwrap();
        assert_eq!(status, "active");
        assert!(
            actions_for(&pool, id)
                .await
                .iter()
                .any(|action| action == "create")
        );
    }

    // A lost reply after the COMMIT landed leaves the row durable and logs unknown.
    {
        let (_container, pool) = postgres().await;
        configure_synchronous_standby(
            &pool,
            "ALTER SYSTEM SET synchronous_standby_names = 'prefixd_missing_standby'",
            "prefixd_missing_standby",
        )
        .await;
        let single = lifecycle_pool(&pool, MANUAL_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = manual_state(&single, speaker.clone(), manual_settings());
        let app = crate::api::create_test_router(state.clone());
        let host = "203.0.113.72";
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&app, "/v1/mitigations", flowspec_body(host)));
        let pid = tokio::select! {
            result = &mut call => panic!("COMMIT never waited for SyncRep: {result:?}"),
            pid = wait_sync_rep(&pool, MANUAL_APP) => pid,
        };
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(6)).await;
        let early = futures_util::poll!(&mut call);
        tokio::time::resume();
        assert!(early.is_pending(), "COMMIT was canceled: {early:?}");
        let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(terminated);
        let (status, answer) = tokio::time::timeout(Duration::from_secs(5), &mut call)
            .await
            .expect("terminated COMMIT returns");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{answer}");
        assert_eq!(answer["error"], public_database_error(), "{answer}");
        assert!(!answer.to_string().contains("database error"), "{answer}");
        wait_backend_gone(&pool, pid).await;
        let (id, status) = row_for(&pool, host).await.unwrap();
        assert_eq!(status, "active");
        let text = logs.text();
        assert_eq!(
            text.lines()
                .filter(|line| line.contains("database request failed"))
                .count(),
            1,
            "{text}"
        );
        let unknown: Vec<_> = text
            .lines()
            .filter(|line| line.contains("database commit outcome unknown"))
            .collect();
        assert_eq!(unknown.len(), 1, "{text}");
        assert!(
            unknown[0].contains("operation=\"admit_mitigation\""),
            "{text}"
        );
        assert!(unknown[0].contains("phase=\"commit\""), "{text}");
        assert!(
            unknown[0].contains(&format!("mitigation_id={id}")),
            "{text}"
        );
        assert!(
            !text.contains("database work timed out before commit"),
            "{text}"
        );
        assert!(
            actions_for(&pool, id)
                .await
                .iter()
                .any(|action| action == "create")
        );
        configure_synchronous_standby(&pool, "ALTER SYSTEM RESET synchronous_standby_names", "")
            .await;
        original_pool_settings(&single).await;
    }

    // A lost reply for a rolled-back COMMIT leaves no row or audit.
    {
        let (_container, pool) = postgres().await;
        let single = lifecycle_pool(&pool, MANUAL_APP).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let state = manual_state(&single, speaker.clone(), manual_settings());
        let app = crate::api::create_test_router(state.clone());
        sqlx::raw_sql(
            "CREATE FUNCTION manual_hold_rolled_back_commit() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN IF NEW.action = 'create' THEN
                 PERFORM pg_advisory_xact_lock(742, 32); END IF; RETURN NULL; END $$;
             CREATE CONSTRAINT TRIGGER manual_hold_rolled_back_commit_trigger AFTER INSERT ON audit_log
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION manual_hold_rolled_back_commit();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut barrier = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(742, 32)")
            .execute(&mut *barrier)
            .await
            .unwrap();
        let host = "203.0.113.73";
        let (logs, _capture) = capture_timeouts();
        let mut call = std::pin::pin!(post(&app, "/v1/mitigations", flowspec_body(host)));
        let pid = tokio::select! {
            result = &mut call => panic!("COMMIT never waited: {result:?}"),
            pid = lock_waiter(&pool, "COMMIT%") => pid,
        };
        let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(terminated);
        let (status, answer) = tokio::time::timeout(Duration::from_secs(5), &mut call)
            .await
            .expect("terminated COMMIT returns");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{answer}");
        assert_eq!(answer["error"], public_database_error(), "{answer}");
        wait_backend_gone(&pool, pid).await;
        barrier.rollback().await.unwrap();
        let text = logs.text();
        assert_eq!(
            text.lines()
                .filter(|line| line.contains("database request failed"))
                .count(),
            1,
            "{text}"
        );
        assert_eq!(
            text.lines()
                .filter(|line| line.contains("database commit outcome unknown"))
                .count(),
            1,
            "{text}"
        );
        assert!(row_for(&pool, host).await.is_none());
        let audits: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'create'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(audits, 0);
    }
}

#[tokio::test]
async fn detector_and_preview_keep_their_own_lifetimes() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, MANUAL_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let playbooks = Playbooks::from_yaml(
        "playbooks:\n  - name: discard_udp\n    match:\n      vector: udp_flood\n    steps:\n      - action: discard\n        ttl_seconds: 300\n",
    )
    .unwrap();
    let state = AppState::new(
        manual_settings(),
        manual_inventory(),
        playbooks,
        Arc::new(Repository::new(single.clone())),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let app = crate::api::create_test_router(state.clone());

    // Detector creation is unbudgeted: a read blocked past five seconds still succeeds.
    {
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::query("LOCK TABLE withdrawal_requests IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let event = json!({
            "event_id": "manual-budget-detector",
            "timestamp": chrono::Utc::now(),
            "source": "manual-budget-test",
            "victim_ip": "203.0.113.90",
            "vector": "udp_flood",
            "pps": 50000,
            "top_dst_ports": [53],
            "confidence": 0.9
        });
        let mut call = std::pin::pin!(post(&app, "/v1/events", event));
        tokio::select! {
            result = &mut call => panic!("detector read never blocked: {result:?}"),
            _ = wait_on_lock(&pool, pid, MANUAL_APP, "%FROM withdrawal_requests%") => {}
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(6)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        assert!(
            polled.is_pending(),
            "detector admission must not receive the lifecycle budget: {polled:?}"
        );
        blocker.rollback().await.unwrap();
        let (status, answer) = tokio::time::timeout(Duration::from_secs(5), &mut call)
            .await
            .expect("detector finishes after blocker release");
        assert!(status.is_success(), "{answer}");
        assert!(answer["mitigation_id"].is_string(), "{answer}");
        wait_app_idle(&pool, MANUAL_APP).await;
        assert_eq!(speaker.all_adds(), 1);
    }

    // Preview keeps its own five-second absolute deadline, not this budget.
    {
        let before = table_counts(&pool).await;
        let adds = speaker.all_adds();
        let mut blocker = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
        sqlx::query("LOCK TABLE withdrawal_requests IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let body = flowspec_body("203.0.113.91");
        let mut call = std::pin::pin!(post(&app, "/v1/mitigations/preview", body));
        tokio::select! {
            result = &mut call => panic!("preview read never blocked: {result:?}"),
            _ = wait_on_lock(&pool, pid, MANUAL_APP, "%FROM withdrawal_requests%") => {}
        }
        assert!(
            state.mitigation_lock.try_lock().is_ok(),
            "preview must not hold the lifecycle mutex"
        );
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(4_100)).await;
        assert!(
            futures_util::poll!(&mut call).is_pending(),
            "preview received a lifecycle reserve"
        );
        tokio::time::advance(Duration::from_millis(1_000)).await;
        let polled = futures_util::poll!(&mut call);
        tokio::time::resume();
        let (status, answer) = match polled {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => panic!("preview outlived its own deadline"),
        };
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
        assert_eq!(answer["outcome"], "unavailable", "{answer}");
        assert_eq!(answer["failed_check"], "timeout", "{answer}");
        assert_eq!(
            answer["reason"],
            "Admission check timed out after five seconds. No intent was saved; retry the check."
        );
        blocker.rollback().await.unwrap();
        wait_app_idle(&pool, MANUAL_APP).await;
        original_pool_settings(&single).await;
        assert_eq!(table_counts(&pool).await, before);
        assert_eq!(speaker.all_adds(), adds);
        assert!(state.mitigation_lock.try_lock().is_ok());
    }
}

#[tokio::test]
async fn manual_storage_timeout_during_guardrail_reads_is_not_a_guardrail_refusal() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, MANUAL_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = manual_state(&single, speaker.clone(), manual_settings());
    let app = crate::api::create_test_router(state.clone());
    let baseline = GUARDRAIL_REJECTIONS.with_label_values(&["unknown"]).get();
    let before = table_counts(&pool).await;
    let mut blocker = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("LOCK TABLE scrubber_diversions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&app, "/v1/mitigations", flowspec_body("203.0.113.55")));
    tokio::select! {
        result = &mut call => panic!("guardrail count read never blocked: {result:?}"),
        _ = wait_on_lock(&pool, pid, MANUAL_APP, "%scrubber_diversions%") => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(5_500)).await;
    let polled = futures_util::poll!(&mut call);
    tokio::time::resume();
    let (status, answer) = match polled {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("guardrail count read outlived the budget"),
    };
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{answer}");
    assert_eq!(answer["error"], public_database_error(), "{answer}");
    assert!(
        !answer["error"].as_str().unwrap().contains("quota"),
        "{answer}"
    );
    assert_timeout(
        &logs,
        "count_active_flowspec_by_customer",
        "read",
        "client_deadline",
    );
    assert_eq!(
        GUARDRAIL_REJECTIONS.with_label_values(&["unknown"]).get(),
        baseline,
        "a storage timeout must not increment guardrail refusals"
    );
    assert_eq!(table_counts(&pool).await, before);
    assert_eq!(speaker.all_adds(), 0);
    assert!(state.mitigation_lock.try_lock().is_ok());
    blocker.rollback().await.unwrap();
    wait_app_idle(&pool, MANUAL_APP).await;
    original_pool_settings(&single).await;
}

#[tokio::test]
async fn manual_routes_use_the_shared_database_error_answer_and_log_once() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let single = lifecycle_pool(&pool, MANUAL_APP).await;
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = manual_state(&single, speaker.clone(), manual_settings());
    let app = crate::api::create_test_router(state.clone());
    let (logs, _capture) = capture_timeouts();
    let cases = [
        ("flowspec", "/v1/mitigations", flowspec_body("203.0.113.90")),
        (
            "vpn",
            "/v1/vpn/mitigations",
            json!({"scope": "TRANSIT", "rule": flowspec_body("203.0.113.91")}),
        ),
        (
            "source-only",
            "/v1/vpn/source-rules",
            json!({
                "scope": "TRANSIT",
                "src_prefix": "198.51.100.91/32",
                "protocol": "any",
                "action": "discard",
                "ttl_seconds": 30,
                "reason": "shared database error",
                "confirm_destination_any": true
            }),
        ),
        (
            "blackhole",
            "/v1/mitigations",
            blackhole_body("203.0.113.92"),
        ),
    ];
    for (kind, path, body) in cases {
        let marker = format!("manual-driver-failure-{kind}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE OR REPLACE FUNCTION reject_manual_creation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '{marker}'; END $$; \
             DROP TRIGGER IF EXISTS reject_manual_creation ON mitigations; \
             CREATE TRIGGER reject_manual_creation BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION reject_manual_creation();"
        )))
        .execute(&pool)
        .await
        .unwrap();
        let before_adds = speaker.all_adds();
        let (status, answer) = post(&app, path, body).await;
        sqlx::raw_sql("DROP TRIGGER reject_manual_creation ON mitigations")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{kind}: {answer}"
        );
        assert_eq!(answer["error"], public_database_error(), "{kind}: {answer}");
        assert!(
            !answer.to_string().contains(&marker),
            "{kind}: driver text leaked: {answer}"
        );
        assert!(
            !answer["error"]
                .as_str()
                .unwrap()
                .starts_with("internal error:"),
            "{kind}: wrapped database error: {answer}"
        );
        let text = logs.text();
        let matching: Vec<_> = text.lines().filter(|line| line.contains(&marker)).collect();
        assert_eq!(matching.len(), 1, "{kind}: {text}");
        assert!(
            matching[0].contains("database request failed"),
            "{kind}: {matching:?}"
        );
        assert_eq!(speaker.all_adds(), before_adds, "{kind}: unexpected add");
        assert_eq!(table_counts(&pool).await, (0, 0, 0), "{kind}");
    }
    original_pool_settings(&single).await;
}
