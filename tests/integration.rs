#![forbid(unsafe_code)]
#![allow(
    clippy::field_reassign_with_default,
    reason = "Exercise individual settings without duplicating fixture defaults in each test"
)]

#[path = "common/authority.rs"]
mod authority;
#[path = "common/log_capture.rs"]
mod log_capture;
#[path = "common/reload.rs"]
mod reload;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use prefixd::bgp::{FlowSpecReader, FlowSpecWriter, PeerObserver};
use std::sync::Arc;
use tower::ServiceExt;

use prefixd::AppState;
use prefixd::api::create_test_router;
use prefixd::bgp::MockAnnouncer;
use prefixd::config::{
    AllowedPorts, Asset, AuthConfig, AuthMode, BgpConfig, BgpMode, Customer, GuardrailsConfig,
    HttpConfig, Inventory, ObservabilityConfig, Playbook, PlaybookAction, PlaybookMatch,
    PlaybookStep, Playbooks, QuotasConfig, RateLimitConfig, SafelistConfig, Service, Settings,
    ShutdownConfig, StorageConfig, TimersConfig,
};
use prefixd::db::{MockRepository, RepositoryTrait};
use prefixd::domain::{AttackVector, OperatorRole, TokenScope};

struct RecoveringWithdrawal {
    inner: MockAnnouncer,
    failing: std::sync::atomic::AtomicBool,
}

impl prefixd::bgp::FlowSpecAnnouncer for RecoveringWithdrawal {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn prefixd::bgp::FlowSpecReader> {
        Some(self)
    }
    fn peer_observer(&self) -> Option<&dyn prefixd::bgp::PeerObserver> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecWriter for RecoveringWithdrawal {
    async fn announce(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<()> {
        self.inner.announce(rule, auth).await
    }
    async fn withdraw(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        turn: &prefixd::fence::Turn,
    ) -> prefixd::error::Result<()> {
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            self.inner.withdraw(rule, turn).await?;
            return Err(prefixd::error::PrefixdError::BgpWithdrawalFailed(
                "temporary".into(),
            ));
        }
        self.inner.withdraw(rule, turn).await
    }
}
#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecReader for RecoveringWithdrawal {
    async fn list_active(&self) -> prefixd::error::Result<Vec<prefixd::domain::FlowSpecRule>> {
        self.inner.list_active().await
    }
}
#[async_trait::async_trait]
impl prefixd::bgp::PeerObserver for RecoveringWithdrawal {
    async fn session_status(&self) -> prefixd::error::Result<Vec<prefixd::bgp::PeerStatus>> {
        self.inner.session_status().await
    }
}

/// A speaker that admits and announces rules but fails every withdrawal, so a
/// mixed adapter batch can keep a retryable sibling beside an awaiting item.
struct FailingWithdrawals {
    inner: MockAnnouncer,
}

impl prefixd::bgp::FlowSpecAnnouncer for FailingWithdrawals {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecWriter for FailingWithdrawals {
    async fn announce(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<()> {
        self.inner.announce(rule, auth).await
    }
    async fn withdraw(
        &self,
        _: &prefixd::domain::FlowSpecRule,
        _: &prefixd::fence::Turn,
    ) -> prefixd::error::Result<()> {
        Err(prefixd::error::PrefixdError::BgpWithdrawalFailed(
            "seeded withdrawal failure".into(),
        ))
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecReader for FailingWithdrawals {
    async fn list_active(&self) -> prefixd::error::Result<Vec<prefixd::domain::FlowSpecRule>> {
        self.inner.list_active().await
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::PeerObserver for FailingWithdrawals {
    async fn session_status(&self) -> prefixd::error::Result<Vec<prefixd::bgp::PeerStatus>> {
        self.inner.session_status().await
    }
}

#[tokio::test]
async fn test_ambiguous_withdrawals_retry_without_reannouncement_or_consuming_new_event() {
    use prefixd::domain::MitigationStatus;
    use prefixd::scheduler::ReconciliationLoop;
    use std::sync::atomic::Ordering::SeqCst;

    for path_kind in ["bulk", "detector", "single", "expiry"] {
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(RecoveringWithdrawal {
            inner: MockAnnouncer::new(),
            failing: std::sync::atomic::AtomicBool::new(true),
        });
        let mut settings = test_settings();
        settings.mode = prefixd::config::OperationMode::Enforced;
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        let mut updates = state.ws_broadcast.subscribe();
        let app = create_test_router(state.clone());
        let event = serde_json::json!({
            "event_id": "retry-test", "timestamp": jiff::Timestamp::now(), "source": "test",
            "victim_ip": "203.0.113.10", "vector": "udp_flood", "pps": 50000,
            "top_dst_ports": [53], "confidence": 0.9,
        });
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(event.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let id: uuid::Uuid = json["mitigation_id"].as_str().unwrap().parse().unwrap();
        while updates.try_recv().is_ok() {}
        if path_kind == "expiry" {
            let mut mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
            mitigation.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
            repo.update_mitigation(&mitigation).await.unwrap();
            prefixd::domain::request_withdrawal(
                repo.as_ref(),
                &mitigation,
                true,
                "system",
                "scheduler",
                "TTL expired".into(),
                true,
                None,
            )
            .await
            .unwrap();
        }
        let mut unban = event.clone();
        unban["action"] = "unban".into();
        let (path, payload) = match path_kind {
            "bulk" => (
                "/v1/mitigations/withdraw".into(),
                serde_json::json!({"mitigation_ids": [id], "operator_id": "forged", "reason": "retry test"}),
            ),
            "single" | "expiry" => (
                format!("/v1/mitigations/{id}/withdraw"),
                serde_json::json!({"operator_id": "forged", "reason": "retry test"}),
            ),
            _ => ("/v1/events".into(), unban),
        };
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path.clone())
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        if path_kind == "bulk" {
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["pending"], 1);
            assert_eq!(json["failed"], 0);
            assert_eq!(json["results"][0]["status"], "pending");
        } else if path_kind == "detector" {
            // The detector retries a 503; its intent is pending.
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        } else {
            assert_eq!(response.status(), StatusCode::ACCEPTED);
        }
        assert_eq!(
            repo.get_mitigation(id).await.unwrap().unwrap().status,
            MitigationStatus::Active
        );
        assert_eq!(
            speaker.inner.announced_count().await,
            usize::from(path_kind == "expiry")
        );
        assert!(updates.try_recv().is_err());
        let pending = repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].actor,
            if path_kind == "detector" {
                // Auth mode none: the anonymous Admin claimed the source.
                "anonymous"
            } else if path_kind == "expiry" {
                "scheduler"
            } else {
                "anonymous"
            }
        );

        // A controller tick occurs before any caller retries the withdrawal.
        let reconciler =
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, authority::fence())
                .with_app_state(state.clone())
                .with_ws_broadcast(state.ws_broadcast.clone());
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.inner.announced_count().await, 0);
        assert!(updates.try_recv().is_err());
        let mut retry_event = event.clone();
        retry_event["event_id"] = "new-attack-during-delete".into();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(retry_event.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            repo.find_ban_event_by_external_id("test", "new-attack-during-delete")
                .await
                .unwrap()
                .is_none()
        );
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/mitigations")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "victim_ip": "203.0.113.10", "protocol": "udp", "dst_ports": [53],
                            "action": "discard", "ttl_seconds": 60, "reason": "manual retry"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        speaker.failing.store(false, SeqCst);
        if path_kind == "expiry" {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header("content-type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED);
        }
        reconciler.reconcile().await.unwrap();
        assert_eq!(
            repo.get_mitigation(id).await.unwrap().unwrap().status,
            if path_kind == "expiry" {
                MitigationStatus::Expired
            } else {
                MitigationStatus::Withdrawn
            }
        );
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        let notification = updates.try_recv().unwrap();
        if path_kind == "expiry" {
            assert!(
                matches!(notification, prefixd::ws::WsMessage::MitigationExpired { mitigation_id } if mitigation_id == id.to_string())
            );
        } else {
            assert!(
                matches!(notification, prefixd::ws::WsMessage::MitigationWithdrawn { mitigation_id } if mitigation_id == id.to_string())
            );
        }
        let audit = repo
            .list_audit(&prefixd::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let audit: Vec<_> = audit
            .iter()
            .filter(|entry| {
                entry.action
                    == if path_kind == "expiry" {
                        "expire"
                    } else {
                        "withdraw"
                    }
            })
            .collect();
        assert_eq!(audit.len(), 1);
        assert_eq!(
            audit[0].actor_id.as_deref(),
            Some(pending[0].actor.as_str())
        );
        assert_eq!(audit[0].details["reason"], pending[0].reason);
        reconciler.reconcile().await.unwrap();
        assert!(updates.try_recv().is_err());
    }
}

#[tokio::test]
async fn test_repair_yields_to_operator_and_rechecks_stale_candidate() {
    use prefixd::{
        bgp::{FlowSpecAnnouncer, PeerStatus},
        domain::{
            ActionParams, ActionType, FlowSpecRule, MatchCriteria, Mitigation, MitigationIntent,
        },
        error::Result,
    };
    struct GatedRepair {
        inner: MockAnnouncer,
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
        repairs: std::sync::Mutex<Vec<String>>,
    }
    impl FlowSpecAnnouncer for GatedRepair {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn reader(&self) -> Option<&dyn FlowSpecReader> {
            Some(self)
        }
        fn peer_observer(&self) -> Option<&dyn PeerObserver> {
            Some(self)
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for GatedRepair {
        async fn announce(
            &self,
            rule: &FlowSpecRule,
            auth: prefixd::bgp::AddAuth<'_>,
        ) -> Result<()> {
            self.repairs
                .lock()
                .unwrap()
                .push(rule.nlri.dst_prefix.clone());
            self.started.notify_one();
            self.release.notified().await;
            self.inner.announce(rule, auth).await
        }
        async fn withdraw(&self, rule: &FlowSpecRule, turn: &prefixd::fence::Turn) -> Result<()> {
            self.inner.withdraw(rule, turn).await
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecReader for GatedRepair {
        async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
            self.inner.list_active().await
        }
    }
    #[async_trait::async_trait]
    impl PeerObserver for GatedRepair {
        async fn session_status(&self) -> Result<Vec<PeerStatus>> {
            Ok(vec![])
        }
    }
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(GatedRepair {
        inner: MockAnnouncer::new(),
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        repairs: std::sync::Mutex::new(vec![]),
    });
    let mut targets = vec![];
    for suffix in [10, 11, 12] {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "test1".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("203.0.113.{suffix}/32"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 600,
                reason: "test".into(),

                unban_hold_seconds: 0,
            },
            format!("203.0.113.{suffix}"),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        repo.insert_mitigation(&mitigation).await.unwrap();
        targets.push(mitigation);
    }
    let mut settings = test_settings();
    settings.mode = prefixd::config::OperationMode::Enforced;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state.clone());
    let reconciler = prefixd::scheduler::ReconciliationLoop::new(
        repo.clone(),
        speaker.clone(),
        30,
        false,
        authority::fence(),
    )
    .with_app_state(state);
    let task = tokio::spawn(async move { reconciler.reconcile().await });
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        speaker.started.notified(),
    )
    .await
    .unwrap();
    let mut withdrawal = Box::pin(
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/v1/mitigations/{}/withdraw",
                    targets[1].mitigation_id
                ))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"operator intervenes"}"#))
                .unwrap(),
        ),
    );
    // Poll once while the first repair owns the mutex, deterministically queueing the operator.
    assert!(futures_util::poll!(&mut withdrawal).is_pending());
    speaker.release.notify_one();
    let response = tokio::time::timeout(std::time::Duration::from_secs(2), withdrawal)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        speaker.started.notified(),
    )
    .await
    .unwrap();
    assert_eq!(
        *speaker.repairs.lock().unwrap(),
        ["203.0.113.12/32", "203.0.113.10/32"]
    );
    speaker.release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        repo.get_mitigation(targets[1].mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        prefixd::domain::MitigationStatus::Withdrawn
    );
}

async fn login_set_cookie(secure_cookies: Option<bool>) -> String {
    use argon2::{Argon2, PasswordHasher};
    let repo = Arc::new(MockRepository::new());
    let hash = Argon2::default()
        .hash_password_with_salt(b"cookie-test-password", b"cookie-attribute-test")
        .unwrap()
        .to_string();
    repo.create_operator(
        "cookie-checker",
        &hash,
        prefixd::domain::OperatorRole::Viewer,
        None,
        &prefixd::domain::AccessWriter::LocalCli,
    )
    .await
    .unwrap();
    let mut settings = test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    settings.http.secure_cookies = secure_cookies;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let response = create_test_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"username":"cookie-checker","password":"cookie-test-password"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn test_login_cookie_is_secure_by_default_and_explicit_false_omits_secure() {
    let cookie = login_set_cookie(None).await;
    let attributes: Vec<&str> = cookie.split(';').skip(1).map(str::trim).collect();
    for expected in [
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=604800",
    ] {
        assert!(
            attributes.contains(&expected),
            "{expected} missing: {cookie}"
        );
    }

    let cookie = login_set_cookie(Some(false)).await;
    let attributes: Vec<&str> = cookie.split(';').skip(1).map(str::trim).collect();
    assert!(!attributes.contains(&"Secure"), "Secure present: {cookie}");
    assert!(attributes.contains(&"HttpOnly"), "{cookie}");
}

#[tokio::test]
async fn test_authenticated_single_and_bulk_withdrawals_record_session_actor() {
    use argon2::{Argon2, PasswordHasher};
    use prefixd::domain::{
        ActionParams, ActionType, MatchCriteria, Mitigation, MitigationIntent, OperatorRole,
        mitigation_rule,
    };
    let repo = Arc::new(MockRepository::new());
    let salt = b"withdrawal-audit-test";
    let hash = Argon2::default()
        .hash_password_with_salt(b"audit-test-password", salt)
        .unwrap()
        .to_string();
    repo.create_operator(
        "withdraw-auditor",
        &hash,
        OperatorRole::Operator,
        None,
        &prefixd::domain::AccessWriter::LocalCli,
    )
    .await
    .unwrap();
    let speaker = Arc::new(MockAnnouncer::new());
    let mut targets = vec![];
    for suffix in [10, 11] {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "test1".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("203.0.113.{suffix}/32"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 600,
                reason: "test".into(),

                unban_hold_seconds: 0,
            },
            format!("203.0.113.{suffix}"),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        repo.insert_mitigation(&mitigation).await.unwrap();
        prefixd::bgp::FlowSpecWriter::announce(
            speaker.as_ref(),
            &mitigation_rule(&mitigation).unwrap(),
            authority::auth(),
        )
        .await
        .unwrap();
        targets.push(mitigation);
    }
    let mut settings = test_settings();
    settings.mode = prefixd::config::OperationMode::Enforced;
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        speaker,
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"username":"withdraw-auditor","password":"audit-test-password"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let first_path = format!("/v1/mitigations/{}/withdraw", targets[0].mitigation_id);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&first_path)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"no session"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    for (path, payload) in [
        (
            first_path,
            serde_json::json!({"operator_id":"forged-admin", "reason":"single reason"}),
        ),
        (
            "/v1/mitigations/withdraw".into(),
            serde_json::json!({"mitigation_ids":[targets[1].mitigation_id], "operator_id":"forged-admin", "reason":"bulk reason"}),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("cookie", &cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let audit = repo
        .list_audit(&prefixd::db::ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let audit: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "withdraw")
        .collect();
    assert_eq!(audit.len(), 2);
    for (target, reason) in targets.iter().zip(["single reason", "bulk reason"]) {
        assert_eq!(
            repo.get_mitigation(target.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            prefixd::domain::MitigationStatus::Withdrawn
        );
        let entry = audit
            .iter()
            .find(|entry| {
                entry.target_id.as_deref() == Some(target.mitigation_id.to_string().as_str())
            })
            .unwrap();
        assert!(matches!(
            entry.actor_type,
            prefixd::observability::ActorType::Operator
        ));
        assert_eq!(entry.actor_id.as_deref(), Some("withdraw-auditor"));
        assert_eq!(
            entry.details["reason"],
            format!("withdraw-auditor: {reason}")
        );
    }
}

#[tokio::test]
async fn test_foreign_pop_cannot_delete_local_rule_or_receive_local_repair() {
    use prefixd::{
        domain::{
            ActionParams, ActionType, AttackEvent, AttackEventInput, MatchCriteria, Mitigation,
            MitigationIntent, MitigationStatus, mitigation_rule,
        },
        scheduler::ReconciliationLoop,
    };
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let event_json = serde_json::json!({"event_id":"foreign-pop", "timestamp":jiff::Timestamp::now(), "source":"test", "victim_ip":"203.0.113.10", "vector":"udp_flood", "pps":50000, "top_dst_ports":[53]});
    let event = AttackEvent::from_input(
        serde_json::from_value::<AttackEventInput>(event_json.clone()).unwrap(),
    );
    repo.insert_event(&event).await.unwrap();
    let mut local = Mitigation::from_intent(
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test1".into(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.10/32".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 600,
            reason: "local".into(),

            unban_hold_seconds: 0,
        },
        "203.0.113.10".into(),
        AttackVector::UdpFlood,
    );
    local.activate();
    repo.insert_mitigation(&local).await.unwrap();
    speaker
        .announce(&mitigation_rule(&local).unwrap(), authority::auth())
        .await
        .unwrap();
    let mut foreign = local.clone();
    foreign.mitigation_id = uuid::Uuid::new_v4();
    foreign.pop = "other-pop".into();
    foreign.triggering_event_id = event.event_id;
    foreign.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
    repo.insert_mitigation(&foreign).await.unwrap();
    let mut missing_foreign = foreign.clone();
    missing_foreign.mitigation_id = uuid::Uuid::new_v4();
    missing_foreign.match_criteria.dst_prefix = "203.0.113.99/32".into();
    missing_foreign.scope_hash = missing_foreign.match_criteria.compute_scope_hash();
    missing_foreign.expires_at = local.expires_at;
    repo.insert_mitigation(&missing_foreign).await.unwrap();
    let mut settings = test_settings();
    settings.mode = prefixd::config::OperationMode::Enforced;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state.clone());
    let mut unban = event_json;
    unban["action"] = "unban".into();
    // A detector unban looks only at this POP's mitigations, so the foreign
    // rule is not even a candidate: nothing to withdraw, not a conflict.
    for (path, payload, bulk, expected) in [
        (
            format!("/v1/mitigations/{}/withdraw", foreign.mitigation_id),
            serde_json::json!({"reason":"wrong controller"}),
            false,
            StatusCode::CONFLICT,
        ),
        (
            "/v1/mitigations/withdraw".into(),
            serde_json::json!({"mitigation_ids":[foreign.mitigation_id], "reason":"wrong controller"}),
            true,
            StatusCode::OK,
        ),
        ("/v1/events".into(), unban, false, StatusCode::ACCEPTED),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        if bulk {
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let response: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(response["failed"], 1);
            assert_eq!(response["results"][0]["code"], "conflict_wrong_pop");
            assert_eq!(response["results"][0]["status"], "not_saved");
        }
        assert_eq!(speaker.announced_count().await, 1);
        assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
        assert_eq!(
            repo.get_mitigation(foreign.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
    }
    let pending_foreign = prefixd::domain::request_withdrawal(
        repo.as_ref(),
        &foreign,
        false,
        "operator",
        "remote-operator",
        "remote cleanup".into(),
        true,
        None,
    )
    .await
    .unwrap();
    ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, authority::fence())
        .with_app_state(state)
        .reconcile()
        .await
        .unwrap();
    assert_eq!(speaker.announced_count().await, 1);
    let pending = repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].operation_id, pending_foreign.operation_id);
    assert_eq!(
        repo.get_mitigation(foreign.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Active
    );
}

#[tokio::test]
async fn test_disjoint_detector_ports_reject_without_mutating_mitigations_or_speaker() {
    use prefixd::domain::{ActionParams, ActionType, MatchCriteria, Mitigation, MitigationIntent};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    #[derive(Default)]
    struct MutationCounter {
        announces: AtomicUsize,
        withdraws: AtomicUsize,
    }

    impl prefixd::bgp::FlowSpecAnnouncer for MutationCounter {
        fn backend(&self) -> &'static str {
            "mock"
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for MutationCounter {
        async fn announce(
            &self,
            _: &prefixd::domain::FlowSpecRule,
            _auth: prefixd::bgp::AddAuth<'_>,
        ) -> prefixd::error::Result<()> {
            self.announces.fetch_add(1, SeqCst);
            Ok(())
        }

        async fn withdraw(
            &self,
            _: &prefixd::domain::FlowSpecRule,
            _turn: &prefixd::fence::Turn,
        ) -> prefixd::error::Result<()> {
            self.withdraws.fetch_add(1, SeqCst);
            Ok(())
        }
    }

    for vector in [
        AttackVector::UdpFlood,
        AttackVector::SynFlood,
        AttackVector::AckFlood,
    ] {
        for correlation in [false, true] {
            for seed_ports in [None, Some(vec![53]), Some(vec![])] {
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(MutationCounter::default());
                if let Some(ports) = seed_ports {
                    let mut existing = Mitigation::from_intent(
                        MitigationIntent {
                            event_id: uuid::Uuid::new_v4(),
                            customer_id: Some("cust_test".into()),
                            service_id: Some("svc_dns".into()),
                            pop: "test1".into(),
                            match_criteria: MatchCriteria {
                                dst_prefix: "203.0.113.10/32".into(),
                                protocol: Some(if vector == AttackVector::UdpFlood {
                                    17
                                } else {
                                    6
                                }),
                                dst_ports: ports,
                                ..Default::default()
                            },
                            action_type: ActionType::Discard,
                            action_params: ActionParams::default(),
                            ttl_seconds: 30,
                            reason: "existing owner".into(),

                            unban_hold_seconds: 0,
                        },
                        "203.0.113.10".into(),
                        vector,
                    );
                    existing.activate();
                    repo.insert_mitigation(&existing).await.unwrap();
                }
                let params = prefixd::db::MitigationListParams {
                    limit: 10,
                    ..Default::default()
                };
                let before = serde_json::to_value(
                    repo.list_mitigations(None, None, None, None, &params)
                        .await
                        .unwrap(),
                )
                .unwrap();
                let mut settings = test_settings_with_correlation(correlation, 2, 0.5);
                settings.mode = prefixd::config::OperationMode::Enforced;
                let mut playbooks = test_playbooks();
                playbooks.playbooks[0].match_criteria.vector = vector;
                let state = AppState::new(
                    settings,
                    test_inventory(),
                    playbooks,
                    repo.clone(),
                    speaker.clone(),
                    ".".into(),
                )
                .unwrap();
                let app = create_test_router(state);
                let payload = serde_json::json!({
                    "event_id": "disjoint-ports", "source": "detector_a", "timestamp": jiff::Timestamp::now(),
                    "victim_ip": "203.0.113.10", "vector": vector, "pps": 50000,
                    "top_dst_ports": [80, 443], "confidence": 0.9
                });
                let response = app
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/v1/events")
                            .header("content-type", "application/json")
                            .body(Body::from(payload.to_string()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let after = serde_json::to_value(
                    repo.list_mitigations(None, None, None, None, &params)
                        .await
                        .unwrap(),
                )
                .unwrap();
                assert_eq!(
                    status,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "disjoint detector ports must be rejected: vector={vector:?}, correlation={correlation}, response={json}, rows={after}, announcements={}",
                    speaker.announces.load(SeqCst)
                );
                assert_eq!(
                    json["error"],
                    "guardrail violation: no allowed ports for service"
                );
                assert_eq!(
                    after, before,
                    "must neither insert an owner nor update an existing owner"
                );
                assert_eq!(speaker.announces.load(SeqCst), 0);
                assert_eq!(speaker.withdraws.load(SeqCst), 0);
            }
        }
    }
}

#[tokio::test]
async fn test_canonical_owner_preflight_preserves_existing_rule_and_reuses_detector_owner() {
    use prefixd::domain::{
        ActionParams, ActionType, MatchCriteria, Mitigation, MitigationIntent, mitigation_rule,
    };
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let mut existing = Mitigation::from_intent(
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test1".into(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.10/32".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 30,
            reason: "original".into(),

            unban_hold_seconds: 0,
        },
        "203.0.113.10".into(),
        AttackVector::UdpFlood,
    );
    existing.activate();
    existing.scope_hash = "historical raw scope hash".into();
    repo.insert_mitigation(&existing).await.unwrap();
    speaker
        .announce(&mitigation_rule(&existing).unwrap(), authority::auth())
        .await
        .unwrap();
    let mut settings = test_settings();
    settings.mode = prefixd::config::OperationMode::Enforced;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let response = app.clone().oneshot(Request::builder().method("POST").uri("/v1/mitigations")
        .header("content-type", "application/json").body(Body::from(serde_json::json!({
            "victim_ip":"203.0.113.10", "protocol":"udp", "dst_ports":[53], "action":"police", "rate_bps":800,
            "ttl_seconds":600, "reason":"duplicate should not replace"
        }).to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(
        repo.get_mitigation(existing.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        existing.expires_at
    );
    let event = serde_json::json!({"event_id":"reuse-canonical", "timestamp":jiff::Timestamp::now(), "source":"test", "victim_ip":"203.0.113.10", "vector":"udp_flood", "pps":50000, "top_dst_ports":[53], "confidence":0.9});
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(response["status"], "extended");
    assert_eq!(
        response["mitigation_id"],
        existing.mitigation_id.to_string()
    );
    let extended = repo
        .get_mitigation(existing.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert!(extended.expires_at > existing.expires_at);
    assert_eq!(extended.scope_hash, existing.scope_hash);
    assert_eq!(extended.action_type, ActionType::Discard);
    assert_eq!(
        speaker.list_active().await.unwrap()[0].actions[0].action_type,
        ActionType::Discard
    );
    let mut duplicate = extended.clone();
    duplicate.mitigation_id = uuid::Uuid::new_v4();
    duplicate.scope_hash = "second historical owner".into();
    duplicate.action_type = ActionType::Police;
    duplicate.action_params.rate_bps = Some(800);
    repo.insert_mitigation(&duplicate).await.unwrap();
    let mut event = event;
    event["event_id"] = "ambiguous-canonical".into();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(
        repo.find_ban_event_by_external_id("test", "ambiguous-canonical")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        speaker.list_active().await.unwrap()[0].actions[0].action_type,
        ActionType::Discard
    );
}

fn test_settings() -> Settings {
    Settings {
        pop: "test1".to_string(),
        mode: prefixd::config::OperationMode::DryRun,
        http: HttpConfig {
            listen: "127.0.0.1:0".to_string(),
            auth: AuthConfig {
                oidc: None,
                mode: AuthMode::None,
            },
            rate_limit: RateLimitConfig::default(),
            tls: None,
            cors_origin: None,
            secure_cookies: None,
        },
        bgp: BgpConfig {
            vpn_scopes: Default::default(),
            default_scope: "global".into(),
            rustbgpd: None,
            mode: BgpMode::Mock,
            gobgp_grpc: "127.0.0.1:50051".to_string(),
            local_asn: 65000,
            router_id: "10.0.0.1".to_string(),
            neighbors: vec![],
        },
        guardrails: GuardrailsConfig {
            require_ttl: true,
            max_lifetime_seconds: None,
            dst_prefix_minlen: 32,
            dst_prefix_maxlen: 32,
            dst_prefix_minlen_v6: None,
            dst_prefix_maxlen_v6: None,
            max_ports: 8,
            allow_src_prefix_match: false,
            allow_tcp_flags_match: false,
            allow_icmp_type_code_match: false,
            allow_fragment_match: false,
            allow_packet_length_match: false,
            allow_detector_prefix: false,
            detector_prefix_sources: Vec::new(),
        },
        quotas: QuotasConfig {
            source_only_limit: None,
            max_active_per_customer: 5,
            max_active_per_pop: 200,
            max_active_global: 500,
            max_new_per_minute: 30,
            max_announcements_per_peer: 100,
            max_active_prefix_per_customer: 5,
        },
        timers: TimersConfig {
            default_ttl_seconds: 120,
            min_ttl_seconds: 30,
            max_ttl_seconds: 1800,
            reconciliation_interval_seconds: 30,
            unban_hold_seconds: 0,
            open_attack_max_age_seconds: Default::default(),
        },
        storage: StorageConfig {
            connection_string: "postgres://unused:unused@localhost/unused".to_string(),
        },
        observability: ObservabilityConfig {
            log_format: prefixd::config::LogFormat::Pretty,
            log_level: "info".to_string(),
        },
        safelist: SafelistConfig { prefixes: vec![] },
        shutdown: ShutdownConfig::default(),
        alerting: Default::default(),
        correlation: Default::default(),
        blackhole: Default::default(),
        amplification: Default::default(),
        scrubber: Default::default(),
    }
}

fn test_inventory() -> Inventory {
    Inventory::new(vec![Customer {
        customer_id: "cust_test".to_string(),
        name: "Test Customer".to_string(),
        prefixes: vec!["203.0.113.0/24".to_string()],
        services: vec![Service {
            service_id: "svc_dns".to_string(),
            name: "DNS".to_string(),
            assets: vec![Asset {
                ip: "203.0.113.10".to_string(),
                role: Some("dns".to_string()),
                interface: None,
            }],
            allowed_ports: AllowedPorts {
                udp: vec![53],
                tcp: vec![53],
            },
        }],
    }])
}

fn test_playbooks() -> Playbooks {
    Playbooks {
        playbooks: vec![Playbook {
            name: "udp_flood_test".to_string(),
            match_criteria: PlaybookMatch {
                vector: AttackVector::UdpFlood,
                require_top_ports: false,
                scope: Default::default(),
                ..PlaybookMatch::new(AttackVector::UdpFlood)
            },
            correlation: None,
            mode: None,
            unban_hold_seconds: None,
            steps: vec![PlaybookStep {
                action: Some(PlaybookAction::Police),
                rate_bps: Some(5_000_000),
                ttl_seconds: 120,
                require_confidence_at_least: None,
                require_persistence_seconds: None,
                rules: Vec::new(),
            }],
        }],
    }
}

async fn setup_app_with_config_dir(config_dir: std::path::PathBuf) -> axum::Router {
    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());

    let state = AppState::new(
        test_settings(),
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        config_dir,
    )
    .expect("failed to create app state");

    create_test_router(state)
}

async fn setup_app() -> axum::Router {
    setup_app_with_config_dir(std::path::PathBuf::from(".")).await
}

async fn setup_app_bearer_with_config_dir(config_dir: std::path::PathBuf) -> axum::Router {
    let mock = Arc::new(MockRepository::new());
    mock.insert_token(TEST_TOKEN, "test-operator", TokenScope::Operator, None);
    let repo: Arc<dyn RepositoryTrait> = mock;
    let announcer = Arc::new(MockAnnouncer::new());
    let settings = test_settings_with_bearer();

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        config_dir,
    )
    .expect("failed to create app state");

    create_test_router(state)
}

#[tokio::test]
async fn test_health_endpoint() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // Public health returns slim response
    assert!(json["status"].is_string(), "status should be a string");
    assert!(json["version"].is_string(), "version should be a string");
    assert!(
        json["auth_mode"].is_string(),
        "auth_mode should be a string"
    );
    // Sensitive fields should NOT be present on public health
    assert!(json.get("schema").is_none());
    assert!(json.get("build").is_none());
    assert!(
        json["bgp_sessions"].is_null(),
        "bgp_sessions should not be on public health"
    );
    assert!(
        json["database"].is_null(),
        "database should not be on public health"
    );
}

/// A browser keeps its session cookie after PostgreSQL goes down. Public routes
/// that never read the session must answer as they do without the cookie, while
/// routes that do read it still fail closed with an empty 500.
#[tokio::test]
async fn sessionless_public_routes_ignore_cookie_when_session_store_is_down() {
    use std::time::Duration;

    let mut settings = test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    for source in ["fastnetmon", "alertmanager"] {
        settings.correlation.sources.insert(
            source.into(),
            prefixd::correlation::SourceConfig {
                heartbeat_interval_seconds: Some(60),
                ..Default::default()
            },
        );
    }
    let mock = Arc::new(MockRepository::new());
    let fnm = mock.mint_token_for_test(
        "fnm",
        prefixd::domain::TokenScope::Ingest,
        Some("fastnetmon"),
    );
    let am = mock.mint_token_for_test(
        "am",
        prefixd::domain::TokenScope::Ingest,
        Some("alertmanager"),
    );
    let repo: Arc<dyn RepositoryTrait> = mock;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");
    // Nothing listens on port 1, so every session load fails.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(500))
        .connect_lazy("postgres://prefixd@127.0.0.1:1/prefixd")
        .unwrap();
    let auth_layer =
        prefixd::auth::create_auth_layer(pool, repo, AuthMode::Credentials, false).await;
    let app = prefixd::api::create_router(state, auth_layer);
    let cookie = format!("id={}", tower_sessions::session::Id::default());

    let send = |path: &str, cookie: Option<&str>| {
        let mut request = Request::builder().uri(path);
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        app.clone().oneshot(request.body(Body::empty()).unwrap())
    };
    let read = |response: axum::response::Response| async move {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, body)
    };

    for path in ["/v1/health", "/v1/ready", "/openapi.json", "/metrics"] {
        let (bare_status, bare_body) = read(send(path, None).await.unwrap()).await;
        let (status, body) = read(send(path, Some(&cookie)).await.unwrap()).await;
        assert_eq!(status, bare_status, "{path} changed status with a cookie");
        assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
        if path != "/metrics" {
            assert_eq!(body, bare_body, "{path} changed body with a cookie");
        }
    }
    let (status, body) = read(send("/v1/health", Some(&cookie)).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["auth_mode"], "credentials");

    // The heartbeat route sits outside the session layer: a cookie alone is
    // never loaded (401, not a store outage), and a valid bearer beside a
    // cookie is accepted without touching the unreachable store.
    let heartbeat = |headers: &[(&str, &str)]| {
        let mut request = Request::builder()
            .method("POST")
            .uri("/v1/detectors/heartbeat")
            .header("content-type", "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        app.clone().oneshot(request.body(Body::from("{}")).unwrap())
    };
    for headers in [vec![], vec![("cookie", cookie.as_str())]] {
        let response = heartbeat(&headers).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{headers:?}");
        assert!(!response.headers().contains_key("set-cookie"));
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "authentication_required", "{headers:?}");
    }
    let fnm = format!("Bearer {fnm}");
    let am = format!("Bearer {am}");
    for headers in [
        vec![("authorization", fnm.as_str())],
        vec![("authorization", am.as_str()), ("cookie", cookie.as_str())],
    ] {
        let response = heartbeat(&headers).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT, "{headers:?}");
        assert!(!response.headers().contains_key("set-cookie"));
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(body.is_empty(), "{headers:?}: {body:?}");
    }

    // Control: the cookie does reach the unreachable store on session routes,
    // and the failure exposes nothing about the session or the database.
    for path in ["/v1/health/detail", "/v1/auth/me", "/v1/mitigations"] {
        let (status, body) = read(send(path, Some(&cookie)).await.unwrap()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "lookup_unavailable", "{path}: {json}");
        let (status, body) = read(send(path, None).await.unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} without a cookie");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["code"].is_string(), "{path}: {json}");
    }
}

#[tokio::test]
async fn dry_run_mitigation_health_is_healthy_without_export_reason() {
    use prefixd::bgp::{ExportDisposition, PeerExport};
    use prefixd::scheduler::ReconciliationLoop;

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let state = AppState::new(
        test_settings(),
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer.clone(),
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");
    let app = create_test_router(state.clone());
    let body = serde_json::json!({
        "reason": "manual mitigation",
        "victim_ip": "203.0.113.10",
        "protocol": "udp",
        "dst_ports": [53],
        "action": "discard",
        "ttl_seconds": 120
    });
    let created = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(created.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let id = created["mitigation_id"].as_str().unwrap().parse().unwrap();
    let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
    // Were the simulation observed, the speaker would report its rule unexported
    // because no peer is Established.
    announcer.set_flowspec_exports(
        &prefixd::domain::mitigation_rule(&mitigation).unwrap().nlri,
        Ok(vec![PeerExport {
            peer_address: "192.0.2.10".into(),
            disposition: ExportDisposition::NotEstablished,
            reason: String::new(),
            explain_code: String::new(),
            detail: String::new(),
            advertised_path_id: 0,
        }]),
    );
    // One full pass, export observation included.
    ReconciliationLoop::new(repo, announcer, 30, true, state.fence.clone())
        .with_app_state(state)
        .reconcile()
        .await
        .unwrap();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/health/detail")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["mode"], "dry-run");
    assert_eq!(json["active_mitigations"], 1);
    assert_eq!(json["status"], "healthy", "{json}");
    assert_eq!(json["reasons"], serde_json::json!([]));
    assert_eq!(json["speaker"]["flowspec_exports"]["rules"], 0, "{json}");
    assert_eq!(
        json["speaker"]["flowspec_exports"]["unexported"],
        serde_json::json!([])
    );
}

#[tokio::test]
async fn test_health_detail_endpoint() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/health/detail")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert!(json["status"].is_string(), "status should be a string");
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        json["build"],
        serde_json::to_value(prefixd::BuildIdentity::current()).unwrap()
    );
    assert!(
        json["bgp_sessions"].is_object(),
        "bgp_sessions should be present on detail"
    );
    assert!(
        json["database"].is_string(),
        "database should be present on detail"
    );
    assert!(
        json["gobgp"].is_object(),
        "gobgp should be present on detail"
    );
    assert!(
        json["uptime_seconds"].is_number(),
        "uptime_seconds should be present on detail"
    );
}

#[tokio::test(start_paused = true)]
async fn health_reports_lease_failures_mode_and_standby_precedence() {
    use prefixd::bgp::{
        BlackholeRoute, BlackholeSpeaker, InjectionLeases, LeaseGeneration, LeaseObservation,
    };
    use prefixd::config::OperationMode;
    use prefixd::domain::LeaseKeeper;
    use prefixd::fence::ControllerFence;
    use std::sync::atomic::Ordering::SeqCst;
    use std::time::Duration;

    #[derive(Default)]
    struct LeaseTransport {
        inner: MockAnnouncer,
        fail_renewals: std::sync::atomic::AtomicBool,
        fail_read: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl InjectionLeases for LeaseTransport {
        async fn incarnation(&self) -> prefixd::error::Result<u64> {
            self.inner.incarnation().await
        }
        async fn observe_lease(
            &self,
            owner: &str,
        ) -> prefixd::error::Result<Option<LeaseObservation>> {
            if self.fail_read.load(SeqCst) {
                return Err(prefixd::error::PrefixdError::LeaseReadTimeout);
            }
            self.inner.observe_lease(owner).await
        }
        async fn renew_lease(
            &self,
            owner: &str,
            generation: LeaseGeneration,
            seconds: u32,
        ) -> prefixd::error::Result<bool> {
            if self.fail_renewals.load(SeqCst) {
                return Err(prefixd::error::PrefixdError::Internal(
                    "renewal failed".into(),
                ));
            }
            self.inner.renew_lease(owner, generation, seconds).await
        }
    }

    for active in [true, false] {
        for case in [
            "absent",
            "none",
            "live",
            "renewal_failing",
            "expired",
            "unknown",
            "idle_expired",
            // A stored bound exists, then the speaker restarts before renewal:
            // the renewal RPC reports not_live; the owner read confirms expiry.
            "restart_not_live",
            "overdue",
            "overdue_lapsed",
            "not_renewing",
            "standby",
            "dry_run_unleased",
        ] {
            if case == "standby" && active {
                continue;
            }
            let dry_run = matches!(case, "not_renewing" | "dry_run_unleased");
            let fence = Arc::new(ControllerFence::new(active));
            let speaker = Arc::new(LeaseTransport::default());
            let keeper = LeaseKeeper::new("test-owner".into(), 60).with_fence(fence.clone());
            let keeper = Arc::new(if dry_run {
                keeper.without_renewal()
            } else {
                keeper
            });
            let route = BlackholeRoute::new(
                "192.0.2.1/32".parse().unwrap(),
                "192.0.2.2".parse().unwrap(),
                vec![],
                vec![],
            )
            .unwrap()
            .with_owner("test-owner");
            if !matches!(case, "absent" | "none" | "dry_run_unleased") {
                let started = tokio::time::Instant::now();
                keeper.observe_add_at(
                    speaker
                        .inner
                        .announce_leased_blackhole(&route, 60, authority::auth())
                        .await
                        .unwrap()
                        .0,
                    started,
                );
                if case == "standby" {
                    tokio::time::advance(Duration::from_secs(41)).await;
                } else {
                    keeper.observe_intent_expiry(Some(
                        jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10),
                    ));
                }
                if matches!(case, "idle_expired" | "restart_not_live") {
                    speaker.inner.restart().await;
                    keeper.renew_once(speaker.as_ref()).await;
                    assert_eq!(keeper.health().last_renewal_result, Some("not_live"));
                    if case == "idle_expired" {
                        keeper.observe_intent_expiry(None);
                    }
                }
                if matches!(case, "renewal_failing" | "expired") {
                    speaker.fail_renewals.store(true, SeqCst);
                    keeper.renew_once(speaker.as_ref()).await;
                }
                if case == "overdue" {
                    tokio::time::advance(Duration::from_secs(40)).await;
                }
                if matches!(case, "expired" | "overdue_lapsed" | "unknown") {
                    tokio::time::advance(Duration::from_secs(60)).await;
                }
                if case == "expired" {
                    speaker.inner.expire_lease("test-owner").await;
                }
                if matches!(
                    case,
                    "expired" | "idle_expired" | "restart_not_live" | "unknown"
                ) {
                    speaker.fail_read.store(case == "unknown", SeqCst);
                    keeper.confirm_lapse(speaker.as_ref()).await;
                }
            }
            let mut settings = test_settings();
            settings.mode = if dry_run {
                OperationMode::DryRun
            } else {
                OperationMode::Enforced
            };
            // Healthy independent observations isolate the lease status fold.
            let mut state = AppState::new(
                settings,
                test_inventory(),
                test_playbooks(),
                Arc::new(MockRepository::new()),
                Arc::new(MockAnnouncer::new()),
                ".".into(),
            )
            .unwrap()
            .with_fence(fence)
            .unwrap();
            if !matches!(case, "absent" | "dry_run_unleased") {
                state = state.with_lease(keeper.clone()).unwrap();
            }
            let app = create_test_router(state);
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/health/detail")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let expected = if !active {
                "standby"
            } else if matches!(
                case,
                "renewal_failing"
                    | "expired"
                    | "overdue"
                    | "overdue_lapsed"
                    | "restart_not_live"
                    | "unknown"
            ) {
                "degraded"
            } else {
                "healthy"
            };
            assert_eq!(json["status"], expected, "{case}, fence active={active}");
            let latest = prefixd::db::migrate::LATEST_VERSION;
            assert_eq!(
                json["schema"],
                serde_json::json!({"applied":latest,"expected":latest})
            );
            assert_eq!(json["mode"], if dry_run { "dry-run" } else { "enforced" });
            if matches!(case, "absent" | "dry_run_unleased") {
                assert!(json["speaker"].get("lease").is_none());
            } else {
                let lease = &json["speaker"]["lease"];
                assert_eq!(
                    lease["state"],
                    match case {
                        "overdue" => "live",
                        "overdue_lapsed" => "estimate_lapsed",
                        "idle_expired" | "restart_not_live" => "expired",
                        _ => case,
                    },
                    "{case}"
                );
                assert_eq!(lease["renewal_overdue"], case == "overdue", "{case}");
                if active && matches!(case, "overdue_lapsed" | "unknown" | "expired") {
                    let code = format!("lease_{}", lease["state"].as_str().unwrap());
                    assert!(
                        json["reasons"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|reason| reason["code"] == code)
                    );
                }
                let remaining = match case {
                    "live" | "renewal_failing" => serde_json::json!(60),
                    "expired" | "idle_expired" | "restart_not_live" => {
                        serde_json::json!(0)
                    }
                    "overdue" => serde_json::json!(20),
                    _ => serde_json::Value::Null,
                };
                assert_eq!(lease["remaining_seconds"], remaining, "{case}");
                let intent = match case {
                    "none" | "standby" => serde_json::Value::Null,
                    "idle_expired" => serde_json::json!(false),
                    _ => serde_json::json!(true),
                };
                assert_eq!(lease["has_leased_intent"], intent, "{case}");
            }
            if matches!(
                case,
                "renewal_failing" | "expired" | "overdue" | "overdue_lapsed"
            ) {
                speaker.fail_renewals.store(false, SeqCst);
                if case == "overdue" {
                    keeper.renew_once(speaker.as_ref()).await;
                    assert_eq!(keeper.health().last_renewal_result, Some("success"));
                } else {
                    let started = tokio::time::Instant::now();
                    keeper.observe_add_at(
                        speaker
                            .inner
                            .announce_leased_blackhole(&route, 60, authority::auth())
                            .await
                            .unwrap()
                            .0,
                        started,
                    );
                }
                let recovered = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/v1/health/detail")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(recovered.status(), StatusCode::OK);
                let body = axum::body::to_bytes(recovered.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let recovered: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(
                    recovered["status"],
                    if active { "healthy" } else { "standby" }
                );
                assert_eq!(recovered["speaker"]["lease"]["state"], "live");
                assert_eq!(recovered["speaker"]["lease"]["renewal_overdue"], false);
                assert_eq!(recovered["speaker"]["lease"]["remaining_seconds"], 60);
            }
            let public = app
                .oneshot(
                    Request::builder()
                        .uri("/v1/health")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = axum::body::to_bytes(public.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let public: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(public["status"], "ok");
            assert!(public.get("mode").is_none());
            assert!(public.get("speaker").is_none());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn health_distinguishes_unsupported_failed_empty_and_populated_peer_observation() {
    use prefixd::bgp::{FlowSpecAnnouncer, PeerStatus, SessionState};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    struct HealthSpeaker {
        mode: usize,
        peer_calls: AtomicUsize,
        health_calls: AtomicUsize,
    }
    impl FlowSpecAnnouncer for HealthSpeaker {
        fn backend(&self) -> &'static str {
            "health-test"
        }
        fn daemon_health_observer(&self) -> Option<&dyn prefixd::bgp::DaemonHealthObserver> {
            if self.mode == 0 { None } else { Some(self) }
        }
        fn reader(&self) -> Option<&dyn FlowSpecReader> {
            if self.mode == 4 { None } else { Some(self) }
        }
        fn peer_observer(&self) -> Option<&dyn PeerObserver> {
            if self.mode == 0 { None } else { Some(self) }
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecWriter for HealthSpeaker {
        async fn announce(
            &self,
            _: &prefixd::domain::FlowSpecRule,
            _auth: prefixd::bgp::AddAuth<'_>,
        ) -> prefixd::error::Result<()> {
            panic!("health must not mutate rules")
        }
        async fn withdraw(
            &self,
            _: &prefixd::domain::FlowSpecRule,
            _turn: &prefixd::fence::Turn,
        ) -> prefixd::error::Result<()> {
            panic!("health must not mutate rules")
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecReader for HealthSpeaker {
        async fn list_active(&self) -> prefixd::error::Result<Vec<prefixd::domain::FlowSpecRule>> {
            panic!("health must not read the RIB")
        }
    }
    #[async_trait::async_trait]
    impl PeerObserver for HealthSpeaker {
        async fn session_status(&self) -> prefixd::error::Result<Vec<PeerStatus>> {
            let call = self.peer_calls.fetch_add(1, SeqCst);
            match self.mode {
                1 => Err(prefixd::error::PrefixdError::BgpAnnouncementFailed(
                    if call == 0 {
                        "peer RPC failed"
                    } else {
                        "private upstream diagnostic"
                    }
                    .into(),
                )),
                2 => Ok(vec![]),
                3..=5 => Ok(vec![PeerStatus {
                    name: "router".into(),
                    address: "192.0.2.1".into(),
                    state: SessionState::Established,
                    description: Some("https://example.invalid/hook/PRIVATE_LABEL".into()),
                    session_age_seconds: Some(90.5),
                    ..PeerStatus::default()
                }]),
                6 => std::future::pending().await,
                _ => panic!("unsupported observer must not be called"),
            }
        }
    }
    #[async_trait::async_trait]
    impl prefixd::bgp::DaemonHealthObserver for HealthSpeaker {
        async fn daemon_health(&self) -> prefixd::error::Result<prefixd::bgp::DaemonHealth> {
            self.health_calls.fetch_add(1, SeqCst);
            if self.mode == 5 {
                return std::future::pending().await;
            }
            if self.mode == 1 {
                return Err(prefixd::error::PrefixdError::Internal(
                    "private daemon diagnostic".into(),
                ));
            }
            Ok(prefixd::bgp::DaemonHealth {
                version: if self.mode == 2 {
                    None
                } else {
                    Some("actual-daemon-version".into())
                },
                uptime_seconds: if self.mode == 2 { 0 } else { 123 },
                ready: self.mode != 4,
            })
        }
    }
    for mode in 0..7 {
        let speaker = Arc::new(HealthSpeaker {
            mode,
            peer_calls: AtomicUsize::new(0),
            health_calls: AtomicUsize::new(0),
        });
        let state = AppState::new(
            test_settings(),
            test_inventory(),
            test_playbooks(),
            Arc::new(MockRepository::new()),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        let started = tokio::time::Instant::now();
        let app = create_test_router(state);
        let response = tokio::time::timeout(
            prefixd::bgp::GUARDED_RPC_DEADLINE + std::time::Duration::from_secs(1),
            app.clone().oneshot(
                Request::builder()
                    .uri("/v1/health/detail")
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("speaker observations must finish within their budgets")
        .unwrap();
        if mode == 5 {
            assert_eq!(started.elapsed(), std::time::Duration::from_secs(2));
        }
        if mode == 6 {
            assert_eq!(started.elapsed(), prefixd::bgp::GUARDED_RPC_DEADLINE);
        }
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["speaker"]["backend"], "health-test");
        assert_eq!(json["speaker"]["capabilities"]["rule_reader"], mode != 4);
        assert_eq!(json["speaker"]["capabilities"]["peer_observer"], mode != 0);
        assert_eq!(speaker.peer_calls.load(SeqCst), usize::from(mode != 0));
        assert_eq!(
            json["gobgp"]["status"],
            [
                "unsupported",
                "error",
                "connected",
                "connected",
                "connected",
                "connected",
                "error"
            ][mode]
        );
        assert_eq!(
            json["status"],
            if matches!(mode, 1 | 4 | 5 | 6) {
                "degraded"
            } else {
                "healthy"
            }
        );
        let reasons = json["reasons"].as_array().unwrap();
        assert_eq!(reasons.is_empty(), json["status"] != "degraded");
        let sessions = &json["router_sessions"];
        match mode {
            0 | 1 | 6 => assert!(sessions.get("admin_state").is_none()),
            2 => assert_eq!(sessions["admin_state"], serde_json::json!({})),
            3..=5 => assert_eq!(
                sessions["admin_state"],
                serde_json::json!({"router":"enabled"})
            ),
            _ => unreachable!(),
        }
        match mode {
            0 => {
                assert_eq!(sessions["status"], "unknown");
                assert!(sessions.get("configured").is_none());
                assert!(sessions.get("disabled").is_none());
                assert!(sessions.get("established").is_none());
            }
            1 | 6 => {
                assert_eq!(sessions["status"], "error");
                assert!(sessions.get("configured").is_none());
                assert!(sessions.get("disabled").is_none());
                assert!(sessions.get("established").is_none());
            }
            2 => {
                assert_eq!(sessions["status"], "no_peers");
                assert_eq!(sessions["configured"], 0);
                assert_eq!(sessions["disabled"], 0);
                assert_eq!(sessions["established"], 0);
            }
            3..=5 => {
                assert_eq!(sessions["status"], "observed");
                assert_eq!(sessions["configured"], 1);
                assert_eq!(sessions["disabled"], 0);
                assert_eq!(sessions["established"], 1);
                assert_eq!(sessions["down"], serde_json::json!([]));
            }
            _ => unreachable!(),
        }
        assert_eq!(json["gobgp"]["error"].is_string(), matches!(mode, 1 | 6));
        if mode == 6 {
            assert!(
                json["gobgp"]["error"]
                    .as_str()
                    .unwrap()
                    .contains("did not answer within 3 s")
            );
        }
        assert_eq!(
            json["bgp_sessions"].as_object().unwrap().len(),
            usize::from((3..=5).contains(&mode))
        );
        assert_eq!(json["speaker"]["capabilities"]["daemon_health"], mode != 0);
        assert_eq!(speaker.health_calls.load(SeqCst), usize::from(mode != 0));
        let daemon = &json["speaker"]["daemon"];
        assert_eq!(
            daemon["status"],
            if mode == 0 {
                "unsupported"
            } else if matches!(mode, 1 | 5) {
                "error"
            } else {
                "observed"
            }
        );
        if matches!(mode, 0 | 1 | 5) {
            for field in ["version", "uptime_seconds", "ready", "observed_at"] {
                assert!(daemon[field].is_null());
            }
        } else {
            assert!(
                daemon["observed_at"]
                    .as_str()
                    .unwrap()
                    .parse::<jiff::Timestamp>()
                    .is_ok()
            );
            assert_eq!(daemon["ready"], mode != 4);
            assert_eq!(daemon["uptime_seconds"], if mode == 2 { 0 } else { 123 });
            if mode == 2 {
                assert!(daemon["version"].is_null());
            } else {
                assert_eq!(daemon["version"], "actual-daemon-version");
            }
        }
        assert!(!json.to_string().contains("private daemon diagnostic"));
        if (3..=5).contains(&mode) {
            assert_eq!(json["bgp_sessions"]["router"], "established");
        }

        let peer_response = tokio::time::timeout(
            prefixd::bgp::GUARDED_RPC_DEADLINE + std::time::Duration::from_secs(1),
            app.oneshot(
                Request::builder()
                    .uri("/v1/health/peers")
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("peer projection must finish within the speaker deadline")
        .unwrap();
        assert_eq!(peer_response.status(), StatusCode::OK);
        assert_eq!(
            speaker.peer_calls.load(SeqCst),
            if mode == 0 { 0 } else { 2 }
        );
        let peer_body = axum::body::to_bytes(peer_response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let peer_json: serde_json::Value = serde_json::from_slice(&peer_body).unwrap();
        assert!(
            peer_json["observed_at"]
                .as_str()
                .unwrap()
                .parse::<jiff::Timestamp>()
                .is_ok()
        );
        match mode {
            0 => {
                assert_eq!(peer_json["status"], "unsupported");
                assert!(peer_json.get("peers").is_none());
            }
            1 | 6 => {
                assert_eq!(peer_json["status"], "error");
                assert!(peer_json.get("peers").is_none());
            }
            2 => {
                assert_eq!(peer_json["status"], "no_peers");
                assert_eq!(peer_json["peers"], serde_json::json!([]));
            }
            3..=5 => {
                assert_eq!(peer_json["status"], "observed");
                let peers = peer_json["peers"].as_array().unwrap();
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0]["peer"], "router");
                assert_eq!(peers[0]["address"], "192.0.2.1");
                assert_eq!(peers[0]["state"], "established");
                assert_eq!(peers[0]["admin_state"], "enabled");
                assert_eq!(peers[0]["session_age_seconds"], 90.5);
                assert!(!peer_json.to_string().contains("PRIVATE_LABEL"));
                assert!(peers[0].get("description").is_none());
            }
            _ => unreachable!(),
        }
        assert!(
            !peer_json
                .to_string()
                .contains("private upstream diagnostic")
        );
    }
}

#[tokio::test]
async fn peer_projection_omits_session_age_for_down_peers() {
    use prefixd::bgp::{FlowSpecAnnouncer, PeerObserver, PeerStatus, SessionState};
    struct AgeSpeaker;

    #[async_trait::async_trait]
    impl FlowSpecWriter for AgeSpeaker {
        async fn announce(
            &self,
            _: &prefixd::domain::FlowSpecRule,
            _auth: prefixd::bgp::AddAuth<'_>,
        ) -> prefixd::error::Result<()> {
            panic!("peer projection must not mutate rules")
        }
        async fn withdraw(
            &self,
            _: &prefixd::domain::FlowSpecRule,
            _turn: &prefixd::fence::Turn,
        ) -> prefixd::error::Result<()> {
            panic!("peer projection must not mutate rules")
        }
    }

    impl FlowSpecAnnouncer for AgeSpeaker {
        fn backend(&self) -> &'static str {
            "age-test"
        }
        fn peer_observer(&self) -> Option<&dyn PeerObserver> {
            Some(self)
        }
    }

    #[async_trait::async_trait]
    impl PeerObserver for AgeSpeaker {
        async fn session_status(&self) -> prefixd::error::Result<Vec<PeerStatus>> {
            Ok(vec![
                PeerStatus {
                    name: "down".into(),
                    address: "192.0.2.1".into(),
                    state: SessionState::Active,
                    session_age_seconds: Some(90.5),
                    ..PeerStatus::default()
                },
                PeerStatus {
                    name: "up".into(),
                    address: "192.0.2.2".into(),
                    state: SessionState::Established,
                    session_age_seconds: Some(90.5),
                    ..PeerStatus::default()
                },
            ])
        }
    }

    let state = AppState::new(
        test_settings(),
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(AgeSpeaker),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/health/peers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let peers = json["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 2);
    let down = peers.iter().find(|peer| peer["peer"] == "down").unwrap();
    assert_eq!(down["state"], "active");
    assert!(down.get("session_age_seconds").is_none());
    let up = peers.iter().find(|peer| peer["peer"] == "up").unwrap();
    assert_eq!(up["state"], "established");
    assert_eq!(up["session_age_seconds"], 90.5);
}

#[tokio::test]
async fn test_config_settings_endpoint() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/config/settings")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert!(json["settings"].is_object(), "settings should be present");
    assert!(json["loaded_at"].is_string(), "loaded_at should be present");
    // Verify allowlist redaction: sensitive fields must not appear
    assert_eq!(
        json["settings"]["storage"]["connection_string"],
        "[redacted]"
    );
    assert_eq!(
        json["settings"]["http"]["auth"],
        serde_json::json!({ "mode": "none" }),
        "auth exposes only its mode"
    );
    assert!(
        json["settings"]["bgp"]["gobgp_grpc"].is_null(),
        "gobgp_grpc should not be in allowlist"
    );
    assert!(
        json["settings"]["bgp"]["router_id"].is_null(),
        "router_id should not be in allowlist"
    );
    assert_eq!(
        json["settings"]["observability"],
        serde_json::json!({ "log_format": "pretty", "log_level": "info" }),
        "observability should expose only the effective logging settings"
    );
}

#[tokio::test]
async fn metrics_remain_unauthenticated_on_the_private_api_listener() {
    prefixd::observability::init_metrics("test-pop");
    let speaker = Arc::new(MockAnnouncer::new());
    let mut state = AppState::new(
        test_settings(),
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        speaker,
        std::path::PathBuf::from("."),
    )
    .unwrap();
    let config = Arc::get_mut(&mut state).unwrap();
    config.settings.http.auth.mode = AuthMode::Credentials;
    let app = create_test_router(state);

    let protected = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(protected.status(), StatusCode::UNAUTHORIZED);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let scrape = std::str::from_utf8(&body).unwrap();
    assert!(scrape.contains("# TYPE prefixd_reconciliation_runs_total counter"));
    assert!(scrape.contains("prefixd_reconciliation_runs_total{status=\"success\"}"));
    assert!(
        scrape.contains(
            r#"prefixd_speaker_capability{backend="mock",capability="blackhole_lease"} 1"#
        )
    );
    assert!(
        scrape.contains(r#"prefixd_speaker_capability{backend="mock",capability="rule_reader"} 1"#)
    );
    for read in [
        "ListFlowSpecRoutes",
        "GuardedListFlowSpecRoutes",
        "ListReceivedRoutes",
        "ListPathExportDispositions",
        "ListFlowSpecExportDispositions",
        "BatchListPathExportDispositions",
        "BatchListFlowSpecExportDispositions",
    ] {
        for outcome in ["failed", "recovered"] {
            let zero = format!(
                r#"prefixd_rustbgpd_read_aborts_total{{outcome="{outcome}",read="{read}"}} 0"#
            );
            assert!(scrape.lines().any(|line| line == zero), "{zero}");
        }
    }
}

#[tokio::test]
async fn test_rustbgpd_config_credentials_are_not_exposed() {
    let mut settings = test_settings();
    settings.bgp.mode = BgpMode::Rustbgpd;
    settings.bgp.rustbgpd = Some(prefixd::config::RustBgpdConfig {
        endpoint: "https://private-speaker.example:50051".into(),
        bearer_token_env: "PRIVATE_SPEAKER_TOKEN".into(),
        ca_cert_path: Some("/private/speaker-ca.pem".into()),
        client_cert_path: Some("/private/client.pem".into()),
        client_key_path: Some("/private/client-key.pem".into()),
        leased_flowspec: false,
    });
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let response = create_test_router(state)
        .oneshot(
            Request::builder()
                .uri("/v1/config/settings")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["settings"]["bgp"]["mode"], "rustbgpd");
    assert!(json["settings"]["bgp"].get("rustbgpd").is_none());
    let body = String::from_utf8(body.to_vec()).unwrap();
    for private_value in [
        "private-speaker",
        "PRIVATE_SPEAKER_TOKEN",
        "/private/speaker-ca.pem",
        "/private/client.pem",
        "/private/client-key.pem",
    ] {
        assert!(!body.contains(private_value));
    }
}

#[tokio::test]
async fn test_config_inventory_endpoint() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/config/inventory")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert!(json["customers"].is_array(), "customers should be an array");
    let customer = &json["customers"][0];
    assert_eq!(customer["customer_id"], "cust_test");
    assert!(customer.get("policy_profile").is_none());
    assert!(
        json["total_customers"].is_number(),
        "total_customers should be a number"
    );
    assert!(
        json["total_services"].is_number(),
        "total_services should be a number"
    );
    assert!(
        json["total_assets"].is_number(),
        "total_assets should be a number"
    );
    assert!(json["loaded_at"].is_string(), "loaded_at should be present");
}

#[tokio::test]
async fn test_config_playbooks_endpoint() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/config/playbooks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert!(json["playbooks"].is_array(), "playbooks should be an array");
    assert!(
        json["total_playbooks"].is_number(),
        "total_playbooks should be a number"
    );
    assert!(json["loaded_at"].is_string(), "loaded_at should be present");
}

#[tokio::test]
async fn test_list_mitigations_empty() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_ingest_event() {
    let app = setup_app().await;

    let event_json = r#"{
        "timestamp": "2026-01-16T14:00:00Z",
        "source": "test",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 100000000,
        "pps": 50000,
        "top_dst_ports": [53],
        "confidence": 0.9
    }"#;

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_json))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn test_list_mitigations_filters_by_victim_ip() {
    let app = setup_app().await;

    let event_a = r#"{
        "timestamp": "2026-01-16T14:00:00Z",
        "source": "test",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "pps": 50000
    }"#;
    let event_b = r#"{
        "timestamp": "2026-01-16T14:00:01Z",
        "source": "test",
        "victim_ip": "203.0.113.11",
        "vector": "syn_flood",
        "pps": 25000
    }"#;

    for body in [event_a, event_b] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations?victim_ip=203.0.113.10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["count"], 1);
    assert_eq!(json["mitigations"][0]["victim_ip"], "203.0.113.10");
}

#[tokio::test]
async fn test_bulk_withdraw_mitigations() {
    let app = setup_app().await;

    // Ingest two events for different IPs to create two mitigations
    let events = vec![
        r#"{
            "timestamp": "2026-01-16T14:00:00Z",
            "source": "test",
            "victim_ip": "203.0.113.20",
            "vector": "udp_flood",
            "pps": 50000
        }"#,
        r#"{
            "timestamp": "2026-01-16T14:00:01Z",
            "source": "test",
            "victim_ip": "203.0.113.21",
            "vector": "udp_flood",
            "pps": 25000
        }"#,
    ];

    for body in events {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    // Get mitigation IDs
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let mitigations = json["mitigations"].as_array().unwrap();
    assert!(
        mitigations.len() >= 2,
        "expected at least 2 mitigations, got {}",
        mitigations.len()
    );

    let id1 = mitigations[0]["mitigation_id"].as_str().unwrap();
    let id2 = mitigations[1]["mitigation_id"].as_str().unwrap();

    // Bulk withdraw both plus a fake ID
    let fake_id = "00000000-0000-0000-0000-000000000000";
    let withdraw_body = serde_json::json!({
        "mitigation_ids": [id1, id2, fake_id],
        "operator_id": "test_operator",
        "reason": "bulk test"
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations/withdraw")
                .header("content-type", "application/json")
                .body(Body::from(withdraw_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["withdrawn"], 2);
    assert_eq!(json["failed"], 1);
    assert_eq!(json["results"].as_array().unwrap().len(), 3);
    assert_eq!(json["results"][2]["status"], "not_saved");
    assert_eq!(json["results"][2]["code"], "not_found");
}

// Auth tests with bearer token
/// An ingest token bound to `fastnetmon`.
const FNM_TOKEN: &str = "prefixd_fnmtesttoken456AAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// An operator token every `setup_app_with_bearer` fixture accepts. Only the
/// format matters: `prefixd_` and 43 canonical base64url characters.
const TEST_TOKEN: &str = "prefixd_testsecrettoken123AAAAAAAAAAAAAAAAAAAAAAAAA";

fn test_settings_with_bearer() -> Settings {
    let mut settings = test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    settings
}

async fn setup_app_with_bearer() -> axum::Router {
    setup_app_bearer_with_config_dir(std::path::PathBuf::from(".")).await
}

/// The controller no longer reads `PREFIXD_API_TOKEN`: with the variable set to
/// a well-formed token, startup succeeds, startup warns by name, and the value
/// authenticates nothing. The child process owns the environment.
#[tokio::test]
async fn removed_shared_token_variable_is_ignored_with_a_warning() {
    const CHILD: &str = "PREFIXD_REMOVED_TOKEN_CASE";
    const TOKEN: &str = "prefixd_removedsharedtokenAAAAAAAAAAAAAAAAAAAAAAAAA";
    if std::env::var_os(CHILD).is_some() {
        assert!(prefixd::config::warn_removed_token_env());
        let state = AppState::new(
            test_settings_with_bearer(),
            test_inventory(),
            test_playbooks(),
            Arc::new(MockRepository::new()),
            Arc::new(MockAnnouncer::new()),
            ".".into(),
        )
        .expect("a stale variable must not refuse startup");
        let response = create_test_router(state)
            .oneshot(
                Request::get("/v1/mitigations")
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        println!("\nprefixd-removed-token-completed");
        return;
    }
    // Control: without the variable, no warning.
    if std::env::var_os("PREFIXD_API_TOKEN").is_none() {
        assert!(!prefixd::config::warn_removed_token_env());
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "removed_shared_token_variable_is_ignored_with_a_warning",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("PREFIXD_API_TOKEN", TOKEN)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("child exceeded fifteen seconds")
    .expect("child output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout
            .lines()
            .any(|line| line == "prefixd-removed-token-completed"),
        "{stdout}\n{stderr}"
    );
    assert!(!stdout.contains(&TOKEN[8..]) && !stderr.contains(&TOKEN[8..]));
}

#[tokio::test]
async fn test_bearer_auth_missing_token_returns_401() {
    let app = setup_app_with_bearer().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_bearer_auth_invalid_token_returns_401() {
    let app = setup_app_with_bearer().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .header("Authorization", "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_bearer_auth_valid_token_returns_200() {
    let app = setup_app_with_bearer().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .header("Authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_public_endpoint_no_auth_required() {
    let app = setup_app_with_bearer().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_security_headers_present() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    assert_eq!(
        response
            .headers()
            .get("x-content-type-options")
            .map(|v| v.to_str().unwrap()),
        Some("nosniff")
    );
    assert_eq!(
        response
            .headers()
            .get("x-frame-options")
            .map(|v| v.to_str().unwrap()),
        Some("DENY")
    );
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .map(|v| v.to_str().unwrap()),
        Some("no-store")
    );
}

#[tokio::test]
async fn test_timeseries_returns_buckets() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/stats/timeseries?metric=mitigations&range=24h&bucket=1h")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["metric"], "mitigations");
    // MockRepository returns empty buckets
    assert!(json["buckets"].is_array());
}

#[tokio::test]
async fn test_ip_history_returns_structure() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/ip/192.0.2.1/history")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["ip"], "192.0.2.1");
    assert!(json["events"].is_array());
    assert!(json["mitigations"].is_array());
}

#[tokio::test]
async fn test_ip_history_rejects_invalid_ip() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/ip/not-an-ip/history")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_update_playbooks_validation_error_returns_400() {
    let app = setup_app().await;

    let (status, response) =
        correlation_config_request(&app, "PUT", "/v1/config/playbooks", r#"{"playbooks":[]}"#)
            .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert!(validation_errors(&response).iter().any(|error| {
        error
            .as_str()
            .is_some_and(|error| error.contains("at least one playbook"))
    }));
}

#[tokio::test]
async fn test_update_playbooks_rejects_invalid_correlation_override() {
    let directory = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let path = "/v1/config/playbooks";
    let (status, before) = correlation_config_request(&app, "GET", path, "").await;
    assert_eq!(status, StatusCode::OK);
    let body = serde_json::json!({"playbooks": [{
        "name": "invalid_override", "match": {"vector": "syn_flood", "require_top_ports": true},
        "correlation": {"min_sources": 0},
        "steps": [{"action": "discard", "ttl_seconds": 240}],
    }]});
    let (status, refused) = correlation_config_request(&app, "PUT", path, &body.to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert!(
        refused["details"]["errors"][0]
            .as_str()
            .unwrap()
            .contains("correlation.min_sources"),
        "{refused}"
    );
    let (status, after) = correlation_config_request(&app, "GET", path, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after["playbooks"], before["playbooks"]);
    assert!(!directory.path().join("playbooks.yaml").exists());
}

/// The editor applies the hold checks startup and reload apply (ADR 036 §7),
/// and keeps an accepted override.
#[tokio::test]
async fn test_update_playbooks_checks_and_keeps_the_unban_hold() {
    let directory = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let put = async |hold: u32| {
        let body = serde_json::json!({"playbooks": [{
            "name": "held", "match": {"vector": "syn_flood", "require_top_ports": true},
            "unban_hold_seconds": hold,
            "steps": [{"action": "discard", "ttl_seconds": 240}],
        }]});
        correlation_config_request(&app, "PUT", "/v1/config/playbooks", &body.to_string()).await
    };
    let file = directory.path().join("playbooks.yaml");
    let (status, refused) = put(241).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert!(
        refused["details"]["errors"][0]
            .as_str()
            .unwrap()
            .contains("unban_hold_seconds 241"),
        "{refused}"
    );
    assert!(!file.exists());
    let (status, body) = put(240).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, saved) = correlation_config_request(&app, "GET", "/v1/config/playbooks", "").await;
    assert_eq!(saved["playbooks"][0]["unban_hold_seconds"], 240, "{saved}");
    let written = prefixd::config::Playbooks::load(&file).unwrap();
    assert_eq!(written.playbooks[0].unban_hold_seconds, Some(240));
}

/// `PUT`, the file reload and `--check` refuse a covered playbook with one
/// text, and the editor returns the matchers it was sent.
#[tokio::test]
async fn covered_playbooks_are_refused_everywhere_and_matchers_round_trip() {
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let path = "/v1/config/playbooks";
    let file = directory.path().join("playbooks.yaml");
    let entry = |name: &str, criteria: serde_json::Value| {
        serde_json::json!({"name": name, "match": criteria,
            "steps": [{"action": "police", "rate_bps": 5000000, "ttl_seconds": 120}]})
    };
    let wide = entry("wide", serde_json::json!({"vector": "udp_flood"}));
    let narrow = entry(
        "narrow",
        serde_json::json!({"vector": "udp_flood", "source": "fastnetmon", "customer_id": "c",
            "service_id": "s", "min_pps": 1000, "min_bps": 2000}),
    );
    let bad = serde_json::json!({"playbooks": [wide, narrow]}).to_string();
    let error =
        "playbook[1] (\"narrow\") can never be selected: playbook[0] (\"wide\") comes first";
    let before = std::fs::read(&file).unwrap();
    let (status, refused) = correlation_config_request(&app, "PUT", path, &bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    let text = refused["details"]["errors"][0].as_str().unwrap();
    assert!(text.starts_with(error), "{refused}");
    assert_eq!(std::fs::read(&file).unwrap(), before);

    // JSON is YAML, so the refused body also serves as the file.
    std::fs::write(&file, &bad).unwrap();
    let (status, refused) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert!(
        refused["error"].as_str().unwrap().contains(error),
        "{refused}"
    );
    let check = prefixd::config::AppConfig::check(directory.path());
    assert!(
        check.errors.iter().any(|e| e.contains(error)),
        "{:?}",
        check.errors
    );

    let good = serde_json::json!({"playbooks": [narrow, wide]}).to_string();
    let (status, body) = correlation_config_request(&app, "PUT", path, &good).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "conflict_config_revision");
    assert_eq!(std::fs::read(&file).unwrap(), bad.as_bytes());
    std::fs::write(&file, &before).unwrap();
    let (status, body) = correlation_config_request(&app, "PUT", path, &good).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, saved) = correlation_config_request(&app, "GET", path, "").await;
    for (field, value) in narrow["match"].as_object().unwrap() {
        assert_eq!(&saved["playbooks"][0]["match"][field], value, "{saved}");
    }
    assert!(
        saved["playbooks"][1]["match"].get("source").is_none(),
        "{saved}"
    );
    let (status, _) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::OK);
    let (_, again) = correlation_config_request(&app, "GET", path, "").await;
    assert_eq!(again["playbooks"], saved["playbooks"]);
}

#[tokio::test]
async fn test_update_playbooks_invalid_json_returns_400() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/config/playbooks")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"playbooks":"https://canary.invalid/private-token"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(!body.to_string().contains("private-token"));
    assert!(!body.to_string().contains("https://"));
    assert!(
        validation_errors(&body)[0]
            .as_str()
            .is_some_and(|error| error.contains("invalid type")),
        "{body}"
    );
}

#[tokio::test]
async fn test_update_playbooks_success_writes_file() {
    let temp_dir = tempfile::tempdir().unwrap();
    let config_dir = temp_dir.path().to_path_buf();
    let app = setup_app_with_config_dir(config_dir.clone()).await;

    let body = r#"{
        "playbooks": [{
            "name": "syn_discard_test",
            "match": { "vector": "syn_flood", "require_top_ports": true },
            "steps": [
                { "action": "police", "rate_bps": 3000000, "ttl_seconds": 90 },
                { "action": "discard", "ttl_seconds": 240, "require_confidence_at_least": 0.8, "require_persistence_seconds": 120 }
            ]
        }]
    }"#;
    let mut body: serde_json::Value = serde_json::from_str(body).unwrap();
    body["revision"] = config_revision(&app, "/v1/config/playbooks").await;
    let body = body.to_string();

    // The update logs the warning startup and reload log for a second step.
    let logs = log_capture::CapturedLogs::default();
    let capture = log_capture::dispatch(
        tracing_subscriber::fmt()
            .without_time()
            .with_writer(logs.clone())
            .finish(),
    );
    let response = tracing::instrument::WithSubscriber::with_subscriber(
        app.oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/config/playbooks")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        ),
        capture,
    )
    .await
    .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let written = std::fs::read_to_string(config_dir.join("playbooks.yaml")).unwrap();
    assert!(written.contains("syn_discard_test"));
    assert!(written.contains("syn_flood"));
    let logs = logs.text();
    assert!(
        logs.contains("playbook steps are not executed") && logs.contains("syn_discard_test"),
        "{logs}"
    );
}

/// An unknown key at any level of the body is refused and named, and the file
/// is left as it was. The same body without the key saves, as a control.
#[tokio::test]
async fn test_update_playbooks_unknown_key_returns_400_and_keeps_file() {
    let playbook = r#"{"name":"udp","match":{"vector":"udp_flood"MATCH},"steps":[{"action":"police","rate_bps":5000000,"ttl_seconds":120STEP}]}"#;
    let body = |top: &str, matched: &str, step: &str| {
        let playbook = playbook.replace("MATCH", matched).replace("STEP", step);
        format!(r#"{{"playbooks":[{playbook}]{top}}}"#)
    };
    let put = |config_dir: std::path::PathBuf, body: String| async move {
        let app = setup_app_with_config_dir(config_dir).await;
        let mut value: serde_json::Value = serde_json::from_str(&body).unwrap();
        value["revision"] = config_revision(&app, "/v1/config/playbooks").await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/v1/config/playbooks")
                    .header("content-type", "application/json")
                    .body(Body::from(value.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&body).ok(),
        )
    };

    for (key, body) in [
        (
            "default_playbook",
            body(r#","default_playbook":{}"#, "", ""),
        ),
        ("detector", body("", r#","detector":"fastnetmon""#, "")),
        ("ttl", body("", "", r#","ttl":60"#)),
    ] {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("playbooks.yaml");
        std::fs::write(&path, "original\n").unwrap();
        let (status, json) = put(temp_dir.path().to_path_buf(), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key}");
        let json = json.unwrap();
        assert!(
            json["details"]["errors"][0]
                .as_str()
                .is_some_and(|error| error.contains(&format!("unknown field `{key}`"))),
            "{key}: {json}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original\n");
        assert!(
            !temp_dir.path().join("playbooks.yaml.bak").exists(),
            "{key}"
        );
    }

    let temp_dir = tempfile::tempdir().unwrap();
    let (status, _) = put(temp_dir.path().to_path_buf(), body("", "", "")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(temp_dir.path().join("playbooks.yaml").exists());
}

#[tokio::test]
async fn test_update_playbooks_bearer_operator_forbidden() {
    let app = setup_app_with_bearer().await;

    let body = r#"{
        "playbooks": [{
            "name": "test_playbook",
            "match": { "vector": "udp_flood" },
            "steps": [{ "action": "police", "rate_bps": 5000000, "ttl_seconds": 120 }]
        }]
    }"#;

    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/config/playbooks")
                .header("Authorization", format!("Bearer {TEST_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

// ─── Alerting PUT tests ───

#[tokio::test]
async fn test_update_alerting_success() {
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;

    let body = serde_json::json!({
        "destinations": [
            {
                "type": "slack",
                "webhook_url": "https://hooks.slack.com/services/T/B/xxx",
                "channel": "#alerts"
            }
        ],
        "events": ["mitigation.created", "mitigation.withdrawn"]
    });

    let (status, json) =
        correlation_config_request(&app, "PUT", "/v1/config/alerting", &body.to_string()).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["destinations"][0]["type"], "slack");
    assert_eq!(json["destinations"][0]["webhook_url"], "***");
    assert_eq!(json["events"].as_array().unwrap().len(), 2);
    assert!(json["revision"].is_string(), "{json}");

    // Verify file was written
    let alerting_path = dir.path().join("alerting.yaml");
    assert!(alerting_path.exists());
}

#[tokio::test]
async fn test_update_alerting_validation_error() {
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;

    let body = serde_json::json!({
        "destinations": [
            {
                "type": "slack",
                "webhook_url": "",
                "channel": "#alerts"
            }
        ],
        "events": []
    });

    let (status, response) =
        correlation_config_request(&app, "PUT", "/v1/config/alerting", &body.to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert!(!validation_errors(&response).is_empty());
}

#[tokio::test]
async fn test_update_alerting_invalid_json() {
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;
    let logs = log_capture::CapturedLogs::default();
    let _subscriber = log_capture::capture(
        tracing_subscriber::fmt()
            .json()
            .with_writer(logs.clone())
            .finish(),
    );
    for body in [
        "not-json-secret",
        r#"{"destinations":"wrong-shape-secret"}"#,
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/v1/config/alerting")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let text = logs.text();
    assert_eq!(text.matches("invalid alerting config payload").count(), 2);
    assert!(!text.contains("-secret"));
}

#[tokio::test]
async fn update_alerting_refuses_removed_escalated_event_with_guidance() {
    const CANARY: &str = "hunter2-canary";
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;
    let uri = "/v1/config/alerting";
    let path = dir.path().join("alerting.yaml");
    let (status, before) = correlation_config_request(&app, "GET", uri, "").await;
    assert_eq!(status, StatusCode::OK);

    for (body, expected_path) in [
        (
            serde_json::json!({"events": ["mitigation.escalated"]}),
            "events[0]:",
        ),
        (
            serde_json::json!({"events": ["mitigation.created", "mitigation.escalated"]}),
            "events[1]:",
        ),
        (
            serde_json::json!({
                "destinations": [{
                    "type": "generic",
                    "url": "https://example.invalid/hook",
                    "secret": CANARY,
                    "events": ["mitigation.created", "mitigation.escalated"],
                }],
                "events": [],
            }),
            "destinations[0].events[1]:",
        ),
    ] {
        let (status, response) =
            correlation_config_request(&app, "PUT", uri, &body.to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        let errors = validation_errors(&response);
        assert_eq!(errors.len(), 1, "{response}");
        let error = errors[0].as_str().unwrap();
        assert!(error.starts_with(expected_path), "{error}");
        assert!(
            error.contains("`mitigation.escalated` was removed"),
            "{error}"
        );
        assert!(
            error.contains("empty global list matches all events"),
            "{error}"
        );
        assert!(!error.contains(CANARY), "{error}");
        assert!(!path.exists(), "rejected PUT wrote alerting.yaml");
        let (_, current) = correlation_config_request(&app, "GET", uri, "").await;
        assert_eq!(current, before, "rejected PUT changed running alerting");
    }

    // Control: the same endpoint saves a valid configuration afterwards.
    let valid = serde_json::json!({
        "destinations": [{"type": "generic", "url": "https://example.invalid/hook"}],
        "events": ["mitigation.created"],
    });
    let (status, body) = correlation_config_request(&app, "PUT", uri, &valid.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(path.exists());
}

/// Operational events are selected only by `operations: true`; listing them
/// in `events` is refused with guidance, and the opt-in round-trips.
#[tokio::test]
async fn update_alerting_refuses_operations_events_and_keeps_the_opt_in() {
    const CANARY: &str = "hunter2-canary";
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;
    let uri = "/v1/config/alerting";
    let path = dir.path().join("alerting.yaml");
    for name in ["operations.degraded", "operations.recovered"] {
        for (body, expected_path) in [
            (serde_json::json!({"events": [name]}), "events[0]:"),
            (
                serde_json::json!({
                    "destinations": [{
                        "type": "generic",
                        "url": "https://example.invalid/hook",
                        "secret": CANARY,
                        "events": ["mitigation.created", name],
                    }],
                    "events": [],
                }),
                "destinations[0].events[1]:",
            ),
        ] {
            let (status, response) =
                correlation_config_request(&app, "PUT", uri, &body.to_string()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
            let errors = validation_errors(&response);
            assert_eq!(errors.len(), 1, "{response}");
            let error = errors[0].as_str().unwrap();
            assert!(error.starts_with(expected_path), "{error}");
            assert!(error.contains("set `operations: true`"), "{error}");
            assert!(!response.to_string().contains(CANARY), "{response}");
            assert!(!response.to_string().contains("https://"), "{response}");
            assert!(!path.exists(), "rejected PUT wrote alerting.yaml");
        }
    }

    let valid = serde_json::json!({
        "destinations": [
            {"type": "generic", "url": "https://example.invalid/hook", "operations": true},
            {"type": "generic", "url": "https://example.invalid/other"},
        ],
        "events": ["mitigation.created"],
    });
    let (status, body) = correlation_config_request(&app, "PUT", uri, &valid.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, current) = correlation_config_request(&app, "GET", uri, "").await;
    assert_eq!(current["destinations"][0]["operations"], true, "{current}");
    assert!(
        current["destinations"][1].get("operations").is_none(),
        "{current}"
    );
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("operations: true"), "{saved}");
}

#[tokio::test]
async fn test_update_alerting_operator_forbidden() {
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_bearer_with_config_dir(dir.path().to_path_buf()).await;

    let body = serde_json::json!({
        "destinations": [],
        "events": []
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/config/alerting")
                .header("Authorization", format!("Bearer {TEST_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_update_alerting_rejects_link_local_url() {
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;

    let body = serde_json::json!({
        "destinations": [
            {
                "type": "generic",
                "url": "https://169.254.169.254/latest/meta-data",
                "secret": "test",
                "headers": {}
            }
        ],
        "events": []
    });

    let (status, response) =
        correlation_config_request(&app, "PUT", "/v1/config/alerting", &body.to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert!(!validation_errors(&response).is_empty());
}

#[tokio::test]
async fn alert_destination_url_rejections_preserve_running_and_saved_config() {
    use prefixd::alerting::AlertingConfig;

    let dir = tempfile::tempdir().unwrap();
    let original = serde_json::json!({
        "destinations": [
            { "type": "slack", "webhook_url": "https://example.com/slack-secret" },
            { "type": "discord", "webhook_url": "https://example.com/discord-secret" },
            { "type": "teams", "webhook_url": "https://example.com/teams-secret" },
            {
                "type": "pagerduty", "events_url": "https://example.com/events",
                "routing_key": "original-routing-secret"
            },
            {
                "type": "generic", "url": "https://example.com/generic-secret",
                "secret": "original-signing-secret",
                "headers": { "Authorization": "original-header-secret" }
            }
        ],
        "events": ["mitigation.created"]
    });
    let config: AlertingConfig = serde_json::from_value(original.clone()).unwrap();
    assert!(config.validate().is_empty());
    let path = dir.path().join("alerting.yaml");
    config.save(&path).unwrap();
    let mut settings = test_settings();
    settings.alerting = config;
    let repo = Arc::new(MockRepository::new());
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        dir.path().to_path_buf(),
    )
    .unwrap();
    let app = create_test_router(state.clone());
    let request = |config: &serde_json::Value| {
        Request::builder()
            .method("PUT")
            .uri("/v1/config/alerting")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(config).unwrap()))
            .unwrap()
    };

    // Exercise the successful save path before checking rejection without mutation.
    let mut first = original.clone();
    first["revision"] = config_revision(&app, "/v1/config/alerting").await;
    let response = app.clone().oneshot(request(&first)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let current_service = state.alerting.read().await.clone();
    let current_config = serde_json::to_value(current_service.config()).unwrap();
    let loaded_at = *state.alerting_loaded_at.read().await;
    let saved = std::fs::read(&path).unwrap();
    let backup = std::fs::read(path.with_extension("yaml.bak")).unwrap();
    let audit_query = prefixd::db::ListParams {
        limit: 10,
        ..Default::default()
    };
    let audit = serde_json::to_value(repo.list_audit(&audit_query).await.unwrap()).unwrap();
    assert_eq!(
        audit.as_array().unwrap().len(),
        1,
        "positive save writes an audit row"
    );

    let revision = config_revision(&app, "/v1/config/alerting").await;
    for (index, kind, field) in [
        (0, "slack", "webhook_url"),
        (1, "discord", "webhook_url"),
        (2, "teams", "webhook_url"),
        (3, "pagerduty", "events_url"),
        (4, "generic", "url"),
    ] {
        for host in [
            "[::1]",
            "[fe80::1]",
            "[::ffff:127.0.0.1]",
            "[::ffff:10.0.0.1]",
        ] {
            let mut incoming = original.clone();
            incoming["revision"] = revision.clone();
            incoming["destinations"][index][field] =
                format!("https://user:request-secret@{host}/hook?token=request-secret").into();
            let response = app.clone().oneshot(request(&incoming)).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{kind}: {host}");
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                validation_errors(&body),
                &[format!(
                    "destination[{index}] ({kind}): {field} host IP is not allowed"
                )]
            );
            let current = state.alerting.read().await.clone();
            assert!(Arc::ptr_eq(&current, &current_service));
            assert_eq!(
                serde_json::to_value(current.config()).unwrap(),
                current_config
            );
            assert_eq!(*state.alerting_loaded_at.read().await, loaded_at);
            assert_eq!(std::fs::read(&path).unwrap(), saved);
            assert_eq!(
                std::fs::read(path.with_extension("yaml.bak")).unwrap(),
                backup
            );
            assert_eq!(
                serde_json::to_value(AlertingConfig::load(&path).unwrap()).unwrap(),
                current_config
            );
            assert_eq!(
                serde_json::to_value(repo.list_audit(&audit_query).await.unwrap()).unwrap(),
                audit
            );
        }
    }
}

#[tokio::test]
async fn alerting_editor_keeps_env_backed_secrets_out_of_saved_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alerting.yaml");
    // PATH is set in every test environment, so no test mutates the environment.
    let path_value = std::env::var("PATH").unwrap();
    let mut settings = test_settings();
    settings.alerting = serde_json::from_value(serde_json::json!({
        "destinations": [{ "type": "pagerduty", "routing_key_env": "PATH" }],
    }))
    .unwrap();
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        dir.path().to_path_buf(),
    )
    .unwrap();
    let app = create_test_router(state.clone());
    let send = |method: &str, body: Option<serde_json::Value>| {
        let request = Request::builder()
            .method(method)
            .uri("/v1/config/alerting")
            .header("content-type", "application/json");
        let body = body.map_or_else(Body::empty, |body| {
            Body::from(serde_json::to_vec(&body).unwrap())
        });
        let app = app.clone();
        async move {
            let response = app.oneshot(request.body(body).unwrap()).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            )
        }
    };

    // The dashboard round-trips GET output, including the `***` sentinel.
    let (status, current) = send("GET", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current["destinations"][0]["routing_key"], "***");
    assert_eq!(current["destinations"][0]["routing_key_env"], "PATH");
    let (status, body) = send("PUT", Some(current.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("routing_key_env: PATH"), "{saved}");
    assert!(!saved.contains(&path_value));
    let (status, current) = send("GET", None).await;
    assert_eq!(status, StatusCode::OK, "{current}");

    let refused = "destination[0] (pagerduty): set *_env keys in alerting.yaml on the controller \
                   host; the editor keeps one only for an unchanged destination";
    let mut retargeted = current.clone();
    retargeted["destinations"][0]["events_url"] = "https://attacker.example/x".into();
    for (destination, error) in [
        (retargeted["destinations"][0].clone(), refused),
        (
            serde_json::json!({ "type": "pagerduty", "routing_key_env": "DATABASE_URL" }),
            refused,
        ),
        (
            serde_json::json!({ "type": "pagerduty", "routing_key": "${PAGERDUTY_ROUTING_KEY}" }),
            "destination[0] (pagerduty): routing_key looks like ${VAR} substitution, which \
             prefixd does not perform; set the value, or use the matching *_env key where one \
             exists",
        ),
    ] {
        let (status, body) = send(
            "PUT",
            Some(serde_json::json!({
                "destinations": [destination],
                "revision": current["revision"],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(validation_errors(&body), &[error]);
        assert!(!body.to_string().contains(&path_value));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), saved);
        let (_, running) = send("GET", None).await;
        assert_eq!(running, current);
    }
}

/// End-to-end HTTP tests for position-based (`saved_index`) alerting secret
/// merge: GET returns `saved_index`, PUT resolves `***` and `*_env` only from
/// that position, never guesses by channel/region/URL, never leaks secrets in
/// errors, and never writes or accepts `saved_index` in `alerting.yaml`.
#[tokio::test]
async fn alerting_secret_merge_uses_saved_index_without_guessing() {
    use prefixd::alerting::AlertingConfig;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alerting.yaml");
    let mut settings = test_settings();
    settings.alerting = serde_json::from_value(serde_json::json!({
        "destinations": [
            {
                "type": "slack",
                "webhook_url": "https://hooks.slack.com/services/T1/B1/secret-s1",
                "channel": "#a",
            },
            {
                "type": "slack",
                "webhook_url": "https://hooks.slack.com/services/T1/B2/secret-s2",
                "channel": "#b",
            },
        ],
    }))
    .unwrap();
    settings.alerting.save(&path).unwrap();
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        dir.path().to_path_buf(),
    )
    .unwrap();
    let app = create_test_router(state.clone());

    let send = |method: &str, body: Option<serde_json::Value>| {
        let request = Request::builder()
            .method(method)
            .uri("/v1/config/alerting")
            .header("content-type", "application/json");
        let body = body.map_or_else(Body::empty, |body| {
            Body::from(serde_json::to_vec(&body).unwrap())
        });
        let app = app.clone();
        async move {
            let response = app.oneshot(request.body(body).unwrap()).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            )
        }
    };

    // 1. GET returns saved_index 0 and 1.
    let (status, initial) = send("GET", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial["destinations"][0]["saved_index"], 0, "{initial}");
    assert_eq!(initial["destinations"][1]["saved_index"], 1, "{initial}");

    // 2. Rename Slack card 0 (#a -> #b) while keeping card 1 (#b): both URLs stay right.
    let mut both_b = initial.clone();
    both_b["destinations"][0]["channel"] = "#b".into();
    let (status, after_both_b) = send("PUT", Some(both_b)).await;
    assert_eq!(status, StatusCode::OK, "{after_both_b}");
    let yaml = std::fs::read_to_string(&path).unwrap();
    assert!(
        !yaml.contains("saved_index"),
        "saved_index leaked to YAML: {yaml}"
    );
    let live = serde_json::to_value(state.alerting.read().await.config()).unwrap();
    assert_eq!(
        live["destinations"][0]["webhook_url"],
        "https://hooks.slack.com/services/T1/B1/secret-s1"
    );
    assert_eq!(
        live["destinations"][1]["webhook_url"],
        "https://hooks.slack.com/services/T1/B2/secret-s2"
    );

    // 3. Reorder [card 1, card 0] keeps [S2, S1].
    let reordered = serde_json::json!({
        "revision": after_both_b["revision"],
        "destinations": [
            after_both_b["destinations"][1],
            after_both_b["destinations"][0],
        ],
        "events": [],
    });
    let (status, after_reorder) = send("PUT", Some(reordered)).await;
    assert_eq!(status, StatusCode::OK, "{after_reorder}");
    let live = serde_json::to_value(state.alerting.read().await.config()).unwrap();
    assert_eq!(
        live["destinations"][0]["webhook_url"],
        "https://hooks.slack.com/services/T1/B2/secret-s2"
    );
    assert_eq!(
        live["destinations"][1]["webhook_url"],
        "https://hooks.slack.com/services/T1/B1/secret-s1"
    );
    // Reorder back to [S1 (#a), S2 (#b)] for the remove+rename check.
    let mut restored = serde_json::json!({
        "revision": after_reorder["revision"],
        "destinations": [
            after_reorder["destinations"][1],
            after_reorder["destinations"][0],
        ],
        "events": [],
    });
    restored["destinations"][0]["channel"] = "#a".into();
    let (status, back) = send("PUT", Some(restored)).await;
    assert_eq!(status, StatusCode::OK, "{back}");

    // 4. Remove card 1 (#b, S2) and rename card 0 (#a -> #b): S1 is kept, S2 is NOT stolen.
    let mut keep_one = back["destinations"][0].clone();
    keep_one["channel"] = "#b".into();
    let (status, after_remove_rename) = send(
        "PUT",
        Some(serde_json::json!({
            "revision": back["revision"],
            "destinations": [keep_one],
            "events": [],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_remove_rename}");
    let live = serde_json::to_value(state.alerting.read().await.config()).unwrap();
    assert_eq!(live["destinations"].as_array().unwrap().len(), 1);
    assert_eq!(
        live["destinations"][0]["webhook_url"],
        "https://hooks.slack.com/services/T1/B1/secret-s1"
    );

    // 5. Stale revision with old saved_index is refused with 409 before merging.
    let (status, stale) = send(
        "PUT",
        Some(serde_json::json!({
            "revision": back["revision"],
            "destinations": [back["destinations"][0]],
            "events": [],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");

    // 6. OpsGenie two-step: saved [us: K1, eu: K2]; change card 0 region to eu with "***"
    //    -> refused naming destination[0] (not card 1); re-enter K1_eu on card 0 -> both right.
    let (status, og_saved) = send(
        "PUT",
        Some(serde_json::json!({
            "revision": after_remove_rename["revision"],
            "destinations": [
                { "type": "opsgenie", "api_key": "opsgenie-secret-k1", "region": "us" },
                { "type": "opsgenie", "api_key": "opsgenie-secret-k2", "region": "eu" },
            ],
            "events": [],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{og_saved}");

    let mut og_step1 = og_saved.clone();
    og_step1["destinations"][0]["region"] = "eu".into();
    let (status, og_refused) = send("PUT", Some(og_step1.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{og_refused}");
    let errs = validation_errors(&og_refused);
    assert_eq!(errs.len(), 1, "{og_refused}");
    assert!(
        errs[0]
            .as_str()
            .unwrap()
            .starts_with("destination[0] (opsgenie):"),
        "{og_refused}"
    );
    assert!(!og_refused.to_string().contains("opsgenie-secret-k1"));
    assert!(!og_refused.to_string().contains("opsgenie-secret-k2"));

    // Step 2: re-enter secret on card 0 only; card 1 keeps K2 via saved_index: 1.
    og_step1["destinations"][0]["api_key"] = "opsgenie-secret-k1-eu".into();
    let (status, og_step2) = send("PUT", Some(og_step1)).await;
    assert_eq!(status, StatusCode::OK, "{og_step2}");
    let live = serde_json::to_value(state.alerting.read().await.config()).unwrap();
    assert_eq!(live["destinations"][0]["api_key"], "opsgenie-secret-k1-eu");
    assert_eq!(live["destinations"][1]["api_key"], "opsgenie-secret-k2");

    // 7. "***" without saved_index is refused (no guessing fallback).
    let (status, no_pos) = send(
        "PUT",
        Some(serde_json::json!({
            "revision": og_step2["revision"],
            "destinations": [
                { "type": "opsgenie", "api_key": "***", "region": "eu" },
            ],
            "events": [],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{no_pos}");
    assert!(
        validation_errors(&no_pos)[0]
            .as_str()
            .unwrap()
            .contains("destination[0] (opsgenie)"),
        "{no_pos}"
    );

    // 8. alerting.yaml refuses saved_index if someone writes it into the file.
    let bad_file = "destinations:\n  - type: slack\n    saved_index: 0\n    webhook_url: https://hooks.slack.com/services/T/B/X\n";
    let err = AlertingConfig::from_yaml(bad_file)
        .expect_err("alerting.yaml must refuse saved_index")
        .to_string();
    assert!(err.contains("saved_index"), "{err}");
}

#[tokio::test]
async fn test_reload_config_reloads_alerting_yaml() {
    let dir = tempfile::tempdir().unwrap();
    reload::complete(dir.path(), &test_settings());
    let config_dir = dir.path().to_path_buf();
    let app = setup_app_with_config_dir(config_dir.clone()).await;

    std::fs::write(
        config_dir.join("alerting.yaml"),
        r##"
destinations:
  - type: slack
    webhook_url: https://hooks.slack.com/services/T/B/C
    channel: "#ops-alerts"
events:
  - mitigation.created
"##,
    )
    .unwrap();

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/config/reload")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        json["reloaded"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "alerting")
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/config/alerting")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["destinations"][0]["type"], "slack");
    assert_eq!(json["events"][0], "mitigation.created");
}

#[tokio::test]
async fn test_cursor_pagination_mitigations() {
    let app = setup_app().await;

    // Ingest 3 events to create 3 mitigations
    for i in 0..3 {
        let body = serde_json::json!({
            "timestamp": format!("2026-01-16T14:00:0{}Z", i),
            "source": "test",
            "victim_ip": format!("203.0.113.{}", 50 + i),
            "vector": "udp_flood",
            "pps": 50000
        });
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    // Page 1: limit=2
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations?limit=2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["count"], 2);
    assert_eq!(json["has_more"], true);
    assert!(
        json["next_cursor"].is_string(),
        "next_cursor should be present"
    );

    // Page 2: use cursor
    let cursor = json["next_cursor"].as_str().unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/mitigations?limit=2&cursor={}", cursor))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["count"], 1);
    assert_eq!(json["has_more"], false);
    assert!(json["next_cursor"].is_null(), "no more pages");
}

#[tokio::test]
async fn test_mitigation_cursor_preserves_ties_and_nanosecond_positions() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::domain::{
        ActionParams, ActionType, MatchCriteria, Mitigation, MitigationIntent, MitigationStatus,
    };
    use std::collections::BTreeSet;
    use uuid::Uuid;

    let (app, repo) = setup_app_correlation_with_repo(1, 0.5).await;
    let timestamp: Timestamp = "2026-10-18T12:00:00.123456789Z".parse().unwrap();
    let pop_a = "Edge / β +1";
    let pop_b = "iad1";
    // Interleave POPs and insert out of timestamp/UUID order; six rows fail other filters.
    for id in [2_u128, 7, 5, 3, 6, 4, 1, 8, 9, 10, 11, 12, 13] {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: Some("cursor_customer".into()),
                service_id: None,
                pop: if id % 2 == 0 { pop_b } else { pop_a }.into(),
                match_criteria: MatchCriteria {
                    dst_prefix: "203.0.113.10/32".into(),
                    protocol: Some(17),
                    dst_ports: vec![1000 + u16::try_from(id).unwrap()],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 300,
                reason: "cursor fixture".into(),

                unban_hold_seconds: 0,
            },
            "203.0.113.10".into(),
            AttackVector::UdpFlood,
        );
        mitigation.mitigation_id = Uuid::from_u128(id);
        mitigation.created_at = match id {
            2 => timestamp + SignedDuration::from_nanos(1),
            1 => timestamp - SignedDuration::from_nanos(1),
            8 => timestamp - SignedDuration::from_nanos(3),
            9 => timestamp + SignedDuration::from_nanos(2),
            _ => timestamp,
        };
        mitigation.status = if id % 2 == 0 {
            MitigationStatus::Escalated
        } else {
            MitigationStatus::Active
        };
        match id {
            10 => mitigation.status = MitigationStatus::Withdrawn,
            11 => mitigation.customer_id = Some("other_customer".into()),
            12 => {
                mitigation.victim_ip = "203.0.113.11".into();
                mitigation.match_criteria.dst_prefix = "203.0.113.11/32".into();
                mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
            }
            _ => {}
        }
        repo.insert_mitigation(&mitigation).await.unwrap();
    }
    let acknowledged_ids: Vec<_> = (1..=12).map(Uuid::from_u128).collect();
    let acknowledged = repo
        .acknowledge_mitigations(&acknowledged_ids, "cursor-operator")
        .await
        .unwrap();
    assert_eq!(
        acknowledged.into_iter().collect::<BTreeSet<_>>(),
        acknowledged_ids.into_iter().collect::<BTreeSet<_>>()
    );
    let start = (timestamp - SignedDuration::from_nanos(2)).to_string();
    let end = (timestamp + SignedDuration::from_nanos(2)).to_string();
    let filters = format!(
        "status=active,escalated&customer_id=cursor_customer&victim_ip=203.0.113.10&acknowledged=true&start={start}&end={end}"
    );
    let every_id = vec![2_u128, 7, 6, 5, 4, 3, 1];
    let mut scoped_sets = Vec::new();
    for (selected_pop, expected_ids) in [
        (None, every_id.clone()),
        (Some("all"), every_id),
        (Some(pop_a), vec![7, 5, 3, 1]),
        (Some(pop_b), vec![2, 6, 4]),
        (Some("unknown"), vec![]),
        (Some("IAD1"), vec![]),
        (Some(" "), vec![]),
    ] {
        let suffix = selected_pop
            .map(|pop| format!("&pop={}", urlencoding::encode(pop)))
            .unwrap_or_default();
        let expected_counts: Vec<_> = if expected_ids.is_empty() {
            vec![0]
        } else {
            expected_ids.chunks(2).map(|page| page.len()).collect()
        };
        let mut cursor = None;
        let mut ids = Vec::new();
        let mut unique = BTreeSet::new();
        for (page_index, expected_count) in expected_counts.into_iter().enumerate() {
            let mut uri = format!("/v1/mitigations?limit=2&{filters}{suffix}");
            if let Some(value) = &cursor {
                uri.push_str(&format!("&cursor={value}"));
            }
            let response = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                json["count"],
                expected_count,
                "page {} cursor_present={} selected_pop={selected_pop:?}",
                page_index + 1,
                cursor.is_some()
            );
            for row in json["mitigations"].as_array().unwrap() {
                let id = Uuid::parse_str(row["mitigation_id"].as_str().unwrap()).unwrap();
                assert!(unique.insert(id), "duplicate mitigation across pages");
                assert_eq!(row["customer_id"], "cursor_customer");
                assert_eq!(row["victim_ip"], "203.0.113.10");
                assert!(row["acknowledged_at"].is_string());
                if let Some(pop) = selected_pop.filter(|pop| *pop != "all") {
                    assert_eq!(row["pop"], pop);
                }
                ids.push(id);
            }
            cursor = json["next_cursor"].as_str().map(str::to_owned);
            assert_eq!(json["has_more"], cursor.is_some());
            if let Some(value) = &cursor {
                assert!(value.starts_with("m1."));
                assert!(value.len() <= 128);
            }
        }
        let expected: Vec<_> = expected_ids.into_iter().map(Uuid::from_u128).collect();
        assert_eq!(ids, expected);
        assert_eq!(unique, expected.into_iter().collect());
        assert!(cursor.is_none());
        if selected_pop == Some(pop_a) || selected_pop == Some(pop_b) {
            scoped_sets.push(unique);
        }
    }
    assert!(scoped_sets[0].is_disjoint(&scoped_sets[1]));
    assert_eq!(scoped_sets[0].len() + scoped_sets[1].len(), 7);
}

#[tokio::test]
async fn test_mitigation_pop_filter_rejects_empty_and_nul() {
    let app = setup_app().await;
    for value in ["", "%00", "iad%001"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/mitigations?pop={value}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "pop={value}");
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            json["error"]
                .as_str()
                .unwrap()
                .contains("invalid POP filter")
        );
    }
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations?pop=iad1&pop=other")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_mitigation_cursor_rejects_invalid_superseded_and_oversized_values() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let app = setup_app().await;
    let timestamp = "2026-10-18T12:00:00Z";
    let id = "00000000-0000-0000-0000-000000000001";
    let encode = |value: &str| URL_SAFE_NO_PAD.encode(value.as_bytes());
    // The parser ignores a zone name after the offset. These otherwise valid
    // payloads isolate the encoded-input length guard.
    let boundary_timestamp = format!("{timestamp}[{}]", "A".repeat(34));
    let oversized_timestamp = format!("{timestamp}[{}]", "A".repeat(35));
    for value in [&boundary_timestamp, &oversized_timestamp] {
        assert_eq!(
            value.parse::<jiff::Timestamp>().unwrap(),
            timestamp.parse::<jiff::Timestamp>().unwrap()
        );
    }
    let boundary_cursor = format!("m1.{}", encode(&format!("{boundary_timestamp}\n{id}")));
    let oversized_cursor = format!("m1.{}", encode(&format!("{oversized_timestamp}\n{id}")));
    assert_eq!(boundary_cursor.len(), 127);
    assert_eq!(oversized_cursor.len(), 129);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/mitigations?cursor={boundary_cursor}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let empty: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(empty["count"], 0);
    assert_eq!(empty["has_more"], false);
    assert!(empty["next_cursor"].is_null());
    let values = [
        String::new(),
        "garbage".into(),
        "m1.".into(),
        "m1.!".into(),
        "m1._w".into(),
        encode(timestamp),
        format!("m2.{}", encode(&format!("{timestamp}\n{id}"))),
        format!("m1.{}", encode(timestamp)),
        format!("m1.{}", encode(&format!("not-a-timestamp\n{id}"))),
        format!("m1.{}", encode(&format!("{timestamp}\nnot-a-uuid"))),
        format!("m1.{}", encode(&format!("{timestamp}\n{id}\nextra"))),
        format!("m1.{}=", encode(&format!("{timestamp}\n{id}"))),
        format!("m1.{}", "A".repeat(125)), // Exactly the encoded-input bound, but malformed.
        format!("m1.{}", "A".repeat(126)), // One byte beyond the bound.
        "m1.%C3%A9".into(),
        oversized_cursor,
    ];
    for value in values {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/mitigations?cursor={value}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "cursor {value:?}"
        );
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            json["error"]
                .as_str()
                .unwrap()
                .contains("invalid mitigation cursor")
        );
        assert!(
            json["error"]
                .as_str()
                .unwrap()
                .contains("fresh mitigation listing")
        );
    }
}

#[tokio::test]
async fn test_cursor_pagination_events() {
    let app = setup_app().await;

    // Ingest 3 events
    for i in 0..3 {
        let body = serde_json::json!({
            "timestamp": format!("2026-01-16T14:00:0{}Z", i),
            "source": "test",
            "victim_ip": format!("203.0.113.{}", 60 + i),
            "vector": "udp_flood",
            "pps": 50000
        });
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
    }

    // Page 1: limit=2
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/events?limit=2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["count"], 2);
    assert_eq!(json["has_more"], true);

    // Page 2
    let cursor = json["next_cursor"].as_str().unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/events?limit=2&cursor={}", cursor))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["count"], 1);
    assert_eq!(json["has_more"], false);
}

#[tokio::test]
async fn test_date_range_filtering_events() {
    let app = setup_app().await;

    // Ingest event
    let body = r#"{
        "timestamp": "2026-01-16T14:00:00Z",
        "source": "test",
        "victim_ip": "203.0.113.70",
        "vector": "udp_flood",
        "pps": 50000
    }"#;
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    // Query with date range that includes the event
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/events?start=2020-01-01T00:00:00Z&end=2030-01-01T00:00:00Z")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["count"].as_u64().unwrap() >= 1);

    // Query with date range that excludes the event (future only)
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/events?start=2030-01-01T00:00:00Z")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["count"], 0);
}

#[tokio::test]
async fn test_bulk_acknowledge_mitigations() {
    let app = setup_app().await;

    // Ingest 2 events
    for i in 0..2 {
        let body = serde_json::json!({
            "timestamp": format!("2026-01-16T14:00:0{}Z", i),
            "source": "test",
            "victim_ip": format!("203.0.113.{}", 80 + i),
            "vector": "udp_flood",
            "pps": 50000
        });
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
    }

    // Get mitigation IDs
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let mitigations = json["mitigations"].as_array().unwrap();
    assert!(mitigations.len() >= 2);

    let id1 = mitigations[0]["mitigation_id"].as_str().unwrap();
    let id2 = mitigations[1]["mitigation_id"].as_str().unwrap();
    let fake_id = "00000000-0000-0000-0000-000000000000";

    // Bulk acknowledge: 2 real + 1 fake
    let ack_body = serde_json::json!({
        "mitigation_ids": [id1, id2, fake_id],
        "operator_id": "test_operator"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations/acknowledge")
                .header("content-type", "application/json")
                .body(Body::from(ack_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["acknowledged"], 2);
    assert_eq!(json["failed"], 1);
    assert_eq!(json["results"][2]["code"], "acknowledgment_rejected");
    assert!(json["results"][0].get("code").is_none());

    // Verify acknowledged filter: acknowledged=true
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations?acknowledged=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["count"], 2);

    // acknowledged=false should return 0
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations?acknowledged=false")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["count"], 0);

    // Re-acknowledge should fail (already acknowledged)
    let ack_body = serde_json::json!({
        "mitigation_ids": [id1],
        "operator_id": "test_operator"
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations/acknowledge")
                .header("content-type", "application/json")
                .body(Body::from(ack_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["acknowledged"], 0);
    assert_eq!(json["failed"], 1);
}

// ---------------------------------------------------------------------------
// Event batch ingestion
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_batch_event_ingestion_all_accepted() {
    let app = setup_app().await;

    let body = serde_json::json!({
        "events": [
            {
                "timestamp": "2026-01-16T14:00:00Z",
                "source": "fastnetmon",
                "victim_ip": "203.0.113.200",
                "vector": "udp_flood",
                "pps": 50000
            },
            {
                "timestamp": "2026-01-16T14:00:01Z",
                "source": "fastnetmon",
                "victim_ip": "203.0.113.201",
                "vector": "syn_flood",
                "bps": 1000000000
            },
            {
                "timestamp": "2026-01-16T14:00:02Z",
                "source": "fastnetmon",
                "victim_ip": "203.0.113.202",
                "vector": "icmp_flood",
                "pps": 100000
            }
        ]
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["accepted"], 3);
    assert_eq!(json["rejected"], 0);
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    for (i, r) in results.iter().enumerate() {
        assert_eq!(r["index"], i);
        assert!(r["event_id"].is_string());
        assert!(!r["status"].as_str().unwrap().contains("rejected"));
    }
}

#[tokio::test]
async fn test_batch_event_ingestion_partial_success() {
    let app = setup_app().await;

    let body = serde_json::json!({
        "events": [
            {
                "timestamp": "2026-01-16T14:00:00Z",
                "source": "fastnetmon",
                "victim_ip": "203.0.113.210",
                "vector": "udp_flood",
                "pps": 50000
            },
            {
                "timestamp": "2026-01-16T14:00:01Z",
                "source": "fastnetmon",
                "victim_ip": "https://canary.invalid/private-token",
                "vector": "syn_flood"
            },
            {
                "timestamp": "2026-01-16T14:00:02Z",
                "source": "fastnetmon",
                "victim_ip": "203.0.113.211",
                "vector": "ack_flood",
                "pps": 80000
            }
        ]
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["accepted"], 2);
    assert_eq!(json["rejected"], 1);
    let results = json["results"].as_array().unwrap();
    assert_eq!(results[1]["status"], "rejected");
    assert!(results[1]["error"].as_str().unwrap().contains("IP"));
    assert!(!json.to_string().contains("private-token"));
    assert_eq!(results[1]["code"], "validation_failed");
    assert!(results[0].get("code").is_none());
    assert!(results[2].get("code").is_none());
}

#[tokio::test]
async fn test_batch_event_ingestion_rejects_one_scope_selector_item_only() {
    let app = setup_app().await;
    let body = serde_json::json!({
        "events": [
            {
                "timestamp": "2026-01-16T14:00:00Z",
                "source": "fastnetmon",
                "victim_ip": "203.0.113.200",
                "vector": "udp_flood",
                "rd": "64500:40"
            },
            {
                "timestamp": "2026-01-16T14:00:01Z",
                "source": "fastnetmon",
                "victim_ip": "203.0.113.201",
                "vector": "udp_flood"
            }
        ]
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["accepted"], 1, "{json}");
    assert_eq!(json["rejected"], 1, "{json}");
    let results = json["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], "rejected");
    assert_eq!(results[0]["code"], "invalid_body");
    assert!(
        results[0]["error"]
            .as_str()
            .unwrap()
            .contains("routing scope")
    );
    assert_ne!(results[1]["status"], "rejected");
}

#[tokio::test]
async fn test_batch_event_ingestion_empty_batch() {
    let app = setup_app().await;

    let body = serde_json::json!({ "events": [] });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_batch_event_ingestion_exceeds_limit() {
    let app = setup_app().await;

    let events: Vec<serde_json::Value> = (0..101)
        .map(|i| {
            serde_json::json!({
                "timestamp": "2026-01-16T14:00:00Z",
                "source": "test",
                "victim_ip": format!("203.0.113.{}", i % 256),
                "vector": "udp_flood"
            })
        })
        .collect();

    let body = serde_json::json!({ "events": events });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// Incident reports
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_incident_report_by_mitigation_id() {
    let app = setup_app().await;

    // Ingest event to create a mitigation
    let body = serde_json::json!({
        "timestamp": "2026-01-16T14:00:00Z",
        "source": "fastnetmon",
        "victim_ip": "203.0.113.230",
        "vector": "udp_flood",
        "bps": 5000000000i64,
        "pps": 500000
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let event_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let mitigation_id = event_json["mitigation_id"].as_str().unwrap_or_default();

    // Generate report by mitigation_id
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/reports/incident?mitigation_id={}",
                    mitigation_id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let ct = response
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.contains("text/markdown"));

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let markdown = String::from_utf8(body.to_vec()).unwrap();
    assert!(markdown.contains("# Incident Report"));
    assert!(markdown.contains("203.0.113.230"));
    assert!(markdown.contains("## Summary"));
    assert!(markdown.contains("## Timeline"));
    assert!(markdown.contains("## Events"));
    assert!(markdown.contains("## Mitigations"));
}

#[tokio::test]
async fn test_incident_report_by_ip() {
    let app = setup_app().await;

    // Ingest event
    let body = serde_json::json!({
        "timestamp": "2026-01-16T15:00:00Z",
        "source": "fastnetmon",
        "victim_ip": "203.0.113.231",
        "vector": "syn_flood",
        "bps": 2000000000i64
    });
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    // Generate report by IP
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/reports/incident?ip=203.0.113.231")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let markdown = String::from_utf8(body.to_vec()).unwrap();
    assert!(markdown.contains("# Incident Report"));
    assert!(markdown.contains("203.0.113.231"));
}

#[tokio::test]
async fn test_incident_report_missing_params() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/reports/incident")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// Per-destination event routing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_alerting_config_per_destination_events_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let alerting_path = dir.path().join("alerting.yaml");
    std::fs::write(
        &alerting_path,
        r#"
destinations:
  - type: generic
    url: "https://example.com/all"
  - type: generic
    url: "https://example.com/critical"
    events:
      - mitigation.created
      - mitigation.expired
events:
  - mitigation.created
  - mitigation.withdrawn
"#,
    )
    .unwrap();

    let config = prefixd::alerting::AlertingConfig::load(&alerting_path).unwrap();
    assert_eq!(config.destinations.len(), 2);

    // First dest has no per-destination events
    assert!(config.destinations[0].events().is_empty());
    // Second dest has per-destination events
    assert_eq!(config.destinations[1].events().len(), 2);

    // Save and reload
    config.save(&alerting_path).unwrap();
    let reloaded = prefixd::alerting::AlertingConfig::load(&alerting_path).unwrap();
    assert_eq!(reloaded.destinations[1].events().len(), 2);
}

// ---------------------------------------------------------------------------
// Notification preferences API
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_notification_preferences_get_default() {
    let (app, cookie) = admin_session_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("GET")
                .uri("/v1/preferences")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["muted_events"], serde_json::json!([]));
    assert_eq!(json["quiet_hours_start"], serde_json::Value::Null);
    assert_eq!(json["quiet_hours_end"], serde_json::Value::Null);
}

#[tokio::test]
async fn test_notification_preferences_put_invalid_hour() {
    let (app, cookie) = admin_session_app().await;

    let body = serde_json::json!({
        "muted_events": [],
        "quiet_hours_start": 25,
        "quiet_hours_end": 8,
    });

    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("PUT")
                .uri("/v1/preferences")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_notification_preferences_put_invalid_event() {
    let (app, cookie) = admin_session_app().await;

    let body = serde_json::json!({
        "muted_events": ["not.a.real.event"],
        "quiet_hours_start": null,
        "quiet_hours_end": null,
    });

    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("PUT")
                .uri("/v1/preferences")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn notification_preferences_strip_removed_mute_and_refuse_it_on_put() {
    let (app, cookie, repo, operator) = admin_session_fixture().await;
    let stored = prefixd::db::NotificationPreferences {
        muted_events: vec!["mitigation.escalated".into(), "mitigation.expired".into()],
        quiet_hours_start: Some(22),
        quiet_hours_end: Some(6),
    };
    repo.upsert_notification_preferences(operator.operator_id, &stored)
        .await
        .unwrap();

    async fn send(
        app: &axum::Router,
        method: &str,
        cookie: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = Request::builder()
            .method(method)
            .uri("/v1/preferences")
            .header("cookie", cookie);
        let body = match body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let response = app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, json)
    }

    // GET omits only the removed mute and preserves quiet hours and other mutes.
    let (status, json) = send(&app, "GET", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let expected_stored_view = serde_json::json!({
        "muted_events": ["mitigation.expired"],
        "quiet_hours_start": 22,
        "quiet_hours_end": 6,
    });
    assert_eq!(json, expected_stored_view);

    // Both escalation-only and mixed PUTs are refused with guidance, and the
    // stored preferences (including the legacy entry) remain.
    for muted_events in [
        vec!["mitigation.escalated"],
        vec!["mitigation.created", "mitigation.escalated"],
    ] {
        let (status, body) = send(
            &app,
            "PUT",
            &cookie,
            Some(serde_json::json!({
                "muted_events": muted_events,
                "quiet_hours_start": 2,
                "quiet_hours_end": 8,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let errors = validation_errors(&body);
        assert_eq!(errors.len(), 1, "{body}");
        assert!(
            errors[0]
                .as_str()
                .unwrap()
                .contains("remove it from `muted_events`"),
            "{body}"
        );
        let (_, still) = send(&app, "GET", &cookie, None).await;
        assert_eq!(still, expected_stored_view);
        let persisted = repo
            .get_notification_preferences(operator.operator_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.muted_events, stored.muted_events,
            "refused PUT changed stored mutes"
        );
        assert_eq!(persisted.quiet_hours_start, Some(22));
        assert_eq!(persisted.quiet_hours_end, Some(6));
    }

    // A save from the sanitized GET output replaces the legacy row and keeps
    // the other mutes and quiet hours.
    let updated = serde_json::json!({
        "muted_events": ["mitigation.created", "mitigation.expired", "event.not_owned"],
        "quiet_hours_start": 22,
        "quiet_hours_end": 6,
    });
    let (status, body) = send(&app, "PUT", &cookie, Some(updated.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, json) = send(&app, "GET", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json, updated);
    let persisted = repo
        .get_notification_preferences(operator.operator_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        persisted.muted_events,
        vec![
            "mitigation.created",
            "mitigation.expired",
            "event.not_owned"
        ]
    );
    assert_eq!(persisted.quiet_hours_start, Some(22));
    assert_eq!(persisted.quiet_hours_end, Some(6));
}

#[tokio::test]
async fn test_notification_preferences_accept_operations_mutes_only() {
    let (app, cookie) = admin_session_app().await;
    let put = |muted: serde_json::Value| {
        let app = app.clone();
        let cookie = cookie.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .header("cookie", &cookie)
                    .method("PUT")
                    .uri("/v1/preferences")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "muted_events": muted,
                            "quiet_hours_start": null,
                            "quiet_hours_end": null,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    assert_eq!(
        put(serde_json::json!([
            "operations.degraded",
            "operations.recovered"
        ]))
        .await,
        StatusCode::OK
    );
    assert_eq!(
        put(serde_json::json!(["operations.bogus"])).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn test_notification_preferences_put_half_configured_quiet_hours() {
    let (app, cookie) = admin_session_app().await;

    let body = serde_json::json!({
        "muted_events": [],
        "quiet_hours_start": 2,
        "quiet_hours_end": null,
    });

    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("PUT")
                .uri("/v1/preferences")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_notification_preferences_response_includes_null_quiet_hours() {
    let (app, cookie) = admin_session_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("GET")
                .uri("/v1/preferences")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let raw = String::from_utf8_lossy(&body);
    assert!(raw.contains("\"quiet_hours_start\":null"));
    assert!(raw.contains("\"quiet_hours_end\":null"));
}

// ==========================================================================
// Correlation integration tests
// ==========================================================================

fn test_settings_with_correlation(
    enabled: bool,
    min_sources: u32,
    confidence_threshold: f32,
) -> Settings {
    let mut settings = test_settings();
    settings.correlation = prefixd::correlation::CorrelationConfig {
        enabled,
        window_seconds: 300,
        min_sources,
        confidence_threshold,
        sources: {
            let mut m = std::collections::HashMap::new();
            m.insert(
                "detector_a".to_string(),
                prefixd::correlation::SourceConfig {
                    weight: 1.0,
                    r#type: "detector".to_string(),
                    confidence_mapping: std::collections::HashMap::new(),
                    ..Default::default()
                },
            );
            m.insert(
                "detector_b".to_string(),
                prefixd::correlation::SourceConfig {
                    weight: 1.5,
                    r#type: "detector".to_string(),
                    confidence_mapping: std::collections::HashMap::new(),
                    ..Default::default()
                },
            );
            m
        },
        default_weight: 1.0,
        ..Default::default()
    };
    settings
}

async fn setup_app_correlation(
    enabled: bool,
    min_sources: u32,
    confidence_threshold: f32,
) -> axum::Router {
    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let settings = test_settings_with_correlation(enabled, min_sources, confidence_threshold);

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    create_test_router(state)
}

fn make_event_json(source: &str, victim_ip: &str, confidence: f32) -> String {
    format!(
        r#"{{
            "timestamp": "2026-01-16T14:00:00Z",
            "source": "{}",
            "victim_ip": "{}",
            "vector": "udp_flood",
            "bps": 100000000,
            "pps": 50000,
            "top_dst_ports": [53],
            "confidence": {}
        }}"#,
        source, victim_ip, confidence
    )
}

async fn post_event(app: &axum::Router, event_json: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_json.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (status, json)
}

const MISSING_CONFIDENCE_REASON: &str = "No mitigation: confidence not sent, counts as 0.0; group confidence 0.0 is below the minimum 0.5.";
const SOURCE_SHORTFALL_REASON: &str = "No mitigation: 1 distinct source; minimum 2.";

fn test_playbooks_with_syn_corroboration() -> Playbooks {
    let mut playbooks = test_playbooks();
    let mut syn = playbooks.playbooks[0].clone();
    syn.name = "syn_flood_test".to_string();
    syn.match_criteria.vector = AttackVector::SynFlood;
    syn.correlation = Some(prefixd::correlation::PlaybookCorrelationOverride {
        min_sources: Some(2),
        ..Default::default()
    });
    playbooks.playbooks.push(syn);
    playbooks
}

async fn setup_corroboration_adapter_app_with_speaker(
    min_sources: u32,
    confidence_threshold: f32,
    playbooks: Playbooks,
    webhook_adapters: Vec<prefixd::correlation::WebhookAdapter>,
    speaker: Arc<dyn prefixd::bgp::FlowSpecAnnouncer>,
) -> (axum::Router, Arc<MockRepository>) {
    let repo = Arc::new(MockRepository::new());
    let mut settings = test_settings_with_correlation(true, min_sources, confidence_threshold);
    settings.guardrails.max_ports = 5;
    settings.mode = prefixd::config::OperationMode::Enforced;
    let state = AppState::new(
        settings,
        test_inventory(),
        playbooks,
        repo.clone(),
        speaker,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");
    if !webhook_adapters.is_empty() {
        state.correlation_config.write().await.webhook_adapters = webhook_adapters;
    }
    (create_test_router(state), repo)
}

async fn setup_corroboration_adapter_app(
    min_sources: u32,
    confidence_threshold: f32,
    playbooks: Playbooks,
    webhook_adapters: Vec<prefixd::correlation::WebhookAdapter>,
) -> (axum::Router, Arc<MockRepository>, Arc<MockAnnouncer>) {
    let speaker = Arc::new(MockAnnouncer::new());
    let (app, repo) = setup_corroboration_adapter_app_with_speaker(
        min_sources,
        confidence_threshold,
        playbooks,
        webhook_adapters,
        speaker.clone(),
    )
    .await;
    (app, repo, speaker)
}

async fn assert_corroboration_awaiting_outcome(
    repo: &Arc<MockRepository>,
    external_event_id: Option<&str>,
    expected_reason: &str,
) {
    let events = repo
        .list_events(&prefixd::db::ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let event = match external_event_id {
        Some(external) => events
            .iter()
            .find(|event| event.external_event_id.as_deref() == Some(external)),
        None => events.first(),
    }
    .unwrap_or_else(|| panic!("event {external_event_id:?} not stored: {events:?}"));
    assert_eq!(
        event.outcome.outcome,
        prefixd::domain::EventOutcome::AwaitingCorroboration,
        "{event:?}"
    );
    assert_eq!(
        event.outcome.outcome_reason.as_deref(),
        Some(expected_reason),
        "{event:?}"
    );
    assert!(event.outcome.outcome_mitigation_ids.is_empty(), "{event:?}");
}

async fn assert_no_corroboration_action(repo: &Arc<MockRepository>, speaker: &Arc<MockAnnouncer>) {
    let mitigations = repo
        .list_mitigations(
            None,
            None,
            None,
            None,
            &prefixd::db::MitigationListParams {
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        mitigations.is_empty(),
        "unexpected mitigations: {mitigations:?}"
    );
    assert_eq!(speaker.announced_count().await, 0);
}

/// VAL-ENGINE-010: Single source triggers when min_sources=1 (backward compat)
#[tokio::test]
async fn test_correlation_min_sources_1_triggers_immediately() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (status, json) = post_event(&app, &event).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(json["status"], "accepted");
    assert!(
        json["mitigation_id"].is_string(),
        "should create mitigation with min_sources=1: {:?}",
        json
    );
}

/// VAL-ENGINE-009: min_sources=2 and one source does NOT create mitigation
#[tokio::test]
async fn test_correlation_min_sources_2_one_source_no_mitigation() {
    let app = setup_app_correlation(true, 2, 0.5).await;

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (status, json) = post_event(&app, &event).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(json["status"], "awaiting_corroboration", "{json}");
    assert_eq!(json["reason"], SOURCE_SHORTFALL_REASON, "{json}");
    assert!(json["mitigation_id"].is_null(), "{json}");
    assert_eq!(json["mitigation_ids"], serde_json::json!([]), "{json}");
    assert!(json.get("rules").is_none(), "{json}");
    assert!(json.get("warning").is_none(), "{json}");
}

/// VAL-ENGINE-009: min_sources=2 and two sources creates mitigation
#[tokio::test]
async fn test_correlation_min_sources_2_two_sources_creates_mitigation() {
    let app = setup_app_correlation(true, 2, 0.5).await;

    // First event from detector_a — no mitigation
    let event_a = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (status_a, json_a) = post_event(&app, &event_a).await;
    assert_eq!(status_a, StatusCode::ACCEPTED);
    assert_eq!(json_a["status"], "awaiting_corroboration", "{json_a}");
    assert_eq!(json_a["reason"], SOURCE_SHORTFALL_REASON, "{json_a}");
    assert!(
        json_a["mitigation_id"].is_null(),
        "first source alone shouldn't trigger"
    );

    // Second event from detector_b — mitigation created
    let event_b = make_event_json("detector_b", "203.0.113.10", 0.8);
    let (status_b, json_b) = post_event(&app, &event_b).await;
    assert_eq!(status_b, StatusCode::ACCEPTED);
    assert_eq!(json_b["status"], "accepted");
    assert!(json_b.get("reason").is_none(), "{json_b}");
    assert!(
        json_b["mitigation_id"].is_string(),
        "second source should trigger mitigation: {:?}",
        json_b
    );
}

/// ADR 022: corroboration stays met after it is first met, even when a later
/// event drops the group's derived confidence below the threshold.
#[tokio::test]
async fn test_corroboration_met_is_sticky_after_a_guardrail_refusal() {
    let (app, repo) = setup_app_correlation_with_repo(1, 0.5).await;
    repo.insert_safelist("203.0.113.10", "admin", Some("core router"))
        .await
        .unwrap();

    // Corroboration is met, but the safelist rejects the mitigation. The
    // group stays open with corroboration_met set.
    let first = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (status, _) = post_event(&app, &first).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    repo.remove_safelist("203.0.113.10").await.unwrap();

    // (0.9 + 0.0) / 2 = 0.45, below the 0.5 threshold. Sticky corroboration
    // must still admit the second event.
    let second = make_event_json("detector_a", "203.0.113.10", 0.0);
    let (status, json) = post_event(&app, &second).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(json["status"], "accepted", "{json}");
    assert!(json["mitigation_id"].is_string(), "{json}");
}

/// VAL-ENGINE-020: Events bypass correlation when disabled
#[tokio::test]
async fn test_correlation_disabled_bypasses_entirely() {
    let app = setup_app_correlation(false, 2, 0.5).await;

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (status, json) = post_event(&app, &event).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(json["status"], "accepted");
    assert!(
        json["mitigation_id"].is_string(),
        "should create mitigation immediately when correlation disabled"
    );
}

/// VAL-ENGINE-029: EventResponse shape unchanged
#[tokio::test]
async fn test_correlation_event_response_shape_unchanged() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (status, json) = post_event(&app, &event).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(json["event_id"].is_string(), "event_id must be present");
    assert!(json["status"].is_string(), "status must be present");
    // mitigation_id may be string or null
    assert!(
        json["mitigation_id"].is_string() || json["mitigation_id"].is_null(),
        "mitigation_id must be string or null"
    );
}

/// VAL-ENGINE-013: Derived confidence must meet threshold
#[tokio::test]
async fn test_correlation_low_confidence_no_mitigation() {
    // Two sources but very low confidence with threshold 0.7
    let app = setup_app_correlation(true, 2, 0.7).await;

    let event_a = make_event_json("detector_a", "203.0.113.10", 0.3);
    post_event(&app, &event_a).await;

    let event_b = make_event_json("detector_b", "203.0.113.10", 0.3);
    let (status, json) = post_event(&app, &event_b).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(json["status"], "awaiting_corroboration", "{json}");
    assert_eq!(
        json["reason"], "No mitigation: group confidence 0.3 is below the minimum 0.7.",
        "{json}"
    );
    assert!(
        json["mitigation_id"].is_null(),
        "low confidence should not trigger even with 2 sources: {:?}",
        json
    );
}

/// VAL-ENGINE-011: Duplicate source counts as one for corroboration
#[tokio::test]
async fn test_correlation_duplicate_source_counts_as_one() {
    let app = setup_app_correlation(true, 2, 0.5).await;

    // Two events from same source
    let event_a = make_event_json("detector_a", "203.0.113.10", 0.9);
    post_event(&app, &event_a).await;

    // Use a different event_id to avoid duplicate detection
    let event_b = make_event_json("detector_a", "203.0.113.10", 0.8);
    let (status, json) = post_event(&app, &event_b).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(json["status"], "awaiting_corroboration", "{json}");
    assert_eq!(json["reason"], SOURCE_SHORTFALL_REASON, "{json}");
    assert!(
        json["mitigation_id"].is_null(),
        "same source twice should count as 1 distinct, not trigger with min_sources=2"
    );
}

/// VAL-ENGINE-030: Batch endpoint works with correlation
#[tokio::test]
async fn test_correlation_batch_endpoint_independent_groups() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let batch_json = r#"{
        "events": [
            {
                "timestamp": "2026-01-16T14:00:00Z",
                "source": "detector_a",
                "victim_ip": "203.0.113.10",
                "vector": "udp_flood",
                "bps": 100000000,
                "pps": 50000,
                "top_dst_ports": [53],
                "confidence": 0.9
            },
            {
                "timestamp": "2026-01-16T14:00:01Z",
                "source": "detector_a",
                "victim_ip": "203.0.113.11",
                "vector": "udp_flood",
                "bps": 50000000,
                "pps": 25000,
                "top_dst_ports": [53],
                "confidence": 0.8
            }
        ]
    }"#;

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(batch_json))
                .unwrap(),
        )
        .await
        .unwrap();

    // Should be 202 (all accepted) with min_sources=1
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["accepted"], 2);
    // Each event should create a mitigation independently
    let results = json["results"].as_array().unwrap();
    assert!(results[0]["mitigation_id"].is_string());
    assert!(results[1]["mitigation_id"].is_string());
    // Different victim IPs = different mitigations
    assert_ne!(results[0]["mitigation_id"], results[1]["mitigation_id"]);
}

/// VAL-ENGINE-018 / VAL-ENGINE-033: Mitigation detail/list includes correlation context
#[tokio::test]
async fn test_correlation_mitigation_detail_includes_correlation() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    // Create a correlated mitigation
    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (_, event_json) = post_event(&app, &event).await;
    let mitigation_id = event_json["mitigation_id"].as_str().unwrap();

    // GET /v1/mitigations/{id}
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/mitigations/{}", mitigation_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // Should have correlation field
    assert!(
        json["correlation"].is_object(),
        "correlation should be present: {:?}",
        json
    );
    let corr = &json["correlation"];
    assert!(corr["signal_group_id"].is_string());
    assert!(corr["derived_confidence"].is_number());
    assert!(corr["source_count"].is_number());
    assert!(corr["corroboration_met"].is_boolean());
    assert!(corr["contributing_sources"].is_array());
    assert!(corr["explanation"].is_string());
}

/// VAL-ENGINE-019: Non-correlated mitigation has null correlation
#[tokio::test]
async fn test_correlation_disabled_mitigation_no_correlation_field() {
    let app = setup_app_correlation(false, 1, 0.5).await;

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (_, event_json) = post_event(&app, &event).await;
    let mitigation_id = event_json["mitigation_id"].as_str().unwrap();

    // GET /v1/mitigations/{id}
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/mitigations/{}", mitigation_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(
        json["policy_decision"]["correlation"],
        serde_json::json!({"status":"disabled"})
    );
    // correlation should be absent (skipped when None)
    assert!(
        json["correlation"].is_null(),
        "correlation should be null/absent when disabled: {:?}",
        json
    );
}

/// VAL-ENGINE-004: Signal group resolves when mitigation created
#[tokio::test]
async fn test_correlation_signal_group_resolves_on_mitigation() {
    let repo = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let settings = test_settings_with_correlation(true, 1, 0.5);

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    let app = create_test_router(state);

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    post_event(&app, &event).await;

    // Check that the signal group was resolved
    let groups = repo
        .list_signal_groups(
            &prefixd::correlation::SignalGroupFilter {
                status: Some(prefixd::correlation::SignalGroupStatus::Resolved),
                ..Default::default()
            },
            &prefixd::db::ListParams {
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(groups.len(), 1, "should have one resolved group");
    assert!(
        groups[0].corroboration_met,
        "corroboration_met should be true"
    );
    assert_eq!(groups[0].source_count, 1);
}

/// VAL-ENGINE-033: Mitigations list includes correlation summary
#[tokio::test]
async fn test_correlation_mitigations_list_includes_summary() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    post_event(&app, &event).await;

    // GET /v1/mitigations
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    let mitigations = json["mitigations"].as_array().unwrap();
    assert!(!mitigations.is_empty());
    let corr = &mitigations[0]["correlation"];
    assert!(
        corr.is_object(),
        "list should include correlation summary: {:?}",
        mitigations[0]
    );
    // Lightweight summary fields are present
    assert!(corr["signal_group_id"].is_string());
    assert!(corr["derived_confidence"].is_number());
    assert!(corr["source_count"].is_number());
    assert!(corr["corroboration_met"].is_boolean());
    // Detail-only fields are absent (null) in list view
    assert!(
        corr.get("contributing_sources").is_none() || corr["contributing_sources"].is_null(),
        "contributing_sources should be absent in list view, got: {:?}",
        corr["contributing_sources"]
    );
    assert!(
        corr.get("explanation").is_none() || corr["explanation"].is_null(),
        "explanation should be absent in list view, got: {:?}",
        corr["explanation"]
    );
}

#[tokio::test]
async fn policy_decision_survives_reload_extension_and_withdrawal() {
    let repo = Arc::new(MockRepository::new());
    let mut playbooks = test_playbooks();
    playbooks.playbooks[0].correlation = Some(prefixd::correlation::PlaybookCorrelationOverride {
        min_sources: Some(1),
        confidence_threshold: Some(0.75),
        ..Default::default()
    });
    let state = AppState::new(
        test_settings_with_correlation(true, 2, 0.5),
        test_inventory(),
        playbooks,
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state.clone());
    let mut event: serde_json::Value =
        serde_json::from_str(&make_event_json("detector_a", "203.0.113.10", 0.9)).unwrap();
    event["raw_details"] = serde_json::json!({"note": "private-detector-payload"});
    let (status, created) = post_event(&app, &event.to_string()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let id = created["mitigation_id"].as_str().unwrap();
    let path = format!("/v1/mitigations/{id}");
    let detail = async || {
        let (status, detail) = correlation_config_request(&app, "GET", &path, "").await;
        assert_eq!(status, StatusCode::OK);
        detail
    };
    let first = detail().await;
    let decision = &first["policy_decision"];
    assert_eq!(decision["version"], "v1");
    assert_eq!(
        decision["selection"],
        serde_json::json!({
            "playbook": "udp_flood_test", "step_index": 0, "rule_index": null, "chunk_index": 0,
            "original_vector": "udp_flood", "effective_vector": "udp_flood", "fallback_reason": null
        })
    );
    let snapshot = &decision["correlation"];
    assert_eq!(snapshot["status"], "recorded");
    assert_eq!(snapshot["min_sources"], 1);
    assert_eq!(snapshot["confidence_threshold"], 0.75);
    assert_eq!(
        snapshot["contributing_sources"],
        serde_json::json!(["detector_a"])
    );
    assert_eq!(snapshot["explanation"], first["correlation"]["explanation"]);
    assert!(
        snapshot["explanation"]
            .as_str()
            .unwrap()
            .contains("threshold=0.75")
    );
    assert!(!decision.to_string().contains("private-detector-payload"));

    {
        let mut books = state.playbooks.write().await;
        let book = &mut books.playbooks[0];
        book.name = "renamed".into();
        book.correlation.as_mut().unwrap().confidence_threshold = Some(0.25);
    }
    let reloaded = detail().await;
    assert_eq!(&reloaded["policy_decision"], decision);
    assert_eq!(reloaded["correlation"], first["correlation"]);

    let (_, extended) = post_event(&app, &make_event_json("detector_b", "203.0.113.10", 0.8)).await;
    assert_eq!(extended["status"], "extended", "{extended}");
    let notice =
        "extended an owner admitted by playbook udp_flood_test; this event selected renamed";
    assert_eq!(extended["rules"][0]["reason"], notice);
    let events = repo
        .list_events(&prefixd::db::ListParams {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    let expected = format!("{id}: {notice}");
    assert!(
        events
            .iter()
            .any(|row| row.outcome.outcome_reason.as_ref() == Some(&expected))
    );
    assert_eq!(&detail().await["policy_decision"], decision);

    let (status, _) = correlation_config_request(
        &app,
        "POST",
        &format!("{path}/withdraw"),
        r#"{"operator_id":"test_operator","reason":"end of incident"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let withdrawn = detail().await;
    assert_ne!(withdrawn["reason"], first["reason"]);
    assert_eq!(&withdrawn["policy_decision"], decision);
    assert_eq!(withdrawn["correlation"], first["correlation"]);
}

/// A correlated row stored before migration 032 has no decision. Detail and
/// list read the live group for it, never recompute an explanation, and a
/// recorded row beside it keeps its admission snapshot. An unreadable decision
/// is not legacy: it shows no correlation.
#[tokio::test]
async fn legacy_correlated_rows_read_the_live_group_beside_recorded_and_unreadable_rows() {
    let repo = Arc::new(MockRepository::new());
    let state = AppState::new(
        test_settings_with_correlation(true, 1, 0.5),
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let (_, created) = post_event(&app, &make_event_json("detector_a", "203.0.113.10", 0.9)).await;
    let recorded_id: uuid::Uuid = created["mitigation_id"].as_str().unwrap().parse().unwrap();
    let recorded = repo.get_mitigation(recorded_id).await.unwrap().unwrap();
    // The legacy row's group as stored now, unlike any admission snapshot.
    let mut group =
        prefixd::correlation::CorrelationEngine::create_group("203.0.113.11", "udp_flood", 300);
    group.derived_confidence = 0.42;
    group.source_count = 7;
    group.corroboration_met = true;
    let group_id = repo
        .insert_signal_group(&group, None)
        .await
        .unwrap()
        .group_id;

    let mut legacy = recorded.clone();
    legacy.mitigation_id = uuid::Uuid::new_v4();
    legacy.victim_ip = "203.0.113.11".into();
    legacy.match_criteria.dst_prefix = "203.0.113.11/32".into();
    legacy.scope_hash = "legacy-scope".into();
    legacy.policy_decision = None;
    legacy.signal_group_id = Some(group_id);
    repo.insert_mitigation(&legacy).await.unwrap();
    // An unreadable decision is not legacy: it never falls back to the group.
    let mut unreadable = legacy.clone();
    unreadable.mitigation_id = uuid::Uuid::new_v4();
    unreadable.victim_ip = "203.0.113.12".into();
    unreadable.match_criteria.dst_prefix = "203.0.113.12/32".into();
    unreadable.scope_hash = "unreadable-scope".into();
    unreadable.policy_decision = Some(prefixd::domain::StoredPolicyDecision::Unreadable(
        serde_json::json!({"version": "v2"}),
    ));
    repo.insert_mitigation(&unreadable).await.unwrap();

    let get = |path: String| {
        let app = app.clone();
        async move {
            let (status, body) = correlation_config_request(&app, "GET", &path, "").await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    let detail = get(format!("/v1/mitigations/{}", legacy.mitigation_id)).await;
    assert!(detail.get("policy_decision").is_none(), "{detail}");
    let correlation = &detail["correlation"];
    assert_eq!(correlation["signal_group_id"], group_id.to_string());
    assert_eq!(correlation["source_count"], 7);
    assert!((correlation["derived_confidence"].as_f64().unwrap() - 0.42).abs() < 1e-6);
    assert_eq!(correlation["contributing_sources"], serde_json::json!([]));
    assert!(correlation["explanation"].is_null(), "{correlation}");

    let detail = get(format!("/v1/mitigations/{}", unreadable.mitigation_id)).await;
    assert_eq!(
        detail["policy_decision"],
        serde_json::json!({"status": "unreadable"})
    );
    assert!(detail.get("correlation").is_none(), "{detail}");

    let list = get("/v1/mitigations".into()).await;
    let rows = list["mitigations"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let row = |id: uuid::Uuid| {
        rows.iter()
            .find(|row| row["mitigation_id"] == id.to_string())
            .unwrap()
    };
    let (legacy_row, recorded_row) = (row(legacy.mitigation_id), row(recorded_id));
    assert!(legacy_row.get("policy_decision").is_none());
    assert_eq!(legacy_row["correlation"]["source_count"], 7);
    let unreadable_row = row(unreadable.mitigation_id);
    assert_eq!(unreadable_row["policy_decision"]["status"], "unreadable");
    assert!(
        unreadable_row.get("correlation").is_none(),
        "{unreadable_row}"
    );
    assert_eq!(recorded_row["policy_decision"]["status"], "recorded");
    assert_eq!(recorded_row["correlation"]["source_count"], 1);
    assert_eq!(recorded_row["correlation"]["corroboration_met"], true);
}

#[tokio::test]
async fn test_correlation_detail_has_full_context_list_has_summary() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (_, event_json) = post_event(&app, &event).await;
    let mitigation_id = event_json["mitigation_id"].as_str().unwrap();

    // Detail endpoint should have full context
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/mitigations/{}", mitigation_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let detail: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let detail_corr = &detail["correlation"];
    assert!(
        detail_corr["contributing_sources"].is_array(),
        "detail should have contributing_sources"
    );
    assert!(
        detail_corr["explanation"].is_string(),
        "detail should have explanation"
    );
    assert!(
        !detail_corr["contributing_sources"]
            .as_array()
            .unwrap()
            .is_empty(),
        "detail contributing_sources should not be empty"
    );
    assert!(
        !detail_corr["explanation"].as_str().unwrap().is_empty(),
        "detail explanation should not be empty"
    );

    // List endpoint should have lightweight summary (no contributing_sources, no explanation)
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let summary = &list["mitigations"][0]["policy_decision"];
    assert_eq!(summary["selection"], detail["policy_decision"]["selection"]);
    assert_eq!(
        summary["reason"],
        "udp_flood matched playbook udp_flood_test"
    );
    assert!(summary.get("correlation").is_none());
    let list_corr = &list["mitigations"][0]["correlation"];
    assert!(
        list_corr["signal_group_id"].is_string(),
        "list should have signal_group_id"
    );
    assert!(
        list_corr["derived_confidence"].is_number(),
        "list should have derived_confidence"
    );
    assert!(
        list_corr.get("contributing_sources").is_none()
            || list_corr["contributing_sources"].is_null(),
        "list should NOT have contributing_sources"
    );
    assert!(
        list_corr.get("explanation").is_none() || list_corr["explanation"].is_null(),
        "list should NOT have explanation"
    );
}

/// VAL-CROSS-009: Corroborated mitigations pass through guardrails — safelisted IP rejected
#[tokio::test]
async fn test_correlation_guardrails_still_apply() {
    // Create app with safelist
    let repo = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let settings = test_settings_with_correlation(true, 1, 0.5);

    // Add IP to safelist
    repo.insert_safelist("203.0.113.10", "admin", Some("core router"))
        .await
        .unwrap();

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    let app = create_test_router(state);

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (status, json) = post_event(&app, &event).await;

    // Should be rejected by guardrails
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(json["error"].as_str().unwrap().contains("safelist"));
}

/// Fix: If guardrails reject a corroborated mitigation, the signal group must stay 'open'
/// (not incorrectly resolved). This verifies that group status is only set to 'resolved'
/// AFTER insert_mitigation() succeeds.
#[tokio::test]
async fn test_correlation_guardrails_reject_keeps_group_open() {
    let repo = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let settings = test_settings_with_correlation(true, 1, 0.5);

    // Add IP to safelist so guardrails will reject
    repo.insert_safelist("203.0.113.10", "admin", Some("core router"))
        .await
        .unwrap();

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    let app = create_test_router(state);

    // Submit event — corroboration will be met (min_sources=1) but guardrails will reject
    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (status, _json) = post_event(&app, &event).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Verify: signal group was created and is still 'open' (not 'resolved')
    let open_groups = repo
        .list_signal_groups(
            &prefixd::correlation::SignalGroupFilter {
                status: Some(prefixd::correlation::SignalGroupStatus::Open),
                ..Default::default()
            },
            &prefixd::db::ListParams {
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(open_groups.len(), 1, "should have one open group");

    // Also verify no resolved groups exist
    let resolved_groups = repo
        .list_signal_groups(
            &prefixd::correlation::SignalGroupFilter {
                status: Some(prefixd::correlation::SignalGroupStatus::Resolved),
                ..Default::default()
            },
            &prefixd::db::ListParams {
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        resolved_groups.len(),
        0,
        "no groups should be resolved when guardrails reject"
    );

    // Verify the open group has corroboration_met = true (corroboration passed, but mitigation was rejected)
    assert!(
        open_groups[0].corroboration_met,
        "corroboration should be met even though guardrails rejected"
    );
}

// ── Signal Groups API Tests ────────────────────────────────────────────

/// Helper: create an app with correlation enabled and a shared repo reference
async fn setup_app_correlation_with_repo(
    min_sources: u32,
    confidence_threshold: f32,
) -> (axum::Router, Arc<MockRepository>) {
    let repo = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let settings = test_settings_with_correlation(true, min_sources, confidence_threshold);

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    (create_test_router(state), repo)
}

/// VAL-ENGINE-016: GET /v1/signal-groups returns paginated list with cursor, has_more
#[tokio::test]
async fn test_signal_groups_list_basic() {
    let (app, _repo) = setup_app_correlation_with_repo(1, 0.5).await;

    // Ingest events to create signal groups
    let event1 = make_event_json("detector_a", "203.0.113.10", 0.9);
    let event2 = make_event_json("detector_a", "203.0.113.11", 0.8);
    post_event(&app, &event1).await;
    post_event(&app, &event2).await;

    // GET /v1/signal-groups
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert!(json["groups"].is_array());
    assert_eq!(json["groups"].as_array().unwrap().len(), 2);
    assert_eq!(json["count"], 2);
    assert!(!json["has_more"].as_bool().unwrap());
    assert!(json["next_cursor"].is_null());
}

/// VAL-ENGINE-016: Cursor pagination works correctly
#[tokio::test]
async fn test_signal_groups_list_pagination() {
    let (app, _repo) = setup_app_correlation_with_repo(1, 0.5).await;

    // Create 3 signal groups (3 different IPs)
    for i in 10..13 {
        let event = make_event_json("detector_a", &format!("203.0.113.{}", i), 0.9);
        post_event(&app, &event).await;
    }

    // Request page 1 with limit=2
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups?limit=2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["groups"].as_array().unwrap().len(), 2);
    assert_eq!(json["count"], 2);
    assert!(json["has_more"].as_bool().unwrap());
    let cursor = json["next_cursor"].as_str().unwrap();

    // Request page 2 using cursor
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/signal-groups?limit=2&cursor={}", cursor))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json2: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json2["groups"].as_array().unwrap().len(), 1);
    assert_eq!(json2["count"], 1);
    assert!(!json2["has_more"].as_bool().unwrap());
}

/// VAL-ENGINE-016: Status filter returns only matching groups
#[tokio::test]
async fn test_signal_groups_list_status_filter() {
    let (app, _repo) = setup_app_correlation_with_repo(1, 0.5).await;

    // Create events → signal groups with min_sources=1 → groups become resolved
    let event1 = make_event_json("detector_a", "203.0.113.10", 0.9);
    let event2 = make_event_json("detector_a", "203.0.113.11", 0.8);
    post_event(&app, &event1).await;
    post_event(&app, &event2).await;

    // With min_sources=1 and confidence above threshold, groups should be resolved
    // Filter for resolved
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups?status=resolved")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // All groups should be resolved since min_sources=1 and confidence >= 0.5
    for group in json["groups"].as_array().unwrap() {
        assert_eq!(group["status"], "resolved");
    }

    // Filter for open — should return 0 since all were resolved
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups?status=open")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["groups"].as_array().unwrap().len(), 0);
}

/// VAL-ENGINE-016: Vector filter returns only matching groups
#[tokio::test]
async fn test_signal_groups_list_vector_filter() {
    let (app, _repo) = setup_app_correlation_with_repo(1, 0.5).await;

    // Create events (all go through udp_flood playbook)
    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    post_event(&app, &event).await;

    // Filter for udp_flood (should match)
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups?vector=udp_flood")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(!json["groups"].as_array().unwrap().is_empty());

    // Filter for syn_flood (should not match)
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups?vector=syn_flood")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["groups"].as_array().unwrap().len(), 0);
}

/// VAL-ENGINE-032: Date range filter works with start/end params
#[tokio::test]
async fn test_signal_groups_list_date_range_filter() {
    let (app, _repo) = setup_app_correlation_with_repo(1, 0.5).await;

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    post_event(&app, &event).await;

    // Use a future start date — should return 0 groups
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups?start=2099-01-01T00:00:00Z")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["groups"].as_array().unwrap().len(), 0);

    // Use a past start date — should return groups
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups?start=2020-01-01T00:00:00Z")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(!json["groups"].as_array().unwrap().is_empty());

    // Use a past end date — should return 0 groups
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups?end=2020-01-01T00:00:00Z")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["groups"].as_array().unwrap().len(), 0);
}

/// VAL-ENGINE-017: GET /v1/signal-groups/{id} returns group detail with contributing events
#[tokio::test]
async fn test_signal_group_detail_with_events() {
    let (app, _repo) = setup_app_correlation_with_repo(1, 0.5).await;

    // Create an event to generate a signal group
    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    post_event(&app, &event).await;

    // List groups to get the group ID
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let group_id = json["groups"][0]["group_id"].as_str().unwrap().to_string();

    // GET /v1/signal-groups/{id}
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/signal-groups/{}", group_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let detail: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // Verify group metadata
    assert_eq!(detail["group_id"], group_id);
    assert!(detail.get("pass_stamp").is_none());
    assert_eq!(detail["victim_ip"], "203.0.113.10");
    assert_eq!(detail["vector"], "udp_flood");
    assert!(detail["derived_confidence"].is_number());
    assert!(detail["source_count"].is_number());
    assert!(detail["status"].is_string());
    assert!(detail["corroboration_met"].is_boolean());

    // Verify mitigation_id is present (min_sources=1, so mitigation was created)
    assert!(
        detail["mitigation_id"].is_string(),
        "Signal group detail should include mitigation_id when mitigation was created"
    );

    // Verify events list
    assert!(detail["events"].is_array());
    let events = detail["events"].as_array().unwrap();
    assert!(!events.is_empty());
    let ev = &events[0];
    assert!(ev["event_id"].is_string());
    assert!(ev["source_weight"].is_number());
    assert!(ev["source"].is_string());
    assert!(ev["confidence"].is_number());
    assert!(ev["ingested_at"].is_string());
}

/// Signal group detail has null mitigation_id when no mitigation was created
#[tokio::test]
async fn test_signal_group_detail_no_mitigation_id() {
    // Use min_sources=2 so first event alone does not trigger mitigation
    let (app, _repo) = setup_app_correlation_with_repo(2, 0.5).await;

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (status, response) = post_event(&app, &event).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(response["status"], "awaiting_corroboration", "{response}");
    assert_eq!(response["reason"], SOURCE_SHORTFALL_REASON, "{response}");

    // Get the group ID
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let group_id = json["groups"][0]["group_id"].as_str().unwrap().to_string();

    // GET /v1/signal-groups/{id}
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/signal-groups/{}", group_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let detail: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // mitigation_id should be null since only one source submitted (need 2)
    assert!(
        detail["mitigation_id"].is_null(),
        "Signal group detail should have null mitigation_id when no mitigation exists"
    );
}

/// VAL-ENGINE-017: GET /v1/signal-groups/{id} returns 404 for unknown group
#[tokio::test]
async fn test_signal_group_detail_not_found() {
    let (app, _repo) = setup_app_correlation_with_repo(1, 0.5).await;

    let fake_id = uuid::Uuid::new_v4();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/signal-groups/{}", fake_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// VAL-ENGINE-016/017: Both endpoints require authentication (401 without)
#[tokio::test]
async fn test_signal_groups_auth_required() {
    // Create app with bearer auth
    let mock = Arc::new(MockRepository::new());
    mock.insert_token(
        TEST_TOKEN,
        "test-signal-groups-auth-required",
        TokenScope::Operator,
        None,
    );
    let repo: Arc<dyn RepositoryTrait> = mock;
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.http.auth.mode = AuthMode::Credentials;

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    let app = create_test_router(state);

    // GET /v1/signal-groups without auth → 401
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // GET /v1/signal-groups/{id} without auth → 401
    let fake_id = uuid::Uuid::new_v4();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/signal-groups/{}", fake_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // GET /v1/signal-groups with auth → 200
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// VAL-ENGINE-034: OpenAPI spec includes signal groups endpoints
#[tokio::test]
async fn test_openapi_includes_signal_groups() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let spec: serde_json::Value = serde_json::from_slice(&body).unwrap();

    let paths = spec["paths"].as_object().unwrap();
    assert!(
        paths.contains_key("/v1/signal-groups"),
        "OpenAPI spec should include /v1/signal-groups"
    );
    assert!(
        paths.contains_key("/v1/signal-groups/{id}"),
        "OpenAPI spec should include /v1/signal-groups/{{id}}"
    );

    // Verify schemas are registered
    let schemas = spec["components"]["schemas"].as_object().unwrap();
    assert!(
        schemas.contains_key("SignalGroup"),
        "OpenAPI spec should include SignalGroup schema"
    );
    for name in ["SignalGroup", "SignalGroupDetailResponse"] {
        assert!(schemas[name]["properties"].get("pass_stamp").is_none());
    }
    assert!(
        schemas.contains_key("SignalGroupEvent"),
        "OpenAPI spec should include SignalGroupEvent schema"
    );
    assert!(
        schemas.contains_key("SignalGroupsListResponse"),
        "OpenAPI spec should include SignalGroupsListResponse schema"
    );
    assert!(
        schemas.contains_key("SignalGroupDetailResponse"),
        "OpenAPI spec should include SignalGroupDetailResponse schema"
    );
    assert!(
        schemas.contains_key("CorrelationContext"),
        "OpenAPI spec should include CorrelationContext schema"
    );
    assert!(
        schemas.contains_key("CorrelationExplanation"),
        "OpenAPI spec should include CorrelationExplanation schema"
    );
    assert!(
        schemas.contains_key("SourceContribution"),
        "OpenAPI spec should include SourceContribution schema"
    );
}

/// VAL-ENGINE-017: Signal group detail with multiple contributing events
#[tokio::test]
async fn test_signal_group_detail_multiple_events() {
    // Use min_sources=2 so the group stays open after first event
    let (app, _repo) = setup_app_correlation_with_repo(2, 0.5).await;

    // Submit events from 2 different sources for same victim/vector
    let event1 = make_event_json("detector_a", "203.0.113.10", 0.9);
    let event2 = make_event_json("detector_b", "203.0.113.10", 0.7);
    let (status, first) = post_event(&app, &event1).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(first["status"], "awaiting_corroboration", "{first}");
    assert_eq!(first["reason"], SOURCE_SHORTFALL_REASON, "{first}");
    let (status, second) = post_event(&app, &event2).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(second["status"], "accepted", "{second}");
    assert!(second.get("reason").is_none(), "{second}");

    // List groups — should have exactly 1 group
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json["groups"].as_array().unwrap().len(),
        1,
        "Should have exactly one signal group for same (victim_ip, vector)"
    );

    let group_id = json["groups"][0]["group_id"].as_str().unwrap().to_string();

    // Get detail
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/signal-groups/{}", group_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let detail: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // Should have 2 contributing events
    let events = detail["events"].as_array().unwrap();
    assert_eq!(events.len(), 2, "Should have 2 contributing events");

    // Verify both sources are represented
    let sources: Vec<&str> = events.iter().filter_map(|e| e["source"].as_str()).collect();
    assert!(sources.contains(&"detector_a"));
    assert!(sources.contains(&"detector_b"));

    // Verify source_weight values
    for ev in events {
        assert!(ev["source_weight"].as_f64().unwrap() > 0.0);
    }
}

/// VAL-CROSS-012: Incident reports include correlation data
#[tokio::test]
async fn test_correlation_incident_report_includes_correlation() {
    let repo = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let settings = test_settings_with_correlation(true, 1, 0.5);

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    let app = create_test_router(state);

    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    post_event(&app, &event).await;

    // Get incident report
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/reports/incident?ip=203.0.113.10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let md = String::from_utf8_lossy(&body);

    assert!(
        md.contains("## Correlation"),
        "incident report should include Correlation section: {}",
        md
    );
    assert!(
        md.contains("Derived Confidence"),
        "incident report should include derived confidence"
    );
    assert!(
        md.contains("Source Count"),
        "incident report should include source count"
    );
}

// ==========================================================================
// Alertmanager webhook adapter tests
// ==========================================================================

fn make_alertmanager_payload(alerts: &[serde_json::Value]) -> String {
    serde_json::json!({
        "version": "4",
        "status": "firing",
        "alerts": alerts,
        "groupLabels": {"alertname": "udp_flood"},
        "commonLabels": {},
        "commonAnnotations": {},
        "externalURL": "http://alertmanager.example.com"
    })
    .to_string()
}

fn make_alert(
    status: &str,
    victim_ip: &str,
    vector: &str,
    severity: &str,
    fingerprint: &str,
) -> serde_json::Value {
    serde_json::json!({
        "status": status,
        "labels": {
            "victim_ip": victim_ip,
            "vector": vector,
            "severity": severity,
            "alertname": "DDoS_Alert"
        },
        "annotations": {
            "bps": "100000000",
            "pps": "50000"
        },
        "startsAt": "2026-01-16T14:00:00Z",
        "endsAt": "0001-01-01T00:00:00Z",
        "generatorURL": "http://prometheus:9090/graph",
        "fingerprint": fingerprint
    })
}

async fn post_alertmanager(app: &axum::Router, payload: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/alertmanager")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (status, json)
}

/// VAL-ADAPT-001: Valid Alertmanager v4 webhook accepted (returns 200, creates events)
#[tokio::test]
async fn test_alertmanager_valid_payload() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let alert = make_alert("firing", "203.0.113.10", "udp_flood", "critical", "abc123");
    let payload = make_alertmanager_payload(&[alert]);

    let (status, json) = post_alertmanager(&app, &payload).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);
    assert_eq!(json["failed"], 0);
    assert_eq!(json["results"].as_array().unwrap().len(), 1);

    let result = &json["results"][0];
    assert_eq!(result["index"], 0);
    assert!(result["event_id"].is_string(), "should have event_id");
    // With min_sources=1, corroboration met → mitigation created
    assert!(
        result["status"].as_str().unwrap() != "error",
        "should not be error: {:?}",
        result
    );
}

/// VAL-ADAPT-002: Batched alerts processed individually (each creates a separate event)
#[tokio::test]
async fn test_alertmanager_batched_alerts() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let alert1 = make_alert("firing", "203.0.113.10", "udp_flood", "critical", "fp1");
    let alert2 = make_alert("firing", "203.0.113.10", "udp_flood", "warning", "fp2");
    let alert3 = make_alert("firing", "203.0.113.10", "udp_flood", "info", "fp3");
    let payload = make_alertmanager_payload(&[alert1, alert2, alert3]);

    let (status, json) = post_alertmanager(&app, &payload).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 3);
    assert_eq!(json["failed"], 0);
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);

    // Each result should have an event_id
    for (i, r) in results.iter().enumerate() {
        assert_eq!(r["index"], i);
        assert!(
            r["event_id"].is_string(),
            "alert {} should have event_id",
            i
        );
    }
}

/// VAL-ADAPT-003: Vector comes only from labels.vector; alertname is not a fallback
#[tokio::test]
async fn test_alertmanager_vector_from_labels() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    // labels.vector is read; alertname is an ordinary label
    let alert_with_vector = serde_json::json!({
        "status": "firing",
        "labels": {
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood",
            "alertname": "should_not_use_this"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "vec_test_1"
    });
    let payload = make_alertmanager_payload(&[alert_with_vector]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);

    // alertname alone does not supply a vector
    let alert_with_alertname = serde_json::json!({
        "status": "firing",
        "labels": {
            "victim_ip": "203.0.113.10",
            "alertname": "syn_flood"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "vec_test_2"
    });
    let payload = make_alertmanager_payload(&[alert_with_alertname]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 0);
    assert_eq!(json["failed"], 1);
    assert!(
        json["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing vector")
    );

    // Test with neither → per-alert error
    let alert_no_vector = serde_json::json!({
        "status": "firing",
        "labels": {
            "victim_ip": "203.0.113.10"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "vec_test_3"
    });
    let payload = make_alertmanager_payload(&[alert_no_vector]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    // The alert with missing vector should be reported as failed
    assert_eq!(json["failed"], 1);
    assert!(
        json["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing vector")
    );
}

/// VAL-ADAPT-004: Victim IP comes only from labels.victim_ip; instance is not a fallback
#[tokio::test]
async fn test_alertmanager_victim_ip_label_only() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    // labels.victim_ip is read; instance is an ordinary label
    let alert_victim_ip = serde_json::json!({
        "status": "firing",
        "labels": {
            "victim_ip": "203.0.113.10",
            "instance": "10.0.0.1:9090",
            "vector": "udp_flood"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "ip_test_1"
    });
    let payload = make_alertmanager_payload(&[alert_victim_ip]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);

    // instance alone does not supply a victim
    let alert_instance = serde_json::json!({
        "status": "firing",
        "labels": {
            "instance": "203.0.113.10:9090",
            "vector": "udp_flood"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "ip_test_2"
    });
    let payload = make_alertmanager_payload(&[alert_instance]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 0);
    assert_eq!(json["failed"], 1);
    assert!(
        json["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing victim_ip")
    );

    // Missing both → per-alert error
    let alert_no_ip = serde_json::json!({
        "status": "firing",
        "labels": {
            "vector": "udp_flood"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "ip_test_3"
    });
    let payload = make_alertmanager_payload(&[alert_no_ip]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["failed"], 1);
    assert!(
        json["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing victim_ip")
    );
}

/// VAL-ADAPT-005: BPS/PPS from annotations parsed as optional i64
#[tokio::test]
async fn test_alertmanager_bps_pps_annotations() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    // With valid bps and pps
    let alert_with_metrics = serde_json::json!({
        "status": "firing",
        "labels": {
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood"
        },
        "annotations": {
            "bps": "500000000",
            "pps": "1000000"
        },
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "metrics_test_1"
    });
    let payload = make_alertmanager_payload(&[alert_with_metrics]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);

    // With non-numeric values (should be treated as None, not error)
    let alert_bad_metrics = serde_json::json!({
        "status": "firing",
        "labels": {
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood"
        },
        "annotations": {
            "bps": "not_a_number",
            "pps": "also_bad"
        },
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "metrics_test_2"
    });
    let payload = make_alertmanager_payload(&[alert_bad_metrics]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1); // Should still succeed

    // With missing annotations
    let alert_no_metrics = serde_json::json!({
        "status": "firing",
        "labels": {
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "metrics_test_3"
    });
    let payload = make_alertmanager_payload(&[alert_no_metrics]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);
}

/// VAL-ADAPT-006: Severity to confidence mapping
#[tokio::test]
async fn test_alertmanager_severity_confidence_mapping() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    // Test each severity level
    for (severity, _expected_confidence, fp) in [
        ("critical", 0.9, "sev_1"),
        ("warning", 0.7, "sev_2"),
        ("info", 0.5, "sev_3"),
    ] {
        let alert = serde_json::json!({
            "status": "firing",
            "labels": {
                "victim_ip": "203.0.113.10",
                "vector": "udp_flood",
                "severity": severity
            },
            "annotations": {},
            "startsAt": "2026-01-16T14:00:00Z",
            "fingerprint": fp
        });
        let payload = make_alertmanager_payload(&[alert]);
        let (status, json) = post_alertmanager(&app, &payload).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "severity={} should succeed",
            severity
        );
        assert_eq!(
            json["processed"], 1,
            "severity={} should be processed",
            severity
        );
    }

    // Missing severity → defaults to 0.5 (same as "info")
    let alert_no_severity = serde_json::json!({
        "status": "firing",
        "labels": {
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "sev_4"
    });
    let payload = make_alertmanager_payload(&[alert_no_severity]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);
}

/// VAL-ADAPT-007: Resolved alerts trigger withdraw (action="unban")
#[tokio::test]
async fn test_alertmanager_resolved_alerts_trigger_withdraw() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    // First fire an alert to create a mitigation
    let fire_alert = make_alert(
        "firing",
        "203.0.113.10",
        "udp_flood",
        "critical",
        "resolve_fp",
    );
    let payload = make_alertmanager_payload(&[fire_alert]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);

    // Now send resolved alert with same fingerprint
    let resolve_alert = make_alert(
        "resolved",
        "203.0.113.10",
        "udp_flood",
        "critical",
        "resolve_fp",
    );
    let payload = make_alertmanager_payload(&[resolve_alert]);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);
    // The result should be withdrawal-related
    let result = &json["results"][0];
    assert!(
        result["status"].as_str().unwrap().starts_with("withdrawn"),
        "resolved alert should trigger withdraw: {:?}",
        result
    );
}

/// Insert a second member after the last one of a JSON object, so a decoder
/// that keeps the last duplicate would read `value`.
fn with_duplicate(object: &str, key: &str, value: &str) -> String {
    let body = object.trim_end().strip_suffix('}').unwrap();
    format!(r#"{body},"{key}":"{value}"}}"#)
}

/// A duplicate member is refused, never resolved by its last value: a second
/// `status` must not turn a firing alert into a withdrawal.
#[tokio::test]
async fn test_alertmanager_duplicate_status_is_refused() {
    let app = setup_app_correlation(true, 1, 0.5).await;
    let firing = make_alert("firing", "203.0.113.10", "udp_flood", "critical", "dup_fp");
    let (status, json) = post_alertmanager(&app, &make_alertmanager_payload(&[firing])).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(json["results"][0]["mitigation_id"].is_string(), "{json}");

    let alert = make_alert("firing", "203.0.113.10", "udp_flood", "critical", "dup_fp");
    let alert = with_duplicate(&alert.to_string(), "status", "resolved");
    let payload =
        make_alertmanager_payload(&[serde_json::json!("ALERT")]).replace(r#""ALERT""#, &alert);
    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert!(
        json["error"]
            .as_str()
            .is_some_and(|error| error.ends_with("alerts[0]: duplicate field `status`")),
        "{json}"
    );

    // The mitigation is still active: a real resolve withdraws it now.
    let resolved = make_alert(
        "resolved",
        "203.0.113.10",
        "udp_flood",
        "critical",
        "dup_fp",
    );
    let (status, json) = post_alertmanager(&app, &make_alertmanager_payload(&[resolved])).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(
        json["results"][0]["status"]
            .as_str()
            .is_some_and(|status| status.starts_with("withdrawn")),
        "{json}"
    );
}

/// A second `action` must not turn a ban into an unban.
#[tokio::test]
async fn test_fastnetmon_duplicate_action_is_refused() {
    let app = setup_app_correlation(true, 1, 0.5).await;
    let ban = make_fastnetmon_payload("ban", "203.0.113.10", Some("dup-uuid"));
    let (status, json) = post_fastnetmon(&app, &ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{json}");

    let (status, json) = post_fastnetmon(&app, &with_duplicate(&ban, "action", "unban")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert!(
        json["error"]
            .as_str()
            .is_some_and(|error| error.ends_with("duplicate field `action`")),
        "{json}"
    );
}

/// The detector event decode refuses a duplicate field instead of keeping the
/// last one, on the single and the batch route.
#[tokio::test]
async fn test_event_duplicate_action_is_refused() {
    let app = setup_app_correlation(true, 1, 0.5).await;
    let event = make_event_json("fastnetmon", "203.0.113.10", 0.9);
    let event = with_duplicate(&with_duplicate(&event, "action", "ban"), "action", "unban");
    let (status, json) = post_event(&app, &event).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert_eq!(json["code"], "invalid_body", "{json}");
    assert!(
        json["details"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.ends_with("duplicate field `action`")),
        "{json}"
    );

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"events":[{event}]}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["rejected"], 1, "{json}");
    assert_eq!(json["results"][0]["code"], "invalid_body", "{json}");
    assert_eq!(
        json["results"][0]["error"], "duplicate field `action`",
        "{json}"
    );
}

/// Append an object member whose value is raw JSON, such as a free-form
/// object holding a duplicate key.
fn with_raw_member(object: &str, key: &str, raw: &str) -> String {
    let body = object.trim_end().strip_suffix('}').unwrap();
    format!(r#"{body},"{key}":{raw}}}"#)
}

/// Two events with a duplicate member the typed decode would not see: one
/// inside `raw_details`, one in an unknown top-level member.
fn events_with_untyped_duplicates() -> (String, String) {
    let nested = with_raw_member(
        &make_event_json("fastnetmon", "203.0.113.10", 0.9),
        "raw_details",
        r#"{"action":"ban","action":"unban"}"#,
    );
    let unknown = with_duplicate(
        &with_duplicate(
            &make_event_json("fastnetmon", "203.0.113.10", 0.9),
            "note",
            "first",
        ),
        "note",
        "second",
    );
    (nested, unknown)
}

/// A duplicate anywhere in a detector event is refused, including inside
/// `raw_details` and in a member the typed decode ignores.
#[tokio::test]
async fn test_event_duplicate_member_at_any_depth_is_refused() {
    let app = setup_app_correlation(true, 1, 0.5).await;
    let (nested, unknown) = events_with_untyped_duplicates();
    for (event, reason) in [
        (&nested, "raw_details: duplicate field `action`"),
        (&unknown, "duplicate field `note`"),
    ] {
        let (status, json) = post_event(&app, event).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert_eq!(json["code"], "invalid_body", "{json}");
        assert!(
            json["details"]["reason"]
                .as_str()
                .is_some_and(|text| text.ends_with(reason)),
            "{json}"
        );
        assert!(!json.to_string().contains("unban"), "{json}");
        assert!(!json.to_string().contains("second"), "{json}");
    }
}

/// In a batch, a duplicate member refuses only its own item; the neighbors
/// are still processed.
#[tokio::test]
async fn test_batch_event_duplicate_member_refuses_only_its_item() {
    let app = setup_app_correlation(true, 1, 0.5).await;
    let (nested, unknown) = events_with_untyped_duplicates();
    let first = make_event_json("fastnetmon", "203.0.113.11", 0.9);
    let last = make_event_json("fastnetmon", "203.0.113.12", 0.9);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"events":[{first},{nested},{unknown},{last}]}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["accepted"], 2, "{json}");
    assert_eq!(json["rejected"], 2, "{json}");
    for index in [0, 3] {
        assert!(json["results"][index]["code"].is_null(), "{json}");
        assert!(
            json["results"][index]["mitigation_id"].is_string(),
            "{json}"
        );
    }
    assert_eq!(json["results"][1]["code"], "invalid_body", "{json}");
    assert_eq!(
        json["results"][1]["error"], "raw_details: duplicate field `action`",
        "{json}"
    );
    assert_eq!(json["results"][2]["code"], "invalid_body", "{json}");
    assert_eq!(
        json["results"][2]["error"], "duplicate field `note`",
        "{json}"
    );
}

/// A generic webhook body with a duplicate member is refused before mapping,
/// so a second `action` cannot turn a ban into an unban.
#[tokio::test]
async fn test_webhook_duplicate_action_is_refused() {
    let mut adapter = basic_webhook_adapter("radware");
    adapter.fields.action = Some("$.action".into());
    let app = setup_app_with_webhooks(vec![adapter]).await;
    let ban =
        r#"{"id":"dup-1","ip":"203.0.113.10","vector":"udp_flood","score":0.9,"action":"ban"}"#;
    let (status, json) = post_webhook(&app, "radware", ban, &[]).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(json["results"][0]["mitigation_id"].is_string(), "{json}");

    let body = with_duplicate(ban, "action", "unban");
    let (status, json) = post_webhook(&app, "radware", &body, &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert!(
        json["error"]
            .as_str()
            .is_some_and(|error| error.ends_with("duplicate field `action`")),
        "{json}"
    );
}

/// The corroborator body refuses a duplicate inside `raw_details` too.
#[tokio::test]
async fn test_corroborator_duplicate_member_is_refused() {
    let app = setup_app_with_corroborating_source(
        "router-cpu",
        vec![prefixd::correlation::MatchDimension::Pop],
        0.5,
    )
    .await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/corroborator")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"source":"router-cpu","pop":"test-pop","raw_details":{"a":1,"a":2}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["code"], "invalid_body", "{json}");
    assert!(
        json["details"]["reason"]
            .as_str()
            .is_some_and(|text| text.ends_with("raw_details: duplicate field `a`")),
        "{json}"
    );
}

/// VAL-ADAPT-008: The same fingerprint and startsAt firing deduplicates.
#[tokio::test]
async fn test_alertmanager_fingerprint_dedup() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let alert = make_alert(
        "firing",
        "203.0.113.10",
        "udp_flood",
        "critical",
        "dedup_fp",
    );
    let payload = make_alertmanager_payload(std::slice::from_ref(&alert));

    // First request
    let (status1, json1) = post_alertmanager(&app, &payload).await;
    assert_eq!(status1, StatusCode::OK);
    assert_eq!(json1["processed"], 1);

    // Second request with same fingerprint → duplicate
    let payload2 = make_alertmanager_payload(&[alert]);
    let (status2, json2) = post_alertmanager(&app, &payload2).await;
    assert_eq!(status2, StatusCode::OK);
    // Duplicate should be detected
    let result = &json2["results"][0];
    assert_eq!(
        result["status"].as_str().unwrap(),
        "duplicate",
        "second submission of same fingerprint should be duplicate"
    );
}

/// VAL-ADAPT-009: Malformed payloads return 400 (not 500)
#[tokio::test]
async fn test_alertmanager_malformed_payload_returns_400() {
    let app = setup_app().await;

    // Invalid JSON
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/alertmanager")
                .header("content-type", "application/json")
                .body(Body::from("not valid json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Wrong version
    let wrong_version = serde_json::json!({
        "version": "3",
        "status": "firing",
        "alerts": [{"status": "firing", "labels": {}, "annotations": {}}],
        "groupLabels": {},
        "commonLabels": {},
        "commonAnnotations": {},
        "externalURL": ""
    })
    .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/alertmanager")
                .header("content-type", "application/json")
                .body(Body::from(wrong_version))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Missing required fields (alerts array)
    let missing_alerts = serde_json::json!({
        "version": "4",
        "status": "firing"
    })
    .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/alertmanager")
                .header("content-type", "application/json")
                .body(Body::from(missing_alerts))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Empty alerts array
    let empty_alerts = serde_json::json!({
        "version": "4",
        "status": "firing",
        "alerts": [],
        "groupLabels": {},
        "commonLabels": {},
        "commonAnnotations": {},
        "externalURL": ""
    })
    .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/alertmanager")
                .header("content-type", "application/json")
                .body(Body::from(empty_alerts))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// VAL-ADAPT-010: Authentication required (401 without auth)
#[tokio::test]
async fn test_alertmanager_auth_required() {
    let mock = Arc::new(MockRepository::new());
    mock.insert_token(
        TEST_TOKEN,
        "test-alertmanager-auth-required",
        TokenScope::Ingest,
        Some("alertmanager"),
    );
    let repo: Arc<dyn RepositoryTrait> = mock;
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.http.auth.mode = AuthMode::Credentials;

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    let app = create_test_router(state);

    let alert = make_alert("firing", "203.0.113.10", "udp_flood", "critical", "auth_fp");
    let payload = make_alertmanager_payload(&[alert]);

    // Without auth → 401
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/alertmanager")
                .header("content-type", "application/json")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // With auth → 200
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/alertmanager")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// VAL-ADAPT-018: Partial batch failure — mixed valid/invalid alerts
#[tokio::test]
async fn test_alertmanager_partial_batch_failure() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let valid_alert = make_alert(
        "firing",
        "203.0.113.10",
        "udp_flood",
        "critical",
        "partial_1",
    );
    // Invalid: missing victim_ip
    let invalid_alert = serde_json::json!({
        "status": "firing",
        "labels": {
            "vector": "udp_flood"
        },
        "annotations": {},
        "startsAt": "2026-01-16T14:00:00Z",
        "fingerprint": "partial_2"
    });
    let valid_alert2 = make_alert(
        "firing",
        "203.0.113.10",
        "udp_flood",
        "warning",
        "partial_3",
    );
    let payload = make_alertmanager_payload(&[valid_alert, invalid_alert, valid_alert2]);

    let (status, json) = post_alertmanager(&app, &payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 2);
    assert_eq!(json["failed"], 1);

    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    // First and third should succeed
    assert!(
        results[0]["error"].is_null(),
        "first alert should succeed: {:?}",
        results[0]
    );
    // Second should have error
    assert!(
        results[1]["error"].is_string(),
        "second alert should fail: {:?}",
        results[1]
    );
    // Third should succeed
    assert!(
        results[2]["error"].is_null(),
        "third alert should succeed: {:?}",
        results[2]
    );
}

// ==========================================================================
// FastNetMon webhook adapter tests
// ==========================================================================

fn make_fastnetmon_payload(action: &str, ip: &str, attack_uuid: Option<&str>) -> String {
    let mut payload = serde_json::json!({
        "action": action,
        "ip": ip,
        "alert_scope": "host",
        "attack_details": {
            "attack_uuid": attack_uuid,
            "attack_severity": "middle",
            "attack_detection_source": "automatic",
            "attack_detection_threshold": "bytes per second",
            "attack_detection_threshold_direction": "incoming",
            "attack_start": "2026-01-16T14:00:00Z",
            "protocol_version": "IPv4",
            "host_group": "global",
            "host_network": "192.0.2.0/24",
            "incoming_udp_pps": 5000,
            "incoming_udp_traffic_bits": 50000000,
            "incoming_tcp_pps": 1000,
            "incoming_tcp_traffic_bits": 10000000,
            "incoming_syn_tcp_pps": 200,
            "incoming_syn_tcp_traffic_bits": 2000000,
            "incoming_icmp_pps": 100,
            "incoming_icmp_traffic_bits": 1000000,
            "incoming_ip_fragmented_pps": 0,
            "incoming_ip_fragmented_traffic_bits": 0,
            "total_incoming_pps": 6100,
            "total_incoming_traffic_bits": 61000000,
            "total_incoming_flows": 50,
            "total_outgoing_pps": 500,
            "total_outgoing_traffic_bits": 5000000,
            "total_outgoing_flows": 20
        }
    });
    // If attack_uuid is None, remove the field
    if attack_uuid.is_none() {
        payload["attack_details"]["attack_uuid"] = serde_json::Value::Null;
    }
    payload.to_string()
}

async fn post_fastnetmon(app: &axum::Router, payload: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/fastnetmon")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (status, json)
}

/// Helper to setup app with FastNetMon source in correlation config with custom confidence mapping
async fn setup_app_fastnetmon_with_mapping(
    confidence_mapping: std::collections::HashMap<String, f32>,
) -> axum::Router {
    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.correlation.sources.insert(
        "fastnetmon".to_string(),
        prefixd::correlation::SourceConfig {
            weight: 1.0,
            r#type: "detector".to_string(),
            confidence_mapping,
            ..Default::default()
        },
    );

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    create_test_router(state)
}

/// VAL-ADAPT-011: Valid FastNetMon payload returns 202 with EventResponse shape
#[tokio::test]
async fn test_fastnetmon_valid_payload() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    let payload = make_fastnetmon_payload("ban", "203.0.113.10", Some("test-uuid-1"));
    let (status, json) = post_fastnetmon(&app, &payload).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(json["event_id"].is_string(), "should have event_id");
    assert_eq!(
        json["status"], "accepted",
        "status should be 'accepted' (EventResponse shape)"
    );
    // mitigation_id should be present since min_sources=1 and confidence >= threshold
    assert!(
        json["mitigation_id"].is_string(),
        "should have mitigation_id with min_sources=1"
    );
}

#[tokio::test]
async fn test_fastnetmon_large_syn_counters_preserve_vector() {
    let scale = i64::MAX / 100;
    for (tcp_pps, syn_pps, expected) in [
        (i64::MAX, i64::MAX, "syn_flood"),
        (scale * 100, scale * 60, "ack_flood"),
        (scale * 100, scale * 61, "syn_flood"),
    ] {
        let (app, _repo) = setup_app_correlation_with_repo(1, 0.5).await;
        let mut payload: serde_json::Value = serde_json::from_str(&make_fastnetmon_payload(
            "ban",
            "203.0.113.10",
            Some("large-syn-counter"),
        ))
        .unwrap();
        let details = &mut payload["attack_details"];
        details["incoming_tcp_pps"] = tcp_pps.into();
        details["incoming_syn_tcp_pps"] = syn_pps.into();
        details["incoming_udp_pps"] = 0.into();
        details["incoming_icmp_pps"] = 0.into();
        details["total_incoming_pps"] = tcp_pps.into();

        let (status, accepted) = post_fastnetmon(&app, &payload.to_string()).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{expected}: {accepted}");
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let events = json["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event_id"], accepted["event_id"]);
        assert_eq!(events[0]["source"], "fastnetmon");
        assert_eq!(events[0]["vector"], expected);
        assert_eq!(events[0]["pps"], tcp_pps);
    }
}

/// VAL-ADAPT-012: FastNetMon confidence mapping — default (ban=0.9, partial_block=0.7, alert=0.5)
#[tokio::test]
async fn test_fastnetmon_confidence_mapping_default() {
    // Test with ban action → default confidence 0.9
    let app = setup_app_correlation(true, 1, 0.5).await;

    let payload_ban = make_fastnetmon_payload("ban", "203.0.113.10", Some("conf-uuid-ban"));
    let (status, json) = post_fastnetmon(&app, &payload_ban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "ban should succeed");
    assert!(json["event_id"].is_string(), "ban should have event_id");

    // Test partial_block
    let payload_partial =
        make_fastnetmon_payload("partial_block", "203.0.113.11", Some("conf-uuid-partial"));
    let (status, json) = post_fastnetmon(&app, &payload_partial).await;
    assert_eq!(status, StatusCode::ACCEPTED, "partial_block should succeed");
    assert!(
        json["event_id"].is_string(),
        "partial_block should have event_id"
    );

    // Test alert — confidence 0.5 which equals threshold, should succeed
    let payload_alert = make_fastnetmon_payload("alert", "203.0.113.12", Some("conf-uuid-alert"));
    let (status, json) = post_fastnetmon(&app, &payload_alert).await;
    assert_eq!(status, StatusCode::ACCEPTED, "alert should succeed");
    assert!(json["event_id"].is_string(), "alert should have event_id");
}

/// VAL-ADAPT-012: Config override changes confidence values
#[tokio::test]
async fn test_fastnetmon_confidence_mapping_override() {
    let mut mapping = std::collections::HashMap::new();
    mapping.insert("ban".to_string(), 0.6);
    mapping.insert("partial_block".to_string(), 0.4);
    mapping.insert("alert".to_string(), 0.2);

    let app = setup_app_fastnetmon_with_mapping(mapping).await;

    // With overridden mapping, ban now has confidence 0.6 (still above 0.5 threshold)
    let payload_ban = make_fastnetmon_payload("ban", "203.0.113.10", Some("override-uuid-ban"));
    let (status, json) = post_fastnetmon(&app, &payload_ban).await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "ban should succeed with override mapping"
    );
    assert!(
        json["event_id"].is_string(),
        "ban with override should have event_id"
    );
}

/// VAL-ADAPT-013: Malformed FastNetMon payload returns 400
#[tokio::test]
async fn test_fastnetmon_malformed_payload_returns_400() {
    let app = setup_app().await;

    // Invalid JSON
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/fastnetmon")
                .header("content-type", "application/json")
                .body(Body::from("not valid json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Missing required 'ip' field
    let missing_ip = serde_json::json!({
        "action": "ban"
    })
    .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/fastnetmon")
                .header("content-type", "application/json")
                .body(Body::from(missing_ip))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Missing required 'action' field
    let missing_action = serde_json::json!({
        "ip": "203.0.113.10"
    })
    .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/fastnetmon")
                .header("content-type", "application/json")
                .body(Body::from(missing_action))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Empty ip
    let empty_ip = serde_json::json!({
        "action": "ban",
        "ip": ""
    })
    .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/fastnetmon")
                .header("content-type", "application/json")
                .body(Body::from(empty_ip))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Invalid IP address
    let invalid_ip = serde_json::json!({
        "action": "ban",
        "ip": "not-an-ip"
    })
    .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/fastnetmon")
                .header("content-type", "application/json")
                .body(Body::from(invalid_ip))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// VAL-ADAPT-017: Authentication required for FastNetMon endpoint
#[tokio::test]
async fn test_fastnetmon_auth_required() {
    let mock = Arc::new(MockRepository::new());
    mock.insert_token(
        FNM_TOKEN,
        "test-fastnetmon-auth-required",
        TokenScope::Ingest,
        Some("fastnetmon"),
    );
    let repo: Arc<dyn RepositoryTrait> = mock;
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.http.auth.mode = AuthMode::Credentials;

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    let app = create_test_router(state);

    let payload = make_fastnetmon_payload("ban", "203.0.113.10", Some("auth-uuid"));

    // Without auth → 401
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/fastnetmon")
                .header("content-type", "application/json")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // With auth → 202
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/fastnetmon")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {FNM_TOKEN}"))
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
}

/// ADR 028: a native FastNetMon dump with reflector ports stores the event as
/// `udp_amplification` with the ports that meet `min_src_port_share`.
#[tokio::test]
async fn test_fastnetmon_packet_dump_reports_reflector_ports() {
    let (app, repo) = setup_app_correlation_with_repo(1, 0.5).await;
    let payload = include_str!("fixtures/fastnetmon/native-ntp-memcached.json");
    let (status, _) = post_fastnetmon(&app, payload).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    let events = repo
        .list_events(&prefixd::db::ListParams {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].vector, "udp_amplification");
    assert_eq!(events[0].top_src_ports_json.as_deref(), Some("[123,11211]"));
}

/// A FastNetMon ban below the source minimum records awaiting_corroboration
/// with the shared envelope and reason, and neither creates nor announces.
#[tokio::test]
async fn test_fastnetmon_awaiting_corroboration_envelope() {
    let (app, repo, speaker) =
        setup_corroboration_adapter_app(2, 0.5, test_playbooks(), Vec::new()).await;
    let payload = make_fastnetmon_payload("ban", "203.0.113.10", Some("corr-fnm-sources"));
    let (status, json) = post_fastnetmon(&app, &payload).await;

    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    assert_eq!(json["status"], "awaiting_corroboration", "{json}");
    assert_eq!(json["reason"], SOURCE_SHORTFALL_REASON, "{json}");
    assert!(json["event_id"].is_string(), "{json}");
    assert_eq!(json["external_event_id"], "corr-fnm-sources");
    assert!(json["mitigation_id"].is_null(), "{json}");
    assert_eq!(json["mitigation_ids"], serde_json::json!([]), "{json}");
    assert!(json.get("rules").is_none(), "{json}");
    assert!(json.get("warning").is_none(), "{json}");
    assert!(json.get("announcement_outcome").is_none(), "{json}");
    assert!(json.get("error").is_none(), "{json}");

    assert_corroboration_awaiting_outcome(&repo, Some("corr-fnm-sources"), SOURCE_SHORTFALL_REASON)
        .await;
    assert_no_corroboration_action(&repo, &speaker).await;
}

/// The default FastNetMon ban mapping is 0.9; a threshold above it leaves the
/// sent score visible in the reason rather than treating it as omitted.
#[tokio::test]
async fn test_fastnetmon_threshold_above_default_mapping_awaiting_corroboration() {
    let (app, repo, speaker) =
        setup_corroboration_adapter_app(1, 0.95, test_playbooks(), Vec::new()).await;
    let payload = make_fastnetmon_payload("ban", "203.0.113.10", Some("corr-fnm-threshold"));
    let (status, json) = post_fastnetmon(&app, &payload).await;
    let reason = "No mitigation: group confidence 0.9 is below the minimum 0.95.";

    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    assert_eq!(json["status"], "awaiting_corroboration", "{json}");
    assert_eq!(json["reason"], reason, "{json}");
    assert!(json["event_id"].is_string(), "{json}");
    assert_eq!(json["external_event_id"], "corr-fnm-threshold");
    assert!(json["mitigation_id"].is_null(), "{json}");
    assert_eq!(json["mitigation_ids"], serde_json::json!([]), "{json}");
    assert!(json.get("rules").is_none(), "{json}");
    assert!(json.get("warning").is_none(), "{json}");
    assert!(json.get("announcement_outcome").is_none(), "{json}");

    assert_corroboration_awaiting_outcome(&repo, Some("corr-fnm-threshold"), reason).await;
    assert_no_corroboration_action(&repo, &speaker).await;
}

/// Alertmanager keeps its 200 per-alert envelope: an awaiting ban is processed,
/// carries the reason, and omits mitigation IDs without creating a rule.
#[tokio::test]
async fn test_alertmanager_awaiting_corroboration_envelope() {
    let (app, repo, speaker) =
        setup_corroboration_adapter_app(2, 0.5, test_playbooks(), Vec::new()).await;
    let alert = make_alert(
        "firing",
        "203.0.113.10",
        "udp_flood",
        "critical",
        "corr-am-envelope",
    );
    let (status, json) = post_alertmanager(&app, &make_alertmanager_payload(&[alert])).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["processed"], 1, "{json}");
    assert_eq!(json["failed"], 0, "{json}");
    let result = &json["results"][0];
    assert_eq!(result["index"], 0, "{result}");
    assert_eq!(result["status"], "awaiting_corroboration", "{result}");
    assert_eq!(result["reason"], SOURCE_SHORTFALL_REASON, "{result}");
    assert!(result["event_id"].is_string(), "{result}");
    assert!(result.get("mitigation_id").is_none(), "{result}");
    assert!(result.get("error").is_none(), "{result}");
    assert!(result.get("warning").is_none(), "{result}");
    assert!(result.get("announcement_outcome").is_none(), "{result}");

    assert_corroboration_awaiting_outcome(
        &repo,
        Some("corr-am-envelope:2026-01-16T14:00:00.000000000Z"),
        SOURCE_SHORTFALL_REASON,
    )
    .await;
    assert_no_corroboration_action(&repo, &speaker).await;
}

/// Mixed Alertmanager alerts keep the 200 envelope: an admitted ban still
/// carries its mitigation ID while an awaiting sibling carries only its reason.
#[tokio::test]
async fn test_alertmanager_mixed_batch_corroboration_outcomes() {
    let (app, repo, speaker) = setup_corroboration_adapter_app(
        1,
        0.5,
        test_playbooks_with_syn_corroboration(),
        Vec::new(),
    )
    .await;
    let accepted = make_alert(
        "firing",
        "203.0.113.10",
        "udp_flood",
        "critical",
        "corr-am-ok",
    );
    let awaiting = make_alert(
        "firing",
        "203.0.113.11",
        "syn_flood",
        "critical",
        "corr-am-wait",
    );
    let (status, json) =
        post_alertmanager(&app, &make_alertmanager_payload(&[accepted, awaiting])).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["processed"], 2, "{json}");
    assert_eq!(json["failed"], 0, "{json}");
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{json}");

    assert_eq!(results[0]["index"], 0, "{json}");
    assert_eq!(results[0]["status"], "accepted", "{json}");
    assert!(results[0]["mitigation_id"].is_string(), "{json}");
    assert!(results[0].get("reason").is_none(), "{json}");
    assert!(results[0].get("error").is_none(), "{json}");

    assert_eq!(results[1]["index"], 1, "{json}");
    assert_eq!(results[1]["status"], "awaiting_corroboration", "{json}");
    assert_eq!(results[1]["reason"], SOURCE_SHORTFALL_REASON, "{json}");
    assert!(results[1]["event_id"].is_string(), "{json}");
    assert!(results[1].get("mitigation_id").is_none(), "{json}");
    assert!(results[1].get("error").is_none(), "{json}");
    assert!(results[1].get("warning").is_none(), "{json}");

    assert_corroboration_awaiting_outcome(
        &repo,
        Some("corr-am-wait:2026-01-16T14:00:00.000000000Z"),
        SOURCE_SHORTFALL_REASON,
    )
    .await;
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.announced_count().await, 1);
}

/// An awaiting sibling does not hide a retryable sibling: Alertmanager still
/// answers 503 and marks only the failed item as an error.
#[tokio::test]
async fn test_alertmanager_mixed_corroboration_and_retryable_sibling_returns_503() {
    let speaker = Arc::new(FailingWithdrawals {
        inner: MockAnnouncer::new(),
    });
    let (app, repo) = setup_corroboration_adapter_app_with_speaker(
        1,
        0.5,
        test_playbooks_with_syn_corroboration(),
        Vec::new(),
        speaker.clone(),
    )
    .await;
    let seed = make_alert(
        "firing",
        "203.0.113.10",
        "udp_flood",
        "critical",
        "corr-am-retry",
    );
    let (status, seeded) = post_alertmanager(
        &app,
        &make_alertmanager_payload(std::slice::from_ref(&seed)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{seeded}");
    assert_eq!(seeded["results"][0]["status"], "accepted", "{seeded}");
    let mut resolved = seed;
    resolved["status"] = "resolved".into();
    let awaiting = make_alert(
        "firing",
        "203.0.113.11",
        "syn_flood",
        "critical",
        "corr-am-wait-retry",
    );
    let (status, json) =
        post_alertmanager(&app, &make_alertmanager_payload(&[resolved, awaiting])).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
    assert_eq!(json["processed"], 1, "{json}");
    assert_eq!(json["failed"], 1, "{json}");
    let results = json["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], "error", "{json}");
    assert!(results[0]["error"].is_string(), "{json}");
    assert!(results[0].get("reason").is_none(), "{json}");
    assert_eq!(results[1]["status"], "awaiting_corroboration", "{json}");
    assert_eq!(results[1]["reason"], SOURCE_SHORTFALL_REASON, "{json}");
    assert!(results[1]["event_id"].is_string(), "{json}");
    assert!(results[1].get("mitigation_id").is_none(), "{json}");
    assert!(results[1].get("error").is_none(), "{json}");
    assert!(results[1].get("warning").is_none(), "{json}");

    assert_corroboration_awaiting_outcome(
        &repo,
        Some("corr-am-wait-retry:2026-01-16T14:00:00.000000000Z"),
        SOURCE_SHORTFALL_REASON,
    )
    .await;
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.inner.announced_count().await, 1);
}

/// A webhook adapter whose mapped confidence field is absent sends no score;
/// the response explains that it counted as 0.0 and records the same reason.
#[tokio::test]
async fn test_webhook_mapped_confidence_missing_awaiting_corroboration() {
    let adapter = basic_webhook_adapter("corr-mapped");
    let (app, repo, speaker) =
        setup_corroboration_adapter_app(1, 0.5, test_playbooks(), vec![adapter]).await;
    let body = r#"{
        "id": "corr-web-missing",
        "ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 100000,
        "pps": 500
    }"#;
    let (status, json) = post_webhook(&app, "corr-mapped", body, &[]).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["processed"], 1, "{json}");
    assert_eq!(json["failed"], 0, "{json}");
    let result = &json["results"][0];
    assert_eq!(result["index"], 0, "{result}");
    assert_eq!(result["status"], "awaiting_corroboration", "{result}");
    assert_eq!(result["reason"], MISSING_CONFIDENCE_REASON, "{result}");
    assert!(result["event_id"].is_string(), "{result}");
    assert!(result.get("mitigation_id").is_none(), "{result}");
    assert!(result.get("error").is_none(), "{result}");
    assert!(result.get("warning").is_none(), "{result}");
    assert!(result.get("announcement_outcome").is_none(), "{result}");

    assert_corroboration_awaiting_outcome(
        &repo,
        Some("corr-web-missing"),
        MISSING_CONFIDENCE_REASON,
    )
    .await;
    assert_no_corroboration_action(&repo, &speaker).await;
}

#[tokio::test]
async fn test_webhook_distinguishes_unusable_and_null_scores() {
    let mut adapter = basic_webhook_adapter("corr-mapped");
    adapter.root_path = Some("$.alerts[*]".into());
    let (app, repo, speaker) =
        setup_corroboration_adapter_app(1, 0.5, test_playbooks(), vec![adapter]).await;
    let body = r#"{"alerts":[
        {"id":"unusable","ip":"203.0.113.10","vector":"udp_flood","score":"0.9"},
        {"id":"null-score","ip":"203.0.113.11","vector":"udp_flood","score":null}
    ]}"#;
    let (status, json) = post_webhook(&app, "corr-mapped", body, &[]).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let unusable = "No mitigation: mapped webhook score was unusable, counts as 0.0; group confidence 0.0 is below the minimum 0.5.";
    for (index, id, expected) in [
        (0, "unusable", unusable),
        (1, "null-score", MISSING_CONFIDENCE_REASON),
    ] {
        let result = &json["results"][index];
        assert_eq!(result["status"], "awaiting_corroboration", "{json}");
        assert_eq!(result["reason"], expected, "{json}");
        assert_corroboration_awaiting_outcome(&repo, Some(id), expected).await;
    }
    assert_no_corroboration_action(&repo, &speaker).await;
}

/// A mixed webhook batch keeps the 200 envelope: one accepted event, one
/// awaiting event with its reason, and one mapping error.
#[tokio::test]
async fn test_webhook_mixed_batch_corroboration_outcomes() {
    let mut adapter = basic_webhook_adapter("corr-batched");
    adapter.root_path = Some("$.alerts[*]".into());
    adapter.fields.top_dst_ports = Some("$.ports".into());
    let (app, repo, speaker) =
        setup_corroboration_adapter_app(1, 0.5, test_playbooks(), vec![adapter]).await;
    let body = r#"{
        "alerts": [
            {"id":"corr-web-ok","ip":"203.0.113.12","vector":"udp_flood","bps":100000,"pps":500,"score":0.9,"ports":[1,2,3,4,5,6,7,8,9]},
            {"id":"corr-web-wait","ip":"203.0.113.11","vector":"udp_flood","bps":100000,"pps":500,"ports":[1,2,3,4,5,6,7,8,9]},
            {"id":"corr-web-bad","ip":"not-an-ip","vector":"udp_flood","score":0.9}
        ]
    }"#;
    let (status, json) = post_webhook(&app, "corr-batched", body, &[]).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["processed"], 2, "{json}");
    assert_eq!(json["failed"], 1, "{json}");
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 3, "{json}");

    assert_eq!(results[0]["status"], "accepted", "{json}");
    assert!(results[0]["mitigation_id"].is_string(), "{json}");
    assert!(results[0].get("reason").is_none(), "{json}");
    assert!(results[0].get("error").is_none(), "{json}");

    assert_eq!(results[1]["status"], "awaiting_corroboration", "{json}");
    assert_eq!(results[1]["reason"], MISSING_CONFIDENCE_REASON, "{json}");
    assert!(results[1]["event_id"].is_string(), "{json}");
    assert!(results[1].get("mitigation_id").is_none(), "{json}");
    assert!(results[1].get("error").is_none(), "{json}");
    assert!(results[1].get("warning").is_none(), "{json}");

    assert_eq!(results[2]["status"], "error", "{json}");
    assert!(results[2]["error"].is_string(), "{json}");
    assert!(results[2].get("reason").is_none(), "{json}");

    assert_corroboration_awaiting_outcome(&repo, Some("corr-web-wait"), MISSING_CONFIDENCE_REASON)
        .await;
    assert!(results[1].get("rules").is_none(), "{json}");
    assert_eq!(results[0]["rules"].as_array().unwrap().len(), 2);
    assert!(results[0]["warning"].as_str().unwrap().ends_with("[9]"));
    assert_eq!(repo.count_active_global().await.unwrap(), 2);
    assert_eq!(speaker.announced_count().await, 2);
}

/// A mapped webhook awaiting item beside a failed item keeps the 503 retry
/// envelope while the awaiting item still records its reason.
#[tokio::test]
async fn test_webhook_mixed_corroboration_and_retryable_sibling_returns_503() {
    let mut adapter = basic_webhook_adapter("corr-retry");
    adapter.root_path = Some("$.alerts[*]".into());
    adapter.fields.action = Some("$.action".into());
    let speaker = Arc::new(FailingWithdrawals {
        inner: MockAnnouncer::new(),
    });
    let (app, repo) = setup_corroboration_adapter_app_with_speaker(
        1,
        0.5,
        test_playbooks(),
        vec![adapter],
        speaker.clone(),
    )
    .await;
    let seed = r#"{
        "alerts": [
            {"id":"corr-web-retry","ip":"203.0.113.10","vector":"udp_flood","score":0.9}
        ]
    }"#;
    let (status, seeded) = post_webhook(&app, "corr-retry", seed, &[]).await;
    assert_eq!(status, StatusCode::OK, "{seeded}");
    assert_eq!(seeded["results"][0]["status"], "accepted", "{seeded}");
    let body = r#"{
        "alerts": [
            {"id":"corr-web-unban","ip":"203.0.113.10","vector":"udp_flood","action":"unban"},
            {"id":"corr-web-wait-retry","ip":"203.0.113.11","vector":"udp_flood"}
        ]
    }"#;
    let (status, json) = post_webhook(&app, "corr-retry", body, &[]).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
    assert_eq!(json["processed"], 1, "{json}");
    assert_eq!(json["failed"], 1, "{json}");
    assert_eq!(json["results"][0]["status"], "error", "{json}");
    assert!(json["results"][0]["error"].is_string(), "{json}");
    assert!(json["results"][0].get("reason").is_none(), "{json}");
    assert_eq!(
        json["results"][1]["status"], "awaiting_corroboration",
        "{json}"
    );
    assert_eq!(
        json["results"][1]["reason"], MISSING_CONFIDENCE_REASON,
        "{json}"
    );
    assert!(json["results"][1]["event_id"].is_string(), "{json}");
    assert!(json["results"][1].get("mitigation_id").is_none(), "{json}");
    assert!(json["results"][1].get("error").is_none(), "{json}");
    assert!(json["results"][1].get("warning").is_none(), "{json}");

    assert_corroboration_awaiting_outcome(
        &repo,
        Some("corr-web-wait-retry"),
        MISSING_CONFIDENCE_REASON,
    )
    .await;
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.inner.announced_count().await, 1);
}

/// `/v1/events/batch` counts an awaiting item as accepted for ingestion, omits
/// its empty IDs, passes its reason, and returns 207 when another item rejects.
#[tokio::test]
async fn test_event_batch_mixed_corroboration_outcome_envelope() {
    let (app, repo, speaker) =
        setup_corroboration_adapter_app(1, 0.5, test_playbooks(), Vec::new()).await;
    let body = serde_json::json!({
        "events": [
            {
                "event_id": "corr-batch-ok",
                "timestamp": "2026-01-16T14:00:00Z",
                "source": "detector_a",
                "victim_ip": "203.0.113.10",
                "vector": "udp_flood",
                "bps": 100000000,
                "pps": 50000,
                "top_dst_ports": [53],
                "confidence": 0.9
            },
            {
                "event_id": "corr-batch-wait",
                "timestamp": "2026-01-16T14:00:01Z",
                "source": "detector_a",
                "victim_ip": "203.0.113.11",
                "vector": "udp_flood",
                "bps": 100000000,
                "pps": 50000,
                "top_dst_ports": [1, 2, 3, 4, 5, 6, 7, 8, 9]
            },
            {
                "event_id": "corr-batch-bad",
                "timestamp": "2026-01-16T14:00:02Z",
                "source": "detector_a",
                "victim_ip": "not-an-ip",
                "vector": "udp_flood"
            }
        ]
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(json["accepted"], 2, "{json}");
    assert_eq!(json["rejected"], 1, "{json}");
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 3, "{json}");

    assert_eq!(results[0]["index"], 0, "{json}");
    assert_eq!(results[0]["status"], "accepted", "{json}");
    assert!(results[0]["event_id"].is_string(), "{json}");
    assert!(results[0]["mitigation_id"].is_string(), "{json}");
    assert_eq!(
        results[0]["mitigation_ids"],
        serde_json::json!([results[0]["mitigation_id"]]),
        "{json}"
    );
    assert!(results[0].get("reason").is_none(), "{json}");
    assert!(results[0].get("error").is_none(), "{json}");

    assert_eq!(results[1]["index"], 1, "{json}");
    assert_eq!(results[1]["status"], "awaiting_corroboration", "{json}");
    assert_eq!(results[1]["reason"], MISSING_CONFIDENCE_REASON, "{json}");
    assert!(results[1]["event_id"].is_string(), "{json}");
    assert!(results[1].get("mitigation_id").is_none(), "{json}");
    assert!(results[1].get("mitigation_ids").is_none(), "{json}");
    assert!(results[1].get("rules").is_none(), "{json}");
    assert!(results[1].get("error").is_none(), "{json}");
    assert!(results[1].get("warning").is_none(), "{json}");

    assert_eq!(results[2]["index"], 2, "{json}");
    assert_eq!(results[2]["status"], "rejected", "{json}");
    assert!(results[2]["error"].is_string(), "{json}");
    assert!(results[2].get("mitigation_id").is_none(), "{json}");
    assert!(results[2].get("mitigation_ids").is_none(), "{json}");
    assert!(results[2].get("reason").is_none(), "{json}");

    assert_corroboration_awaiting_outcome(
        &repo,
        Some("corr-batch-wait"),
        MISSING_CONFIDENCE_REASON,
    )
    .await;
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.announced_count().await, 1);
}

/// A batch made only of awaiting events still returns 202, with each item's
/// status and reason and no mitigation created or announced.
#[tokio::test]
async fn test_event_batch_all_awaiting_corroboration_returns_202() {
    let (app, repo, speaker) =
        setup_corroboration_adapter_app(1, 0.5, test_playbooks(), Vec::new()).await;
    let body = serde_json::json!({
        "events": [
            {
                "event_id": "corr-all-missing",
                "timestamp": "2026-01-16T14:00:00Z",
                "source": "detector_a",
                "victim_ip": "203.0.113.10",
                "vector": "udp_flood",
                "bps": 100000000,
                "pps": 50000,
                "top_dst_ports": [53]
            },
            {
                "event_id": "corr-all-low",
                "timestamp": "2026-01-16T14:00:01Z",
                "source": "detector_a",
                "victim_ip": "203.0.113.11",
                "vector": "udp_flood",
                "bps": 100000000,
                "pps": 50000,
                "top_dst_ports": [53],
                "confidence": 0.2
            }
        ]
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let low_reason = "No mitigation: group confidence 0.2 is below the minimum 0.5.";

    assert_eq!(json["accepted"], 2, "{json}");
    assert_eq!(json["rejected"], 0, "{json}");
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{json}");

    assert_eq!(results[0]["status"], "awaiting_corroboration", "{json}");
    assert_eq!(results[0]["reason"], MISSING_CONFIDENCE_REASON, "{json}");
    assert!(results[0]["event_id"].is_string(), "{json}");
    assert!(results[0].get("mitigation_id").is_none(), "{json}");
    assert!(results[0].get("mitigation_ids").is_none(), "{json}");
    assert!(results[0].get("warning").is_none(), "{json}");

    assert_eq!(results[1]["status"], "awaiting_corroboration", "{json}");
    assert_eq!(results[1]["reason"], low_reason, "{json}");
    assert!(results[1]["event_id"].is_string(), "{json}");
    assert!(results[1].get("mitigation_id").is_none(), "{json}");
    assert!(results[1].get("mitigation_ids").is_none(), "{json}");
    assert!(results[1].get("warning").is_none(), "{json}");

    assert_corroboration_awaiting_outcome(
        &repo,
        Some("corr-all-missing"),
        MISSING_CONFIDENCE_REASON,
    )
    .await;
    assert_corroboration_awaiting_outcome(&repo, Some("corr-all-low"), low_reason).await;
    assert_no_corroboration_action(&repo, &speaker).await;
}

/// ADR 028: Alertmanager's `top_src_ports` annotation reaches the event; a
/// malformed one fails that alert instead of becoming an empty list.
#[tokio::test]
async fn test_alertmanager_top_src_ports_annotation() {
    let (app, repo) = setup_app_correlation_with_repo(1, 0.5).await;
    let mut good = make_alert(
        "firing",
        "203.0.113.10",
        "udp_amplification",
        "critical",
        "amp-good",
    );
    good["annotations"]["top_src_ports"] = "123, 11211".into();
    let mut bad = make_alert(
        "firing",
        "203.0.113.11",
        "udp_amplification",
        "critical",
        "amp-bad",
    );
    bad["annotations"]["top_src_ports"] = "123,ntp".into();
    let mut resolved = bad.clone();
    resolved["status"] = "resolved".into();

    let (status, json) =
        post_alertmanager(&app, &make_alertmanager_payload(&[good, bad, resolved])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["results"][0]["status"], "accepted");
    assert_eq!(json["results"][1]["status"], "error");
    assert!(
        json["results"][1]["error"]
            .as_str()
            .unwrap()
            .contains("top_src_ports")
    );
    // A resolved alert ignores the annotation, so it never blocks an unban.
    assert_ne!(json["results"][2]["status"], "error");

    let events = repo
        .list_events(&prefixd::db::ListParams {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    let bans: Vec<_> = events.iter().filter(|e| e.action == "ban").collect();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].vector, "udp_amplification");
    assert_eq!(bans[0].top_src_ports_json.as_deref(), Some("[123,11211]"));
}

/// VAL-ENGINE-034: OpenAPI spec includes FastNetMon signal endpoint
#[tokio::test]
async fn test_openapi_includes_fastnetmon() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let spec: serde_json::Value = serde_json::from_slice(&body).unwrap();

    let paths = spec["paths"].as_object().unwrap();
    assert!(
        paths.contains_key("/v1/signals/fastnetmon"),
        "OpenAPI spec should include /v1/signals/fastnetmon"
    );

    let schemas = spec["components"]["schemas"].as_object().unwrap();
    assert!(
        schemas.contains_key("FastNetMonPayload"),
        "OpenAPI spec should include FastNetMonPayload schema"
    );
    assert!(
        schemas.contains_key("FastNetMonAttackDetails"),
        "OpenAPI spec should include FastNetMonAttackDetails schema"
    );
}

/// FastNetMon events should be stored with source='fastnetmon'
#[tokio::test]
async fn test_fastnetmon_source_field() {
    let (app, _repo) = setup_app_correlation_with_repo(1, 0.5).await;

    let payload = make_fastnetmon_payload("ban", "203.0.113.10", Some("source-uuid"));
    let (status, _json) = post_fastnetmon(&app, &payload).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // Verify signal group has 'fastnetmon' source via the API
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signal-groups")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let groups_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let groups = groups_json["groups"].as_array().unwrap();
    assert!(!groups.is_empty(), "should have at least one signal group");

    // List events and check source
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let events_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let events = events_json["events"].as_array().unwrap();
    assert!(!events.is_empty(), "should have at least one event");

    let event = &events[0];
    assert_eq!(
        event["source"], "fastnetmon",
        "event source should be 'fastnetmon'"
    );
}

/// VAL-ENGINE-034: OpenAPI spec includes alertmanager signal endpoint
#[tokio::test]
async fn test_openapi_includes_alertmanager() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let spec: serde_json::Value = serde_json::from_slice(&body).unwrap();

    let paths = spec["paths"].as_object().unwrap();
    assert!(
        paths.contains_key("/v1/signals/alertmanager"),
        "OpenAPI spec should include /v1/signals/alertmanager"
    );

    let schemas = spec["components"]["schemas"].as_object().unwrap();
    assert!(
        schemas.contains_key("AlertmanagerWebhookPayload"),
        "OpenAPI spec should include AlertmanagerWebhookPayload schema"
    );
    assert!(
        schemas.contains_key("AlertmanagerWebhookResponse"),
        "OpenAPI spec should include AlertmanagerWebhookResponse schema"
    );
    assert!(
        schemas.contains_key("AlertmanagerAlert"),
        "OpenAPI spec should include AlertmanagerAlert schema"
    );
    assert!(
        schemas.contains_key("AlertmanagerAlertResult"),
        "OpenAPI spec should include AlertmanagerAlertResult schema"
    );
    let required = schemas["AlertmanagerAlert"]["required"].as_array().unwrap();
    assert!(required.contains(&serde_json::json!("fingerprint")));
    assert!(required.contains(&serde_json::json!("startsAt")));
    for field in ["fingerprint", "startsAt"] {
        assert_eq!(
            schemas["AlertmanagerAlert"]["properties"][field]["type"],
            "string"
        );
    }
}

// ==========================================================================
// Correlation config API tests (VAL-ADAPT-014, VAL-ADAPT-015, VAL-ADAPT-016)
// ==========================================================================

/// VAL-ADAPT-014: GET /v1/config/correlation returns redacted config
#[tokio::test]
async fn test_get_correlation_config() {
    let app = setup_app_correlation(true, 2, 0.7).await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/config/correlation")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    let config = &json["config"];
    assert_eq!(config["enabled"], true);
    assert_eq!(config["window_seconds"], 300);
    assert_eq!(config["min_sources"], 2);
    // f32 → JSON f64 loses precision; compare approximately
    let ct = config["confidence_threshold"].as_f64().unwrap();
    assert!(
        (ct - 0.7).abs() < 0.001,
        "confidence_threshold ~ 0.7, got {ct}"
    );
    assert_eq!(config["default_weight"], 1.0);
    assert!(config["sources"].is_object(), "sources should be an object");
    assert!(
        config["sources"]["detector_a"].is_object(),
        "detector_a should be present"
    );
    assert_eq!(config["sources"]["detector_a"]["weight"], 1.0);
    assert_eq!(config["sources"]["detector_b"]["weight"], 1.5);
    assert!(json["loaded_at"].is_string(), "loaded_at should be present");
}

/// VAL-ADAPT-014: GET /v1/config/correlation returns default config when correlation is disabled
#[tokio::test]
async fn test_get_correlation_config_default() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/config/correlation")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    let config = &json["config"];
    assert_eq!(config["enabled"], false);
    assert_eq!(config["min_sources"], 1);
    assert_eq!(config["confidence_threshold"], 0.5);
}

/// VAL-ADAPT-015: PUT /v1/config/correlation requires admin (403 for bearer/operator)
#[tokio::test]
async fn test_update_correlation_config_operator_forbidden() {
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_bearer_with_config_dir(dir.path().to_path_buf()).await;

    let body = serde_json::json!({
        "enabled": true,
        "window_seconds": 600,
        "min_sources": 2,
        "confidence_threshold": 0.7,
        "default_weight": 1.0,
        "sources": {}
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/config/correlation")
                .header("Authorization", format!("Bearer {TEST_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// VAL-ADAPT-015: PUT /v1/config/correlation succeeds for admin (auth_mode: none)
#[tokio::test]
async fn test_update_correlation_config_success() {
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;

    let body = serde_json::json!({
        "enabled": true,
        "window_seconds": 600,
        "min_sources": 3,
        "confidence_threshold": 0.8,
        "default_weight": 0.5,
        "sources": {
            "fastnetmon": {
                "weight": 2.0,
                "type": "detector",
                "confidence_mapping": {
                    "ban": 0.95
                }
            }
        }
    });

    let (status, json) =
        correlation_config_request(&app, "PUT", "/v1/config/correlation", &body.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{json}");

    let config = &json["config"];
    assert!(json["revision"].is_string(), "{json}");
    assert_eq!(config["enabled"], true);
    assert_eq!(config["window_seconds"], 600);
    assert_eq!(config["min_sources"], 3);
    let ct = config["confidence_threshold"].as_f64().unwrap();
    assert!(
        (ct - 0.8).abs() < 0.001,
        "confidence_threshold ~ 0.8, got {ct}"
    );
    assert_eq!(config["default_weight"], 0.5);
    assert_eq!(config["sources"]["fastnetmon"]["weight"], 2.0);

    // Verify file was written
    let correlation_path = dir.path().join("correlation.yaml");
    assert!(
        correlation_path.exists(),
        "correlation.yaml should be written"
    );

    // Verify the file content round-trips correctly
    let saved_config = prefixd::correlation::CorrelationConfig::load(&correlation_path).unwrap();
    assert!(saved_config.enabled);
    assert_eq!(saved_config.window_seconds, 600);
    assert_eq!(saved_config.min_sources, 3);
}

/// PUT /v1/config/correlation with invalid JSON returns 400
#[tokio::test]
async fn test_update_correlation_config_invalid_json() {
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;

    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/config/correlation")
                .header("content-type", "application/json")
                .body(Body::from("not json"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// PUT /v1/config/correlation with validation errors returns 400
#[tokio::test]
async fn test_update_correlation_config_validation_error() {
    let dir = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;

    let body = serde_json::json!({
        "enabled": true,
        "window_seconds": 0,
        "min_sources": 0,
        "confidence_threshold": 2.0,
        "default_weight": -1.0,
        "sources": {}
    });

    let (status, json) =
        correlation_config_request(&app, "PUT", "/v1/config/correlation", &body.to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let errors = validation_errors(&json);
    assert!(errors.len() >= 3, "should have multiple validation errors");
}

fn validation_errors(body: &serde_json::Value) -> &[serde_json::Value] {
    assert_eq!(body["code"], "validation_failed", "{body}");
    assert!(body["error"].is_string());
    assert!(body.get("errors").is_none());
    body["details"]["errors"].as_array().unwrap()
}

async fn config_revision(app: &axum::Router, path: &str) -> serde_json::Value {
    let (status, body) = correlation_config_request(app, "GET", path, "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["revision"].clone()
}

async fn correlation_config_request(
    app: &axum::Router,
    method: &str,
    path: &str,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    let mut body = body.to_owned();
    if method == "PUT"
        && path.starts_with("/v1/config/")
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&body)
        && value.is_object()
    {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let current: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        if let Some(revision) = current["revision"].as_str() {
            let wrapped = if path == "/v1/config/correlation" {
                serde_json::json!({ "config": value, "revision": revision })
            } else {
                let mut value = value;
                if let Some(object) = value.as_object_mut() {
                    object.insert(
                        "revision".into(),
                        serde_json::Value::String(revision.to_owned()),
                    );
                }
                value
            };
            body = serde_json::to_string(&wrapped).unwrap();
        }
    }
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, json)
}

#[tokio::test]
async fn test_correlation_non_finite_json_edit_preserves_config() {
    let directory = tempfile::tempdir().unwrap();
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let (status, _) = correlation_config_request(
        &app,
        "PUT",
        "/v1/config/correlation",
        r#"{"confidence_threshold":0.75,"default_weight":2.0}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, original) = correlation_config_request(&app, "GET", "/v1/config/correlation", "").await;
    let path = directory.path().join("correlation.yaml");
    let original_bytes = std::fs::read(&path).unwrap();
    for payload in [
        r#"{"confidence_threshold":1e100}"#,
        r#"{"default_weight":1e100}"#,
        r#"{"sources":{"detector":{"weight":1e100}}}"#,
    ] {
        let (status, rejection) =
            correlation_config_request(&app, "PUT", "/v1/config/correlation", payload).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "accepted overflow payload: {payload}"
        );
        assert!(
            rejection["details"]["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|error| error.as_str().unwrap().contains("finite"))
        );
        assert_eq!(std::fs::read(&path).unwrap(), original_bytes);
        assert!(
            !path.with_extension("yaml.bak").exists(),
            "rejected edits must not reach save"
        );
        let (status, current) =
            correlation_config_request(&app, "GET", "/v1/config/correlation", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            current, original,
            "rejected edit changed config or loaded_at"
        );
    }
}

#[tokio::test]
async fn test_correlation_non_finite_yaml_reload_preserves_config() {
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let (status, _) = correlation_config_request(
        &app,
        "PUT",
        "/v1/config/correlation",
        r#"{"confidence_threshold":0.75,"default_weight":2.0}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, original) = correlation_config_request(&app, "GET", "/v1/config/correlation", "").await;
    let standalone = directory.path().join("correlation.yaml");
    for inline in [false, true] {
        if inline {
            std::fs::remove_file(&standalone).unwrap();
        }
        for value in [".nan", ".inf", "-.inf"] {
            for yaml in [
                format!("confidence_threshold: {value}\n"),
                format!("default_weight: {value}\n"),
                format!("sources:\n  detector:\n    weight: {value}\n"),
            ] {
                let (path, content) = if inline {
                    let mut settings = test_settings();
                    settings.correlation = serde_saphyr::from_str(&yaml).unwrap();
                    (
                        directory.path().join("prefixd.yaml"),
                        serde_saphyr::to_string(&settings).unwrap(),
                    )
                } else {
                    (standalone.clone(), yaml)
                };
                std::fs::write(&path, &content).unwrap();
                let (status, rejection) =
                    correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
                assert_eq!(
                    status,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "accepted invalid reload: inline={inline}, value={value}"
                );
                let file = if inline {
                    "prefixd.yaml"
                } else {
                    "correlation.yaml"
                };
                assert_eq!(
                    rejection["error"],
                    format!(
                        "reload failed: {file} is invalid; running configuration unchanged; see controller log"
                    )
                );
                assert_eq!(
                    std::fs::read_to_string(&path).unwrap(),
                    content,
                    "reload must not rewrite the supplied file"
                );
                let (status, current) =
                    correlation_config_request(&app, "GET", "/v1/config/correlation", "").await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(
                    current, original,
                    "invalid reload changed config or loaded_at"
                );
            }
        }
    }
}

#[tokio::test]
async fn reload_refuses_invalid_playbook_correlation_overrides() {
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let (_, before) = correlation_config_request(&app, "GET", "/v1/config/playbooks", "").await;
    for (field, value) in [
        ("min_sources", "0"),
        ("confidence_threshold", ".nan"),
        ("confidence_threshold", "-0.1"),
        ("confidence_threshold", "1.1"),
    ] {
        std::fs::write(
            directory.path().join("playbooks.yaml"),
            format!("playbooks: [{{name: reload-edge, match: {{vector: udp_flood}}, \
                     correlation: {{{field}: {value}}}, steps: [{{action: discard, ttl_seconds: 60}}]}}]"),
        ).unwrap();
        let (status, body) =
            correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let message = body["error"].as_str().unwrap();
        assert!(
            message.contains("reload-edge") && message.contains(field),
            "{message}"
        );
        let (_, after) = correlation_config_request(&app, "GET", "/v1/config/playbooks", "").await;
        assert_eq!(after["playbooks"], before["playbooks"]);
    }
}

/// A failed reload names the file. `prefixd.yaml` loader text can quote
/// secret values, so only inventory and playbook detail is echoed.
#[tokio::test]
async fn test_reload_error_names_file_without_echoing_settings() {
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let settings = directory.path().join("prefixd.yaml");
    std::fs::write(&settings, "mode: postgres://admin:hunter2@db/prefixd\n").unwrap();
    let (status, rejection) =
        correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let error = rejection["error"].as_str().unwrap();
    assert_eq!(
        error,
        "reload failed: prefixd.yaml is invalid; running configuration unchanged; see controller log"
    );
    assert!(!error.contains("hunter2"));

    std::fs::write(
        &settings,
        serde_saphyr::to_string(&test_settings()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("playbooks.yaml"),
        r#"{"playbooks":[{"name":"broken"}]}"#,
    )
    .unwrap();
    let (status, rejection) =
        correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let error = rejection["error"].as_str().unwrap();
    assert!(
        error.starts_with("reload failed: playbooks.yaml is invalid: ")
            && error.ends_with("; running configuration unchanged")
            && error.len()
                > "reload failed: playbooks.yaml is invalid: ; running configuration unchanged"
                    .len(),
        "{error}"
    );
}

/// Loader errors for secret-bearing files reach the reload log as key path,
/// line and column only. Inventory and playbook errors keep full detail.
#[tokio::test]
async fn reload_log_redacts_secret_file_loader_errors() {
    const CANARY: &str = "hunter2-canary";
    let capture = log_capture::CapturedLogs::default();
    let _subscriber = log_capture::capture(
        tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(capture.clone())
            .finish(),
    );
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let settings = format!("pop: iad1\nmode: {CANARY}\n");
    let alerting = format!("destinations: [{{type: {CANARY}}}]\n");
    let correlation = format!("webhook_adapters: [{{name: a, auth: {{type: {CANARY}}}}}]\n");
    // Password-like strings where a map belongs, which the old loader text
    // quoted (`SerdeInvalidType`), and where a count belongs, which this
    // parser reports as `invalid u32` without the value either way.
    let headers = format!(
        "pop: iad1\nalerting: {{destinations: [{{type: generic, url: \"https://example.com/hook\", \
         headers: \"postgres://a:{CANARY}@db\"}}]}}\n"
    );
    let count =
        format!("pop: iad1\nquotas: {{max_active_per_customer: \"postgres://a:{CANARY}@db\"}}\n");
    // Negative control: the loader text these files produced before quotes the value.
    for raw in [
        serde_saphyr::from_str::<prefixd::config::Settings>(&settings)
            .unwrap_err()
            .to_string(),
        serde_saphyr::from_str::<prefixd::alerting::AlertingConfig>(&alerting)
            .unwrap_err()
            .to_string(),
        serde_saphyr::from_str::<prefixd::correlation::CorrelationConfig>(&correlation)
            .unwrap_err()
            .to_string(),
        serde_saphyr::from_str::<prefixd::config::Settings>(&headers)
            .unwrap_err()
            .to_string(),
    ] {
        assert!(raw.contains(CANARY), "control lost its canary: {raw}");
    }

    for (file, content, logged) in [
        (
            "prefixd.yaml",
            settings,
            "prefixd.yaml: mode: unknown variant, expected one of dry-run, enforced at line 2 column 7",
        ),
        (
            "alerting.yaml",
            alerting,
            "alerting.yaml: destinations[0].type: unknown variant, expected one of slack, discord, \
             teams, telegram, pagerduty, opsgenie, generic at line 1 column 17",
        ),
        (
            "prefixd.yaml",
            headers,
            "prefixd.yaml: alerting.destinations[0]: invalid type, expected a map at line 2 \
             column 27",
        ),
        (
            "prefixd.yaml",
            count,
            "prefixd.yaml: quotas.max_active_per_customer: invalid u32 at line 2 column 35",
        ),
        (
            "correlation.yaml",
            correlation,
            "correlation.yaml: webhook_adapters[0].auth.type: unknown variant, expected one of \
             hmac, bearer, none at line 1 column 37",
        ),
    ] {
        capture.clear();
        let path = directory.path().join(file);
        std::fs::write(&path, content).unwrap();
        let (status, rejection) =
            correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
        std::fs::remove_file(&path).unwrap();
        reload::complete(directory.path(), &test_settings());
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{file}");
        assert!(
            !rejection.to_string().contains(CANARY),
            "{file}: {rejection}"
        );
        let output = capture.text();
        assert!(!output.contains(CANARY), "{file}: {output}");
        let errors: Vec<_> = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["message"] == "reload_config failed")
            .map(|event| event["fields"]["error"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(errors, vec![logged.to_string()], "{file}");
    }

    capture.clear();
    std::fs::write(
        directory.path().join("playbooks.yaml"),
        "playbooks: [{name: x, match: {vector: visible-playbook-detail}, steps: []}]\n",
    )
    .unwrap();
    let (status, _) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let output = capture.text();
    assert!(output.contains("visible-playbook-detail"), "{output}");
}

/// Reload refuses the removed escalation event in `alerting.yaml` and in the
/// inline `alerting` section. Every refusal keeps running alerting, keeps the
/// detail in the secret-safe log with its key path, and never echoes a secret.
#[tokio::test]
async fn reload_refuses_removed_escalated_event_in_alerting_and_inline_settings() {
    const CANARY: &str = "hunter2-canary";
    let capture = log_capture::CapturedLogs::default();
    let _subscriber = log_capture::capture(
        tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(capture.clone())
            .finish(),
    );
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let (status, before) = correlation_config_request(&app, "GET", "/v1/config/alerting", "").await;
    assert_eq!(status, StatusCode::OK);

    let alerting = directory.path().join("alerting.yaml");
    for (yaml, expected_path) in [
        (
            "events:\n  - mitigation.escalated\n".to_string(),
            "alerting.yaml: events[0]:",
        ),
        (
            format!(
                "destinations:\n  - type: generic\n    url: https://example.invalid/hook\n    \
                 secret: {CANARY}\n    events:\n      - mitigation.created\n      \
                 - mitigation.escalated\n"
            ),
            "alerting.yaml: destinations[0].events[1]:",
        ),
    ] {
        capture.clear();
        std::fs::write(&alerting, yaml).unwrap();
        let (status, rejection) =
            correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{rejection}");
        assert_eq!(
            rejection["error"],
            "reload failed: alerting.yaml is invalid; running configuration unchanged; see controller log"
        );
        assert!(!rejection.to_string().contains(CANARY));
        let output = capture.text();
        assert!(!output.contains(CANARY), "{output}");
        assert!(output.contains(expected_path), "{expected_path}: {output}");
        assert!(
            output.contains("`mitigation.escalated` was removed"),
            "{output}"
        );
        assert!(
            output.contains("empty global list matches all events"),
            "{output}"
        );
        let (_, current) = correlation_config_request(&app, "GET", "/v1/config/alerting", "").await;
        assert_eq!(current, before, "refused reload changed alerting");
        std::fs::remove_file(&alerting).unwrap();
    }

    let mut document = serde_json::to_value(test_settings()).unwrap();
    document["alerting"] = serde_json::json!({
        "destinations": [{
            "type": "generic",
            "url": "https://example.invalid/hook",
            "secret": CANARY,
            "events": ["mitigation.created", "mitigation.escalated"],
        }],
    });
    let prefixd = directory.path().join("prefixd.yaml");
    std::fs::write(&prefixd, serde_saphyr::to_string(&document).unwrap()).unwrap();
    capture.clear();
    let (status, rejection) =
        correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{rejection}");
    assert_eq!(
        rejection["error"],
        "reload failed: prefixd.yaml is invalid; running configuration unchanged; see controller log"
    );
    assert!(!rejection.to_string().contains(CANARY));
    let output = capture.text();
    assert!(!output.contains(CANARY), "{output}");
    assert!(
        output.contains("prefixd.yaml: alerting.destinations[0].events[1]:"),
        "{output}"
    );
    assert!(
        output.contains("`mitigation.escalated` was removed"),
        "{output}"
    );
    assert!(
        output.contains("empty global list matches all events"),
        "{output}"
    );
    let (_, current) = correlation_config_request(&app, "GET", "/v1/config/alerting", "").await;
    assert_eq!(current, before, "refused inline reload changed alerting");
}

fn reload_warnings(capture: &log_capture::CapturedLogs) -> Vec<(String, String)> {
    capture
        .text()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|event| event["fields"]["message"] == "unknown configuration key ignored")
        .map(|event| {
            (
                event["fields"]["file"].as_str().unwrap().to_string(),
                event["fields"]["key"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// Reload ignores unknown keys as startup does and warns about each with
/// structured file and key fields, never the value beside it.
#[tokio::test]
async fn reload_warns_about_unknown_keys() {
    const CANARY: &str = "hunter2-canary";
    let capture = log_capture::CapturedLogs::default();
    let _subscriber = log_capture::capture(
        tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(capture.clone())
            .finish(),
    );
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let alerting = directory.path().join("alerting.yaml");
    let correlation = directory.path().join("correlation.yaml");
    let inventory = directory.path().join("inventory.yaml");
    std::fs::write(
        &alerting,
        format!("destinations:\n  - type: generic\n    url: https://example.invalid/hook\n    chanel: {CANARY}\n"),
    )
    .unwrap();
    std::fs::write(&correlation, format!("close_after: {CANARY}\n")).unwrap();
    std::fs::write(
        &inventory,
        format!(
            "customers:\n  - customer_id: acme\n    name: ACME\n    policy_profile: {CANARY}\n    prefixes: [203.0.113.0/24]\n    services:\n      - service_id: dns\n        name: DNS\n        allowed_port: {CANARY}\n"
        ),
    )
    .unwrap();
    let (status, body) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        reload_warnings(&capture),
        vec![
            (correlation.display().to_string(), "close_after".to_string()),
            (
                alerting.display().to_string(),
                "destinations[0].chanel".to_string()
            ),
            (
                inventory.display().to_string(),
                "customers[0].services[0].allowed_port".to_string()
            ),
        ]
    );
    assert!(!capture.text().contains(CANARY));
    assert_eq!(capture.text().matches("policy_profile ignored").count(), 1);

    // Control: without the unknown keys, reload warns about nothing. A known
    // event proves the capture is live before the absence check.
    capture.clear();
    std::fs::write(
        &alerting,
        "destinations:\n  - type: generic\n    url: https://example.invalid/hook\n",
    )
    .unwrap();
    std::fs::write(&correlation, "enabled: true\n").unwrap();
    std::fs::write(
        &inventory,
        serde_saphyr::to_string(&test_inventory()).unwrap(),
    )
    .unwrap();
    let (status, body) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tracing::warn!(target: "prefixd::test_support", "capture probe");
    assert!(
        capture.text().contains("capture probe"),
        "{}",
        capture.text()
    );
    assert!(reload_warnings(&capture).is_empty());
    assert!(!capture.text().contains("policy_profile"));
}

/// Reload checks playbook customers against the inventory it is loading, and
/// `PUT` against the running one. Both apply the playbooks and only warn.
#[tokio::test]
async fn reload_and_put_warn_about_customers_missing_from_the_inventory() {
    let capture = log_capture::CapturedLogs::default();
    let _subscriber = log_capture::capture(
        tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(capture.clone())
            .finish(),
    );
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let warnings = || -> Vec<String> {
        capture
            .text()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| {
                event["fields"]["message"] == "playbook names an unknown customer or service"
            })
            .map(|event| event["fields"]["warning"].as_str().unwrap().to_string())
            .collect()
    };
    let expected = [
        "playbook \"gone\" matches customer_id \"cust_gone\", which inventory.yaml does not contain; it matches no events until the inventory has it",
    ];
    // Only the file on disk holds cust_new until the reload publishes it.
    std::fs::write(
        directory.path().join("inventory.yaml"),
        "customers:\n  - {customer_id: cust_new, name: New, prefixes: [203.0.113.0/24]}\n",
    )
    .unwrap();
    let playbook = |name: &str, customer: &str| {
        serde_json::json!({
            "name": name, "match": {"vector": "udp_flood", "customer_id": customer},
            "steps": [{"action": "police", "rate_bps": 5_000_000, "ttl_seconds": 120}],
        })
    };
    let body = serde_json::json!({
        "playbooks": [playbook("new", "cust_new"), playbook("gone", "cust_gone")],
    })
    .to_string();
    std::fs::write(directory.path().join("playbooks.yaml"), &body).unwrap();
    let (status, answer) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(warnings(), expected);

    capture.clear();
    let (status, answer) =
        correlation_config_request(&app, "PUT", "/v1/config/playbooks", &body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(warnings(), expected);
}

/// Reload refuses the removed `bearer` mode with 422, and the refused reload
/// applies nothing: a valid playbook change in the same reload is not loaded.
#[tokio::test]
async fn reload_refuses_bearer_mode_and_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let (status, before) =
        correlation_config_request(&app, "GET", "/v1/config/playbooks", "").await;
    assert_eq!(status, StatusCode::OK);
    let (_, settings_before) =
        correlation_config_request(&app, "GET", "/v1/config/settings", "").await;
    assert_eq!(settings_before["settings"]["http"]["auth"]["mode"], "none");

    std::fs::write(
        directory.path().join("playbooks.yaml"),
        "playbooks: [{name: reload-canary, match: {vector: udp_flood}, steps: \
         [{action: discard, ttl_seconds: 60}]}]\n",
    )
    .unwrap();
    let bearer =
        include_str!("../configs/prefixd.yaml").replacen("mode: credentials", "mode: bearer", 1);
    assert!(bearer.contains("mode: bearer"));
    std::fs::write(directory.path().join("prefixd.yaml"), bearer).unwrap();
    let (status, body) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    let (_, after) = correlation_config_request(&app, "GET", "/v1/config/playbooks", "").await;
    assert_eq!(after["playbooks"], before["playbooks"]);
    assert!(!after.to_string().contains("reload-canary"));
    let (_, settings_after) =
        correlation_config_request(&app, "GET", "/v1/config/settings", "").await;
    assert_eq!(settings_after["settings"], settings_before["settings"]);

    // Control: restoring valid settings lets the same playbook reload.
    std::fs::write(
        directory.path().join("prefixd.yaml"),
        serde_saphyr::to_string(&test_settings()).unwrap(),
    )
    .unwrap();
    let (status, body) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, reloaded) = correlation_config_request(&app, "GET", "/v1/config/playbooks", "").await;
    assert!(reloaded.to_string().contains("reload-canary"), "{reloaded}");
}

/// Reload refuses a `prefixd.yaml` whose blackhole communities exceed the cap
/// with 422 and applies nothing; the same file at the cap reloads.
#[tokio::test]
async fn reload_refuses_over_cap_blackhole_communities_and_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    reload::complete(directory.path(), &test_settings());
    let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
    let (_, playbooks_before) =
        correlation_config_request(&app, "GET", "/v1/config/playbooks", "").await;
    let (_, settings_before) =
        correlation_config_request(&app, "GET", "/v1/config/settings", "").await;
    std::fs::write(
        directory.path().join("playbooks.yaml"),
        "playbooks: [{name: reload-canary, match: {vector: udp_flood}, steps: \
         [{action: discard, ttl_seconds: 60}]}]\n",
    )
    .unwrap();
    let settings = |communities: u32| {
        let list = (0..communities)
            .map(|n| format!("'64496:{n}'"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{}\nblackhole:\n  communities: [{list}]\n",
            include_str!("../configs/prefixd.yaml")
        )
    };
    std::fs::write(directory.path().join("prefixd.yaml"), settings(65)).unwrap();
    let (status, body) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        body["error"],
        "reload failed: prefixd.yaml is invalid; running configuration unchanged; see controller log"
    );
    let (_, playbooks_after) =
        correlation_config_request(&app, "GET", "/v1/config/playbooks", "").await;
    assert_eq!(playbooks_after["playbooks"], playbooks_before["playbooks"]);
    let (_, settings_after) =
        correlation_config_request(&app, "GET", "/v1/config/settings", "").await;
    assert_eq!(settings_after["settings"], settings_before["settings"]);

    // Control: the same file at the cap reloads, with the same playbook.
    std::fs::write(directory.path().join("prefixd.yaml"), settings(64)).unwrap();
    let (status, body) = correlation_config_request(&app, "POST", "/v1/config/reload", "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, reloaded) = correlation_config_request(&app, "GET", "/v1/config/playbooks", "").await;
    assert!(reloaded.to_string().contains("reload-canary"), "{reloaded}");
}

/// VAL-ADAPT-016: POST /v1/config/reload refreshes correlation config from YAML
#[tokio::test]
async fn test_reload_picks_up_correlation_config() {
    let dir = tempfile::tempdir().unwrap();
    reload::complete(dir.path(), &test_settings());

    // Write initial prefixd.yaml with correlation disabled
    let initial_config = prefixd::correlation::CorrelationConfig::default();
    let correlation_path = dir.path().join("correlation.yaml");
    initial_config.save(&correlation_path).unwrap();

    let app = setup_app_with_config_dir(dir.path().to_path_buf()).await;

    // Verify initial config is disabled
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/config/correlation")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["config"]["enabled"], false);

    // Update the correlation.yaml file on disk
    let mut updated = prefixd::correlation::CorrelationConfig::default();
    updated.enabled = true;
    updated.min_sources = 3;
    updated.save(&correlation_path).unwrap();

    // Trigger reload
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/config/reload")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let reloaded = json["reloaded"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert!(
        reloaded.contains(&"correlation".to_string()),
        "reload should include 'correlation': {:?}",
        reloaded
    );

    // Verify updated config
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/config/correlation")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["config"]["enabled"], true);
    assert_eq!(json["config"]["min_sources"], 3);
}

/// VAL-ADAPT-017: Unknown sources handled gracefully (default weight, not 500)
#[tokio::test]
async fn test_unknown_source_handled_gracefully() {
    let app = setup_app_correlation(true, 1, 0.5).await;

    // Submit event from an unknown source (not in the configured sources)
    let event_json = r#"{
        "timestamp": "2026-01-16T14:00:00Z",
        "source": "completely_unknown_detector",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 100000000,
        "pps": 50000,
        "top_dst_ports": [53],
        "confidence": 0.9
    }"#;

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_json))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::ACCEPTED,
        "unknown source should be accepted (not 500)"
    );
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "accepted");
}

/// OpenAPI spec includes correlation config endpoints
#[tokio::test]
async fn test_openapi_includes_correlation_config() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let spec: serde_json::Value = serde_json::from_slice(&body).unwrap();

    let paths = spec["paths"].as_object().unwrap();
    assert!(
        paths.contains_key("/v1/config/correlation"),
        "OpenAPI spec should include /v1/config/correlation"
    );

    let schemas = spec["components"]["schemas"].as_object().unwrap();
    assert!(
        schemas.contains_key("CorrelationConfig"),
        "OpenAPI spec should include CorrelationConfig schema"
    );
    assert!(
        schemas.contains_key("SourceConfig"),
        "OpenAPI spec should include SourceConfig schema"
    );
}

// =============================================================================
// Generic webhook adapter integration tests
// =============================================================================

async fn setup_app_with_webhooks(
    adapters: Vec<prefixd::correlation::WebhookAdapter>,
) -> axum::Router {
    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let settings = test_settings_with_correlation(true, 1, 0.5);

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    {
        let mut cfg = state.correlation_config.write().await;
        cfg.webhook_adapters = adapters;
    }

    create_test_router(state)
}

fn basic_webhook_adapter(name: &str) -> prefixd::correlation::WebhookAdapter {
    use prefixd::correlation::{WebhookAdapter, WebhookAuth, WebhookFieldMap};
    WebhookAdapter {
        name: name.to_string(),
        description: "test".into(),
        enabled: true,
        auth: WebhookAuth::None,
        root_path: None,
        fields: WebhookFieldMap {
            victim_ip: "$.ip".into(),
            vector: Some("$.vector".into()),
            timestamp: None,
            bps: Some("$.bps".into()),
            pps: Some("$.pps".into()),
            confidence: Some("$.score".into()),
            source_id: Some("$.id".into()),
            top_dst_ports: None,
            top_src_ports: None,
            action: None,
        },
        vector_map: Default::default(),
        default_vector: None,
        confidence_scale: None,
        source_id_prefix: None,
        transforms: Default::default(),
    }
}

async fn post_webhook(
    app: &axum::Router,
    name: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/v1/signals/webhook/{name}"))
        .header("content-type", "application/json");
    for (k, v) in extra_headers {
        req = req.header(*k, *v);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({}));
    (status, json)
}

fn port_rule_app() -> (axum::Router, Arc<MockAnnouncer>) {
    let mut settings = test_settings();
    settings.guardrails.max_ports = 5;
    settings.mode = prefixd::config::OperationMode::Enforced;
    let mut adapter = basic_webhook_adapter("ports");
    adapter.fields.top_dst_ports = Some("$.ports".into());
    adapter.fields.top_src_ports = Some("$.src[*]".into());
    adapter.fields.action = Some("$.action".into());
    settings.correlation.webhook_adapters = vec![adapter];
    let speaker = Arc::new(MockAnnouncer::new());
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    (create_test_router(state), speaker)
}

#[tokio::test]
async fn webhook_port_rules_reject_bad_bans_but_allow_withdrawal() {
    use serde_json::json;
    let (app, speaker) = port_rule_app();
    let mut body = json!({"id":"port-ban","ip":"203.0.113.10","vector":"udp_flood"});
    for bad in [
        json!("53"),
        json!(53),
        json!({}),
        json!(["53"]),
        json!([-1]),
        json!([53, 65536]),
        json!([53, 1.5]),
        json!([null]),
    ] {
        body["ports"] = bad;
        let (status, result) = post_webhook(&app, "ports", &body.to_string(), &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            speaker.list_active().await.unwrap().is_empty(),
            "unexpected rule for {body}"
        );
        assert_eq!(result["failed"], 1, "{result}");
        assert!(
            result["results"][0]["error"]
                .as_str()
                .unwrap()
                .contains("field 'top_dst_ports' has wrong type")
        );
    }
    body["ports"] = json!([0, 53, 65535]);
    body["src"] = json!([[123], [53]]);
    let (_, result) = post_webhook(&app, "ports", &body.to_string(), &[]).await;
    assert!(
        result["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("top_src_ports")
    );
    assert_eq!(speaker.announced_count().await, 0);
    body["src"] = json!([]);
    let (_, result) = post_webhook(&app, "ports", &body.to_string(), &[]).await;
    assert_eq!(result["processed"], 1, "{result}");
    let rules = speaker.list_active().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].nlri.dst_ports, [53]);
    body["id"] = json!("port-unban");
    body["action"] = json!("unban");
    body["ports"] = json!("bad");
    body["src"] = json!(["bad"]);
    let (_, result) = post_webhook(&app, "ports", &body.to_string(), &[]).await;
    assert_eq!(result["results"][0]["status"], "withdrawn", "{result}");
    assert_eq!(speaker.announced_count().await, 0);
}

#[tokio::test]
async fn webhook_port_rules_keep_absent_null_and_empty_portless() {
    for field in ["", r#","ports":null"#, r#","ports":[]"#] {
        let (app, speaker) = port_rule_app();
        let body = format!(r#"{{"ip":"203.0.113.10","vector":"udp_flood"{field}}}"#);
        let (_, result) = post_webhook(&app, "ports", &body, &[]).await;
        let rules = speaker.list_active().await.unwrap();
        assert_eq!(rules.len(), 1, "{result}");
        assert_eq!(rules[0].nlri.protocol, Some(17));
        assert!(rules[0].nlri.dst_ports.is_empty());
    }
}

#[tokio::test]
async fn destination_port_repeats_are_removed_on_adapter_and_batch_ingest() {
    use serde_json::json;
    for batch in [false, true] {
        let (app, speaker) = port_rule_app();
        let ports = json!([9003, 9001, 9002, 9001]);
        if batch {
            let body = json!({"events":[{"source":"fastnetmon","victim_ip":"203.0.113.12",
                "timestamp":"2026-01-16T14:00:00Z","vector":"udp_flood","top_dst_ports":ports}]});
            let response = app
                .oneshot(
                    Request::post("/v1/events/batch")
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED);
        } else {
            let body =
                json!({"id":"repeat","ip":"203.0.113.12","vector":"udp_flood","ports":ports});
            let (status, result) = post_webhook(&app, "ports", &body.to_string(), &[]).await;
            assert_eq!(status, StatusCode::OK, "{result}");
        }
        let rules = speaker.list_active().await.unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].nlri.dst_ports, [9001, 9002, 9003]);
    }
}

#[tokio::test]
async fn destination_split_visible_on_adapter_and_batch_ingest() {
    use serde_json::json;
    for batch in [false, true] {
        let (app, speaker) = port_rule_app();
        let ports = json!([9, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
        let answer = if batch {
            let body = json!({"events":[{"source":"fastnetmon","victim_ip":"203.0.113.12",
                "timestamp":"2026-01-16T14:00:00Z","vector":"udp_flood","top_dst_ports":ports}]});
            let response = app
                .oneshot(
                    Request::post("/v1/events/batch")
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            serde_json::from_slice(&bytes).unwrap()
        } else {
            let body = json!({"id":"split","ip":"203.0.113.12","vector":"udp_flood","ports":ports});
            let (status, result) = post_webhook(&app, "ports", &body.to_string(), &[]).await;
            assert_eq!(status, StatusCode::OK, "{result}");
            result
        };
        let result = &answer["results"][0];
        assert_eq!(
            result["rules"][0]["scope"]["dst_ports"],
            json!([7, 8, 9]),
            "{answer}"
        );
        assert_eq!(
            result["rules"][1]["scope"]["dst_ports"],
            json!([2, 3, 4, 5, 6])
        );
        assert_eq!(result["rules"][1]["rate_bps"], 2_500_000);
        assert!(result["warning"].as_str().unwrap().contains("[1]"));
        assert_eq!(speaker.list_active().await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn json_port_rules_never_shrink_mixed_lists() {
    use serde_json::json;
    for batch in [false, true] {
        let (app, speaker) = port_rule_app();
        for valid in [false, true] {
            let mut event = json!({"source":"fastnetmon","victim_ip":"203.0.113.10",
                "timestamp":"2026-01-16T14:00:00Z","vector":"udp_flood","top_dst_ports":[53,"123"]});
            if valid {
                event["top_dst_ports"] = json!([53]);
            }
            let (uri, body) = if batch {
                ("/v1/events/batch", json!({"events":[event]}))
            } else {
                ("/v1/events", event)
            };
            let response = app
                .clone()
                .oneshot(
                    Request::post(uri)
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            if !valid && !batch {
                assert!(response.status().is_client_error());
            }
            let rules = speaker.list_active().await.unwrap();
            if valid {
                assert_eq!(rules.len(), 1);
                assert_eq!(rules[0].nlri.dst_ports, [53]);
            } else {
                assert!(rules.is_empty());
            }
        }
    }
}

#[tokio::test]
async fn native_port_rules_use_annotations_and_samples_not_destination_lists() {
    let (app, speaker) = port_rule_app();
    let mut alert = make_alert(
        "firing",
        "203.0.113.10",
        "udp_flood",
        "critical",
        "alert-ports",
    );
    alert["annotations"]["top_src_ports"] = "123,bad".into();
    let (_, result) = post_alertmanager(&app, &make_alertmanager_payload(&[alert.clone()])).await;
    assert_eq!(result["results"][0]["status"], "error");
    assert_eq!(speaker.announced_count().await, 0);
    alert["annotations"]["top_src_ports"] = "123".into();
    post_alertmanager(&app, &make_alertmanager_payload(&[alert])).await;
    let rules = speaker.list_active().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].nlri.protocol, Some(17));
    assert!(rules[0].nlri.dst_ports.is_empty());

    let (app, speaker) = port_rule_app();
    let payload = make_fastnetmon_payload("ban", "203.0.113.10", Some("sample-ports"));
    let mut payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
    payload["packet_dump_detailed"] = serde_json::json!([{"protocol":"udp","destination_ip":"203.0.113.10","source_port":123,"destination_port":53,"packets":10}]);
    post_fastnetmon(&app, &payload.to_string()).await;
    let rules = speaker.list_active().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].nlri.protocol, Some(17));
    assert!(rules[0].nlri.dst_ports.is_empty());
}

#[tokio::test]
async fn test_webhook_single_event_happy_path() {
    let app = setup_app_with_webhooks(vec![basic_webhook_adapter("radware")]).await;
    let body = r#"{
        "id": "alert-1",
        "ip": "203.0.113.5",
        "vector": "udp_flood",
        "bps": 100000,
        "pps": 500,
        "score": 0.9
    }"#;
    let (status, json) = post_webhook(&app, "radware", body, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);
    assert_eq!(json["failed"], 0);
    assert_eq!(json["results"][0]["index"], 0);
}

#[tokio::test]
async fn test_detector_adapters_audit_mitigation_creation() {
    async fn app() -> (axum::Router, tokio::sync::mpsc::Receiver<serde_json::Value>) {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let sink = axum::Router::new().route(
            "/",
            axum::routing::post(move |axum::Json(alert)| async move {
                tx.send(alert).await.unwrap();
            }),
        );
        tokio::spawn(async move { axum::serve(listener, sink).await });
        let mut settings = test_settings_with_correlation(true, 1, 0.5);
        settings.alerting = serde_json::from_value(serde_json::json!({
            "destinations": [{"type": "generic", "url": url}]
        }))
        .unwrap();
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            Arc::new(MockRepository::new()),
            Arc::new(MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        state.correlation_config.write().await.webhook_adapters =
            vec![basic_webhook_adapter("radware")];
        (create_test_router(state), rx)
    }

    let (single, single_rx) = app().await;
    let event = make_event_json("detector_a", "203.0.113.10", 0.9);
    let (_, single_result) = post_event(&single, &event).await;
    let (batch, batch_rx) = app().await;
    let response = batch
        .clone()
        .oneshot(
            Request::post("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"events":[{event}]}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let batch_result =
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["results"][0].clone();

    let (alertmanager, am_rx) = app().await;
    let alert = make_alert("firing", "203.0.113.10", "udp_flood", "critical", "fp-1");
    let (_, json) = post_alertmanager(&alertmanager, &make_alertmanager_payload(&[alert])).await;
    let alertmanager_result = json["results"][0].clone();

    let (fastnetmon, fnm_rx) = app().await;
    let payload = make_fastnetmon_payload("ban", "203.0.113.10", Some("attack-1"));
    let (_, fastnetmon_result) = post_fastnetmon(&fastnetmon, &payload).await;

    let (webhook, webhook_rx) = app().await;
    let body = r#"{"id":"alert-1","ip":"203.0.113.10","vector":"udp_flood","bps":100000,"pps":500,"score":0.9}"#;
    let (_, json) = post_webhook(&webhook, "radware", body, &[]).await;
    let webhook_result = json["results"][0].clone();

    for (app, result, source, mut rx) in [
        (&single, single_result, "detector_a", single_rx),
        (&batch, batch_result, "detector_a", batch_rx),
        (&alertmanager, alertmanager_result, "alertmanager", am_rx),
        (&fastnetmon, fastnetmon_result, "fastnetmon", fnm_rx),
        (&webhook, webhook_result, "radware", webhook_rx),
    ] {
        assert!(result["mitigation_id"].is_string(), "{source}: {result}");
        let response = app
            .clone()
            .oneshot(Request::get("/v1/audit").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let audit: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let entries = audit["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "{source}: {entries:?}");
        let entry = &entries[0];
        assert_eq!(entry["action"], "create");
        // Auth mode none is the anonymous Admin, audited as itself; the
        // bound source is in the details (ADR 034 §6).
        assert_eq!(entry["actor_type"], "operator");
        assert_eq!(entry["actor_id"], "anonymous");
        assert_eq!(entry["details"]["source"], source);
        assert_eq!(entry["target_id"], result["mitigation_id"]);
        let delivered = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(delivered["mitigation_id"], entry["target_id"]);
        assert_eq!(delivered["actor_type"], "detector");
        assert_eq!(delivered["actor_id"], entry["details"]["source"]);
        assert_eq!(entry["details"]["event_id"], result["event_id"]);
        assert_eq!(entry["details"]["origin_mode"], "dry-run");
    }
}

#[tokio::test]
async fn test_webhook_numeric_mapping_failure_has_no_mutations_and_allows_corrected_retry() {
    use prefixd::correlation::WebhookTransform;

    let repo = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.mode = prefixd::config::OperationMode::Enforced;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer.clone(),
        ".".into(),
    )
    .unwrap();
    let mut adapter = basic_webhook_adapter("numeric-retry");
    adapter.transforms.insert(
        "bps".into(),
        WebhookTransform::UnitConversion {
            multiplier: f64::MAX,
        },
    );
    state.correlation_config.write().await.webhook_adapters = vec![adapter];
    let app = create_test_router(state);
    let rejected = r#"{
        "id":"numeric-retry", "ip":"203.0.113.10", "vector":"udp_flood",
        "bps":2, "pps":50000, "score":0.9
    }"#;

    let (status, result) = post_webhook(&app, "numeric-retry", rejected, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["processed"], 0);
    assert_eq!(result["failed"], 1);
    assert_eq!(result["results"][0]["status"], "error");
    assert!(
        result["results"][0]["error"]
            .as_str()
            .unwrap()
            .starts_with("invalid value for field 'bps'")
    );

    let params = prefixd::db::ListParams {
        limit: 10,
        ..Default::default()
    };
    assert!(repo.list_events(&params).await.unwrap().is_empty());
    assert!(repo.list_audit(&params).await.unwrap().is_empty());
    assert!(
        repo.list_signal_groups(&Default::default(), &params)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        repo.list_mitigations(
            None,
            None,
            None,
            None,
            &prefixd::db::MitigationListParams {
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .is_empty()
    );
    assert_eq!(announcer.announced_count().await, 0);

    let corrected = r#"{
        "id":"numeric-retry", "ip":"203.0.113.10", "vector":"udp_flood",
        "bps":0, "pps":50000, "score":0.9
    }"#;
    let (status, result) = post_webhook(&app, "numeric-retry", corrected, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["processed"], 1);
    assert_eq!(result["failed"], 0);
    let events = repo.list_events(&params).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].bps, Some(0));
    assert_eq!(events[0].pps, Some(50000));
    assert_eq!(announcer.announced_count().await, 1);
}

#[tokio::test]
async fn test_webhook_name_not_configured_returns_404() {
    let app = setup_app_with_webhooks(vec![basic_webhook_adapter("radware")]).await;
    let body = r#"{"ip":"203.0.113.5"}"#;
    let (status, _json) = post_webhook(&app, "unknown", body, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_webhook_disabled_adapter_returns_404() {
    let mut adapter = basic_webhook_adapter("radware");
    adapter.enabled = false;
    let app = setup_app_with_webhooks(vec![adapter]).await;
    let body = r#"{"ip":"203.0.113.5"}"#;
    let (status, _json) = post_webhook(&app, "radware", body, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_webhook_invalid_name_returns_404() {
    let app = setup_app_with_webhooks(vec![]).await;
    // Path traversal attempt
    let body = r#"{}"#;
    let (status, _json) = post_webhook(&app, "UPPER", body, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_webhook_missing_required_field_reports_error_in_result() {
    let app = setup_app_with_webhooks(vec![basic_webhook_adapter("radware")]).await;
    // Missing $.ip
    let body = r#"{"vector":"udp_flood"}"#;
    let (status, json) = post_webhook(&app, "radware", body, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 0);
    assert_eq!(json["failed"], 1);
    assert_eq!(json["results"][0]["status"], "error");
    let err = json["results"][0]["error"].as_str().unwrap();
    assert!(
        err.contains("victim_ip"),
        "error should mention field: {err}"
    );
}

#[tokio::test]
async fn test_webhook_root_path_iterates_batch() {
    let mut adapter = basic_webhook_adapter("batchy");
    adapter.root_path = Some("$.alerts[*]".into());
    let app = setup_app_with_webhooks(vec![adapter]).await;
    let body = r#"{
        "alerts": [
            {"id":"a","ip":"203.0.113.1","vector":"udp_flood"},
            {"id":"b","ip":"203.0.113.2","vector":"syn_flood"},
            {"id":"c","ip":"203.0.113.3","vector":"icmp_flood"}
        ]
    }"#;
    let (status, json) = post_webhook(&app, "batchy", body, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 3);
    assert_eq!(json["failed"], 0);
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    for (index, result) in results.iter().enumerate() {
        assert_eq!(result["index"], index, "{result}");
        assert_eq!(result["status"], "awaiting_corroboration", "{result}");
        assert_eq!(result["reason"], MISSING_CONFIDENCE_REASON, "{result}");
        assert!(result["mitigation_id"].is_null(), "{result}");
        assert!(result["error"].is_null(), "{result}");
    }
}

#[tokio::test]
async fn test_webhook_malformed_json_returns_400() {
    let app = setup_app_with_webhooks(vec![basic_webhook_adapter("radware")]).await;
    let body = r#"{not json"#;
    let (status, _json) = post_webhook(&app, "radware", body, &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// Only these cases require the handler to read a real process environment secret.
async fn webhook_hmac_child(test_name: &str, env_name: &str, secret: &str) -> Option<String> {
    const CHILD: &str = "PREFIXD_WEBHOOK_HMAC_CHILD";
    const SECRETS: [&str; 3] = [
        "PREFIXD_TEST_HMAC_SECRET_POS",
        "PREFIXD_TEST_HMAC_SECRET_NEG",
        "PREFIXD_TEST_HMAC_SECRET_MISS",
    ];
    let completion = format!("prefixd-hmac-completed:{test_name}");
    if std::env::var(CHILD).ok().as_deref() == Some(test_name) {
        assert!(
            std::env::var(env_name).ok().as_deref() == Some(secret),
            "HMAC child secret must be installed before startup"
        );
        for inherited in SECRETS {
            if inherited != env_name {
                assert!(
                    std::env::var_os(inherited).is_none(),
                    "HMAC child must not inherit another case's secret"
                );
            }
        }
        return Some(completion);
    }

    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test_name, "--test-threads=1", "--nocapture"])
        .env(CHILD, test_name)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    for inherited in SECRETS {
        command.env_remove(inherited);
    }
    command.env(env_name, secret);
    let output = tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
        .await
        .expect("HMAC child exceeded fifteen seconds")
        .expect("HMAC child output");
    let stdout = String::from_utf8_lossy(&output.stdout).replace(secret, "[redacted]");
    let stderr = String::from_utf8_lossy(&output.stderr).replace(secret, "[redacted]");
    assert!(
        output.status.success(),
        "HMAC child {test_name} failed ({:?})\n{stdout}\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.lines().any(|line| line == completion),
        "HMAC child {test_name} did not complete its assertions\n{stdout}\n{stderr}"
    );
    None
}

#[tokio::test]
async fn test_webhook_hmac_accepts_correct_signature() {
    use hmac::Mac;
    use prefixd::correlation::WebhookAuth;

    let env_name = "PREFIXD_TEST_HMAC_SECRET_POS";
    let secret = "super-secret";
    let Some(completed) = webhook_hmac_child(
        "test_webhook_hmac_accepts_correct_signature",
        env_name,
        secret,
    )
    .await
    else {
        return;
    };

    let mut adapter = basic_webhook_adapter("signed");
    adapter.auth = WebhookAuth::Hmac {
        secret_env: env_name.into(),
        header: "X-Signature-SHA256".into(),
        algorithm: "sha256".into(),
    };
    let app = setup_app_with_webhooks(vec![adapter]).await;

    let body = r#"{"ip":"203.0.113.5","vector":"udp_flood"}"#;
    let mut mac =
        <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());

    let (status, json) = post_webhook(&app, "signed", body, &[("X-Signature-SHA256", &sig)]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);

    println!("\n{completed}");
}

/// An HMAC adapter's signature is its credential: a garbage, unknown or other
/// scheme `Authorization` header beside a valid signature changes nothing, and
/// no token is looked up. A bearer adapter verifies the same header.
#[tokio::test]
async fn hmac_webhook_ignores_authorization_while_bearer_adapters_verify_it() {
    use hmac::Mac;
    use prefixd::correlation::WebhookAuth;

    const INGEST: &str = "prefixd_webhookingesttokenAAAAAAAAAAAAAAAAAAAAAAAAA";
    let env_name = "PREFIXD_TEST_HMAC_SECRET_POS";
    let secret = "token-precedence-secret";
    let Some(completed) = webhook_hmac_child(
        "hmac_webhook_ignores_authorization_while_bearer_adapters_verify_it",
        env_name,
        secret,
    )
    .await
    else {
        return;
    };

    let mut signed = basic_webhook_adapter("signed-tokens");
    signed.auth = WebhookAuth::Hmac {
        secret_env: env_name.into(),
        header: "X-Signature-SHA256".into(),
        algorithm: "sha256".into(),
    };
    let mut bearer = basic_webhook_adapter("bearer-tokens");
    bearer.auth = WebhookAuth::Bearer;
    let mock = Arc::new(MockRepository::new());
    mock.insert_token(
        INGEST,
        "webhook-ingest",
        TokenScope::Ingest,
        Some("bearer-tokens"),
    );
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        mock,
        Arc::new(MockAnnouncer::new()),
        std::path::PathBuf::from("."),
    )
    .unwrap();
    state.correlation_config.write().await.webhook_adapters = vec![signed, bearer];
    let app = create_test_router(state);

    let body = r#"{"ip":"203.0.113.5","vector":"udp_flood","id":"hmac-1"}"#;
    let mut mac =
        <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    let unknown = "Bearer prefixd_unknownwebhooktokenAAAAAAAAAAAAAAAAAAAAAA";
    for (index, authorization) in ["Bearer not-a-token", unknown, "Basic dXNlcjpwYXNz"]
        .into_iter()
        .enumerate()
    {
        let body = body.replace("hmac-1", &format!("hmac-{index}"));
        let mut mac =
            <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        let (status, json) = post_webhook(
            &app,
            "signed-tokens",
            &body,
            &[
                ("X-Signature-SHA256", &sig),
                ("authorization", authorization),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{authorization}: {json}");
    }
    // Control: a bad signature still fails beside a valid ingest token.
    let (status, _) = post_webhook(
        &app,
        "signed-tokens",
        body,
        &[
            ("X-Signature-SHA256", &"0".repeat(64)),
            ("authorization", &format!("Bearer {INGEST}")),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!sig.is_empty());
    // A bearer adapter verifies the header: malformed and unknown get 401.
    for authorization in ["Bearer not-a-token", unknown] {
        let (status, _) = post_webhook(
            &app,
            "bearer-tokens",
            body,
            &[("authorization", authorization)],
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{authorization}");
    }
    let (status, json) = post_webhook(
        &app,
        "bearer-tokens",
        body,
        &[("authorization", &format!("Bearer {INGEST}"))],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");

    println!("\n{completed}");
}

#[tokio::test]
async fn test_webhook_hmac_rejects_wrong_signature() {
    use prefixd::correlation::WebhookAuth;

    let env_name = "PREFIXD_TEST_HMAC_SECRET_NEG";
    let secret = "super-secret";
    let Some(completed) = webhook_hmac_child(
        "test_webhook_hmac_rejects_wrong_signature",
        env_name,
        secret,
    )
    .await
    else {
        return;
    };

    let mut adapter = basic_webhook_adapter("signed2");
    adapter.auth = WebhookAuth::Hmac {
        secret_env: env_name.into(),
        header: "X-Signature-SHA256".into(),
        algorithm: "sha256".into(),
    };
    let app = setup_app_with_webhooks(vec![adapter]).await;

    let body = r#"{"ip":"203.0.113.5","vector":"udp_flood"}"#;
    let wrong_sig = "0".repeat(64);

    let (status, _json) =
        post_webhook(&app, "signed2", body, &[("X-Signature-SHA256", &wrong_sig)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    println!("\n{completed}");
}

#[tokio::test]
async fn test_webhook_hmac_missing_header_returns_401() {
    use prefixd::correlation::WebhookAuth;

    let env_name = "PREFIXD_TEST_HMAC_SECRET_MISS";
    let secret = "super-secret";
    let Some(completed) = webhook_hmac_child(
        "test_webhook_hmac_missing_header_returns_401",
        env_name,
        secret,
    )
    .await
    else {
        return;
    };

    let mut adapter = basic_webhook_adapter("signed3");
    adapter.auth = WebhookAuth::Hmac {
        secret_env: env_name.into(),
        header: "X-Signature-SHA256".into(),
        algorithm: "sha256".into(),
    };
    let app = setup_app_with_webhooks(vec![adapter]).await;

    let body = r#"{"ip":"203.0.113.5"}"#;
    let (status, _json) = post_webhook(&app, "signed3", body, &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    println!("\n{completed}");
}

#[tokio::test]
async fn test_webhook_vector_map_and_scaling() {
    let mut adapter = basic_webhook_adapter("scaled");
    adapter.vector_map.insert("UDP".into(), "udp_flood".into());
    adapter.confidence_scale = Some(100.0);
    let app = setup_app_with_webhooks(vec![adapter]).await;

    let body = r#"{
        "id":"x",
        "ip":"203.0.113.5",
        "vector":"UDP",
        "score":77
    }"#;
    let (status, json) = post_webhook(&app, "scaled", body, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);
}

#[tokio::test]
async fn test_webhook_unit_conversion_transform_end_to_end() {
    use prefixd::correlation::WebhookTransform;
    let mut adapter = basic_webhook_adapter("megabit");
    adapter.transforms.insert(
        "bps".into(),
        WebhookTransform::UnitConversion {
            multiplier: 1_000_000.0,
        },
    );
    let app = setup_app_with_webhooks(vec![adapter]).await;

    // Detector reports bps=250 (intended Mbps); transform should yield 250M.
    let body = r#"{
        "id":"u1",
        "ip":"203.0.113.5",
        "vector":"udp_flood",
        "bps":250,
        "pps":1
    }"#;
    let (status, json) = post_webhook(&app, "megabit", body, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);
    // Verify the transform actually reshaped the bps value by inspecting the
    // ingested event surfaced via the events API.
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("/v1/events")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = tower::ServiceExt::oneshot(app, req).await.unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let events: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let arr = events["events"].as_array().expect("events array");
    let found = arr
        .iter()
        .find(|e| e["victim_ip"] == "203.0.113.5")
        .expect("ingested event");
    assert_eq!(found["bps"], 250_000_000);
}

#[tokio::test]
async fn test_webhook_regex_extract_transform_end_to_end() {
    use prefixd::correlation::WebhookTransform;
    let mut adapter = basic_webhook_adapter("regex");
    adapter.fields.vector = Some("$.description".into());
    adapter.default_vector = Some("unknown".into());
    adapter.transforms.insert(
        "vector".into(),
        WebhookTransform::RegexExtract {
            pattern: r"(\w+)_flood".into(),
            group: 0,
        },
    );
    let app = setup_app_with_webhooks(vec![adapter]).await;

    let body = r#"{
        "id":"r1",
        "ip":"203.0.113.6",
        "description":"Customer 12 hit by udp_flood at 50Gbps"
    }"#;
    let (status, json) = post_webhook(&app, "regex", body, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);

    let req = axum::http::Request::builder()
        .method("GET")
        .uri("/v1/events")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = tower::ServiceExt::oneshot(app, req).await.unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let events: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let arr = events["events"].as_array().expect("events array");
    let found = arr
        .iter()
        .find(|e| e["victim_ip"] == "203.0.113.6")
        .expect("ingested event");
    assert_eq!(found["vector"], "udp_flood");
}

#[tokio::test]
async fn test_webhook_computed_transform_end_to_end() {
    use prefixd::correlation::WebhookTransform;
    let mut adapter = basic_webhook_adapter("computed");
    adapter.fields.bps = None;
    adapter.transforms.insert(
        "bps".into(),
        WebhookTransform::Computed {
            paths: vec!["$.packets".into(), "$.avg_size".into()],
            scale: 8.0,
        },
    );
    let app = setup_app_with_webhooks(vec![adapter]).await;

    let body = r#"{
        "id":"c1",
        "ip":"203.0.113.7",
        "vector":"udp_flood",
        "packets": 500000,
        "avg_size": 1024,
        "pps": 100
    }"#;
    let (status, json) = post_webhook(&app, "computed", body, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["processed"], 1);

    let req = axum::http::Request::builder()
        .method("GET")
        .uri("/v1/events")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = tower::ServiceExt::oneshot(app, req).await.unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let events: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let arr = events["events"].as_array().expect("events array");
    let found = arr
        .iter()
        .find(|e| e["victim_ip"] == "203.0.113.7")
        .expect("ingested event");
    // 500_000 * 1024 * 8 = 4_096_000_000
    assert_eq!(found["bps"], 4_096_000_000_i64);
}

// ── Corroborating signals (ADR 021) ─────────────────────────────────

async fn setup_app_with_corroborating_source(
    source_name: &str,
    dims: Vec<prefixd::correlation::MatchDimension>,
    weight: f32,
) -> axum::Router {
    use prefixd::correlation::{SourceConfig, SourceMode};

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 2, 0.5);
    settings.correlation.sources.insert(
        source_name.to_string(),
        SourceConfig {
            weight,
            r#type: "telemetry".to_string(),
            confidence_mapping: std::collections::HashMap::new(),
            mode: SourceMode::Corroborating,
            match_dimensions: dims,
            reports_end: None,
            heartbeat_interval_seconds: None,
            heartbeat_traffic: None,
        },
    );

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("failed to create app state");

    create_test_router(state)
}

async fn post_corroborator(
    app: &axum::Router,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/corroborator")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({}));
    (status, json)
}

#[tokio::test]
async fn test_corroborator_primary_source_rejected() {
    // Default source config (no mode) is primary; posting to corroborator
    // endpoint must be rejected.
    let app = setup_app_with_corroborating_source(
        "different-source",
        vec![prefixd::correlation::MatchDimension::Pop],
        0.5,
    )
    .await;
    let body = serde_json::json!({
        "source": "fastnetmon",  // configured as primary in base settings
        "pop": "test-pop"
    });
    let (status, _) = post_corroborator(&app, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_corroborator_requires_declared_dimension() {
    // Source declares match_dimensions=[pop] but signal doesn't carry pop → 400.
    let app = setup_app_with_corroborating_source(
        "router-cpu",
        vec![prefixd::correlation::MatchDimension::Pop],
        0.5,
    )
    .await;
    let body = serde_json::json!({
        "source": "router-cpu",
        "customer_id": "cust_1"  // wrong dimension
    });
    let (status, _) = post_corroborator(&app, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_corroborator_caches_when_no_matching_group() {
    // No primary events yet → signal is cached.
    let app = setup_app_with_corroborating_source(
        "router-cpu",
        vec![prefixd::correlation::MatchDimension::Pop],
        0.5,
    )
    .await;
    let body = serde_json::json!({
        "source": "router-cpu",
        "pop": "test-pop",
        "confidence": 0.7
    });
    let (status, json) = post_corroborator(&app, body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "cached");
    assert!(json["attached_group_ids"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn test_corroborator_attaches_to_matching_primary_group() {
    // 1) Primary event creates a signal group. 2) Corroborator with matching
    // dimension attaches and drives source_count to 2.
    use prefixd::correlation::{MatchDimension, SourceConfig, SourceMode};

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 2, 0.5);
    settings.correlation.sources.insert(
        "router-cpu".to_string(),
        SourceConfig {
            weight: 0.8,
            r#type: "telemetry".to_string(),
            confidence_mapping: std::collections::HashMap::new(),
            mode: SourceMode::Corroborating,
            match_dimensions: vec![MatchDimension::Pop],
            reports_end: None,
            heartbeat_interval_seconds: None,
            heartbeat_traffic: None,
        },
    );

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("state");
    let app = create_test_router(state);

    // Step 1: post a primary event — source_count=1, corroboration_met=false (min_sources=2)
    let event_body = serde_json::json!({
        "source": "fastnetmon",
        "vector": "udp_flood",
        "victim_ip": "203.0.113.10",
        "timestamp": jiff::Timestamp::now().to_string(),
        "confidence": 0.9,
        "action": "ban"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // Step 2: corroborator posts with matching pop
    let sig_body = serde_json::json!({
        "source": "router-cpu",
        "pop": "test1",
        "vector": "udp_flood",
        "confidence": 0.6
    });
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/corroborator")
                .header("content-type", "application/json")
                .body(Body::from(sig_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp2.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["status"], "attached");
    assert_eq!(json["attached_group_ids"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn test_primary_event_rejects_corroborating_source_before_write() {
    use prefixd::correlation::{MatchDimension, SourceConfig, SourceMode};

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.correlation.sources.insert(
        "router-cpu".to_string(),
        SourceConfig {
            weight: 0.8,
            r#type: "telemetry".to_string(),
            confidence_mapping: std::collections::HashMap::new(),
            mode: SourceMode::Corroborating,
            match_dimensions: vec![MatchDimension::Pop],
            reports_end: None,
            heartbeat_interval_seconds: None,
            heartbeat_traffic: None,
        },
    );

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("state");
    let app = create_test_router(state);

    let event_body = serde_json::json!({
        "source": "router-cpu",
        "vector": "udp_flood",
        "victim_ip": "203.0.113.10",
        "timestamp": jiff::Timestamp::now().to_string(),
        "confidence": 0.9,
        "action": "ban"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let stored = repo
        .list_events(&prefixd::db::ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(stored.is_empty(), "rejected event should not be persisted");
}

/// Router whose `router-cpu`, `alertmanager` and `fastnetmon` sources are
/// corroborating-only, alongside the primary `detector_a`.
fn setup_corroborating_ban_paths() -> (axum::Router, Arc<dyn RepositoryTrait>, Arc<MockAnnouncer>) {
    use prefixd::correlation::{MatchDimension, SourceConfig, SourceMode};

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    // Enforced so announcement counts prove what reached the speaker.
    settings.mode = prefixd::config::OperationMode::Enforced;
    for source in ["router-cpu", "alertmanager", "fastnetmon"] {
        settings.correlation.sources.insert(
            source.to_string(),
            SourceConfig {
                weight: 0.8,
                r#type: "telemetry".to_string(),
                confidence_mapping: std::collections::HashMap::new(),
                mode: SourceMode::Corroborating,
                match_dimensions: vec![MatchDimension::Pop],
                reports_end: None,
                heartbeat_interval_seconds: None,
                heartbeat_traffic: None,
            },
        );
    }
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer.clone(),
        std::path::PathBuf::from("."),
    )
    .expect("state");
    (create_test_router(state), repo, announcer)
}

fn corroborating_rejection(source: &str) -> String {
    format!(
        "invalid request: source '{source}' is configured as mode=corroborating and cannot post to /v1/events. Use POST /v1/signals/corroborator instead."
    )
}

async fn mitigation_count(repo: &Arc<dyn RepositoryTrait>) -> usize {
    repo.list_mitigations(
        None,
        None,
        None,
        None,
        &prefixd::db::MitigationListParams {
            limit: 10,
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .len()
}

#[tokio::test]
async fn test_batch_rejects_corroborating_ban_per_item() {
    let (app, repo, announcer) = setup_corroborating_ban_paths();
    let now = jiff::Timestamp::now().to_string();
    let body = serde_json::json!({
        "events": [
            {"timestamp": now, "source": "router-cpu", "victim_ip": "203.0.113.20",
             "vector": "udp_flood", "confidence": 0.9, "action": "ban", "event_id": "cpu-1"},
            {"timestamp": now, "source": "detector_a", "victim_ip": "203.0.113.21",
             "vector": "udp_flood", "confidence": 0.9, "action": "ban"},
            {"timestamp": now, "source": "router-cpu", "victim_ip": "203.0.113.20",
             "vector": "udp_flood", "action": "unban", "event_id": "cpu-1"}
        ]
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["accepted"], 1, "{json}");
    assert_eq!(json["rejected"], 2, "{json}");
    let results = json["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], "rejected");
    assert_eq!(results[0]["code"], "validation_failed");
    assert_eq!(results[0]["error"], corroborating_rejection("router-cpu"));
    assert!(results[1]["mitigation_id"].is_string(), "{json}");
    // A corroborating source posts no events, unbans included (ADR 021).
    assert_eq!(results[2]["status"], "rejected");
    assert_eq!(results[2]["error"], corroborating_rejection("router-cpu"));

    let events = repo
        .list_events(&prefixd::db::ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(
        events.iter().all(|e| e.source != "router-cpu"),
        "corroborating ban and unban must not be persisted"
    );
    assert_eq!(mitigation_count(&repo).await, 1);
    assert_eq!(announcer.announced_count().await, 1);
}

#[tokio::test]
async fn test_alertmanager_rejects_corroborating_source_ban() {
    let (app, repo, announcer) = setup_corroborating_ban_paths();
    let firing = make_alert("firing", "203.0.113.30", "udp_flood", "critical", "am-1");
    let (status, json) = post_alertmanager(&app, &make_alertmanager_payload(&[firing])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["failed"], 1, "{json}");
    assert_eq!(json["results"][0]["status"], "error");
    assert_eq!(
        json["results"][0]["error"],
        corroborating_rejection("alertmanager")
    );

    // A corroborating source posts no events, resolutions included (ADR 021).
    let resolved = make_alert("resolved", "203.0.113.30", "udp_flood", "critical", "am-1");
    let (status, json) = post_alertmanager(&app, &make_alertmanager_payload(&[resolved])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["failed"], 1, "{json}");
    assert_eq!(json["results"][0]["status"], "error");
    assert_eq!(
        json["results"][0]["error"],
        corroborating_rejection("alertmanager")
    );

    let events = repo
        .list_events(&prefixd::db::ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        events.is_empty(),
        "corroborating ban and resolution must not be persisted: {events:?}"
    );
    assert_eq!(mitigation_count(&repo).await, 0);
    assert_eq!(announcer.announced_count().await, 0);
}

#[tokio::test]
async fn test_fastnetmon_rejects_corroborating_source_ban() {
    let (app, repo, announcer) = setup_corroborating_ban_paths();
    for action in ["ban", "unban"] {
        let payload = make_fastnetmon_payload(action, "203.0.113.40", Some("fnm-1"));
        let (status, json) = post_fastnetmon(&app, &payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{action}");
        assert_eq!(json["error"], corroborating_rejection("fastnetmon"));
    }
    let events = repo
        .list_events(&prefixd::db::ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(mitigation_count(&repo).await, 0);
    assert_eq!(announcer.announced_count().await, 0);
}

#[tokio::test]
async fn test_corroborator_does_not_match_via_undeclared_dimension() {
    use prefixd::correlation::{MatchDimension, SourceConfig, SourceMode};

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 2, 0.5);
    settings.correlation.sources.insert(
        "router-cpu".to_string(),
        SourceConfig {
            weight: 0.8,
            r#type: "telemetry".to_string(),
            confidence_mapping: std::collections::HashMap::new(),
            mode: SourceMode::Corroborating,
            match_dimensions: vec![MatchDimension::Pop],
            reports_end: None,
            heartbeat_interval_seconds: None,
            heartbeat_traffic: None,
        },
    );

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("state");
    let app = create_test_router(state);

    let event_body = serde_json::json!({
        "source": "fastnetmon",
        "vector": "udp_flood",
        "victim_ip": "203.0.113.10",
        "timestamp": jiff::Timestamp::now().to_string(),
        "confidence": 0.9,
        "action": "ban"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let sig_body = serde_json::json!({
        "source": "router-cpu",
        "pop": "wrong-pop",
        "customer_id": "cust_test",
        "vector": "udp_flood",
        "confidence": 0.6
    });
    let (status, json) = post_corroborator(&app, sig_body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "cached");
    assert!(json["attached_group_ids"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn test_corroborator_attaches_on_interface_dimension() {
    use prefixd::correlation::{MatchDimension, SourceConfig, SourceMode};

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 2, 0.5);
    settings.correlation.sources.insert(
        "router-iface".to_string(),
        SourceConfig {
            weight: 0.8,
            r#type: "telemetry".to_string(),
            confidence_mapping: std::collections::HashMap::new(),
            mode: SourceMode::Corroborating,
            match_dimensions: vec![MatchDimension::Interface],
            reports_end: None,
            heartbeat_interval_seconds: None,
            heartbeat_traffic: None,
        },
    );
    let inventory = Inventory::new(vec![Customer {
        customer_id: "cust_test".to_string(),
        name: "Test Customer".to_string(),
        prefixes: vec!["203.0.113.0/24".to_string()],
        services: vec![Service {
            service_id: "svc_dns".to_string(),
            name: "DNS".to_string(),
            assets: vec![Asset {
                ip: "203.0.113.10".to_string(),
                role: Some("dns".to_string()),
                interface: Some("xe-0/0/0".to_string()),
            }],
            allowed_ports: AllowedPorts {
                udp: vec![53],
                tcp: vec![53],
            },
        }],
    }]);

    let state = AppState::new(
        settings,
        inventory,
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("state");
    let app = create_test_router(state);

    let event_body = serde_json::json!({
        "source": "fastnetmon",
        "vector": "udp_flood",
        "victim_ip": "203.0.113.10",
        "timestamp": jiff::Timestamp::now().to_string(),
        "confidence": 0.9,
        "action": "ban"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let sig_body = serde_json::json!({
        "source": "router-iface",
        "interface": "xe-0/0/0",
        "vector": "udp_flood",
        "confidence": 0.6
    });
    let (status, json) = post_corroborator(&app, sig_body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "attached");
    assert_eq!(json["attached_group_ids"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn test_corroborator_alone_never_triggers_mitigation() {
    // Ingest two corroborators but zero primary events. Even if min_sources=1,
    // check_corroboration_with_primary must prevent a mitigation from firing.
    // Here we just verify that no signal group is created by corroborator-only.
    let app = setup_app_with_corroborating_source(
        "router-cpu",
        vec![prefixd::correlation::MatchDimension::Pop],
        1.0,
    )
    .await;
    for _ in 0..2 {
        let body = serde_json::json!({
            "source": "router-cpu",
            "pop": "test-pop"
        });
        let (status, json) = post_corroborator(&app, body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["status"], "cached");
    }
    // Listing signal groups should show none — corroborators alone don't
    // create groups.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/signal-groups?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["groups"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_corroborator_rejected_when_correlation_disabled() {
    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let settings = test_settings_with_correlation(false, 1, 0.5);
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("state");
    let app = create_test_router(state);

    let body = serde_json::json!({"source": "router-cpu", "pop": "x"});
    let (status, _) = post_corroborator(&app, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_expired_sweep_splits_attached_vs_unattached() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::CorroboratingSignal;
    use uuid::Uuid;

    let repo = MockRepository::new();
    let now = Timestamp::now();

    // Unattached, expired — should count toward unattached_expired.
    repo.insert_corroborating_signal(&CorroboratingSignal {
        signal_id: Uuid::new_v4(),
        source: "router-cpu".to_string(),
        vector: Some("udp_flood".to_string()),
        customer_id: None,
        pop: Some("iad1".to_string()),
        service_id: None,
        interface: None,
        confidence: Some(0.5),
        weight: 0.5,
        ingested_at: now - SignedDuration::from_secs(600),
        expires_at: now - SignedDuration::from_secs(60),
        raw_details: None,
        attached_group_ids: vec![],
    })
    .await
    .unwrap();

    // Attached, expired — should count toward attached_expired, NOT the
    // cache-miss metric.
    repo.insert_corroborating_signal(&CorroboratingSignal {
        signal_id: Uuid::new_v4(),
        source: "router-cpu".to_string(),
        vector: Some("udp_flood".to_string()),
        customer_id: None,
        pop: Some("iad1".to_string()),
        service_id: None,
        interface: None,
        confidence: Some(0.5),
        weight: 0.5,
        ingested_at: now - SignedDuration::from_secs(600),
        expires_at: now - SignedDuration::from_secs(60),
        raw_details: None,
        attached_group_ids: vec![Uuid::new_v4()],
    })
    .await
    .unwrap();

    // Unattached, still fresh — should survive the sweep.
    repo.insert_corroborating_signal(&CorroboratingSignal {
        signal_id: Uuid::new_v4(),
        source: "router-cpu".to_string(),
        vector: Some("udp_flood".to_string()),
        customer_id: None,
        pop: Some("iad1".to_string()),
        service_id: None,
        interface: None,
        confidence: Some(0.5),
        weight: 0.5,
        ingested_at: now,
        expires_at: now + SignedDuration::from_secs(300),
        raw_details: None,
        attached_group_ids: vec![],
    })
    .await
    .unwrap();

    let stats = repo
        .delete_expired_corroborating_signals(now)
        .await
        .unwrap();
    assert_eq!(stats.unattached_total(), 1);
    assert_eq!(stats.unattached_expired.get("router-cpu"), Some(&1));
    assert_eq!(stats.attached_expired, 1);
    assert_eq!(repo.count_cached_corroborators(now).await.unwrap(), 1);
}

#[tokio::test]
async fn test_expired_sweep_attributes_per_source() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::CorroboratingSignal;
    use uuid::Uuid;

    let repo = MockRepository::new();
    let now = Timestamp::now();

    // 2 expired unattached from router-cpu, 1 from pop-utilization
    for src in ["router-cpu", "router-cpu", "pop-utilization"] {
        repo.insert_corroborating_signal(&CorroboratingSignal {
            signal_id: Uuid::new_v4(),
            source: src.to_string(),
            vector: None,
            customer_id: None,
            pop: Some("iad1".to_string()),
            service_id: None,
            interface: None,
            confidence: Some(0.5),
            weight: 0.5,
            ingested_at: now - SignedDuration::from_secs(600),
            expires_at: now - SignedDuration::from_secs(60),
            raw_details: None,
            attached_group_ids: vec![],
        })
        .await
        .unwrap();
    }

    let stats = repo
        .delete_expired_corroborating_signals(now)
        .await
        .unwrap();
    assert_eq!(stats.unattached_expired.len(), 2);
    assert_eq!(stats.unattached_expired.get("router-cpu"), Some(&2));
    assert_eq!(stats.unattached_expired.get("pop-utilization"), Some(&1));
    assert_eq!(stats.attached_expired, 0);
}

#[tokio::test]
async fn test_count_cached_corroborators_by_source() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::CorroboratingSignal;
    use uuid::Uuid;

    let repo = MockRepository::new();
    let now = Timestamp::now();

    // 3 unattached unexpired from a, 1 unattached unexpired from b,
    // 1 attached unexpired from a (excluded), 1 expired unattached from a
    // (excluded).
    let cases = [
        ("a", false, false, 0i64),    // unexpired, unattached
        ("a", false, false, 0),       // unexpired, unattached
        ("a", false, false, 0),       // unexpired, unattached
        ("b", false, false, 0),       // unexpired, unattached
        ("a", true, false, 0),        // attached -> excluded
        ("a", false, true, -3600i64), // expired -> excluded (insert with past expires_at)
    ];
    for (src, attached, expired, ingest_offset) in cases {
        repo.insert_corroborating_signal(&CorroboratingSignal {
            signal_id: Uuid::new_v4(),
            source: src.to_string(),
            vector: None,
            customer_id: None,
            pop: Some("iad1".to_string()),
            service_id: None,
            interface: None,
            confidence: Some(0.5),
            weight: 0.5,
            ingested_at: now + SignedDuration::from_secs(ingest_offset),
            expires_at: if expired {
                now - SignedDuration::from_secs(60)
            } else {
                now + SignedDuration::from_secs(300)
            },
            raw_details: None,
            attached_group_ids: if attached {
                vec![Uuid::new_v4()]
            } else {
                vec![]
            },
        })
        .await
        .unwrap();
    }

    let counts: std::collections::HashMap<String, u64> = repo
        .count_cached_corroborators_by_source(now)
        .await
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(counts.get("a"), Some(&3));
    assert_eq!(counts.get("b"), Some(&1));
}

#[tokio::test]
async fn test_corroborator_source_activity_merges_cache_rows() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::CorroboratingSignal;
    use uuid::Uuid;

    let repo = MockRepository::new();
    let now = Timestamp::now();

    for (src, delta) in [
        ("router-cpu", 30),
        ("router-cpu", 60),
        ("pop-utilization", 15),
    ] {
        repo.insert_corroborating_signal(&CorroboratingSignal {
            signal_id: Uuid::new_v4(),
            source: src.to_string(),
            vector: None,
            customer_id: None,
            pop: Some("iad1".to_string()),
            service_id: None,
            interface: None,
            confidence: Some(0.5),
            weight: 0.5,
            ingested_at: now - SignedDuration::from_secs(delta),
            expires_at: now + SignedDuration::from_secs(300),
            raw_details: None,
            attached_group_ids: vec![],
        })
        .await
        .unwrap();
    }

    let activity = repo
        .corroborator_source_activity(now - SignedDuration::from_mins(10))
        .await
        .unwrap();
    let mut by_source: std::collections::HashMap<_, _> = activity
        .into_iter()
        .map(|r| (r.source.clone(), r))
        .collect();
    assert_eq!(by_source.len(), 2);
    let cpu = by_source.remove("router-cpu").unwrap();
    assert_eq!(cpu.count, 2);
    assert!(cpu.last_seen.is_some());
    assert_eq!(by_source.remove("pop-utilization").unwrap().count, 1);
}

#[tokio::test]
async fn test_late_corroborator_finalizes_with_playbook_override() {
    // PR B: a late corroborator can flip corroboration_met=true on its
    // own path, using the override resolved from the group's stored
    // playbook_name. We set up a group whose primary event lands below
    // the global threshold but above the playbook override threshold,
    // and confirm a corroborator promotes the flag.
    use prefixd::correlation::{
        MatchDimension, PlaybookCorrelationOverride, SourceConfig, SourceMode,
    };
    use prefixd::domain::AttackVector;

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());

    // Global config: min_sources=3, threshold=0.9 — primary alone is far
    // from meeting it. The playbook override drops both to 2 / 0.5, so a
    // single corroborator (count → 2) should finalize.
    let mut settings = test_settings_with_correlation(true, 3, 0.9);
    settings.correlation.sources.insert(
        "router-cpu".to_string(),
        SourceConfig {
            weight: 0.6,
            r#type: "telemetry".to_string(),
            confidence_mapping: std::collections::HashMap::new(),
            mode: SourceMode::Corroborating,
            match_dimensions: vec![MatchDimension::Pop],
            reports_end: None,
            heartbeat_interval_seconds: None,
            heartbeat_traffic: None,
        },
    );

    let playbooks = Playbooks {
        playbooks: vec![Playbook {
            name: "udp_flood_test".to_string(),
            match_criteria: PlaybookMatch {
                vector: AttackVector::UdpFlood,
                require_top_ports: false,
                scope: Default::default(),
                ..PlaybookMatch::new(AttackVector::UdpFlood)
            },
            correlation: Some(PlaybookCorrelationOverride {
                min_sources: Some(2),
                confidence_threshold: Some(0.5),
                ..Default::default()
            }),
            mode: None,
            unban_hold_seconds: None,
            steps: vec![PlaybookStep {
                action: Some(PlaybookAction::Police),
                rate_bps: Some(5_000_000),
                ttl_seconds: 120,
                require_confidence_at_least: None,
                require_persistence_seconds: None,
                rules: Vec::new(),
            }],
        }],
    };

    let state = AppState::new(
        settings,
        test_inventory(),
        playbooks,
        repo.clone(),
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("state");
    let app = create_test_router(state);

    // Step 1: primary event — group exists, playbook_name is set,
    // corroboration_met=false (single source against override min=2).
    let event_body = serde_json::json!({
        "source": "fastnetmon",
        "vector": "udp_flood",
        "victim_ip": "203.0.113.10",
        "timestamp": jiff::Timestamp::now().to_string(),
        "confidence": 0.7,
        "action": "ban"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let response: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(response["status"], "awaiting_corroboration", "{response}");
    assert_eq!(response["reason"], SOURCE_SHORTFALL_REASON, "{response}");

    let groups_before = repo
        .list_signal_groups(
            &prefixd::correlation::engine::SignalGroupFilter::default(),
            &prefixd::db::ListParams {
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(groups_before.len(), 1);
    let group = &groups_before[0];
    assert_eq!(group.playbook_name.as_deref(), Some("udp_flood_test"));
    assert!(
        !group.corroboration_met,
        "single primary event should not yet meet override threshold"
    );

    // Step 2: corroborator with matching pop → group now has 2 distinct
    // sources, derived_confidence above 0.5, override allows promotion.
    let sig_body = serde_json::json!({
        "source": "router-cpu",
        "pop": "test1",
        "vector": "udp_flood",
        "confidence": 0.6
    });
    let resp2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signals/corroborator")
                .header("content-type", "application/json")
                .body(Body::from(sig_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);

    let groups_after = repo
        .list_signal_groups(
            &prefixd::correlation::engine::SignalGroupFilter::default(),
            &prefixd::db::ListParams {
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let group_after = &groups_after[0];
    assert!(
        group_after.corroboration_met,
        "late corroborator should finalize via playbook override"
    );
    assert_eq!(group_after.source_count, 2);
}

#[tokio::test]
async fn test_late_corroborator_skips_when_playbook_name_is_stale() {
    // If a group's stored playbook_name no longer resolves (admin removed
    // it from the live config), the corroborator path falls back to the
    // conservative v0.16.0 behavior: aggregates update on each ingest
    // but corroboration_met is *not* flipped from false -> true. We
    // exercise this end-to-end by:
    //   1) seeding an open group whose stored playbook name doesn't
    //      exist in the live playbook list,
    //   2) posting a corroborator that *would* satisfy the override if
    //      the playbook resolved, and
    //   3) asserting the flag stayed false even though source_count and
    //      derived_confidence advanced.
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::engine::{PrimaryDimensions, SignalGroup, SignalGroupStatus};
    use prefixd::correlation::{MatchDimension, SourceConfig, SourceMode};
    use uuid::Uuid;

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());

    // Global config that would never trigger on its own (min=3, 0.9).
    // No playbook named `no_such_playbook` is configured, so the stored
    // value won't resolve; conservative fallback should fire.
    //
    // We register two corroborating sources on the same dimension so a
    // pair of POSTs gets us source_count=2 — enough to *would-be*
    // satisfy a 2/0.5 override if the playbook resolved.
    let mut settings = test_settings_with_correlation(true, 3, 0.9);
    for src in ["router-cpu", "pop-utilization"] {
        settings.correlation.sources.insert(
            src.to_string(),
            SourceConfig {
                weight: 0.6,
                r#type: "telemetry".to_string(),
                confidence_mapping: std::collections::HashMap::new(),
                mode: SourceMode::Corroborating,
                match_dimensions: vec![MatchDimension::Pop],
                reports_end: None,
                heartbeat_interval_seconds: None,
                heartbeat_traffic: None,
            },
        );
    }

    // Seed a group as if a primary event already created it pointing at
    // a playbook that has since been removed from config.
    let now = Timestamp::now();
    let group_id = Uuid::new_v4();
    repo.insert_signal_group(
        &SignalGroup {
            group_id,
            victim_ip: "203.0.113.10".to_string(),
            vector: "udp_flood".to_string(),
            created_at: now,
            window_expires_at: now + SignedDuration::from_secs(300),
            derived_confidence: 0.7,
            source_count: 1,
            status: SignalGroupStatus::Open,
            corroboration_met: false,
            pass_stamp: None,
            primary_dimensions: {
                let mut d = PrimaryDimensions::default();
                d.add_pop("test1".to_string());
                d
            },
            playbook_name: Some("no_such_playbook".to_string()),
        },
        None,
    )
    .await
    .unwrap();
    // Make has_primary=true so the corroborator path is even allowed
    // to consider the group.
    repo.add_event_to_group(group_id, Uuid::new_v4(), 1.0, None)
        .await
        .unwrap();

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(), // does NOT contain "no_such_playbook"
        repo.clone(),
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("state");
    let app = create_test_router(state);

    // POST two corroborators from distinct sources matching on pop.
    // Without the stale-playbook guard, recompute_group_aggregates
    // would resolve the override and flip corroboration_met to true
    // (source_count reaches 2, derived_confidence above 0.5 override).
    // With the guard, both ingests advance aggregates but the flag
    // stays false.
    for src in ["router-cpu", "pop-utilization"] {
        let body = serde_json::json!({
            "source": src,
            "pop": "test1",
            "vector": "udp_flood",
            "confidence": 0.9
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/signals/corroborator")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let group = repo.get_signal_group(group_id).await.unwrap().unwrap();
    assert_eq!(
        group.source_count, 2,
        "aggregates should still update on the corroborator path"
    );
    assert!(
        !group.corroboration_met,
        "stale playbook_name must keep the conservative no-flip behavior"
    );
}

// ── ADR 022: confidence decay over time ─────────────────────────────────

#[tokio::test]
async fn test_decay_refresh_lowers_derived_confidence() {
    // With two events of different ages and confidences, exponential decay
    // shifts the weighted average toward the fresher event. We seed:
    //   - Aged event: confidence=0.9, weight=1.0, age=~3 half-lives (180s)
    //   - Fresh event: confidence=0.1, weight=1.0, age=~0
    // Without decay: weighted avg = (0.9 + 0.1) / 2 = 0.5
    // With decay (HL=60): aged effective weight = 1.0 * 0.5^3 = 0.125
    //   ⇒ (0.9*0.125 + 0.1*1.0) / (0.125 + 1.0) = 0.2125 / 1.125 ≈ 0.189
    use jiff::{SignedDuration, Timestamp};
    use prefixd::bgp::FlowSpecAnnouncer;
    use prefixd::correlation::engine::{PrimaryDimensions, SignalGroup, SignalGroupStatus};
    use prefixd::scheduler::ReconciliationLoop;
    use uuid::Uuid;

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());

    let mut settings = test_settings_with_correlation(true, 1, 0.0);
    settings.correlation.window_seconds = 3600;
    settings.correlation.confidence_decay_half_life_seconds = 60;

    let now = Timestamp::now();
    let aged_ingested_at = now - SignedDuration::from_secs(180); // 3 half-lives

    // Aged event: high confidence but old
    let aged_id = Uuid::new_v4();
    repo.insert_event(&prefixd::domain::AttackEvent {
        event_id: aged_id,
        external_event_id: None,
        source: "detector_a".to_string(),
        victim_ip: "203.0.113.10".to_string(),
        event_timestamp: aged_ingested_at,
        ingested_at: aged_ingested_at,
        vector: "udp_flood".to_string(),
        protocol: None,
        bps: None,
        pps: None,
        top_dst_ports_json: "[]".to_string(),
        top_src_ports_json: None,
        confidence: Some(0.9),
        action: "ban".to_string(),
        raw_details: None,
        outcome: Default::default(),
        ban_admission_pop: None,
        attack_mode: None,
        customer_id: None,
        sent_bps: None,
        sent_pps: None,
    })
    .await
    .unwrap();

    // Fresh event: low confidence but recent
    let fresh_id = Uuid::new_v4();
    repo.insert_event(&prefixd::domain::AttackEvent {
        event_id: fresh_id,
        external_event_id: None,
        source: "detector_b".to_string(),
        victim_ip: "203.0.113.10".to_string(),
        event_timestamp: now,
        ingested_at: now,
        vector: "udp_flood".to_string(),
        protocol: None,
        bps: None,
        pps: None,
        top_dst_ports_json: "[]".to_string(),
        top_src_ports_json: None,
        confidence: Some(0.1),
        action: "ban".to_string(),
        raw_details: None,
        outcome: Default::default(),
        ban_admission_pop: None,
        attack_mode: None,
        customer_id: None,
        sent_bps: None,
        sent_pps: None,
    })
    .await
    .unwrap();

    let group_id = Uuid::new_v4();
    repo.insert_signal_group(
        &SignalGroup {
            group_id,
            victim_ip: "203.0.113.10".to_string(),
            vector: "udp_flood".to_string(),
            created_at: aged_ingested_at,
            window_expires_at: now + SignedDuration::from_secs(1800),
            derived_confidence: 0.5, // pre-decay weighted average
            source_count: 2,
            status: SignalGroupStatus::Open,
            corroboration_met: false,
            pass_stamp: None,
            primary_dimensions: PrimaryDimensions::default(),
            playbook_name: None,
        },
        None,
    )
    .await
    .unwrap();
    repo.add_event_to_group(group_id, aged_id, 1.0, None)
        .await
        .unwrap();
    repo.add_event_to_group(group_id, fresh_id, 1.0, None)
        .await
        .unwrap();

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer.clone(),
        std::path::PathBuf::from("."),
    )
    .expect("state");

    let reconciler = ReconciliationLoop::new(
        repo.clone(),
        announcer.clone(),
        30,
        true,
        authority::fence(),
    )
    .with_app_state(state.clone());
    reconciler.reconcile().await.expect("reconcile");

    let after = repo.get_signal_group(group_id).await.unwrap().unwrap();
    // Decay should shift average toward the fresh low-confidence event.
    // Expected ≈ 0.189, definitely < 0.5 (the undecayed average)
    assert!(
        after.derived_confidence < 0.35,
        "expected decayed confidence < 0.35, got {}",
        after.derived_confidence
    );
    assert!(
        after.derived_confidence > 0.1,
        "should not drop to floor of fresh event alone, got {}",
        after.derived_confidence
    );
    assert_eq!(
        after.source_count, 2,
        "source_count unaffected by decay (ADR 022)"
    );
}

#[tokio::test]
async fn test_decay_one_shot_corroboration_no_flap_back() {
    // corroboration_met=true is sticky: once set, decay-induced drops in
    // derived_confidence below the configured threshold must NOT flip
    // the flag back to false. We seed two events (one aged, one fresh)
    // so decay actually shifts the weighted average.
    use jiff::{SignedDuration, Timestamp};
    use prefixd::bgp::FlowSpecAnnouncer;
    use prefixd::correlation::engine::{PrimaryDimensions, SignalGroup, SignalGroupStatus};
    use prefixd::scheduler::ReconciliationLoop;
    use uuid::Uuid;

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());

    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.correlation.window_seconds = 3600;
    settings.correlation.confidence_decay_half_life_seconds = 60;

    let now = Timestamp::now();
    let aged_ingested_at = now - SignedDuration::from_secs(300); // 5 half-lives

    // Aged event (conf=0.1, weight=1.0)
    let aged_id = Uuid::new_v4();
    repo.insert_event(&prefixd::domain::AttackEvent {
        event_id: aged_id,
        external_event_id: None,
        source: "detector_a".to_string(),
        victim_ip: "203.0.113.10".to_string(),
        event_timestamp: aged_ingested_at,
        ingested_at: aged_ingested_at,
        vector: "udp_flood".to_string(),
        protocol: None,
        bps: None,
        pps: None,
        top_dst_ports_json: "[]".to_string(),
        top_src_ports_json: None,
        confidence: Some(0.1),
        action: "ban".to_string(),
        raw_details: None,
        outcome: Default::default(),
        ban_admission_pop: None,
        attack_mode: None,
        customer_id: None,
        sent_bps: None,
        sent_pps: None,
    })
    .await
    .unwrap();

    // Fresh event (conf=0.1, weight=1.0)
    let fresh_id = Uuid::new_v4();
    repo.insert_event(&prefixd::domain::AttackEvent {
        event_id: fresh_id,
        external_event_id: None,
        source: "detector_b".to_string(),
        victim_ip: "203.0.113.10".to_string(),
        event_timestamp: now,
        ingested_at: now,
        vector: "udp_flood".to_string(),
        protocol: None,
        bps: None,
        pps: None,
        top_dst_ports_json: "[]".to_string(),
        top_src_ports_json: None,
        confidence: Some(0.1),
        action: "ban".to_string(),
        raw_details: None,
        outcome: Default::default(),
        ban_admission_pop: None,
        attack_mode: None,
        customer_id: None,
        sent_bps: None,
        sent_pps: None,
    })
    .await
    .unwrap();

    let group_id = Uuid::new_v4();
    repo.insert_signal_group(
        &SignalGroup {
            group_id,
            victim_ip: "203.0.113.10".to_string(),
            vector: "udp_flood".to_string(),
            created_at: aged_ingested_at,
            window_expires_at: now + SignedDuration::from_secs(1800),
            derived_confidence: 0.7, // was high when corroboration triggered
            source_count: 2,
            status: SignalGroupStatus::Open,
            corroboration_met: true, // already triggered earlier
            pass_stamp: None,
            primary_dimensions: PrimaryDimensions::default(),
            playbook_name: None,
        },
        None,
    )
    .await
    .unwrap();
    repo.add_event_to_group(group_id, aged_id, 1.0, None)
        .await
        .unwrap();
    repo.add_event_to_group(group_id, fresh_id, 1.0, None)
        .await
        .unwrap();

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer.clone(),
        std::path::PathBuf::from("."),
    )
    .expect("state");

    let reconciler = ReconciliationLoop::new(
        repo.clone(),
        announcer.clone(),
        30,
        true,
        authority::fence(),
    )
    .with_app_state(state.clone());
    reconciler.reconcile().await.expect("reconcile");

    let after = repo.get_signal_group(group_id).await.unwrap().unwrap();
    // Both events have conf=0.1 so decayed average will be ~0.1 < 0.5 threshold
    assert!(
        after.derived_confidence < 0.5,
        "decay should drop confidence below the 0.5 threshold (got {})",
        after.derived_confidence
    );
    assert!(
        after.corroboration_met,
        "corroboration_met must stay true even when decay drops confidence below threshold"
    );
}

#[tokio::test]
async fn test_decay_disabled_does_not_touch_groups() {
    // With half_life_seconds=0, refresh_decayed_confidence is a no-op
    // even on groups with very old events.
    use jiff::{SignedDuration, Timestamp};
    use prefixd::bgp::FlowSpecAnnouncer;
    use prefixd::correlation::engine::{PrimaryDimensions, SignalGroup, SignalGroupStatus};
    use prefixd::scheduler::ReconciliationLoop;
    use uuid::Uuid;

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer: Arc<dyn FlowSpecAnnouncer> = Arc::new(MockAnnouncer::new());

    let settings = test_settings_with_correlation(true, 1, 0.5);
    assert_eq!(settings.correlation.confidence_decay_half_life_seconds, 0);

    let now = Timestamp::now();
    let event_id = Uuid::new_v4();
    repo.insert_event(&prefixd::domain::AttackEvent {
        event_id,
        external_event_id: None,
        source: "detector_a".to_string(),
        victim_ip: "203.0.113.10".to_string(),
        event_timestamp: now - SignedDuration::from_secs(3600),
        ingested_at: now - SignedDuration::from_secs(3600),
        vector: "udp_flood".to_string(),
        protocol: None,
        bps: None,
        pps: None,
        top_dst_ports_json: "[]".to_string(),
        top_src_ports_json: None,
        confidence: Some(0.85),
        action: "ban".to_string(),
        raw_details: None,
        outcome: Default::default(),
        ban_admission_pop: None,
        attack_mode: None,
        customer_id: None,
        sent_bps: None,
        sent_pps: None,
    })
    .await
    .unwrap();

    let group_id = Uuid::new_v4();
    repo.insert_signal_group(
        &SignalGroup {
            group_id,
            victim_ip: "203.0.113.10".to_string(),
            vector: "udp_flood".to_string(),
            created_at: now - SignedDuration::from_secs(3600),
            window_expires_at: now + SignedDuration::from_secs(7200),
            derived_confidence: 0.85,
            source_count: 1,
            status: SignalGroupStatus::Open,
            corroboration_met: false,
            pass_stamp: None,
            primary_dimensions: PrimaryDimensions::default(),
            playbook_name: None,
        },
        None,
    )
    .await
    .unwrap();
    repo.add_event_to_group(group_id, event_id, 1.0, None)
        .await
        .unwrap();

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        announcer.clone(),
        std::path::PathBuf::from("."),
    )
    .expect("state");

    let reconciler = ReconciliationLoop::new(
        repo.clone(),
        announcer.clone(),
        30,
        true,
        authority::fence(),
    )
    .with_app_state(state.clone());
    reconciler.reconcile().await.expect("reconcile");

    let after = repo.get_signal_group(group_id).await.unwrap().unwrap();
    assert!(
        (after.derived_confidence - 0.85).abs() < 1e-3,
        "decay disabled ⇒ derived_confidence unchanged; got {}",
        after.derived_confidence
    );
}

#[tokio::test]
async fn test_cache_listing_endpoint_returns_unattached_signals() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::{CorroboratingSignal, MatchDimension, SourceConfig, SourceMode};
    use uuid::Uuid;

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.correlation.sources.insert(
        "router-cpu".to_string(),
        SourceConfig {
            weight: 0.5,
            r#type: "telemetry".to_string(),
            confidence_mapping: std::collections::HashMap::new(),
            mode: SourceMode::Corroborating,
            match_dimensions: vec![MatchDimension::Pop],
            reports_end: None,
            heartbeat_interval_seconds: None,
            heartbeat_traffic: None,
        },
    );

    let now = Timestamp::now();
    repo.insert_corroborating_signal(&CorroboratingSignal {
        signal_id: Uuid::new_v4(),
        source: "router-cpu".to_string(),
        vector: Some("udp_flood".to_string()),
        customer_id: None,
        pop: Some("iad1".to_string()),
        service_id: None,
        interface: None,
        confidence: Some(0.5),
        weight: 0.5,
        ingested_at: now,
        expires_at: now + SignedDuration::from_secs(300),
        raw_details: None,
        attached_group_ids: vec![],
    })
    .await
    .unwrap();
    // Attached row that should NOT show up in the listing.
    repo.insert_corroborating_signal(&CorroboratingSignal {
        signal_id: Uuid::new_v4(),
        source: "router-cpu".to_string(),
        vector: Some("udp_flood".to_string()),
        customer_id: None,
        pop: Some("iad1".to_string()),
        service_id: None,
        interface: None,
        confidence: Some(0.5),
        weight: 0.5,
        ingested_at: now,
        expires_at: now + SignedDuration::from_secs(300),
        raw_details: None,
        attached_group_ids: vec![Uuid::new_v4()],
    })
    .await
    .unwrap();

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("state");
    let app = create_test_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/signals/corroborator/cache?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let signals = json["signals"].as_array().unwrap();
    assert_eq!(signals.len(), 1, "attached signal should be excluded");
    assert_eq!(json["total"], 1);
    assert_eq!(json["by_source"][0]["source"], "router-cpu");
    assert_eq!(json["by_source"][0]["count"], 1);
}

#[tokio::test]
async fn test_cache_listing_endpoint_source_filter_scopes_aggregates() {
    // Regression: when `?source=` is passed, total + by_source must
    // also be filtered to that source. Otherwise clients see a `total`
    // that doesn't match the rows they were just handed.
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::{CorroboratingSignal, MatchDimension, SourceConfig, SourceMode};
    use uuid::Uuid;

    let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    let announcer = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    for src in ["router-cpu", "pop-utilization"] {
        settings.correlation.sources.insert(
            src.to_string(),
            SourceConfig {
                weight: 0.5,
                r#type: "telemetry".to_string(),
                confidence_mapping: std::collections::HashMap::new(),
                mode: SourceMode::Corroborating,
                match_dimensions: vec![MatchDimension::Pop],
                reports_end: None,
                heartbeat_interval_seconds: None,
                heartbeat_traffic: None,
            },
        );
    }

    // Three rows: 2 router-cpu, 1 pop-utilization. All unattached + unexpired.
    let now = Timestamp::now();
    for src in ["router-cpu", "router-cpu", "pop-utilization"] {
        repo.insert_corroborating_signal(&CorroboratingSignal {
            signal_id: Uuid::new_v4(),
            source: src.to_string(),
            vector: Some("udp_flood".to_string()),
            customer_id: None,
            pop: Some("iad1".to_string()),
            service_id: None,
            interface: None,
            confidence: Some(0.5),
            weight: 0.5,
            ingested_at: now,
            expires_at: now + SignedDuration::from_secs(300),
            raw_details: None,
            attached_group_ids: vec![],
        })
        .await
        .unwrap();
    }

    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        announcer,
        std::path::PathBuf::from("."),
    )
    .expect("state");
    let app = create_test_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/signals/corroborator/cache?source=pop-utilization&limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let signals = json["signals"].as_array().unwrap();
    assert_eq!(signals.len(), 1);
    assert_eq!(json["total"], 1, "total must be scoped to ?source=");
    let by_source = json["by_source"].as_array().unwrap();
    assert_eq!(by_source.len(), 1);
    assert_eq!(by_source[0]["source"], "pop-utilization");
    assert_eq!(by_source[0]["count"], 1);
}

// ==========================================================================
// Integration tests for untested API endpoints
// ==========================================================================

// ─── Operators CRUD ─────────────────────────────────────────────────────

#[tokio::test]
async fn test_list_operators() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/operators")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["count"], 0);
    assert!(json["operators"].is_array());
}

/// Credentials mode with a signed-in Admin session, plus the repository and
/// operator the session belongs to.
async fn admin_session_fixture() -> (
    axum::Router,
    String,
    Arc<MockRepository>,
    prefixd::domain::Operator,
) {
    use argon2::{Argon2, PasswordHasher};
    let repo = Arc::new(MockRepository::new());
    let hash = Argon2::default()
        .hash_password_with_salt(b"operator-admin-password", b"operator-admin-salt")
        .unwrap()
        .to_string();
    // The login throttle counts per username across tests, so each fixture
    // signs in as its own operator.
    let username = format!("session-admin-{}", uuid::Uuid::new_v4().simple());
    let operator = repo
        .create_operator(
            &username,
            &hash,
            OperatorRole::Admin,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    let mut settings = test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"username": username, "password": "operator-admin-password"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    (app, cookie, repo, operator)
}

/// Credentials mode with a signed-in Admin session: operator accounts and
/// passwords are identity management, which needs a session.
async fn admin_session_app() -> (axum::Router, String) {
    let (app, cookie, _, _) = admin_session_fixture().await;
    (app, cookie)
}

#[tokio::test]
async fn test_create_operator() {
    let (app, cookie) = admin_session_app().await;

    let body = serde_json::json!({
        "username": "newadmin",
        "password": "supersecret",
        "role": "admin"
    });

    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("POST")
                .uri("/v1/operators")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&resp_body).unwrap();
    assert_eq!(json["username"], "newadmin");
    assert_eq!(json["role"], "admin");
}

#[tokio::test]
async fn test_create_operator_duplicate() {
    let (app, cookie) = admin_session_app().await;

    let body = serde_json::json!({
        "username": "dupadmin",
        "password": "supersecret",
        "role": "admin"
    });

    // First create succeeds
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("POST")
                .uri("/v1/operators")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // Second create with same username fails with 409
    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("POST")
                .uri("/v1/operators")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn test_delete_operator() {
    let (app, cookie) = admin_session_app().await;

    // Create an operator to delete
    let create_body = serde_json::json!({
        "username": "delete_me",
        "password": "supersecret",
        "role": "admin"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("POST")
                .uri("/v1/operators")
                .header("content-type", "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&resp_body).unwrap();
    let operator_id = json["operator_id"].as_str().unwrap();

    // Delete the operator
    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("DELETE")
                .uri(format!("/v1/operators/{}", operator_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn test_delete_operator_not_found() {
    let (app, cookie) = admin_session_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("DELETE")
                .uri("/v1/operators/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_change_password() {
    let (app, cookie) = admin_session_app().await;

    // Create an operator
    let create_body = serde_json::json!({
        "username": "pwd_user",
        "password": "supersecret",
        "role": "admin"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("POST")
                .uri("/v1/operators")
                .header("content-type", "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&resp_body).unwrap();
    let operator_id = json["operator_id"].as_str().unwrap();

    // Change password
    let pwd_body = serde_json::json!({
        "current_password": "supersecret",
        "new_password": "newsupersecret"
    });
    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("PUT")
                .uri(format!("/v1/operators/{}/password", operator_id))
                .header("content-type", "application/json")
                .body(Body::from(pwd_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn test_change_password_admin_reset_without_current() {
    let (app, cookie) = admin_session_app().await;

    // Create an operator
    let create_body = serde_json::json!({
        "username": "reset_user",
        "password": "supersecret",
        "role": "operator"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("POST")
                .uri("/v1/operators")
                .header("content-type", "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&resp_body).unwrap();
    let operator_id = json["operator_id"].as_str().unwrap();

    // Admin reset without current_password (an Admin session)
    let pwd_body = serde_json::json!({
        "new_password": "newsupersecret"
    });
    let response = app
        .oneshot(
            Request::builder()
                .header("cookie", &cookie)
                .method("PUT")
                .uri(format!("/v1/operators/{}/password", operator_id))
                .header("content-type", "application/json")
                .body(Body::from(pwd_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

// ─── Safelist CRUD ──────────────────────────────────────────────────────

#[tokio::test]
async fn test_list_safelist() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/safelist")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json.is_array());
}

#[tokio::test]
async fn test_add_safelist() {
    let app = setup_app().await;

    let body = serde_json::json!({
        "operator_id": "test_operator",
        "prefix": "198.51.100.0/24",
        "reason": "test safelist"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/safelist")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn test_add_safelist_invalid_prefix() {
    let app = setup_app().await;

    let body = serde_json::json!({
        "operator_id": "test_operator",
        "prefix": "not-a-valid-cidr"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/safelist")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_remove_safelist() {
    let app = setup_app().await;

    // Add a safelist entry first
    let add_body = serde_json::json!({
        "operator_id": "test_operator",
        "prefix": "198.51.100.1"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/safelist")
                .header("content-type", "application/json")
                .body(Body::from(add_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // Remove it
    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/safelist/198.51.100.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

/// Dashboard/CLI send the CIDR as a single percent-encoded path segment.
#[tokio::test]
async fn test_remove_safelist_percent_encoded_cidr() {
    let app = setup_app().await;

    let add_body = serde_json::json!({ "prefix": "203.0.113.9/32" });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/safelist")
                .header("content-type", "application/json")
                .body(Body::from(add_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/safelist/203.0.113.9%2F32")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

/// Proxies that decode `%2F` (or hand-written curl calls) send the CIDR with a
/// literal slash; the route must accept that form too.
#[tokio::test]
async fn test_remove_safelist_literal_slash_cidr() {
    let app = setup_app().await;

    let add_body = serde_json::json!({ "prefix": "203.0.113.10/32" });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/safelist")
                .header("content-type", "application/json")
                .body(Body::from(add_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/safelist/203.0.113.10/32")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn test_remove_safelist_not_found() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/safelist/198.51.100.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ─── Manual mitigate ───────────────────────────────────────────────────

mod manual_protocol {
    use super::*;
    use prefixd::domain::{ActionType, MitigationStatus, mitigation_rule};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    #[derive(Default)]
    struct Speaker {
        inner: MockAnnouncer,
        mutations: AtomicUsize,
    }

    impl prefixd::bgp::FlowSpecAnnouncer for Speaker {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn reader(&self) -> Option<&dyn FlowSpecReader> {
            Some(&self.inner)
        }
    }

    #[async_trait::async_trait]
    impl FlowSpecWriter for Speaker {
        async fn announce(
            &self,
            rule: &prefixd::domain::FlowSpecRule,
            auth: prefixd::bgp::AddAuth<'_>,
        ) -> prefixd::error::Result<()> {
            self.mutations.fetch_add(1, SeqCst);
            self.inner.announce(rule, auth).await
        }
        async fn withdraw(
            &self,
            rule: &prefixd::domain::FlowSpecRule,
            turn: &prefixd::fence::Turn,
        ) -> prefixd::error::Result<()> {
            self.mutations.fetch_add(1, SeqCst);
            self.inner.withdraw(rule, turn).await
        }
    }

    fn state(auth: AuthMode) -> (Arc<AppState>, Arc<MockRepository>, Arc<Speaker>) {
        let mut settings = test_settings();
        settings.mode = prefixd::config::OperationMode::Enforced;
        settings.http.auth.mode = auth;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(Speaker::default());
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        (state, repo, speaker)
    }

    fn payload(ip: &str, protocol: &str) -> serde_json::Value {
        serde_json::json!({
            "victim_ip": ip, "protocol": protocol, "action": "discard",
            "ttl_seconds": 120, "reason": "manual protocol test"
        })
    }

    async fn post(state: Arc<AppState>, payload: serde_json::Value) -> axum::response::Response {
        create_test_router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/mitigations")
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn assert_no_mutation(repo: &MockRepository, speaker: &Speaker) {
        assert!(
            repo.list_mitigations(
                None,
                None,
                None,
                None,
                &prefixd::db::MitigationListParams {
                    limit: 10,
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .is_empty()
        );
        assert_eq!(speaker.mutations.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn event_metadata_byte_boundaries_match_single_and_batch() {
        for batch in [false, true] {
            for field in ["source", "event_id"] {
                for unit in ["a", "é"] {
                    let (state, repo, speaker) = state(AuthMode::None);
                    let app = create_test_router(state);
                    let params = prefixd::db::ListParams {
                        limit: 10,
                        ..Default::default()
                    };
                    let boundary = unit.repeat(1024 / unit.len());
                    assert_eq!(boundary.len(), 1024);
                    for oversized in [false, true] {
                        let before = repo.list_events(&params).await.unwrap();
                        let value = format!("{boundary}{}", if oversized { "x" } else { "" });
                        assert_eq!(value.len(), if oversized { 1025 } else { 1024 });
                        let mut input = serde_json::json!({
                            "event_id": "metadata-boundary", "timestamp": jiff::Timestamp::now(),
                            "source": "metadata", "victim_ip": "203.0.113.10", "vector": "unknown"
                        });
                        input[field] = value.clone().into();
                        let request = if batch {
                            serde_json::json!({ "events": [input] })
                        } else {
                            input
                        };
                        let response = app
                            .clone()
                            .oneshot(
                                Request::builder()
                                    .method("POST")
                                    .uri(if batch {
                                        "/v1/events/batch"
                                    } else {
                                        "/v1/events"
                                    })
                                    .header("content-type", "application/json")
                                    .body(Body::from(request.to_string()))
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        let expected = match (batch, oversized) {
                            (_, false) => StatusCode::ACCEPTED,
                            (true, true) => StatusCode::MULTI_STATUS,
                            (false, true) => StatusCode::BAD_REQUEST,
                        };
                        assert_eq!(
                            response.status(),
                            expected,
                            "{batch} {field} {unit} {oversized}"
                        );
                        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                            .await
                            .unwrap();
                        let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        let saved = repo.list_events(&params).await.unwrap();
                        if oversized {
                            let error = if batch {
                                &result["results"][0]["error"]
                            } else {
                                &result["error"]
                            };
                            assert!(error.as_str().unwrap().contains(field));
                            assert_eq!(
                                serde_json::to_value(saved).unwrap(),
                                serde_json::to_value(before).unwrap()
                            );
                        } else {
                            assert_eq!(saved.len(), 1);
                            let stored = if field == "source" {
                                Some(saved[0].source.as_str())
                            } else {
                                saved[0].external_event_id.as_deref()
                            };
                            assert_eq!(stored, Some(value.as_str()));
                        }
                        if batch {
                            assert_eq!(result["accepted"], if oversized { 0 } else { 1 });
                            assert_eq!(result["rejected"], if oversized { 1 } else { 0 });
                        }
                        assert_no_mutation(repo.as_ref(), speaker.as_ref()).await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn event_batch_accepts_exactly_one_hundred_events() {
        use std::collections::BTreeSet;
        use uuid::Uuid;

        let (state, repo, speaker) = state(AuthMode::None);
        let events: Vec<_> = (0..100)
            .map(|index| {
                serde_json::json!({
                    "event_id": format!("batch-boundary-{index}"), "timestamp": jiff::Timestamp::now(),
                    "source": "batch-boundary", "victim_ip": "203.0.113.10", "vector": "unknown"
                })
            })
            .collect();
        let response = create_test_router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events/batch")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "events": events }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result["accepted"], 100);
        assert_eq!(result["rejected"], 0);
        let results = result["results"].as_array().unwrap();
        assert_eq!(results.len(), 100);
        let returned: BTreeSet<_> = results
            .iter()
            .map(|item| Uuid::parse_str(item["event_id"].as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(returned.len(), 100);
        let stored = repo
            .list_events(&prefixd::db::ListParams {
                limit: 101,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(stored.len(), 100);
        assert_eq!(
            stored
                .iter()
                .map(|event| event.event_id)
                .collect::<BTreeSet<_>>(),
            returned
        );
        assert_no_mutation(repo.as_ref(), speaker.as_ref()).await;
    }

    #[tokio::test]
    async fn u16_port_boundaries_for_event_and_manual_requests() {
        for manual in [false, true] {
            let (state, repo, speaker) = state(AuthMode::None);
            // Both deliberate empty lists leave detector ports unconstrained.
            state.inventory.write().await.customers[0].services[0].allowed_ports =
                AllowedPorts::default();
            let app = create_test_router(state);
            let params = prefixd::db::MitigationListParams {
                limit: 10,
                ..Default::default()
            };
            let event_params = prefixd::db::ListParams {
                limit: 10,
                ..Default::default()
            };
            let cases: Vec<(serde_json::Value, Option<u16>, Option<Vec<u16>>)> = if manual {
                vec![
                    (serde_json::json!(0), Some(0), Some(vec![0])),
                    (serde_json::json!(65535), Some(65535), Some(vec![65535])),
                    (serde_json::json!(-1), None, None),
                    (serde_json::json!(65536), None, None),
                    (serde_json::json!(1.5), None, None),
                    (serde_json::json!("53"), None, None),
                ]
            } else {
                // Port 0 in a detector report means fragments or unknown ports, so
                // the rule is portless while the event keeps the report.
                vec![
                    (serde_json::json!(0), Some(0), Some(vec![])),
                    (serde_json::json!(65535), Some(65535), Some(vec![65535])),
                    (serde_json::json!(-1), None, None),
                    (serde_json::json!(65536), None, None),
                    (serde_json::json!(1.5), None, None),
                    (serde_json::json!("53"), None, None),
                ]
            };
            for (index, (port, raw_port, expected_ports)) in cases.into_iter().enumerate() {
                let before = repo
                    .list_mitigations(None, None, None, None, &params)
                    .await
                    .unwrap();
                let before_events = repo.list_events(&event_params).await.unwrap();
                let mutations = speaker.mutations.load(SeqCst);
                let mut input = if manual {
                    payload("203.0.113.10", "udp")
                } else {
                    serde_json::json!({
                        "event_id": format!("port-boundary-{index}"), "timestamp": jiff::Timestamp::now(),
                        "source": "port-boundary", "victim_ip": "203.0.113.10", "vector": "udp_flood",
                        "pps": 50000, "confidence": 0.9
                    })
                };
                input[if manual { "dst_ports" } else { "top_dst_ports" }] =
                    serde_json::json!([port]);
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(if manual {
                                "/v1/mitigations"
                            } else {
                                "/v1/events"
                            })
                            .header("content-type", "application/json")
                            .body(Body::from(input.to_string()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let saved = repo
                    .list_mitigations(None, None, None, None, &params)
                    .await
                    .unwrap();
                let saved_events = repo.list_events(&event_params).await.unwrap();
                if let Some(ports) = expected_ports {
                    assert_eq!(
                        response.status(),
                        if manual {
                            StatusCode::CREATED
                        } else {
                            StatusCode::ACCEPTED
                        }
                    );
                    assert_eq!(saved.len(), before.len() + 1);
                    assert_eq!(
                        saved_events.len(),
                        before_events.len() + usize::from(!manual)
                    );
                    if !manual {
                        let raw = raw_port.unwrap();
                        assert!(
                            saved_events
                                .iter()
                                .any(|event| event.top_dst_ports() == [raw])
                        );
                    }
                    assert!(
                        saved
                            .iter()
                            .any(|mitigation| mitigation.match_criteria.dst_ports == ports)
                    );
                    assert!(
                        speaker
                            .inner
                            .list_active()
                            .await
                            .unwrap()
                            .iter()
                            .any(|rule| rule.nlri.dst_ports == ports)
                    );
                    assert_eq!(speaker.mutations.load(SeqCst), mutations + 1);
                } else {
                    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
                    assert_eq!(
                        serde_json::to_value(saved).unwrap(),
                        serde_json::to_value(before).unwrap()
                    );
                    assert_eq!(
                        serde_json::to_value(saved_events).unwrap(),
                        serde_json::to_value(before_events).unwrap()
                    );
                    assert_eq!(speaker.mutations.load(SeqCst), mutations);
                }
            }
        }
    }

    #[tokio::test]
    async fn invalid_actions_create_no_intent_or_speaker_mutation() {
        for ip in ["203.0.113.10", "2001:db8::10"] {
            for (action, rate, error) in [
                ("police", None, "requires rate_bps"),
                ("police", Some(0), "rate_bps > 0"),
                ("police", Some(16_777_217), "represented exactly"),
                ("police", Some(u64::MAX), "represented exactly"),
                ("discard", Some(0), "must not include rate_bps"),
                ("discard", Some(8), "must not include rate_bps"),
            ] {
                let (state, repo, speaker) = state(AuthMode::None);
                let mut request = payload(ip, "udp");
                request["action"] = action.into();
                request["rate_bps"] = serde_json::json!(rate);
                let response = post(state, request).await;
                assert_eq!(
                    response.status(),
                    StatusCode::BAD_REQUEST,
                    "{ip} {action} {rate:?}"
                );
                let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert!(body["error"].as_str().unwrap().contains(error), "{body}");
                assert_no_mutation(repo.as_ref(), speaker.as_ref()).await;
            }
        }
    }

    #[tokio::test]
    async fn fractional_byte_rates_preserve_manual_intent() {
        for ip in ["203.0.113.10", "2001:db8::10"] {
            for rate in [1, 7, 8, 9, 16_777_216, 16_777_218] {
                let (state, repo, speaker) = state(AuthMode::None);
                let mut request = payload(ip, "udp");
                request["action"] = "police".into();
                request["rate_bps"] = rate.into();
                assert_eq!(post(state, request).await.status(), StatusCode::CREATED);
                let saved = repo
                    .list_mitigations(
                        None,
                        None,
                        None,
                        None,
                        &prefixd::db::MitigationListParams {
                            limit: 10,
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(saved.len(), 1);
                assert_eq!(saved[0].action_type, ActionType::Police);
                assert_eq!(saved[0].action_params.rate_bps, Some(rate));
                let announced = speaker.inner.list_active().await.unwrap();
                assert_eq!(announced.len(), 1);
                assert_eq!(announced[0].actions[0].rate_bps, Some(rate));
                assert_eq!(speaker.mutations.load(SeqCst), 1);
            }
        }
    }

    #[tokio::test]
    async fn invalid_playbook_action_cannot_create_or_extend_an_owner() {
        for existing in [false, true] {
            for (action, rate) in [
                (PlaybookAction::Police, None),
                (PlaybookAction::Police, Some(0)),
                (PlaybookAction::Police, Some(16_777_217)),
                (PlaybookAction::Police, Some(u64::MAX)),
                (PlaybookAction::Discard, Some(8)),
            ] {
                let (state, repo, speaker) = state(AuthMode::None);
                if existing {
                    let mut request = payload("203.0.113.10", "udp");
                    request["dst_ports"] = serde_json::json!([53]);
                    request["ttl_seconds"] = 30.into();
                    assert_eq!(
                        post(state.clone(), request).await.status(),
                        StatusCode::CREATED
                    );
                }
                let params = prefixd::db::MitigationListParams {
                    limit: 10,
                    ..Default::default()
                };
                let before = serde_json::to_value(
                    repo.list_mitigations(None, None, None, None, &params)
                        .await
                        .unwrap(),
                )
                .unwrap();
                let mut playbooks = state.playbooks.write().await;
                playbooks.playbooks[0].steps[0].action = Some(action);
                playbooks.playbooks[0].steps[0].rate_bps = rate;
                drop(playbooks);
                let request = serde_json::json!({
                    "event_id": "invalid-action", "timestamp": jiff::Timestamp::now(),
                    "source": "action-test", "victim_ip": "203.0.113.10", "vector": "udp_flood",
                    "pps": 50000, "top_dst_ports": [53], "confidence": 0.9
                });
                let response = create_test_router(state)
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/v1/events")
                            .header("content-type", "application/json")
                            .body(Body::from(request.to_string()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
                assert!(
                    repo.find_ban_event_by_external_id("action-test", "invalid-action")
                        .await
                        .unwrap()
                        .is_none()
                );
                let after = serde_json::to_value(
                    repo.list_mitigations(None, None, None, None, &params)
                        .await
                        .unwrap(),
                )
                .unwrap();
                assert_eq!(
                    after, before,
                    "invalid action must not extend the existing owner"
                );
                assert_eq!(speaker.mutations.load(SeqCst), usize::from(existing));
            }
        }
    }

    #[tokio::test]
    async fn valid_playbook_cannot_extend_a_historical_invalid_owner() {
        let (state, repo, speaker) = state(AuthMode::None);
        let mut request = payload("203.0.113.10", "udp");
        request["dst_ports"] = serde_json::json!([53]);
        assert_eq!(
            post(state.clone(), request).await.status(),
            StatusCode::CREATED
        );
        let params = prefixd::db::MitigationListParams {
            limit: 10,
            ..Default::default()
        };
        let mut owner = repo
            .list_mitigations(None, None, None, None, &params)
            .await
            .unwrap()
            .remove(0);
        owner.action_type = ActionType::Police;
        owner.action_params.rate_bps = Some(0);
        repo.update_mitigation(&owner).await.unwrap();
        let before =
            serde_json::to_value(repo.get_mitigation(owner.mitigation_id).await.unwrap()).unwrap();
        let event = serde_json::json!({
            "event_id":"historical-action", "timestamp":jiff::Timestamp::now(), "source":"action-test",
            "victim_ip":"203.0.113.10", "vector":"udp_flood", "pps":50000, "top_dst_ports":[53], "confidence":0.9
        });
        let response = create_test_router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(event.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            serde_json::to_value(repo.get_mitigation(owner.mitigation_id).await.unwrap()).unwrap(),
            before
        );
        assert!(
            repo.find_ban_event_by_external_id("action-test", "historical-action")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(speaker.mutations.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn protocols_preserve_exact_intent_and_announcement() {
        let cases: &[(&str, &str, Option<u8>, &[u16])] = &[
            ("203.0.113.10", "icmp", Some(1), &[]),
            ("2001:db8::10", "icmpv6", Some(58), &[]),
            (
                "203.0.113.10",
                "udp",
                Some(17),
                &[53, 80, 123, 443, 853, 5353, 8080, 9000],
            ),
            (
                "2001:db8::10",
                "udp",
                Some(17),
                &[53, 80, 123, 443, 853, 5353, 8080, 9000],
            ),
            ("203.0.113.10", "tcp", Some(6), &[80, 443]),
            ("2001:db8::10", "tcp", Some(6), &[80, 443]),
            ("203.0.113.10", "any", None, &[]),
            ("2001:db8::10", "any", None, &[]),
            ("203.0.113.10", "", None, &[]),
            ("2001:db8::10", "", None, &[]),
        ];
        for &(ip, protocol, expected_protocol, ports) in cases {
            for action in [ActionType::Discard, ActionType::Police] {
                let (state, repo, speaker) = state(AuthMode::None);
                let cap = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(60);
                let ttl = match protocol {
                    "any" => 30,
                    "" => 1800,
                    _ => 120,
                };
                let mut request = payload(ip, protocol);
                request["dst_ports"] = serde_json::json!(ports);
                request["action"] = serde_json::json!(action);
                request["ttl_seconds"] = ttl.into();
                request["expires_at_cap"] = serde_json::json!(cap);
                let rate_bps = (action == ActionType::Police).then_some(10_000_000);
                if let Some(rate) = rate_bps {
                    request["rate_bps"] = rate.into();
                }
                let response = post(state, request).await;
                assert_eq!(
                    response.status(),
                    StatusCode::CREATED,
                    "{ip} {protocol} {action}"
                );
                let rows = repo
                    .list_mitigations(
                        None,
                        None,
                        None,
                        None,
                        &prefixd::db::MitigationListParams {
                            limit: 10,
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(rows.len(), 1);
                let saved = &rows[0];
                assert_eq!(saved.victim_ip, ip);
                assert_eq!(
                    saved.match_criteria.dst_prefix,
                    format!("{ip}/{}", if ip.contains(':') { 128 } else { 32 })
                );
                assert_eq!(saved.match_criteria.protocol, expected_protocol);
                assert_eq!(saved.match_criteria.dst_ports, ports);
                assert_eq!(saved.action_type, action);
                assert_eq!(saved.action_params.rate_bps, rate_bps);
                assert_eq!(saved.status, MitigationStatus::Active);
                assert_eq!(
                    saved.expires_at,
                    cap.min(saved.created_at + jiff::SignedDuration::from_secs(ttl))
                );
                assert_eq!(speaker.mutations.load(SeqCst), 1);
                assert_eq!(
                    serde_json::to_value(speaker.inner.list_active().await.unwrap()).unwrap(),
                    serde_json::json!([mitigation_rule(saved).unwrap()])
                );
            }
        }
    }

    #[tokio::test]
    async fn icmp_with_destination_ports_is_refused_naming_both_fields() {
        for (ip, protocol) in [("203.0.113.10", "icmp"), ("2001:db8::10", "icmpv6")] {
            for action in ["discard", "police"] {
                let (state, repo, speaker) = state(AuthMode::None);
                let mut request = payload(ip, protocol);
                request["dst_ports"] = serde_json::json!([2048]);
                request["action"] = action.into();
                if action == "police" {
                    request["rate_bps"] = 10_000_000.into();
                }
                let response = post(state, request).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let error = body["error"].as_str().unwrap();
                assert!(
                    error.contains(&format!("protocol {protocol}")) && error.contains("dst_ports"),
                    "{error}"
                );
                assert_eq!(repo.count_active_global().await.unwrap(), 0);
                assert_eq!(speaker.mutations.load(SeqCst), 0);
            }
        }
    }

    #[tokio::test]
    async fn invalid_protocols_and_families_cause_no_mutation() {
        for (ip, protocol, error) in [
            ("2001:db8::10", "icmp", "address family"),
            ("203.0.113.10", "icmpv6", "address family"),
            (
                "::ffff:203.0.113.10",
                "icmp",
                "IPv4-mapped IPv6 address; use 203.0.113.10",
            ),
            (
                "::ffff:203.0.113.10",
                "icmpv6",
                "IPv4-mapped IPv6 address; use 203.0.113.10",
            ),
            ("2001:db8::10", "icmp6", "invalid protocol"),
            ("2001:db8::10", "ICMPv6", "invalid protocol"),
            ("203.0.113.10", "gre", "invalid protocol"),
            ("2001:db8::10", "58", "invalid protocol"),
            ("203.0.113.10", "1", "invalid protocol"),
            ("not-an-ip", "icmpv6", "invalid IP address"),
            ("2001:db8::10/129", "icmpv6", "CIDR"),
            ("[2001:db8::10]", "icmpv6", "invalid IP address"),
        ] {
            let (state, repo, speaker) = state(AuthMode::None);
            let response = post(state, payload(ip, protocol)).await;
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let rows = repo
                .list_mitigations(
                    None,
                    None,
                    None,
                    None,
                    &prefixd::db::MitigationListParams {
                        limit: 10,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{ip} {protocol}: response={json}, rows={rows:?}, mutations={}",
                speaker.mutations.load(SeqCst)
            );
            assert!(json["error"].as_str().unwrap().contains(error), "{json}");
            assert_no_mutation(repo.as_ref(), speaker.as_ref()).await;
        }
    }

    #[tokio::test]
    async fn duplicate_acknowledgements_count_entries_without_remutating_rows() {
        use uuid::Uuid;
        let (mut app_state, repo, speaker) = state(AuthMode::None);
        let cached = Arc::get_mut(&mut app_state).unwrap();
        cached.settings.http.auth.mode = AuthMode::Credentials;
        repo.insert_token(
            "prefixd_duplicateacktokenAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "duplicate-ack",
            TokenScope::Operator,
            None,
        );
        let mut targets = Vec::new();
        for ip in ["203.0.113.10", "203.0.113.11", "203.0.113.12"] {
            let response = create_test_router(app_state.clone())
                .oneshot(
                    Request::post("/v1/mitigations")
                        .header("content-type", "application/json")
                        .header(
                            "authorization",
                            "Bearer prefixd_duplicateacktokenAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        )
                        .body(Body::from(payload(ip, "udp").to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            targets.push(Uuid::parse_str(json["mitigation_id"].as_str().unwrap()).unwrap());
        }
        let original_rules =
            serde_json::to_value(speaker.inner.list_active().await.unwrap()).unwrap();
        assert_eq!(original_rules.as_array().unwrap().len(), 3);
        assert_eq!(speaker.mutations.load(SeqCst), 3);
        let params = prefixd::db::ListParams {
            limit: 10,
            ..Default::default()
        };
        let original_audit = serde_json::to_value(repo.list_audit(&params).await.unwrap()).unwrap();
        for (ids, succeeded, failed, changed, statuses) in [
            (
                vec![targets[0], targets[0], Uuid::nil()],
                2,
                1,
                Some(0),
                vec!["acknowledged", "acknowledged", "error"],
            ),
            (
                vec![targets[0], targets[0]],
                0,
                2,
                None,
                vec!["error", "error"],
            ),
            (vec![targets[1]], 1, 0, Some(1), vec!["acknowledged"]),
            (
                vec![targets[0], targets[1]],
                0,
                2,
                None,
                vec!["error", "error"],
            ),
        ] {
            let mut before = Vec::new();
            for id in &targets {
                before.push(repo.get_mitigation(*id).await.unwrap().unwrap());
            }
            let response = create_test_router(app_state.clone())
                .oneshot(
                    Request::post("/v1/mitigations/acknowledge")
                        .header("content-type", "application/json")
                        .header(
                            "authorization",
                            "Bearer prefixd_duplicateacktokenAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        )
                        .body(Body::from(
                            serde_json::json!({"mitigation_ids":ids, "operator_id":"forged-actor"})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                json["acknowledged"], succeeded,
                "acknowledged counter for {ids:?}"
            );
            assert_eq!(json["failed"], failed);
            assert_eq!(succeeded + failed, ids.len());
            let results = json["results"].as_array().unwrap();
            assert_eq!(results.len(), ids.len());
            for ((result, id), status) in results.iter().zip(&ids).zip(statuses) {
                assert_eq!(result["mitigation_id"], id.to_string());
                assert_eq!(result["status"], status);
                if status == "error" {
                    assert_eq!(
                        result["error"],
                        "not found, already acknowledged, or rejected"
                    );
                } else {
                    assert!(result.get("error").is_none());
                }
            }
            for (index, previous) in before.iter().enumerate() {
                let row = repo
                    .get_mitigation(previous.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap();
                let mut expected = previous.clone();
                if changed == Some(index) {
                    assert!(previous.acknowledged_at.is_none());
                    assert!(row.acknowledged_at.is_some());
                    expected.acknowledged_at = row.acknowledged_at;
                    expected.acknowledged_by = Some("token:duplicate-ack".into());
                }
                assert_eq!(
                    serde_json::to_value(row).unwrap(),
                    serde_json::to_value(expected).unwrap()
                );
            }
            assert_eq!(
                speaker.mutations.load(SeqCst),
                3,
                "acknowledgement must not issue speaker mutations"
            );
            assert_eq!(
                serde_json::to_value(speaker.inner.list_active().await.unwrap()).unwrap(),
                original_rules
            );
            assert_eq!(
                serde_json::to_value(repo.list_audit(&params).await.unwrap()).unwrap(),
                original_audit
            );
        }
    }

    #[tokio::test]
    async fn icmp_selectors_preserve_ttl_and_auth_guardrails() {
        for (ip, protocol) in [("203.0.113.10", "icmp"), ("2001:db8::10", "icmpv6")] {
            for ttl in [0, 29, 1801] {
                let (state, repo, speaker) = state(AuthMode::None);
                let mut request = payload(ip, protocol);
                request["ttl_seconds"] = ttl.into();
                assert_eq!(
                    post(state, request).await.status(),
                    StatusCode::UNPROCESSABLE_ENTITY
                );
                assert_no_mutation(repo.as_ref(), speaker.as_ref()).await;
            }
            for remaining in [-1, 29] {
                let (state, repo, speaker) = state(AuthMode::None);
                let mut request = payload(ip, protocol);
                request["expires_at_cap"] = serde_json::json!(
                    jiff::Timestamp::now() + jiff::SignedDuration::from_secs(remaining)
                );
                assert_eq!(
                    post(state, request).await.status(),
                    StatusCode::UNPROCESSABLE_ENTITY
                );
                assert_no_mutation(repo.as_ref(), speaker.as_ref()).await;
            }
            let (state, repo, speaker) = state(AuthMode::Credentials);
            assert_eq!(
                post(state, payload(ip, protocol)).await.status(),
                StatusCode::UNAUTHORIZED
            );
            assert_no_mutation(repo.as_ref(), speaker.as_ref()).await;
        }
    }
}

#[tokio::test]
async fn test_create_mitigation() {
    let app = setup_app().await;

    let body = serde_json::json!({
        "operator_id": "test_operator",
        "reason": "manual mitigation",
        "victim_ip": "203.0.113.10",
        "protocol": "udp",
        "dst_ports": [53],
        "action": "discard",
        "ttl_seconds": 120
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    let manual: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(manual.get("policy_decision").is_none());
}

/// A manual creation sends one `mitigation.created` alert, like a detector
/// creation, in dry-run too; a refused creation sends none.
#[tokio::test]
async fn manual_creation_sends_one_created_alert() {
    use axum::{Json, Router, extract::State, routing::post};
    type Received = Arc<std::sync::Mutex<Vec<serde_json::Value>>>;
    let received: Received = Default::default();
    let receiver = Router::new()
        .route(
            "/",
            post(
                |State(received): State<Received>, Json(alert): Json<serde_json::Value>| async move {
                    received.lock().unwrap().push(alert);
                },
            ),
        )
        .with_state(received.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, receiver).await });

    let mut settings = test_settings();
    // Startup validation requires https; the service itself does not.
    settings.alerting = serde_json::from_value(serde_json::json!({
        "destinations": [{ "type": "generic", "url": url }]
    }))
    .unwrap();
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        std::path::PathBuf::from("."),
    )
    .unwrap();
    let app = create_test_router(state);
    let create = |ttl_seconds: u32| {
        Request::builder()
            .method("POST")
            .uri("/v1/mitigations")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "reason": "manual mitigation",
                    "victim_ip": "203.0.113.10",
                    "protocol": "udp",
                    "dst_ports": [53],
                    "action": "discard",
                    "ttl_seconds": ttl_seconds
                })
                .to_string(),
            ))
            .unwrap()
    };

    let refused = app.clone().oneshot(create(0)).await.unwrap();
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = app.oneshot(create(120)).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while received.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("manual creation must send mitigation.created");
    // Give a duplicate or the refused request's alert time to arrive.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let received = received.lock().unwrap();
    assert_eq!(received.len(), 1, "{received:?}");
    assert_eq!(received[0]["event_type"], "mitigation.created");
    assert_eq!(received[0]["actor_type"], "operator");
    assert_eq!(received[0]["actor_id"], "anonymous");
    assert_eq!(received[0]["mitigation_id"], body["mitigation_id"]);
}

#[tokio::test]
async fn test_create_mitigation_safelisted() {
    let app = setup_app().await;

    // Safelist the victim IP first
    let safelist_body = serde_json::json!({
        "operator_id": "test_operator",
        "prefix": "203.0.113.10/32"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/safelist")
                .header("content-type", "application/json")
                .body(Body::from(safelist_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // Attempt to mitigate the safelisted IP
    let body = serde_json::json!({
        "operator_id": "test_operator",
        "reason": "manual mitigation",
        "victim_ip": "203.0.113.10",
        "protocol": "udp",
        "dst_ports": [53],
        "action": "discard",
        "ttl_seconds": 120
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn test_create_mitigation_invalid_ip() {
    let app = setup_app().await;

    let body = serde_json::json!({
        "operator_id": "test_operator",
        "reason": "manual mitigation",
        "victim_ip": "not-an-ip",
        "protocol": "udp",
        "action": "discard",
        "ttl_seconds": 120
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_create_mitigation_invalid_protocol() {
    let app = setup_app().await;

    let body = serde_json::json!({
        "operator_id": "test_operator",
        "reason": "manual mitigation",
        "victim_ip": "203.0.113.10",
        "protocol": "gre",
        "action": "discard",
        "ttl_seconds": 120
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_create_mitigation_police_no_rate() {
    let app = setup_app().await;

    let body = serde_json::json!({
        "operator_id": "test_operator",
        "reason": "manual mitigation",
        "victim_ip": "203.0.113.10",
        "protocol": "udp",
        "action": "police",
        "ttl_seconds": 120
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// ─── Audit log ─────────────────────────────────────────────────────────

#[tokio::test]
async fn test_list_audit() {
    let app = setup_app().await;

    // Ingest an event to generate an audit entry
    let event_json = r#"{
        "timestamp": "2026-01-16T14:00:00Z",
        "source": "test",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "pps": 50000
    }"#;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/audit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["count"].as_u64().is_some() || json["entries"].is_array());
}

#[tokio::test]
async fn test_list_audit_empty() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/audit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["count"], 0);
    assert_eq!(json["entries"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_list_audit_filters_by_target() {
    let app = setup_app().await;
    async fn get(app: &axum::Router, uri: &str) -> (StatusCode, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }
    let mut ids = Vec::new();
    for port in [53, 123] {
        let body = serde_json::json!({
            "operator_id": "test_operator",
            "reason": format!("manual mitigation {port}"),
            "victim_ip": "203.0.113.10",
            "protocol": "udp",
            "dst_ports": [port],
            "action": "discard",
            "ttl_seconds": 120
        });
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/mitigations")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        ids.push(json["mitigation_id"].as_str().unwrap().to_string());
    }

    // Negative control: the unfiltered listing holds both mitigations' entries.
    let (status, all) = get(&app, "/v1/audit").await;
    assert_eq!(status, StatusCode::OK);
    for id in &ids {
        assert!(
            all["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["target_id"] == id.as_str())
        );
    }

    let (status, scoped) = get(
        &app,
        &format!("/v1/audit?target_type=mitigation&target_id={}", ids[0]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entries = scoped["entries"].as_array().unwrap();
    assert_eq!(scoped["count"], entries.len());
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["action"], "create");
    assert_eq!(entries[0]["target_type"], "mitigation");
    assert_eq!(entries[0]["target_id"], ids[0].as_str());
    // The authenticated principal, not the request's legacy operator_id field.
    assert_eq!(entries[0]["actor_type"], "operator");
    assert_eq!(entries[0]["actor_id"], "anonymous");
    assert_eq!(entries[0]["details"]["reason"], "manual mitigation 53");
    assert!(entries[0]["details"]["expires_at"].is_string());

    // Each filter applies on its own, and matching is exact.
    let (_, by_type) = get(&app, "/v1/audit?target_type=mitigation").await;
    assert_eq!(by_type["count"], 2);
    let (_, by_other_type) = get(
        &app,
        &format!("/v1/audit?target_type=event&target_id={}", ids[0]),
    )
    .await;
    assert_eq!(by_other_type["count"], 0);
    let (_, by_prefix) = get(&app, &format!("/v1/audit?target_id={}", &ids[0][..8])).await;
    assert_eq!(by_prefix["count"], 0);

    let oversized = "a".repeat(257);
    for query in [
        "target_type=".to_string(),
        "target_id=".to_string(),
        "target_id=a%00b".to_string(),
        format!("target_id={oversized}"),
    ] {
        let (status, body) = get(&app, &format!("/v1/audit?{query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert!(
            body["error"].as_str().unwrap().contains("filter"),
            "{query}"
        );
    }
}

// ─── Stats ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn test_get_stats() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/stats")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["total_active"].is_number());
    assert!(json["total_mitigations"].is_number());
    assert!(json["total_events"].is_number());
    assert!(json["pops"].is_array());
}

// ─── Auth ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn test_get_me() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/auth/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // Anonymous access does not create an authenticated operator session.
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_logout() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/logout")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

// ─── Single mitigation withdraw ────────────────────────────────────────

#[tokio::test]
async fn test_withdraw_single_mitigation() {
    let app = setup_app().await;

    // Ingest an event to create a mitigation
    let event_json = r#"{
        "timestamp": "2026-01-16T14:00:00Z",
        "source": "test",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "pps": 50000
    }"#;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    // Get the mitigation ID
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let mitigations = json["mitigations"].as_array().unwrap();
    assert!(!mitigations.is_empty());
    let mitigation_id = mitigations[0]["mitigation_id"].as_str().unwrap();

    // Withdraw it
    let withdraw = || {
        app.clone().oneshot(
            Request::post(format!("/v1/mitigations/{mitigation_id}/withdraw"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"operator_id":"test_operator","reason":"manual withdraw"}"#,
                ))
                .unwrap(),
        )
    };
    assert_eq!(withdraw().await.unwrap().status(), StatusCode::OK);
    let retry = withdraw().await.unwrap();
    assert_eq!(retry.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(retry.into_body(), 4096).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["withdrawal"], "not_saved");
    assert_eq!(body["code"], "mitigation_not_active");
}

#[tokio::test]
async fn test_withdraw_nonexistent_mitigation() {
    let app = setup_app().await;

    let withdraw_body = serde_json::json!({
        "operator_id": "test_operator",
        "reason": "withdraw nonexistent"
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/withdraw")
                .header("content-type", "application/json")
                .body(Body::from(withdraw_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["code"], "not_found");
    assert_eq!(body["withdrawal"], "not_saved");
}

// ─── Event ingestion edge cases ────────────────────────────────────────

#[tokio::test]
async fn test_ingest_event_malformed_json() {
    let app = setup_app().await;

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from("{ this is not valid json"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_ingest_event_missing_victim_ip() {
    let app = setup_app().await;

    let event_json = r#"{
        "timestamp": "2026-01-16T14:00:00Z",
        "source": "test",
        "vector": "udp_flood",
        "pps": 50000
    }"#;

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn test_ingest_event_unknown_vector() {
    let app = setup_app().await;

    // "unknown" is a valid AttackVector variant (deserializes) but matches
    // no playbook, so the event is accepted with status accepted_no_playbook.
    let event_json = r#"{
        "timestamp": "2026-01-16T14:00:00Z",
        "source": "test",
        "victim_ip": "203.0.113.10",
        "vector": "unknown",
        "pps": 50000
    }"#;

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event_json))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "accepted_no_playbook");
    assert!(json["mitigation_id"].is_null());
}

#[tokio::test]
async fn test_openapi_creation_outcome_is_optional_and_manual_accepted_is_documented() {
    let app = setup_app().await;
    let response = app
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let document: serde_json::Value = serde_json::from_slice(&body).unwrap();
    for path in ["/v1/events", "/v1/signals/fastnetmon"] {
        let responses = &document["paths"][path]["post"]["responses"];
        for status in ["500", "503"] {
            assert!(responses[status].is_object(), "{path} {status}");
        }
        let description = responses["503"]["description"].as_str().unwrap();
        assert!(description.contains("database"), "{path}: {description}");
    }
    assert!(document["paths"]["/v1/mitigations"]["post"]["responses"]["201"].is_object());
    assert!(document["paths"]["/v1/mitigations"]["post"]["responses"]["202"].is_object());
    assert!(document["paths"]["/v1/mitigations"]["post"]["responses"]["400"].is_object());
    let change = &document["paths"]["/v1/mitigations/{id}/upstreams"]["post"];
    for status in ["200", "202"] {
        assert_eq!(
            change["responses"][status]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/MitigationResponse"
        );
    }
    for status in ["400", "401", "403", "404", "409", "422", "503"] {
        assert_eq!(
            change["responses"][status]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ErrorResponse"
        );
    }
    let protocol =
        &document["components"]["schemas"]["CreateMitigationRequest"]["properties"]["protocol"];
    assert_eq!(protocol["example"], "icmpv6");
    let description = protocol["description"].as_str().unwrap();
    assert!(description.contains("IPv4 protocol 1"));
    assert!(description.contains("IPv6 protocol 58"));
    assert!(description.contains("address family"));
    assert_eq!(
        document["components"]["schemas"]["AnnouncementOutcome"]["enum"],
        serde_json::json!(["unconfirmed"])
    );
    for name in [
        "EventResponse",
        "MitigationResponse",
        "BatchEventResult",
        "AlertmanagerAlertResult",
        "WebhookEventResult",
    ] {
        let schema = &document["components"]["schemas"][name];
        assert!(
            schema["properties"]["announcement_outcome"].is_object(),
            "schema={name}"
        );
        if let Some(required) = schema["required"].as_array() {
            assert!(
                !required.iter().any(|field| field == "announcement_outcome"),
                "schema={name}"
            );
        }
    }
}

mod port_zero_reports {
    use super::*;
    use prefixd::config::{EventScope, PlaybookMode};
    use serde_json::{Value, json};

    fn app_settings() -> Settings {
        let mut settings = test_settings();
        settings.mode = prefixd::config::OperationMode::Enforced;
        let mut adapter = super::basic_webhook_adapter("ports");
        adapter.fields.top_dst_ports = Some("$.ports".into());
        settings.correlation.webhook_adapters = vec![adapter];
        settings
    }

    fn app_with(
        settings: Settings,
        playbooks: Playbooks,
        inventory: Inventory,
    ) -> (axum::Router, Arc<MockRepository>, Arc<MockAnnouncer>) {
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        let state = AppState::new(
            settings,
            inventory,
            playbooks,
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        (create_test_router(state), repo, speaker)
    }

    async fn call(
        app: &axum::Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if body.is_none() {
            builder = builder.header("content-type", "application/json");
        }
        let response = app
            .clone()
            .oneshot(
                builder
                    .body(Body::from(body.map_or_else(String::new, |b| b.to_string())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn ban(id: &str, victim: &str, ports: &[u16]) -> Value {
        json!({
            "event_id": id, "timestamp": "2026-12-23T00:00:00Z", "source": "fastnetmon",
            "victim_ip": victim, "vector": "udp_flood", "pps": 50000, "bps": 100000000,
            "top_dst_ports": ports, "confidence": 0.9
        })
    }

    async fn stored(repo: &MockRepository, event_id: &str) -> prefixd::domain::AttackEvent {
        repo.list_events(&prefixd::db::ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .find(|event| event.event_id.to_string() == event_id)
        .unwrap()
    }

    async fn assert_port_zero_gap(repo: &MockRepository, event_id: &str, ports: &[u16]) {
        let event = stored(repo, event_id).await;
        assert_eq!(event.top_dst_ports(), ports);
        let reason = event.outcome.outcome_reason.as_deref().unwrap_or_default();
        assert!(
            reason.contains("Port 0 was reported (fragments or unknown ports)"),
            "{reason}"
        );
        assert!(
            reason.contains("do not cover non-first fragments"),
            "{reason}"
        );
        let coverage = event.outcome.port_coverage.as_ref().unwrap();
        assert!(coverage.port_zero_reported);
        assert!(
            coverage.omitted.is_empty()
                && coverage.refused.is_empty()
                && coverage.unknown.is_empty()
        );
    }

    #[tokio::test]
    async fn port_zero_is_filtered_on_single_batch_and_webhook_ingest() {
        let (app, repo, _speaker) = app_with(app_settings(), test_playbooks(), test_inventory());
        // A report containing only port 0 behaves like no reported ports, while
        // the stored event keeps the report.
        let (status, answer) = call(
            &app,
            "POST",
            "/v1/events",
            Some(ban("zero", "203.0.113.12", &[0])),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(answer["rules"][0]["scope"]["dst_ports"], json!([]));
        assert!(answer["warning"].is_null(), "{answer}");
        let zero_event = stored(&repo, answer["event_id"].as_str().unwrap()).await;
        assert_eq!(zero_event.top_dst_ports(), [0]);
        assert!(zero_event.outcome.port_coverage.is_none());
        let (status, none) = call(
            &app,
            "POST",
            "/v1/events",
            Some(ban("none", "203.0.113.12", &[])),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{none}");
        assert_eq!(answer["rules"][0]["scope"], none["rules"][0]["scope"]);

        let routes = [
            (
                "single",
                "/v1/events",
                ban("single", "203.0.113.12", &[0, 4500]),
                None,
            ),
            (
                "batch",
                "/v1/events/batch",
                json!({"events": [ban("batch", "203.0.113.12", &[0, 4500])]}),
                Some("results"),
            ),
            (
                "webhook",
                "/v1/signals/webhook/ports",
                json!({"id": "webhook", "ip": "203.0.113.12", "vector": "udp_flood",
                       "ports": [0, 4500], "score": 0.9}),
                Some("results"),
            ),
        ];
        for (name, uri, body, list) in routes {
            let (status, answer) = call(&app, "POST", uri, Some(body)).await;
            assert!(status.is_success(), "{name}: {answer}");
            let result = match list {
                Some(list) => &answer[list][0],
                None => &answer,
            };
            assert_eq!(
                result["rules"].as_array().unwrap().len(),
                1,
                "{name}: {result}"
            );
            assert_eq!(
                result["rules"][0]["scope"]["dst_ports"],
                json!([4500]),
                "{name}: {result}"
            );
            assert!(
                result["warning"]
                    .as_str()
                    .unwrap()
                    .contains("Port 0 was reported (fragments or unknown ports)"),
                "{name}: {result}"
            );
            let event_id = result["event_id"].as_str().unwrap();
            assert_port_zero_gap(&repo, event_id, &[0, 4500]).await;
        }
    }

    #[tokio::test]
    async fn discard_refuses_port_zero_like_no_ports_and_prefix_police_covers_it() {
        let mut playbooks = test_playbooks();
        playbooks.playbooks[0].steps[0].action = Some(PlaybookAction::Discard);
        playbooks.playbooks[0].steps[0].rate_bps = None;
        let (app, _repo, _speaker) = app_with(app_settings(), playbooks, test_inventory());
        for ports in [vec![0], vec![], vec![0, 0]] {
            let (status, answer) = call(
                &app,
                "POST",
                "/v1/events",
                Some(ban("discard", "203.0.113.12", &ports)),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{ports:?}: {answer}"
            );
            assert_eq!(
                answer["code"], "destination_ports_required",
                "{ports:?}: {answer}"
            );
        }

        let mut settings = app_settings();
        settings.guardrails.allow_detector_prefix = true;
        settings.guardrails.detector_prefix_sources = vec!["fastnetmon".into()];
        settings.guardrails.dst_prefix_minlen = 24;
        let mut playbooks = test_playbooks();
        let book = &mut playbooks.playbooks[0];
        book.name = "carpet_police".into();
        book.match_criteria.scope = EventScope::Prefix;
        book.match_criteria.require_top_ports = false;
        let (app, repo, _speaker) = app_with(settings, playbooks, test_inventory());
        let (status, zero) = call(
            &app,
            "POST",
            "/v1/events",
            Some(ban("prefix-zero", "203.0.113.0/24", &[0])),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{zero}");
        let (status, none) = call(
            &app,
            "POST",
            "/v1/events",
            Some(ban("prefix-none", "203.0.113.0/24", &[])),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{none}");
        assert_eq!(zero["rules"][0]["scope"], none["rules"][0]["scope"]);
        assert_eq!(zero["rules"][0]["scope"]["dst_ports"], json!([]));
        assert_eq!(
            stored(&repo, zero["event_id"].as_str().unwrap())
                .await
                .top_dst_ports(),
            [0]
        );
    }

    #[tokio::test]
    async fn preview_and_observing_playbook_filter_port_zero_the_same_way() {
        let mut observing = test_playbooks().playbooks.remove(0);
        observing.name = "observe_discard".into();
        observing.mode = Some(PlaybookMode::Observe);
        observing.steps[0].action = Some(PlaybookAction::Discard);
        observing.steps[0].rate_bps = None;
        let enforced = test_playbooks().playbooks.remove(0);
        let settings = app_settings();
        let (app, _repo, _speaker) = app_with(
            settings,
            Playbooks {
                playbooks: vec![observing, enforced],
            },
            test_inventory(),
        );
        let preview = async |ports: &[u16]| {
            call(
                &app,
                "POST",
                "/v1/events/preview",
                Some(json!({
                    "event": {
                        "source": "fastnetmon", "victim_ip": "203.0.113.12",
                        "vector": "udp_flood", "top_dst_ports": ports, "confidence": 0.9
                    },
                    "policy": {"kind": "loaded"}
                })),
            )
            .await
        };
        let (status, zero) = preview(&[0]).await;
        assert_eq!(status, StatusCode::OK, "{zero}");
        let (status, none) = preview(&[]).await;
        assert_eq!(status, StatusCode::OK, "{none}");
        assert_eq!(zero["policy"]["rules"], none["policy"]["rules"]);
        assert_eq!(
            zero["policy"]["rules"][0]["match_criteria"]["dst_ports"],
            json!([])
        );
        assert_eq!(
            zero["policy"]["observed"][0]["code"],
            "destination_ports_required"
        );
        assert_eq!(
            zero["policy"]["observed"][0]["code"],
            none["policy"]["observed"][0]["code"]
        );

        let (status, fragments) = preview(&[0, 4500]).await;
        assert_eq!(status, StatusCode::OK, "{fragments}");
        assert_eq!(
            fragments["policy"]["rules"][0]["match_criteria"]["dst_ports"],
            json!([4500])
        );
        assert_eq!(fragments["policy"]["port_zero_reported"], json!(true));
        assert_eq!(fragments["policy"]["observed"][0]["status"], "selected");
        assert_eq!(
            fragments["policy"]["observed"][0]["rules"][0]["match_criteria"]["dst_ports"],
            json!([4500])
        );
        assert_eq!(
            fragments["policy"]["observed"][0]["port_zero_reported"],
            json!(true)
        );
    }

    #[tokio::test]
    async fn port_only_zero_skips_port_requiring_police_for_authorized_blackhole() {
        const BOOKS: &str = "playbooks:
  - name: ported_police
    match: {vector: udp_flood, require_top_ports: true}
    steps:
      - action: police
        rate_bps: 5000000
        ttl_seconds: 60
  - name: fallback_blackhole
    match: {vector: udp_flood}
    steps:
      - action: blackhole
        ttl_seconds: 60
";
        let mut settings = app_settings();
        settings.blackhole.enabled = true;
        settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
        settings.blackhole.detector_sources = vec!["fastnetmon".into()];
        let mut report_scopes = Vec::new();
        for (id, ports) in [("choice-zero", vec![0u16]), ("choice-none", vec![])] {
            let (app, _repo, _speaker) = app_with(
                settings.clone(),
                Playbooks::from_yaml(BOOKS).unwrap(),
                test_inventory(),
            );
            let (status, answer) = call(
                &app,
                "POST",
                "/v1/events",
                Some(ban(id, "203.0.113.12", &ports)),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
            let rules = answer["rules"].as_array().unwrap();
            assert_eq!(rules.len(), 1, "{answer}");
            assert_eq!(rules[0]["outcome"], "created", "{answer}");
            assert_eq!(rules[0]["action_type"], "blackhole", "{answer}");
            assert_eq!(rules[0]["scope"]["dst_prefix"], "203.0.113.12/32");
            assert_eq!(rules[0]["scope"]["dst_ports"], json!([]));
            report_scopes.push(json!({
                "action_type": rules[0]["action_type"],
                "scope": rules[0]["scope"],
            }));
        }
        assert_eq!(report_scopes[0], report_scopes[1]);

        let (app, _repo, _speaker) = app_with(
            settings,
            Playbooks::from_yaml(BOOKS).unwrap(),
            test_inventory(),
        );
        let preview = async |ports: &[u16]| {
            call(
                &app,
                "POST",
                "/v1/events/preview",
                Some(json!({
                    "event": {
                        "source": "fastnetmon", "victim_ip": "203.0.113.12",
                        "vector": "udp_flood", "top_dst_ports": ports, "confidence": 0.9
                    },
                    "policy": {"kind": "loaded"}
                })),
            )
            .await
        };
        let mut preview_rules = Vec::new();
        for ports in [vec![0u16], vec![]] {
            let (status, answer) = preview(&ports).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!(answer["policy"]["status"], "selected", "{answer}");
            let rules = answer["policy"]["rules"].as_array().unwrap();
            assert_eq!(rules.len(), 1, "{answer}");
            assert_eq!(rules[0]["selection"]["playbook"], "fallback_blackhole");
            assert_eq!(rules[0]["action_type"], "blackhole", "{answer}");
            assert_eq!(rules[0]["check"], "passed", "{answer}");
            assert_eq!(rules[0]["match_criteria"]["dst_ports"], json!([]));
            preview_rules.push(rules[0].clone());
        }
        assert_eq!(preview_rules[0], preview_rules[1]);

        let (status, ported) = preview(&[53]).await;
        assert_eq!(status, StatusCode::OK, "{ported}");
        assert_eq!(
            ported["policy"]["rules"][0]["selection"]["playbook"],
            "ported_police"
        );
        assert_eq!(ported["policy"]["rules"][0]["action_type"], "police");
    }
}

mod anonymous_auth {
    use super::*;
    use argon2::{Argon2, PasswordHasher};
    use axum::Router;
    use axum_login::AuthnBackend;
    use prefixd::api::create_test_router_with_session_store;
    use prefixd::auth::{AuthBackend, Credentials};
    use prefixd::domain::OperatorRole;
    use std::io::Write;
    use std::sync::Mutex;
    use tower_sessions::{MemoryStore, SessionStore, session::Id};
    use tracing::instrument::WithSubscriber;

    const PASSWORD: &str = "anonymous-transition-password";
    const SESSION_TOKEN: &str = "prefixd_sessioncontroltokenAAAAAAAAAAAAAAAAAAAAAAAA";

    fn router<S: SessionStore + Clone>(
        mode: AuthMode,
        repo: Arc<MockRepository>,
        store: S,
    ) -> Router {
        let mut settings = test_settings();
        settings.http.auth.mode = mode;
        // Sessions and an operator token share credentials mode.
        if mode == AuthMode::Credentials {
            repo.insert_token(SESSION_TOKEN, "session-control", TokenScope::Operator, None);
        }
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo,
            Arc::new(MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        create_test_router_with_session_store(state, store)
    }

    async fn operator(repo: &MockRepository, username: &str) -> prefixd::domain::Operator {
        let salt = b"anonymous-auth-test";
        let hash = Argon2::default()
            .hash_password_with_salt(PASSWORD.as_bytes(), salt)
            .unwrap()
            .to_string();
        repo.create_operator(
            username,
            &hash,
            OperatorRole::Admin,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap()
    }

    async fn viewer(repo: &MockRepository, username: &str) -> prefixd::domain::Operator {
        let salt = b"anonymous-auth-test";
        let hash = Argon2::default()
            .hash_password_with_salt(PASSWORD.as_bytes(), salt)
            .unwrap()
            .to_string();
        repo.create_operator(
            username,
            &hash,
            OperatorRole::Viewer,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap()
    }

    async fn request(
        app: &Router,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> axum::response::Response {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        let body = match body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn login(app: &Router, username: &str) -> String {
        let response = request(
            app,
            "POST",
            "/v1/auth/login",
            None,
            Some(serde_json::json!({"username":username,"password":PASSWORD})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }

    mod credential_boundaries {
        use super::*;

        async fn public_body(
            response: axum::response::Response,
            expected: StatusCode,
            secrets: &[&str],
        ) -> String {
            assert_eq!(response.status(), expected);
            let body = axum::body::to_bytes(response.into_body(), 16_384)
                .await
                .unwrap();
            let text = String::from_utf8(body.to_vec()).unwrap();
            for secret in ["password_hash", "$argon2"]
                .into_iter()
                .chain(secrets.iter().copied())
            {
                assert!(
                    !text.contains(secret),
                    "credential response exposes a secret"
                );
            }
            text
        }

        #[tokio::test]
        async fn create_checks_username_bytes_ascii_policy_and_roles() {
            let repo = Arc::new(MockRepository::new());
            let admin = operator(&repo, "credential-create-admin").await;
            let app = router(AuthMode::Credentials, repo.clone(), MemoryStore::default());
            let cookie = login(&app, &admin.username).await;
            for (username, role, accepted) in [
                ("C".repeat(64), "operator", true),
                ("C".repeat(65), "operator", false),
                ("Az_09-".into(), "admin", true),
                ("credential-viewer".into(), "viewer", true),
                ("".into(), "operator", false),
                ("bad space".into(), "operator", false),
                ("bad/slash".into(), "operator", false),
                ("bad.dot".into(), "operator", false),
                ("badé".into(), "operator", false),
                ("bad\0name".into(), "operator", false),
                ("unknown-role".into(), "owner", false),
                ("empty-role".into(), "", false),
            ] {
                let response = request(
                    &app,
                    "POST",
                    "/v1/operators",
                    Some(&cookie),
                    Some(serde_json::json!({"username":username,"password":PASSWORD,"role":role})),
                )
                .await;
                let body = public_body(
                    response,
                    if accepted {
                        StatusCode::CREATED
                    } else {
                        StatusCode::BAD_REQUEST
                    },
                    &[PASSWORD, admin.password_hash.expose_secret()],
                )
                .await;
                let stored = repo.get_operator_by_username(&username).await.unwrap();
                assert_eq!(stored.is_some(), accepted);
                if let Some(stored) = stored {
                    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(json.as_object().unwrap().len(), 6);
                    assert_eq!(json["operator_id"], stored.operator_id.to_string());
                    assert_eq!(json["username"], username);
                    assert_eq!(json["role"], role);
                    assert_eq!(json["created_by"], admin.username);
                    assert!(json["last_login_at"].is_null());
                    assert!(!body.contains(stored.password_hash.expose_secret()));
                }
            }
        }

        #[tokio::test]
        async fn create_password_boundaries_count_bytes_including_utf8() {
            let repo = Arc::new(MockRepository::new());
            let admin = operator(&repo, "credential-password-admin").await;
            let app = router(AuthMode::Credentials, repo.clone(), MemoryStore::default());
            let cookie = login(&app, &admin.username).await;
            for (index, (password, bytes, accepted)) in [
                ("Ab7!xyz".into(), 7, false),
                ("Ab8!wxyz".into(), 8, true),
                ("C9!".repeat(85) + "X", 256, true),
                ("C9!".repeat(85) + "XY", 257, false),
                ("é".repeat(3) + "!", 7, false),
                ("é".repeat(4), 8, true),
                ("é".repeat(128), 256, true),
                ("é".repeat(128) + "!", 257, false),
            ]
            .into_iter()
            .enumerate()
            {
                assert_eq!(password.len(), bytes);
                let username = format!("credential-create-byte-{index}");
                let response = request(&app, "POST", "/v1/operators", Some(&cookie), Some(
                    serde_json::json!({"username":username,"password":password,"role":"operator"})
                )).await;
                public_body(
                    response,
                    if accepted {
                        StatusCode::CREATED
                    } else {
                        StatusCode::BAD_REQUEST
                    },
                    &[&password, admin.password_hash.expose_secret()],
                )
                .await;
                let stored = repo.get_operator_by_username(&username).await.unwrap();
                assert_eq!(stored.is_some(), accepted);
                if let Some(stored) = stored {
                    let response = request(
                        &app,
                        "POST",
                        "/v1/auth/login",
                        None,
                        Some(serde_json::json!({"username":username,"password":password})),
                    )
                    .await;
                    let body = public_body(
                        response,
                        StatusCode::OK,
                        &[&password, stored.password_hash.expose_secret()],
                    )
                    .await;
                    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(
                        json,
                        serde_json::json!({
                            "operator_id":stored.operator_id,"username":username,"role":"operator"
                        })
                    );
                }
            }
        }

        #[tokio::test]
        async fn login_validates_username_policy_and_password_bytes_without_create_minimum() {
            let repo = Arc::new(MockRepository::new());
            let seed = operator(&repo, "credential-login-seed").await;
            let app = router(AuthMode::Credentials, repo.clone(), MemoryStore::default());
            for (username, accepted) in [
                ("L".repeat(64), true),
                ("L".repeat(65), false),
                ("Login_09-".into(), true),
                ("".into(), false),
                ("login space".into(), false),
                ("login/slash".into(), false),
                ("login.dot".into(), false),
                ("loginé".into(), false),
                ("login\0name".into(), false),
            ] {
                let stored = repo
                    .create_operator(
                        &username,
                        seed.password_hash.expose_secret(),
                        OperatorRole::Viewer,
                        None,
                        &prefixd::domain::AccessWriter::LocalCli,
                    )
                    .await
                    .unwrap();
                let response = request(
                    &app,
                    "POST",
                    "/v1/auth/login",
                    None,
                    Some(serde_json::json!({"username":username,"password":PASSWORD})),
                )
                .await;
                let body = public_body(
                    response,
                    if accepted {
                        StatusCode::OK
                    } else {
                        StatusCode::BAD_REQUEST
                    },
                    &[PASSWORD, seed.password_hash.expose_secret()],
                )
                .await;
                if accepted {
                    assert_eq!(
                        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                        serde_json::json!({
                            "operator_id":stored.operator_id,"username":username,"role":"viewer"
                        })
                    );
                }
                assert_eq!(
                    repo.get_operator_by_id(stored.operator_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .password_hash,
                    stored.password_hash
                );
            }
            let salt = b"credential-boundary-test";
            for (index, (password, bytes, accepted)) in [
                (String::new(), 0, false),
                ("!".into(), 1, true),
                ("Ab7!xyz".into(), 7, true),
                ("L8!".repeat(85) + "X", 256, true),
                ("L8!".repeat(85) + "XY", 257, false),
                ("é".repeat(3) + "!", 7, true),
                ("é".repeat(128), 256, true),
                ("é".repeat(128) + "!", 257, false),
            ]
            .into_iter()
            .enumerate()
            {
                assert_eq!(password.len(), bytes);
                let hash = Argon2::default()
                    .hash_password_with_salt(password.as_bytes(), salt)
                    .unwrap()
                    .to_string();
                let username = format!("credential-login-byte-{index}");
                let stored = repo
                    .create_operator(
                        &username,
                        &hash,
                        OperatorRole::Viewer,
                        None,
                        &prefixd::domain::AccessWriter::LocalCli,
                    )
                    .await
                    .unwrap();
                let response = request(
                    &app,
                    "POST",
                    "/v1/auth/login",
                    None,
                    Some(serde_json::json!({"username":username,"password":password})),
                )
                .await;
                // Exact successful fields exclude plaintext even for the one-byte password.
                let mut secrets = vec![hash.as_str()];
                if bytes > 1 {
                    secrets.push(password.as_str());
                }
                let body = public_body(
                    response,
                    if accepted {
                        StatusCode::OK
                    } else {
                        StatusCode::BAD_REQUEST
                    },
                    &secrets,
                )
                .await;
                if accepted {
                    assert_eq!(
                        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                        serde_json::json!({
                            "operator_id":stored.operator_id,"username":username,"role":"viewer"
                        })
                    );
                }
                assert_eq!(
                    repo.get_operator_by_id(stored.operator_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .password_hash
                        .expose_secret(),
                    hash
                );
            }
        }

        #[tokio::test]
        async fn operator_management_requires_admin_and_prevents_self_deletion() {
            let repo = Arc::new(MockRepository::new());
            let admin = operator(&repo, "credential-management-admin").await;
            let app = router(AuthMode::Credentials, repo.clone(), MemoryStore::default());
            let admin_cookie = login(&app, &admin.username).await;
            let mut callers = vec![(None, StatusCode::UNAUTHORIZED)];
            for (username, role) in [
                ("credential-management-operator", OperatorRole::Operator),
                ("credential-management-viewer", OperatorRole::Viewer),
            ] {
                repo.create_operator(
                    username,
                    admin.password_hash.expose_secret(),
                    role,
                    None,
                    &prefixd::domain::AccessWriter::LocalCli,
                )
                .await
                .unwrap();
                callers.push((Some(login(&app, username).await), StatusCode::FORBIDDEN));
            }
            for (cookie, status) in callers {
                let response = request(&app, "POST", "/v1/operators", cookie.as_deref(), Some(
                    serde_json::json!({"username":"credential-denied-create","password":PASSWORD,"role":"admin"})
                )).await;
                public_body(
                    response,
                    status,
                    &[PASSWORD, admin.password_hash.expose_secret()],
                )
                .await;
                assert!(
                    repo.get_operator_by_username("credential-denied-create")
                        .await
                        .unwrap()
                        .is_none()
                );
                let response = request(
                    &app,
                    "DELETE",
                    &format!("/v1/operators/{}", admin.operator_id),
                    cookie.as_deref(),
                    None,
                )
                .await;
                public_body(response, status, &[admin.password_hash.expose_secret()]).await;
                let response = request(&app, "PUT", &format!("/v1/operators/{}/password", admin.operator_id), cookie.as_deref(), Some(
                    serde_json::json!({"current_password":PASSWORD,"new_password":"denied-password-marker"})
                )).await;
                public_body(
                    response,
                    status,
                    &[
                        PASSWORD,
                        "denied-password-marker",
                        admin.password_hash.expose_secret(),
                    ],
                )
                .await;
                assert_eq!(
                    repo.get_operator_by_id(admin.operator_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .password_hash,
                    admin.password_hash
                );
            }
            let response = request(
                &app,
                "DELETE",
                &format!("/v1/operators/{}", admin.operator_id),
                Some(&admin_cookie),
                None,
            )
            .await;
            public_body(
                response,
                StatusCode::BAD_REQUEST,
                &[admin.password_hash.expose_secret()],
            )
            .await;
            login(&app, &admin.username).await;
            let target = repo
                .get_operator_by_username("credential-management-viewer")
                .await
                .unwrap()
                .unwrap();
            let response = request(
                &app,
                "DELETE",
                &format!("/v1/operators/{}", target.operator_id),
                Some(&admin_cookie),
                None,
            )
            .await;
            assert!(
                public_body(
                    response,
                    StatusCode::NO_CONTENT,
                    &[target.password_hash.expose_secret()]
                )
                .await
                .is_empty()
            );
            assert!(
                repo.get_operator_by_id(target.operator_id)
                    .await
                    .unwrap()
                    .is_none()
            );
            let response = request(
                &app,
                "DELETE",
                &format!("/v1/operators/{}", target.operator_id),
                Some(&admin_cookie),
                None,
            )
            .await;
            public_body(
                response,
                StatusCode::NOT_FOUND,
                &[target.password_hash.expose_secret()],
            )
            .await;
        }

        #[tokio::test]
        async fn self_password_changes_require_current_even_for_admin_and_preserve_rejections() {
            let repo = Arc::new(MockRepository::new());
            let seed = operator(&repo, "credential-self-seed").await;
            let app = router(AuthMode::Credentials, repo.clone(), MemoryStore::default());
            for (username, role) in [
                ("credential-self-viewer", OperatorRole::Viewer),
                ("credential-self-admin", OperatorRole::Admin),
            ] {
                let target = repo
                    .create_operator(
                        username,
                        seed.password_hash.expose_secret(),
                        role.clone(),
                        None,
                        &prefixd::domain::AccessWriter::LocalCli,
                    )
                    .await
                    .unwrap();
                let cookie = login(&app, username).await;
                let path = format!("/v1/operators/{}/password", target.operator_id);
                for (current, new) in [
                    (None, "self-change-marker".to_string()),
                    (Some(""), "self-change-marker".to_string()),
                    (
                        Some("wrong-current-marker"),
                        "self-change-marker".to_string(),
                    ),
                    (Some(PASSWORD), "Ab7!xyz".to_string()),
                    (Some(PASSWORD), "S9!".repeat(85) + "XY"),
                    (Some(PASSWORD), "é".repeat(3) + "!"),
                    (Some(PASSWORD), "é".repeat(128) + "!"),
                ] {
                    let mut body = serde_json::json!({"new_password":new});
                    if let Some(current) = current {
                        body["current_password"] = current.into();
                    }
                    let response = request(&app, "PUT", &path, Some(&cookie), Some(body)).await;
                    public_body(
                        response,
                        StatusCode::BAD_REQUEST,
                        &[
                            PASSWORD,
                            &new,
                            target.password_hash.expose_secret(),
                            "wrong-current-marker",
                        ],
                    )
                    .await;
                    assert_eq!(
                        repo.get_operator_by_id(target.operator_id)
                            .await
                            .unwrap()
                            .unwrap()
                            .password_hash,
                        target.password_hash
                    );
                    login(&app, username).await;
                }
                let new = "é".repeat(4);
                assert_eq!(new.len(), 8);
                let response = request(
                    &app,
                    "PUT",
                    &path,
                    Some(&cookie),
                    Some(serde_json::json!({
                        "current_password":PASSWORD,"new_password":new
                    })),
                )
                .await;
                assert!(
                    public_body(
                        response,
                        StatusCode::NO_CONTENT,
                        &[PASSWORD, &new, target.password_hash.expose_secret()]
                    )
                    .await
                    .is_empty()
                );
                let changed = repo
                    .get_operator_by_id(target.operator_id)
                    .await
                    .unwrap()
                    .unwrap();
                assert_ne!(changed.password_hash, target.password_hash);
                for (password, status) in [
                    (PASSWORD, StatusCode::UNAUTHORIZED),
                    (new.as_str(), StatusCode::OK),
                ] {
                    let response = request(
                        &app,
                        "POST",
                        "/v1/auth/login",
                        None,
                        Some(serde_json::json!({"username":username,"password":password})),
                    )
                    .await;
                    let body = public_body(
                        response,
                        status,
                        &[
                            PASSWORD,
                            &new,
                            target.password_hash.expose_secret(),
                            changed.password_hash.expose_secret(),
                        ],
                    )
                    .await;
                    if status == StatusCode::OK {
                        assert_eq!(
                            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                            serde_json::json!({
                                "operator_id":target.operator_id,"username":username,"role":role.to_string()
                            })
                        );
                    }
                }
                let response = request(&app, "GET", "/v1/auth/me", Some(&cookie), None).await;
                public_body(
                    response,
                    StatusCode::UNAUTHORIZED,
                    &[
                        target.password_hash.expose_secret(),
                        changed.password_hash.expose_secret(),
                    ],
                )
                .await;
            }
        }

        #[tokio::test]
        async fn other_user_password_changes_require_admin_and_missing_reset_is_not_found() {
            let repo = Arc::new(MockRepository::new());
            let admin = operator(&repo, "credential-reset-admin").await;
            let target = repo
                .create_operator(
                    "credential-reset-target",
                    admin.password_hash.expose_secret(),
                    OperatorRole::Operator,
                    None,
                    &prefixd::domain::AccessWriter::LocalCli,
                )
                .await
                .unwrap();
            let app = router(AuthMode::Credentials, repo.clone(), MemoryStore::default());
            let path = format!("/v1/operators/{}/password", target.operator_id);
            for (username, role) in [
                ("credential-foreign-viewer", OperatorRole::Viewer),
                ("credential-foreign-operator", OperatorRole::Operator),
            ] {
                repo.create_operator(
                    username,
                    admin.password_hash.expose_secret(),
                    role,
                    None,
                    &prefixd::domain::AccessWriter::LocalCli,
                )
                .await
                .unwrap();
                let cookie = login(&app, username).await;
                let response = request(&app, "PUT", &path, Some(&cookie), Some(
                    serde_json::json!({"current_password":PASSWORD,"new_password":"foreign-change-marker"})
                )).await;
                public_body(
                    response,
                    StatusCode::FORBIDDEN,
                    &[
                        PASSWORD,
                        "foreign-change-marker",
                        target.password_hash.expose_secret(),
                    ],
                )
                .await;
                assert_eq!(
                    repo.get_operator_by_id(target.operator_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .password_hash,
                    target.password_hash
                );
                login(&app, &target.username).await;
            }
            let new = "é".repeat(128);
            assert_eq!(new.len(), 256);
            let cookie = login(&app, &admin.username).await;
            let response = request(
                &app,
                "PUT",
                &path,
                Some(&cookie),
                Some(serde_json::json!({"new_password":new})),
            )
            .await;
            assert!(
                public_body(
                    response,
                    StatusCode::NO_CONTENT,
                    &[&new, target.password_hash.expose_secret()]
                )
                .await
                .is_empty()
            );
            let changed = repo
                .get_operator_by_id(target.operator_id)
                .await
                .unwrap()
                .unwrap();
            assert_ne!(changed.password_hash, target.password_hash);
            for (password, status) in [
                (PASSWORD, StatusCode::UNAUTHORIZED),
                (new.as_str(), StatusCode::OK),
            ] {
                let response = request(
                    &app,
                    "POST",
                    "/v1/auth/login",
                    None,
                    Some(serde_json::json!({"username":target.username,"password":password})),
                )
                .await;
                public_body(
                    response,
                    status,
                    &[
                        PASSWORD,
                        &new,
                        target.password_hash.expose_secret(),
                        changed.password_hash.expose_secret(),
                    ],
                )
                .await;
            }
            let response = request(
                &app,
                "PUT",
                &format!("/v1/operators/{}/password", uuid::Uuid::new_v4()),
                Some(&cookie),
                Some(serde_json::json!({"new_password":"missing-reset-marker"})),
            )
            .await;
            public_body(
                response,
                StatusCode::NOT_FOUND,
                &[
                    "missing-reset-marker",
                    changed.password_hash.expose_secret(),
                ],
            )
            .await;
            assert_eq!(
                repo.get_operator_by_id(target.operator_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .password_hash,
                changed.password_hash
            );
            assert_eq!(
                repo.get_operator_by_id(admin.operator_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .password_hash,
                admin.password_hash
            );
        }
    }

    #[derive(Clone, Default)]
    struct TraceOutput(Arc<Mutex<Vec<u8>>>);

    impl Write for TraceOutput {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TraceOutput {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl TraceOutput {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
        fn clear(&self) {
            self.0.lock().unwrap().clear();
        }
        fn subscriber(&self) -> tracing::Dispatch {
            log_capture::dispatch(
                tracing_subscriber::fmt()
                    .json()
                    .without_time()
                    .with_max_level(tracing::Level::DEBUG)
                    .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
                    .with_writer(self.clone())
                    .finish(),
            )
        }
    }

    #[test]
    fn uninstrumented_callsite_registration_preserves_capture() {
        const USER_ID: &str = "00000000-0000-4000-8000-000000000001";
        fn emit() {
            let span = tracing::info_span!("registration_control", user.id = tracing::field::Empty);
            span.record("user.id", USER_ID);
        }

        let output = TraceOutput::default();
        let dispatch = output.subscriber();
        let (registered, first_registration) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            assert!(tracing::dispatcher::get_default(|dispatch| {
                dispatch
                    .downcast_ref::<tracing::subscriber::NoSubscriber>()
                    .is_some()
            }));
            emit();
            registered.send(()).unwrap();
        });
        first_registration
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        worker.join().unwrap();
        assert!(output.text().is_empty());

        tracing::dispatcher::with_default(&dispatch, emit);
        assert!(
            output.text().contains(USER_ID),
            "registered synthetic span must retain captured user.id; output={}",
            output.text()
        );
        println!("uninstrumented registration followed by exact UUID capture passed");
    }

    #[tokio::test]
    async fn retained_credentials_are_anonymous_until_logout_deletes_the_shared_session() {
        let repo = Arc::new(MockRepository::new());
        let operator = operator(&repo, "mode-transition").await;
        let store = MemoryStore::default();
        let credentials = router(AuthMode::Credentials, repo.clone(), store.clone());
        let anonymous = router(AuthMode::None, repo.clone(), store.clone());
        let cookie = login(&credentials, &operator.username).await;
        let id: Id = cookie.split_once('=').unwrap().1.parse().unwrap();
        assert!(store.load(&id).await.unwrap().is_some());

        let output = TraceOutput::default();
        let dispatch = output.subscriber();
        let response = request(&credentials, "GET", "/v1/auth/me", Some(&cookie), None)
            .with_subscriber(dispatch.clone())
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["username"],
            operator.username
        );
        assert!(
            output.text().contains(&operator.operator_id.to_string()),
            "credential request must prove tracing capture is active"
        );
        output.clear();

        let response = request(&anonymous, "GET", "/v1/auth/me", Some(&cookie), None)
            .with_subscriber(dispatch.clone())
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key("set-cookie"));
        assert!(
            !output.text().contains(&operator.operator_id.to_string()),
            "anonymous requests must not record retained user.id"
        );
        // A mode change ignores the named session; explicit logout still owns deletion.
        assert!(store.load(&id).await.unwrap().is_some());

        let response = request(&anonymous, "POST", "/v1/mitigations", Some(&cookie), Some(serde_json::json!({
            "operator_id":"forged-admin", "reason":"anonymous intent", "victim_ip":"203.0.113.10",
            "protocol":"udp", "dst_ports":[53], "action":"discard", "ttl_seconds":120
        })))
            .with_subscriber(dispatch.clone())
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let mitigation_id =
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["mitigation_id"]
                .as_str()
                .unwrap()
                .to_owned();
        let response = request(
            &anonymous,
            "POST",
            &format!("/v1/mitigations/{mitigation_id}/withdraw"),
            Some(&cookie),
            Some(serde_json::json!({
                "operator_id":"forged-admin", "reason":"anonymous withdrawal"
            })),
        )
        .with_subscriber(dispatch.clone())
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let audit = repo
            .list_audit(&prefixd::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let withdrawals: Vec<_> = audit
            .iter()
            .filter(|entry| entry.action == "withdraw")
            .collect();
        assert_eq!(withdrawals.len(), 1);
        assert_eq!(withdrawals[0].actor_id.as_deref(), Some("anonymous"));
        assert_eq!(
            withdrawals[0].details["reason"],
            "anonymous: anonymous withdrawal"
        );
        assert!(!output.text().contains(&operator.operator_id.to_string()));
        assert!(!output.text().contains("forged-admin"));

        let response = request(&anonymous, "POST", "/v1/auth/logout", Some(&cookie), None)
            .with_subscriber(dispatch)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let removal = response.headers()["set-cookie"].to_str().unwrap();
        let cookie_name = cookie.split_once('=').unwrap().0;
        assert!(
            removal.starts_with(&format!("{cookie_name}=;")),
            "{removal}"
        );
        assert!(
            store.load(&id).await.unwrap().is_none(),
            "logout must delete the shared record, not just expire a browser cookie"
        );
        assert_eq!(
            request(&credentials, "GET", "/v1/auth/me", Some(&cookie), None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(!output.text().contains(&operator.operator_id.to_string()));
    }

    #[tokio::test]
    async fn anonymous_login_is_forbidden_before_validation_or_throttling() {
        let repo = Arc::new(MockRepository::new());
        let operator = operator(&repo, "disabled-login").await;
        let store = MemoryStore::default();
        let anonymous = router(AuthMode::None, repo.clone(), store.clone());
        for password in ["", "wrong", PASSWORD, "wrong", "wrong", "wrong", "wrong"] {
            let response = request(
                &anonymous,
                "POST",
                "/v1/auth/login",
                None,
                Some(serde_json::json!({
                    "username":operator.username,"password":password
                })),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(!response.headers().contains_key("set-cookie"));
        }
        assert!(
            repo.get_operator_by_id(operator.operator_id)
                .await
                .unwrap()
                .unwrap()
                .last_login_at
                .is_none()
        );
        let backend = AuthBackend::new(repo.clone(), AuthMode::None);
        assert!(
            backend
                .get_user(&prefixd::auth::SessionId::Local(operator.operator_id))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .authenticate(Credentials {
                    username: operator.username.clone(),
                    password: PASSWORD.into()
                })
                .await
                .unwrap()
                .is_none()
        );
        // Disabled-mode attempts must not exhaust the same username's real login throttle.
        let credentials = router(AuthMode::Credentials, repo, store);
        let cookie = login(&credentials, &operator.username).await;
        assert_eq!(
            request(&credentials, "GET", "/v1/auth/me", Some(&cookie), None)
                .await
                .status(),
            StatusCode::OK
        );
    }

    /// Builds the store error a failing delete returns.
    type StoreFailure = fn(String) -> tower_sessions::session_store::Error;

    /// A memory store whose deletes fail with the chosen error once `failing` is set.
    #[derive(Debug, Clone, Default)]
    struct FailingDelete {
        inner: MemoryStore,
        failing: Arc<Mutex<Option<StoreFailure>>>,
    }

    #[async_trait::async_trait]
    impl SessionStore for FailingDelete {
        async fn save(
            &self,
            record: &tower_sessions::session::Record,
        ) -> tower_sessions::session_store::Result<()> {
            self.inner.save(record).await
        }
        async fn load(
            &self,
            id: &Id,
        ) -> tower_sessions::session_store::Result<Option<tower_sessions::session::Record>>
        {
            self.inner.load(id).await
        }
        async fn delete(&self, id: &Id) -> tower_sessions::session_store::Result<()> {
            let failing = *self.failing.lock().unwrap();
            match failing {
                Some(error) => Err(error("secret-store-detail".into())),
                None => self.inner.delete(id).await,
            }
        }
    }

    /// A logout whose session delete fails must not answer 200: the session
    /// still works. An unavailable store is 503, anything else 500, and the
    /// store's error text stays out of the response.
    #[tokio::test]
    async fn logout_reports_a_failed_session_delete() {
        use tower_sessions::session_store::Error;
        let cases: [(StoreFailure, StatusCode, &str); 2] = [
            (
                Error::Backend,
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_unavailable",
            ),
            (
                Error::Encode,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
            ),
        ];
        for (error, status, code) in cases {
            let repo = Arc::new(MockRepository::new());
            let operator = operator(&repo, "logout-failure").await;
            let store = FailingDelete::default();
            let app = router(AuthMode::Credentials, repo, store.clone());
            let cookie = login(&app, &operator.username).await;
            let id: Id = cookie.split_once('=').unwrap().1.parse().unwrap();

            *store.failing.lock().unwrap() = Some(error);
            let response = request(&app, "POST", "/v1/auth/logout", Some(&cookie), None).await;
            assert_eq!(response.status(), status);
            assert!(response.headers().get("set-cookie").is_none());
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert!(!String::from_utf8_lossy(&body).contains("secret"));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["code"],
                code
            );
            assert!(store.load(&id).await.unwrap().is_some());
            assert_eq!(
                request(&app, "GET", "/v1/auth/me", Some(&cookie), None)
                    .await
                    .status(),
                StatusCode::OK
            );

            // The retry succeeds once the store recovers.
            *store.failing.lock().unwrap() = None;
            assert_eq!(
                request(&app, "POST", "/v1/auth/logout", Some(&cookie), None)
                    .await
                    .status(),
                StatusCode::OK
            );
            assert!(store.load(&id).await.unwrap().is_none());
        }
    }

    /// With no session there is nothing to delete, so logout answers 200 even
    /// while the store would fail. The route has no mode branch; mTLS needs a
    /// TLS listener this router helper does not build.
    #[tokio::test]
    async fn logout_without_a_session_succeeds_in_every_mode() {
        for mode in [AuthMode::None, AuthMode::Credentials] {
            let store = FailingDelete::default();
            *store.failing.lock().unwrap() = Some(tower_sessions::session_store::Error::Backend);
            let app = router(mode, Arc::new(MockRepository::new()), store);
            assert_eq!(
                request(&app, "POST", "/v1/auth/logout", None, None)
                    .await
                    .status(),
                StatusCode::OK,
                "{mode:?}"
            );
        }
    }

    #[tokio::test]
    async fn credential_sessions_keep_named_identity_and_logout() {
        for (mode, username) in [(AuthMode::Credentials, "credentials-control")] {
            let repo = Arc::new(MockRepository::new());
            let operator = operator(&repo, username).await;
            let store = MemoryStore::default();
            let app = router(mode, repo, store.clone());
            assert_eq!(
                request(&app, "GET", "/v1/auth/me", None, None)
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            let cookie = login(&app, username).await;
            let id: Id = cookie.split_once('=').unwrap().1.parse().unwrap();
            let response = request(&app, "GET", "/v1/auth/me", Some(&cookie), None).await;
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["operator_id"],
                operator.operator_id.to_string()
            );
            assert_eq!(
                request(&app, "GET", "/v1/mitigations", Some(&cookie), None)
                    .await
                    .status(),
                StatusCode::OK
            );
            assert_eq!(
                request(&app, "POST", "/v1/auth/logout", Some(&cookie), None)
                    .await
                    .status(),
                StatusCode::OK
            );
            assert!(store.load(&id).await.unwrap().is_none());
            assert_eq!(
                request(&app, "GET", "/v1/auth/me", Some(&cookie), None)
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
    }

    #[tokio::test]
    async fn account_actions_audit_and_fail_without_change() {
        use prefixd::db::RepositoryTrait;

        let repo = Arc::new(MockRepository::new());
        let admin = operator(&repo, "audit-admin").await;
        let app = router(AuthMode::Credentials, repo.clone(), MemoryStore::default());
        let admin_cookie = login(&app, &admin.username).await;
        let admin_session = admin_cookie.split_once('=').unwrap().1.to_owned();
        let me = request(&app, "GET", "/v1/auth/me", Some(&admin_cookie), None).await;
        let body = axum::body::to_bytes(me.into_body(), 16_384).await.unwrap();
        let actor = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["username"]
            .as_str()
            .unwrap()
            .to_owned();

        let create_password = "create-password-canary-mock";
        let username = format!("audit-target-{}", uuid::Uuid::new_v4().simple());
        let response = request(
            &app,
            "POST",
            "/v1/operators",
            Some(&admin_cookie),
            Some(serde_json::json!({
                "username": username,
                "password": create_password,
                "role": "viewer"
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), 16_384)
            .await
            .unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let target_id = created["operator_id"].as_str().unwrap().to_owned();
        let target_uuid = uuid::Uuid::parse_str(&target_id).unwrap();
        let created_hash = repo
            .get_operator_by_id(target_uuid)
            .await
            .unwrap()
            .unwrap()
            .password_hash
            .expose_secret()
            .to_owned();

        let self_password = "self-change-canary-mock";
        let login = request(
            &app,
            "POST",
            "/v1/auth/login",
            None,
            Some(serde_json::json!({"username": username, "password": create_password})),
        )
        .await;
        assert_eq!(login.status(), StatusCode::OK);
        let target_cookie = login.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let target_session = target_cookie.split_once('=').unwrap().1.to_owned();
        let response = request(
            &app,
            "PUT",
            &format!("/v1/operators/{target_id}/password"),
            Some(&target_cookie),
            Some(serde_json::json!({
                "current_password": create_password,
                "new_password": self_password
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let changed_hash = repo
            .get_operator_by_id(target_uuid)
            .await
            .unwrap()
            .unwrap()
            .password_hash
            .expose_secret()
            .to_owned();

        let reset_username = format!("audit-reset-{}", uuid::Uuid::new_v4().simple());
        let reset_old = "reset-old-canary-mock";
        let reset_new = "reset-new-canary-mock";
        let response = request(
            &app,
            "POST",
            "/v1/operators",
            Some(&admin_cookie),
            Some(serde_json::json!({
                "username": reset_username,
                "password": reset_old,
                "role": "operator"
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), 16_384)
            .await
            .unwrap();
        let reset: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let reset_id = reset["operator_id"].as_str().unwrap().to_owned();
        let reset_uuid = uuid::Uuid::parse_str(&reset_id).unwrap();
        let reset_old_hash = repo
            .get_operator_by_id(reset_uuid)
            .await
            .unwrap()
            .unwrap()
            .password_hash
            .expose_secret()
            .to_owned();
        let response = request(
            &app,
            "PUT",
            &format!("/v1/operators/{reset_id}/password"),
            Some(&admin_cookie),
            Some(serde_json::json!({"new_password": reset_new})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let reset_hash = repo
            .get_operator_by_id(reset_uuid)
            .await
            .unwrap()
            .unwrap()
            .password_hash
            .expose_secret()
            .to_owned();
        let response = request(
            &app,
            "DELETE",
            &format!("/v1/operators/{reset_id}"),
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = request(&app, "GET", "/v1/audit", Some(&admin_cookie), None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1_048_576)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        let entries = json["entries"].as_array().unwrap();
        let find = |action: &str, target: &str| {
            let matches: Vec<_> = entries
                .iter()
                .filter(|entry| entry["action"] == action && entry["target_id"] == target)
                .collect();
            assert_eq!(matches.len(), 1, "{action} {target}: {entries:?}");
            matches[0]
        };
        let create = find("operator.create", &target_id);
        assert_eq!(create["actor_type"], "operator");
        assert_eq!(create["actor_id"], actor);
        assert_eq!(create["target_type"], "operator");
        assert_eq!(create["details"]["username"], username);
        assert_eq!(create["details"]["role"], "viewer");
        let self_change = find("operator.password_change", &target_id);
        assert_eq!(self_change["actor_id"], username);
        assert_eq!(self_change["details"]["username"], username);
        assert_eq!(self_change["details"]["self"], true);
        let reset_change = find("operator.password_change", &reset_id);
        assert_eq!(reset_change["actor_id"], actor);
        assert_eq!(reset_change["details"]["username"], reset_username);
        assert_eq!(reset_change["details"]["self"], false);
        let deleted = find("operator.delete", &reset_id);
        assert_eq!(deleted["actor_id"], actor);
        assert_eq!(deleted["details"]["username"], reset_username);
        assert_eq!(deleted["details"]["role"], "operator");
        for secret in [
            create_password,
            self_password,
            reset_old,
            reset_new,
            created_hash.as_str(),
            changed_hash.as_str(),
            reset_old_hash.as_str(),
            reset_hash.as_str(),
            admin_session.as_str(),
            target_session.as_str(),
            "$argon2",
        ] {
            assert!(!text.contains(secret), "audit leaked {secret}");
        }

        repo.fail_account_audit
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let error = repo
            .create_operator(
                "audit-fail-create",
                "hash",
                OperatorRole::Viewer,
                None,
                &prefixd::domain::AccessWriter::LocalCli,
            )
            .await;
        assert!(error.is_err());
        assert!(
            repo.get_operator_by_username("audit-fail-create")
                .await
                .unwrap()
                .is_none()
        );
        let live = repo.get_operator_by_id(target_uuid).await.unwrap().unwrap();
        let session = prefixd::domain::ActingSession::Local {
            operator_id: live.operator_id,
            password_hash: live.password_hash.clone(),
        };
        let error = repo
            .update_operator_password(live.operator_id, "advance", &session)
            .await;
        assert!(error.is_err());
        assert_eq!(
            repo.get_operator_by_id(target_uuid)
                .await
                .unwrap()
                .unwrap()
                .password_hash
                .expose_secret(),
            changed_hash
        );
        let error = repo.delete_operator(target_uuid, "admin").await;
        assert!(error.is_err());
        assert!(
            repo.get_operator_by_id(target_uuid)
                .await
                .unwrap()
                .is_some()
        );
        repo.fail_account_audit
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// The throttle is per username and per process, and these tests share a
    /// process.
    fn unique(prefix: &str) -> String {
        format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
    }

    async fn sign_in(app: &Router, username: &str, password: &str) -> axum::response::Response {
        request(
            app,
            "POST",
            "/v1/auth/login",
            None,
            Some(serde_json::json!({"username":username,"password":password})),
        )
        .await
    }

    /// Five failed sign-ins are refused with 401. From the sixth attempt the
    /// throttle answers 429 before any password check, so even the right
    /// password sets no cookie and records no sign-in. A successful sign-in
    /// clears the count, and the count is kept per username.
    #[tokio::test]
    async fn local_login_throttle_blocks_and_success_clears_it() {
        assert!(test_settings().http.auth.oidc.is_none());
        let repo = Arc::new(MockRepository::new());
        let app = router(AuthMode::Credentials, repo.clone(), MemoryStore::default());
        let attempt = async |username: &str, password: &str, status: StatusCode| {
            let response = sign_in(&app, username, password).await;
            assert_eq!(response.status(), status, "{username}");
            assert_eq!(
                response.headers().contains_key("set-cookie"),
                status == StatusCode::OK,
                "{username}"
            );
        };

        let blocked = operator(&repo, &unique("throttle-blocked")).await;
        for _ in 0..5 {
            attempt(&blocked.username, "wrong", StatusCode::UNAUTHORIZED).await;
        }
        attempt(&blocked.username, "wrong", StatusCode::TOO_MANY_REQUESTS).await;
        attempt(&blocked.username, PASSWORD, StatusCode::TOO_MANY_REQUESTS).await;
        let stored = repo.get_operator_by_id(blocked.operator_id).await.unwrap();
        assert!(stored.unwrap().last_login_at.is_none());

        // Another account signs in while the first is throttled.
        let other = operator(&repo, &unique("throttle-other")).await;
        attempt(&other.username, PASSWORD, StatusCode::OK).await;

        let cleared = operator(&repo, &unique("throttle-cleared")).await;
        for _ in 0..4 {
            attempt(&cleared.username, "wrong", StatusCode::UNAUTHORIZED).await;
        }
        attempt(&cleared.username, PASSWORD, StatusCode::OK).await;
        for _ in 0..5 {
            attempt(&cleared.username, "wrong", StatusCode::UNAUTHORIZED).await;
        }
        attempt(&cleared.username, "wrong", StatusCode::TOO_MANY_REQUESTS).await;
        attempt(&blocked.username, PASSWORD, StatusCode::TOO_MANY_REQUESTS).await;
    }

    /// A password change ends every session of that account, not only the one
    /// that made it, and leaves other accounts signed in.
    #[tokio::test]
    async fn password_change_ends_every_session_of_the_account() {
        assert!(test_settings().http.auth.oidc.is_none());
        let repo = Arc::new(MockRepository::new());
        let store = MemoryStore::default();
        let app = router(AuthMode::Credentials, repo.clone(), store.clone());
        let target = viewer(&repo, &unique("password-change")).await;
        let bystander = viewer(&repo, &unique("password-bystander")).await;
        let me = async |cookie: &str| {
            request(&app, "GET", "/v1/auth/me", Some(cookie), None)
                .await
                .status()
        };
        let id = |cookie: &str| -> Id { cookie.split_once('=').unwrap().1.parse().unwrap() };

        let first = login(&app, &target.username).await;
        let second = login(&app, &target.username).await;
        let other = login(&app, &bystander.username).await;
        assert_ne!(first, second);
        for cookie in [&first, &second, &other] {
            assert_eq!(me(cookie).await, StatusCode::OK);
            assert!(store.load(&id(cookie)).await.unwrap().is_some());
        }

        let new = "second-session-new-password";
        let response = request(
            &app,
            "PUT",
            &format!("/v1/operators/{}/password", target.operator_id),
            Some(&first),
            Some(serde_json::json!({"current_password":PASSWORD,"new_password":new})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        for cookie in [&second, &first] {
            assert_eq!(me(cookie).await, StatusCode::UNAUTHORIZED);
            assert!(store.load(&id(cookie)).await.unwrap().is_none());
        }
        assert_eq!(me(&other).await, StatusCode::OK);
        for (password, status) in [(PASSWORD, StatusCode::UNAUTHORIZED), (new, StatusCode::OK)] {
            let response = sign_in(&app, &target.username, password).await;
            assert_eq!(response.status(), status);
        }
    }

    async fn websocket_status(
        app: Router,
        cookie: Option<&str>,
        dispatch: tracing::Dispatch,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // axum spawns connection tasks; attach the subscriber inside each request.
        let app = app.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                next.run(request).with_subscriber(dispatch.clone())
            },
        ));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let cookie = cookie.map(|value| format!("Cookie: {value}\r\n")).unwrap_or_default();
            stream.write_all(format!("GET /v1/ws/feed HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{cookie}\r\n").as_bytes()).await.unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                let byte = stream.read_u8().await.unwrap();
                bytes.push(byte);
                assert!(bytes.len() < 16_384, "bounded handshake headers");
            }
            String::from_utf8(bytes).unwrap()
        }).await;
        server.abort();
        let _ = server.await;
        result.unwrap()
    }

    #[tokio::test]
    async fn websocket_uses_anonymous_identity_for_a_retained_named_cookie() {
        let repo = Arc::new(MockRepository::new());
        let operator = operator(&repo, "websocket-control").await;
        let store = MemoryStore::default();
        let credentials = router(AuthMode::Credentials, repo.clone(), store.clone());
        let cookie = login(&credentials, &operator.username).await;
        let named_output = TraceOutput::default();
        let named_dispatch = named_output.subscriber();
        assert!(
            websocket_status(credentials.clone(), None, named_dispatch.clone())
                .await
                .starts_with("HTTP/1.1 401")
        );
        assert!(
            websocket_status(credentials, Some(&cookie), named_dispatch)
                .await
                .starts_with("HTTP/1.1 101")
        );
        assert!(
            named_output.text().contains("websocket-control"),
            "named WebSocket positive control"
        );
        let output = TraceOutput::default();
        let dispatch = output.subscriber();
        let anonymous = router(AuthMode::None, repo, store);
        assert!(
            websocket_status(anonymous.clone(), Some(&cookie), dispatch.clone())
                .await
                .starts_with("HTTP/1.1 101")
        );
        assert!(
            websocket_status(anonymous, None, dispatch)
                .await
                .starts_with("HTTP/1.1 101")
        );
        let traces = output.text();
        assert!(traces.contains("WebSocket connection established"));
        assert!(traces.contains("\"username\":\"anonymous\""));
        assert!(!traces.contains(&operator.username));
        assert!(!traces.contains(&operator.operator_id.to_string()));
    }

    #[tokio::test]
    async fn openapi_declares_disabled_login_forbidden() {
        let app = router(
            AuthMode::None,
            Arc::new(MockRepository::new()),
            MemoryStore::default(),
        );
        let response = request(&app, "GET", "/openapi.json", None, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let spec: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let description =
            spec["paths"]["/v1/auth/login"]["post"]["responses"]["403"]["description"]
                .as_str()
                .unwrap();
        assert!(description.contains("login_disabled_mtls"), "{description}");
        assert!(
            description.contains("password session does not authorize"),
            "{description}"
        );
    }

    // PHC strings produced by argon2 0.5.3, embedded so stored operator hashes stay valid.
    // Random salt: Argon2::default().hash_password(pw, &SaltString::generate(&mut OsRng)).
    const ARGON2_0_5_RANDOM_SALT: &str = "$argon2id$v=19$m=19456,t=2,p=1$N/4Gj/pDAxnEtUjPcbLPbA$1gHQ75OVU8khVxoFuPx5ZqcLP5BSvN1XrQwm9IwgFz8";
    // Fixed salt: SaltString::encode_b64(b"blackhole-api-test"), password "fixture-pw".
    const ARGON2_0_5_FIXED_SALT: &str = "$argon2id$v=19$m=19456,t=2,p=1$YmxhY2tob2xlLWFwaS10ZXN0$q1flCYmjNyVISdgVT2UfIpfIYVf+kvvlWYg9YOsC3kc";

    #[tokio::test]
    async fn argon2_0_5_hashes_still_authenticate() {
        async fn accepts(backend: &AuthBackend, username: &str, password: &str) -> bool {
            backend
                .authenticate(Credentials {
                    username: username.into(),
                    password: password.into(),
                })
                .await
                .unwrap()
                .is_some()
        }
        let repo = Arc::new(MockRepository::new());
        repo.create_operator(
            "legacy",
            ARGON2_0_5_RANDOM_SALT,
            OperatorRole::Admin,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
        let fresh = Argon2::default()
            .hash_password(b"new-password-123")
            .unwrap()
            .to_string();
        assert!(
            fresh.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{fresh}"
        );
        repo.create_operator(
            "fresh",
            &fresh,
            OperatorRole::Viewer,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
        let backend = AuthBackend::new(repo, AuthMode::Credentials);
        assert!(accepts(&backend, "legacy", "correct horse battery").await);
        assert!(!accepts(&backend, "legacy", "wrong horse battery").await);
        assert!(accepts(&backend, "fresh", "new-password-123").await);
        assert!(!accepts(&backend, "fresh", "new-password-124").await);

        // Fixed-salt fixtures reproduce the 0.5 PHC string byte for byte.
        let same = Argon2::default()
            .hash_password_with_salt(b"fixture-pw", b"blackhole-api-test")
            .unwrap()
            .to_string();
        assert_eq!(same, ARGON2_0_5_FIXED_SALT);
    }

    #[tokio::test]
    async fn viewer_cannot_ingest_events_or_create_whole_vrf_rules() {
        let repo = Arc::new(MockRepository::new());
        let viewer = viewer(&repo, "ingest-viewer").await;
        let app = router(AuthMode::Credentials, repo, MemoryStore::default());
        let cookie = login(&app, &viewer.username).await;
        let event = serde_json::json!({
            "timestamp": jiff::Timestamp::now(),
            "source": "fastnetmon",
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood",
            "action": "ban"
        });
        assert_eq!(
            request(&app, "POST", "/v1/events", Some(&cookie), Some(event))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let source_only = serde_json::json!({
            "scope": "TRANSIT",
            "src_prefix": "198.51.100.0/24",
            "protocol": "udp",
            "action": "discard",
            "ttl_seconds": 60,
            "reason": "whole VRF",
            "confirm_destination_any": true
        });
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/vpn/source-rules",
                Some(&cookie),
                Some(source_only)
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
    }

    /// Scrubber role matrix: every role reads diversions, and only Admin reaches a
    /// mutation handler. The Admin row is the control that 403 comes from the role.
    #[tokio::test]
    async fn scrubber_reads_allow_every_role_and_mutations_require_admin() {
        let diversion = serde_json::json!({
            "profile": "scrubber-a",
            "scope": {"dst_prefix": "203.0.113.20/32", "protocol": 6, "dst_ports": [443]},
            "ttl_seconds": 60,
            "reason": "role matrix"
        });
        let scoped = serde_json::json!({"scope": "TRANSIT", "diversion": diversion});
        let id = uuid::Uuid::new_v4();
        let withdraw = format!("/v1/diversions/{id}/withdraw");
        let mutations = [
            (
                "/v1/scrubbers/scrubber-a/arm",
                serde_json::json!({"revision": "v1"}),
            ),
            ("/v1/diversions/preview", diversion.clone()),
            ("/v1/diversions", diversion.clone()),
            ("/v1/vpn/diversions/preview", scoped.clone()),
            ("/v1/vpn/diversions", scoped),
            (
                withdraw.as_str(),
                serde_json::json!({"reason": "role matrix"}),
            ),
        ];
        for role in [
            OperatorRole::Viewer,
            OperatorRole::Operator,
            OperatorRole::Admin,
        ] {
            let repo = Arc::new(MockRepository::new());
            let username = format!("scrubber-{role:?}").to_lowercase();
            let hash = Argon2::default()
                .hash_password_with_salt(PASSWORD.as_bytes(), b"anonymous-auth-test")
                .unwrap()
                .to_string();
            repo.create_operator(
                &username,
                &hash,
                role.clone(),
                None,
                &prefixd::domain::AccessWriter::LocalCli,
            )
            .await
            .unwrap();
            let app = router(AuthMode::Credentials, repo.clone(), MemoryStore::default());
            let cookie = login(&app, &username).await;
            for path in ["/v1/scrubbers", "/v1/diversions"] {
                let response = request(&app, "GET", path, Some(&cookie), None).await;
                assert_eq!(response.status(), StatusCode::OK, "{role:?} reads {path}");
            }
            let response = request(
                &app,
                "GET",
                &format!("/v1/diversions/{id}"),
                Some(&cookie),
                None,
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "{role:?} reads one"
            );
            for (path, body) in &mutations {
                let status = request(&app, "POST", path, Some(&cookie), Some(body.clone()))
                    .await
                    .status();
                if role == OperatorRole::Admin {
                    assert!(
                        status != StatusCode::FORBIDDEN && status != StatusCode::UNAUTHORIZED,
                        "Admin reaches {path}: {status}"
                    );
                } else {
                    assert_eq!(status, StatusCode::FORBIDDEN, "{role:?} {path}");
                }
            }
            for (path, body) in &mutations {
                let status = request(&app, "POST", path, None, Some(body.clone()))
                    .await
                    .status();
                assert_eq!(status, StatusCode::UNAUTHORIZED, "anonymous {path}");
            }
            if role == OperatorRole::Admin {
                for (path, input, status, code) in [
                    (
                        "/v1/scrubbers/scrubber-a/arm",
                        serde_json::json!({"revision":"test"}),
                        StatusCode::CONFLICT,
                        "conflict_scrubber_state",
                    ),
                    (
                        withdraw.as_str(),
                        serde_json::json!({"reason":" "}),
                        StatusCode::BAD_REQUEST,
                        "invalid_reason",
                    ),
                    (
                        withdraw.as_str(),
                        serde_json::json!({"reason":"retire"}),
                        StatusCode::NOT_FOUND,
                        "not_found",
                    ),
                ] {
                    let answer = request(&app, "POST", path, Some(&cookie), Some(input)).await;
                    assert_eq!(answer.status(), status, "{path}");
                    let bytes = axum::body::to_bytes(answer.into_body(), 4096)
                        .await
                        .unwrap();
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(body["code"], code, "{body}");
                    assert!(body["error"].is_string());
                    if path == withdraw.as_str() {
                        assert_eq!(body["withdrawal"], "not_saved", "{body}");
                    }
                }
            }
            // Scrubbers are disabled in this fixture, so even Admin persists nothing;
            // the 403s above, not this check, prove the role boundary.
            assert!(repo.list_diversions("test1").await.unwrap().is_empty());
        }
    }

    async fn assert_diversion_not_saved(
        response: axum::response::Response,
        status: StatusCode,
        code: &str,
    ) {
        assert_eq!(response.status(), status);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], code, "{body}");
        assert_eq!(body["withdrawal"], "not_saved", "{body}");
        assert!(body["error"].is_string(), "{body}");
    }

    #[tokio::test]
    async fn diversion_withdrawal_auth_errors_are_not_saved() {
        let repo = Arc::new(MockRepository::new());
        let admin = operator(&repo, &unique("diversion-admin")).await;
        let viewer = viewer(&repo, &unique("diversion-viewer")).await;
        let app = router(AuthMode::Credentials, repo, MemoryStore::default());
        let id = uuid::Uuid::new_v4();
        let path = format!("/v1/diversions/{id}/withdraw");
        let reason = serde_json::json!({"reason":"attack ended"});

        let anonymous = request(&app, "POST", &path, None, Some(reason.clone())).await;
        assert_diversion_not_saved(
            anonymous,
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        )
        .await;

        let viewer_cookie = login(&app, &viewer.username).await;
        let forbidden = request(
            &app,
            "POST",
            &path,
            Some(&viewer_cookie),
            Some(reason.clone()),
        )
        .await;
        assert_diversion_not_saved(forbidden, StatusCode::FORBIDDEN, "forbidden").await;

        let admin_cookie = login(&app, &admin.username).await;
        let blank = request(
            &app,
            "POST",
            &path,
            Some(&admin_cookie),
            Some(serde_json::json!({"reason":" "})),
        )
        .await;
        assert_diversion_not_saved(blank, StatusCode::BAD_REQUEST, "invalid_reason").await;
        let missing = request(&app, "POST", &path, Some(&admin_cookie), Some(reason)).await;
        assert_diversion_not_saved(missing, StatusCode::NOT_FOUND, "not_found").await;
    }

    #[tokio::test]
    async fn operator_token_cannot_create_whole_vrf_rule() {
        let app = router(
            AuthMode::Credentials,
            Arc::new(MockRepository::new()),
            MemoryStore::default(),
        );
        let body = serde_json::json!({
            "scope": "TRANSIT",
            "src_prefix": "198.51.100.0/24",
            "protocol": "udp",
            "action": "discard",
            "ttl_seconds": 60,
            "reason": "whole VRF",
            "confirm_destination_any": true
        });
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/vpn/source-rules")
                    .header("authorization", format!("Bearer {SESSION_TOKEN}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn test_public_list_cursor_mock_tuple_order_and_filters() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::engine::{CorrelationEngine, SignalGroupStatus};
    use prefixd::domain::{AttackEvent, AttackEventInput};
    use prefixd::observability::{ActorType, AuditEntry};
    use std::collections::BTreeSet;
    use uuid::Uuid;

    let (app, repo) = setup_app_correlation_with_repo(1, 0.5).await;
    let timestamp: Timestamp = "2026-10-18T12:00:00.123456789Z".parse().unwrap();
    for id in [7_u128, 1, 8, 5, 9, 2, 6, 3, 4, 10, 11, 12, 13] {
        let position = match id {
            8 => timestamp + SignedDuration::from_nanos(1),
            9 => timestamp - SignedDuration::from_nanos(1),
            10 => timestamp - SignedDuration::from_secs(2),
            11 => timestamp + SignedDuration::from_secs(2),
            _ => timestamp,
        };
        if id <= 11 {
            let mut event = AttackEvent::from_input(AttackEventInput {
                direction: None,
                outgoing_pps: None,
                outgoing_bps: None,
                event_id: None,
                timestamp: position,
                source: "cursor".into(),
                victim_ip: "203.0.113.10".into(),
                vector: AttackVector::UdpFlood,
                bps: None,
                pps: None,
                top_dst_ports: None,
                top_src_ports: None,
                confidence: None,
                action: "ban".into(),
                raw_details: None,
            });
            event.event_id = Uuid::from_u128(id);
            event.ingested_at = position;
            repo.insert_event(&event).await.unwrap();
            let mut entry = AuditEntry::new(
                ActorType::System,
                None,
                "cursor",
                None,
                None,
                serde_json::json!({}),
            );
            entry.audit_id = Uuid::from_u128(id);
            entry.timestamp = position;
            repo.insert_audit(&entry).await.unwrap();
        }
        let mut group = CorrelationEngine::create_group(
            &format!("203.0.113.{id}"),
            if id == 12 { "syn_flood" } else { "udp_flood" },
            3600,
        );
        group.group_id = Uuid::from_u128(id);
        group.created_at = position;
        if id == 13 {
            group.status = SignalGroupStatus::Expired;
        }
        repo.insert_signal_group(&group, None).await.unwrap();
    }
    let start = (timestamp - SignedDuration::from_secs(1)).to_string();
    let end = (timestamp + SignedDuration::from_secs(2)).to_string();
    for (endpoint, rows_key, id_key, prefix) in [
        ("events", "events", "event_id", "e1."),
        ("audit", "entries", "audit_id", "a1."),
        ("signal-groups", "groups", "group_id", "s1."),
    ] {
        let mut cursor = None;
        let mut ordered = Vec::new();
        let mut unique = BTreeSet::new();
        for expected_count in [2, 2, 2, 2, 1] {
            let mut uri = format!("/v1/{endpoint}?limit=2&start={start}&end={end}");
            if endpoint == "signal-groups" {
                uri.push_str("&status=open&vector=udp_flood");
            }
            if let Some(value) = &cursor {
                uri.push_str(&format!("&cursor={value}"));
            }
            let response = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["count"], expected_count, "{endpoint}");
            for row in json[rows_key].as_array().unwrap() {
                let id = Uuid::parse_str(row[id_key].as_str().unwrap()).unwrap();
                assert!(unique.insert(id), "{endpoint} duplicate");
                ordered.push(id);
            }
            cursor = json["next_cursor"].as_str().map(str::to_owned);
            assert_eq!(json["has_more"], cursor.is_some());
            if let Some(value) = &cursor {
                assert!(value.starts_with(prefix));
            }
        }
        assert_eq!(ordered, [8, 7, 6, 5, 4, 3, 2, 1, 9].map(Uuid::from_u128));
        assert!(cursor.is_none());
    }
}

mod list_filter_validation {
    use super::*;
    use argon2::{Argon2, PasswordHasher};
    use axum::Router;
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::{CorrelationEngine, SignalGroupStatus};
    use prefixd::domain::{
        ActionParams, ActionType, AttackEvent, AttackEventInput, MatchCriteria, Mitigation,
        MitigationIntent, MitigationStatus, OperatorRole,
    };
    use prefixd::observability::{ActorType, AuditEntry};
    use serde_json::{Value, json};
    use uuid::Uuid;

    const ENDPOINTS: [(&str, &str, &str); 4] = [
        ("events", "events", "event_id"),
        ("audit", "entries", "audit_id"),
        ("mitigations", "mitigations", "mitigation_id"),
        ("signal-groups", "groups", "group_id"),
    ];

    fn router(repo: Arc<dyn RepositoryTrait>, mode: AuthMode) -> Router {
        let mut settings = test_settings();
        settings.http.auth.mode = mode;
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo,
            Arc::new(MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        create_test_router(state)
    }

    async fn get(
        app: &Router,
        path: &str,
        header: Option<(&str, &str)>,
    ) -> axum::response::Response {
        let mut request = Request::builder().uri(path);
        if let Some((name, value)) = header {
            request = request.header(name, value);
        }
        app.clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn body(response: axum::response::Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn assert_invalid(response: axum::response::Response, field: &str, path: &str) {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let json = body(response).await;
        let message = json["error"].as_str().expect("structured error");
        assert!(message.starts_with("invalid request:"), "{path}: {json}");
        assert!(
            message.contains(&format!("invalid {field} filter")),
            "{path}: {json}"
        );
        let object = json.as_object().unwrap();
        assert_eq!(object.len(), 2, "{path}: {json}");
        assert_eq!(json["code"], "validation_failed", "{path}: {json}");
    }

    fn mitigation(id: u128, at: Timestamp, status: MitigationStatus) -> Mitigation {
        let ip = format!("203.0.113.{}", id + 10);
        let mut row = Mitigation::from_intent(
            MitigationIntent {
                event_id: Uuid::from_u128(id),
                customer_id: None,
                service_id: None,
                pop: "iad1".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("{ip}/32"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 300,
                reason: "filter fixture".into(),

                unban_hold_seconds: 0,
            },
            ip,
            AttackVector::UdpFlood,
        );
        row.mitigation_id = Uuid::from_u128(id);
        row.created_at = at;
        row.status = status;
        row
    }

    async fn dated_fixture() -> (Router, Timestamp) {
        let repo = Arc::new(MockRepository::new());
        let timestamp: Timestamp = "2026-10-18T12:00:00.123456789Z".parse().unwrap();
        for (id, delta) in [(1, -1), (2, 0), (3, 1)] {
            let at = timestamp + SignedDuration::from_secs(delta);
            let mut event = AttackEvent::from_input(AttackEventInput {
                direction: None,
                outgoing_pps: None,
                outgoing_bps: None,
                event_id: None,
                timestamp: at,
                source: "filters".into(),
                victim_ip: "203.0.113.10".into(),
                vector: AttackVector::UdpFlood,
                bps: None,
                pps: None,
                top_dst_ports: None,
                top_src_ports: None,
                confidence: None,
                action: "ban".into(),
                raw_details: None,
            });
            event.event_id = Uuid::from_u128(id);
            event.ingested_at = at;
            repo.insert_event(&event).await.unwrap();
            let mut entry =
                AuditEntry::new(ActorType::System, None, "filters", None, None, json!({}));
            entry.audit_id = Uuid::from_u128(id);
            entry.timestamp = at;
            repo.insert_audit(&entry).await.unwrap();
            repo.insert_mitigation(&mitigation(id, at, MitigationStatus::Active))
                .await
                .unwrap();
            let mut group = CorrelationEngine::create_group(
                &format!("203.0.113.{}", id + 10),
                "udp_flood",
                300,
            );
            group.group_id = Uuid::from_u128(id);
            group.created_at = at;
            repo.insert_signal_group(&group, None).await.unwrap();
        }
        (router(repo, AuthMode::None), timestamp)
    }

    #[tokio::test]
    async fn dates_preserve_omission_offsets_and_exact_boundaries() {
        let (app, at) = dated_fixture().await;
        let start = urlencoding::encode(&prefixd::time::rfc3339(at)).into_owned();
        let end =
            urlencoding::encode(&(at + SignedDuration::from_secs(1)).to_string()).into_owned();
        let offset_start = urlencoding::encode("2026-10-18T17:30:00.123456789+05:30").into_owned();
        let offset_end = urlencoding::encode("2026-10-18T08:00:01.123456789-04:00").into_owned();
        let relaxed_start = urlencoding::encode("2026-10-18 12:00:00.123456789+0000").into_owned();
        for (endpoint, rows, id_key) in ENDPOINTS {
            for (query, expected) in [
                (String::new(), vec![3, 2, 1]),
                (format!("start={start}"), vec![3, 2]),
                (format!("end={start}"), vec![1]),
                (format!("start={start}&end={end}"), vec![2]),
                (format!("start={offset_start}"), vec![3, 2]),
                (format!("end={offset_end}"), vec![2, 1]),
                (format!("start={offset_start}&end={offset_end}"), vec![2]),
                (format!("start={relaxed_start}"), vec![3, 2]),
                (format!("start={start}&end={start}"), vec![]),
                (format!("start={end}&end={start}"), vec![]),
            ] {
                let path = format!("/v1/{endpoint}?{query}");
                let response = get(&app, &path, None).await;
                assert_eq!(response.status(), StatusCode::OK, "{path}");
                let json = body(response).await;
                let ids: Vec<_> = json[rows]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| Uuid::parse_str(row[id_key].as_str().unwrap()).unwrap())
                    .collect();
                assert_eq!(
                    ids,
                    expected
                        .iter()
                        .copied()
                        .map(Uuid::from_u128)
                        .collect::<Vec<_>>(),
                    "{path}"
                );
                assert_eq!(json["count"], expected.len(), "{path}");
                assert_eq!(json["has_more"], false);
                assert!(json["next_cursor"].is_null());
            }
        }
        for path in [
            "/v1/signal-groups?vector=unknown",
            "/v1/mitigations?pop=unknown",
        ] {
            let response = get(&app, path, None).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(body(response).await["count"], 0, "{path}");
        }
    }

    #[tokio::test]
    async fn statuses_preserve_each_value_and_valid_duplicates() {
        let repo = Arc::new(MockRepository::new());
        let at: Timestamp = "2026-10-18T12:00:00Z".parse().unwrap();
        let statuses = [
            MitigationStatus::Pending,
            MitigationStatus::Active,
            MitigationStatus::Escalated,
            MitigationStatus::Expired,
            MitigationStatus::Withdrawn,
            MitigationStatus::Rejected,
        ];
        for (index, status) in statuses.iter().copied().enumerate() {
            repo.insert_mitigation(&mitigation(index as u128 + 1, at, status))
                .await
                .unwrap();
        }
        for (index, status) in [
            SignalGroupStatus::Open,
            SignalGroupStatus::Resolved,
            SignalGroupStatus::Expired,
        ]
        .iter()
        .copied()
        .enumerate()
        {
            let mut group = CorrelationEngine::create_group(
                &format!("203.0.113.{}", index + 10),
                "udp_flood",
                300,
            );
            group.group_id = Uuid::from_u128(index as u128 + 1);
            group.created_at = at;
            group.status = status;
            repo.insert_signal_group(&group, None).await.unwrap();
        }
        let app = router(repo, AuthMode::None);
        for (endpoint, count) in [("mitigations", 6), ("signal-groups", 3)] {
            let response = get(&app, &format!("/v1/{endpoint}"), None).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(body(response).await["count"], count);
        }
        for (index, status) in statuses.iter().enumerate() {
            let response = get(&app, &format!("/v1/mitigations?status={status}"), None).await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = body(response).await;
            assert_eq!(json["count"], 1, "{status}");
            assert_eq!(
                json["mitigations"][0]["mitigation_id"],
                Uuid::from_u128(index as u128 + 1).to_string()
            );
        }
        for (status, expected) in [
            ("active,escalated", vec![3, 2]),
            ("active,active", vec![2]),
            ("pending,active,pending", vec![2, 1]),
        ] {
            let response = get(
                &app,
                &format!("/v1/mitigations?status={}", urlencoding::encode(status)),
                None,
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = body(response).await;
            let ids: Vec<_> = json["mitigations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| Uuid::parse_str(row["mitigation_id"].as_str().unwrap()).unwrap())
                .collect();
            assert_eq!(
                ids,
                expected
                    .into_iter()
                    .map(Uuid::from_u128)
                    .collect::<Vec<_>>(),
                "{status}"
            );
        }
        for status in ["open", "resolved", "expired"] {
            let response = get(&app, &format!("/v1/signal-groups?status={status}"), None).await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = body(response).await;
            assert_eq!(json["count"], 1);
            assert_eq!(json["groups"][0]["status"], status);
        }
    }

    async fn unavailable_router() -> Router {
        // Every real list method fails on this closed pool; no network or database is needed.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .unwrap();
        pool.close().await;
        router(Arc::new(prefixd::db::Repository::new(pool)), AuthMode::None)
    }

    #[tokio::test]
    async fn invalid_dates_reject_before_repository_listing() {
        let app = unavailable_router().await;
        for (endpoint, _, _) in ENDPOINTS {
            let response = get(&app, &format!("/v1/{endpoint}"), None).await;
            assert_eq!(
                response.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{endpoint}: unavailable-list positive control"
            );
            for field in ["start", "end"] {
                for value in [
                    "",
                    " ",
                    "not-a-date",
                    "2026-10-18",
                    "2026-13-01T00:00:00Z",
                    "2026-02-30T00:00:00Z",
                    "2026-10-18T12:00:00",
                    "0",
                ] {
                    let path = format!("/v1/{endpoint}?{field}={}", urlencoding::encode(value));
                    assert_invalid(get(&app, &path, None).await, field, &path).await;
                }
            }
            for (query, field) in [
                ("start=invalid&end=2026-10-18T12:00:00Z", "start"),
                ("start=2026-10-18T12:00:00Z&end=invalid", "end"),
            ] {
                let path = format!("/v1/{endpoint}?{query}");
                assert_invalid(get(&app, &path, None).await, field, &path).await;
            }
        }
    }

    #[tokio::test]
    async fn invalid_statuses_reject_before_repository_listing() {
        let app = unavailable_router().await;
        for (endpoint, values) in [
            (
                "mitigations",
                vec![
                    "",
                    " ",
                    ",",
                    "unknown",
                    "ACTIVE",
                    " active",
                    "active ",
                    ",active",
                    "active,",
                    "active,,escalated",
                    "active,unknown",
                    "unknown,active",
                    "active, active",
                    "active,\tactive",
                ],
            ),
            (
                "signal-groups",
                vec![
                    "",
                    "unknown",
                    "OPEN",
                    " open",
                    "open ",
                    "open,resolved",
                    "open,open",
                    ",open",
                    "open,",
                ],
            ),
        ] {
            let status = if endpoint == "mitigations" {
                "active"
            } else {
                "open"
            };
            let response = get(&app, &format!("/v1/{endpoint}?status={status}"), None).await;
            assert_eq!(
                response.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{endpoint}: valid-status unavailable-list control"
            );
            for value in values {
                let path = format!("/v1/{endpoint}?status={}", urlencoding::encode(value));
                assert_invalid(get(&app, &path, None).await, "status", &path).await;
            }
        }
    }

    #[tokio::test]
    async fn invalid_audit_filters_name_the_field_before_reading() {
        let app = unavailable_router().await;
        let oversized = "a".repeat(257);
        for (field, value) in [
            ("actor_type", "admin"),
            ("operation_id", "not-a-uuid"),
            ("victim_ip", "not-an-ip"),
            ("victim_ip", "192.0.2.1/24"),
            ("victim_ip", "192.0.2.1&q=192.0.2.2"),
            ("include_actions", "sometimes"),
        ]
        .into_iter()
        .chain(
            ["action", "actor_id", "q", "target_type", "target_id"]
                .into_iter()
                .flat_map(|field| ["", "%00", oversized.as_str()].map(|v| (field, v))),
        ) {
            let path = format!("/v1/audit?{field}={value}");
            let response = get(&app, &path, None).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
            let error = body(response).await;
            assert!(
                error["details"]["reason"]
                    .as_str()
                    .unwrap_or_else(|| error["error"].as_str().unwrap())
                    .contains(field),
                "{path}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn authentication_and_audit_role_precede_filter_validation() {
        let tokens = Arc::new(MockRepository::new());
        tokens.insert_token(
            "prefixd_listfiltertokenAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "list-filter",
            TokenScope::Operator,
            None,
        );
        let app = router(tokens, AuthMode::Credentials);
        for (endpoint, _, _) in ENDPOINTS {
            let mut queries = vec!["start=invalid", "end="];
            if endpoint == "mitigations" || endpoint == "signal-groups" {
                queries.push("status=unknown");
            }
            for query in queries {
                let path = format!("/v1/{endpoint}?{query}");
                assert_eq!(
                    get(&app, &path, None).await.status(),
                    StatusCode::UNAUTHORIZED,
                    "{path}"
                );
                let field = query.split('=').next().unwrap();
                assert_invalid(
                    get(
                        &app,
                        &path,
                        Some((
                            "authorization",
                            "Bearer prefixd_listfiltertokenAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        )),
                    )
                    .await,
                    field,
                    &path,
                )
                .await;
            }
        }

        let repo = Arc::new(MockRepository::new());
        let password = "filter-validation-password";
        let hash = Argon2::default()
            .hash_password_with_salt(password.as_bytes(), b"list-filter-test")
            .unwrap()
            .to_string();
        repo.create_operator(
            "filter-viewer",
            &hash,
            OperatorRole::Viewer,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
        let viewer = router(repo, AuthMode::Credentials);
        let login = viewer
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"username":"filter-viewer", "password":password}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let cookie = login.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        for (endpoint, _, _) in ENDPOINTS {
            let path = format!("/v1/{endpoint}?start=invalid");
            let response = get(&viewer, &path, Some(("cookie", &cookie))).await;
            if endpoint == "audit" {
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
            } else {
                assert_invalid(response, "start", &path).await;
            }
        }
    }

    #[tokio::test]
    async fn openapi_documents_invalid_optional_filters() {
        let app = router(Arc::new(MockRepository::new()), AuthMode::None);
        let response = get(&app, "/openapi.json", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let spec = body(response).await;
        for (endpoint, _, _) in ENDPOINTS {
            let operation = &spec["paths"][format!("/v1/{endpoint}")]["get"];
            assert_eq!(
                operation["responses"]["400"]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/ErrorResponse"
            );
            for name in ["start", "end"] {
                let parameter = operation["parameters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|p| p["name"] == name)
                    .unwrap();
                let description = parameter["description"].as_str().unwrap();
                assert!(description.contains("RFC3339") && description.contains("invalid"));
            }
        }
    }
}

async fn confidence_test_app() -> (axum::Router, Arc<AppState>) {
    use prefixd::correlation::{MatchDimension, SourceConfig, SourceMode};
    let mut settings = test_settings_with_correlation(true, 1, 0.5);
    settings.mode = prefixd::config::OperationMode::Enforced;
    settings.correlation.sources.insert(
        "confidence-corrob".into(),
        SourceConfig {
            mode: SourceMode::Corroborating,
            match_dimensions: vec![MatchDimension::Pop],
            ..Default::default()
        },
    );
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    state.correlation_config.write().await.webhook_adapters =
        vec![basic_webhook_adapter("confidence")];
    (create_test_router(state.clone()), state)
}

async fn confidence_state_snapshot(state: &AppState) -> serde_json::Value {
    let params = prefixd::db::ListParams {
        limit: 100,
        ..Default::default()
    };
    serde_json::json!({
        "events": state.repo.list_events(&params).await.unwrap(),
        "groups": state.repo.list_signal_groups(&Default::default(), &params).await.unwrap(),
        "cache": state.repo.list_cached_corroborators(jiff::Timestamp::now(), 100, None).await.unwrap(),
        "mitigations": state.repo.list_mitigations(None, None, None, None,
            &prefixd::db::MitigationListParams { limit: 100, ..Default::default() }).await.unwrap(),
        "rules": state.announcer.reader().unwrap().list_active().await.unwrap(),
    })
}

fn confidence_event(id: &str, value: &str, action: &str) -> String {
    format!(
        r#"{{"event_id":"{id}","timestamp":"2026-10-18T00:00:00Z","source":"detector_a","victim_ip":"203.0.113.10","vector":"udp_flood","pps":50000,"top_dst_ports":[53],"confidence":{value},"action":"{action}","raw_details":{{"secret":"private-confidence-payload"}}}}"#
    )
}

async fn post_confidence_json(
    app: &axum::Router,
    path: &str,
    body: String,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn confidence_http_rejections_preserve_state_and_same_id_retry() {
    let (app, state) = confidence_test_app().await;
    for (index, value) in ["-0.0000001", "1.0000001", "1e100"].iter().enumerate() {
        let id = format!("confidence-{index}");
        let before = confidence_state_snapshot(&state).await;
        let (status, error) =
            post_confidence_json(&app, "/v1/events", confidence_event(&id, value, "ban")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}: {error}");
        assert!(error.to_string().contains("confidence must be finite"));
        assert!(!error.to_string().contains("private-confidence-payload"));
        assert_eq!(confidence_state_snapshot(&state).await, before);
        let (status, response) =
            post_confidence_json(&app, "/v1/events", confidence_event(&id, "0.9", "ban")).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{response}");
        // Confidence picks no rule, so a bad one never stops the unban.
        let (status, response) =
            post_confidence_json(&app, "/v1/events", confidence_event(&id, value, "unban")).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{response}");
        assert_eq!(response["status"], "withdrawn", "{response}");
        let reader = state.announcer.reader().unwrap();
        assert!(reader.list_active().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn confidence_optional_boundaries_and_mixed_batch_keep_existing_envelopes() {
    let (app, state) = confidence_test_app().await;
    for (index, value) in ["null", "0", "-0.0", "1"].iter().enumerate() {
        let (status, result) = post_confidence_json(
            &app,
            "/v1/events",
            confidence_event(&format!("boundary-{index}"), value, "ban"),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{value}: {result}");
    }
    let body = format!(
        r#"{{"events":[{},{},{}]}}"#,
        confidence_event("batch-invalid", "1e100", "ban"),
        confidence_event("batch-valid", "1", "ban"),
        confidence_event("batch-invalid", "0.9", "ban")
    );
    let (status, result) = post_confidence_json(&app, "/v1/events/batch", body).await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    assert_eq!(result["accepted"], 2);
    assert_eq!(result["rejected"], 1);
    assert_eq!(result["results"][0]["status"], "rejected");
    assert!(
        result["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("confidence must be finite")
    );
    assert!(
        state
            .repo
            .find_ban_event_by_external_id("detector_a", "batch-invalid")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn confidence_corroborator_rejections_precede_mutations() {
    let (app, state) = confidence_test_app().await;
    let (status, _) = post_confidence_json(
        &app,
        "/v1/events",
        confidence_event("open-primary", "0.2", "ban"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(state.repo.count_open_groups().await.unwrap(), 1);
    let (status, _) = post_confidence_json(
        &app,
        "/v1/signals/corroborator",
        r#"{"source":"confidence-corrob","pop":"no-match","confidence":0.5}"#.into(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state
            .repo
            .count_cached_corroborators(jiff::Timestamp::now())
            .await
            .unwrap(),
        1
    );
    for value in ["1e100", "-0.1", "1.1"] {
        let before = confidence_state_snapshot(&state).await;
        let body = format!(
            r#"{{"source":"confidence-corrob","pop":"test1","confidence":{value},"raw_details":{{"secret":"private-confidence-payload"}}}}"#
        );
        let (status, result) = post_confidence_json(&app, "/v1/signals/corroborator", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(result.to_string().contains("confidence must be finite"));
        assert!(!result.to_string().contains("private-confidence-payload"));
        assert_eq!(confidence_state_snapshot(&state).await, before);
    }
    for value in ["null", "0", "-0.0", "1"] {
        let body =
            format!(r#"{{"source":"confidence-corrob","pop":"no-match","confidence":{value}}}"#);
        let (status, result) = post_confidence_json(&app, "/v1/signals/corroborator", body).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result["status"], "cached");
    }
}

#[tokio::test]
async fn confidence_webhook_preserves_normalization_before_shared_validation() {
    let (app, state) = confidence_test_app().await;
    state.correlation_config.write().await.webhook_adapters[0].confidence_scale = Some(100.0);
    for (index, (value, expected)) in [("1e100", 1.0), ("-10", 0.0), ("75", 0.75), ("200", 1.0)]
        .iter()
        .enumerate()
    {
        let id = format!("normalized-{index}");
        let body = format!(
            r#"{{"id":"{id}","ip":"203.0.113.10","vector":"udp_flood","pps":50000,"score":{value}}}"#
        );
        let (status, result) =
            post_confidence_json(&app, "/v1/signals/webhook/confidence", body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["processed"], 1, "{result}");
        assert_eq!(result["failed"], 0);
        let event = state
            .repo
            .find_ban_event_by_external_id("confidence", &id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.confidence, Some(*expected));
    }
}

mod reason_and_bulk_validation {
    use super::*;
    use axum::Router;
    use prefixd::db::{ListParams, MitigationListParams};
    use prefixd::domain::{
        ActionParams, ActionType, FlowSpecRule, MatchCriteria, Mitigation, MitigationIntent,
        MitigationStatus, mitigation_rule,
    };
    use prefixd::observability::ActorType;
    use serde_json::{Value, json};
    use uuid::Uuid;

    const OPERATIONS: [&str; 4] = ["manual", "single", "bulk", "safelist"];
    const TOKEN: &str = "prefixd_reasonbulkvalidationtokenAAAAAAAAAAAAAAAAAA";

    struct Fixture {
        app: Router,
        repo: Arc<MockRepository>,
        speaker: Arc<MockAnnouncer>,
    }

    impl Fixture {
        fn new(mode: AuthMode) -> Self {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::new());
            let mut settings = test_settings();
            settings.mode = prefixd::config::OperationMode::Enforced;
            let mut state = AppState::new(
                settings,
                test_inventory(),
                test_playbooks(),
                repo.clone(),
                speaker.clone(),
                ".".into(),
            )
            .unwrap();
            let state_mut = Arc::get_mut(&mut state).unwrap();
            state_mut.settings.http.auth.mode = mode;
            if mode == AuthMode::Credentials {
                repo.insert_token(TOKEN, "reason-bulk", TokenScope::Operator, None);
            }
            Self {
                app: create_test_router(state),
                repo,
                speaker,
            }
        }

        async fn seed(&self, count: u128) -> Vec<Mitigation> {
            let mut targets = Vec::new();
            for id in 1..=count {
                let ip = format!("198.18.0.{id}");
                let mut row = Mitigation::from_intent(
                    MitigationIntent {
                        event_id: Uuid::from_u128(id),
                        customer_id: None,
                        service_id: None,
                        pop: "test1".into(),
                        match_criteria: MatchCriteria {
                            dst_prefix: format!("{ip}/32"),
                            protocol: Some(17),
                            dst_ports: vec![53],
                            ..Default::default()
                        },
                        action_type: ActionType::Discard,
                        action_params: ActionParams::default(),
                        ttl_seconds: 300,
                        reason: "seed reason".into(),

                        unban_hold_seconds: 0,
                    },
                    ip,
                    AttackVector::UdpFlood,
                );
                row.mitigation_id = Uuid::from_u128(id);
                row.activate();
                self.repo.insert_mitigation(&row).await.unwrap();
                self.speaker
                    .announce(&mitigation_rule(&row).unwrap(), authority::auth())
                    .await
                    .unwrap();
                targets.push(row);
            }
            targets
        }

        async fn post(
            &self,
            path: &str,
            payload: &Value,
            authorized: bool,
        ) -> axum::response::Response {
            let mut request = Request::post(path).header("content-type", "application/json");
            if authorized {
                request = request.header("authorization", format!("Bearer {TOKEN}"));
            }
            self.app
                .clone()
                .oneshot(request.body(Body::from(payload.to_string())).unwrap())
                .await
                .unwrap()
        }

        async fn snapshot(&self) -> Value {
            // Explicit limits observe every seeded row, including the 101-item rejection cases.
            let mut rows = self
                .repo
                .list_mitigations(
                    None,
                    None,
                    None,
                    None,
                    &MitigationListParams {
                        limit: 200,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            rows.sort_by_key(|row| row.mitigation_id);
            let params = ListParams {
                limit: 200,
                ..Default::default()
            };
            let pending: Vec<_> = self
                .repo
                .pending_withdrawals(None)
                .await
                .unwrap()
                .iter()
                .map(|request| format!("{request:?}"))
                .collect();
            json!({
                "mitigations": rows,
                "events": self.repo.list_events(&params).await.unwrap(),
                "audit": self.repo.list_audit(&params).await.unwrap(),
                "safelist": self.repo.list_safelist().await.unwrap(),
                "pending": pending,
                "rules": rules_value(self.speaker.list_active().await.unwrap()),
            })
        }
    }

    fn rules_value(mut rules: Vec<FlowSpecRule>) -> Value {
        rules.sort_by_key(FlowSpecRule::nlri_hash);
        serde_json::to_value(rules).unwrap()
    }

    fn request(operation: &str, id: Uuid, reason: Option<Value>) -> (String, Value) {
        let (path, mut payload) = match operation {
            "manual" => (
                "/v1/mitigations".into(),
                json!({
                    "victim_ip": "203.0.113.10", "protocol": "udp", "dst_ports": [53],
                    "action": "discard", "ttl_seconds": 120,
                }),
            ),
            "single" => (format!("/v1/mitigations/{id}/withdraw"), json!({})),
            "bulk" => (
                "/v1/mitigations/withdraw".into(),
                json!({"mitigation_ids": [id]}),
            ),
            "safelist" => ("/v1/safelist".into(), json!({"prefix": "198.51.100.1/32"})),
            _ => panic!("unknown test operation"),
        };
        payload["operator_id"] = json!("forged-actor");
        if let Some(reason) = reason {
            payload["reason"] = reason;
        }
        (path, payload)
    }

    async fn body(response: axum::response::Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn reason_byte_boundaries_preserve_data_and_reject_without_mutation() {
        let reasons = [
            (String::new(), 0, true),
            (" \t\n".into(), 3, true),
            ("a".repeat(1023), 1023, true),
            ("a".repeat(1024), 1024, true),
            (format!("{}a", "é".repeat(511)), 1023, true),
            ("é".repeat(512), 1024, true),
            (format!("{}a", "é".repeat(512)), 1025, false),
            ("a".repeat(1025), 1025, false),
        ];
        for operation in OPERATIONS {
            for (reason, bytes, valid) in &reasons {
                assert_eq!(
                    reason.len(),
                    *bytes,
                    "fixture must exercise UTF-8 byte bounds"
                );
                let fixture = Fixture::new(AuthMode::None);
                let targets = fixture.seed(2).await;
                let before = fixture.snapshot().await;
                assert_eq!(before["mitigations"].as_array().unwrap().len(), 2);
                assert_eq!(before["rules"].as_array().unwrap().len(), 2);
                let (path, payload) =
                    request(operation, targets[0].mitigation_id, Some(json!(reason)));
                let response = fixture.post(&path, &payload, false).await;
                let context = format!(
                    "{operation}, {bytes} UTF-8 bytes, {} Unicode scalars",
                    reason.chars().count()
                );
                // A withdrawal must say why; creation and safelist reasons may be blank.
                let withdrawal = matches!(operation, "single" | "bulk");
                if !valid || (withdrawal && reason.trim().is_empty()) {
                    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{context}");
                    if withdrawal {
                        assert_eq!(
                            body(response).await["error"],
                            "invalid request: reason must contain text and be at most 1024 UTF-8 bytes",
                            "{context}"
                        );
                    } else if operation == "manual" {
                        assert_eq!(
                            body(response).await["error"],
                            "invalid request: reason exceeds maximum length of 1024 bytes",
                            "{context}"
                        );
                    }
                    assert_eq!(fixture.snapshot().await, before, "{context}");
                    continue;
                }
                match operation {
                    "manual" => {
                        assert_eq!(response.status(), StatusCode::CREATED, "{context}");
                        let json = body(response).await;
                        let id = Uuid::parse_str(json["mitigation_id"].as_str().unwrap()).unwrap();
                        let row = fixture.repo.get_mitigation(id).await.unwrap().unwrap();
                        assert_eq!(row.reason, *reason);
                        assert_eq!(row.status, MitigationStatus::Active);
                        assert_eq!(fixture.speaker.announced_count().await, 3);
                    }
                    "single" | "bulk" => {
                        assert_eq!(response.status(), StatusCode::OK, "{context}");
                        let json = body(response).await;
                        if operation == "bulk" {
                            assert_eq!(json["withdrawn"], 1);
                            assert_eq!(json["failed"], 0);
                            assert_eq!(json["results"][0]["status"], "withdrawn");
                        }
                        let row = fixture
                            .repo
                            .get_mitigation(targets[0].mitigation_id)
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(row.status, MitigationStatus::Withdrawn);
                        assert_eq!(row.reason, format!("anonymous: {reason}"));
                        let audit = fixture
                            .repo
                            .list_audit(&ListParams {
                                limit: 200,
                                ..Default::default()
                            })
                            .await
                            .unwrap();
                        assert_eq!(audit.len(), 1);
                        assert!(matches!(audit[0].actor_type, ActorType::Operator));
                        assert_eq!(audit[0].actor_id.as_deref(), Some("anonymous"));
                        assert_eq!(
                            audit[0].target_id,
                            Some(targets[0].mitigation_id.to_string())
                        );
                        assert_eq!(audit[0].details["reason"], row.reason);
                        assert_eq!(audit[0].action, "withdraw");
                        assert_eq!(
                            rules_value(fixture.speaker.list_active().await.unwrap()),
                            rules_value(vec![mitigation_rule(&targets[1]).unwrap()])
                        );
                    }
                    "safelist" => {
                        assert_eq!(response.status(), StatusCode::CREATED, "{context}");
                        let entries = fixture.repo.list_safelist().await.unwrap();
                        assert_eq!(entries.len(), 1);
                        assert_eq!(entries[0].prefix, "198.51.100.1/32");
                        assert_eq!(entries[0].added_by, "anonymous");
                        assert_eq!(entries[0].reason.as_ref(), Some(reason));
                        assert_eq!(fixture.snapshot().await["rules"], before["rules"]);
                    }
                    _ => unreachable!(),
                }
                assert_eq!(
                    serde_json::to_value(
                        fixture
                            .repo
                            .get_mitigation(targets[1].mitigation_id)
                            .await
                            .unwrap()
                            .unwrap()
                    )
                    .unwrap(),
                    serde_json::to_value(&targets[1]).unwrap()
                );
                assert!(
                    fixture
                        .repo
                        .pending_withdrawals(None)
                        .await
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }

    #[tokio::test]
    async fn missing_and_null_reasons_preserve_required_and_optional_json_fields() {
        for operation in OPERATIONS {
            for reason in [None, Some(Value::Null)] {
                let fixture = Fixture::new(AuthMode::None);
                let targets = fixture.seed(2).await;
                let before = fixture.snapshot().await;
                let (path, payload) = request(operation, targets[0].mitigation_id, reason);
                let response = fixture.post(&path, &payload, false).await;
                if operation == "safelist" {
                    assert_eq!(response.status(), StatusCode::CREATED);
                    let entries = fixture.repo.list_safelist().await.unwrap();
                    assert_eq!(entries.len(), 1);
                    assert_eq!(entries[0].reason, None);
                    assert_eq!(entries[0].added_by, "anonymous");
                    assert_eq!(
                        fixture.snapshot().await["mitigations"],
                        before["mitigations"]
                    );
                    assert_eq!(fixture.snapshot().await["rules"], before["rules"]);
                } else {
                    assert_eq!(
                        response.status(),
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "{operation}"
                    );
                    assert_eq!(fixture.snapshot().await, before, "{operation}");
                }
            }
        }
    }

    #[tokio::test]
    async fn withdrawal_rejections_are_json_and_do_not_echo_extractor_errors() {
        let fixture = Fixture::new(AuthMode::None);
        for path in [
            "/v1/mitigations/private-token/withdraw",
            "/v1/mitigations/00000000-0000-0000-0000-000000000000/withdraw",
            "/v1/mitigations/withdraw",
        ] {
            let response = fixture
                .post(path, &json!({"reason": {"private-token": 1}}), false)
                .await;
            assert!(response.status().is_client_error());
            let error = body(response).await;
            assert_eq!(error["withdrawal"], "not_saved");
            assert_eq!(
                error["code"],
                if path.contains("private-token") {
                    "validation_failed"
                } else {
                    "invalid_body"
                }
            );
            assert!(error["error"].is_string());
            assert!(!error.to_string().contains("private-token"));
        }
    }

    #[tokio::test]
    async fn bulk_list_length_boundaries_preserve_results_actor_and_unrelated_rules() {
        for operation in ["withdraw", "acknowledge"] {
            for count in [0, 1, 100, 101] {
                let fixture = Fixture::new(AuthMode::None);
                let targets = fixture.seed(101).await;
                let before = fixture.snapshot().await;
                assert_eq!(before["mitigations"].as_array().unwrap().len(), 101);
                assert_eq!(before["rules"].as_array().unwrap().len(), 101);
                let ids: Vec<_> = targets
                    .iter()
                    .take(count)
                    .map(|row| row.mitigation_id)
                    .collect();
                let payload = json!({"mitigation_ids": ids, "operator_id": "forged-actor", "reason": "bulk boundary"});
                let response = fixture
                    .post(&format!("/v1/mitigations/{operation}"), &payload, false)
                    .await;
                if count == 0 || count == 101 {
                    assert_eq!(
                        response.status(),
                        StatusCode::BAD_REQUEST,
                        "{operation}: {count}"
                    );
                    assert_eq!(fixture.snapshot().await, before, "{operation}: {count}");
                    continue;
                }
                assert_eq!(response.status(), StatusCode::OK, "{operation}: {count}");
                let json = body(response).await;
                let (counter, status) = if operation == "withdraw" {
                    ("withdrawn", "withdrawn")
                } else {
                    ("acknowledged", "acknowledged")
                };
                assert_eq!(json[counter], count);
                assert_eq!(json["failed"], 0);
                let results = json["results"].as_array().unwrap();
                assert_eq!(results.len(), count);
                for (result, id) in results.iter().zip(&ids) {
                    assert_eq!(result["mitigation_id"], id.to_string());
                    assert_eq!(result["status"], status);
                    assert!(result.get("error").is_none());
                }
                for (index, original) in targets.iter().enumerate() {
                    let row = fixture
                        .repo
                        .get_mitigation(original.mitigation_id)
                        .await
                        .unwrap()
                        .unwrap();
                    if index >= count {
                        assert_eq!(
                            serde_json::to_value(row).unwrap(),
                            serde_json::to_value(original).unwrap()
                        );
                    } else if operation == "withdraw" {
                        assert_eq!(row.status, MitigationStatus::Withdrawn);
                        assert_eq!(row.reason, "anonymous: bulk boundary");
                    } else {
                        assert_eq!(row.status, MitigationStatus::Active);
                        assert!(row.acknowledged_at.is_some());
                        assert_eq!(row.acknowledged_by.as_deref(), Some("anonymous"));
                        assert_eq!(row.reason, original.reason);
                    }
                }
                let remaining = if operation == "withdraw" { count } else { 0 };
                assert_eq!(
                    rules_value(fixture.speaker.list_active().await.unwrap()),
                    rules_value(
                        targets
                            .iter()
                            .skip(remaining)
                            .map(|target| mitigation_rule(target).unwrap())
                            .collect()
                    )
                );
                if operation == "withdraw" {
                    let audit = fixture
                        .repo
                        .list_audit(&ListParams {
                            limit: 200,
                            ..Default::default()
                        })
                        .await
                        .unwrap();
                    assert_eq!(audit.len(), count);
                    let mut recorded: Vec<_> = audit
                        .iter()
                        .map(|entry| {
                            assert_eq!(entry.action, "withdraw");
                            assert!(matches!(entry.actor_type, ActorType::Operator));
                            assert_eq!(entry.actor_id.as_deref(), Some("anonymous"));
                            assert_eq!(entry.details["reason"], "anonymous: bulk boundary");
                            Uuid::parse_str(entry.target_id.as_deref().unwrap()).unwrap()
                        })
                        .collect();
                    recorded.sort();
                    assert_eq!(recorded, ids);
                }
                assert!(
                    fixture
                        .repo
                        .pending_withdrawals(None)
                        .await
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }

    #[tokio::test]
    async fn malformed_bulk_uuids_reject_before_any_partial_mutation() {
        let fixture = Fixture::new(AuthMode::None);
        let targets = fixture.seed(2).await;
        let before = fixture.snapshot().await;
        for operation in ["withdraw", "acknowledge"] {
            for invalid in [json!(""), json!("not-a-uuid"), json!(42), Value::Null] {
                let payload = json!({"mitigation_ids": [json!(targets[0].mitigation_id), invalid],
                    "operator_id": "forged-actor", "reason": "must not partially apply"});
                let response = fixture
                    .post(&format!("/v1/mitigations/{operation}"), &payload, false)
                    .await;
                assert_eq!(
                    response.status(),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "{operation}"
                );
                assert_eq!(fixture.snapshot().await, before, "{operation}");
            }
        }
        let response = fixture
            .post(
                "/v1/mitigations/not-a-uuid/withdraw",
                &json!({"reason": "invalid path"}),
                false,
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(fixture.snapshot().await, before);
    }

    #[tokio::test]
    async fn semantic_validation_and_extractor_errors_preserve_auth_precedence() {
        let fixture = Fixture::new(AuthMode::Credentials);
        let targets = fixture.seed(2).await;
        let before = fixture.snapshot().await;
        for operation in OPERATIONS {
            let (path, payload) = request(
                operation,
                targets[0].mitigation_id,
                Some(json!("a".repeat(1025))),
            );
            assert_eq!(
                fixture.post(&path, &payload, false).await.status(),
                StatusCode::UNAUTHORIZED,
                "{operation}"
            );
            let expected = if operation == "safelist" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(
                fixture.post(&path, &payload, true).await.status(),
                expected,
                "{operation}"
            );
        }
        for operation in ["withdraw", "acknowledge"] {
            let path = format!("/v1/mitigations/{operation}");
            for count in [0, 101] {
                let ids = vec![targets[0].mitigation_id; count];
                let payload = json!({"mitigation_ids": ids, "reason": "auth first"});
                assert_eq!(
                    fixture.post(&path, &payload, false).await.status(),
                    StatusCode::UNAUTHORIZED
                );
                assert_eq!(
                    fixture.post(&path, &payload, true).await.status(),
                    StatusCode::BAD_REQUEST
                );
            }
            let payload = json!({"mitigation_ids": [targets[0].mitigation_id, "invalid"], "reason": "extractor first"});
            for (authorized, expected) in [
                (false, StatusCode::UNAUTHORIZED),
                (true, StatusCode::UNPROCESSABLE_ENTITY),
            ] {
                assert_eq!(
                    fixture.post(&path, &payload, authorized).await.status(),
                    expected
                );
            }
        }
        for (authorized, expected) in [
            (false, StatusCode::UNAUTHORIZED),
            (true, StatusCode::BAD_REQUEST),
        ] {
            assert_eq!(
                fixture
                    .post(
                        "/v1/mitigations/not-a-uuid/withdraw",
                        &json!({"reason": "extractor first"}),
                        authorized
                    )
                    .await
                    .status(),
                expected
            );
        }
        assert_eq!(fixture.snapshot().await, before);
    }
}

mod query_router_validator_boundaries {
    use super::*;
    use jiff::{SignedDuration, Timestamp};
    use prefixd::correlation::{CorroboratingSignal, engine::CorrelationEngine};
    use prefixd::domain::{
        ActionParams, ActionType, AttackEvent, AttackEventInput, MatchCriteria, Mitigation,
        MitigationIntent,
    };
    use prefixd::observability::{ActorType, AuditEntry};
    use uuid::Uuid;

    async fn response_json(response: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn get_json(app: &axum::Router, uri: &str) -> serde_json::Value {
        let response = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        response_json(response).await
    }

    #[tokio::test]
    async fn general_list_and_ip_history_limits_use_real_rows() {
        let (app, repo) = setup_app_correlation_with_repo(1, 0.5).await;
        let now = Timestamp::now();
        for id in 1_u128..=1001 {
            let mut event = AttackEvent::from_input(AttackEventInput {
                direction: None,
                outgoing_pps: None,
                outgoing_bps: None,
                event_id: None,
                timestamp: now,
                source: "query-boundary".into(),
                victim_ip: "203.0.113.10".into(),
                vector: AttackVector::UdpFlood,
                bps: None,
                pps: None,
                top_dst_ports: None,
                top_src_ports: None,
                confidence: None,
                action: "ban".into(),
                raw_details: None,
            });
            event.event_id = Uuid::from_u128(id);
            event.ingested_at = now;
            repo.insert_event(&event).await.unwrap();
            let mut mitigation = Mitigation::from_intent(
                MitigationIntent {
                    event_id: event.event_id,
                    customer_id: None,
                    service_id: None,
                    pop: "test1".into(),
                    match_criteria: MatchCriteria {
                        dst_prefix: "203.0.113.10/32".into(),
                        protocol: Some(17),
                        dst_ports: vec![u16::try_from(id).unwrap()],
                        ..Default::default()
                    },
                    action_type: ActionType::Discard,
                    action_params: ActionParams::default(),
                    ttl_seconds: 300,
                    reason: "query boundary fixture".into(),

                    unban_hold_seconds: 0,
                },
                "203.0.113.10".into(),
                AttackVector::UdpFlood,
            );
            mitigation.mitigation_id = Uuid::from_u128(id);
            mitigation.created_at = now;
            repo.insert_mitigation(&mitigation).await.unwrap();
            // Explicit fixture entries: this test does not assume event ingestion writes audit rows.
            let mut audit = AuditEntry::new(
                ActorType::System,
                None,
                "query-boundary",
                None,
                None,
                serde_json::json!({}),
            );
            audit.audit_id = Uuid::from_u128(id);
            audit.timestamp = now;
            repo.insert_audit(&audit).await.unwrap();
            let mut group = CorrelationEngine::create_group(
                &format!("198.18.{}.{}", id / 256, id % 256),
                "udp_flood",
                3600,
            );
            group.group_id = Uuid::from_u128(id);
            group.created_at = now;
            assert_eq!(
                repo.insert_signal_group(&group, None)
                    .await
                    .unwrap()
                    .group_id,
                group.group_id
            );
        }
        for (endpoint, rows_key, id_key, prefix) in [
            ("mitigations", "mitigations", "mitigation_id", "m1."),
            ("events", "events", "event_id", "e1."),
            ("audit", "entries", "audit_id", "a1."),
            ("signal-groups", "groups", "group_id", "s1."),
        ] {
            for (limit, count) in [
                (None, 100_usize),
                (Some("0"), 0),
                (Some("1"), 1),
                (Some("1000"), 1000),
                (Some("1001"), 1000),
                (Some("4294967295"), 1000),
            ] {
                let query = limit
                    .map(|value| format!("?limit={value}"))
                    .unwrap_or_default();
                let uri = format!("/v1/{endpoint}{query}");
                let page = get_json(&app, &uri).await;
                let rows = page[rows_key].as_array().unwrap();
                assert_eq!(page["count"], count, "{uri}");
                assert_eq!(rows.len(), count, "{uri}");
                assert_eq!(page["has_more"], true, "{uri}");
                for (index, row) in rows.iter().enumerate() {
                    assert_eq!(
                        row[id_key],
                        Uuid::from_u128(1001 - index as u128).to_string(),
                        "{uri}"
                    );
                }
                if count == 0 {
                    // Existing policy preserves zero; there is no last row to encode a cursor.
                    assert!(page["next_cursor"].is_null(), "{uri}");
                    continue;
                }
                let cursor = page["next_cursor"].as_str().unwrap();
                assert!(cursor.starts_with(prefix), "{uri}");
                if count == 1 || count == 1000 {
                    let next = get_json(
                        &app,
                        &format!("/v1/{endpoint}?limit={}&cursor={cursor}", limit.unwrap()),
                    )
                    .await;
                    let remaining = (1001 - count).min(count);
                    assert_eq!(next["count"], remaining);
                    assert_eq!(next[rows_key].as_array().unwrap().len(), remaining);
                    assert_eq!(
                        next[rows_key][0][id_key],
                        Uuid::from_u128((1001 - count) as u128).to_string()
                    );
                    assert_eq!(next["has_more"], count == 1);
                    assert_eq!(next["next_cursor"].is_string(), count == 1);
                }
            }
            for invalid in ["", "not-a-number", "-1", "1.5", "4294967296"] {
                let uri = format!("/v1/{endpoint}?limit={invalid}");
                let response = app
                    .clone()
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            }
        }
        for (query, expected) in [
            ("", 100_usize),
            ("?limit=0", 0),
            ("?limit=1", 1),
            ("?limit=1000", 1000),
            ("?limit=1001", 1000),
        ] {
            let uri = format!("/v1/ip/203.0.113.10/history{query}");
            let history = get_json(&app, &uri).await;
            assert_eq!(history["ip"], "203.0.113.10");
            for (key, id_key) in [("events", "event_id"), ("mitigations", "mitigation_id")] {
                let rows = history[key].as_array().unwrap();
                assert_eq!(rows.len(), expected, "{uri}: {key}");
                let ids: std::collections::BTreeSet<_> = rows
                    .iter()
                    .map(|row| {
                        Uuid::parse_str(row[id_key].as_str().unwrap())
                            .unwrap()
                            .as_u128()
                    })
                    .collect();
                assert_eq!(ids, (1..=expected as u128).collect(), "{uri}: {key}");
            }
        }
        for invalid in ["", "not-a-number", "-1", "1.5", "4294967296"] {
            let uri = format!("/v1/ip/203.0.113.10/history?limit={invalid}");
            let response = app
                .clone()
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        }
    }

    #[tokio::test]
    async fn preferences_quiet_hour_boundaries_preserve_state_and_extractor_auth_order() {
        let (app, cookie) = admin_session_app().await;
        for (start, end) in [
            (None, None),
            (Some(0), Some(23)),
            (Some(23), Some(0)),
            (Some(0), Some(0)),
            (Some(23), Some(23)),
        ] {
            let prefs = serde_json::json!({"muted_events": [], "quiet_hours_start": start, "quiet_hours_end": end});
            let response = app
                .clone()
                .oneshot(
                    Request::put("/v1/preferences")
                        .header("cookie", &cookie)
                        .header("content-type", "application/json")
                        .body(Body::from(prefs.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let response = app
                .clone()
                .oneshot(
                    Request::get("/v1/preferences")
                        .header("cookie", &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response_json(response).await, prefs);
        }
        for (start, end, expected) in [
            (
                serde_json::json!(-1),
                serde_json::json!(23),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::json!(24),
                serde_json::json!(0),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::json!(0),
                serde_json::json!(-1),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::json!(23),
                serde_json::json!(24),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::json!(0),
                serde_json::Value::Null,
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::Value::Null,
                serde_json::json!(0),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::json!("0"),
                serde_json::json!(23),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                serde_json::json!(0),
                serde_json::json!(1.5),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                serde_json::json!(32768),
                serde_json::json!(23),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            let prefs = serde_json::json!({"muted_events": [], "quiet_hours_start": start, "quiet_hours_end": end});
            for authenticated in [false, true] {
                let mut request =
                    Request::put("/v1/preferences").header("content-type", "application/json");
                if authenticated {
                    request = request.header("cookie", &cookie);
                }
                let response = app
                    .clone()
                    .oneshot(request.body(Body::from(prefs.to_string())).unwrap())
                    .await
                    .unwrap();
                // A missing credential is refused before the body is read.
                let status = if authenticated {
                    expected
                } else {
                    StatusCode::UNAUTHORIZED
                };
                assert_eq!(
                    response.status(),
                    status,
                    "prefs={prefs}, authenticated={authenticated}"
                );
            }
            let response = app
                .clone()
                .oneshot(
                    Request::get("/v1/preferences")
                        .header("cookie", &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response_json(response).await,
                serde_json::json!({"muted_events": [], "quiet_hours_start": 23, "quiet_hours_end": 23})
            );
        }
        for (authenticated, expected) in [
            (false, StatusCode::UNAUTHORIZED),
            (true, StatusCode::BAD_REQUEST),
        ] {
            let mut request =
                Request::put("/v1/preferences").header("content-type", "application/json");
            if authenticated {
                request = request.header("cookie", &cookie);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::from("{")).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
        for method in ["GET", "PUT"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri("/v1/preferences")
                        .header("content-type", "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test]
    async fn incident_report_selector_and_query_extractor_boundaries() {
        let app = setup_app_with_bearer().await;
        let missing_id = Uuid::new_v4();
        for (query, expected) in [
            ("ip=203.0.113.10".to_owned(), StatusCode::OK),
            (format!("mitigation_id={missing_id}"), StatusCode::NOT_FOUND),
            (
                format!("mitigation_id={missing_id}&ip=203.0.113.10"),
                StatusCode::BAD_REQUEST,
            ),
            ("ip=not-an-ip".to_owned(), StatusCode::BAD_REQUEST),
            (
                "mitigation_id=not-a-uuid".to_owned(),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            for authenticated in [false, true] {
                let mut request = Request::get(format!("/v1/reports/incident?{query}"));
                if authenticated {
                    request = request.header("authorization", format!("Bearer {TEST_TOKEN}"));
                }
                let response = app
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                // A missing credential is refused before the query is parsed.
                let status = if authenticated {
                    expected
                } else {
                    StatusCode::UNAUTHORIZED
                };
                assert_eq!(
                    response.status(),
                    status,
                    "{query}, authenticated={authenticated}"
                );
                if status == StatusCode::OK {
                    assert!(
                        response.headers()["content-type"]
                            .to_str()
                            .unwrap()
                            .contains("text/markdown")
                    );
                    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                        .await
                        .unwrap();
                    assert!(
                        String::from_utf8(body.to_vec())
                            .unwrap()
                            .contains("203.0.113.10")
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn corroborator_query_clamps_preserve_rows_and_activity_window() {
        let (app, repo) = setup_app_correlation_with_repo(1, 0.5).await;
        let now = Timestamp::now();
        for id in 1_u128..=1005 {
            let age = match id {
                1002 => SignedDuration::from_mins(2),
                1003 => SignedDuration::from_mins(90),
                1004 => SignedDuration::from_hours(23),
                1005 => SignedDuration::from_hours(25),
                _ => SignedDuration::from_secs(30),
            };
            repo.insert_corroborating_signal(&CorroboratingSignal {
                signal_id: Uuid::from_u128(id),
                source: "router-cpu".into(),
                vector: None,
                customer_id: None,
                pop: Some("test1".into()),
                service_id: None,
                interface: None,
                confidence: Some(0.5),
                weight: 0.5,
                ingested_at: now - age,
                expires_at: now + SignedDuration::from_hours(1),
                raw_details: None,
                attached_group_ids: if id > 1001 {
                    vec![Uuid::new_v4()]
                } else {
                    vec![]
                },
            })
            .await
            .unwrap();
        }
        for (query, expected) in [
            ("", 100_usize),
            ("?limit=0", 1),
            ("?limit=1", 1),
            ("?limit=1000", 1000),
            ("?limit=1001", 1000),
            ("?limit=4294967295", 1000),
        ] {
            let page = get_json(&app, &format!("/v1/signals/corroborator/cache{query}")).await;
            let signals = page["signals"].as_array().unwrap();
            assert_eq!(signals.len(), expected, "{query}");
            assert_eq!(page["total"], 1001);
            assert_eq!(
                page["by_source"],
                serde_json::json!([{"source": "router-cpu", "count": 1001}])
            );
            for signal in signals {
                assert!(signal["attached_group_ids"].as_array().unwrap().is_empty());
                assert_eq!(signal["source"], "router-cpu");
            }
        }
        for (query, minutes, expected) in [
            ("", 60, 1002),
            ("?minutes=0", 1, 1001),
            ("?minutes=1", 1, 1001),
            ("?minutes=1440", 1440, 1004),
            ("?minutes=1441", 1440, 1004),
            ("?minutes=4294967295", 1440, 1004),
        ] {
            let before = Timestamp::now();
            let activity =
                get_json(&app, &format!("/v1/signals/corroborator/activity{query}")).await;
            let after = Timestamp::now();
            let since = activity["since"]
                .as_str()
                .unwrap()
                .parse::<jiff::Timestamp>()
                .unwrap();
            let window = SignedDuration::from_mins(minutes);
            assert!(
                since >= before - window && since <= after - window,
                "{query}"
            );
            assert_eq!(activity["sources"].as_array().unwrap().len(), 1);
            assert_eq!(activity["sources"][0]["source"], "router-cpu");
            assert_eq!(activity["sources"][0]["count"], expected, "{query}");
            assert_eq!(
                activity["sources"][0]["last_seen"],
                serde_json::json!(now - SignedDuration::from_secs(30))
            );
        }
        for (endpoint, parameter) in [("cache", "limit"), ("activity", "minutes")] {
            for invalid in ["", "not-a-number", "-1", "1.5", "4294967296"] {
                let uri = format!("/v1/signals/corroborator/{endpoint}?{parameter}={invalid}");
                let response = app
                    .clone()
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            }
        }
    }

    #[tokio::test]
    async fn playbook_name_and_ttl_edit_boundaries_preserve_rejected_config() {
        // Limits as wide as the schema, so its own edges decide.
        check_playbook_edits(
            (1, 86_400),
            vec![
                ("a".repeat(128), 120, None),
                ("é".repeat(64), 120, None),
                ("a".repeat(129), 120, Some("name exceeds 128 bytes")),
                (
                    format!("{}a", "é".repeat(64)),
                    120,
                    Some("name exceeds 128 bytes"),
                ),
                ("ttl-boundary".into(), 1, None),
                ("ttl-boundary".into(), 86_400, None),
                ("ttl-boundary".into(), 0, Some("ttl_seconds")),
                ("ttl-boundary".into(), 86_401, Some("ttl_seconds")),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn playbook_ttl_edits_stop_at_the_admission_limits() {
        let below = Some("is below timers.min_ttl_seconds 30");
        let above = Some("exceeds timers.max_ttl_seconds 1800");
        check_playbook_edits(
            (30, 1800),
            [
                (30, None),
                (1800, None),
                (1, below),
                (29, below),
                (1801, above),
                (86_400, above),
            ]
            .map(|(ttl, error)| ("ttl-limits".into(), ttl, error))
            .into(),
        )
        .await;
    }

    async fn check_playbook_edits(
        (min_ttl, max_ttl): (u32, u32),
        cases: Vec<(String, u32, Option<&str>)>,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let mut settings = test_settings();
        settings.timers.min_ttl_seconds = min_ttl;
        settings.timers.max_ttl_seconds = max_ttl;
        std::fs::write(
            directory.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&settings).unwrap(),
        )
        .unwrap();
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            Arc::new(MockRepository::new()),
            Arc::new(MockAnnouncer::new()),
            directory.path().to_path_buf(),
        )
        .unwrap();
        let app = create_test_router(state);
        let uri = "/v1/config/playbooks";
        let path = directory.path().join("playbooks.yaml");
        let initial = serde_json::to_string(&test_playbooks()).unwrap();
        let (status, _) = correlation_config_request(&app, "PUT", uri, &initial).await;
        assert_eq!(status, StatusCode::OK);

        for (name, ttl, error_field) in cases {
            let before = get_json(&app, uri).await;
            let before_bytes = std::fs::read(&path).unwrap();
            let before_backup = std::fs::read(path.with_extension("yaml.bak")).ok();
            let mut playbooks = test_playbooks();
            playbooks.playbooks[0].name = name.clone();
            playbooks.playbooks[0].steps[0].ttl_seconds = ttl;
            let payload = serde_json::to_string(&playbooks).unwrap();
            let (status, response) = correlation_config_request(&app, "PUT", uri, &payload).await;
            let current = get_json(&app, uri).await;

            if let Some(field) = error_field {
                assert_eq!(status, StatusCode::BAD_REQUEST, "name={name:?}, ttl={ttl}");
                assert!(
                    response["details"]["errors"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|error| { error.as_str().unwrap().contains(field) }),
                    "{response}"
                );
                assert_eq!(
                    current, before,
                    "rejection changed running config or loaded_at"
                );
                assert_eq!(std::fs::read(&path).unwrap(), before_bytes);
                assert_eq!(
                    std::fs::read(path.with_extension("yaml.bak")).ok(),
                    before_backup
                );
            } else {
                assert_eq!(status, StatusCode::OK, "name={name:?}, ttl={ttl}");
                assert_eq!(current, response);
                assert_eq!(current["total_playbooks"], 1);
                assert_eq!(current["playbooks"][0]["name"], name);
                assert_eq!(current["playbooks"][0]["steps"][0]["ttl_seconds"], ttl);
                let saved = Playbooks::load(&path).unwrap();
                assert_eq!(
                    serde_json::to_value(saved).unwrap(),
                    serde_json::to_value(&playbooks).unwrap()
                );
            }
        }
    }

    #[tokio::test]
    async fn correlation_adapter_name_edits_preserve_rejected_config() {
        let directory = tempfile::tempdir().unwrap();
        let app = setup_app_with_config_dir(directory.path().to_path_buf()).await;
        let uri = "/v1/config/correlation";
        let path = directory.path().join("correlation.yaml");
        let initial = prefixd::correlation::CorrelationConfig {
            enabled: true,
            webhook_adapters: vec![basic_webhook_adapter("original")],
            ..Default::default()
        };
        let (status, _) =
            correlation_config_request(&app, "PUT", uri, &serde_json::to_string(&initial).unwrap())
                .await;
        assert_eq!(status, StatusCode::OK);

        for (names, error_fragment) in [
            (vec!["a".to_owned(), "b".repeat(64)], None),
            (
                vec!["duplicate".into(), "duplicate".into()],
                Some("duplicate name"),
            ),
            (vec![String::new()], Some("name must match")),
            (vec!["Upper".into()], Some("name must match")),
            (vec!["a".repeat(65)], Some("name must match")),
        ] {
            let before = get_json(&app, uri).await;
            let before_bytes = std::fs::read(&path).unwrap();
            let before_backup = std::fs::read(path.with_extension("yaml.bak")).ok();
            let config = prefixd::correlation::CorrelationConfig {
                webhook_adapters: names
                    .iter()
                    .map(|name| basic_webhook_adapter(name))
                    .collect(),
                ..initial.clone()
            };
            let (status, response) = correlation_config_request(
                &app,
                "PUT",
                uri,
                &serde_json::to_string(&config).unwrap(),
            )
            .await;
            let current = get_json(&app, uri).await;

            if let Some(fragment) = error_fragment {
                assert_eq!(status, StatusCode::BAD_REQUEST, "names={names:?}");
                assert!(
                    response["details"]["errors"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|error| { error.as_str().unwrap().contains(fragment) }),
                    "{response}"
                );
                assert_eq!(
                    current, before,
                    "rejection changed running config or loaded_at"
                );
                assert_eq!(std::fs::read(&path).unwrap(), before_bytes);
                assert_eq!(
                    std::fs::read(path.with_extension("yaml.bak")).ok(),
                    before_backup
                );
            } else {
                assert_eq!(status, StatusCode::OK, "names={names:?}");
                let running_names: Vec<_> = current["config"]["webhook_adapters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|adapter| adapter["name"].as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(running_names, names);
                let saved = prefixd::correlation::CorrelationConfig::load(&path).unwrap();
                assert_eq!(
                    serde_json::to_value(saved).unwrap(),
                    serde_json::to_value(&config).unwrap()
                );
            }
        }
    }

    #[tokio::test]
    async fn alert_destination_byte_boundaries_preserve_rejected_config() {
        let directory = tempfile::tempdir().unwrap();
        let repo: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
        let state = AppState::new(
            test_settings(),
            test_inventory(),
            test_playbooks(),
            repo,
            Arc::new(MockAnnouncer::new()),
            directory.path().to_path_buf(),
        )
        .unwrap();
        let app = create_test_router(state.clone());
        let uri = "/v1/config/alerting";
        let path = directory.path().join("alerting.yaml");
        let initial = serde_json::json!({
            "destinations": [{"type": "generic", "url": "https://example.com/initial"}],
            "events": [],
        });
        let (status, _) = correlation_config_request(&app, "PUT", uri, &initial.to_string()).await;
        assert_eq!(status, StatusCode::OK);

        for (kind, field, maximum) in [
            ("slack", "webhook_url", 1_024),
            ("discord", "webhook_url", 1_024),
            ("teams", "webhook_url", 1_024),
            ("pagerduty", "events_url", 1_024),
            ("generic", "url", 1_024),
            ("telegram", "chat_id", 64),
        ] {
            for multibyte in [false, true] {
                for extra in [0, 1] {
                    let prefix = if kind == "telegram" {
                        ""
                    } else {
                        "https://example.com/"
                    };
                    let padding_len = maximum - prefix.len();
                    let padding = if multibyte {
                        format!(
                            "{}{}",
                            "é".repeat(padding_len / 2),
                            "a".repeat(padding_len % 2)
                        )
                    } else {
                        "a".repeat(padding_len)
                    };
                    let value = format!("{prefix}{padding}{}", "a".repeat(extra));
                    assert_eq!(value.len(), maximum + extra);
                    let mut destination = serde_json::json!({"type": kind});
                    destination[field] = serde_json::json!(value);
                    match kind {
                        "telegram" => {
                            destination["bot_token"] = serde_json::json!("boundary-test-token")
                        }
                        "pagerduty" => {
                            destination["routing_key"] = serde_json::json!("boundary-test-key")
                        }
                        _ => {}
                    }
                    let config: prefixd::alerting::AlertingConfig = serde_json::from_value(
                        serde_json::json!({"destinations": [destination], "events": []}),
                    )
                    .unwrap();
                    let expected = serde_json::to_value(&config).unwrap();
                    let before = get_json(&app, uri).await;
                    let before_running =
                        serde_json::to_value(state.alerting.read().await.config()).unwrap();
                    let before_loaded_at = *state.alerting_loaded_at.read().await;
                    let before_bytes = std::fs::read(&path).unwrap();
                    let before_backup = std::fs::read(path.with_extension("yaml.bak")).ok();
                    let (status, response) =
                        correlation_config_request(&app, "PUT", uri, &expected.to_string()).await;
                    let current = get_json(&app, uri).await;
                    let current_running =
                        serde_json::to_value(state.alerting.read().await.config()).unwrap();

                    if extra == 0 {
                        assert_eq!(
                            status,
                            StatusCode::OK,
                            "{kind}, multibyte={multibyte}: {response}"
                        );
                        assert_eq!(current, response);
                        assert_eq!(current_running, expected);
                        let saved = prefixd::alerting::AlertingConfig::load(&path).unwrap();
                        assert_eq!(serde_json::to_value(saved).unwrap(), expected);
                    } else {
                        assert_eq!(
                            status,
                            StatusCode::BAD_REQUEST,
                            "{kind}, multibyte={multibyte}"
                        );
                        let error_unit = format!("{field} exceeds {maximum} bytes");
                        assert!(
                            response["details"]["errors"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .any(|error| { error.as_str().unwrap().contains(&error_unit) }),
                            "{response}"
                        );
                        assert_eq!(current, before);
                        assert_eq!(current_running, before_running);
                        assert_eq!(*state.alerting_loaded_at.read().await, before_loaded_at);
                        assert_eq!(std::fs::read(&path).unwrap(), before_bytes);
                        assert_eq!(
                            std::fs::read(path.with_extension("yaml.bak")).ok(),
                            before_backup
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn shared_router_body_limit_accepts_exact_mib_and_rejects_one_more() {
        let (app, repo) = setup_app_correlation_with_repo(1, 0.5).await;
        const LIMIT: usize = 1024 * 1024;
        for declared in [false, true] {
            for (length, expected) in [
                (LIMIT, StatusCode::ACCEPTED),
                (LIMIT + 1, StatusCode::PAYLOAD_TOO_LARGE),
            ] {
                let external_id = format!("body-boundary-{declared}-{length}");
                let payload = serde_json::json!({
                    "event_id": external_id, "timestamp": Timestamp::now(), "source": "detector_a",
                    "victim_ip": "203.0.113.10", "vector": "udp_flood", "confidence": 0.9,
                    "bps": 100000000, "pps": 50000, "top_dst_ports": [53],
                });
                let mut body = payload.to_string();
                body.push_str(&" ".repeat(length - body.len()));
                assert_eq!(body.len(), length);
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                    payload
                );
                let mut request =
                    Request::post("/v1/events").header("content-type", "application/json");
                if declared {
                    request = request.header("content-length", length.to_string());
                }
                let response = app
                    .clone()
                    .oneshot(request.body(Body::from(body)).unwrap())
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    expected,
                    "declared={declared}, length={length}"
                );
                let persisted = repo
                    .find_ban_event_by_external_id("detector_a", &external_id)
                    .await
                    .unwrap();
                assert_eq!(persisted.is_some(), expected == StatusCode::ACCEPTED);
            }
        }
    }
}

#[tokio::test]
async fn test_timeseries_duration_overflow_preserves_auth_and_shape() {
    let app = setup_app_with_bearer().await;
    for metric in ["mitigations", "events"] {
        for (range, bucket) in [
            ("178956971d", "71582789h"),
            ("536870912d", "1073741824h"),
            ("4294967295d", "4294967295h"),
            ("4294967296d", "4294967296h"),
            ("invalid", "invalid"),
            ("0h", "0m"),
        ] {
            let uri = format!("/v1/stats/timeseries?metric={metric}&range={range}&bucket={bucket}");
            let response = app
                .clone()
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
            let response = app
                .clone()
                .oneshot(
                    Request::get(&uri)
                        .header("authorization", format!("Bearer {TEST_TOKEN}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["metric"], metric);
            // Mock checks routing/authentication only; PostgreSQL tests measure intervals.
            assert_eq!(json["buckets"], serde_json::json!([]));
        }
    }
}

/// Dry-run intent must stay a local simulation after a restart in enforced mode.
#[tokio::test]
async fn test_dry_run_mitigation_is_not_announced_after_switch_to_enforced() {
    use prefixd::domain::MitigationStatus;
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());

    // Controller A: dry-run (the fixture default) admits a detector mitigation.
    let dry_run = AppState::new(
        test_settings(),
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    assert!(dry_run.is_dry_run());
    let event = serde_json::json!({"event_id":"dry-run-rehearsal", "timestamp":jiff::Timestamp::now(), "source":"test", "victim_ip":"203.0.113.10", "vector":"udp_flood", "pps":50000, "top_dst_ports":[53], "confidence":0.9});
    let response = create_test_router(dry_run)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    let simulated = repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(simulated.status, MitigationStatus::Active);
    assert!(simulated.expires_at > jiff::Timestamp::now());
    assert_eq!(speaker.announced_count().await, 0, "dry-run sent no RPC");

    // Controller B: same database and speaker, restarted in enforced mode.
    let mut settings = test_settings();
    settings.mode = prefixd::config::OperationMode::Enforced;
    let enforced = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    assert!(!enforced.is_dry_run());
    prefixd::scheduler::ReconciliationLoop::new(
        repo.clone(),
        speaker.clone(),
        30,
        false,
        authority::fence(),
    )
    .with_app_state(enforced)
    .reconcile()
    .await
    .unwrap();

    assert_eq!(
        speaker.announced_count().await,
        0,
        "first enforced reconciliation announced a dry-run simulation"
    );
}

fn dry_run_row(ttl_seconds: u32) -> prefixd::domain::Mitigation {
    use prefixd::domain::{ActionParams, ActionType, MatchCriteria, Mitigation, MitigationIntent};
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test1".into(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.10/32".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds,
            reason: "simulated".into(),

            unban_hold_seconds: 0,
        },
        "203.0.113.10".into(),
        AttackVector::UdpFlood,
    );
    mitigation.activate();
    mitigation.origin_mode = Some(prefixd::config::OperationMode::DryRun);
    mitigation
}

fn enforced_state(repo: Arc<MockRepository>, speaker: Arc<MockAnnouncer>) -> Arc<AppState> {
    let mut settings = test_settings();
    settings.mode = prefixd::config::OperationMode::Enforced;
    AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo,
        speaker,
        ".".into(),
    )
    .unwrap()
}

#[tokio::test]
async fn test_enforced_expiry_of_dry_run_row_never_deletes_speaker_state() {
    use prefixd::domain::{MitigationStatus, mitigation_rule};
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let mut simulated = dry_run_row(600);
    simulated.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
    repo.insert_mitigation(&simulated).await.unwrap();
    // A rule with the same NLRI that prefixd never announced must survive the expiry.
    speaker
        .announce(&mitigation_rule(&simulated).unwrap(), authority::auth())
        .await
        .unwrap();
    let state = enforced_state(repo.clone(), speaker.clone());
    prefixd::scheduler::ReconciliationLoop::new(
        repo.clone(),
        speaker.clone(),
        30,
        false,
        authority::fence(),
    )
    .with_app_state(state)
    .reconcile()
    .await
    .unwrap();
    let expired = repo
        .get_mitigation(simulated.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(expired.status, MitigationStatus::Expired);
    assert_eq!(speaker.announced_count().await, 1, "no speaker deletion");
    assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn test_retiring_dry_run_intent_is_local_audited_and_unblocks_enforced_startup() {
    use prefixd::domain::{
        MitigationStatus, check_enforced_startup, dry_run_intent, retire_dry_run_intent,
    };
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let simulated = dry_run_row(600);
    repo.insert_mitigation(&simulated).await.unwrap();
    let mut enforced = dry_run_row(600);
    enforced.mitigation_id = uuid::Uuid::new_v4();
    enforced.match_criteria.dst_prefix = "203.0.113.11/32".into();
    enforced.scope_hash = enforced.match_criteria.compute_scope_hash();
    enforced.origin_mode = Some(prefixd::config::OperationMode::Enforced);
    repo.insert_mitigation(&enforced).await.unwrap();

    let refusal = check_enforced_startup(repo.as_ref(), "test1")
        .await
        .unwrap_err()
        .to_string();
    assert!(refusal.contains("1 unexpired dry-run"), "{refusal}");
    assert!(refusal.contains("--retire-dry-run-intent"), "{refusal}");
    // Other POPs are not this controller's intent.
    check_enforced_startup(repo.as_ref(), "other-pop")
        .await
        .unwrap();

    assert_eq!(
        retire_dry_run_intent(repo.as_ref(), "test1", None)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        retire_dry_run_intent(repo.as_ref(), "test1", None)
            .await
            .unwrap(),
        0,
        "single-shot: nothing left to retire"
    );
    check_enforced_startup(repo.as_ref(), "test1")
        .await
        .unwrap();
    assert!(
        dry_run_intent(repo.as_ref(), "test1")
            .await
            .unwrap()
            .is_empty()
    );
    let retired = repo
        .get_mitigation(simulated.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retired.status, MitigationStatus::Withdrawn);
    assert_eq!(
        repo.get_mitigation(enforced.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Active,
        "enforced intent is untouched"
    );
    let audit = repo
        .list_audit(&prefixd::db::ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let retirements: Vec<_> = audit
        .iter()
        .filter(|entry| entry.actor_id.as_deref() == Some("retire-dry-run-intent"))
        .collect();
    assert_eq!(retirements.len(), 1);
    assert_eq!(retirements[0].action, "withdraw");
    assert_eq!(
        retirements[0].target_id.as_deref(),
        Some(simulated.mitigation_id.to_string().as_str())
    );

    // Zero speaker calls: retirement had no speaker, and enforced repair skips it.
    let state = enforced_state(repo.clone(), speaker.clone());
    prefixd::scheduler::ReconciliationLoop::new(
        repo.clone(),
        speaker.clone(),
        30,
        false,
        authority::fence(),
    )
    .with_app_state(state)
    .reconcile()
    .await
    .unwrap();
    let announced = speaker.list_active().await.unwrap();
    assert_eq!(announced.len(), 1, "only enforced intent is repaired");
    assert_eq!(announced[0].nlri.dst_prefix, "203.0.113.11/32");
}

#[tokio::test]
async fn test_enforced_detector_event_does_not_extend_a_dry_run_simulation() {
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let simulated = dry_run_row(600);
    repo.insert_mitigation(&simulated).await.unwrap();
    let app = create_test_router(enforced_state(repo.clone(), speaker.clone()));
    let event = serde_json::json!({"event_id":"enforced-over-simulation", "timestamp":jiff::Timestamp::now(), "source":"test", "victim_ip":"203.0.113.10", "vector":"udp_flood", "pps":50000, "top_dst_ports":[53], "confidence":0.9});
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&body).contains("--retire-dry-run-intent"));
    assert!(
        repo.find_ban_event_by_external_id("test", "enforced-over-simulation")
            .await
            .unwrap()
            .is_none(),
        "the detector event stays retryable"
    );
    let unchanged = repo
        .get_mitigation(simulated.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.expires_at, simulated.expires_at);
    assert_eq!(speaker.announced_count().await, 0);
}

#[tokio::test]
async fn test_mitigation_responses_expose_origin_mode_with_null_for_unknown() {
    use prefixd::config::OperationMode;
    let repo = Arc::new(MockRepository::new());
    let mut rows = Vec::new();
    for (i, mode) in [
        Some(OperationMode::DryRun),
        Some(OperationMode::Enforced),
        None,
    ]
    .into_iter()
    .enumerate()
    {
        let mut row = dry_run_row(600);
        row.match_criteria.dst_prefix = format!("203.0.113.{}/32", 20 + i);
        row.scope_hash = row.match_criteria.compute_scope_hash();
        row.origin_mode = mode;
        repo.insert_mitigation(&row).await.unwrap();
        rows.push(row);
    }
    let app = create_test_router(enforced_state(repo, Arc::new(MockAnnouncer::new())));
    let get = |uri: String| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        }
    };

    let list = get("/v1/mitigations".into()).await;
    for (row, expected) in rows.iter().zip([
        serde_json::json!("dry-run"),
        serde_json::json!("enforced"),
        serde_json::Value::Null,
    ]) {
        let id = row.mitigation_id.to_string();
        let item = list["mitigations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["mitigation_id"] == id.as_str())
            .unwrap();
        // Unknown origin is an explicit null, not an omitted field.
        assert_eq!(item.get("origin_mode"), Some(&expected), "list {id}");
        let detail = get(format!("/v1/mitigations/{id}")).await;
        assert_eq!(detail.get("origin_mode"), Some(&expected), "detail {id}");
    }

    let spec = get("/openapi.json".into()).await;
    assert!(
        spec["components"]["schemas"]["MitigationResponse"]["properties"]["origin_mode"]
            .is_object()
    );
}

/// `prefixdctl mitigations list/get/withdraw` show a blackhole's route and withdraw it
/// by ID with an Operator bearer token, which cannot create one (ADR 027).
#[tokio::test]
async fn prefixdctl_lists_gets_and_withdraws_a_blackhole() {
    use prefixd::domain::{
        ActionParams, ActionType, MatchCriteria, MitigationIntent, MitigationStatus,
    };
    const TOKEN: &str = "prefixd_cliblackholetokenAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let mut settings = test_settings();
    settings.mode = prefixd::config::OperationMode::Enforced;
    settings.http.auth.mode = AuthMode::Credentials;
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    settings.blackhole.communities = vec!["64512:7".into()];
    let mut state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let cached = Arc::get_mut(&mut state).unwrap();
    cached.settings.http.auth.mode = AuthMode::Credentials;
    repo.insert_token(TOKEN, "cli-blackhole", TokenScope::Operator, None);
    let mitigation = prefixd::guardrails::admit_blackhole(
        repo.as_ref(),
        &state.settings,
        &test_inventory(),
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test1".into(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.10/32".into(),
                ..Default::default()
            },
            action_type: ActionType::Blackhole,
            action_params: ActionParams::default(),
            ttl_seconds: 600,
            reason: "manual blackhole".into(),

            unban_hold_seconds: 0,
        },
        AttackVector::Unknown,
        None,
        &prefixd::observability::CreationActor::Operator("admin".into()),
        speaker.as_ref(),
        None,
        None,
        &prefixd::clock::SystemClock,
        authority::turn(),
    )
    .await
    .unwrap()
    .mitigation;
    let id = mitigation.mitigation_id.to_string();
    let blackholes = prefixd::bgp::FlowSpecAnnouncer::blackhole(speaker.as_ref()).unwrap();
    assert_eq!(blackholes.list_blackholes().await.unwrap().routes.len(), 1);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, create_test_router(state))
            .await
            .unwrap();
    });
    let cli = |args: &[&str]| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
        command.args(["--api", &api, "--token", TOKEN]).args(args);
        let label = args.join(" ");
        async move {
            let output = command.output().await.unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(
                output.status.success(),
                "{label}\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            stdout
        }
    };

    let list = cli(&["mitigations", "list"]).await;
    let row = list.lines().find(|line| line.starts_with(&id)).unwrap();
    assert!(
        row.contains("203.0.113.10") && row.contains("blackhole"),
        "{list}"
    );
    let get = cli(&["mitigations", "get", &id]).await;
    for line in [
        "Action:         blackhole",
        "Blackhole:      drops all traffic to the victim",
        "Next hop:       192.0.2.66",
        "Communities:    64512:7 65535:666",
    ] {
        assert!(get.contains(line), "{line}\n{get}");
    }
    let json: serde_json::Value =
        serde_json::from_str(&cli(&["--format", "json", "mitigations", "get", &id]).await).unwrap();
    assert_eq!(json["blackhole"]["next_hop"], "192.0.2.66");
    let withdrawn = cli(&[
        "mitigations",
        "withdraw",
        &id,
        "--reason",
        "attack over",
        "--operator",
        "cli",
    ])
    .await;
    assert!(withdrawn.contains(&format!("Withdrawn mitigation {id}")));
    assert_eq!(
        repo.get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Withdrawn
    );
    assert!(
        blackholes
            .list_blackholes()
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    server.abort();
}

/// Neither format of any command prints the marker of a transit provider (ADR 029).
#[tokio::test]
async fn prefixdctl_never_prints_a_provider_marker() {
    let mut settings = test_settings();
    settings.mode = prefixd::config::OperationMode::Enforced;
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    settings.blackhole.upstreams = vec![prefixd::config::UpstreamConfig {
        name: "transit-a".into(),
        marker: "64500:4142001:1".into(),
        prefixes: vec!["203.0.113.0/24".parse().unwrap()],
        edge_routers: vec!["198.51.100.9".parse().unwrap()],
        tested_ipv4: Some("2026-12-01".parse().unwrap()),
        tested_ipv6: None,
    }];
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(
        AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo.clone(),
            Arc::new(MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap(),
    );
    let request = serde_json::json!({
        "victim_ip": "203.0.113.10", "confirm_victim_ip": "203.0.113.10",
        "action": "blackhole", "ttl_seconds": 600, "reason": "attack",
        "upstreams": ["transit-a"],
    });
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/mitigations")
                .header("content-type", "application/json")
                .body(Body::from(request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let rows = repo.list_mitigations_by_ip("203.0.113.10", 10).await;
    let row = rows.unwrap().pop().unwrap();
    let route = row.action_params.blackhole.as_ref().unwrap();
    assert_eq!(route.large_communities, [[64500, 4_142_001, 1]]);
    let id = row.mitigation_id.to_string();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for format in ["table", "json"] {
        for command in [
            &["mitigations", "list"][..],
            &["mitigations", "get", &id],
            &["audit", "list"],
            &["status"],
            &[
                "mitigations",
                "withdraw",
                &id,
                "--reason",
                "over",
                "--operator",
                "cli",
            ],
            &["mitigations", "get", &id],
            &["audit", "list"],
        ] {
            let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                .args(["--api", &api, "--format", format])
                .args(command)
                .env_remove("PREFIXD_TOKEN")
                .env_remove("PREFIXD_TOKEN_FILE")
                .env_remove("PREFIXD_SESSION_COOKIE")
                .output()
                .await
                .unwrap();
            let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
            // The second round withdraws a rule that is over, which fails.
            let over = format == "json" && command.contains(&"withdraw");
            assert_eq!(output.status.success(), !over, "{command:?}: {text}");
            assert!(!text.is_empty(), "{format} {command:?}");
            assert!(!text.contains("4142001"), "{format} {command:?}: {text}");
            if command.starts_with(&["audit"]) && format == "json" {
                assert!(text.contains("transit-a"), "{text}");
            }
            if command.starts_with(&["mitigations", "get"]) {
                assert!(text.contains("transit-a"), "{text}");
            }
        }
    }
    server.abort();
}

/// The controller's own cursors walk every listing to the same rows as one page.
#[tokio::test]
async fn prefixdctl_all_follows_the_controllers_cursors() {
    let app = setup_app_correlation(true, 1, 0.5).await;
    for host in 10..15 {
        let event = make_event_json("detector_a", &format!("203.0.113.{host}"), 0.9);
        post_event(&app, &event).await;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let cli = async |args: &[&str]| {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args(["--api", &api])
            .args(args)
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .output()
            .await
            .unwrap();
        println!(
            "$ prefixdctl {}\n{}{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        (output.status.code(), output.stdout)
    };

    for listing in ["events", "audit", "signal-groups", "mitigations"] {
        let json = ["-f", "json", listing, "list"];
        let (code, whole) = cli(&[&json[..], &["--limit", "1000"]].concat()).await;
        assert_eq!(code, Some(0));
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&whole).unwrap();
        assert!(rows.len() >= 5, "{listing}: {} rows", rows.len());
        for limit in ["1", "2", "5"] {
            let paged = cli(&[&json[..], &["--all", "--limit", limit]].concat()).await;
            assert_eq!(paged, (Some(0), whole.clone()), "{listing} {limit}");
        }
        assert_eq!(cli(&[listing, "list", "--limit", "2"]).await.0, Some(0));
        let (code, stdout) = cli(&[listing, "list", "--cursor", "nope"]).await;
        assert_eq!((code, stdout.is_empty()), (Some(6), true), "{listing}");
        if listing == "signal-groups" {
            let id = rows[0]["group_id"].as_str().unwrap();
            let (code, shown) = cli(&["signal-groups", "show", id]).await;
            assert_eq!(code, Some(0));
            let shown = String::from_utf8(shown).unwrap();
            assert!(shown.contains("detector_a"), "{shown}");
        }
    }
    let (code, filtered) = cli(&["-f", "json", "events", "list", "--search", "113.12"]).await;
    assert_eq!(code, Some(0));
    let filtered: Vec<serde_json::Value> = serde_json::from_slice(&filtered).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0]["victim_ip"], "203.0.113.12");
    assert_eq!(
        cli(&["events", "list", "--outcome", "nope"]).await.0,
        Some(6)
    );
    server.abort();
}

/// Against the real router, whose 401 carries a JSON error: `prefixdctl` without
/// a credential exits 4 with the token hint, and an unknown token is reported as
/// rejected without printing it.
#[tokio::test]
async fn prefixdctl_names_the_token_variables_on_an_unauthenticated_401() {
    const TOKEN: &str = "prefixd_cliunknowntokenAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let mut settings = test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    let mut state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    Arc::get_mut(&mut state).unwrap().settings.http.auth.mode = AuthMode::Credentials;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, create_test_router(state))
            .await
            .unwrap();
    });
    let run = |token: Option<&str>| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
        command
            .args(["--api", &api])
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .env_remove("PREFIXD_API_TOKEN")
            .kill_on_drop(true);
        if let Some(token) = token {
            command.env("PREFIXD_TOKEN", token);
        }
        command.arg("status");
        async move {
            let output = tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
                .await
                .unwrap()
                .unwrap();
            (
                output.status.code(),
                String::from_utf8(output.stdout).unwrap(),
                String::from_utf8(output.stderr).unwrap(),
            )
        }
    };

    let (code, stdout, stderr) = run(None).await;
    assert_eq!(code, Some(4), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("401 Unauthorized: unauthorized: authentication required"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "set PREFIXD_TOKEN or PREFIXD_TOKEN_FILE to an API token, or --session-cookie"
        ),
        "{stderr}"
    );

    let (code, _, stderr) = run(Some(TOKEN)).await;
    assert_eq!(code, Some(4), "{stderr}");
    assert!(stderr.contains("401 Unauthorized"), "{stderr}");
    assert!(stderr.contains("the API token was rejected"), "{stderr}");
    assert!(!stderr.contains("PREFIXD_TOKEN_FILE"), "{stderr}");
    assert!(!stderr.contains(TOKEN), "{stderr}");
    server.abort();
}

/// ADR 028 slice 6: optional source-port, fragment and packet-length fields on
/// manual FlowSpec creation, through the same guardrails, opt-ins and capability check.
mod manual_amplification_match {
    use super::*;

    fn source_state(
        enabled: bool,
        mode: prefixd::config::OperationMode,
        speaker: MockAnnouncer,
    ) -> (Arc<AppState>, Arc<MockRepository>, Arc<MockAnnouncer>) {
        let mut settings = test_settings();
        settings.mode = mode;
        settings.guardrails.allow_src_prefix_match = enabled;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(speaker);
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        (state, repo, speaker)
    }

    #[tokio::test]
    async fn source_prefix_is_opt_in_in_both_modes_and_never_widens_a_rule() {
        use prefixd::config::OperationMode;
        for mode in [OperationMode::DryRun, OperationMode::Enforced] {
            let (state, repo, speaker) = source_state(false, mode, MockAnnouncer::new());
            let (status, body) = post(
                state,
                payload(serde_json::json!({"src_prefix": "198.51.100.0/24"})),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(
                body["error"].as_str().unwrap().contains("source prefix"),
                "{body}"
            );
            assert_eq!(repo.count_active_global().await.unwrap(), 0);
            assert!(speaker.list_active().await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn source_prefix_round_trips_in_both_families_and_dry_run_sends_no_rpc() {
        use prefixd::config::OperationMode;
        for mode in [OperationMode::DryRun, OperationMode::Enforced] {
            for (victim, source, canonical) in [
                ("203.0.113.10", "198.51.100.199/24", "198.51.100.0/24"),
                ("2001:db8::10", "2001:db8:1::abcd/64", "2001:db8:1::/64"),
            ] {
                let (state, repo, speaker) = source_state(true, mode, MockAnnouncer::new());
                let (status, body) = post(state, payload(serde_json::json!({"victim_ip": victim, "protocol": "tcp", "src_prefix": source}))).await;
                assert_eq!(status, StatusCode::CREATED, "{body}");
                assert_eq!(body["src_prefix"], canonical);
                let saved = repo
                    .get_mitigation(body["mitigation_id"].as_str().unwrap().parse().unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(saved.match_criteria.src_prefix.as_deref(), Some(canonical));
                let rules = speaker.list_active().await.unwrap();
                if mode == OperationMode::DryRun {
                    assert!(rules.is_empty());
                } else {
                    assert_eq!(rules.len(), 1);
                    assert_eq!(rules[0].nlri.src_prefix.as_deref(), Some(canonical));
                }
            }
        }
    }

    #[tokio::test]
    async fn different_sources_and_no_source_have_independent_owners_and_withdrawals() {
        let (state, repo, speaker) = source_state(
            true,
            prefixd::config::OperationMode::Enforced,
            MockAnnouncer::new(),
        );
        let mut ids = vec![];
        let mut scopes = std::collections::HashSet::new();
        for source in [None, Some("198.51.100.0/24"), Some("192.0.2.0/24")] {
            let (status, body) = post(
                state.clone(),
                payload(serde_json::json!({"src_prefix": source})),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            assert!(scopes.insert(body["scope_hash"].as_str().unwrap().to_string()));
            ids.push(body["mitigation_id"].as_str().unwrap().to_string());
        }
        let (status, body) = post(
            state.clone(),
            payload(serde_json::json!({"src_prefix": "198.51.100.99/24"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let response = create_test_router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/mitigations/{}/withdraw", ids[1]))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"reason":"source control"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let active = speaker.list_active().await.unwrap();
        assert_eq!(active.len(), 2);
        assert!(active.iter().any(|r| r.nlri.src_prefix.is_none()));
        assert!(
            active
                .iter()
                .any(|r| r.nlri.src_prefix.as_deref() == Some("192.0.2.0/24"))
        );
        assert_eq!(repo.count_active_global().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn unsupported_or_invalid_source_is_refused_before_saving() {
        use prefixd::config::OperationMode;
        let (state, repo, _) = source_state(
            true,
            OperationMode::Enforced,
            MockAnnouncer::without_match_support(),
        );
        let (status, body) = post(
            state,
            payload(serde_json::json!({"src_prefix": "198.51.100.0/24"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("source prefix"),
            "{body}"
        );
        assert_eq!(repo.count_active_global().await.unwrap(), 0);
        for source in [
            "",
            "bad",
            "198.51.100.1",
            "198.51.100.0/33",
            "2001:db8::/64",
            "198.51.100.0/24/0",
        ] {
            let (state, repo, speaker) =
                source_state(true, OperationMode::Enforced, MockAnnouncer::new());
            let (status, body) =
                post(state, payload(serde_json::json!({"src_prefix": source}))).await;
            assert!(status.is_client_error(), "{source}: {status} {body}");
            assert_eq!(repo.count_active_global().await.unwrap(), 0);
            assert!(speaker.list_active().await.unwrap().is_empty());
        }
    }

    fn state(
        allow_fragment: bool,
        allow_length: bool,
        speaker: MockAnnouncer,
    ) -> (Arc<AppState>, Arc<MockRepository>, Arc<MockAnnouncer>) {
        state_with(allow_fragment, allow_length, false, false, speaker)
    }

    fn state_with(
        allow_fragment: bool,
        allow_length: bool,
        allow_tcp_flags: bool,
        allow_icmp_type_code: bool,
        speaker: MockAnnouncer,
    ) -> (Arc<AppState>, Arc<MockRepository>, Arc<MockAnnouncer>) {
        let mut settings = test_settings();
        settings.mode = prefixd::config::OperationMode::Enforced;
        settings.guardrails.allow_fragment_match = allow_fragment;
        settings.guardrails.allow_packet_length_match = allow_length;
        settings.guardrails.allow_tcp_flags_match = allow_tcp_flags;
        settings.guardrails.allow_icmp_type_code_match = allow_icmp_type_code;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(speaker);
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        (state, repo, speaker)
    }

    fn payload(extra: serde_json::Value) -> serde_json::Value {
        let mut body = serde_json::json!({
            "victim_ip": "203.0.113.10", "protocol": "udp", "action": "discard",
            "ttl_seconds": 120, "reason": "reflection"
        });
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        body
    }

    async fn post(
        state: Arc<AppState>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = create_test_router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/mitigations")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn creates_each_component_and_echoes_the_canonical_form() {
        let null = serde_json::Value::Null;
        for (extra, src_ports, fragment, packet_length) in [
            (
                serde_json::json!({ "src_ports": [389, 123, 123] }),
                serde_json::json!([123, 389]),
                null.clone(),
                null.clone(),
            ),
            (
                serde_json::json!({ "fragment": "non_first", "action": "police", "rate_bps": 20_000_000 }),
                serde_json::json!([]),
                serde_json::json!("non_first"),
                null.clone(),
            ),
            (
                serde_json::json!({ "src_ports": [11211], "packet_length": { "min": 1000, "max": 65535 } }),
                serde_json::json!([11211]),
                null.clone(),
                serde_json::json!({ "min": 1000, "max": 65535 }),
            ),
        ] {
            let (state, repo, speaker) = state(true, true, MockAnnouncer::new());
            let (status, body) = post(state, payload(extra.clone())).await;
            assert_eq!(status, StatusCode::CREATED, "{extra}: {body}");
            assert_eq!(body["src_ports"], src_ports, "{body}");
            assert_eq!(body["fragment"], fragment, "{body}");
            assert_eq!(body["packet_length"], packet_length, "{body}");
            assert_eq!(body["protocol"], 17);

            let saved = repo
                .get_mitigation(body["mitigation_id"].as_str().unwrap().parse().unwrap())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                serde_json::to_value(&saved.match_criteria.src_ports).unwrap(),
                src_ports
            );
            // The speaker received every component, not a widened rule.
            let rules = speaker.list_active().await.unwrap();
            assert_eq!(rules.len(), 1);
            let nlri = &rules[0].nlri;
            assert_eq!(serde_json::to_value(&nlri.src_ports).unwrap(), src_ports);
            assert_eq!(serde_json::to_value(nlri.fragment).unwrap(), fragment);
            assert_eq!(
                serde_json::to_value(nlri.packet_length).unwrap(),
                packet_length
            );
        }
    }

    #[tokio::test]
    async fn tcp_flags_reach_the_speaker_and_storage_in_canonical_form() {
        let flags = serde_json::json!({ "set": ["syn"], "not_set": ["ack"] });
        let extra = serde_json::json!({
            "protocol": "tcp", "dst_ports": [443],
            "tcp_flags": { "not_set": ["ack", "ack"], "set": ["syn"] }
        });
        let (state, repo, speaker) = state(false, false, MockAnnouncer::new());
        let (status, body) = post(state.clone(), payload(extra.clone())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(repo.count_active_global().await.unwrap(), 0);
        assert!(speaker.list_active().await.unwrap().is_empty());

        let (state, repo, speaker) = state_with(false, false, true, false, MockAnnouncer::new());
        let (status, body) = post(state, payload(extra)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["tcp_flags"], flags, "{body}");
        let saved = repo
            .get_mitigation(body["mitigation_id"].as_str().unwrap().parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_value(&saved.match_criteria.tcp_flags).unwrap(),
            flags
        );
        let rules = speaker.list_active().await.unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(
            serde_json::to_value(&rules[0].nlri.tcp_flags).unwrap(),
            flags
        );
    }

    #[tokio::test]
    async fn icmp_type_code_reach_speaker_storage_and_withdraw_by_code() {
        let (state, repo, speaker) = state_with(false, false, false, true, MockAnnouncer::new());
        let mut ids = Vec::new();
        for code in [1u8, 2] {
            let extra = serde_json::json!({
                "protocol":"icmp", "dst_ports":[], "icmp_type":8, "icmp_code":code
            });
            let (status, body) = post(state.clone(), payload(extra)).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            assert_eq!(body["icmp_type"], 8);
            assert_eq!(body["icmp_code"], code);
            let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
            ids.push(id);
            let saved = repo.get_mitigation(id).await.unwrap().unwrap();
            assert_eq!(saved.match_criteria.icmp_type, Some(8));
            assert_eq!(saved.match_criteria.icmp_code, Some(code));
            assert_eq!(saved.match_criteria.protocol, Some(1));
        }
        let rules = speaker.list_active().await.unwrap();
        assert_eq!(rules.len(), 2);
        assert!(
            rules
                .iter()
                .any(|rule| { rule.nlri.icmp_type == Some(8) && rule.nlri.icmp_code == Some(1) })
        );
        assert!(
            rules
                .iter()
                .any(|rule| { rule.nlri.icmp_type == Some(8) && rule.nlri.icmp_code == Some(2) })
        );
        let response = create_test_router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/mitigations/{}/withdraw", ids[0]))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"reason":"ICMP code 1 withdrawn"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let remaining = speaker.list_active().await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].nlri.icmp_type, Some(8));
        assert_eq!(remaining[0].nlri.icmp_code, Some(2));
        assert_eq!(
            remaining[0].nlri_hash(),
            prefixd::domain::FlowSpecNlri::from(
                &repo
                    .get_mitigation(ids[1])
                    .await
                    .unwrap()
                    .unwrap()
                    .match_criteria
            )
            .compute_hash()
        );

        // Default-off keeps intent and the speaker untouched.
        let (state, repo, speaker) = state_with(false, false, false, false, MockAnnouncer::new());
        let extra = serde_json::json!({
            "protocol":"icmp", "dst_ports":[], "icmp_type":8, "icmp_code":0
        });
        let (status, body) = post(state, payload(extra)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["code"], "icmp_type_code_match_not_allowed");
        assert_eq!(repo.count_active_global().await.unwrap(), 0);
        assert!(speaker.list_active().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn event_body_icmp_type_is_ignored_and_creates_no_icmp_match() {
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        let mut settings = test_settings_with_correlation(true, 1, 0.5);
        settings.mode = prefixd::config::OperationMode::Enforced;
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        let app = create_test_router(state);
        let event = make_event_json("detector_a", "203.0.113.10", 0.9).replace(
            "\"confidence\"",
            "\"icmp_type\": 8, \"icmp_code\": 0, \"confidence\"",
        );
        let (status, body) = post_event(&app, &event).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let rows = repo
            .list_mitigations(
                None,
                None,
                None,
                None,
                &prefixd::db::MitigationListParams {
                    limit: 100,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].match_criteria.icmp_type.is_none());
        assert!(rows[0].match_criteria.icmp_code.is_none());
        let rules = speaker.list_active().await.unwrap();
        assert_eq!(rules.len(), 1);
        assert!(rules[0].nlri.icmp_type.is_none());
        assert!(rules[0].nlri.icmp_code.is_none());
    }

    #[tokio::test]
    async fn guardrails_refuse_with_422_and_the_reason() {
        let many: Vec<u16> = (1..=9).collect();
        for (allow_fragment, allow_length, extra, reason) in [
            (
                false,
                true,
                serde_json::json!({ "fragment": "non_first" }),
                "guardrails.allow_fragment_match=false",
            ),
            (
                true,
                false,
                serde_json::json!({ "src_ports": [11211], "packet_length": { "min": 1000, "max": 65535 } }),
                "guardrails.allow_packet_length_match=false",
            ),
            (
                true,
                true,
                serde_json::json!({ "protocol": "tcp", "src_ports": [123] }),
                "require protocol 17 (UDP)",
            ),
            (
                true,
                true,
                serde_json::json!({ "src_ports": [123], "fragment": "non_first" }),
                "source ports and fragment cannot share a rule",
            ),
            (
                true,
                true,
                serde_json::json!({ "packet_length": { "min": 1000, "max": 65535 } }),
                "packet length requires source ports",
            ),
            (
                true,
                true,
                serde_json::json!({ "src_ports": [11211], "packet_length": { "min": 28, "max": 65535 } }),
                "min must exceed 28",
            ),
            (
                true,
                true,
                serde_json::json!({ "src_ports": many }),
                "too many source ports: 9 (max=8)",
            ),
        ] {
            let (state, repo, speaker) = state(allow_fragment, allow_length, MockAnnouncer::new());
            let (status, body) = post(state, payload(extra.clone())).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{extra}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains(reason),
                "{extra}: {body}"
            );
            assert_eq!(repo.count_active_global().await.unwrap(), 0);
            assert!(speaker.list_active().await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_speaker_without_support_refuses_before_saving() {
        let (state, repo, _) = state(true, true, MockAnnouncer::without_match_support());
        let (status, body) = post(state, payload(serde_json::json!({ "src_ports": [123] }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("cannot encode the source port match"),
            "{body}"
        );
        assert_eq!(repo.count_active_global().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_blackhole_takes_no_match_fields() {
        for extra in [
            serde_json::json!({ "src_prefix": "198.51.100.0/24" }),
            serde_json::json!({ "src_ports": [123] }),
            serde_json::json!({ "fragment": "non_first" }),
            serde_json::json!({ "packet_length": { "min": 1000, "max": 65535 } }),
            serde_json::json!({ "icmp_type": 8 }),
            serde_json::json!({ "icmp_type": 8, "icmp_code": 0 }),
        ] {
            let (state, repo, _) = state(true, true, MockAnnouncer::new());
            let mut body = payload(extra.clone());
            body["action"] = "blackhole".into();
            body["confirm_victim_ip"] = "203.0.113.10".into();
            body.as_object_mut().unwrap().remove("protocol");
            let (status, response) = post(state, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{extra}: {response}");
            assert!(
                response["error"].as_str().unwrap().contains("src_ports"),
                "{response}"
            );
            assert_eq!(repo.count_active_global().await.unwrap(), 0);
        }
    }
}

/// Manual subnet admission must protect the entire destination, not its first IP.
mod manual_destination_cidr {
    use super::*;
    use prefixd::config::OperationMode;
    use serde_json::{Value, json};

    fn state(
        mode: OperationMode,
        relaxed: bool,
        inventory: Inventory,
    ) -> (Arc<AppState>, Arc<MockRepository>, Arc<MockAnnouncer>) {
        let mut settings = test_settings();
        settings.mode = mode;
        settings.guardrails.allow_src_prefix_match = true;
        settings.guardrails.allow_packet_length_match = true;
        settings.guardrails.allow_fragment_match = true;
        if relaxed {
            settings.guardrails.dst_prefix_minlen = 22;
            settings.guardrails.dst_prefix_minlen_v6 = Some(48);
        }
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        let state = AppState::new(
            settings,
            inventory,
            test_playbooks(),
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        (state, repo, speaker)
    }

    fn owned_inventory() -> Inventory {
        let mut inventory = test_inventory();
        inventory.customers[0].prefixes = vec!["203.0.112.0/22".into(), "2001:db8:1::/48".into()];
        inventory
    }

    // Keep every address but split the /22, so it no longer has one covering prefix.
    fn split_inventory_yaml() -> String {
        let mut split = owned_inventory();
        split.customers[0].prefixes = vec![
            "203.0.112.0/23".into(),
            "203.0.114.0/23".into(),
            "2001:db8:1::/48".into(),
        ];
        serde_saphyr::to_string(&split).unwrap()
    }

    fn payload(target: &str) -> Value {
        json!({"victim_ip": target, "protocol":"udp", "dst_ports":[53], "action":"discard", "ttl_seconds":120, "reason":"subnet under attack"})
    }

    async fn post(state: Arc<AppState>, payload: Value) -> (StatusCode, Value) {
        let response = create_test_router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/mitigations")
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn cidrs_require_explicit_prefix_bounds_in_both_modes() {
        for mode in [OperationMode::DryRun, OperationMode::Enforced] {
            for target in ["203.0.112.0/22", "2001:db8:1::/48"] {
                let (state, repo, speaker) = state(mode, false, owned_inventory());
                let (status, body) = post(state, payload(target)).await;
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
                assert_eq!(repo.count_active_global().await.unwrap(), 0);
                assert!(speaker.list_active().await.unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn exact_cidr_round_trips_and_duplicates_conflict_in_both_modes() {
        for mode in [OperationMode::DryRun, OperationMode::Enforced] {
            for (target, canonical, source) in [
                ("203.0.112.0/22", "203.0.112.0/22", "198.51.100.0/24"),
                ("2001:0DB8:0001::/48", "2001:db8:1::/48", "2001:db8:2::/48"),
            ] {
                let (state, repo, speaker) = state(mode, true, owned_inventory());
                let mut input = payload(target);
                input["src_prefix"] = source.into();
                input["src_ports"] = json!([123, 389]);
                input["packet_length"] = json!({"min":468,"max":65535});
                input["action"] = "police".into();
                input["rate_bps"] = 8_000_000.into();
                let (status, body) = post(state.clone(), input.clone()).await;
                assert_eq!(status, StatusCode::CREATED, "{body}");
                assert_eq!(body["dst_prefix"], canonical);
                assert_eq!(body["victim_ip"], canonical);
                assert_eq!(body["customer_id"], "cust_test");
                assert_eq!(body["src_prefix"], source);
                let stored = repo
                    .get_mitigation(body["mitigation_id"].as_str().unwrap().parse().unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(stored.match_criteria.dst_prefix, canonical);
                assert!(stored.service_id.is_none());
                let rules = speaker.list_active().await.unwrap();
                assert_eq!(rules.len(), usize::from(mode == OperationMode::Enforced));
                if let Some(rule) = rules.first() {
                    assert_eq!(rule.nlri.dst_prefix, canonical);
                    assert_eq!(rule.nlri.src_ports, [123, 389]);
                    assert_eq!(rule.actions[0].rate_bps, Some(8_000_000));
                }
                input["victim_ip"] = canonical.into();
                assert_eq!(post(state, input).await.0, StatusCode::CONFLICT);
                assert_eq!(repo.count_active_global().await.unwrap(), 1);
            }
        }
    }

    #[tokio::test]
    async fn partial_or_conflicting_ownership_and_host_bits_never_reach_speaker() {
        let mut partial = owned_inventory();
        partial.customers[0].prefixes = vec!["203.0.112.0/23".into(), "203.0.114.0/23".into()];
        let mut conflicting = owned_inventory();
        let mut other = conflicting.customers[0].clone();
        other.customer_id = "other".into();
        other.prefixes = vec!["203.0.114.0/24".into()];
        conflicting.customers.push(other);
        for (inventory, target) in [
            (Inventory::new(vec![]), "203.0.112.0/22"),
            (partial, "203.0.112.0/22"),
            (conflicting, "203.0.112.0/22"),
            (owned_inventory(), "203.0.113.1/22"),
            (owned_inventory(), "2001:db8:1::1/48"),
            (owned_inventory(), "203.0.112.0/33"),
        ] {
            let (state, repo, speaker) = state(OperationMode::Enforced, true, inventory);
            let (status, body) = post(state, payload(target)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{target} {body}");
            assert_eq!(repo.count_active_global().await.unwrap(), 0);
            assert!(speaker.list_active().await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn protected_address_inside_cidr_blocks_the_whole_rule() {
        for mode in [OperationMode::DryRun, OperationMode::Enforced] {
            for (target, protected) in [
                ("203.0.112.0/22", "203.0.115.254/32"),
                ("2001:db8:1::/48", "2001:db8:1:ffff::1/128"),
            ] {
                let (state, repo, speaker) = state(mode, true, owned_inventory());
                repo.insert_safelist(protected, "protected canary", None)
                    .await
                    .unwrap();
                let (status, body) = post(state, payload(target)).await;
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
                assert_eq!(repo.count_active_global().await.unwrap(), 0);
                assert!(speaker.list_active().await.unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn cidr_and_host_spellings_share_host_identity_without_requiring_inventory() {
        let (state, repo, _) = state(OperationMode::Enforced, false, Inventory::new(vec![]));
        let (status, body) = post(state.clone(), payload("2001:0DB8::1/128")).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["victim_ip"], "2001:db8::1");
        assert_eq!(
            post(state, payload("2001:db8::1")).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(repo.count_active_global().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn bare_host_text_is_stored_in_canonical_form() {
        let (state, repo, _) = state(OperationMode::Enforced, false, Inventory::new(vec![]));
        let (status, body) = post(state.clone(), payload("2001:0DB8:0:0:0:0:0:1")).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["victim_ip"], "2001:db8::1");
        assert_eq!(body["dst_prefix"], "2001:db8::1/128");
        assert_eq!(
            post(state, payload("2001:db8::1/128")).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(repo.count_active_global().await.unwrap(), 1);
    }

    async fn assert_missing_reload(path: &std::path::Path, expected: &str) {
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = path.into();
        let before = *state.playbooks_loaded_at.read().await;
        let error = state.reload_config().await.unwrap_err();
        assert!(error.public_message().contains(expected), "{error}");
        assert!(!state.inventory.read().await.customers.is_empty());
        assert_eq!(*state.playbooks_loaded_at.read().await, before);
    }

    #[tokio::test]
    async fn missing_reload_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        dir.close().unwrap();
        assert_missing_reload(&path, "inventory.yaml").await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn missing_reload_directory_link_target() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::os::unix::fs::symlink(dir.path().join("unmounted"), &path).unwrap();
        assert_missing_reload(&path, "inventory.yaml").await;
    }

    #[tokio::test]
    async fn missing_reload_directory_contents() {
        let dir = tempfile::tempdir().unwrap();
        assert_missing_reload(dir.path(), "inventory.yaml").await;
    }

    async fn missing_one(file: &str) {
        let dir = tempfile::tempdir().unwrap();
        reload::complete(dir.path(), &test_settings());
        std::fs::remove_file(dir.path().join(file)).unwrap();
        assert_missing_reload(dir.path(), file).await;
    }

    #[tokio::test]
    async fn missing_reload_main() {
        missing_one("prefixd.yaml").await;
    }

    #[tokio::test]
    async fn missing_reload_inventory() {
        missing_one("inventory.yaml").await;
    }

    #[tokio::test]
    async fn missing_reload_playbooks() {
        missing_one("playbooks.yaml").await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reload_refuses_unreadable_files_and_symlink_targets() {
        use std::os::unix::{
            fs::{MetadataExt, PermissionsExt, symlink},
            process::CommandExt,
        };
        use std::{fs, io::ErrorKind};

        let dir = tempfile::tempdir().unwrap();
        if dir.path().metadata().unwrap().uid() == 0 {
            // Mode bits do not reliably deny root. Run this case as an
            // unprivileged child, even when the checkout is private to root.
            let exe = dir.path().join("reload-test");
            fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o711)).unwrap();
            let output = std::process::Command::new(exe)
                .uid(65534)
                .gid(65534)
                .current_dir("/tmp")
                .env("TMPDIR", "/tmp")
                .args([
                    "--exact",
                    "manual_destination_cidr::reload_refuses_unreadable_files_and_symlink_targets",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{output:?}"
            );
            return;
        }

        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let inventory = dir.path().join("inventory.yaml");
        let mut changed = owned_inventory();
        changed.customers[0].name = "Published".into();
        fs::write(&inventory, serde_saphyr::to_string(&changed).unwrap()).unwrap();
        let private = dir.path().join("private");
        fs::create_dir(&private).unwrap();
        let target = private.join("secret");
        fs::write(&target, "private-reload-canary").unwrap();
        let link = dir.path().join("alerting.yaml");
        symlink(&target, &link).unwrap();
        for (blocked, expected) in [
            (dir.path(), "inventory.yaml"),
            (private.as_path(), "alerting.yaml"),
            (target.as_path(), "alerting.yaml"),
        ] {
            let original = blocked.metadata().unwrap().permissions();
            fs::set_permissions(blocked, fs::Permissions::from_mode(0o000)).unwrap();
            let error = fs::read(dir.path().join(expected)).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
            let result = state.reload_config().await;
            fs::set_permissions(blocked, original).unwrap();
            let error = result.unwrap_err();
            assert!(error.public_message().contains(expected), "{error}");
            assert!(!error.to_string().contains("private-reload-canary"));
            assert!(!state.inventory.read().await.customers.is_empty());
        }
        fs::remove_file(link).unwrap();
        prefixd::config::AppConfig::load(dir.path()).unwrap();
        let link = dir.path().join("correlation.yaml");
        symlink(&target, &link).unwrap();
        for blocked in [Some(&private), None] {
            if let Some(path) = blocked {
                fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
                assert_eq!(
                    fs::read(&link).unwrap_err().kind(),
                    ErrorKind::PermissionDenied
                );
            } else {
                fs::remove_file(&target).unwrap();
            }
            let startup = prefixd::config::AppConfig::load(dir.path());
            let result = state.reload_config().await;
            fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
            let error = result.unwrap_err();
            assert!(
                error.public_message().contains("correlation.yaml"),
                "{error}"
            );
            assert!(!state.inventory.read().await.customers.is_empty());
            let error = startup.unwrap_err().to_string();
            assert!(error.contains("correlation.yaml"), "{error}");
        }
        fs::remove_file(link).unwrap();
        state.reload_config().await.unwrap();
        assert_eq!(state.inventory.read().await.customers[0].name, "Published");
    }

    #[tokio::test]
    async fn reload_checks_only_the_effective_correlation_environment() {
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let mut document = serde_json::to_value(&state.settings).unwrap();
        document["correlation"] = json!({"webhook_adapters": [{
            "name":"unused", "enabled":true,
            "auth":{"type":"hmac","secret_env":"PREFIXD_WEBHOOK_TEST_REMOVED","header":"X-Signature"},
            "fields":{"victim_ip":"$.ip"}
        }]});
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&document).unwrap(),
        )
        .unwrap();
        let path = dir.path().join("correlation.yaml");
        std::fs::write(&path, "window_seconds: 123\n").unwrap();
        state.reload_config().await.unwrap();
        assert_eq!(state.correlation_config.read().await.window_seconds, 123);
        std::fs::remove_file(path).unwrap();
        let error = state.reload_config().await.unwrap_err().to_string();
        assert!(
            error.contains("PREFIXD_WEBHOOK_TEST_REMOVED is not set"),
            "{error}"
        );
        assert_eq!(state.correlation_config.read().await.window_seconds, 123);
    }

    #[tokio::test]
    async fn reload_checks_only_the_effective_alerting_environment() {
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let mut document = serde_json::to_value(&state.settings).unwrap();
        document["alerting"] = json!({"destinations": [{
            "type": "pagerduty", "routing_key_env": "PREFIXD_TEST_UNSET_ALERT_SECRET"
        }]});
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&document).unwrap(),
        )
        .unwrap();
        let path = dir.path().join("alerting.yaml");
        std::fs::write(
            &path,
            "destinations:\n  - type: generic\n    url: https://example.com/hook\n",
        )
        .unwrap();
        let report = state.reload_config().await.unwrap();
        assert_eq!(
            report.reloaded,
            ["inventory", "playbooks", "correlation", "alerting"]
        );
        assert!(report.restart_required.is_empty());
        let running = state.alerting.read().await.clone();
        assert_eq!(running.config().destinations.len(), 1);
        std::fs::remove_file(path).unwrap();
        let error = state.reload_config().await.unwrap_err();
        assert!(error.to_string().contains("prefixd.yaml: alerting:"));
        assert!(error.to_string().contains("routing_key_env"));
        assert!(Arc::ptr_eq(&running, &*state.alerting.read().await));
    }

    #[tokio::test]
    async fn invalid_inventory_reload_keeps_previous_inventory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("inventory.yaml"),
            r#"{"customers":[{"customer_id":"typo","name":"Typo","prefixes":["198.51.100.0/33"]}]}"#,
        )
        .unwrap();
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let error = state.reload_config().await.unwrap_err();
        assert!(error.to_string().contains("198.51.100.0/33"), "{error}");
        let inventory = state.inventory.read().await;
        assert!(
            inventory
                .lookup_prefix(&"203.0.112.0/22".parse().unwrap())
                .unwrap()
                .is_some()
        );
    }

    /// A valid inventory is not published when the playbooks fail; the old
    /// reload swapped the inventory before loading playbooks.
    #[tokio::test]
    async fn failed_playbook_reload_keeps_previous_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let inventory = dir.path().join("inventory.yaml");
        std::fs::write(
            &inventory,
            format!("{}\ncustomerz: []\n", split_inventory_yaml()),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("playbooks.yaml"),
            r#"{"playbooks":[{"name":"broken"}]}"#,
        )
        .unwrap();
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let capture = log_capture::CapturedLogs::default();
        let _subscriber = log_capture::capture(
            tracing_subscriber::fmt()
                .json()
                .without_time()
                .with_writer(capture.clone())
                .finish(),
        );
        let error = state.reload_config().await.unwrap_err();
        assert!(error.to_string().contains("playbooks"), "{error}");
        assert!(reload_warnings(&capture).is_empty(), "{}", capture.text());
        assert!(
            state
                .inventory
                .read()
                .await
                .lookup_prefix(&"203.0.112.0/22".parse().unwrap())
                .unwrap()
                .is_some()
        );
        // Control: with valid playbooks, the same inventory publishes.
        std::fs::write(
            dir.path().join("playbooks.yaml"),
            include_str!("../configs/playbooks.yaml"),
        )
        .unwrap();
        state.reload_config().await.unwrap();
        assert_eq!(
            reload_warnings(&capture),
            [(inventory.display().to_string(), "customerz".to_string())]
        );
        assert!(
            state
                .inventory
                .read()
                .await
                .lookup_prefix(&"203.0.112.0/22".parse().unwrap())
                .unwrap()
                .is_none()
        );
    }

    /// `restart_required` compares the file with the running settings: an
    /// unchanged file reports nothing, a changed key its dotted path, and
    /// `alerting` only while no `alerting.yaml` hot-reloads it.
    #[tokio::test]
    async fn reload_reports_restart_required_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let write = |settings: &prefixd::config::Settings| {
            std::fs::write(
                dir.path().join("prefixd.yaml"),
                serde_saphyr::to_string(settings).unwrap(),
            )
            .unwrap()
        };
        write(&state.settings);
        assert!(
            state
                .reload_config()
                .await
                .unwrap()
                .restart_required
                .is_empty()
        );

        let mut edited = state.settings.clone();
        edited.timers.reconciliation_interval_seconds += 1;
        edited.timers.unban_hold_seconds += 60;
        edited.alerting.events = vec![prefixd::alerting::AlertEventType::MitigationCreated];
        edited.correlation.min_sources += 1;
        write(&edited);
        assert_eq!(
            state.reload_config().await.unwrap().restart_required,
            [
                "alerting.events",
                "timers.reconciliation_interval_seconds",
                "timers.unban_hold_seconds"
            ]
        );
        std::fs::write(
            dir.path().join("alerting.yaml"),
            "events:\n  - mitigation.created\n",
        )
        .unwrap();
        assert_eq!(
            state.reload_config().await.unwrap().restart_required,
            [
                "timers.reconciliation_interval_seconds",
                "timers.unban_hold_seconds"
            ]
        );
        // Nothing restart-only was applied.
        assert_ne!(
            state.settings.timers.reconciliation_interval_seconds,
            edited.timers.reconciliation_interval_seconds
        );
        // With `alerting.yaml` gone, inline alerting is compared with the
        // reloaded alerting that is running, not with the startup settings.
        std::fs::remove_file(dir.path().join("alerting.yaml")).unwrap();
        write(&state.settings);
        assert_eq!(
            state.reload_config().await.unwrap().restart_required,
            ["alerting.events"]
        );
    }

    /// `alerting.yaml` gets the editor's semantic validation, so an empty
    /// webhook fails the whole reload instead of replacing working alerting.
    #[tokio::test]
    async fn invalid_alerting_reload_keeps_previous_sections() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("inventory.yaml"), r#"{"customers":[]}"#).unwrap();
        std::fs::write(
            dir.path().join("alerting.yaml"),
            "destinations:\n  - type: slack\n    webhook_url: \"\"\n",
        )
        .unwrap();
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let error = state.reload_config().await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("webhook_url or webhook_url_env is required"),
            "{error}"
        );
        assert!(state.alerting.read().await.config().destinations.is_empty());
        assert!(
            state
                .inventory
                .read()
                .await
                .lookup_prefix(&"203.0.112.0/22".parse().unwrap())
                .unwrap()
                .is_some()
        );
    }

    /// Without `alerting.yaml`, reload refuses inline alerting that the next
    /// startup would refuse, without echoing the URL; nothing is published.
    #[tokio::test]
    async fn unsafe_inline_alerting_reload_keeps_previous_sections() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("inventory.yaml"), split_inventory_yaml()).unwrap();
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let mut settings = state.settings.clone();
        settings.alerting = serde_json::from_value(serde_json::json!({
            "destinations": [{
                "type": "generic",
                "url": "http://example.com/hook?token=request-secret",
            }],
        }))
        .unwrap();
        let path = dir.path().join("prefixd.yaml");
        std::fs::write(&path, serde_saphyr::to_string(&settings).unwrap()).unwrap();
        // The low-level settings loader accepts the URL.
        prefixd::config::Settings::load(&path).unwrap();
        let error = state.reload_config().await.unwrap_err();
        assert!(
            error.to_string().starts_with(
                "prefixd.yaml: alerting: destination[0] (generic): url must use https"
            ),
            "{error}"
        );
        assert!(!error.public_message().contains("request-secret"));
        assert!(
            state
                .inventory
                .read()
                .await
                .lookup_prefix(&"203.0.112.0/22".parse().unwrap())
                .unwrap()
                .is_some()
        );
        // Control: a valid `alerting.yaml` replaces the inline section, so the
        // same prefixd.yaml reloads and the inventory publishes.
        std::fs::write(
            dir.path().join("alerting.yaml"),
            "destinations:\n  - type: generic\n    url: https://example.com/hook\n",
        )
        .unwrap();
        state.reload_config().await.unwrap();
        assert!(
            state
                .inventory
                .read()
                .await
                .lookup_prefix(&"203.0.112.0/22".parse().unwrap())
                .unwrap()
                .is_none()
        );
    }

    /// A present `prefixd.yaml` that fails to load fails the reload even when
    /// `correlation.yaml` supplies correlation; nothing is published.
    #[tokio::test]
    async fn broken_settings_reload_keeps_previous_correlation() {
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let before = state.correlation_config.read().await.min_sources;
        let mut correlation = state.correlation_config.read().await.clone();
        correlation.min_sources = before + 1;
        correlation
            .save(dir.path().join("correlation.yaml"))
            .unwrap();
        std::fs::write(dir.path().join("prefixd.yaml"), "mode: [broken\n").unwrap();
        let error = state.reload_config().await.unwrap_err();
        assert!(error.to_string().starts_with("prefixd.yaml: "), "{error}");
        assert_eq!(state.correlation_config.read().await.min_sources, before);
        // Control: with valid settings, the same correlation.yaml publishes.
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&state.settings).unwrap(),
        )
        .unwrap();
        state.reload_config().await.unwrap();
        assert_eq!(
            state.correlation_config.read().await.min_sources,
            before + 1
        );
    }

    #[tokio::test]
    async fn inventory_reload_publishes_between_lifecycle_operations() {
        use std::future::Future;
        use std::task::Poll;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("inventory.yaml"), split_inventory_yaml()).unwrap();
        let (mut state, _, _) = state(OperationMode::Enforced, true, owned_inventory());
        Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
        reload::complete(dir.path(), &state.settings);
        let destination = "203.0.112.0/22".parse().unwrap();
        let guard = state.mitigation_lock.lock().await;
        let mut reload = std::pin::pin!(state.reload_config());
        std::future::poll_fn(|context| {
            assert!(reload.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(
            state
                .inventory
                .read()
                .await
                .lookup_prefix(&destination)
                .unwrap()
                .is_some()
        );
        drop(guard);
        reload.await.unwrap();
        assert!(
            state
                .inventory
                .read()
                .await
                .lookup_prefix(&destination)
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn test_mitigation_search_rejects_oversized_and_nul_queries() {
    let app = setup_app().await;
    for (query, expected) in [
        ("x".repeat(256), StatusCode::OK),
        ("x".repeat(257), StatusCode::BAD_REQUEST),
        ("β".repeat(129), StatusCode::BAD_REQUEST),
        ("bad\0query".into(), StatusCode::BAD_REQUEST),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/mitigations?q={}", urlencoding::encode(&query)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
}

#[tokio::test]
async fn test_event_search_filter_validation() {
    let app = setup_app().await;
    for filter in [
        "q=%00".to_string(),
        format!("q={}", "a".repeat(257)),
        format!("q={}", "%CE%B2".repeat(129)),
        "source=".into(),
        "vector=".into(),
        "source=%00".into(),
        "vector=%00".into(),
        format!("source={}", "a".repeat(257)),
        format!("vector={}", "%CE%B2".repeat(129)),
        "mitigation_id=".into(),
        "mitigation_id=canaryzz".into(),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/events?{filter}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{filter}");
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"].is_string());
    }
    for filter in [
        "q=".to_string(),
        "limit=20".into(),
        "limit=100&q=UDP&source=All&vector=udp_flood".into(),
        "source=All&vector=all".into(),
        format!("q={}", "%CE%B2".repeat(128)),
        format!("source={}&vector={}", "a".repeat(256), "%CE%B2".repeat(128)),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/events?{filter}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{filter}");
    }
}

#[tokio::test(start_paused = true)]
async fn withdrawal_rate_limit_preserves_retry_delay_for_single_and_bulk() {
    let mut settings = test_settings();
    settings.http.rate_limit = RateLimitConfig {
        events_per_second: 1,
        burst: 1,
    };
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let single = "/v1/mitigations/00000000-0000-0000-0000-000000000001/withdraw";
    for (index, path) in [single, single, "/v1/mitigations/withdraw"]
        .into_iter()
        .enumerate()
    {
        let response = app
            .clone()
            .oneshot(
                Request::post(path)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"reason":"retry test"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        if index == 0 {
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            continue;
        }
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["withdrawal"], "not_saved");
        assert_eq!(error["code"], "rate_limited");
        assert_eq!(error["retry_after_seconds"], 1);
    }
}

#[tokio::test]
async fn ingest_flood_does_not_rate_limit_withdrawal_or_readiness() {
    use axum::extract::ConnectInfo;
    let mut settings = test_settings();
    settings.http.rate_limit = RateLimitConfig {
        events_per_second: 1,
        burst: 3,
    };
    let state = AppState::new(
        settings,
        test_inventory(),
        test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let send = |method: &str, uri: String, peer: &str, body: String| {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .extension(ConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()))
            .body(Body::from(body))
            .unwrap();
        app.clone().oneshot(request)
    };
    let detector = "192.0.2.1:4000";
    let event = serde_json::json!({
        "event_id": "flood-0", "timestamp": jiff::Timestamp::now(), "source": "test",
        "victim_ip": "203.0.113.10", "vector": "udp_flood", "pps": 50000,
        "top_dst_ports": [53], "confidence": 0.9,
    });
    let response = send("POST", "/v1/events".into(), detector, event.to_string())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let id = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["mitigation_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ingest_limited = || {
        prefixd::observability::metrics::HTTP_RATE_LIMITED
            .with_label_values(&["ingest"])
            .get()
    };
    let limited_before = ingest_limited();
    let mut limited = false;
    for _ in 0..20 {
        let status = send("POST", "/v1/events".into(), detector, "{}".into())
            .await
            .unwrap()
            .status();
        limited |= status == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(limited, "flood must exhaust the ingest bucket");
    assert!(
        ingest_limited() > limited_before,
        "ingest 429s must count in prefixd_http_rate_limited_total"
    );

    // Same peer: the operator withdrawal and probes are untouched by the flood.
    let withdraw = send(
        "POST",
        format!("/v1/mitigations/{id}/withdraw"),
        detector,
        serde_json::json!({"reason": "operator"}).to_string(),
    )
    .await
    .unwrap();
    assert_eq!(withdraw.status(), StatusCode::OK);
    for _ in 0..10 {
        let ready = send("GET", "/v1/ready".into(), detector, String::new())
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
    }
    let read = send("GET", "/v1/mitigations".into(), detector, String::new())
        .await
        .unwrap();
    assert_eq!(read.status(), StatusCode::OK);
    // Another detector keeps its own ingest bucket.
    let response = send("POST", "/v1/events".into(), "192.0.2.2:4000", "{}".into())
        .await
        .unwrap();
    assert_ne!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}
