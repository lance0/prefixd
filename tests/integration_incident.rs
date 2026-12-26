mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use jiff::{SignedDuration, Timestamp};
use prefixd::{
    AppState,
    api::create_test_router,
    auth::create_auth_layer,
    bgp::MockAnnouncer,
    config::{Asset, AuthMode, Customer, Inventory, Service},
    db::{MockRepository, Repository, RepositoryTrait},
    domain::{
        ActionParams, ActionType, AttackEvent, AttackVector, MatchCriteria, Mitigation,
        MitigationIntent, MitigationStatus, OperatorRole,
    },
    observability::{ActorType, AuditEntry},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

fn state_with_inventory(repo: Arc<dyn RepositoryTrait>, inventory: Inventory) -> Arc<AppState> {
    AppState::new(
        common::test_settings(),
        inventory,
        common::test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
}

fn state(repo: Arc<dyn RepositoryTrait>) -> Arc<AppState> {
    state_with_inventory(repo, common::test_inventory())
}

fn ownership_inventory() -> Inventory {
    Inventory::new(vec![
        Customer {
            customer_id: "asset-owner".into(),
            name: "Asset Owner".into(),
            prefixes: vec!["203.0.113.0/24".into()],
            services: vec![Service {
                service_id: "web-api".into(),
                name: "Web API".into(),
                assets: vec![Asset {
                    ip: "203.0.113.10".into(),
                    role: None,
                    interface: None,
                }],
                allowed_ports: Default::default(),
            }],
        },
        Customer {
            customer_id: "prefix-owner".into(),
            name: "Prefix Owner".into(),
            prefixes: vec!["198.51.100.0/24".into(), "2001:db8:113::/48".into()],
            services: vec![],
        },
    ])
}

fn owned_mitigation(
    victim: &str,
    customer_id: Option<&str>,
    service_id: Option<&str>,
) -> Mitigation {
    Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: customer_id.map(str::to_string),
            service_id: service_id.map(str::to_string),
            pop: "test-pop".into(),
            match_criteria: MatchCriteria {
                dst_prefix: format!("{victim}/32"),
                protocol: Some(17),
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 300,
            reason: "owned host rule".into(),
            unban_hold_seconds: 0,
        },
        victim.into(),
        AttackVector::Unknown,
    )
}

async fn get_with_cookie(
    app: &axum::Router,
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, Value, String) {
    let mut builder = Request::get(uri);
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let json = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, json, text)
}

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, Value, String) {
    get_with_cookie(app, uri, None).await
}

fn source_only_mitigation() -> Mitigation {
    Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test-pop".into(),
            match_criteria: MatchCriteria {
                dst_prefix: String::new(),
                src_prefix: Some("198.51.100.0/24".into()),
                protocol: Some(17),
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 300,
            reason: "source attack".into(),
            unban_hold_seconds: 0,
        },
        "source-only".into(),
        AttackVector::Unknown,
    )
}

#[tokio::test]
async fn incident_report_input_and_not_found_errors_are_typed_json() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state(repo.clone()));
    let canary = "incident-secret-canary";
    let missing = Uuid::new_v4();
    for (uri, expected_status, expected_code) in [
        (
            "/v1/reports/incident".to_string(),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            format!("/v1/reports/incident?mitigation_id={missing}&ip=203.0.113.10"),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            format!("/v1/reports/incident?ip={canary}"),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            format!("/v1/reports/incident?mitigation_id={missing}"),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            "/v1/reports/incident?mitigation_id=not-a-uuid".to_string(),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
    ] {
        let (status, body, text) = get(&app, &uri).await;
        assert_eq!(status, expected_status, "{uri}: {text}");
        assert_eq!(body["code"], expected_code, "{uri}: {text}");
        assert!(body["error"].is_string(), "{uri}: {text}");
        assert!(!text.contains(canary), "{uri}: {text}");
    }

    let source_only = source_only_mitigation();
    repo.insert_mitigation(&source_only).await.unwrap();
    let (status, body, text) = get(
        &app,
        &format!(
            "/v1/reports/incident?mitigation_id={}",
            source_only.mitigation_id
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert_eq!(body["code"], "validation_failed", "{text}");
    assert!(
        body["error"].as_str().unwrap().contains("source-only"),
        "{text}"
    );
}

#[tokio::test]
async fn ip_history_names_customer_from_asset_or_prefix() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state_with_inventory(repo, ownership_inventory()));
    for (path, customer, service) in [
        (
            "203.0.113.10",
            json!({
                "customer_id": "asset-owner",
                "name": "Asset Owner",
            }),
            json!({ "service_id": "web-api", "name": "Web API" }),
        ),
        (
            "198.51.100.20",
            json!({
                "customer_id": "prefix-owner",
                "name": "Prefix Owner",
            }),
            Value::Null,
        ),
        (
            "2001:db8:113::20",
            json!({
                "customer_id": "prefix-owner",
                "name": "Prefix Owner",
            }),
            Value::Null,
        ),
        ("192.0.2.44", Value::Null, Value::Null),
    ] {
        let (status, body, text) = get(&app, &format!("/v1/ip/{path}/history")).await;
        assert_eq!(status, StatusCode::OK, "{path}: {text}");
        assert_eq!(body["ip"], path, "{path}: {text}");
        assert_eq!(body["customer"], customer, "{path}: {text}");
        assert_eq!(body["service"], service, "{path}: {text}");
    }
}

#[tokio::test]
async fn incident_report_names_customer_from_asset_or_prefix() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state_with_inventory(repo, ownership_inventory()));
    for (ip, expected) in [
        (
            "203.0.113.10",
            Some((
                "- **Customer**: Asset Owner (`asset-owner`)",
                Some("- **Service**: Web API (`web-api`)"),
            )),
        ),
        (
            "198.51.100.20",
            Some(("- **Customer**: Prefix Owner (`prefix-owner`)", None)),
        ),
        (
            "2001:db8:113::20",
            Some(("- **Customer**: Prefix Owner (`prefix-owner`)", None)),
        ),
        ("192.0.2.44", None),
    ] {
        let uri = format!("/v1/reports/incident?ip={}", urlencoding::encode(ip));
        let (status, _, text) = get(&app, &uri).await;
        assert_eq!(status, StatusCode::OK, "{ip}: {text}");
        match expected {
            Some((customer, service)) => {
                assert!(text.contains(customer), "{ip}: {text}");
                match service {
                    Some(service) => assert!(text.contains(service), "{ip}: {text}"),
                    None => assert!(!text.contains("- **Service**:"), "{ip}: {text}"),
                }
            }
            None => {
                assert!(!text.contains("- **Customer**:"), "{ip}: {text}");
                assert!(!text.contains("- **Service**:"), "{ip}: {text}");
            }
        }
    }
}

#[tokio::test]
async fn incident_report_by_mitigation_id_uses_saved_customer_and_known_service() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state_with_inventory(repo.clone(), ownership_inventory()));
    let prefix_host = owned_mitigation("198.51.100.20", Some("prefix-owner"), None);
    let reassigned_host = owned_mitigation("203.0.113.10", Some("prefix-owner"), None);
    let foreign_service = owned_mitigation("203.0.113.10", Some("prefix-owner"), Some("web-api"));
    let asset_host = owned_mitigation("203.0.113.10", Some("asset-owner"), Some("web-api"));
    let removed_customer = owned_mitigation("203.0.113.10", Some("departed-customer"), None);
    for mitigation in [
        &prefix_host,
        &reassigned_host,
        &foreign_service,
        &asset_host,
        &removed_customer,
    ] {
        repo.insert_mitigation(mitigation).await.unwrap();
    }
    for (mitigation, customer, service, absent) in [
        (
            &prefix_host,
            "- **Customer**: Prefix Owner (`prefix-owner`)",
            None,
            Some("Asset Owner"),
        ),
        (
            &reassigned_host,
            "- **Customer**: Prefix Owner (`prefix-owner`)",
            None,
            Some("Asset Owner"),
        ),
        (
            &foreign_service,
            "- **Customer**: Prefix Owner (`prefix-owner`)",
            Some("- **Service**: web-api (`web-api`)"),
            Some("Web API"),
        ),
        (
            &asset_host,
            "- **Customer**: Asset Owner (`asset-owner`)",
            Some("- **Service**: Web API (`web-api`)"),
            None,
        ),
        (
            &removed_customer,
            "- **Customer**: departed-customer (`departed-customer`)",
            None,
            Some("Asset Owner"),
        ),
    ] {
        let (status, _, text) = get(
            &app,
            &format!(
                "/v1/reports/incident?mitigation_id={}",
                mitigation.mitigation_id
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(text.contains(customer), "{text}");
        match service {
            Some(service) => assert!(text.contains(service), "{text}"),
            None => assert!(!text.contains("- **Service**:"), "{text}"),
        }
        if let Some(absent) = absent {
            assert!(!text.contains(absent), "{text}");
        }
    }
}

#[tokio::test]
async fn incident_report_by_mitigation_id_keeps_a_removed_service_id() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state_with_inventory(repo.clone(), ownership_inventory()));
    let mitigation = owned_mitigation("203.0.113.10", Some("asset-owner"), Some("retired-api"));
    repo.insert_mitigation(&mitigation).await.unwrap();
    let (status, _, text) = get(
        &app,
        &format!(
            "/v1/reports/incident?mitigation_id={}",
            mitigation.mitigation_id
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        text.contains("- **Customer**: Asset Owner (`asset-owner`)"),
        "{text}"
    );
    assert!(
        text.contains("- **Service**: retired-api (`retired-api`)"),
        "{text}"
    );
}

#[tokio::test]
async fn incident_report_requires_typed_authentication() {
    let mut settings = common::test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = create_test_router(state);
    let (status, body, text) = get(&app, "/v1/reports/incident?ip=203.0.113.10").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert_eq!(body["code"], "authentication_required", "{text}");
}

#[tokio::test]
async fn incident_report_storage_failure_is_redacted() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://incident-canary-secret@127.0.0.1:1/unused")
        .unwrap();
    pool.close().await;
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool));
    let app = create_test_router(state(repo));
    let (status, body, text) = get(&app, "/v1/reports/incident?ip=203.0.113.10").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
    assert_eq!(
        body,
        json!({
            "code": "internal_error",
            "error": "internal error: incident report could not be generated"
        }),
        "{text}"
    );
    assert!(!text.contains("incident-canary-secret"), "{text}");
    assert!(!text.contains("postgres"), "{text}");
}

fn dated_mitigation(victim: &str, created: Timestamp) -> Mitigation {
    let mut mitigation = owned_mitigation(victim, None, None);
    mitigation.activate();
    mitigation.created_at = created;
    mitigation.updated_at = created;
    mitigation.expires_at = created + SignedDuration::from_secs(600);
    mitigation
}

fn audit_entry(
    actor: &str,
    action: &str,
    mitigation_id: Uuid,
    timestamp: Timestamp,
    reason: &str,
) -> AuditEntry {
    let mut entry = AuditEntry::new(
        ActorType::Operator,
        Some(actor.into()),
        action,
        Some("mitigation"),
        Some(mitigation_id.to_string()),
        json!({"victim_ip": "203.0.113.10", "reason": reason}),
    );
    entry.timestamp = timestamp;
    entry
}

async fn insert_bulk_audit(
    pool: &sqlx::PgPool,
    start: Timestamp,
    actor: &str,
    target_id: Option<Uuid>,
    rows: i32,
) {
    sqlx::query(
        "INSERT INTO audit_log
             (audit_id, timestamp, schema_version, actor_type, actor_id, action, target_type, target_id, details_json)
         SELECT gen_random_uuid(), $1::timestamptz + (g || ' milliseconds')::interval, 1,
                'operator', $2, 'create', 'mitigation',
                COALESCE($3::text, gen_random_uuid()::text),
                '{\"victim_ip\":\"198.51.100.1\"}'::text
         FROM generate_series(0, $4) g",
    )
    .bind(start.to_string())
    .bind(actor)
    .bind(target_id.map(|id| id.to_string()))
    .bind(rows)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn incident_report_keeps_matching_audit_after_newer_foreign_rows_on_postgres() {
    let ctx = common::TestContext::new().await;
    let app = ctx.router().await;
    let created: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let mitigation = dated_mitigation("203.0.113.10", created);
    ctx.repo.insert_mitigation(&mitigation).await.unwrap();
    ctx.repo
        .insert_audit(&audit_entry(
            "alice",
            "create",
            mitigation.mitigation_id,
            created + SignedDuration::from_secs(1),
            "alice: incident create",
        ))
        .await
        .unwrap();
    insert_bulk_audit(
        &ctx.pool,
        created + SignedDuration::from_secs(2),
        "foreign-actor",
        None,
        1000,
    )
    .await;

    let (status, _, text) = get(
        &app,
        &format!(
            "/v1/reports/incident?mitigation_id={}",
            mitigation.mitigation_id
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("## Audit Trail"), "{text}");
    assert!(text.contains("alice"), "{text}");
    assert!(!text.contains("foreign-actor"), "{text}");
    assert!(!text.contains("- **Limit**:"), "{text}");
}

#[tokio::test]
async fn incident_report_states_when_audit_limit_cuts_it_short_on_postgres() {
    let ctx = common::TestContext::new().await;
    let app = ctx.router().await;
    let created: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let mitigation = dated_mitigation("203.0.113.10", created);
    ctx.repo.insert_mitigation(&mitigation).await.unwrap();
    for (actor, offset) in [("oldest-actor", 0), ("newest-actor", 1000)] {
        ctx.repo
            .insert_audit(&audit_entry(
                actor,
                "create",
                mitigation.mitigation_id,
                created + SignedDuration::from_secs(1 + offset),
                &format!("{actor}: reason"),
            ))
            .await
            .unwrap();
    }
    insert_bulk_audit(
        &ctx.pool,
        created + SignedDuration::from_secs(2),
        "bulk-actor",
        Some(mitigation.mitigation_id),
        999,
    )
    .await;

    let (status, _, text) = get(
        &app,
        &format!(
            "/v1/reports/incident?mitigation_id={}",
            mitigation.mitigation_id
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        text.contains(
            "- **Limit**: the audit trail shows the newest 1000 matching entries; older entries are omitted."
        ),
        "{text}"
    );
    assert!(text.contains("newest-actor"), "{text}");
    assert!(!text.contains("oldest-actor"), "{text}");
}

async fn diversion_fixture(ctx: &common::TestContext) -> (prefixd::scrubber::Diversion, Uuid) {
    let mut bgp = ctx.state.settings.bgp.clone();
    bgp.mode = prefixd::config::BgpMode::Sidecar;
    let binding = ctx
        .repo
        .register_speaker_target(
            "test-pop",
            &prefixd::domain::SpeakerTarget::from_config(&bgp).unwrap(),
            false,
        )
        .await
        .unwrap();
    let row: prefixd::scrubber::Diversion = serde_json::from_value(json!({
        "id":Uuid::new_v4(), "controller_incarnation":Uuid::new_v4(), "controller_epoch":1,
        "pop":"test-pop", "customer_id":"customer", "profile":{
            "id":"scrubber-a","revision":"rev-1","router_peers":["192.0.2.1"],
            "policy_binding":"binding","qualification_receipt":"receipt","destinations":["203.0.113.0/24"]
        },
        "rule":{"nlri":{"dst_prefix":"203.0.113.42/32","protocol":17,"dst_ports":[53]},
            "owner":"scrubber-a","revision":1,"target":"192.0.2.99"},
        "created_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:01:00Z",
        "actor":"private-creator","reason":"public creation", "dry_run":false,
        "withdrawal_actor":"private-requester","withdrawal_reason":"private withdrawal",
        "status":"withdrawing","windows":[]
    })).unwrap();
    for (index, mut saved) in [(1, row.clone()), (2, row.clone())] {
        if index == 2 {
            saved.id = Uuid::new_v4();
            saved.rule.nlri.dst_prefix = "203.0.113.43/32".into();
            saved.withdrawal_actor = None;
            saved.withdrawal_reason = Some("automatic expiry".into());
        }
        sqlx::query("INSERT INTO scrubber_diversions (id,pop,victim,customer_id,profile_id,profile_revision,admission_revision,status,created_at,snapshot_json) VALUES ($1,'test-pop',$2::inet,'customer','scrubber-a','rev-1',$3,'withdrawing',now(),$4)")
            .bind(saved.id).bind(saved.victim()).bind(index).bind(serde_json::to_string(&saved).unwrap())
            .execute(&ctx.pool).await.unwrap();
    }
    (row, binding.target_id())
}

async fn read_frame(stream: &mut tokio::net::TcpStream) -> Value {
    use tokio::io::AsyncReadExt;
    assert_eq!(stream.read_u8().await.unwrap(), 0x81);
    let len = match stream.read_u8().await.unwrap() {
        126 => usize::from(stream.read_u16().await.unwrap()),
        n @ 0..=125 => usize::from(n),
        n => panic!("unexpected frame length: {n}"),
    };
    let mut frame = vec![0; len];
    stream.read_exact(&mut frame).await.unwrap();
    serde_json::from_slice(&frame).unwrap()
}

async fn check_feed(
    app: &axum::Router,
    feed: &tokio::sync::broadcast::Sender<prefixd::ws::WsMessage>,
    credential: &str,
    id: Uuid,
    diversion: &prefixd::scrubber::Diversion,
    failures: &mut Vec<String>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(format!("GET /v1/ws/feed HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{credential}\r\n\r\n").as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
            assert!(head.len() < 16_384);
        }
        if credential.starts_with("Authorization:") {
            assert!(head.starts_with(b"HTTP/1.1 401"));
            return;
        }
        assert!(head.starts_with(b"HTTP/1.1 101"));
        while feed.receiver_count() == 0 {
            tokio::task::yield_now().await;
        }
        feed.send(prefixd::ws::WsMessage::MitigationWithdrawn { mitigation_id: id.to_string() }).unwrap();
        assert_eq!(read_frame(&mut stream).await, json!({"type":"mitigation_withdrawn","mitigation_id":id}));
        feed.send(prefixd::ws::WsMessage::DiversionUpdated { diversion: Box::new(diversion.clone()) }).unwrap();
        let frame = read_frame(&mut stream).await;
        assert_eq!(frame["diversion"]["reason"], "public creation");
        if frame.to_string().contains("private") {
            failures.push("diversion frame exposed operator details".into());
        }
        let mut automatic = diversion.clone();
        automatic.withdrawal_actor = None;
        automatic.withdrawal_reason = Some("automatic expiry".into());
        feed.send(prefixd::ws::WsMessage::DiversionUpdated { diversion: Box::new(automatic) }).unwrap();
        assert_eq!(read_frame(&mut stream).await["diversion"]["withdrawal_reason"], "automatic expiry");
        drop(stream);
        while feed.receiver_count() != 0 {
            tokio::task::yield_now().await;
        }
    }).await;
    server.abort();
    let _ = server.await;
    result.unwrap();
}

#[tokio::test]
async fn incident_report_role_matrix_limits_actor_and_reason_details() {
    use argon2::{Argon2, PasswordHasher};

    let ctx = common::TestContext::new().await;
    let (diversion, target_id) = diversion_fixture(&ctx).await;
    let mut live = dated_mitigation("203.0.113.21", Timestamp::now());
    live.reason = "active control".into();
    ctx.repo.insert_mitigation(&live).await.unwrap();
    let created: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let mut mitigation = dated_mitigation("203.0.113.10", created);
    mitigation.status = MitigationStatus::Withdrawn;
    mitigation.withdrawn_at = Some(created + SignedDuration::from_secs(3));
    mitigation.reason = "alice: attack over".into();
    ctx.repo.insert_mitigation(&mitigation).await.unwrap();
    ctx.repo
        .insert_audit(&audit_entry(
            "alice",
            "create",
            mitigation.mitigation_id,
            created + SignedDuration::from_secs(1),
            "alice: created",
        ))
        .await
        .unwrap();
    ctx.repo
        .insert_audit(&audit_entry(
            "alice",
            "withdraw",
            mitigation.mitigation_id,
            created + SignedDuration::from_secs(2),
            "alice: attack over",
        ))
        .await
        .unwrap();

    let mut automatic = dated_mitigation("203.0.113.10", created);
    automatic.withdraw(Some("automatic control".into()));
    ctx.repo.insert_mitigation(&automatic).await.unwrap();
    ctx.repo
        .insert_audit(&prefixd::observability::AuditEntry::mitigation_withdrawn(
            automatic.mitigation_id,
            &automatic.reason,
            None,
        ))
        .await
        .unwrap();
    let mut unknown = dated_mitigation("203.0.113.10", created);
    unknown.withdraw(Some("Detector unban: private".into()));
    ctx.repo.insert_mitigation(&unknown).await.unwrap();
    let mut expired = dated_mitigation("203.0.113.10", created);
    expired.reason = "ttl control".into();
    expired.expire();
    ctx.repo.insert_mitigation(&expired).await.unwrap();

    for (actor_type, reason, source) in [
        ("operator", "private note", None),
        ("operator", "detector control", Some("fastnetmon")),
        ("system", "safelist control", None),
    ] {
        let row = dated_mitigation("203.0.113.10", created);
        ctx.repo.insert_mitigation(&row).await.unwrap();
        let row = ctx
            .repo
            .get_mitigation(row.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        let mut withdrawal = prefixd::domain::WithdrawalRequest::new(
            &row,
            false,
            actor_type,
            "alice",
            reason.into(),
            false,
        )
        .unwrap();
        withdrawal.target_id = Some(target_id);
        withdrawal.detector_source = source.map(str::to_owned);
        let saved = ctx.repo.begin_withdrawal(&withdrawal, None).await.unwrap();
        ctx.repo
            .finish_withdrawal(&saved, &[], None)
            .await
            .unwrap()
            .unwrap();
    }

    let hash = Argon2::default()
        .hash_password_with_salt(b"report-role-password", b"report-role-salt")
        .unwrap()
        .to_string();
    for (username, role) in [
        ("report-viewer", OperatorRole::Viewer),
        ("report-operator", OperatorRole::Operator),
        ("report-admin", OperatorRole::Admin),
    ] {
        ctx.repo
            .create_operator(
                username,
                &hash,
                role,
                None,
                &prefixd::domain::AccessWriter::LocalCli,
            )
            .await
            .unwrap();
    }
    let mut settings = common::test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings.clone(),
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let auth = create_auth_layer(
        ctx.pool.clone(),
        ctx.repo.clone(),
        settings.http.auth,
        false,
    )
    .await;
    let feed = state.ws_broadcast.clone();
    let app = prefixd::api::create_router(state, auth);

    let uri = format!(
        "/v1/reports/incident?mitigation_id={}",
        mitigation.mitigation_id
    );
    let detail = format!("/v1/mitigations/{}", mitigation.mitigation_id);
    let paths = [
        "/v1/mitigations",
        &detail,
        "/v1/ip/203.0.113.10/history",
        &uri,
        "/v1/reports/incident?ip=203.0.113.10",
    ];
    let detector = common::mint_token(
        ctx.repo.as_ref(),
        "reader",
        prefixd::domain::TokenScope::Ingest,
        Some("fastnetmon"),
    )
    .await;
    let mut failures = Vec::new();
    let diversion_detail = format!("/v1/diversions/{}", diversion.id);
    let diversion_paths = ["/v1/diversions", &diversion_detail];
    check_feed(
        &app,
        &feed,
        &format!("Authorization: Bearer {detector}"),
        mitigation.mitigation_id,
        &diversion,
        &mut failures,
    )
    .await;
    for path in paths.into_iter().chain(diversion_paths) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("authorization", format!("Bearer {detector}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let mut ended = mitigation.clone();
    ended.reason = "private note".into();
    let frame = prefixd::ws::WsMessage::MitigationUpdated {
        mitigation: prefixd::api::handlers::MitigationResponse::from(&ended),
    };
    if serde_json::to_string(&frame)
        .unwrap()
        .contains("private note")
    {
        failures.push("shared WebSocket frame exposed operator text".to_string());
    }
    for (username, expect_details) in [
        ("report-viewer", false),
        ("report-operator", true),
        ("report-admin", true),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"username": username, "password": "report-role-password"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{username}");
        let cookie = response.headers()[axum::http::header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        check_feed(
            &app,
            &feed,
            &format!("Cookie: {cookie}"),
            mitigation.mitigation_id,
            &diversion,
            &mut failures,
        )
        .await;
        for path in diversion_paths {
            let (status, _, body) = get_with_cookie(&app, path, Some(&cookie)).await;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            assert!(body.contains("public creation"));
            if path == "/v1/diversions" {
                assert!(body.contains("automatic expiry"));
            }
            for secret in ["private-creator", "private-requester", "private withdrawal"] {
                if body.contains(secret) != expect_details {
                    failures.push(format!("{username}: {path} wrong visibility for {secret}"));
                }
            }
        }
        if !expect_details {
            sqlx::query("ALTER TABLE audit_log RENAME TO offline_audit")
                .execute(&ctx.pool)
                .await
                .unwrap();
            let (status, _, body) = get_with_cookie(&app, "/v1/mitigations", Some(&cookie)).await;
            sqlx::query("ALTER TABLE offline_audit RENAME TO audit_log")
                .execute(&ctx.pool)
                .await
                .unwrap();
            if status != StatusCode::OK
                || !body.contains("active control")
                || !body.contains("ttl control")
                || body.contains("private")
                || body.contains("attack over")
                || body.contains("automatic control")
            {
                failures.push(format!(
                    "origin lookup failure: {status}, expected a redacted list"
                ));
            }
        }
        for path in paths {
            let (status, _, body) = get_with_cookie(&app, path, Some(&cookie)).await;
            assert_eq!(status, StatusCode::OK, "{username}: {path}");
            for secret in [
                "alice: attack over",
                "private note",
                "Detector unban: private",
            ] {
                if (path != detail || secret == "alice: attack over")
                    && body.contains(secret) != expect_details
                {
                    failures.push(format!("{username}: {path} wrong visibility for {secret}"));
                }
            }
            if path != detail {
                for public in [
                    "automatic control",
                    "ttl control",
                    "detector control",
                    "safelist control",
                ] {
                    if !body.contains(public) {
                        failures.push(format!("{username}: {path} missing {public}"));
                    }
                }
            }
        }
        let (status, _, text) = get_with_cookie(&app, &uri, Some(&cookie)).await;
        assert_eq!(status, StatusCode::OK, "{username}: {text}");
        assert!(text.contains("## Audit Trail"), "{username}: {text}");
        if expect_details {
            assert!(text.contains("alice"), "{username}: {text}");
            assert!(text.contains("alice: attack over"), "{username}: {text}");
            assert!(
                text.contains("| Timestamp | Action | Actor | Target |"),
                "{username}: {text}"
            );
        } else {
            assert!(!text.contains("alice"), "{username}: {text}");
            assert!(!text.contains("alice: created"), "{username}: {text}");
            assert!(!text.contains("attack over"), "{username}: {text}");
            assert!(
                text.contains("| Timestamp | Action | Target |"),
                "{username}: {text}"
            );
            assert!(
                text.contains("| Audit | `withdraw` on `"),
                "{username}: {text}"
            );
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test]
async fn incident_report_states_when_the_mitigation_limit_cuts_it_short() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state(repo.clone()));
    let created: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    for index in 0..1001 {
        let mut mitigation = dated_mitigation("203.0.113.10", created);
        mitigation.created_at = created + SignedDuration::from_secs(index);
        repo.insert_mitigation(&mitigation).await.unwrap();
    }
    let (status, _, text) = get(&app, "/v1/reports/incident?ip=203.0.113.10").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        text.contains(
            "- **Limit**: mitigations show the newest 100; older mitigations are omitted."
        ),
        "{text}"
    );
    assert!(!text.contains("- **Limit**: host events"), "{text}");
}

fn reported_event(victim: &str, timestamp: Timestamp) -> AttackEvent {
    AttackEvent::from_input(
        serde_json::from_value(json!({
            "timestamp": timestamp.to_string(),
            "source": "detector",
            "victim_ip": victim,
            "vector": "udp_flood",
        }))
        .unwrap(),
    )
}

#[tokio::test]
async fn incident_report_keeps_the_audit_of_a_detector_whose_clock_runs_ahead() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state(repo.clone()));
    let received: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let event = reported_event("203.0.113.10", received + SignedDuration::from_secs(30));
    repo.insert_event(&event).await.unwrap();
    let mut refusal = audit_entry("detector", "reject_rule", event.event_id, received, "quota");
    refusal.target_type = Some("event".into());
    repo.insert_audit(&refusal).await.unwrap();

    let (status, _, text) = get(&app, "/v1/reports/incident?ip=203.0.113.10").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("reject_rule"), "{text}");
}

#[tokio::test]
async fn incident_report_states_when_the_event_limit_cuts_it_short() {
    let repo = Arc::new(MockRepository::new());
    let app = create_test_router(state(repo.clone()));
    let received: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    for index in 0..1001 {
        let event = reported_event("203.0.113.10", received + SignedDuration::from_secs(index));
        repo.insert_event(&event).await.unwrap();
    }
    let (status, _, text) = get(&app, "/v1/reports/incident?ip=203.0.113.10").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        text.contains("- **Limit**: host events show the newest 1000; older events are omitted."),
        "{text}"
    );
}
