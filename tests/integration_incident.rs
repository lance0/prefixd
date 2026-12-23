mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::MockAnnouncer,
    config::{Asset, AuthMode, Customer, Inventory, PolicyProfile, Service},
    db::{MockRepository, Repository, RepositoryTrait},
    domain::{ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent},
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
            policy_profile: PolicyProfile::Strict,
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
            policy_profile: PolicyProfile::Normal,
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

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, Value, String) {
    let response = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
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
                "policy_profile": "strict",
            }),
            json!({ "service_id": "web-api", "name": "Web API" }),
        ),
        (
            "198.51.100.20",
            json!({
                "customer_id": "prefix-owner",
                "name": "Prefix Owner",
                "policy_profile": "normal",
            }),
            Value::Null,
        ),
        (
            "2001:db8:113::20",
            json!({
                "customer_id": "prefix-owner",
                "name": "Prefix Owner",
                "policy_profile": "normal",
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
