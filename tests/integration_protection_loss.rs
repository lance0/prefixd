//! Confirmation for broad safelist entries and large reloads that remove
//! protection from new detector host rules (ADR 046).

mod common;

use argon2::{Argon2, PasswordHasher};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use prefixd::AppState;
use prefixd::alerting::AlertingConfig;
use prefixd::bgp::MockAnnouncer;
use prefixd::config::{
    AllowedPorts, Asset, AuthMode, Customer, Inventory, Playbooks, PolicyProfile, Service,
    Settings, TlsConfig,
};
use prefixd::correlation::CorrelationConfig;
use prefixd::db::{MockRepository, RepositoryTrait};
use prefixd::domain::{OperatorRole, TokenScope};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Barrier;
use tower::ServiceExt;
use tower_sessions::MemoryStore;

const PASSWORD: &str = "protection-loss-test-password";
const RELOAD: &str = "/v1/config/reload";
const SAFELIST: &str = "/v1/safelist";

struct Fixture {
    dir: tempfile::TempDir,
    repo: Arc<MockRepository>,
    app: Router,
}

fn settings(mode: AuthMode) -> Settings {
    let mut settings = common::test_settings();
    settings.http.auth.mode = mode;
    if mode == AuthMode::Mtls {
        settings.http.tls = Some(TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
            ca_path: Some("ca.pem".into()),
        });
    }
    settings
}

fn write_file(dir: &Path, name: &str, content: &str) {
    std::fs::write(dir.join(name), content).unwrap();
}

fn fixture_with(
    settings: Settings,
    inventory: Inventory,
    books: Playbooks,
    extra_files: &[(&str, &str)],
) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "prefixd.yaml",
        &serde_saphyr::to_string(&settings).unwrap(),
    );
    write_file(
        dir.path(),
        "inventory.yaml",
        &serde_saphyr::to_string(&inventory).unwrap(),
    );
    write_file(
        dir.path(),
        "playbooks.yaml",
        &serde_saphyr::to_string(&books).unwrap(),
    );
    for (name, content) in extra_files {
        write_file(dir.path(), name, content);
    }
    let repo = Arc::new(MockRepository::new());
    let state = AppState::new(
        settings,
        inventory,
        books,
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        dir.path().to_path_buf(),
    )
    .expect("create protection loss fixture state");
    let app =
        prefixd::api::create_test_router_with_session_store(state.clone(), MemoryStore::default());
    Fixture { dir, repo, app }
}

fn fixture(mode: AuthMode, inventory: Inventory) -> Fixture {
    fixture_with(settings(mode), inventory, common::test_playbooks(), &[])
}

fn network_customer(id: &str, name: &str, prefixes: &[&str]) -> Customer {
    Customer {
        customer_id: id.into(),
        name: name.into(),
        prefixes: prefixes
            .iter()
            .map(|prefix| (*prefix).to_string())
            .collect(),
        policy_profile: PolicyProfile::Normal,
        services: Vec::new(),
    }
}

fn asset_customer(id: &str, name: &str, assets: &[&str]) -> Customer {
    Customer {
        customer_id: id.into(),
        name: name.into(),
        prefixes: Vec::new(),
        policy_profile: PolicyProfile::Normal,
        services: vec![Service {
            service_id: "svc".into(),
            name: "Service".into(),
            assets: assets
                .iter()
                .map(|ip| Asset {
                    ip: (*ip).into(),
                    role: None,
                    interface: None,
                })
                .collect(),
            allowed_ports: AllowedPorts::default(),
        }],
    }
}

fn inventory(customers: Vec<Customer>) -> Inventory {
    Inventory::new(customers)
}

fn inventory_one(id: &str, name: &str, prefix: &str) -> Inventory {
    inventory(vec![network_customer(id, name, &[prefix])])
}

fn write_inventory(dir: &Path, inventory: &Inventory) {
    write_file(
        dir,
        "inventory.yaml",
        &serde_saphyr::to_string(inventory).unwrap(),
    );
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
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
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json, text)
}

async fn reload(
    app: &Router,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    send(app, "POST", RELOAD, headers, body).await
}

async fn safelist_add(
    app: &Router,
    headers: &[(&str, &str)],
    prefix: &str,
    reason: Option<&str>,
    confirm: Option<&str>,
) -> (StatusCode, Value, String) {
    let mut body = json!({"prefix": prefix});
    if let Some(reason) = reason {
        body["reason"] = json!(reason);
    }
    if let Some(confirm) = confirm {
        body["confirm_protection_loss"] = json!(confirm);
    }
    send(app, "POST", SAFELIST, headers, Some(body)).await
}

async fn login(app: &Router, repo: &MockRepository, username: &str, role: OperatorRole) -> String {
    let hash = Argon2::default()
        .hash_password_with_salt(PASSWORD.as_bytes(), b"protection-loss-tests")
        .unwrap()
        .to_string();
    repo.create_operator(
        username,
        &hash,
        role,
        None,
        &prefixd::domain::AccessWriter::LocalCli,
    )
    .await
    .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"username": username, "password": PASSWORD}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn assert_decimal(value: &Value) {
    let text = value
        .as_str()
        .unwrap_or_else(|| panic!("expected a decimal string, got {value}"));
    assert!(
        !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()),
        "{text:?}"
    );
}

fn assert_delta_shape(value: &Value, label: &str) {
    assert!(value.is_object(), "{label}: {value}");
    assert_decimal(&value["addresses_added"]);
    assert_decimal(&value["addresses_removed"]);
    assert!(
        value["customers_added"].as_u64().is_some(),
        "{label}: {value}"
    );
    assert!(
        value["customers_removed"].as_u64().is_some(),
        "{label}: {value}"
    );
}

fn assert_impact_shape(value: &Value) {
    assert!(value.is_object(), "{value}");
    assert_delta_shape(&value["ipv4"], "ipv4");
    assert_delta_shape(&value["ipv6"], "ipv6");
    let customers = value["customers"]
        .as_array()
        .unwrap_or_else(|| panic!("customers sample missing: {value}"));
    assert!(customers.len() <= 10, "{value}");
    for customer in customers {
        assert!(customer["id"].as_str().is_some(), "{customer}");
        assert!(customer["name"].as_str().is_some(), "{customer}");
    }
    assert!(value["omitted"].as_u64().is_some(), "{value}");
}

fn assert_delta_values(
    delta: &Value,
    added: &str,
    removed: &str,
    customers_added: u64,
    customers_removed: u64,
) {
    assert_eq!(delta["addresses_added"].as_str(), Some(added), "{delta}");
    assert_eq!(
        delta["addresses_removed"].as_str(),
        Some(removed),
        "{delta}"
    );
    assert_eq!(
        delta["customers_added"].as_u64(),
        Some(customers_added),
        "{delta}"
    );
    assert_eq!(
        delta["customers_removed"].as_u64(),
        Some(customers_removed),
        "{delta}"
    );
}

fn assert_protection_loss(status: StatusCode, body: &Value, text: &str) -> String {
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert_eq!(body["code"], "protection_loss_unconfirmed", "{text}");
    let details = body["details"]
        .as_object()
        .unwrap_or_else(|| panic!("missing details: {text}"));
    let digest = details
        .get("digest")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing digest: {text}"));
    assert!(!digest.is_empty(), "{text}");
    let reason = details
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing reason: {text}"));
    assert!(!reason.is_empty(), "{text}");
    let impact = details
        .get("impact")
        .unwrap_or_else(|| panic!("missing impact: {text}"));
    assert_impact_shape(impact);
    digest.to_owned()
}

fn assert_sample_bounds(customers: &[Value]) {
    for customer in customers {
        for field in ["id", "name"] {
            let text = customer[field].as_str().unwrap();
            assert!(
                !text.chars().any(char::is_control),
                "{field} has a raw control character: {text:?}"
            );
            assert!(
                text.chars().count() <= 80,
                "{field} exceeds 80 characters: {}",
                text.chars().count()
            );
        }
    }
}

#[tokio::test]
async fn reload_refuses_full_family_loss_with_exact_counts() {
    for (prefix, family, other, expected) in [
        ("0.0.0.0/0", "ipv4", "ipv6", "4294967296"),
        (
            "::/0",
            "ipv6",
            "ipv4",
            "340282366920938463463374607431768211456",
        ),
    ] {
        let f = fixture(
            AuthMode::None,
            inventory_one("cust_full", "Full family", prefix),
        );
        write_inventory(f.dir.path(), &inventory(Vec::new()));

        let (status, body, text) = reload(&f.app, &[], None).await;
        let digest = assert_protection_loss(status, &body, &text);
        let impact = &body["details"]["impact"];
        assert_delta_values(&impact[family], "0", expected, 0, 1);
        assert_delta_values(&impact[other], "0", "0", 0, 0);
        assert_eq!(impact["customers"].as_array().unwrap().len(), 1);
        assert_eq!(impact["customers"][0]["id"], "cust_full");
        assert_eq!(impact["omitted"], 0);

        let (status, current, text) = send(&f.app, "GET", "/v1/config/inventory", &[], None).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(current["total_customers"], 1, "{current}");

        let (status, report, text) = reload(
            &f.app,
            &[],
            Some(json!({"confirm_protection_loss": digest})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let protection = &report["protection"];
        assert_impact_shape(protection);
        assert_delta_values(&protection[family], "0", expected, 0, 1);
        assert_delta_values(&protection[other], "0", "0", 0, 0);

        let (status, current, text) = send(&f.app, "GET", "/v1/config/inventory", &[], None).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(current["total_customers"], 0, "{current}");
    }
}

#[tokio::test]
async fn family_deltas_are_separate_and_report_additions() {
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_v4", "IPv4 customer", "203.0.113.0/24"),
    );
    write_inventory(
        f.dir.path(),
        &inventory_one("cust_v6", "IPv6 customer", "2001:db8::/64"),
    );

    let (status, body, text) = reload(&f.app, &[], None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let impact = &body["details"]["impact"];
    // A large IPv6 addition does not hide a lost IPv4 prefix.
    assert_delta_values(&impact["ipv4"], "0", "256", 0, 1);
    assert_delta_values(&impact["ipv6"], "18446744073709551616", "0", 1, 0);
    assert_eq!(impact["omitted"], 0);

    let (status, report, text) = reload(
        &f.app,
        &[],
        Some(json!({"confirm_protection_loss": digest})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let protection = &report["protection"];
    assert_delta_values(&protection["ipv4"], "0", "256", 0, 1);
    assert_delta_values(&protection["ipv6"], "18446744073709551616", "0", 1, 0);
}

#[tokio::test]
async fn small_loss_and_renames_need_no_confirmation_but_equal_sized_moves_do() {
    let mut customers: Vec<Customer> = (0..20)
        .map(|index| {
            let prefix = format!("10.{index}.0.0/24");
            network_customer(
                &format!("cust_{index:02}"),
                &format!("Customer {index:02}"),
                &[prefix.as_str()],
            )
        })
        .collect();
    customers.pop();
    let f = fixture(
        AuthMode::None,
        inventory(
            (0..20)
                .map(|index| {
                    let prefix = format!("10.{index}.0.0/24");
                    network_customer(
                        &format!("cust_{index:02}"),
                        &format!("Customer {index:02}"),
                        &[prefix.as_str()],
                    )
                })
                .collect(),
        ),
    );
    write_inventory(f.dir.path(), &inventory(customers));

    // 5% of addresses and customers stay below the 10% tripwire.
    let (status, report, text) = reload(&f.app, &[], Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let protection = &report["protection"];
    assert_impact_shape(protection);
    assert_delta_values(&protection["ipv4"], "0", "256", 0, 1);
    assert_delta_values(&protection["ipv6"], "0", "0", 0, 0);

    // Renaming a customer ID over the same addresses changes no protection.
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_old", "Old name", "203.0.113.0/24"),
    );
    write_inventory(
        f.dir.path(),
        &inventory_one("cust_new", "New name", "203.0.113.0/24"),
    );
    let (status, report, text) = reload(&f.app, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let protection = &report["protection"];
    assert_impact_shape(protection);
    assert_delta_values(&protection["ipv4"], "0", "0", 0, 0);
    assert_delta_values(&protection["ipv6"], "0", "0", 0, 0);
    assert_eq!(protection["omitted"], 0);

    // Moving a prefix to the same-sized replacement reports both sides.
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_move", "Move", "203.0.113.0/24"),
    );
    write_inventory(
        f.dir.path(),
        &inventory_one("cust_move", "Move", "198.51.100.0/24"),
    );
    let (status, body, text) = reload(&f.app, &[], None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let impact = &body["details"]["impact"];
    assert_delta_values(&impact["ipv4"], "256", "256", 1, 1);
    let (status, report, text) = reload(
        &f.app,
        &[],
        Some(json!({"confirm_protection_loss": digest})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_delta_values(&report["protection"]["ipv4"], "256", "256", 1, 1);
}

#[tokio::test]
async fn customer_tripwire_asks_when_the_address_share_is_tiny() {
    let mut customers = vec![network_customer("cust_big", "Big", &["10.0.0.0/8"])];
    for index in 0..9 {
        let prefix = format!("203.0.{index}.0/24");
        customers.push(network_customer(
            &format!("cust_small_{index}"),
            &format!("Small {index}"),
            &[prefix.as_str()],
        ));
    }
    let f = fixture(AuthMode::None, inventory(customers.clone()));
    customers.remove(1);
    write_inventory(f.dir.path(), &inventory(customers));

    // One of ten customers is lost; the address share is far below 10%.
    let (status, body, text) = reload(&f.app, &[], None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let impact = &body["details"]["impact"];
    assert_delta_values(&impact["ipv4"], "0", "256", 0, 1);
    assert_delta_values(&impact["ipv6"], "0", "0", 0, 0);
    let (status, report, text) = reload(
        &f.app,
        &[],
        Some(json!({"confirm_protection_loss": digest})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_delta_values(&report["protection"]["ipv4"], "0", "256", 0, 1);
}

#[tokio::test]
async fn overlapping_and_already_safelisted_coverage_is_counted_once() {
    let f = fixture(
        AuthMode::None,
        inventory(vec![
            network_customer("cust_a", "Customer A", &["203.0.113.0/24"]),
            network_customer("cust_b", "Customer B", &["203.0.113.0/24"]),
        ]),
    );
    write_inventory(
        f.dir.path(),
        &inventory(vec![network_customer(
            "cust_b",
            "Customer B",
            &["203.0.113.0/24"],
        )]),
    );
    let (status, report, text) = reload(&f.app, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_delta_values(&report["protection"]["ipv4"], "0", "0", 0, 0);

    write_inventory(f.dir.path(), &inventory(Vec::new()));
    let (status, body, text) = reload(&f.app, &[], None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let impact = &body["details"]["impact"];
    assert_delta_values(&impact["ipv4"], "0", "256", 0, 1);
    let (status, _, text) = reload(
        &f.app,
        &[],
        Some(json!({"confirm_protection_loss": digest})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");

    // An approved partial exemption reduces the baseline for the reload.
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_large", "Large", "203.0.113.0/24"),
    );
    let (status, body, text) = safelist_add(&f.app, &[], "203.0.113.0/25", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let (status, _, text) = safelist_add(&f.app, &[], "203.0.113.0/25", None, Some(&digest)).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    write_inventory(f.dir.path(), &inventory(Vec::new()));
    let (status, body, text) = reload(&f.app, &[], None).await;
    let digest = assert_protection_loss(status, &body, &text);
    assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "128", 0, 1);
    let (status, report, text) = reload(
        &f.app,
        &[],
        Some(json!({"confirm_protection_loss": digest})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_delta_values(&report["protection"]["ipv4"], "0", "128", 0, 1);
}

#[tokio::test]
async fn empty_inventory_asks_even_when_the_safelist_leaves_no_protection() {
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_exempt", "Exempt", "203.0.113.0/24"),
    );
    let (status, body, text) = safelist_add(&f.app, &[], "203.0.113.0/24", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "256", 0, 1);
    let (status, _, text) = safelist_add(&f.app, &[], "203.0.113.0/24", None, Some(&digest)).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");

    write_inventory(f.dir.path(), &inventory(Vec::new()));
    let (status, body, text) = reload(&f.app, &[], None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let impact = &body["details"]["impact"];
    assert_delta_values(&impact["ipv4"], "0", "0", 0, 0);
    assert_delta_values(&impact["ipv6"], "0", "0", 0, 0);
    assert_eq!(impact["omitted"], 0);
    let (status, report, text) = reload(
        &f.app,
        &[],
        Some(json!({"confirm_protection_loss": digest})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_delta_values(&report["protection"]["ipv4"], "0", "0", 0, 0);
}

#[tokio::test]
async fn safelist_default_routes_always_ask_even_with_empty_inventory() {
    let f = fixture(AuthMode::None, inventory(Vec::new()));
    for prefix in ["0.0.0.0/0", "::/0"] {
        let (status, body, text) =
            safelist_add(&f.app, &[], prefix, Some("planned maintenance"), None).await;
        let digest = assert_protection_loss(status, &body, &text);
        let impact = &body["details"]["impact"];
        assert_delta_values(&impact["ipv4"], "0", "0", 0, 0);
        assert_delta_values(&impact["ipv6"], "0", "0", 0, 0);
        assert!(impact["customers"].as_array().unwrap().is_empty());
        assert_eq!(impact["omitted"], 0);
        let (status, _, text) = safelist_add(
            &f.app,
            &[],
            prefix,
            Some("planned maintenance"),
            Some(&digest),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{text}");
    }

    // A repeated broad entry still asks, even though it matches a stored row.
    let (status, body, text) = safelist_add(&f.app, &[], "0.0.0.0/0", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let (status, _, text) = safelist_add(&f.app, &[], "0.0.0.0/0", None, Some(&digest)).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let (status, entries, text) = send(&f.app, "GET", SAFELIST, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(entries.as_array().unwrap().len(), 2, "{entries}");
}

#[tokio::test]
async fn reload_distinguishes_expected_review_from_corrupt_storage() {
    use sha2::{Digest, Sha256};
    let f = fixture(AuthMode::None, common::test_inventory());
    write_inventory(f.dir.path(), &inventory(vec![]));
    let logs = common::log_capture::CapturedLogs::default();
    let _guard = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let refused = prefixd::observability::CONFIG_RELOADS.with_label_values(&["refused"]);
    let before = refused.get();
    let (status, body, text) = reload(&f.app, &[], None).await;
    assert_protection_loss(status, &body, &text);
    let output = logs.text();
    assert!(
        output.lines().any(|line| line.contains("WARN")
            && line.contains("configuration reload requires protection review")),
        "{output}"
    );
    assert!(!output.contains("reload_config failed"), "{output}");
    assert!(refused.get() > before);

    const INVALID: &str = "bad-prefix-canary";
    f.repo.insert_safelist(INVALID, "seed", None).await.unwrap();
    let (status, _, text) = reload(&f.app, &[], None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    let output = logs.text();
    assert!(
        output.contains(&hex::encode(Sha256::digest(INVALID))),
        "{output}"
    );
    assert!(!text.contains(INVALID) && !output.contains(INVALID));
}

#[tokio::test]
async fn reload_accepts_legacy_objects_and_null_but_not_positional_approval() {
    let f = fixture(AuthMode::None, common::test_inventory());
    for input in [
        None,
        Some(Value::Null),
        Some(json!({"source":"script"})),
        Some(json!({"confirm_protection_loss":null})),
    ] {
        let (status, _, text) = reload(&f.app, &[], input).await;
        assert_eq!(status, StatusCode::OK, "{text}");
    }
    for input in [
        json!(true),
        json!(["digest"]),
        json!({"confirm_protection_loss":123}),
    ] {
        let (status, _, text) = reload(&f.app, &[], Some(input)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    }
}

#[tokio::test]
async fn partial_exemptions_cannot_silently_remove_half_or_the_last_address() {
    for (network, first, last) in [
        ("10.0.0.0/8", "10.0.0.0/9", "10.128.0.0/9"),
        ("203.0.113.0/24", "203.0.113.0/25", "203.0.113.128/25"),
        ("2001:db8::/48", "2001:db8::/49", "2001:db8:0:8000::/49"),
    ] {
        let f = fixture(AuthMode::None, inventory_one("a", "A", network));
        for (prefix, reason) in [(first, "coverage_loss"), (last, "customer_loss")] {
            let (status, body, text) = safelist_add(&f.app, &[], prefix, None, None).await;
            let digest = assert_protection_loss(status, &body, &text);
            assert_eq!(body["details"]["stale"], false);
            assert_eq!(body["details"]["reason"], reason);
            let (status, _, text) = safelist_add(&f.app, &[], prefix, None, Some(&digest)).await;
            assert_eq!(status, StatusCode::CREATED, "{text}");
        }
    }

    // One of eleven customers, two of thousands of addresses: neither 10%
    // threshold applies. The last eligible pair must still trigger review.
    let mut customers = vec![network_customer("small", "Small", &["203.0.113.0/30"])];
    for n in 0..10 {
        customers.push(network_customer(
            &format!("large-{n}"),
            "Large",
            &[&format!("10.0.{n}.0/24")],
        ));
    }
    let f = fixture(AuthMode::None, inventory(customers));
    assert_eq!(
        safelist_add(&f.app, &[], "203.0.113.0/31", None, None)
            .await
            .0,
        StatusCode::CREATED
    );
    let (status, body, text) = safelist_add(&f.app, &[], "203.0.113.2/31", None, None).await;
    assert_protection_loss(status, &body, &text);
    assert_eq!(body["details"]["reason"], "customer_loss");
    assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "2", 0, 1);
    for host in ["203.0.113.2/32", "203.0.113.3"] {
        assert_eq!(
            safelist_add(&f.app, &[], host, None, None).await.0,
            StatusCode::CREATED
        );
    }
}

#[tokio::test]
async fn safelist_broad_entries_ask_but_small_partial_and_host_entries_do_not() {
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_prefix", "Prefix Customer", "203.0.113.0/24"),
    );
    for prefix in ["203.0.113.0/28", "203.0.113.10", "203.0.113.0/31"] {
        let (status, _, text) = safelist_add(&f.app, &[], prefix, None, None).await;
        assert_eq!(status, StatusCode::CREATED, "{prefix}: {text}");
    }
    let (status, body, text) = safelist_add(&f.app, &[], "203.0.113.0/24", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    assert_eq!(body["details"]["reason"], "whole_prefix", "{text}");
    assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "240", 0, 1);
    let (status, _, text) = safelist_add(&f.app, &[], "203.0.113.0/24", None, Some(&digest)).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let (status, entries, text) = send(&f.app, "GET", SAFELIST, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(entries.as_array().unwrap().len(), 4, "{entries}");

    // A broader non-host entry containing one declared customer prefix asks.
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_prefix", "Prefix Customer", "203.0.113.0/24"),
    );
    let (status, body, text) = safelist_add(&f.app, &[], "203.0.112.0/23", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    assert_eq!(body["details"]["reason"], "whole_prefix", "{text}");
    assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "256", 0, 1);
    let (status, _, text) = safelist_add(&f.app, &[], "203.0.112.0/23", None, Some(&digest)).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");

    // Host bits normalize before the containment check.
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_prefix", "Prefix Customer", "203.0.113.0/24"),
    );
    let (status, body, text) = safelist_add(&f.app, &[], "203.0.113.10/2", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    assert_eq!(body["details"]["reason"], "whole_prefix", "{text}");
    assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "256", 0, 1);
    let (status, _, text) = safelist_add(&f.app, &[], "203.0.113.10/2", None, Some(&digest)).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
}

#[tokio::test]
async fn safelist_asset_only_customer_asks_for_large_and_complete_losses() {
    let f = fixture(
        AuthMode::None,
        inventory(vec![asset_customer(
            "cust_assets",
            "Asset Only",
            &["198.51.100.10", "198.51.100.11", "198.51.100.12"],
        )]),
    );
    let (status, body, text) = safelist_add(&f.app, &[], "198.51.100.8/30", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    assert_eq!(body["details"]["reason"], "coverage_loss");
    let (status, _, text) = safelist_add(&f.app, &[], "198.51.100.8/30", None, Some(&digest)).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");

    // Covers every declared asset; only the remaining protected address counts.
    let (status, body, text) = safelist_add(&f.app, &[], "198.51.100.8/29", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "1", 0, 1);
    let (status, _, text) = safelist_add(&f.app, &[], "198.51.100.8/29", None, Some(&digest)).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
}

#[tokio::test]
async fn reload_refusal_leaves_every_config_section_and_file_unchanged() {
    let alerting_yaml = "events:\n  - mitigation.created\n";
    let correlation_yaml = "window_seconds: 300\n";
    let mut settings = settings(AuthMode::None);
    settings.alerting = AlertingConfig::from_yaml(alerting_yaml).unwrap().0;
    settings.correlation = CorrelationConfig::from_yaml(correlation_yaml).unwrap().0;
    let f = fixture_with(
        settings,
        inventory(vec![
            network_customer("cust_a", "Customer A", &["203.0.113.0/24"]),
            network_customer("cust_b", "Customer B", &["198.51.100.0/24"]),
        ]),
        common::test_playbooks(),
        &[
            ("alerting.yaml", alerting_yaml),
            ("correlation.yaml", correlation_yaml),
        ],
    );

    let snapshot = |app: Router| async move {
        let mut bodies = Vec::new();
        for path in [
            "/v1/config/inventory",
            "/v1/config/playbooks",
            "/v1/config/alerting",
            "/v1/config/correlation",
        ] {
            let (status, body, text) = send(&app, "GET", path, &[], None).await;
            assert_eq!(status, StatusCode::OK, "{path}: {text}");
            bodies.push(body);
        }
        bodies
    };
    let before = snapshot(f.app.clone()).await;

    let mut books = common::test_playbooks();
    books.playbooks[0].name = "udp_flood_edited".into();
    let edited_books = serde_saphyr::to_string(&books).unwrap();
    write_inventory(f.dir.path(), &inventory(Vec::new()));
    write_file(f.dir.path(), "playbooks.yaml", edited_books.as_str());
    write_file(
        f.dir.path(),
        "alerting.yaml",
        "events:\n  - mitigation.withdrawn\n",
    );
    write_file(f.dir.path(), "correlation.yaml", "window_seconds: 777\n");

    let (status, body, text) = reload(&f.app, &[], None).await;
    let digest = assert_protection_loss(status, &body, &text);
    assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "512", 0, 2);
    let audit = f
        .repo
        .list_audit(&prefixd::db::ListParams {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    let entry = audit.iter().find(|e| e.action == "config.reload").unwrap();
    assert_eq!(entry.details["outcome"], "refused");
    assert_eq!(
        entry.details["proposed"]["ipv4"]["addresses_removed"],
        "512"
    );
    assert_eq!(entry.details["applied"]["ipv4"]["addresses_removed"], "0");
    assert!(!entry.details.to_string().contains("Customer A"));
    assert!(!entry.details.to_string().contains(&digest));
    let after_refusal = snapshot(f.app.clone()).await;
    assert_eq!(after_refusal, before);
    assert_eq!(
        std::fs::read_to_string(f.dir.path().join("playbooks.yaml")).unwrap(),
        edited_books
    );

    let (status, report, text) = reload(
        &f.app,
        &[],
        Some(json!({"confirm_protection_loss": digest})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let audit = f
        .repo
        .list_audit(&prefixd::db::ListParams {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    let entry = audit
        .iter()
        .find(|e| e.details["outcome"] == "applied")
        .unwrap();
    assert_eq!(entry.details["confirmed"], true);
    assert_eq!(entry.details["applied"]["ipv4"]["customers_removed"], 2);
    for section in ["inventory", "playbooks", "correlation", "alerting"] {
        assert!(
            report["reloaded"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == section),
            "{report}"
        );
    }
    assert_delta_values(&report["protection"]["ipv4"], "0", "512", 0, 2);

    let after_confirm = snapshot(f.app.clone()).await;
    assert_ne!(after_confirm, before);
    assert_eq!(after_confirm[0]["total_customers"], 0);
    assert_eq!(after_confirm[1]["playbooks"][0]["name"], "udp_flood_edited");
    assert_eq!(after_confirm[2]["events"], json!(["mitigation.withdrawn"]));
    assert_eq!(after_confirm[3]["config"]["window_seconds"], 777);
}

#[tokio::test]
async fn stale_digests_refuse_changed_candidates_and_baselines() {
    // Candidate changed after preview, even to one with no loss.
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_a", "Customer A", "203.0.113.0/24"),
    );
    write_inventory(f.dir.path(), &inventory(Vec::new()));
    let (status, body, text) = reload(&f.app, &[], None).await;
    let stale = assert_protection_loss(status, &body, &text);

    write_inventory(
        f.dir.path(),
        &inventory(vec![
            network_customer("cust_a", "Customer A", &["203.0.113.0/24"]),
            network_customer("cust_b", "Customer B", &["198.51.100.0/24"]),
        ]),
    );
    let (status, body, text) =
        reload(&f.app, &[], Some(json!({"confirm_protection_loss": stale}))).await;
    let fresh = assert_protection_loss(status, &body, &text);
    assert_eq!(body["details"]["stale"], true);
    assert_eq!(
        body["details"]["reason"], "change_no_longer_risky",
        "{text}"
    );
    assert_ne!(fresh, stale);
    let (status, current, text) = send(&f.app, "GET", "/v1/config/inventory", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(current["total_customers"], 1, "{current}");

    // Refreshing without a digest previews and applies the now harmless edit.
    let (status, report, text) = reload(&f.app, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_delta_values(&report["protection"]["ipv4"], "256", "0", 1, 0);
    let (status, current, text) = send(&f.app, "GET", "/v1/config/inventory", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(current["total_customers"], 2, "{current}");

    // Baseline safelist changed after preview invalidates the digest too.
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_a", "Customer A", "203.0.113.0/24"),
    );
    write_inventory(f.dir.path(), &inventory(Vec::new()));
    let (status, body, text) = reload(&f.app, &[], None).await;
    let stale = assert_protection_loss(status, &body, &text);

    let (status, _, text) = safelist_add(&f.app, &[], "203.0.113.10", None, None).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let (status, body, text) =
        reload(&f.app, &[], Some(json!({"confirm_protection_loss": stale}))).await;
    let fresh = assert_protection_loss(status, &body, &text);
    assert_eq!(body["details"]["stale"], true);
    assert_eq!(body["details"]["reason"], "empty_inventory", "{text}");
    assert_ne!(fresh, stale);

    let (status, current, text) = send(&f.app, "GET", "/v1/config/inventory", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(current["total_customers"], 1, "{current}");
    let (status, entries, text) = send(&f.app, "GET", SAFELIST, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(entries.as_array().unwrap().len(), 1, "{entries}");

    // A refreshed preview and digest account for the safelisted host.
    let (status, body, text) = reload(&f.app, &[], None).await;
    let refreshed = assert_protection_loss(status, &body, &text);
    assert_eq!(refreshed, fresh);
    assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "255", 0, 1);
    let (status, report, text) = reload(
        &f.app,
        &[],
        Some(json!({"confirm_protection_loss": refreshed})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_delta_values(&report["protection"]["ipv4"], "0", "255", 0, 1);

    // Changing another reviewed file after preview invalidates the digest.
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_a", "Customer A", "203.0.113.0/24"),
    );
    write_inventory(f.dir.path(), &inventory(Vec::new()));
    let (status, body, text) = reload(&f.app, &[], None).await;
    let stale = assert_protection_loss(status, &body, &text);
    let mut books = common::test_playbooks();
    books.playbooks[0].name = "edited_after_preview".into();
    let edited = serde_saphyr::to_string(&books).unwrap();
    write_file(f.dir.path(), "playbooks.yaml", edited.as_str());
    let (status, body, text) =
        reload(&f.app, &[], Some(json!({"confirm_protection_loss": stale}))).await;
    let _ = assert_protection_loss(status, &body, &text);
    assert_eq!(body["details"]["stale"], true);
    assert_eq!(body["details"]["reason"], "empty_inventory", "{text}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("restore inventory.yaml")
    );
    let (status, current, text) = send(&f.app, "GET", "/v1/config/inventory", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(current["total_customers"], 1, "{current}");
    let (status, running, text) = send(&f.app, "GET", "/v1/config/playbooks", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(running["playbooks"][0]["name"], "udp_flood", "{running}");

    // A safelist digest binds the reviewed entry. Supplying it for a
    // different entry refuses instead of applying silently.
    let f = fixture(
        AuthMode::None,
        inventory_one("cust_a", "Customer A", "203.0.113.0/24"),
    );
    let (status, body, text) = safelist_add(&f.app, &[], "203.0.113.0/24", None, None).await;
    let stale = assert_protection_loss(status, &body, &text);
    let (status, body, text) =
        safelist_add(&f.app, &[], "203.0.113.0/25", None, Some(&stale)).await;
    let _ = assert_protection_loss(status, &body, &text);
    assert_eq!(body["details"]["stale"], true);
    assert_eq!(body["details"]["reason"], "coverage_loss", "{text}");
    let (status, entries, text) = send(&f.app, "GET", SAFELIST, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(entries.as_array().unwrap().is_empty(), "{entries}");
}

#[tokio::test]
async fn customer_sample_is_bounded_sorted_and_escaped() {
    let mut customers: Vec<Customer> = (0..12)
        .map(|index| {
            let prefix = format!("203.0.{index}.0/24");
            let name = match index {
                0 => "cust_00 \u{1b}[31m\n\tnext".to_owned(),
                1 => format!("cust_01 {}END", "x".repeat(120)),
                _ => format!("cust_{index:02} name"),
            };
            network_customer(&format!("cust_{index:02}"), &name, &[prefix.as_str()])
        })
        .collect();
    let f = fixture(AuthMode::None, inventory(customers.clone()));
    customers.clear();
    write_inventory(f.dir.path(), &inventory(customers));

    let (status, body, text) = reload(&f.app, &[], None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let impact = &body["details"]["impact"];
    assert_delta_values(&impact["ipv4"], "0", "3072", 0, 12);
    let sample = impact["customers"].as_array().unwrap();
    assert_eq!(sample.len(), 10, "{impact}");
    assert_eq!(impact["omitted"], 2, "{impact}");
    assert_sample_bounds(sample);
    let ids: Vec<&str> = sample
        .iter()
        .map(|customer| customer["id"].as_str().unwrap())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
    let expected: Vec<String> = (0..10).map(|i| format!("cust_{i:02}")).collect();
    assert_eq!(ids, expected.iter().map(String::as_str).collect::<Vec<_>>());

    let escaped = sample[0]["name"].as_str().unwrap();
    assert!(escaped.contains("[31m"), "{escaped:?}");
    assert!(escaped.contains("next"), "{escaped:?}");
    let truncated = sample[1]["name"].as_str().unwrap();
    assert!(truncated.starts_with("cust_01"), "{truncated:?}");
    assert!(!truncated.contains("END"), "{truncated:?}");

    let (status, report, text) = reload(
        &f.app,
        &[],
        Some(json!({"confirm_protection_loss": digest})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_delta_values(&report["protection"]["ipv4"], "0", "3072", 0, 12);
}

#[tokio::test]
async fn unreadable_coverage_cannot_authorize_a_change() {
    let f = fixture(
        AuthMode::None,
        inventory_one("old", "Old", "203.0.113.0/24"),
    );
    write_inventory(f.dir.path(), &inventory(vec![]));
    f.repo
        .insert_safelist("invalid", "seed", None)
        .await
        .unwrap();
    for (status, body, text) in [
        reload(&f.app, &[], None).await,
        safelist_add(&f.app, &[], "::/0", None, None).await,
    ] {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
        assert_eq!(body["code"], "storage_unavailable", "{text}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("stored safelist prefix")
        );
        assert!(!text.contains("digest"));
    }
    f.repo.remove_safelist("invalid").await.unwrap();
    assert!(f.repo.list_safelist().await.unwrap().is_empty());
    let (status, body, text) = reload(&f.app, &[], None).await;
    assert_protection_loss(status, &body, &text);
}

async fn assert_role_refused(app: &Router, headers: &[(&str, &str)], expected: StatusCode) {
    let (status, _, text) = reload(app, headers, None).await;
    assert_eq!(status, expected, "{headers:?}: {text}");
    assert!(!text.contains("cust_sentinel"), "{text}");
    assert!(!text.contains("Sentinel Customer"), "{text}");
    assert!(!text.contains("digest"), "{text}");
    assert!(!text.contains("impact"), "{text}");
    let (status, _, text) = safelist_add(app, headers, "0.0.0.0/0", None, None).await;
    assert_eq!(status, expected, "{headers:?}: {text}");
    assert!(!text.contains("cust_sentinel"), "{text}");
    assert!(!text.contains("Sentinel Customer"), "{text}");
    assert!(!text.contains("digest"), "{text}");
    assert!(!text.contains("impact"), "{text}");
}

#[tokio::test]
async fn reload_and_safelist_enforce_roles_in_every_auth_mode() {
    for mode in [AuthMode::None, AuthMode::Mtls] {
        let f = fixture(
            mode,
            inventory_one("cust_mode", "Mode Customer", "203.0.113.0/24"),
        );
        write_inventory(f.dir.path(), &inventory(Vec::new()));
        let (status, body, text) = reload(&f.app, &[], None).await;
        let digest = assert_protection_loss(status, &body, &text);
        assert_delta_values(&body["details"]["impact"]["ipv4"], "0", "256", 0, 1);
        let (status, report, text) = reload(
            &f.app,
            &[],
            Some(json!({"confirm_protection_loss": digest})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{mode:?}: {text}");
        assert_delta_values(&report["protection"]["ipv4"], "0", "256", 0, 1);

        let (status, body, text) = safelist_add(&f.app, &[], "0.0.0.0/0", None, None).await;
        let digest = assert_protection_loss(status, &body, &text);
        let (status, _, text) = safelist_add(&f.app, &[], "0.0.0.0/0", None, Some(&digest)).await;
        assert_eq!(status, StatusCode::CREATED, "{mode:?}: {text}");
    }

    let f = fixture(
        AuthMode::Credentials,
        inventory_one("cust_sentinel", "Sentinel Customer", "203.0.113.0/24"),
    );
    let admin = format!(
        "Bearer {}",
        f.repo
            .mint_token_for_test("admin-loss", TokenScope::Admin, None)
    );
    let operator = format!(
        "Bearer {}",
        f.repo
            .mint_token_for_test("operator-loss", TokenScope::Operator, None)
    );
    let ingest = format!(
        "Bearer {}",
        f.repo
            .mint_token_for_test("ingest-loss", TokenScope::Ingest, Some("fastnetmon"))
    );
    let viewer_cookie = login(&f.app, &f.repo, "viewer-loss", OperatorRole::Viewer).await;
    let admin_cookie = login(&f.app, &f.repo, "admin-session-loss", OperatorRole::Admin).await;
    write_inventory(f.dir.path(), &inventory(Vec::new()));

    assert_role_refused(&f.app, &[], StatusCode::UNAUTHORIZED).await;
    assert_role_refused(
        &f.app,
        &[("cookie", viewer_cookie.as_str())],
        StatusCode::FORBIDDEN,
    )
    .await;
    assert_role_refused(
        &f.app,
        &[("authorization", operator.as_str())],
        StatusCode::FORBIDDEN,
    )
    .await;
    assert_role_refused(
        &f.app,
        &[("authorization", ingest.as_str())],
        StatusCode::FORBIDDEN,
    )
    .await;

    let admin_headers = [("authorization", admin.as_str())];
    let (status, entries, text) = send(&f.app, "GET", SAFELIST, &admin_headers, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(entries.as_array().unwrap().is_empty(), "{entries}");
    let (status, current, text) =
        send(&f.app, "GET", "/v1/config/inventory", &admin_headers, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(current["total_customers"], 1, "{current}");

    let (status, body, text) = reload(&f.app, &admin_headers, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let (status, report, text) = reload(
        &f.app,
        &admin_headers,
        Some(json!({"confirm_protection_loss": digest})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_delta_values(&report["protection"]["ipv4"], "0", "256", 0, 1);

    let session_headers = [("cookie", admin_cookie.as_str())];
    let (status, body, text) =
        safelist_add(&f.app, &session_headers, "0.0.0.0/0", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);
    let (status, _, text) =
        safelist_add(&f.app, &session_headers, "0.0.0.0/0", None, Some(&digest)).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let (status, report, text) = reload(&f.app, &session_headers, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_impact_shape(&report["protection"]);
}

#[tokio::test]
async fn concurrent_operator_confirmations_apply_once() {
    // Two reload confirmations from the same preview.
    let f = fixture(
        AuthMode::Credentials,
        inventory_one("cust_race", "Race Customer", "203.0.113.0/24"),
    );
    let alice = format!(
        "Bearer {}",
        f.repo
            .mint_token_for_test("race-alice", TokenScope::Admin, None)
    );
    let bob = format!(
        "Bearer {}",
        f.repo
            .mint_token_for_test("race-bob", TokenScope::Admin, None)
    );
    let alice_headers = [("authorization", alice.as_str())];
    write_inventory(f.dir.path(), &inventory(Vec::new()));
    let (status, body, text) = reload(&f.app, &alice_headers, None).await;
    let digest = assert_protection_loss(status, &body, &text);

    let barrier = Arc::new(Barrier::new(3));
    let spawn_reload = |authorization: String| {
        let app = f.app.clone();
        let barrier = barrier.clone();
        let digest = digest.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            let headers = [("authorization", authorization.as_str())];
            reload(
                &app,
                &headers,
                Some(json!({"confirm_protection_loss": digest})),
            )
            .await
        })
    };
    let first = spawn_reload(alice.clone());
    let second = spawn_reload(bob.clone());
    barrier.wait().await;
    let results = tokio::time::timeout(Duration::from_secs(10), async {
        (first.await.unwrap(), second.await.unwrap())
    })
    .await
    .unwrap();
    let results = [results.0, results.1];
    assert_eq!(
        results
            .iter()
            .filter(|(status, ..)| *status == StatusCode::OK)
            .count(),
        1,
        "{results:?}"
    );
    assert_eq!(
        results
            .iter()
            .filter(|(status, ..)| *status == StatusCode::CONFLICT)
            .count(),
        1,
        "{results:?}"
    );
    let conflict = results
        .iter()
        .find(|(status, ..)| *status == StatusCode::CONFLICT)
        .unwrap();
    assert_protection_loss(conflict.0, &conflict.1, &conflict.2);
    let winner = results
        .iter()
        .find(|(status, ..)| *status == StatusCode::OK)
        .unwrap();
    assert_delta_values(&winner.1["protection"]["ipv4"], "0", "256", 0, 1);
    let (status, current, text) =
        send(&f.app, "GET", "/v1/config/inventory", &alice_headers, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(current["total_customers"], 0, "{current}");

    // Two safelist confirmations from the same preview.
    let f = fixture(
        AuthMode::Credentials,
        inventory_one("cust_race", "Race Customer", "203.0.113.0/24"),
    );
    let alice = format!(
        "Bearer {}",
        f.repo
            .mint_token_for_test("race-safelist-alice", TokenScope::Admin, None)
    );
    let bob = format!(
        "Bearer {}",
        f.repo
            .mint_token_for_test("race-safelist-bob", TokenScope::Admin, None)
    );
    let alice_headers = [("authorization", alice.as_str())];
    let (status, body, text) =
        safelist_add(&f.app, &alice_headers, "203.0.113.0/24", None, None).await;
    let digest = assert_protection_loss(status, &body, &text);

    let barrier = Arc::new(Barrier::new(3));
    let spawn_safelist = |authorization: String| {
        let app = f.app.clone();
        let barrier = barrier.clone();
        let digest = digest.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            let headers = [("authorization", authorization.as_str())];
            safelist_add(&app, &headers, "203.0.113.0/24", None, Some(&digest)).await
        })
    };
    let first = spawn_safelist(alice.clone());
    let second = spawn_safelist(bob.clone());
    barrier.wait().await;
    let results = tokio::time::timeout(Duration::from_secs(10), async {
        (first.await.unwrap(), second.await.unwrap())
    })
    .await
    .unwrap();
    let results = [results.0, results.1];
    assert_eq!(
        results
            .iter()
            .filter(|(status, ..)| *status == StatusCode::CREATED)
            .count(),
        1,
        "{results:?}"
    );
    assert_eq!(
        results
            .iter()
            .filter(|(status, ..)| *status == StatusCode::CONFLICT)
            .count(),
        1,
        "{results:?}"
    );
    let conflict = results
        .iter()
        .find(|(status, ..)| *status == StatusCode::CONFLICT)
        .unwrap();
    assert_protection_loss(conflict.0, &conflict.1, &conflict.2);
    let (status, entries, text) = send(&f.app, "GET", SAFELIST, &alice_headers, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(entries.as_array().unwrap().len(), 1, "{entries}");
}
