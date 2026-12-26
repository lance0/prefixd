use jiff_sqlx::ToSqlx;
use prefixd::bgp::{BlackholeSpeaker, FlowSpecReader, FlowSpecWriter, PeerObserver};
mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use common::TestContext;
use common::postgres_server::EVENT_WAIT;
use prefixd::clock::Clock;
use prefixd::domain::MitigationStatus;

#[tokio::test]
async fn fixture_postgres_version_matches_configured_tag() {
    let ctx = TestContext::new().await;
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    let tag = common::postgres_tag();
    println!("PREFIXD_TEST_POSTGRES_TAG={tag} server_version_num={version}");
    let digits: String = tag.chars().take_while(char::is_ascii_digit).collect();
    if let Ok(major) = digits.parse::<i32>() {
        assert_eq!(
            version / 10_000,
            major,
            "{tag}: server_version_num={version}"
        );
    }
}

#[tokio::test]
async fn schema_health_tracks_live_migrations_on_active_and_standby() {
    use prefixd::db::migrate::LATEST_VERSION;
    use serde_json::{Value, json};
    use std::sync::Arc;

    async fn get(app: &axum::Router, path: &str, status: StatusCode) -> Value {
        let response = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        for private in ["postgres://", "schema-canary", "localhost", "127.0.0.1"] {
            assert!(
                !text.contains(private),
                "health leaked connection information"
            );
        }
        serde_json::from_slice(&bytes).unwrap()
    }

    let ctx = TestContext::new().await;
    let active = ctx.router().await;
    let mut settings = common::test_settings();
    settings.storage.connection_string = "postgres://schema-canary:secret@localhost/db".into();
    let standby = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
    .with_fence(Arc::new(prefixd::fence::ControllerFence::new(false)))
    .unwrap();
    let standby = prefixd::api::create_test_router(standby);
    let detail = "/v1/health/detail";
    let initial = get(&active, detail, StatusCode::OK).await;
    assert_eq!(
        initial["schema"],
        json!({"applied": LATEST_VERSION, "expected": LATEST_VERSION})
    );
    assert_eq!(initial["status"], "healthy");

    // Same running processes throughout: neither the binary constant nor a
    // startup snapshot can report a later migration or a restored ledger.
    sqlx::query("DELETE FROM schema_migrations WHERE version = $1")
        .bind(LATEST_VERSION)
        .execute(&ctx.pool)
        .await
        .unwrap();
    for applied in [LATEST_VERSION - 1, LATEST_VERSION + 1] {
        if applied > LATEST_VERSION {
            sqlx::query("INSERT INTO schema_migrations(version,name) VALUES ($1,'schema-canary')")
                .bind(applied)
                .execute(&ctx.pool)
                .await
                .unwrap();
        }
        for (app, status, ready) in [
            (&active, "degraded", StatusCode::OK),
            (&standby, "standby", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let health = get(app, detail, StatusCode::OK).await;
            assert_eq!(
                health["schema"],
                json!({"applied":applied,"expected":LATEST_VERSION})
            );
            assert_eq!(health["status"], status);
            if status == "standby" {
                assert_eq!(health["reasons"], json!([]));
            } else {
                assert_eq!(health["reasons"][0]["code"], "schema_mismatch");
            }
            assert!(
                get(app, "/v1/health", StatusCode::OK)
                    .await
                    .get("schema")
                    .is_none()
            );
            assert!(get(app, "/v1/ready", ready).await.get("schema").is_none());
        }
    }

    sqlx::query("DELETE FROM schema_migrations")
        .execute(&ctx.pool)
        .await
        .unwrap();
    let empty = get(&active, detail, StatusCode::OK).await;
    assert_eq!(
        empty["schema"],
        json!({"applied":null,"expected":LATEST_VERSION})
    );
    assert_eq!(empty["reasons"][0]["code"], "schema_unavailable");

    // Force a real query failure whose diagnostic includes private material.
    sqlx::raw_sql("ALTER TABLE schema_migrations RENAME TO hidden_ledger;
        CREATE VIEW schema_migrations AS SELECT current_setting('prefixd.schema-canary')::integer AS version")
        .execute(&ctx.pool).await.unwrap();
    let failed = get(&active, detail, StatusCode::OK).await;
    assert_eq!(failed["schema"], empty["schema"]);
    assert_eq!(failed["status"], "degraded");
    assert_eq!(failed["reasons"][0]["code"], "schema_unavailable");
    assert_eq!(failed["database"], "connected");
    assert_eq!(failed["active_mitigations"], 0);
}

#[tokio::test]
async fn test_safelist_prefix_overlap_postgres_mock_parity() {
    use prefixd::db::{MockRepository, RepositoryTrait};
    use std::sync::Arc;

    let ctx = TestContext::new().await;
    let repositories: [Arc<dyn RepositoryTrait>; 2] =
        [ctx.repo.clone(), Arc::new(MockRepository::new())];
    for repo in repositories {
        for protected in [
            "203.0.113.10",
            "198.51.100.0/24",
            "2001:db8::abcd",
            "2001:db8:1::/48",
        ] {
            repo.insert_safelist(protected, "test", None).await.unwrap();
        }
        for (candidate, expected) in [
            ("203.0.113.10", true),
            ("203.0.113.10/32", true),
            ("203.0.112.0/22", true),
            ("203.0.113.0/24", true),
            ("203.0.113.11", false),
            ("203.0.116.0/22", false),
            ("198.51.100.64/26", true),
            ("198.51.100.0/24", true),
            ("198.51.100.0/23", true),
            ("198.51.102.0/24", false),
            ("2001:db8::abcd", true),
            ("2001:0db8:0:0:0:0:0:abcd/128", true),
            ("2001:db8::/64", true),
            ("2001:db8::abce", false),
            ("2001:db8:1:1234::/64", true),
            ("2001:db8:1::/48", true),
            ("2001:db8::/32", true),
            ("2001:db8:2::/48", false),
            ("192.0.2.0/24", false),
            ("2001:db9::/32", false),
        ] {
            assert_eq!(
                repo.is_safelisted(candidate).await.unwrap(),
                expected,
                "{candidate}"
            );
        }
        assert!(repo.is_safelisted("invalid/22").await.is_err());
    }
}

#[tokio::test]
async fn safelist_ipv6_length_spelling_refused_and_stored_row_remains_deletable() {
    use prefixd::error::PrefixdError;
    use serde_json::json;

    let ctx = TestContext::new().await;
    let app = prefixd::api::create_test_router(ctx.state.clone());

    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/safelist")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "prefix": "2001:db8::/032", "reason": "bad spelling" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["code"], "validation_failed", "{body}");
    assert_eq!(
        body["error"], "invalid request: IPv6 prefix length must not have a leading zero",
        "{body}"
    );
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());

    // A row stored by an earlier release reproduces the cast failure.
    let seed = "INSERT INTO safelist (prefix, added_at, added_by, reason) \
                VALUES ('2001:db8::/032', now(), 'legacy', 'seeded')";
    sqlx::query(seed).execute(&ctx.pool).await.unwrap();
    match ctx.repo.is_safelisted("198.51.100.1").await.unwrap_err() {
        PrefixdError::Database(error) => assert!(
            error
                .to_string()
                .contains("invalid input syntax for type inet"),
            "{error}"
        ),
        other => panic!("expected a database error, got {other:?}"),
    }
    let invalid: Vec<String> = sqlx::query_scalar(
        "SELECT prefix FROM safelist WHERE NOT pg_input_is_valid(prefix, 'inet')",
    )
    .fetch_all(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(invalid, vec!["2001:db8::/032".to_string()]);
    assert!(
        ctx.state
            .protection_warnings(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
            .await
            .is_none(),
        "an unparsable stored row must leave coverage unknown, not a partial answer"
    );

    // The dashboard and API delete the exact stored spelling.
    let response = app
        .clone()
        .oneshot(
            Request::delete("/v1/safelist/2001:db8::%2F032")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
    assert!(!ctx.repo.is_safelisted("198.51.100.1").await.unwrap());

    // prefixdctl removes the same stored spelling through the HTTP route.
    sqlx::query(seed).execute(&ctx.pool).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let served = app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    let output = tokio::time::timeout(
        EVENT_WAIT,
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args([
                "--api",
                &api,
                "--token",
                "safelist-test-token",
                "safelist",
                "remove",
                "2001:db8::/032",
            ])
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_API_TOKEN")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("prefixdctl completes")
    .expect("run prefixdctl");
    server.abort();
    let _ = server.await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("Removed 2001:db8::/032 from safelist"),
        "{stdout}"
    );
    assert!(ctx.repo.list_safelist().await.unwrap().is_empty());
    assert!(!ctx.repo.is_safelisted("198.51.100.1").await.unwrap());
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'safelist_remove' AND target_id = $1",
    )
    .bind("2001:db8::/032")
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(audits, 2);
}

#[tokio::test]
async fn safelist_accepted_spellings_cast_in_postgresql() {
    let ctx = TestContext::new().await;
    let accepted = [
        "203.0.113.0/08",
        "203.0.113.5/24",
        "2001:DB8::/32",
        "203.0.113.10",
        "2001:db8::/0",
        "2001:0db8::1/64",
        "203.0.112.0/22",
        "10.0.0.0/8",
    ];
    for value in accepted {
        assert!(
            prefixd::config::parse_safelist_prefix(value).is_ok(),
            "{value} must be accepted"
        );
        let cast: String = sqlx::query_scalar("SELECT ($1::inet)::text")
            .bind(value)
            .fetch_one(&ctx.pool)
            .await
            .unwrap_or_else(|error| panic!("{value}: {error}"));
        assert!(!cast.is_empty(), "{value}");
    }
    // IPv4-mapped IPv6 casts and parses; the safelist policy refuses it separately.
    assert!(prefixd::config::parse_safelist_prefix("::ffff:203.0.113.0/120").is_ok());
    let mapped: String = sqlx::query_scalar("SELECT ($1::inet)::text")
        .bind("::ffff:203.0.113.0/120")
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert!(!mapped.is_empty());
    // Negative control: the refused spelling neither parses nor casts.
    assert_eq!(
        prefixd::config::parse_safelist_prefix("2001:db8::/032"),
        Err(prefixd::config::SafelistPrefixError::LeadingZero)
    );
    let error = sqlx::query_scalar::<_, String>("SELECT ($1::inet)::text")
        .bind("2001:db8::/032")
        .fetch_one(&ctx.pool)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("invalid input syntax for type inet"),
        "{error}"
    );
}

#[tokio::test]
async fn test_cli_operator_list_matches_shipped_schema() {
    async fn list(ctx: &TestContext, format: &str) -> String {
        let output = tokio::time::timeout(
            EVENT_WAIT,
            tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                .args(["--format", format, "operators", "list"])
                .env(
                    "DATABASE_URL",
                    &ctx.state.settings.storage.connection_string,
                )
                .env_remove("PREFIXD_TOKEN")
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("CLI operator list completes")
        .expect("run CLI operator list");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        let stdout = String::from_utf8(output.stdout).unwrap();
        for excluded in ["password_hash", "list-hash-null", "list-hash-login"] {
            assert!(
                !stdout.contains(excluded),
                "CLI exposes private operator data"
            );
        }
        stdout
    }

    let ctx = TestContext::new().await;
    assert_eq!(list(&ctx, "json").await, "[]\n");
    assert_eq!(list(&ctx, "table").await, "No operators found.\n");

    sqlx::query(
        "INSERT INTO operators \
         (operator_id, username, password_hash, role, created_at, created_by, last_login_at) \
         VALUES \
         ('00000000-0000-4000-8000-000000000001', 'list-admin', $1, 'admin', \
          '2026-01-01T01:02:03Z', NULL, NULL), \
         ('00000000-0000-4000-8000-000000000002', 'list-viewer', $2, 'viewer', \
          '2026-01-02T04:05:06Z', 'oidc:00000000-0000-4000-8000-000000000003', \
          '2026-01-03T07:08:09Z')",
    )
    .bind("list-hash-null")
    .bind("list-hash-login")
    .execute(&ctx.pool)
    .await
    .unwrap();

    let json: serde_json::Value = serde_json::from_str(&list(&ctx, "json").await).unwrap();
    assert_eq!(
        json,
        serde_json::json!([
            {
                "id": "00000000-0000-4000-8000-000000000001",
                "username": "list-admin",
                "role": "admin",
                "created_at": "2026-01-01T01:02:03Z",
                "created_by": null,
                "last_login": null
            },
            {
                "id": "00000000-0000-4000-8000-000000000002",
                "username": "list-viewer",
                "role": "viewer",
                "created_at": "2026-01-02T04:05:06Z",
                "created_by": "oidc:00000000-0000-4000-8000-000000000003",
                "last_login": "2026-01-03T07:08:09Z"
            }
        ])
    );
    assert_eq!(
        list(&ctx, "table").await,
        format!(
            "{:<36}  {:<20}  {:<8}  {:<20}  {:<19}  CREATED BY\n{}\n\
             {:<36}  {:<20}  {:<8}  {:<20}  {:<19}  Not recorded\n\
             {:<36}  {:<20}  {:<8}  {:<20}  {:<19}  oidc:00000000-0000-4000-8000-000000000003\n",
            "ID",
            "USERNAME",
            "ROLE",
            "CREATED",
            "LAST LOGIN",
            "-".repeat(123),
            "00000000-0000-4000-8000-000000000001",
            "list-admin",
            "admin",
            "2026-01-01 01:02:03",
            "never",
            "00000000-0000-4000-8000-000000000002",
            "list-viewer",
            "viewer",
            "2026-01-02 04:05:06",
            "2026-01-03 07:08:09"
        )
    );

    sqlx::query("UPDATE operators SET created_by = $1 WHERE username = 'list-viewer'")
        .bind("local-admin\nnext")
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert!(list(&ctx, "table").await.ends_with("local-admin\\nnext\n"));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_cli_operator_password_terminal() {
    use axum_login::AuthnBackend;
    use prefixd::auth::{AuthBackend, Credentials};

    let ctx = TestContext::new().await;
    // The first operator: the fixture creates `pty-admin` before any other.
    assert!(ctx.repo.list_operators().await.unwrap().is_empty());
    let output = tokio::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/cli-password.py"
        ))
        .arg(env!("CARGO_BIN_EXE_prefixdctl"))
        .env(
            "DATABASE_URL",
            &ctx.state.settings.storage.connection_string,
        )
        .output()
        .await
        .expect("run CLI terminal regression");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let backend = AuthBackend::new(ctx.repo.clone(), prefixd::config::AuthMode::Credentials);
    // `pty-admin` typed outer spaces; verify exact-as-typed hashing and that
    // the trimmed variant does not authenticate.
    for (username, password) in [
        ("pty-admin", "  pty-test-password  "),
        ("pty-corrected", "pty-test-password"),
        ("pty-explicit", "pty-test-password"),
    ] {
        let operator = backend
            .authenticate(Credentials {
                username: username.to_string(),
                password: password.into(),
            })
            .await
            .unwrap()
            .expect("CLI-created operator authenticates through the real backend");
        assert!(
            operator
                .operator
                .password_hash
                .expose_secret()
                .starts_with("$argon2id$")
        );
        // Without `--role`, `operators create` makes an Admin.
        assert_eq!(
            operator.operator.role,
            prefixd::domain::OperatorRole::Admin,
            "{username}"
        );
    }
    assert!(
        backend
            .authenticate(Credentials {
                username: "pty-admin".to_string(),
                password: "pty-test-password".into(),
            })
            .await
            .unwrap()
            .is_none(),
        "prompted password must not be trimmed before hashing"
    );
    first_admin_signs_in_over_http(&ctx, "pty-admin", "  pty-test-password  ").await;
    for username in [
        "pty-empty",
        "pty-short",
        "pty-long",
        "pty-interrupt",
        "pty-eof",
        "pty-confirm-interrupt",
        "pty-confirm-eof",
        "pty-mismatch-cancel",
        "pty-no-terminal",
    ] {
        assert!(
            ctx.repo
                .get_operator_by_username(username)
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// `username` signs in to a password-only controller, with no `oidc` block,
/// as an Admin, and its session reaches an Admin-only route.
#[cfg(target_os = "linux")]
async fn first_admin_signs_in_over_http(ctx: &TestContext, username: &str, password: &str) {
    let mut settings = ctx.state.settings.clone();
    settings.http.auth.mode = prefixd::config::AuthMode::Credentials;
    assert!(settings.http.auth.oidc.is_none());
    let state = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        std::sync::Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let auth = prefixd::auth::create_auth_layer(
        ctx.pool.clone(),
        ctx.repo.clone(),
        state.settings.http.auth.clone(),
        false,
    )
    .await;
    let app = prefixd::api::create_router(state, auth);
    let body = serde_json::json!({"username": username, "password": password});
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let signed_in: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(signed_in["username"], username);
    assert_eq!(signed_in["role"], "admin");
    let response = app
        .oneshot(
            Request::get("/v1/operators")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_full_event_to_mitigation_flow() {
    let ctx = TestContext::new().await;
    let app = ctx.router().await;

    // Ingest an event for a known IP
    let event_json = r#"{
        "timestamp": "2026-01-17T10:00:00Z",
        "source": "integration_test",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 500000000,
        "pps": 100000,
        "top_dst_ports": [53, 123],
        "confidence": 0.95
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

    // Verify mitigation was created in the database
    let mitigations = ctx
        .repo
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
        .expect("Failed to list mitigations");

    assert_eq!(mitigations.len(), 1);
    assert_eq!(mitigations[0].victim_ip, "203.0.113.10");
    assert_eq!(mitigations[0].status, MitigationStatus::Active);
}

#[tokio::test]
async fn live_intent_is_exactly_active_and_escalated() {
    // Live intent is `active` and legacy `escalated`. No release persisted
    // `pending` (`activate()` runs before admission stores the row), so a stored
    // `pending` row is not live: quota, conflict, ownership and withdrawal
    // predicates ignore it like any terminal status.
    let ctx = TestContext::new().await;
    let app = ctx.router().await;

    let event = || {
        Request::builder()
            .method("POST")
            .uri("/v1/events")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{
                    "timestamp": "2026-01-17T10:00:00Z",
                    "source": "integration_test",
                    "victim_ip": "203.0.113.10",
                    "vector": "udp_flood",
                    "bps": 500000000,
                    "pps": 100000,
                    "top_dst_ports": [53, 123],
                    "confidence": 0.95
                }"#,
            ))
            .unwrap()
    };
    let response = app.clone().oneshot(event()).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    for (status, live) in [
        ("active", true),
        ("escalated", true),
        ("pending", false),
        ("expired", false),
        ("withdrawn", false),
        ("rejected", false),
    ] {
        sqlx::query("UPDATE mitigations SET status = $1")
            .bind(status)
            .execute(&ctx.pool)
            .await
            .unwrap();
        let inventory = ctx.repo.active_mitigation_inventory(None).await.unwrap();
        assert_eq!(inventory.len(), usize::from(live), "{status}");
        assert_eq!(
            ctx.repo.count_active_global().await.unwrap(),
            u32::from(live),
            "{status}"
        );
    }

    let withdraw = |id: uuid::Uuid| {
        Request::builder()
            .method("POST")
            .uri(format!("/v1/mitigations/{id}/withdraw"))
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"operator_id": "test_operator", "reason": "status set check"}"#,
            ))
            .unwrap()
    };
    let id: uuid::Uuid = sqlx::query_scalar("SELECT mitigation_id FROM mitigations")
        .fetch_one(&ctx.pool)
        .await
        .unwrap();

    let rows = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM mitigations")
            .fetch_one(&ctx.pool)
            .await
            .unwrap()
    };

    // A stored pending row is not withdrawable and stays untouched.
    sqlx::query("UPDATE mitigations SET status = 'pending'")
        .execute(&ctx.pool)
        .await
        .unwrap();
    let response = app.clone().oneshot(withdraw(id)).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let row = ctx.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(row.status, MitigationStatus::Pending);
    assert!(ctx.repo.pending_withdrawals(None).await.unwrap().is_empty());

    // Control: the same row as active is extended by the same signal, not
    // duplicated.
    sqlx::query("UPDATE mitigations SET status = 'active'")
        .execute(&ctx.pool)
        .await
        .unwrap();
    let response = app.clone().oneshot(event()).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(rows().await, 1);

    // A stored pending row does not hold its scope: the same signal admits a
    // new active row beside it.
    sqlx::query("UPDATE mitigations SET status = 'pending'")
        .execute(&ctx.pool)
        .await
        .unwrap();
    let response = app.clone().oneshot(event()).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(rows().await, 2);
    let fresh: uuid::Uuid =
        sqlx::query_scalar("SELECT mitigation_id FROM mitigations WHERE status = 'active'")
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_ne!(fresh, id);
    let row = ctx.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(row.status, MitigationStatus::Pending);

    // Control: the active row withdraws normally.
    let response = app.oneshot(withdraw(fresh)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let row = ctx.repo.get_mitigation(fresh).await.unwrap().unwrap();
    assert_eq!(row.status, MitigationStatus::Withdrawn);
}

#[tokio::test]
async fn admission_refuses_a_never_activated_mitigation() {
    // `from_intent` starts at `pending`; only `activate()` makes a row
    // admissible. Both repositories refuse the row and persist nothing.
    let context = TestContext::new().await;
    let mock: std::sync::Arc<dyn prefixd::db::RepositoryTrait> =
        std::sync::Arc::new(prefixd::db::MockRepository::new());
    for repo in [&context.repo, &mock] {
        let mut row = inventory_mitigation(
            "203.0.113.30/32",
            "test-pop",
            jiff::Timestamp::now(),
            MitigationStatus::Pending,
        );
        let quotas = common::test_settings().quotas;
        let error = repo
            .admit_mitigation(&row, &quotas, &Default::default(), &fixture_actor(), None)
            .await
            .expect_err("a pending row is refused");
        assert!(
            matches!(error, prefixd::error::PrefixdError::Internal(_)),
            "{error}"
        );
        assert!(
            repo.get_mitigation(row.mitigation_id)
                .await
                .unwrap()
                .is_none()
        );

        // Control: the same row once activated is admitted.
        row.activate();
        repo.admit_mitigation(&row, &quotas, &Default::default(), &fixture_actor(), None)
            .await
            .expect("an active row is admitted");
        assert!(
            repo.get_mitigation(row.mitigation_id)
                .await
                .unwrap()
                .is_some()
        );
    }
}

#[tokio::test]
async fn test_mitigation_withdrawal() {
    let ctx = TestContext::new().await;
    let app = ctx.router().await;

    // First, create a mitigation via event
    let event_json = r#"{
        "timestamp": "2026-01-17T10:00:00Z",
        "source": "integration_test",
        "victim_ip": "203.0.113.10",
        "vector": "syn_flood",
        "top_dst_ports": [443],
        "bps": 100000000,
        "pps": 50000,
        "confidence": 0.9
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

    // Get the mitigation ID from the database
    let mitigations = ctx
        .repo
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
        .expect("Failed to list mitigations");

    assert_eq!(mitigations.len(), 1);
    let mitigation_id = mitigations[0].mitigation_id;

    // Withdraw the mitigation
    let withdraw_json = r#"{
        "operator_id": "test_operator",
        "reason": "Integration test withdrawal"
    }"#;

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/mitigations/{}/withdraw", mitigation_id))
                .header("content-type", "application/json")
                .body(Body::from(withdraw_json))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    // Verify mitigation status changed
    let mitigation = ctx
        .repo
        .get_mitigation(mitigation_id)
        .await
        .expect("Failed to get mitigation")
        .expect("Mitigation not found");

    assert_eq!(mitigation.status, MitigationStatus::Withdrawn);
}

#[tokio::test]
async fn test_authenticated_withdrawal_audit_success_and_failure_boundaries() {
    use argon2::{Argon2, PasswordHasher};
    use prefixd::{
        AppState,
        auth::create_auth_layer,
        bgp::{FlowSpecAnnouncer, MockAnnouncer},
        config::{AuthMode, OperationMode},
        domain::{
            ActionParams, ActionType, AttackVector, FlowSpecRule, MatchCriteria, Mitigation,
            MitigationIntent, OperatorRole, mitigation_rule,
        },
        error::{PrefixdError, Result},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };

    struct Speaker {
        inner: MockAnnouncer,
        failing_hash: String,
        fail: AtomicBool,
        deletes: AtomicUsize,
    }
    impl FlowSpecAnnouncer for Speaker {
        fn backend(&self) -> &'static str {
            "mock"
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecWriter for Speaker {
        async fn announce(
            &self,
            rule: &FlowSpecRule,
            auth: prefixd::bgp::AddAuth<'_>,
        ) -> Result<()> {
            self.inner.announce(rule, auth).await
        }

        async fn withdraw(&self, rule: &FlowSpecRule, turn: &prefixd::fence::Turn) -> Result<()> {
            self.deletes.fetch_add(1, SeqCst);
            self.inner.withdraw(rule, turn).await?;
            if rule.nlri_hash() == self.failing_hash && self.fail.load(SeqCst) {
                return Err(PrefixdError::BgpWithdrawalFailed(
                    "reply lost after delete".into(),
                ));
            }
            Ok(())
        }
    }

    async fn post(
        app: &axum::Router,
        cookie: &str,
        path: &str,
        payload: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("cookie", cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = if body.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        (status, json)
    }

    async fn audits(app: &axum::Router, cookie: &str) -> Vec<serde_json::Value> {
        audit_page(app, cookie, "")
            .await
            .into_iter()
            .filter(|entry| entry["action"] == "withdraw")
            .collect()
    }

    async fn audit_page(app: &axum::Router, cookie: &str, query: &str) -> Vec<serde_json::Value> {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/audit{query}"))
                    .header("cookie", cookie)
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
        assert_eq!(json["has_more"], false);
        let entries = json["entries"].as_array().unwrap();
        assert_eq!(json["count"], entries.len());
        entries.clone()
    }

    let context = TestContext::new().await;
    let started_at = jiff::Timestamp::now();
    let salt = b"postgres-audit-test";
    let hash = Argon2::default()
        .hash_password_with_salt(b"audit-test-password", salt)
        .unwrap()
        .to_string();
    context
        .repo
        .create_operator(
            "postgres-auditor",
            &hash,
            OperatorRole::Operator,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    let mut targets = Vec::new();
    for suffix in 10..16 {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "test-pop".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("203.0.113.{suffix}/32"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 600,
                reason: "audit fixture".into(),

                unban_hold_seconds: 0,
            },
            format!("203.0.113.{suffix}"),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        context.repo.insert_mitigation(&mitigation).await.unwrap();
        targets.push(mitigation);
    }
    let speaker = Arc::new(Speaker {
        inner: MockAnnouncer::new(),
        failing_hash: mitigation_rule(&targets[3]).unwrap().nlri_hash(),
        fail: AtomicBool::new(true),
        deletes: AtomicUsize::new(0),
    });
    for mitigation in &targets {
        speaker
            .announce(
                &mitigation_rule(mitigation).unwrap(),
                common::authority::auth(),
            )
            .await
            .unwrap();
    }
    let mut settings = context.state.settings.clone();
    settings.mode = OperationMode::Enforced;
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        context.repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let auth = create_auth_layer(
        context.pool.clone(),
        context.repo.clone(),
        state.settings.http.auth.mode,
        false,
    )
    .await;
    let app = prefixd::api::create_router(state.clone(), auth);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/audit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"username":"postgres-auditor","password":"audit-test-password"}"#,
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
    assert!(audits(&app, &cookie).await.is_empty());
    let single_path =
        |index: usize| format!("/v1/mitigations/{}/withdraw", targets[index].mitigation_id);
    let payload = |reason: &str| serde_json::json!({"operator_id":"forged-admin", "reason":reason});
    let (status, _) = post(&app, &cookie, &single_path(0), payload("single reason")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(audits(&app, &cookie).await.len(), 1);
    let (status, result) = post(
        &app,
        &cookie,
        "/v1/mitigations/withdraw",
        serde_json::json!({
            "mitigation_ids":[targets[1].mitigation_id, targets[2].mitigation_id],
            "operator_id":"forged-admin", "reason":"bulk reason"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["withdrawn"], 2);
    assert_eq!(result["failed"], 0);
    assert_eq!(audits(&app, &cookie).await.len(), 3);

    // The first deletion loses its reply; the independent second target must still complete.
    let (status, result) = post(
        &app,
        &cookie,
        "/v1/mitigations/withdraw",
        serde_json::json!({
            "mitigation_ids":[targets[3].mitigation_id, targets[4].mitigation_id],
            "operator_id":"forged-admin", "reason":"mixed batch"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["withdrawn"], 1);
    assert_eq!(result["failed"], 0);
    assert_eq!(result["pending"], 1);
    assert_eq!(result["unknown"], 0);
    assert_eq!(result["results"][0]["status"], "pending");
    assert_eq!(result["results"][0]["mitigation_status"], "active");
    assert_eq!(result["results"][1]["status"], "withdrawn");
    let completed = audits(&app, &cookie).await;
    assert_eq!(completed.len(), 4);
    assert!(
        completed
            .iter()
            .all(|entry| entry["target_id"] != targets[3].mitigation_id.to_string())
    );
    let pending = context.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 1);
    let ambiguous = &pending[0];
    assert_eq!(ambiguous.mitigation_id, targets[3].mitigation_id);
    assert_eq!(ambiguous.actor, "postgres-auditor");
    assert_eq!(ambiguous.reason, "postgres-auditor: mixed batch");
    assert_eq!(
        context
            .repo
            .get_mitigation(targets[3].mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Active
    );
    speaker.fail.store(false, SeqCst);
    let reconciler = prefixd::scheduler::ReconciliationLoop::new(
        context.repo.clone(),
        speaker.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(state.clone());
    let deletes = speaker.deletes.load(SeqCst);
    let (status, replay) = post(
        &app,
        &cookie,
        &single_path(3),
        payload("replacement reason"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(replay["operation_id"], ambiguous.operation_id.to_string());
    assert_eq!(result["results"][0]["operation_id"], replay["operation_id"]);
    assert_eq!(replay["actor"], ambiguous.actor);
    assert_eq!(replay["reason"], ambiguous.reason);
    assert_eq!(speaker.deletes.load(SeqCst), deletes);
    reconciler.reconcile().await.unwrap();
    assert_eq!(audits(&app, &cookie).await.len(), 5);

    // Fail the audit INSERT after the terminal UPDATE, exercising the transaction rollback.
    sqlx::raw_sql("CREATE FUNCTION reject_withdrawal_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'withdraw' THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION reject_withdrawal_audit();")
        .execute(&context.pool).await.unwrap();
    let deletes_before = speaker.deletes.load(SeqCst);
    let mut updates = state.ws_broadcast.subscribe();
    let (status, answer) = post(&app, &cookie, &single_path(5), payload("database failure")).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(answer["withdrawal"], "pending");
    assert!(!answer.to_string().contains("injected audit failure"));
    assert_eq!(speaker.deletes.load(SeqCst), deletes_before + 1);
    assert_eq!(speaker.inner.announced_count().await, 0);
    assert!(updates.try_recv().is_err());
    assert_eq!(audits(&app, &cookie).await.len(), 5);
    assert_eq!(
        context
            .repo
            .get_mitigation(targets[5].mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Active
    );
    let pending = context.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 1);
    let failed_audit = &pending[0];
    assert_eq!(failed_audit.mitigation_id, targets[5].mitigation_id);
    assert_eq!(failed_audit.actor, "postgres-auditor");
    assert_eq!(failed_audit.reason, "postgres-auditor: database failure");
    assert!(failed_audit.completed_at.is_none());
    sqlx::query("DROP TRIGGER reject_audit ON audit_log")
        .execute(&context.pool)
        .await
        .unwrap();
    let (status, replay) = post(
        &app,
        &cookie,
        &single_path(5),
        payload("replacement reason"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(replay, answer);
    assert_eq!(speaker.deletes.load(SeqCst), deletes_before + 1);
    reconciler.reconcile().await.unwrap();
    let completed = audits(&app, &cookie).await;
    assert_eq!(completed.len(), 6);
    assert!(
        context
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .is_empty()
    );
    for (target, reason) in targets.iter().zip([
        "single reason",
        "bulk reason",
        "bulk reason",
        "mixed batch",
        "mixed batch",
        "database failure",
    ]) {
        let entries: Vec<_> = completed
            .iter()
            .filter(|entry| entry["target_id"] == target.mitigation_id.to_string())
            .collect();
        assert_eq!(entries.len(), 1);
        let entry = entries[0];
        assert_eq!(entry["actor_type"], "operator");
        assert_eq!(entry["actor_id"], "postgres-auditor");
        assert_eq!(entry["target_type"], "mitigation");
        assert_eq!(
            entry["details"]["reason"],
            format!("postgres-auditor: {reason}")
        );
        let timestamp: jiff::Timestamp = entry["timestamp"].as_str().unwrap().parse().unwrap();
        assert!(timestamp >= started_at && timestamp <= jiff::Timestamp::now());
        let (operation_id, requested_at): (uuid::Uuid, jiff_sqlx::Timestamp) = sqlx::query_as("SELECT operation_id, requested_at FROM withdrawal_requests WHERE mitigation_id = $1 AND completed_at IS NOT NULL")
            .bind(target.mitigation_id).fetch_one(&context.pool).await.unwrap();
        assert_eq!(entry["details"]["operation_id"], operation_id.to_string());
        assert_eq!(
            entry["details"]["requested_at"],
            serde_json::to_value(requested_at.to_jiff()).unwrap()
        );
        let finished = context
            .repo
            .get_mitigation(target.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(finished.status, MitigationStatus::Withdrawn);
        // The entry records the expiry it cut short and when the lifetime ended.
        assert_eq!(
            entry["details"]["previous_expires_at"],
            serde_json::to_value(finished.expires_at).unwrap()
        );
        assert_eq!(
            entry["details"]["ended_at"],
            serde_json::to_value(finished.withdrawn_at.unwrap()).unwrap()
        );
        // The target filter returns this mitigation's entries and nothing else.
        let id = target.mitigation_id;
        let scoped = audit_page(
            &app,
            &cookie,
            &format!("?target_type=mitigation&target_id={id}"),
        )
        .await;
        assert!(!scoped.is_empty());
        assert!(scoped.iter().all(|e| e["target_id"] == id.to_string()));
        assert_eq!(
            scoped
                .iter()
                .filter(|e| e["action"] == "withdraw")
                .collect::<Vec<_>>(),
            entries
        );
        // Negative control: the type is matched too, so the same ID under another type is empty.
        assert!(
            audit_page(&app, &cookie, &format!("?target_type=event&target_id={id}"))
                .await
                .is_empty()
        );
    }
    for request in [ambiguous, failed_audit] {
        let entry = completed
            .iter()
            .find(|entry| entry["target_id"] == request.mitigation_id.to_string())
            .unwrap();
        assert_eq!(
            entry["details"]["operation_id"],
            request.operation_id.to_string()
        );
        // Completed by a later retry or reconciliation, but the entry keeps
        // all four fields of the original request.
        assert_eq!(
            entry["details"]["requested_at"],
            serde_json::to_value(request.requested_at).unwrap()
        );
        assert_eq!(entry["details"]["reason"], request.reason);
        assert_eq!(entry["actor_id"], request.actor);
        assert_ne!(
            entry["details"]["requested_at"],
            entry["details"]["ended_at"]
        );
    }
    assert_eq!(speaker.inner.announced_count().await, 0);
    let deletes = speaker.deletes.load(SeqCst);
    for index in [3, 5] {
        let (status, _) = post(&app, &cookie, &single_path(index), payload("repeat")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(speaker.deletes.load(SeqCst), deletes);
    assert_eq!(audits(&app, &cookie).await, completed);
}

/// A local sign-in with no `oidc` block stores a session that expires seven
/// days out, and its cookie says the same.
#[tokio::test]
async fn local_sign_in_stores_a_seven_day_session() {
    use argon2::{Argon2, PasswordHasher};
    use prefixd::{AppState, auth::create_auth_layer, config::AuthMode, domain::OperatorRole};

    const WEEK: f64 = 7.0 * 86_400.0;

    let context = TestContext::new().await;
    let hash = Argon2::default()
        .hash_password_with_salt(b"local-session-password", b"local-session-test")
        .unwrap()
        .to_string();
    context
        .repo
        .create_operator(
            "local-viewer",
            &hash,
            OperatorRole::Viewer,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    let mut settings = context.state.settings.clone();
    settings.http.auth.mode = AuthMode::Credentials;
    assert!(settings.http.auth.oidc.is_none());
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        context.repo.clone(),
        std::sync::Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let auth = create_auth_layer(
        context.pool.clone(),
        context.repo.clone(),
        state.settings.http.auth.clone(),
        false,
    )
    .await;
    let app = prefixd::api::create_router(state, auth);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"username":"local-viewer","password":"local-session-password"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap();
    let mut attributes = set_cookie.split(';').map(str::trim);
    let cookie = attributes.next().unwrap().to_owned();
    assert!(
        attributes.any(|attribute| attribute == "Max-Age=604800"),
        "{set_cookie}"
    );
    // The controller sets the expiry from its own clock, so measure against
    // that clock, not the database's.
    let expiry: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM expiry_date)::float8 FROM tower_sessions.session",
    )
    .fetch_one(&context.pool)
    .await
    .unwrap();
    let now = tower_sessions::cookie::time::OffsetDateTime::now_utc().unix_timestamp_nanos();
    let left = expiry - now as f64 / 1e9;
    assert!((WEEK - 60.0..=WEEK).contains(&left), "{left}s left");

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/auth/me")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_pagination() {
    let ctx = TestContext::new().await;
    let app = ctx.router().await;

    // Create multiple mitigations by sending events for different IPs
    for i in 10..20 {
        let event_json = format!(
            r#"{{
                "timestamp": "2026-01-17T10:00:00Z",
                "source": "integration_test",
                "victim_ip": "203.0.113.{}",
                "vector": "udp_flood",
                "bps": 100000000,
                "pps": 50000,
                "top_dst_ports": [53],
                "confidence": 0.9
            }}"#,
            i
        );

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
    }

    // Test pagination - get first page
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations?limit=5&offset=0")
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
    assert_eq!(json["count"], 5);

    // Test pagination - get second page
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations?limit=5&offset=5")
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
    assert_eq!(json["count"], 5);
}

#[tokio::test]
async fn test_safelist_blocks_mitigation() {
    let ctx = TestContext::new().await;
    let app = ctx.router().await;

    // Add an IP to safelist
    ctx.repo
        .insert_safelist("203.0.113.10/32", "test", Some("Integration test"))
        .await
        .expect("Failed to add safelist entry");

    // Try to create mitigation for safelisted IP
    let event_json = r#"{
        "timestamp": "2026-01-17T10:00:00Z",
        "source": "integration_test",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 500000000,
        "pps": 100000,
        "confidence": 0.95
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

    // Should be rejected due to safelist (422 Unprocessable Entity for guardrail violations)
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Verify no mitigation was created
    let mitigations = ctx
        .repo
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
        .expect("Failed to list mitigations");

    assert_eq!(mitigations.len(), 0);
}

#[tokio::test]
async fn test_duplicate_event_extends_ttl() {
    let ctx = TestContext::new().await;
    let app = ctx.router().await;

    let event_json = r#"{
        "timestamp": "2026-01-17T10:00:00Z",
        "source": "integration_test",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "bps": 500000000,
        "pps": 100000,
        "top_dst_ports": [53],
        "confidence": 0.95
    }"#;

    // First event creates mitigation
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
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let first_mitigation_id = json["mitigation_id"].as_str().unwrap();

    // Get original expiry time
    let mitigations = ctx
        .repo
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
        .expect("Failed to list mitigations");
    let original_expires_at = mitigations[0].expires_at;

    // Small delay to ensure time difference
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // Second event should extend TTL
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

    // Same mitigation should be returned
    assert_eq!(json["mitigation_id"].as_str().unwrap(), first_mitigation_id);
    assert_eq!(json["status"], "extended");

    // Verify TTL was extended
    let mitigations = ctx
        .repo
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
        .expect("Failed to list mitigations");

    assert_eq!(mitigations.len(), 1);
    assert!(mitigations[0].expires_at > original_expires_at);
}

#[tokio::test]
async fn test_detector_unban_is_recorded_beside_its_ban() {
    let ctx = TestContext::new().await;
    // Simulate a database from before migration 018, with a stored ban.
    sqlx::raw_sql(
        "DROP INDEX IF EXISTS events_source_external_ban_key;
         ALTER TABLE events DROP CONSTRAINT IF EXISTS events_source_external_event_id_key;
         ALTER TABLE events ADD CONSTRAINT events_source_external_event_id_key
             UNIQUE (source, external_event_id);
         INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
             victim_ip, vector, top_dst_ports_json, action)
         VALUES (gen_random_uuid(), 'old-1', 'replay', now(), now(), '203.0.113.30',
             'udp_flood', '[]', 'ban');
         DELETE FROM schema_migrations WHERE version = 18;",
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
    let history = || {
        let pool = ctx.pool.clone();
        async move {
            sqlx::query_as::<_, (uuid::Uuid, String, String)>(
                "SELECT event_id, external_event_id, action FROM events ORDER BY ingested_at",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    let before = history().await;
    // Replay is repeatable, keeps history and swaps the constraint for the ban index.
    for _ in 0..2 {
        prefixd::db::init_postgres_pool(&ctx.state.settings.storage.connection_string)
            .await
            .unwrap();
    }
    assert_eq!(history().await, before);
    let constraint: Option<String> = sqlx::query_scalar(
        "SELECT conname::text FROM pg_constraint
         WHERE conname = 'events_source_external_event_id_key'",
    )
    .fetch_optional(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(constraint, None);

    let app = ctx.router().await;
    let post = |external: &str, action: &str| {
        let app = app.clone();
        let body = serde_json::json!({
            "event_id": external, "action": action, "timestamp": "2026-01-17T10:00:00Z",
            "source": "fastnetmon", "victim_ip": "203.0.113.10", "vector": "udp_flood",
            "bps": 500000000, "pps": 100000, "top_dst_ports": [53], "confidence": 0.95
        });
        async move {
            let response = app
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
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (status, json)
        }
    };
    let stored = |external: &'static str| {
        let pool = ctx.pool.clone();
        async move {
            sqlx::query_as::<_, (uuid::Uuid, String)>(
                "SELECT event_id, action FROM events
                 WHERE source = 'fastnetmon' AND external_event_id = $1 ORDER BY ingested_at",
            )
            .bind(external)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    let actions = |rows: Vec<(uuid::Uuid, String)>| -> Vec<String> {
        rows.into_iter().map(|(_, action)| action).collect()
    };

    let (status, ban) = post("fnm-1", "ban").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(ban["status"], "accepted");
    let (status, unban) = post("fnm-1", "unban").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(unban["status"], "withdrawn");
    assert_eq!(unban["mitigation_id"], ban["mitigation_id"]);
    // The unban is its own event, correlated with the ban by source and ID.
    let rows = stored("fnm-1").await;
    assert_eq!(actions(rows.clone()), ["ban", "unban"]);
    assert_eq!(rows[1].0.to_string(), unban["event_id"].as_str().unwrap());

    // A repeated unban is idempotent: it answers as the original, reusing its
    // targets, with no error, withdrawal or extra row.
    let (status, repeat) = post("fnm-1", "unban").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(repeat["status"], "withdrawn");
    assert_eq!(repeat["event_id"], unban["event_id"]);
    assert_eq!(actions(stored("fnm-1").await), ["ban", "unban"]);

    // Repeated identical bans stay deduplicated after the unban.
    let (status, _) = post("fnm-1", "ban").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(actions(stored("fnm-1").await), ["ban", "unban"]);

    // Ban, unban, ban: a new attack ID mitigates again and unbans cleanly.
    let (status, reban) = post("fnm-2", "ban").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(reban["status"], "accepted");
    assert_ne!(reban["mitigation_id"], ban["mitigation_id"]);
    let (status, unban) = post("fnm-2", "unban").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(unban["mitigation_id"], reban["mitigation_id"]);
    assert_eq!(actions(stored("fnm-2").await), ["ban", "unban"]);
    let mitigation_id = reban["mitigation_id"].as_str().unwrap().parse().unwrap();
    let mitigation = ctx
        .repo
        .get_mitigation(mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mitigation.status, MitigationStatus::Withdrawn);
}

#[tokio::test]
async fn test_migration_applies_cleanly() {
    // This test verifies that migrations apply cleanly to a fresh database
    // The TestContext::new() already runs migrations, so if we get here without panic, it worked
    let _ctx = TestContext::new().await;

    // Additional verification: ensure all expected tables exist
    // (implicit - we can query mitigations, safelist, etc.)
}

#[tokio::test]
async fn test_timeseries_non_hour_bucket_alignment() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::domain::{
        ActionParams, ActionType, AttackEvent, AttackVector, MatchCriteria, Mitigation,
        MitigationStatus,
    };
    use uuid::Uuid;

    let ctx = TestContext::new().await;

    let now = Timestamp::now();
    // Minute 17 of the hour half an hour ago.
    let hour = (now.as_second() - 30 * 60).div_euclid(3600);
    let base = Timestamp::from_second(hour * 3600 + 17 * 60).unwrap();

    let event_one = AttackEvent {
        event_id: Uuid::new_v4(),
        external_event_id: Some("evt-timeseries-1".to_string()),
        source: "integration_test".to_string(),
        event_timestamp: base,
        ingested_at: base,
        victim_ip: "203.0.113.200".to_string(),
        vector: "udp_flood".to_string(),
        protocol: Some(17),
        bps: Some(100_000_000),
        pps: Some(50_000),
        top_dst_ports_json: "[53]".to_string(),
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
    };

    let event_two = AttackEvent {
        event_id: Uuid::new_v4(),
        external_event_id: Some("evt-timeseries-2".to_string()),
        source: "integration_test".to_string(),
        event_timestamp: base + SignedDuration::from_mins(6),
        ingested_at: base + SignedDuration::from_mins(6),
        victim_ip: "203.0.113.200".to_string(),
        vector: "udp_flood".to_string(),
        protocol: Some(17),
        bps: Some(120_000_000),
        pps: Some(60_000),
        top_dst_ports_json: "[53]".to_string(),
        top_src_ports_json: None,
        confidence: Some(0.92),
        action: "ban".to_string(),
        raw_details: None,
        outcome: Default::default(),
        ban_admission_pop: None,
        attack_mode: None,
        customer_id: None,
        sent_bps: None,
        sent_pps: None,
    };

    ctx.repo
        .insert_event(&event_one)
        .await
        .expect("failed to insert first event");
    ctx.repo
        .insert_event(&event_two)
        .await
        .expect("failed to insert second event");

    let match_criteria = MatchCriteria {
        dst_prefix: "203.0.113.200/32".to_string(),
        protocol: Some(17),
        dst_ports: vec![53],
        ..Default::default()
    };

    let mitigation = Mitigation {
        mitigation_id: Uuid::new_v4(),
        scope_hash: match_criteria.compute_scope_hash(),
        pop: "test-pop".to_string(),
        customer_id: Some("cust_integration".to_string()),
        service_id: Some("svc_web".to_string()),
        victim_ip: "203.0.113.200".to_string(),
        vector: AttackVector::UdpFlood,
        match_criteria,
        action_type: ActionType::Police,
        action_params: ActionParams {
            rate_bps: Some(10_000_000),
            ..Default::default()
        },
        status: MitigationStatus::Active,
        created_at: base + SignedDuration::from_mins(4),
        updated_at: base + SignedDuration::from_mins(4),
        expires_at: base + SignedDuration::from_mins(64),
        withdrawn_at: None,
        triggering_event_id: event_one.event_id,
        last_event_id: event_two.event_id,
        escalated_from_id: None,
        reason: "timeseries alignment test".to_string(),
        rejection_reason: None,
        acknowledged_at: None,
        acknowledged_by: None,
        signal_group_id: None,
        unban_hold_requested_until: None,
        deferred_by: None,
        origin_mode: None,
        policy_decision: None,
        upstreams: None,
    };

    ctx.repo
        .insert_mitigation(&mitigation)
        .await
        .expect("failed to insert mitigation");

    let event_buckets = ctx
        .repo
        .timeseries_events(2, 5)
        .await
        .expect("failed to query event timeseries");
    let mitigation_buckets = ctx
        .repo
        .timeseries_mitigations(2, 5)
        .await
        .expect("failed to query mitigation timeseries");

    let event_total: i64 = event_buckets.iter().map(|b| b.count).sum();
    let mitigation_total: i64 = mitigation_buckets.iter().map(|b| b.count).sum();
    assert_eq!(event_total, 2);
    assert_eq!(mitigation_total, 1);

    assert!(
        event_buckets
            .iter()
            .any(|b| b.count > 0 && b.bucket.as_second() % 3600 >= 60),
        "expected event counts in non-hour buckets"
    );
    assert!(
        mitigation_buckets
            .iter()
            .any(|b| b.count > 0 && b.bucket.as_second() % 3600 >= 60),
        "expected mitigation counts in non-hour buckets"
    );
}

#[tokio::test]
async fn test_ttl_expiry() {
    use jiff::{SignedDuration, Timestamp};
    use prefixd::bgp::MockAnnouncer;
    use prefixd::domain::{
        ActionParams, ActionType, AttackVector, FlowSpecAction, FlowSpecNlri, FlowSpecRule,
        MatchCriteria, Mitigation, MitigationStatus,
    };
    use prefixd::scheduler::ReconciliationLoop;
    use std::sync::Arc;
    use uuid::Uuid;

    let ctx = TestContext::new().await;

    // Create a shared MockAnnouncer so we can check withdrawals
    let announcer = Arc::new(MockAnnouncer::new());

    // Pre-announce a rule so we can verify it gets withdrawn
    let rule = FlowSpecRule::new(
        FlowSpecNlri {
            dst_prefix: "203.0.113.99/32".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        },
        FlowSpecAction::police(10_000_000),
    );
    announcer
        .announce(&rule, common::authority::auth())
        .await
        .expect("Failed to announce");
    assert_eq!(
        announcer.announced_count().await,
        1,
        "Should have 1 announced rule"
    );

    // Create a mitigation with expires_at in the past (already expired)
    let now = Timestamp::now();
    let expired_at = now - SignedDuration::from_secs(60); // 1 minute ago

    let mitigation = Mitigation {
        mitigation_id: Uuid::new_v4(),
        scope_hash: "test_expiry_hash".to_string(),
        pop: "test-pop".to_string(),
        customer_id: Some("cust_test".to_string()),
        service_id: None,
        victim_ip: "203.0.113.99".to_string(),
        vector: AttackVector::UdpFlood,
        match_criteria: MatchCriteria {
            dst_prefix: "203.0.113.99/32".to_string(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        },
        action_type: ActionType::Police,
        action_params: ActionParams {
            rate_bps: Some(10_000_000),
            ..Default::default()
        },
        status: MitigationStatus::Active, // Active but expired
        created_at: now - SignedDuration::from_secs(120),
        updated_at: now - SignedDuration::from_secs(60),
        expires_at: expired_at, // Already expired
        withdrawn_at: None,
        triggering_event_id: Uuid::new_v4(),
        last_event_id: Uuid::new_v4(),
        escalated_from_id: None,
        reason: "TTL expiry test".to_string(),
        rejection_reason: None,
        acknowledged_at: None,
        acknowledged_by: None,
        signal_group_id: None,
        unban_hold_requested_until: None,
        deferred_by: None,
        origin_mode: None,
        policy_decision: None,
        upstreams: None,
    };

    // Insert the expired mitigation
    ctx.repo
        .insert_mitigation(&mitigation)
        .await
        .expect("Failed to insert mitigation");

    // Create reconciliation loop and run it (dry_run=false to test withdrawals)
    let reconciler = ReconciliationLoop::new(
        ctx.repo.clone(),
        announcer.clone(),
        30,    // interval doesn't matter, we call reconcile() directly
        false, // NOT dry-run, so withdrawals happen
        common::authority::fence(),
    );

    // Run reconciliation
    reconciler.reconcile().await.expect("Reconciliation failed");

    // Verify status changed
    let updated = ctx
        .repo
        .get_mitigation(mitigation.mitigation_id)
        .await
        .expect("Failed to get mitigation")
        .expect("Mitigation should exist");

    assert_eq!(updated.status, MitigationStatus::Expired);
    assert!(updated.withdrawn_at.is_some());

    // Verify BGP withdrawal happened
    assert_eq!(
        announcer.announced_count().await,
        0,
        "Rule should be withdrawn from announcer"
    );

    // Verify it no longer shows in find_expired (since it's now Expired, not Active)
    let expired_after = ctx
        .repo
        .find_expired_mitigations()
        .await
        .expect("Failed to find expired mitigations");

    assert_eq!(
        expired_after.len(),
        0,
        "Should find 0 expired mitigations after expiry"
    );
}

#[tokio::test]
async fn test_config_hot_reload() {
    use common::write_yaml;

    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");

    // Write initial inventory with 1 customer
    let initial_inventory = r#"
customers:
  - customer_id: cust_initial
    name: Initial Customer
    prefixes:
      - 10.0.0.0/24
    services: []
"#;
    write_yaml(temp_dir.path(), "inventory.yaml", initial_inventory);

    // Write initial playbooks with 1 playbook
    let initial_playbooks = r#"
playbooks:
  - name: udp_flood
    match:
      vector: udp_flood
      require_top_ports: false
    steps:
      - action: police
        rate_bps: 10000000
        ttl_seconds: 60
"#;
    write_yaml(temp_dir.path(), "playbooks.yaml", initial_playbooks);

    // Create context with our config dir
    let ctx = TestContext::with_config_dir(temp_dir.path()).await;
    common::reload::complete(temp_dir.path(), &ctx.state.settings);

    // Verify initial state
    {
        let inv = ctx.state.inventory.read().await;
        assert_eq!(inv.customers.len(), 1);
        assert_eq!(inv.customers[0].customer_id, "cust_initial");
    }
    {
        let pb = ctx.state.playbooks.read().await;
        assert_eq!(pb.playbooks.len(), 1);
        assert_eq!(pb.playbooks[0].name, "udp_flood");
    }

    // Update inventory with 2 customers
    let updated_inventory = r#"
customers:
  - customer_id: cust_initial
    name: Initial Customer
    prefixes:
      - 10.0.0.0/24
    services: []
  - customer_id: cust_added
    name: Added Customer
    prefixes:
      - 10.1.0.0/24
    services: []
"#;
    write_yaml(temp_dir.path(), "inventory.yaml", updated_inventory);

    // Update playbooks with 2 playbooks
    let updated_playbooks = r#"
playbooks:
  - name: udp_flood
    match:
      vector: udp_flood
      require_top_ports: false
    steps:
      - action: police
        rate_bps: 10000000
        ttl_seconds: 60
  - name: syn_flood
    match:
      vector: syn_flood
      require_top_ports: false
    steps:
      - action: discard
        ttl_seconds: 120
"#;
    write_yaml(temp_dir.path(), "playbooks.yaml", updated_playbooks);

    // Call reload endpoint
    let app = ctx.router().await;
    let response = app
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

    // Parse response to verify what was reloaded
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let reload_resp: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let reloaded = reload_resp["reloaded"].as_array().unwrap();
    assert!(reloaded.iter().any(|v| v == "inventory"));
    assert!(reloaded.iter().any(|v| v == "playbooks"));

    // Verify new config is loaded
    {
        let inv = ctx.state.inventory.read().await;
        assert_eq!(
            inv.customers.len(),
            2,
            "Should have 2 customers after reload"
        );
        assert!(inv.customers.iter().any(|c| c.customer_id == "cust_added"));
    }
    {
        let pb = ctx.state.playbooks.read().await;
        assert_eq!(
            pb.playbooks.len(),
            2,
            "Should have 2 playbooks after reload"
        );
        assert!(pb.playbooks.iter().any(|p| p.name == "syn_flood"));
    }
}

// =============================================================================
// Signal Group Tests (Postgres-backed)
// =============================================================================

async fn expired_ban_window(ctx: &TestContext) -> (axum::Router, uuid::Uuid) {
    {
        let mut config = ctx.state.correlation_config.write().await;
        config.enabled = true;
        config.min_sources = 2;
        config.confidence_threshold = 0.5;
    }
    let app = ctx.router().await;
    let first = app
        .clone()
        .oneshot(creation_request(
            "detector",
            "203.0.113.10",
            "before-window",
        ))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    assert!(creation_json(first).await["mitigation_id"].is_null());
    let old = sqlx::query_scalar(
        "UPDATE signal_groups SET window_expires_at = NOW() WHERE status = 'open' RETURNING group_id",
    )
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    (app, old)
}

#[tokio::test]
async fn ban_after_signal_group_window_mitigates_without_a_sweep() {
    let ctx = TestContext::new().await;
    let (app, old) = expired_ban_window(&ctx).await;
    ctx.state.correlation_config.write().await.min_sources = 1;
    let response = app
        .oneshot(creation_request("detector", "203.0.113.10", "after-window"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = creation_json(response).await;
    let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    let current: uuid::Uuid =
        sqlx::query_scalar("SELECT signal_group_id FROM mitigations WHERE mitigation_id = $1")
            .bind(id)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_ne!(current, old);
    assert_eq!(
        ctx.repo
            .get_signal_group(old)
            .await
            .unwrap()
            .unwrap()
            .status,
        prefixd::correlation::SignalGroupStatus::Expired
    );
}

async fn wait_for_group_writers(ctx: &TestContext, count: i64) {
    tokio::time::timeout(EVENT_WAIT, async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
                 AND wait_event_type = 'Lock' AND query LIKE '%signal_groups%'",
            )
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
            if waiting == count {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("writers reached the locked signal group");
}

#[tokio::test]
async fn concurrent_bans_share_the_replacement_signal_group() {
    let ctx = TestContext::new().await;
    let (first, old) = expired_ban_window(&ctx).await;
    // Independent lifecycle locks force the database, not the controller mutex,
    // to arbitrate. One source cannot resolve the new group between requests.
    let other = TestContext::connect(ctx.state.settings.storage.connection_string.clone()).await;
    other.state.correlation_config.write().await.value =
        ctx.state.correlation_config.read().await.clone();
    let second = other.router().await;
    let mut lock = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM signal_groups WHERE group_id = $1 FOR UPDATE")
        .bind(old)
        .execute(&mut *lock)
        .await
        .unwrap();
    let send = |app: axum::Router, id| {
        tokio::spawn(app.oneshot(creation_request("detector", "203.0.113.10", id)))
    };
    let a = send(first, "concurrent-a");
    let b = send(second, "concurrent-b");
    wait_for_group_writers(&ctx, 2).await;
    lock.commit().await.unwrap();
    let mut expected = Vec::new();
    for task in [a, b] {
        let response = task.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = creation_json(response).await;
        expected.push(
            body["event_id"]
                .as_str()
                .unwrap()
                .parse::<uuid::Uuid>()
                .unwrap(),
        );
    }
    let live = ctx.repo.list_open_signal_groups().await.unwrap();
    assert_eq!(live.len(), 1);
    assert_ne!(live[0].group_id, old);
    let events = ctx
        .repo
        .list_signal_group_events(live[0].group_id)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    assert!(
        expected
            .iter()
            .all(|id| events.iter().any(|e| e.event_id == *id))
    );
}

#[tokio::test]
async fn signal_group_sweep_and_insert_report_each_timeout_once() {
    use common::log_capture::{CapturedLogs, capture};
    use prefixd::correlation::{CorrelationEngine, SignalGroupStatus};
    use prefixd::observability::metrics::{CORROBORATION_TIMEOUT_TOTAL, SIGNAL_GROUP_SOURCES};

    let ctx = TestContext::new().await;
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    for insert_first in [true, false] {
        let vector = if insert_first {
            "insert-first"
        } else {
            "sweep-first"
        };
        let mut old = CorrelationEngine::create_group("203.0.113.10", vector, 0);
        old.source_count = 3;
        ctx.repo.insert_signal_group(&old, None).await.unwrap();
        let new = CorrelationEngine::create_group(&old.victim_ip, vector, 300);
        let new_id = new.group_id;
        let mut lock = ctx.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM signal_groups WHERE group_id = $1 FOR UPDATE")
            .bind(old.group_id)
            .execute(&mut *lock)
            .await
            .unwrap();
        let start = |insert: bool| {
            let repo = ctx.repo.clone();
            let new = new.clone();
            tokio::spawn(async move {
                if insert {
                    assert_eq!(
                        repo.insert_signal_group(&new, None).await.unwrap().group_id,
                        new_id
                    );
                } else {
                    repo.expire_signal_groups().await.unwrap();
                }
            })
        };
        let a = start(insert_first);
        wait_for_group_writers(&ctx, 1).await;
        let b = start(!insert_first);
        wait_for_group_writers(&ctx, 2).await;
        lock.commit().await.unwrap();
        a.await.unwrap();
        b.await.unwrap();
        // A confidence refresh that read the old group before expiry must not reopen it.
        ctx.repo
            .update_signal_group(&old, prefixd::db::GroupRefresh::Members(0), None)
            .await
            .unwrap();
        ctx.repo.expire_signal_groups().await.unwrap();
        assert_eq!(
            ctx.repo
                .get_signal_group(old.group_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            SignalGroupStatus::Expired
        );
        assert_eq!(
            ctx.repo
                .find_open_group(&old.victim_ip, vector)
                .await
                .unwrap()
                .unwrap()
                .group_id,
            new_id
        );
        assert_eq!(
            CORROBORATION_TIMEOUT_TOTAL
                .with_label_values(&[vector])
                .get(),
            1.0
        );
        let sources = SIGNAL_GROUP_SOURCES.with_label_values(&[vector]);
        assert_eq!(sources.get_sample_count(), 1);
        assert_eq!(sources.get_sample_sum(), 3.0);
        assert_eq!(
            logs.text()
                .lines()
                .filter(|line| line.contains("expiring signal group")
                    && line.contains(&old.group_id.to_string()))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn signal_group_deadline_uses_store_time_not_the_next_ban_timestamp() {
    use prefixd::correlation::{CorrelationEngine, SignalGroupStatus};
    use prefixd::db::{MockRepository, RepositoryTrait};

    let ctx = TestContext::new().await;
    for repo in [
        ctx.repo.as_ref(),
        &MockRepository::new() as &dyn RepositoryTrait,
    ] {
        let old = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 0);
        repo.insert_signal_group(&old, None).await.unwrap();
        // A duplicate primary key makes replacement fail. Expiry must roll back too.
        assert!(repo.insert_signal_group(&old, None).await.is_err());
        assert_eq!(
            repo.get_signal_group(old.group_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            SignalGroupStatus::Open
        );
        let current = CorrelationEngine::create_group(&old.victim_ip, &old.vector, 300);
        repo.insert_signal_group(&current, None).await.unwrap();
        let mut ahead = CorrelationEngine::create_group(&old.victim_ip, &old.vector, 300);
        ahead.created_at += jiff::SignedDuration::from_hours(1);
        ahead.window_expires_at += jiff::SignedDuration::from_hours(1);
        assert_eq!(
            repo.insert_signal_group(&ahead, None)
                .await
                .unwrap()
                .group_id,
            current.group_id
        );
        assert_eq!(repo.count_open_groups().await.unwrap(), 1);
        assert_eq!(
            repo.get_signal_group(old.group_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            SignalGroupStatus::Expired
        );
    }
}

#[tokio::test]
async fn slow_controller_gets_a_full_signal_group_window_on_the_database_clock() {
    let ctx = TestContext::new().await;
    let mut proposal =
        prefixd::correlation::CorrelationEngine::create_group("203.0.113.10", "udp_flood", 300);
    proposal.created_at -= jiff::SignedDuration::from_hours(1);
    proposal.window_expires_at -= jiff::SignedDuration::from_hours(1);
    let stored = ctx.repo.insert_signal_group(&proposal, None).await.unwrap();
    ctx.repo.expire_signal_groups().await.unwrap();
    assert_eq!(
        stored.window_expires_at - stored.created_at,
        jiff::SignedDuration::from_secs(300)
    );
    assert_eq!(
        ctx.repo
            .find_open_group(&proposal.victim_ip, &proposal.vector)
            .await
            .unwrap()
            .unwrap()
            .group_id,
        proposal.group_id
    );
}

#[tokio::test]
async fn test_signal_group_insert_and_find() {
    use prefixd::correlation::engine::{CorrelationEngine, SignalGroupStatus};

    let ctx = TestContext::new().await;

    // Create a signal group
    let group = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 300);
    let inserted = ctx
        .repo
        .insert_signal_group(&group, None)
        .await
        .expect("Failed to insert signal group");

    assert_eq!(inserted.group_id, group.group_id);
    assert_eq!(inserted.victim_ip, "203.0.113.10");
    assert_eq!(inserted.vector, "udp_flood");
    assert_eq!(inserted.status, SignalGroupStatus::Open);

    // Find the open group
    let found = ctx
        .repo
        .find_open_group("203.0.113.10", "udp_flood")
        .await
        .expect("Failed to find open group");
    assert!(found.is_some());
    assert_eq!(found.unwrap().group_id, group.group_id);

    // Different vector should not find anything
    let not_found = ctx
        .repo
        .find_open_group("203.0.113.10", "syn_flood")
        .await
        .expect("Failed to find open group");
    assert!(not_found.is_none());
}

#[tokio::test]
async fn test_signal_group_concurrent_insert_returns_existing() {
    use prefixd::correlation::engine::CorrelationEngine;

    let ctx = TestContext::new().await;

    // Create two groups for the same (victim_ip, vector)
    let group1 = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 300);
    let group2 = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 300);

    let inserted1 = ctx
        .repo
        .insert_signal_group(&group1, None)
        .await
        .expect("Failed to insert group 1");

    let inserted2 = ctx
        .repo
        .insert_signal_group(&group2, None)
        .await
        .expect("Failed to insert group 2");

    // Both should return the same group ID (the first one)
    assert_eq!(inserted1.group_id, inserted2.group_id);

    // Count should be 1
    let count = ctx
        .repo
        .count_open_groups()
        .await
        .expect("Failed to count open groups");
    assert_eq!(count, 1);
}

#[tokio::test]
async fn test_signal_group_truly_concurrent_insert_no_500() {
    use prefixd::correlation::engine::CorrelationEngine;

    let ctx = TestContext::new().await;
    let repo = ctx.repo.clone();

    // Spawn multiple concurrent inserts for the same (victim_ip, vector).
    // The partial unique index must arbitrate even when no row exists to lock.
    let mut handles = Vec::new();
    for _ in 0..10 {
        let repo = repo.clone();
        handles.push(tokio::spawn(async move {
            let group = CorrelationEngine::create_group("203.0.113.99", "udp_flood", 300);
            repo.insert_signal_group(&group, None).await
        }));
    }

    let mut group_ids = Vec::new();
    for handle in handles {
        let result = handle.await.expect("task panicked");
        let group = result.expect("insert_signal_group should not fail (no 500)");
        group_ids.push(group.group_id);
    }

    // All should return the same group ID
    let first = group_ids[0];
    for gid in &group_ids {
        assert_eq!(
            *gid, first,
            "all concurrent inserts should return the same group"
        );
    }

    // Only one open group should exist
    let count = ctx
        .repo
        .count_open_groups()
        .await
        .expect("Failed to count open groups");
    assert_eq!(count, 1, "exactly one open group should exist");
}

#[tokio::test]
async fn test_signal_group_add_events_and_list() {
    use prefixd::correlation::engine::CorrelationEngine;
    use prefixd::domain::AttackEvent;

    let ctx = TestContext::new().await;

    // Create events first
    let event1 = AttackEvent {
        event_id: uuid::Uuid::new_v4(),
        external_event_id: None,
        source: "fastnetmon".to_string(),
        event_timestamp: jiff::Timestamp::now(),
        ingested_at: jiff::Timestamp::now(),
        victim_ip: "203.0.113.10".to_string(),
        vector: "udp_flood".to_string(),
        protocol: Some(17),
        bps: Some(500_000_000),
        pps: Some(100_000),
        top_dst_ports_json: "[53]".to_string(),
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
    };
    let event2 = AttackEvent {
        event_id: uuid::Uuid::new_v4(),
        external_event_id: None,
        source: "alertmanager".to_string(),
        event_timestamp: jiff::Timestamp::now(),
        ingested_at: jiff::Timestamp::now(),
        victim_ip: "203.0.113.10".to_string(),
        vector: "udp_flood".to_string(),
        protocol: Some(17),
        bps: None,
        pps: None,
        top_dst_ports_json: "[]".to_string(),
        top_src_ports_json: None,
        confidence: Some(0.7),
        action: "ban".to_string(),
        raw_details: None,
        outcome: Default::default(),
        ban_admission_pop: None,
        attack_mode: None,
        customer_id: None,
        sent_bps: None,
        sent_pps: None,
    };

    ctx.repo.insert_event(&event1).await.unwrap();
    ctx.repo.insert_event(&event2).await.unwrap();

    // Create signal group
    let group = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 300);
    let group = ctx.repo.insert_signal_group(&group, None).await.unwrap();

    // Add events to group
    let added1 = ctx
        .repo
        .add_event_to_group(group.group_id, event1.event_id, 1.0, None)
        .await
        .unwrap();
    assert!(added1);

    let added2 = ctx
        .repo
        .add_event_to_group(group.group_id, event2.event_id, 0.8, None)
        .await
        .unwrap();
    assert!(added2);

    // Duplicate add should return false
    let dup = ctx
        .repo
        .add_event_to_group(group.group_id, event1.event_id, 1.0, None)
        .await
        .unwrap();
    assert!(!dup);

    // List events in group
    let events = ctx
        .repo
        .list_signal_group_events(group.group_id)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    // Verify denormalized fields
    assert!(
        events
            .iter()
            .any(|e| e.source.as_deref() == Some("fastnetmon"))
    );
    assert!(
        events
            .iter()
            .any(|e| e.source.as_deref() == Some("alertmanager"))
    );
}

#[tokio::test]
async fn signal_group_dimension_lookup_uses_database_time() {
    use prefixd::correlation::{CorrelationEngine, EventDimensions};

    let ctx = TestContext::new().await;
    let mut probe = EventDimensions::default();
    probe.customer_ids.insert("customer".into());
    let mut matches = Vec::new();
    for (victim, seconds, hours) in [("203.0.113.10", 300, 1), ("203.0.113.11", 0, -1)] {
        let mut group = CorrelationEngine::create_group(victim, "udp_flood", seconds);
        group.created_at += jiff::SignedDuration::from_hours(hours);
        group.window_expires_at += jiff::SignedDuration::from_hours(hours);
        group
            .primary_dimensions
            .customer_ids
            .push("customer".into());
        ctx.repo.insert_signal_group(&group, None).await.unwrap();
        let found = ctx
            .repo
            .find_open_groups_by_dimensions(&Some(group.vector), &probe)
            .await
            .unwrap();
        matches.push(
            found
                .iter()
                .any(|candidate| candidate.group_id == group.group_id),
        );
    }
    assert_eq!(matches, [true, false]);
}

async fn group_member(
    repo: &dyn prefixd::db::RepositoryTrait,
    source: &str,
    confidence: f32,
) -> uuid::Uuid {
    let mut event = atomic_unban_event(&uuid::Uuid::new_v4().to_string());
    event.action = "ban".into();
    event.source = source.into();
    event.confidence = Some(confidence);
    repo.insert_event(&event).await.unwrap();
    event.event_id
}

async fn stale_signal_group_writer(gated: bool) {
    use prefixd::correlation::CorrelationEngine;
    use prefixd::db::{MockRepository, RepositoryTrait};
    use std::sync::Arc;

    let ctx = TestContext::new().await;
    for postgres in [true, false] {
        let repo: Arc<dyn RepositoryTrait> = if postgres {
            ctx.repo.clone()
        } else {
            Arc::new(MockRepository::new())
        };
        let mut group = CorrelationEngine::create_group("203.0.113.90", "unknown", 300);
        repo.insert_signal_group(&group, None).await.unwrap();
        let id = group.group_id;
        let first = group_member(repo.as_ref(), "first", 0.25).await;
        repo.add_event_to_group(id, first, 1.0, None).await.unwrap();
        group.source_count = 1;
        group.derived_confidence = 0.25;
        let second = group_member(repo.as_ref(), "second", 0.75).await;
        let writer = repo.clone();
        let save = async move {
            if gated {
                writer
                    .corroborate_signal_group(&group, 0, &[1; 32], &[], false, None)
                    .await
            } else {
                writer
                    .update_signal_group(&group, prefixd::db::GroupRefresh::Members(0), None)
                    .await
            }
        };
        if postgres {
            // The second membership is invisible until the blocked writer gets the row.
            let mut tx = ctx.pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM signal_groups WHERE group_id = $1 FOR UPDATE")
                .bind(id)
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("INSERT INTO signal_group_events (group_id, event_id, source_weight, is_corroborating) VALUES ($1, $2, 1, false)")
                .bind(id).bind(second).execute(&mut *tx).await.unwrap();
            let blocked = tokio::spawn(save);
            wait_for_group_writers(&ctx, 1).await;
            tx.commit().await.unwrap();
            blocked.await.unwrap().unwrap();
        } else {
            repo.add_event_to_group(id, second, 1.0, None)
                .await
                .unwrap();
            save.await.unwrap();
        }
        let stored = repo.get_signal_group(id).await.unwrap().unwrap();
        assert_eq!((stored.source_count, stored.derived_confidence), (2, 0.5));
        assert_eq!(stored.corroboration_met, gated);
    }
}

#[tokio::test]
async fn signal_group_refresh_allows_referencing_inserts() {
    use prefixd::correlation::CorrelationEngine;

    let ctx = TestContext::new().await;
    let group = CorrelationEngine::create_group("203.0.113.90", "udp_flood", 300);
    ctx.repo.insert_signal_group(&group, None).await.unwrap();
    let id = group.group_id;
    let event = group_member(ctx.repo.as_ref(), "one", 0.75).await;
    let mut rule = inventory_mitigation(
        "203.0.113.90/32",
        "east",
        jiff::Timestamp::now(),
        MitigationStatus::Active,
    );
    rule.signal_group_id = Some(id);
    rule.triggering_event_id = event;
    rule.last_event_id = event;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_refresh() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(743, 19); RETURN NEW; END $$;
         CREATE TRIGGER hold_refresh BEFORE UPDATE ON signal_groups
           FOR EACH ROW EXECUTE FUNCTION hold_refresh();",
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
    for whole in [false, true] {
        let mut held = ctx.pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(743, 19)")
            .execute(&mut *held)
            .await
            .unwrap();
        let repo = ctx.repo.clone();
        let snapshot = ctx.repo.get_signal_group(id).await.unwrap().unwrap();
        let refresh = tokio::spawn(async move {
            repo.corroborate_signal_group(&snapshot, 0, &[1; 32], &[], whole, None)
                .await
        });
        wait_for_group_writers(&ctx, 1).await;
        // Both foreign keys take KEY SHARE. Neither may queue behind the refresh.
        let (member, inserted) = tokio::join!(
            ctx.repo.add_event_to_group(id, event, 1.0, None),
            ctx.repo.insert_mitigation(&rule)
        );
        assert!(member.unwrap());
        inserted.unwrap();
        assert!(!refresh.is_finished());
        held.rollback().await.unwrap();
        refresh.await.unwrap().unwrap();
        if !whole {
            sqlx::query("DELETE FROM mitigations WHERE mitigation_id = $1")
                .bind(rule.mitigation_id)
                .execute(&ctx.pool)
                .await
                .unwrap();
            sqlx::query("DELETE FROM signal_group_events WHERE group_id = $1")
                .bind(id)
                .execute(&ctx.pool)
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn signal_group_decay_skips_unchanged_rows() {
    use prefixd::correlation::CorrelationEngine;
    use prefixd::scheduler::ReconciliationLoop;

    let ctx = TestContext::new().await;
    ctx.state
        .correlation_config
        .write()
        .await
        .confidence_decay_half_life_seconds = 60;
    let mut ids = Vec::new();
    for (vector, confidence) in [
        ("empty", None),
        ("steady", Some(0.7501)),
        ("changed", Some(0.25)),
    ] {
        let mut group = CorrelationEngine::create_group("203.0.113.90", vector, 300);
        group.derived_confidence = confidence.unwrap_or_default();
        ctx.repo.insert_signal_group(&group, None).await.unwrap();
        if confidence.is_some() {
            let event = group_member(ctx.repo.as_ref(), vector, 0.75).await;
            ctx.repo
                .add_event_to_group(group.group_id, event, 1.0, None)
                .await
                .unwrap();
        }
        ids.push(group.group_id);
    }
    // xmin detects a rewrite; xmax also catches a needless locking read.
    let versions = async || {
        sqlx::query_as::<_, (String, String)>(
        "SELECT xmin::text, xmax::text FROM signal_groups WHERE group_id = ANY($1) ORDER BY group_id",
    ).bind(&ids[..2]).fetch_all(&ctx.pool).await.unwrap()
    };
    let before = versions().await;
    ReconciliationLoop::new(
        ctx.repo.clone(),
        ctx.state.announcer.clone(),
        30,
        false,
        ctx.state.fence.clone(),
    )
    .with_app_state(ctx.state.clone())
    .reconcile()
    .await
    .unwrap();
    assert_eq!(versions().await, before);
    assert_eq!(
        ctx.repo
            .get_signal_group(ids[2])
            .await
            .unwrap()
            .unwrap()
            .derived_confidence,
        0.75
    );
}

#[tokio::test]
async fn signal_group_decay_only_changes_confidence() {
    use prefixd::correlation::CorrelationEngine;
    use prefixd::db::{GroupRefresh, MockRepository, RepositoryTrait};

    let ctx = TestContext::new().await;
    for repo in [
        ctx.repo.as_ref(),
        &MockRepository::new() as &dyn RepositoryTrait,
    ] {
        let mut group = CorrelationEngine::create_group("203.0.113.90", "unknown", 300);
        repo.insert_signal_group(&group, None).await.unwrap();
        let id = group.group_id;
        let first = group_member(repo, "one", 0.25).await;
        repo.add_event_to_group(id, first, 1.0, None).await.unwrap();
        repo.corroborate_signal_group(&group, 0, &[1; 32], &[], false, None)
            .await
            .unwrap();
        let before = repo.get_signal_group(id).await.unwrap().unwrap();
        let second = group_member(repo, "two", 0.75).await;
        repo.add_event_to_group(id, second, 1.0, None)
            .await
            .unwrap();
        group.primary_dimensions.pops.push("stale".into());
        repo.update_signal_group(&group, GroupRefresh::Decay(3600), None)
            .await
            .unwrap();
        let after = repo.get_signal_group(id).await.unwrap().unwrap();
        assert!((after.derived_confidence - 0.5).abs() < 0.001);
        assert_eq!(after.source_count, 1);
        assert_eq!(after.pass_stamp, before.pass_stamp);
        assert_eq!(after.primary_dimensions, before.primary_dimensions);
    }
}

#[tokio::test]
async fn signal_group_plain_writer_reads_after_lock() {
    stale_signal_group_writer(false).await;
}

#[tokio::test]
async fn signal_group_pass_writer_reads_after_lock() {
    stale_signal_group_writer(true).await;
}

#[tokio::test]
async fn expired_signal_group_ignores_stale_refresh() {
    use prefixd::correlation::{CorrelationEngine, SignalGroupStatus};
    use prefixd::db::{MockRepository, RepositoryTrait};

    let ctx = TestContext::new().await;
    for repo in [
        ctx.repo.as_ref(),
        &MockRepository::new() as &dyn RepositoryTrait,
    ] {
        let mut stale = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 0);
        repo.insert_signal_group(&stale, None).await.unwrap();
        repo.expire_signal_groups().await.unwrap();
        stale.source_count = 7;
        stale.derived_confidence = 0.75;
        repo.update_signal_group(&stale, prefixd::db::GroupRefresh::Members(0), None)
            .await
            .unwrap();
        let stored = repo
            .get_signal_group(stale.group_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, SignalGroupStatus::Expired);
        assert_eq!(stored.source_count, 0);
        assert_eq!(stored.derived_confidence, 0.0);
    }
}

#[tokio::test]
async fn expired_signal_group_resolves_without_overwriting_evidence_or_successor() {
    use prefixd::correlation::{CorrelationEngine, SignalGroupStatus};
    use prefixd::db::{MockRepository, RepositoryTrait};

    let ctx = TestContext::new().await;
    for repo in [
        ctx.repo.as_ref(),
        &MockRepository::new() as &dyn RepositoryTrait,
    ] {
        for replace in [false, true] {
            let mut stale = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 0);
            repo.insert_signal_group(&stale, None).await.unwrap();
            let mut refreshed = stale.clone();
            for source in ["one", "two", "three"] {
                let event = group_member(repo, source, 0.75).await;
                repo.add_event_to_group(stale.group_id, event, 1.0, None)
                    .await
                    .unwrap();
            }
            refreshed.corroboration_met = true;
            refreshed.playbook_name = Some("udp".into());
            refreshed
                .primary_dimensions
                .customer_ids
                .push("customer".into());
            repo.corroborate_signal_group(&refreshed, 0, &[1; 32], &[], false, None)
                .await
                .unwrap();

            let next = CorrelationEngine::create_group(&stale.victim_ip, &stale.vector, 300);
            if replace {
                repo.insert_signal_group(&next, None).await.unwrap();
            } else {
                repo.expire_signal_groups().await.unwrap();
            }
            let read = || repo.get_signal_group(stale.group_id);
            assert_eq!(
                read().await.unwrap().unwrap().status,
                SignalGroupStatus::Expired
            );
            stale.status = SignalGroupStatus::Resolved;
            stale.playbook_name = Some("stale".into());
            repo.update_signal_group(&stale, prefixd::db::GroupRefresh::Members(0), None)
                .await
                .unwrap();
            stale.status = SignalGroupStatus::Open;
            repo.update_signal_group(&stale, prefixd::db::GroupRefresh::Members(0), None)
                .await
                .unwrap();
            let stored = read().await.unwrap().unwrap();
            assert_eq!(stored.status, SignalGroupStatus::Resolved);
            assert_eq!(stored.source_count, 3);
            assert_eq!(stored.derived_confidence, 0.75);
            assert!(stored.corroboration_met);
            assert_eq!(stored.playbook_name.as_deref(), Some("udp"));
            assert_eq!(stored.primary_dimensions.customer_ids, ["customer"]);
            if replace {
                let live = repo
                    .find_open_group(&stale.victim_ip, &stale.vector)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(live.group_id, next.group_id);
                assert_eq!(live.source_count, 0);
                assert!(!live.corroboration_met);
            }
        }
    }
}

#[tokio::test]
async fn signal_group_pass_survives_stale_refresh_pause_and_competing_policies() {
    use prefixd::correlation::CorrelationEngine;
    use prefixd::db::{MockRepository, RepositoryTrait};
    use prefixd::domain::AutomationGate;

    let ctx = TestContext::new().await;
    for repo in [
        ctx.repo.as_ref(),
        &MockRepository::new() as &dyn RepositoryTrait,
    ] {
        let mut group = CorrelationEngine::create_group("203.0.113.51", "udp_flood", 300);
        group.playbook_name = Some("shared".into());
        group.primary_dimensions.pops = vec!["east".into(), "west".into()];
        let group = repo.insert_signal_group(&group, None).await.unwrap();
        let read = async || {
            repo.get_signal_group(group.group_id)
                .await
                .unwrap()
                .unwrap()
        };
        let east = AutomationGate {
            pop: "east",
            revision: None,
        };
        let west = AutomationGate {
            pop: "west",
            revision: None,
        };
        let both = [east, west];
        repo.set_automation("west", true, "admin", Some("pause"), None)
            .await
            .unwrap();
        assert!(
            repo.corroborate_signal_group(&group, 0, &[2; 32], &both, true, None)
                .await
                .is_err()
        );
        assert!(
            repo.corroborate_signal_group(&group, 0, &[2; 32], &[east], true, None)
                .await
                .is_err()
        );
        let empty = read().await;
        assert!(!empty.corroboration_met && empty.pass_stamp.is_none());

        repo.corroborate_signal_group(&group, 0, &[1; 32], &[east], false, None)
            .await
            .unwrap();
        let first = read().await;
        assert!(
            first.corroboration_met && first.pass_stamp.as_ref().unwrap().starts_with(&[1; 32])
        );
        assert!(
            repo.corroborate_signal_group(&first, 0, &[2; 32], &both, true, None)
                .await
                .is_err()
        );
        assert_eq!(read().await.pass_stamp, first.pass_stamp);
        repo.set_automation("west", false, "admin", Some("resume"), None)
            .await
            .unwrap();
        repo.corroborate_signal_group(&first, 0, &[2; 32], &both, true, None)
            .await
            .unwrap();
        let second = read().await;
        assert!(second.pass_stamp.as_ref().unwrap().starts_with(&[2; 32]));
        repo.update_signal_group(&first, prefixd::db::GroupRefresh::Members(0), None)
            .await
            .unwrap();
        assert_eq!(read().await.pass_stamp, second.pass_stamp);
        repo.corroborate_signal_group(&second, 0, &[1; 32], &[east], false, None)
            .await
            .unwrap();
        let current = read().await;
        assert!(current.pass_stamp.as_ref().unwrap().starts_with(&[1; 32]));
        // Another west writer saw the first A, before A → B → A.
        repo.corroborate_signal_group(&first, 0, &[2; 32], &[west], false, None)
            .await
            .unwrap();
        repo.update_signal_group(&group, prefixd::db::GroupRefresh::Members(0), None)
            .await
            .unwrap();
        let stored = read().await;
        assert!(stored.corroboration_met);
        assert_eq!(stored.pass_stamp, current.pass_stamp);
    }
}

/// A group keeps its first playbook, and only a write naming that playbook
/// sets the pass, whatever a stale or concurrent writer read. A group that
/// passed without a playbook never gains one.
#[tokio::test]
async fn a_group_pass_belongs_to_the_first_playbook_named() {
    use prefixd::correlation::CorrelationEngine;
    use prefixd::db::{MockRepository, RepositoryTrait};

    let ctx = TestContext::new().await;
    for repo in [
        ctx.repo.as_ref(),
        &MockRepository::new() as &dyn RepositoryTrait,
    ] {
        for (index, (writes, expected)) in [
            (vec![(Some("x"), true)], (Some("x"), true)),
            (
                vec![(Some("x"), false), (Some("y"), true)],
                (Some("x"), false),
            ),
            (vec![(Some("x"), false), (None, true)], (Some("x"), false)),
            (
                vec![(Some("x"), true), (Some("y"), false)],
                (Some("x"), true),
            ),
            (vec![(None, true), (Some("x"), true)], (None, true)),
            (vec![(None, false), (Some("x"), true)], (Some("x"), true)),
        ]
        .into_iter()
        .enumerate()
        {
            let victim = format!("203.0.113.{}", 40 + index);
            let group = CorrelationEngine::create_group(&victim, "udp_flood", 300);
            repo.insert_signal_group(&group, None).await.unwrap();
            for (name, met) in &writes {
                let mut write = group.clone();
                write.playbook_name = name.map(String::from);
                if *met {
                    repo.corroborate_signal_group(&write, 0, &[1; 32], &[], false, None)
                        .await
                        .unwrap();
                } else {
                    repo.update_signal_group(&write, prefixd::db::GroupRefresh::Members(0), None)
                        .await
                        .unwrap();
                }
            }
            let stored = repo
                .get_signal_group(group.group_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (stored.playbook_name.as_deref(), stored.corroboration_met),
                expected,
                "{writes:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_signal_group_update_and_get() {
    use prefixd::correlation::engine::{CorrelationEngine, SignalGroupStatus};

    let ctx = TestContext::new().await;

    let group = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 300);
    let group = ctx.repo.insert_signal_group(&group, None).await.unwrap();

    // Update the group
    let mut updated = group.clone();
    for source in ["one", "two", "three"] {
        let event = group_member(ctx.repo.as_ref(), source, 0.85).await;
        ctx.repo
            .add_event_to_group(group.group_id, event, 1.0, None)
            .await
            .unwrap();
    }
    updated.corroboration_met = true;
    ctx.repo
        .corroborate_signal_group(&updated, 0, &[1; 32], &[], false, None)
        .await
        .unwrap();

    let mut resolution = group.clone();
    resolution.status = SignalGroupStatus::Resolved;
    ctx.repo
        .update_signal_group(&resolution, prefixd::db::GroupRefresh::Members(0), None)
        .await
        .unwrap();

    // Verify via get
    let fetched = ctx
        .repo
        .get_signal_group(group.group_id)
        .await
        .unwrap()
        .expect("Group should exist");

    assert!((fetched.derived_confidence - 0.85).abs() < 0.001);
    assert_eq!(fetched.source_count, 3);
    assert!(fetched.corroboration_met);
    assert_eq!(fetched.status, SignalGroupStatus::Resolved);
}

#[tokio::test]
async fn test_signal_group_list_with_filters() {
    use prefixd::correlation::engine::{CorrelationEngine, SignalGroupFilter, SignalGroupStatus};
    use prefixd::db::ListParams;

    let ctx = TestContext::new().await;

    // Create groups with different vectors
    let g1 = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 300);
    ctx.repo.insert_signal_group(&g1, None).await.unwrap();

    let g2 = CorrelationEngine::create_group("203.0.113.10", "syn_flood", 300);
    ctx.repo.insert_signal_group(&g2, None).await.unwrap();

    let g3 = CorrelationEngine::create_group("203.0.113.11", "udp_flood", 300);
    ctx.repo.insert_signal_group(&g3, None).await.unwrap();

    // List all open groups
    let all = ctx
        .repo
        .list_signal_groups(
            &SignalGroupFilter {
                status: Some(SignalGroupStatus::Open),
                ..Default::default()
            },
            &ListParams {
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(all.len(), 3);

    // Filter by vector
    let udp = ctx
        .repo
        .list_signal_groups(
            &SignalGroupFilter {
                vector: Some("udp_flood".to_string()),
                ..Default::default()
            },
            &ListParams {
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(udp.len(), 2);

    // Pagination: limit 2
    let page1 = ctx
        .repo
        .list_signal_groups(
            &SignalGroupFilter::default(),
            &ListParams {
                limit: 2,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page1.len(), 2);

    // Count
    let count = ctx.repo.count_open_groups().await.unwrap();
    assert_eq!(count, 3);
}

#[tokio::test]
async fn test_signal_group_different_vectors_separate() {
    use prefixd::correlation::engine::CorrelationEngine;

    let ctx = TestContext::new().await;

    // Same IP, different vectors → separate groups
    let g1 = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 300);
    let g2 = CorrelationEngine::create_group("203.0.113.10", "syn_flood", 300);

    let inserted1 = ctx.repo.insert_signal_group(&g1, None).await.unwrap();
    let inserted2 = ctx.repo.insert_signal_group(&g2, None).await.unwrap();

    // Should be different groups
    assert_ne!(inserted1.group_id, inserted2.group_id);

    let count = ctx.repo.count_open_groups().await.unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn test_withdrawal_intent_storage_failures_and_controller_restart() {
    use prefixd::{
        AppState,
        bgp::{FlowSpecAnnouncer, MockAnnouncer, PeerStatus},
        db::{Repository, RepositoryTrait, init_postgres_pool},
        domain::{
            ActionParams, ActionType, AttackVector, FlowSpecRule, MatchCriteria, Mitigation,
            MitigationIntent, mitigation_rule, request_withdrawal,
        },
        error::{PrefixdError, Result},
        scheduler::ReconciliationLoop,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    };

    struct Speaker {
        inner: MockAnnouncer,
        mode: AtomicUsize,
        deletes: AtomicUsize,
        adds: AtomicUsize,
    }
    impl FlowSpecAnnouncer for Speaker {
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
    impl FlowSpecWriter for Speaker {
        async fn announce(
            &self,
            rule: &FlowSpecRule,
            auth: prefixd::bgp::AddAuth<'_>,
        ) -> Result<()> {
            self.adds.fetch_add(1, SeqCst);
            self.inner.announce(rule, auth).await
        }
        async fn withdraw(&self, rule: &FlowSpecRule, turn: &prefixd::fence::Turn) -> Result<()> {
            self.deletes.fetch_add(1, SeqCst);
            self.inner.withdraw(rule, turn).await?;
            if self.mode.load(SeqCst) == 1 {
                return Err(PrefixdError::BgpWithdrawalFailed(
                    "reply lost after delete".into(),
                ));
            }
            Ok(())
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecReader for Speaker {
        async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
            self.inner.list_active().await
        }
    }
    #[async_trait::async_trait]
    impl PeerObserver for Speaker {
        async fn session_status(&self) -> Result<Vec<PeerStatus>> {
            Ok(vec![])
        }
    }
    let context = TestContext::new().await;
    let pool = context.pool.clone();
    let connection = context.state.settings.storage.connection_string.clone();
    let repo = Arc::new(Repository::new(pool.clone()));
    let speaker = Arc::new(Speaker {
        inner: MockAnnouncer::new(),
        mode: AtomicUsize::new(0),
        deletes: AtomicUsize::new(0),
        adds: AtomicUsize::new(0),
    });
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test-pop".into(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.10/32".into(),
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
        "203.0.113.10".into(),
        AttackVector::UdpFlood,
    );
    mitigation.activate();
    repo.insert_mitigation(&mitigation).await.unwrap();
    speaker
        .inner
        .announce(
            &mitigation_rule(&mitigation).unwrap(),
            common::authority::auth(),
        )
        .await
        .unwrap();
    let mut settings = common::test_settings();
    settings.mode = prefixd::config::OperationMode::Enforced;
    let state = AppState::new(
        settings.clone(),
        common::test_inventory(),
        common::test_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let app = prefixd::api::create_test_router(state.clone());
    let withdraw = || {
        Request::builder()
            .method("POST")
            .uri(format!(
                "/v1/mitigations/{}/withdraw",
                mitigation.mitigation_id
            ))
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"operator_id":"forged","reason":"original reason"}"#,
            ))
            .unwrap()
    };
    // Duplicate admission must not replace a speaker rule before the unique DB index rejects it.
    let mut expanded = mitigation.clone();
    expanded.mitigation_id = uuid::Uuid::new_v4();
    expanded.victim_ip = "2001:0DB8:0:0:0:0:0:1".into();
    expanded.match_criteria.dst_prefix = format!("{}/128", expanded.victim_ip);
    expanded.scope_hash = expanded.match_criteria.compute_scope_hash();
    repo.insert_mitigation(&expanded).await.unwrap();
    speaker
        .inner
        .announce(
            &mitigation_rule(&expanded).unwrap(),
            common::authority::auth(),
        )
        .await
        .unwrap();
    for (original, requested_ip) in [(&mitigation, "203.0.113.10"), (&expanded, "2001:db8::1")] {
        let before = repo
            .get_mitigation(original.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        let payload = serde_json::json!({"victim_ip":requested_ip, "protocol":"udp", "dst_ports":[53],
            "action":"police", "rate_bps":800, "ttl_seconds":60, "reason":"duplicate must preserve discard"});
        let response = app
            .clone()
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
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(speaker.adds.load(SeqCst), 0);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        let after = repo
            .get_mitigation(original.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.expires_at, before.expires_at);
        assert_eq!(after.updated_at, before.updated_at);
        assert_eq!(after.scope_hash, before.scope_hash);
        assert_eq!(after.action_type, ActionType::Discard);
        let routes = speaker.inner.list_active().await.unwrap();
        assert_eq!(routes.len(), 2);
        assert!(
            routes
                .iter()
                .all(|rule| rule.actions[0].action_type == ActionType::Discard)
        );
    }
    // Remove only this alias fixture so later assertions still describe one pending deletion.
    speaker
        .inner
        .withdraw(
            &mitigation_rule(&expanded).unwrap(),
            common::authority::turn(),
        )
        .await
        .unwrap();
    sqlx::query("DELETE FROM mitigations WHERE mitigation_id = $1")
        .bind(expanded.mitigation_id)
        .execute(&pool)
        .await
        .unwrap();
    // A failed authoritative owner inventory must reject admission before any speaker RPC.
    sqlx::query("ALTER TABLE mitigations RENAME TO hidden_mitigations")
        .execute(&pool)
        .await
        .unwrap();
    let manual = serde_json::json!({"victim_ip":"203.0.113.11", "protocol":"udp", "dst_ports":[53], "action":"discard", "ttl_seconds":60, "reason":"preflight fault"});
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mitigations")
                .header("content-type", "application/json")
                .body(Body::from(manual.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let event = serde_json::json!({"event_id":"preflight-failure", "timestamp":jiff::Timestamp::now(), "source":"test", "victim_ip":"203.0.113.11", "vector":"udp_flood", "pps":50000, "top_dst_ports":[53]});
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
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(speaker.adds.load(SeqCst), 0);
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    assert!(
        repo.find_ban_event_by_external_id("test", "preflight-failure")
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query("ALTER TABLE hidden_mitigations RENAME TO mitigations")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql("CREATE FUNCTION reject_withdrawal() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected storage failure'; END $$; CREATE TRIGGER reject_request BEFORE INSERT ON withdrawal_requests FOR EACH ROW EXECUTE FUNCTION reject_withdrawal();").execute(&pool).await.unwrap();
    assert_eq!(
        app.clone().oneshot(withdraw()).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    sqlx::query("DROP TRIGGER reject_request ON withdrawal_requests")
        .execute(&pool)
        .await
        .unwrap();
    speaker.mode.store(1, SeqCst);
    assert_eq!(
        app.clone().oneshot(withdraw()).await.unwrap().status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(speaker.deletes.load(SeqCst), 1);
    assert_eq!(speaker.inner.announced_count().await, 0);
    let original = repo.pending_withdrawals(None).await.unwrap().pop().unwrap();
    assert!(original.speaker_delete_required);
    assert_eq!(original.actor, "anonymous");
    assert_eq!(original.reason, "anonymous: original reason");

    sqlx::query("CREATE TRIGGER reject_completion BEFORE UPDATE ON withdrawal_requests FOR EACH ROW EXECUTE FUNCTION reject_withdrawal()").execute(&pool).await.unwrap();
    speaker.mode.store(0, SeqCst);
    let reconciler = ReconciliationLoop::new(
        repo.clone(),
        speaker.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(state.clone());
    assert!(reconciler.reconcile().await.is_err());
    assert_eq!(
        repo.get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Active
    );
    assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
    let audits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'withdraw'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audits, 0);
    assert_eq!(speaker.adds.load(SeqCst), 0);

    // An unavailable authoritative ledger must fail closed before either cleanup or repair.
    sqlx::query("ALTER TABLE withdrawal_requests RENAME TO hidden_withdrawal_requests")
        .execute(&pool)
        .await
        .unwrap();
    let deletes = speaker.deletes.load(SeqCst);
    assert!(reconciler.reconcile().await.is_err());
    assert_eq!(speaker.deletes.load(SeqCst), deletes);
    assert_eq!(speaker.adds.load(SeqCst), 0);
    sqlx::query("ALTER TABLE hidden_withdrawal_requests RENAME TO withdrawal_requests")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TRIGGER reject_completion ON withdrawal_requests")
        .execute(&pool)
        .await
        .unwrap();
    // Simulate an existing table from before originating mode was recorded.
    sqlx::query("ALTER TABLE withdrawal_requests DROP COLUMN speaker_delete_required")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM schema_migrations WHERE version = 13")
        .execute(&pool)
        .await
        .unwrap();
    drop(reconciler);
    drop(app);
    drop(state);
    drop(repo);
    pool.close().await;

    // Rebuild the repository and controller with a new pool; no in-memory request is retained.
    let restarted_pool = init_postgres_pool(&connection).await.unwrap();
    let restarted_repo = Arc::new(Repository::new(restarted_pool.clone()));
    let persisted = restarted_repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(persisted.len(), 1);
    assert!(persisted[0].speaker_delete_required);
    let (tx, mut updates) = tokio::sync::broadcast::channel(4);
    let dry_run = ReconciliationLoop::new(
        restarted_repo.clone(),
        speaker.clone(),
        30,
        true,
        common::authority::fence(),
    )
    .with_ws_broadcast(tx);
    let deletes_before = speaker.deletes.load(SeqCst);
    assert!(dry_run.reconcile().await.is_err());
    assert_eq!(speaker.deletes.load(SeqCst), deletes_before);
    assert!(updates.try_recv().is_err());
    assert!(
        restarted_repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
    assert_eq!(
        restarted_repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .len(),
        1
    );
    let audits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'withdraw'")
            .fetch_one(&restarted_pool)
            .await
            .unwrap();
    assert_eq!(audits, 0);

    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        restarted_repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let reconciler = ReconciliationLoop::new(
        restarted_repo.clone(),
        speaker.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(state);
    reconciler.reconcile().await.unwrap();
    let withdrawn = restarted_repo
        .get_mitigation(mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(withdrawn.status, MitigationStatus::Withdrawn);
    assert_eq!(withdrawn.reason, original.reason);
    assert!(
        restarted_repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .is_empty()
    );
    let (actor, details): (String, String) =
        sqlx::query_as("SELECT actor_id, details_json FROM audit_log WHERE action = 'withdraw'")
            .fetch_one(&restarted_pool)
            .await
            .unwrap();
    assert_eq!(actor, "anonymous");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&details).unwrap()["operation_id"],
        original.operation_id.to_string()
    );
    let deletes = speaker.deletes.load(SeqCst);
    reconciler.reconcile().await.unwrap();
    assert_eq!(speaker.deletes.load(SeqCst), deletes);

    // A later lifecycle revision cannot be finalized by an old operation.
    mitigation.mitigation_id = uuid::Uuid::new_v4();
    mitigation.activate();
    restarted_repo.insert_mitigation(&mitigation).await.unwrap();
    let current = restarted_repo
        .get_mitigation(mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let stale = request_withdrawal(
        restarted_repo.as_ref(),
        &current,
        false,
        "operator",
        "alice",
        "stale".into(),
        true,
        None,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE mitigations SET updated_at = updated_at + INTERVAL '1 second' WHERE mitigation_id = $1").bind(mitigation.mitigation_id).execute(&restarted_pool).await.unwrap();
    assert!(
        restarted_repo
            .finish_withdrawal(&stale, &[], None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        restarted_repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
    let mut simulated = mitigation.clone();
    simulated.mitigation_id = uuid::Uuid::new_v4();
    simulated.match_criteria.dst_prefix = "203.0.113.11/32".into();
    simulated.scope_hash = simulated.match_criteria.compute_scope_hash();
    restarted_repo.insert_mitigation(&simulated).await.unwrap();
    let simulated = restarted_repo
        .get_mitigation(simulated.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let request = request_withdrawal(
        restarted_repo.as_ref(),
        &simulated,
        false,
        "operator",
        "alice",
        "simulation".into(),
        false,
        None,
    )
    .await
    .unwrap();
    let reconstructed = Repository::new(restarted_pool.clone());
    let persisted = reconstructed
        .pending_withdrawals(None)
        .await
        .unwrap()
        .into_iter()
        .find(|pending| pending.operation_id == request.operation_id)
        .unwrap();
    assert!(!persisted.speaker_delete_required);
    let deletes_before = speaker.deletes.load(SeqCst);
    prefixd::domain::execute_withdrawal(
        &reconstructed,
        speaker.as_ref(),
        true,
        &persisted,
        None,
        prefixd::bgp::RetryPolicy::Durable,
        common::authority::turn(),
    )
    .await
    .unwrap();
    assert_eq!(speaker.deletes.load(SeqCst), deletes_before);
}

#[tokio::test]
async fn test_legacy_canonical_owners_finish_ttl_cleanup_after_last_live_owner() {
    use prefixd::{
        domain::{
            ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
            mitigation_rule,
        },
        scheduler::ReconciliationLoop,
    };
    let context = TestContext::new().await;
    let mut first = Mitigation::from_intent(
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: "test-pop".into(),
            match_criteria: MatchCriteria {
                dst_prefix: "2001:db8::1/128".into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 60,
            reason: "legacy".into(),

            unban_hold_seconds: 0,
        },
        "2001:db8::1".into(),
        AttackVector::UdpFlood,
    );
    first.activate();
    first.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
    first.scope_hash = "historical compressed owner".into();
    let mut second = first.clone();
    second.mitigation_id = uuid::Uuid::new_v4();
    second.match_criteria.dst_prefix = "2001:0DB8:0:0:0:0:0:1/128".into();
    second.scope_hash = "historical expanded owner".into();
    second.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
    for owner in [&first, &second] {
        context.repo.insert_mitigation(owner).await.unwrap();
    }
    context
        .state
        .announcer
        .announce(&mitigation_rule(&first).unwrap(), common::authority::auth())
        .await
        .unwrap();
    let reconciler = ReconciliationLoop::new(
        context.repo.clone(),
        context.state.announcer.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(context.state.clone());
    assert!(reconciler.reconcile().await.is_err());
    assert_eq!(
        context
            .state
            .announcer
            .reader()
            .unwrap()
            .list_active()
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        context
            .repo
            .get_mitigation(first.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
    second.expires_at = first.expires_at;
    context.repo.update_mitigation(&second).await.unwrap();
    reconciler.reconcile().await.unwrap();
    for owner in [&first, &second] {
        assert_eq!(
            context
                .repo
                .get_mitigation(owner.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
    }
    assert!(
        context
            .state
            .announcer
            .reader()
            .unwrap()
            .list_active()
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        context
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn test_documented_retention_preserves_live_intent_and_referenced_history() {
    use prefixd::{
        domain::{
            ActionParams, ActionType, AttackEvent, AttackEventInput, AttackVector, MatchCriteria,
            Mitigation, MitigationIntent, mitigation_rule,
        },
        observability::{ActorType, AuditEntry},
    };
    enum RequestState {
        Missing,
        Pending,
        Completed(i64),
    }
    use RequestState::{Completed, Missing, Pending};
    let context = TestContext::new().await;
    let now = jiff::Timestamp::now();
    for (name, status, age_days, request, has_announcement) in [
        (
            "expired-completed",
            MitigationStatus::Expired,
            8,
            Completed(8),
            false,
        ),
        (
            "withdrawn-completed",
            MitigationStatus::Withdrawn,
            8,
            Completed(8),
            false,
        ),
        (
            "without-request",
            MitigationStatus::Withdrawn,
            8,
            Missing,
            false,
        ),
        (
            "active-pending",
            MitigationStatus::Active,
            8,
            Pending,
            false,
        ),
        (
            "terminal-pending",
            MitigationStatus::Withdrawn,
            8,
            Pending,
            false,
        ),
        (
            "pending-parent",
            MitigationStatus::Pending,
            8,
            Pending,
            false,
        ),
        (
            "active-completed",
            MitigationStatus::Active,
            8,
            Completed(8),
            false,
        ),
        (
            "recent-completed",
            MitigationStatus::Withdrawn,
            1,
            Completed(1),
            false,
        ),
        (
            "terminal-recent-completed",
            MitigationStatus::Expired,
            8,
            Completed(1),
            false,
        ),
        (
            "with-announcement",
            MitigationStatus::Expired,
            8,
            Completed(8),
            true,
        ),
    ] {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "test-pop".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: "203.0.113.10/32".into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 60,
                reason: name.into(),

                unban_hold_seconds: 0,
            },
            "203.0.113.10".into(),
            AttackVector::UdpFlood,
        );
        mitigation.scope_hash = name.into();
        mitigation.status = status;
        mitigation.created_at = now - jiff::SignedDuration::from_hours(24 * age_days);
        mitigation.updated_at = mitigation.created_at;
        mitigation.expires_at = mitigation.created_at + jiff::SignedDuration::from_secs(60);
        context.repo.insert_mitigation(&mitigation).await.unwrap();
        let rule = mitigation_rule(&mitigation).unwrap();
        if !matches!(request, Missing) {
            let completed_at = match request {
                Completed(days) => Some(now - jiff::SignedDuration::from_hours(24 * days)),
                _ => None,
            };
            sqlx::query(
                r#"INSERT INTO withdrawal_requests (
                operation_id, mitigation_id, pop, nlri_hash, rule_json, mitigation_updated_at,
                terminal_status, actor_type, actor, reason, requested_at, completed_at
            ) SELECT $1, mitigation_id, pop, $3, $4, updated_at, 'withdrawn',
                'operator', 'retention-test', 'retention fixture', updated_at, $5
              FROM mitigations WHERE mitigation_id = $2"#,
            )
            .bind(uuid::Uuid::new_v4())
            .bind(mitigation.mitigation_id)
            .bind(rule.nlri_hash())
            .bind(serde_json::to_string(&rule).unwrap())
            .bind(completed_at.map(ToSqlx::to_sqlx))
            .execute(&context.pool)
            .await
            .unwrap();
        }
        if has_announcement {
            sqlx::query(
                r#"INSERT INTO flowspec_announcements (
                announcement_id, mitigation_id, pop, peer_name, peer_address,
                nlri_hash, nlri_json, action_json, status
            ) VALUES ($1, $2, 'test-pop', 'fixture', '127.0.0.1', $3, $4, $5, 'failed')"#,
            )
            .bind(uuid::Uuid::new_v4())
            .bind(mitigation.mitigation_id)
            .bind(rule.nlri_hash())
            .bind(serde_json::to_string(&rule.nlri).unwrap())
            .bind(serde_json::to_string(&rule.actions).unwrap())
            .execute(&context.pool)
            .await
            .unwrap();
        }
    }
    let group =
        prefixd::correlation::CorrelationEngine::create_group("203.0.113.10", "udp_flood", 300);
    context
        .repo
        .insert_signal_group(&group, None)
        .await
        .unwrap();
    for (external_id, age_days) in [
        ("old-ingestion", 8),
        ("recent-ingestion", 1),
        ("old-triggering-event", 8),
        ("old-last-event", 8),
        ("old-group-event", 8),
        ("old-pruned-parent-event", 8),
    ] {
        let input: AttackEventInput = serde_json::from_value(serde_json::json!({
            "event_id":external_id, "timestamp":now - jiff::SignedDuration::from_hours(24 * 20), "source":"retention-test",
            "victim_ip":"203.0.113.10", "vector":"udp_flood"
        })).unwrap();
        let mut event = AttackEvent::from_input(input);
        event.ingested_at = now - jiff::SignedDuration::from_hours(24 * age_days);
        context.repo.insert_event(&event).await.unwrap();
        match external_id {
            "old-triggering-event" => {
                sqlx::query("UPDATE mitigations SET triggering_event_id = $1 WHERE reason = 'active-pending'")
                    .bind(event.event_id).execute(&context.pool).await.unwrap();
            }
            "old-last-event" => {
                sqlx::query(
                    "UPDATE mitigations SET last_event_id = $1 WHERE reason = 'terminal-pending'",
                )
                .bind(event.event_id)
                .execute(&context.pool)
                .await
                .unwrap();
            }
            "old-pruned-parent-event" => {
                sqlx::query("UPDATE mitigations SET triggering_event_id = $1 WHERE reason = 'expired-completed'")
                    .bind(event.event_id).execute(&context.pool).await.unwrap();
            }
            "old-group-event" => {
                context
                    .repo
                    .add_event_to_group(group.group_id, event.event_id, 1.0, None)
                    .await
                    .unwrap();
            }
            _ => {}
        }
    }
    context
        .repo
        .insert_audit(&AuditEntry::new(
            ActorType::System,
            None,
            "retention-preserve",
            None,
            None,
            serde_json::json!({}),
        ))
        .await
        .unwrap();

    // Parent-only pruning from the previous guide fails on retained withdrawal references.
    let mut transaction = context.pool.begin().await.unwrap();
    let old_prune = sqlx::query("DELETE FROM mitigations WHERE status IN ('expired', 'withdrawn') AND updated_at < NOW() - INTERVAL '7 days' AND reason = 'expired-completed'")
        .execute(&mut *transaction).await.unwrap_err();
    assert_eq!(
        old_prune.as_database_error().unwrap().code().as_deref(),
        Some("23503")
    );
    assert_eq!(
        old_prune.as_database_error().unwrap().constraint(),
        Some("withdrawal_requests_mitigation_id_fkey")
    );
    transaction.rollback().await.unwrap();

    // Old events of an ended pause go with their link rows; those of the pause
    // still in force, or of one without a record, stay for its review. One of
    // them was also held by the pause that ended.
    sqlx::raw_sql(
        "INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, outcome)
         SELECT id::uuid, name, 'retention-test', now() - interval '20 days',
                now() - interval '20 days', '203.0.113.99', 'udp_flood', 'ban', 'paused'
         FROM (VALUES ('00000000-0000-4000-8000-0000000000e1', 'old-ended-pause'),
                      ('00000000-0000-4000-8000-0000000000e2', 'old-paused-event'),
                      ('00000000-0000-4000-8000-0000000000e4', 'old-pause-without-record')) AS rows(id, name);
         INSERT INTO automation_controls (pop, paused, revision, paused_at, paused_by, reason)
         VALUES ('retention-pop', true, 3, now(), 'noc', 'bad detector');
         INSERT INTO automation_paused_events (pop, revision, event_id)
         VALUES ('retention-pop', 1, '00000000-0000-4000-8000-0000000000e1'),
                ('retention-pop', 1, '00000000-0000-4000-8000-0000000000e2'),
                ('retention-pop', 3, '00000000-0000-4000-8000-0000000000e2'),
                ('no-record-pop', 1, '00000000-0000-4000-8000-0000000000e4');
         INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, outcome, outcome_mitigation_ids)
         SELECT gen_random_uuid(), 'old-kept-outcome', 'retention-test', now() - interval '20 days',
                now() - interval '20 days', '203.0.113.99', 'udp_flood', 'ban', 'extended',
                ARRAY[mitigation_id]
         FROM mitigations WHERE reason = 'active-completed';
         INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, outcome, sent_bps, sent_pps)
         SELECT gen_random_uuid(), name, 'retention-test', now(), now() - days * interval '1 day',
                '203.0.113.99', 'udp_flood', 'ban', 'outgoing_only', sent, sent
         FROM (VALUES ('sent-89-days', 89, 100000), ('sent-91-days', 91, 100000),
                      ('no-rates-89-days', 89, NULL)) AS rows(name, days, sent);
         INSERT INTO attack_ends SELECT event_id, now(), 'unban' FROM events;",
    )
    .execute(&context.pool)
    .await
    .unwrap();

    let guide = include_str!("../docs/how-to/troubleshooting.md");
    let (_, retention) = guide
        .split_once("<!-- database-retention-prune -->")
        .unwrap();
    let (_, block) = retention.split_once("```sql\n").unwrap();
    let (sql, remaining) = block.split_once("```").unwrap();
    assert!(sql.trim().starts_with("BEGIN;"));
    assert!(sql.trim().ends_with("COMMIT;"));
    sqlx::raw_sql(sql).execute(&context.pool).await.unwrap();
    let counts_query = "SELECT (SELECT COUNT(*) FROM mitigations), (SELECT COUNT(*) FROM withdrawal_requests), (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM audit_log), (SELECT COUNT(*) FROM flowspec_announcements)";
    let after_first: (i64, i64, i64, i64, i64) = sqlx::query_as(counts_query)
        .fetch_one(&context.pool)
        .await
        .unwrap();
    sqlx::raw_sql(sql).execute(&context.pool).await.unwrap();
    let after_second: (i64, i64, i64, i64, i64) = sqlx::query_as(counts_query)
        .fetch_one(&context.pool)
        .await
        .unwrap();
    assert_eq!(after_second, after_first);

    let (_, vacuum) = remaining.split_once("```sql\n").unwrap();
    let (vacuum, _) = vacuum.split_once("```").unwrap();
    sqlx::raw_sql(vacuum).execute(&context.pool).await.unwrap();

    let parents: Vec<String> = sqlx::query_scalar("SELECT reason FROM mitigations ORDER BY reason")
        .fetch_all(&context.pool)
        .await
        .unwrap();
    assert_eq!(
        parents,
        [
            "active-completed",
            "active-pending",
            "pending-parent",
            "recent-completed",
            "terminal-pending",
            "terminal-recent-completed",
            "with-announcement"
        ]
    );
    let requests: Vec<String> = sqlx::query_scalar("SELECT mitigation.reason FROM withdrawal_requests AS request JOIN mitigations AS mitigation USING (mitigation_id) ORDER BY mitigation.reason")
        .fetch_all(&context.pool).await.unwrap();
    assert_eq!(
        requests,
        [
            "active-completed",
            "active-pending",
            "pending-parent",
            "recent-completed",
            "terminal-pending",
            "terminal-recent-completed"
        ]
    );
    let events: Vec<String> =
        sqlx::query_scalar("SELECT external_event_id FROM events ORDER BY external_event_id")
            .fetch_all(&context.pool)
            .await
            .unwrap();
    assert_eq!(
        events,
        [
            "old-group-event",
            "old-kept-outcome",
            "old-last-event",
            "old-pause-without-record",
            "old-paused-event",
            "old-triggering-event",
            "recent-ingestion",
            "sent-89-days"
        ]
    );
    // The end of a deleted attack goes with its event.
    let ends: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT external_event_id FROM attack_ends LEFT JOIN events USING (event_id)
         ORDER BY external_event_id",
    )
    .fetch_all(&context.pool)
    .await
    .unwrap();
    let events: Vec<_> = events.into_iter().map(Some).collect();
    assert_eq!(ends, events);
    let paused: Vec<i64> =
        sqlx::query_scalar("SELECT revision FROM automation_paused_events ORDER BY revision")
            .fetch_all(&context.pool)
            .await
            .unwrap();
    assert_eq!(paused, [1, 1, 3]);
    let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    let announcement_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM flowspec_announcements")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    assert_eq!(audit_count, 1);
    assert_eq!(announcement_count, 1);
    let membership_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM signal_group_events")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    assert_eq!(membership_count, 1);

    // A resend finishes an old failed event as paused while the prune waits for
    // its row. The prune's snapshot cannot see the new link, so the event must
    // stay because of its new outcome.
    sqlx::raw_sql(
        "INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, outcome)
         VALUES ('00000000-0000-4000-8000-0000000000e3', 'old-racing-event', 'retention-test',
                 now() - interval '20 days', now() - interval '20 days', '203.0.113.98',
                 'udp_flood', 'ban', 'failed')",
    )
    .execute(&context.pool)
    .await
    .unwrap();
    let mut resend = context.pool.begin().await.unwrap();
    sqlx::raw_sql(
        "UPDATE events SET outcome = 'paused' WHERE external_event_id = 'old-racing-event';
         INSERT INTO automation_paused_events (pop, revision, event_id)
         VALUES ('retention-pop', 3, '00000000-0000-4000-8000-0000000000e3');",
    )
    .execute(&mut *resend)
    .await
    .unwrap();
    let prune = tokio::spawn({
        let pool = context.pool.clone();
        async move { sqlx::raw_sql(sql).execute(&pool).await }
    });
    tokio::time::timeout(EVENT_WAIT, async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
                 AND wait_event_type = 'Lock' AND query LIKE '%DELETE FROM events%')",
        )
        .fetch_one(&context.pool)
        .await
        .unwrap()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the prune waits for the resend's row");
    resend.commit().await.unwrap();
    prune.await.unwrap().unwrap();
    let kept: Option<String> = sqlx::query_scalar(
        "SELECT outcome FROM events WHERE external_event_id = 'old-racing-event'",
    )
    .fetch_optional(&context.pool)
    .await
    .unwrap();
    assert_eq!(kept.as_deref(), Some("paused"));
}

struct InventorySpeaker {
    inner: prefixd::bgp::MockAnnouncer,
    announcements: std::sync::Mutex<Vec<String>>,
    withdrawals: std::sync::Mutex<Vec<String>>,
    reject_withdrawals: bool,
    session_reads: std::sync::atomic::AtomicUsize,
}

impl InventorySpeaker {
    fn new(reject_withdrawals: bool) -> Self {
        Self {
            inner: prefixd::bgp::MockAnnouncer::new(),
            announcements: std::sync::Mutex::new(Vec::new()),
            withdrawals: std::sync::Mutex::new(Vec::new()),
            reject_withdrawals,
            session_reads: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl prefixd::bgp::FlowSpecAnnouncer for InventorySpeaker {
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
impl prefixd::bgp::FlowSpecWriter for InventorySpeaker {
    async fn announce(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<()> {
        self.announcements.lock().unwrap().push(rule.nlri_hash());
        self.inner.announce(rule, auth).await
    }
    async fn withdraw(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        turn: &prefixd::fence::Turn,
    ) -> prefixd::error::Result<()> {
        self.withdrawals.lock().unwrap().push(rule.nlri_hash());
        if self.reject_withdrawals {
            return Err(prefixd::error::PrefixdError::BgpWithdrawalFailed(
                "retained for retry".into(),
            ));
        }
        self.inner.withdraw(rule, turn).await
    }
}
#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecReader for InventorySpeaker {
    async fn list_active(&self) -> prefixd::error::Result<Vec<prefixd::domain::FlowSpecRule>> {
        self.inner.list_active().await
    }
}
#[async_trait::async_trait]
impl prefixd::bgp::PeerObserver for InventorySpeaker {
    async fn session_status(&self) -> prefixd::error::Result<Vec<prefixd::bgp::PeerStatus>> {
        self.session_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.session_status().await
    }
}

/// Completion reads one pending row by operation ID and POP. PostgreSQL and the
/// in-memory repository agree, including for a completed, foreign or unknown one.
#[tokio::test]
async fn test_pending_withdrawal_reads_one_row_postgres_mock_parity() {
    use prefixd::db::{MockRepository, RepositoryTrait};
    use prefixd::domain::request_withdrawal;
    use std::sync::Arc;

    let ctx = TestContext::new().await;
    let repositories: [Arc<dyn RepositoryTrait>; 2] =
        [ctx.repo.clone(), Arc::new(MockRepository::new())];
    for repo in repositories {
        let now = jiff::Timestamp::now();
        let target =
            inventory_mitigation("192.0.2.1/32", "test-pop", now, MitigationStatus::Active);
        let other = inventory_mitigation("192.0.2.2/32", "test-pop", now, MitigationStatus::Active);
        let mut requests = Vec::new();
        for mitigation in [&target, &other] {
            repo.insert_mitigation(mitigation).await.unwrap();
            let current = repo
                .get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap();
            requests.push(
                request_withdrawal(
                    repo.as_ref(),
                    &current,
                    false,
                    "operator",
                    "alice",
                    "parity".into(),
                    false,
                    None,
                )
                .await
                .unwrap(),
            );
        }
        let request = &requests[0];
        let found = repo
            .pending_withdrawal(request.operation_id, "test-pop")
            .await
            .unwrap()
            .expect("the pending row is found by operation ID");
        assert_eq!(found.operation_id, request.operation_id);
        assert_eq!(found.mitigation_id, target.mitigation_id);
        assert_eq!(found.actor, "alice");
        assert_eq!(found.reason, "parity");
        assert!(
            repo.pending_withdrawal(request.operation_id, "other-pop")
                .await
                .unwrap()
                .is_none(),
            "another POP never sees this row"
        );
        assert!(
            repo.pending_withdrawal(uuid::Uuid::new_v4(), "test-pop")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.finish_withdrawal(request, &[], None)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            repo.pending_withdrawal(request.operation_id, "test-pop")
                .await
                .unwrap()
                .is_none(),
            "a completed request is no longer pending"
        );
        assert!(
            repo.pending_withdrawal(requests[1].operation_id, "test-pop")
                .await
                .unwrap()
                .is_some()
        );
    }
}

fn inventory_mitigation(
    prefix: &str,
    pop: &str,
    created_at: jiff::Timestamp,
    status: MitigationStatus,
) -> prefixd::domain::Mitigation {
    use prefixd::domain::{
        ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
    };
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: pop.into(),
            match_criteria: MatchCriteria {
                dst_prefix: prefix.into(),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 3600,
            reason: "inventory correctness fixture".into(),

            unban_hold_seconds: 0,
        },
        prefix.split('/').next().unwrap().into(),
        AttackVector::UdpFlood,
    );
    mitigation.status = status;
    mitigation.created_at = created_at;
    mitigation.updated_at = created_at;
    mitigation
}

#[tokio::test]
async fn test_public_mitigation_cursor_is_complete_filtered_and_strict() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use jiff::{SignedDuration, Timestamp};
    use std::collections::BTreeSet;
    use uuid::Uuid;

    async fn page(app: &axum::Router, uri: &str) -> serde_json::Value {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    let ctx = TestContext::new().await;
    let app = ctx.router().await;
    let empty = page(&app, "/v1/mitigations?limit=2").await;
    assert_eq!(empty["count"], 0);
    assert_eq!(empty["has_more"], false);
    assert!(empty["next_cursor"].is_null());

    let timestamp: Timestamp = "2026-10-18T12:00:00.123456Z".parse().unwrap();
    let pop_a = "Edge / β +1";
    let pop_b = "iad1";
    // Seven eligible ties, six independently excluded rows, and shuffled insertion order.
    for id in [7_u128, 1, 5, 2, 6, 3, 4, 8, 9, 10, 11, 12, 13] {
        let mut mitigation = inventory_mitigation(
            "203.0.113.10/32",
            if id % 2 == 0 { pop_b } else { pop_a },
            timestamp,
            if id % 2 == 0 {
                MitigationStatus::Escalated
            } else {
                MitigationStatus::Active
            },
        );
        mitigation.mitigation_id = Uuid::from_u128(id);
        mitigation.customer_id = Some("cursor_customer".into());
        mitigation.match_criteria.dst_ports = vec![1000 + u16::try_from(id).unwrap()];
        match id {
            8 => mitigation.created_at = timestamp - SignedDuration::from_micros(1),
            9 => mitigation.created_at = timestamp + SignedDuration::from_secs(1),
            10 => mitigation.status = MitigationStatus::Withdrawn,
            11 => mitigation.customer_id = Some("other_customer".into()),
            12 => {
                mitigation.victim_ip = "203.0.113.11".into();
                mitigation.match_criteria.dst_prefix = "203.0.113.11/32".into();
            }
            _ => {}
        }
        mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
        ctx.repo.insert_mitigation(&mitigation).await.unwrap();
    }
    // Acknowledgement is persisted separately from initial mitigation insertion.
    let acknowledged_ids: Vec<_> = (1..=12).map(Uuid::from_u128).collect();
    let acknowledged = ctx
        .repo
        .acknowledge_mitigations(&acknowledged_ids, "cursor-operator")
        .await
        .unwrap();
    assert_eq!(
        acknowledged.into_iter().collect::<BTreeSet<_>>(),
        acknowledged_ids.into_iter().collect::<BTreeSet<_>>(),
        "all twelve intended fixture rows must be acknowledged"
    );
    let start = timestamp.to_string();
    let end = (timestamp + SignedDuration::from_secs(1)).to_string();
    let filters = format!(
        "status=active,escalated&customer_id=cursor_customer&victim_ip=203.0.113.10&acknowledged=true&start={start}&end={end}"
    );
    let every_id: Vec<u128> = (1..=7).rev().collect();
    let mut scoped_sets = Vec::new();
    for (selected_pop, expected_ids) in [
        (None, every_id.clone()),
        (Some("all"), every_id),
        (Some(pop_a), vec![7, 5, 3, 1]),
        (Some(pop_b), vec![6, 4, 2]),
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
        let mut ordered = Vec::new();
        let mut unique = BTreeSet::new();
        for (page_index, expected_count) in expected_counts.into_iter().enumerate() {
            let mut uri = format!("/v1/mitigations?limit=2&{filters}{suffix}");
            if let Some(value) = &cursor {
                uri.push_str(&format!("&cursor={value}"));
            }
            let json = page(&app, &uri).await;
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
                ordered.push(id);
            }
            cursor = json["next_cursor"].as_str().map(str::to_owned);
            assert_eq!(json["has_more"], cursor.is_some());
            if let Some(value) = &cursor {
                assert!(value.starts_with("m1."));
                assert!(value.len() <= 128);
            }
        }
        let expected: Vec<_> = expected_ids.into_iter().map(Uuid::from_u128).collect();
        assert_eq!(ordered, expected, "descending UUID breaks equal timestamps");
        assert_eq!(unique, expected.into_iter().collect());
        if selected_pop == Some(pop_a) || selected_pop == Some(pop_b) {
            scoped_sets.push(unique);
        }
        assert!(
            cursor.is_none(),
            "terminal page must not offer a continuation"
        );

        // A valid position below the smallest tied UUID returns an empty terminal page.
        let terminal = format!(
            "m1.{}",
            URL_SAFE_NO_PAD.encode(format!("{start}\n{}", Uuid::nil()))
        );
        let json = page(
            &app,
            &format!("/v1/mitigations?limit=2&{filters}{suffix}&cursor={terminal}"),
        )
        .await;
        assert_eq!(json["count"], 0);
        assert_eq!(json["has_more"], false);
        assert!(json["next_cursor"].is_null());
    }

    assert!(scoped_sets[0].is_disjoint(&scoped_sets[1]));
    assert_eq!(scoped_sets[0].len() + scoped_sets[1].len(), 7);

    // In the global listing, the third eligible row is lookahead; POP-a includes it as row two.
    sqlx::query("UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1")
        .bind(Uuid::from_u128(5))
        .execute(&ctx.pool)
        .await
        .unwrap();
    for suffix in [
        String::new(),
        "&pop=all".into(),
        format!("&pop={}", urlencoding::encode(pop_a)),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/mitigations?limit=2&{filters}{suffix}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "corrupt lookahead must fail the entire page, not masquerade as end of history"
        );
    }
    // SQL excludes another POP's corrupt row before strict domain decoding.
    let other_pop = page(
        &app,
        &format!("/v1/mitigations?limit=2&{filters}&pop={pop_b}"),
    )
    .await;
    assert_eq!(other_pop["count"], 2);
    assert_eq!(other_pop["has_more"], true);
    assert!(
        other_pop["mitigations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["pop"] == pop_b)
    );
}

#[tokio::test]
async fn test_reconciliation_recovers_every_tied_timestamp_once() {
    use prefixd::{
        AppState,
        domain::{FlowSpecAction, FlowSpecNlri, FlowSpecRule, mitigation_rule},
        scheduler::ReconciliationLoop,
    };
    use std::{collections::BTreeSet, sync::Arc};
    let context = TestContext::new().await;
    let created_at = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second()).unwrap();
    let mut local_keys = BTreeSet::new();
    for index in 0..1001 {
        let prefix = format!("198.18.{}.{}/32", index / 256, index % 256);
        let status = if index == 1000 {
            MitigationStatus::Escalated
        } else {
            MitigationStatus::Active
        };
        let mitigation = inventory_mitigation(&prefix, "test-pop", created_at, status);
        local_keys.insert(mitigation_rule(&mitigation).unwrap().nlri_hash());
        context.repo.insert_mitigation(&mitigation).await.unwrap();
    }
    let foreign = inventory_mitigation(
        "203.0.113.254/32",
        "other-pop",
        created_at,
        MitigationStatus::Active,
    );
    context.repo.insert_mitigation(&foreign).await.unwrap();
    let (local_count, timestamp_count): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(DISTINCT created_at) FROM mitigations WHERE pop = 'test-pop'",
    )
    .fetch_one(&context.pool)
    .await
    .unwrap();
    assert_eq!((local_count, timestamp_count), (1001, 1));
    let version: String = sqlx::query_scalar("SELECT version()")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    eprintln!(
        "PostgreSQL: {version}; local distinct NLRIs: {}; local rows: {local_count}; creation timestamps: {timestamp_count}; created_at: {created_at}",
        local_keys.len()
    );
    for scoped in [true, false] {
        let speaker = Arc::new(InventorySpeaker::new(false));
        let unknown = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: "203.0.113.253/32".into(),
                protocol: None,
                dst_ports: vec![],
                ..Default::default()
            },
            FlowSpecAction::discard(),
        );
        speaker
            .inner
            .announce(&unknown, common::authority::auth())
            .await
            .unwrap();
        let mut expected = local_keys.clone();
        if !scoped {
            expected.insert(mitigation_rule(&foreign).unwrap().nlri_hash());
        }
        let mut reconciler = ReconciliationLoop::new(
            context.repo.clone(),
            speaker.clone(),
            30,
            false,
            common::authority::fence(),
        );
        if scoped {
            let state = AppState::new(
                common::test_settings(),
                common::test_inventory(),
                common::test_playbooks(),
                context.repo.clone(),
                speaker.clone(),
                ".".into(),
            )
            .unwrap();
            reconciler = reconciler.with_app_state(state);
        }
        reconciler.reconcile().await.unwrap();
        let calls = speaker.announcements.lock().unwrap().clone();
        assert_eq!(calls.len(), expected.len(), "scoped={scoped}");
        assert_eq!(calls.into_iter().collect::<BTreeSet<_>>(), expected);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.announcements.lock().unwrap().len(), expected.len());
        assert!(speaker.withdrawals.lock().unwrap().is_empty());
        let actual: BTreeSet<_> = speaker
            .list_active()
            .await
            .unwrap()
            .iter()
            .map(|rule| rule.nlri_hash())
            .collect();
        expected.insert(unknown.nlri_hash());
        assert_eq!(actual, expected);
    }
}

#[tokio::test]
async fn test_reconciliation_inventory_excludes_ineligible_owners() {
    use prefixd::{
        AppState,
        domain::{mitigation_rule, request_withdrawal},
        scheduler::ReconciliationLoop,
    };
    use std::{collections::BTreeSet, sync::Arc};
    let context = TestContext::new().await;
    let created_at = jiff::Timestamp::now();
    let active = inventory_mitigation(
        "192.0.2.1/32",
        "test-pop",
        created_at,
        MitigationStatus::Active,
    );
    let escalated = inventory_mitigation(
        "192.0.2.2/32",
        "test-pop",
        created_at,
        MitigationStatus::Escalated,
    );
    let foreign = inventory_mitigation(
        "192.0.2.3/32",
        "other-pop",
        created_at,
        MitigationStatus::Active,
    );
    let pending = inventory_mitigation(
        "192.0.2.4/32",
        "test-pop",
        created_at,
        MitigationStatus::Pending,
    );
    let mut expired = inventory_mitigation(
        "192.0.2.5/32",
        "test-pop",
        created_at,
        MitigationStatus::Active,
    );
    expired.expires_at = created_at - jiff::SignedDuration::from_secs(1);
    let deleting = inventory_mitigation(
        "192.0.2.6/32",
        "test-pop",
        created_at,
        MitigationStatus::Active,
    );
    for mitigation in [&active, &escalated, &foreign, &pending, &expired, &deleting] {
        context.repo.insert_mitigation(mitigation).await.unwrap();
    }
    let deleting = context
        .repo
        .get_mitigation(deleting.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    request_withdrawal(
        context.repo.as_ref(),
        &deleting,
        false,
        "operator",
        "fixture",
        "pending withdrawal".into(),
        true,
        None,
    )
    .await
    .unwrap();
    for scoped in [true, false] {
        let speaker = Arc::new(InventorySpeaker::new(true));
        let mut expected = BTreeSet::from([
            mitigation_rule(&active).unwrap().nlri_hash(),
            mitigation_rule(&escalated).unwrap().nlri_hash(),
        ]);
        if !scoped {
            expected.insert(mitigation_rule(&foreign).unwrap().nlri_hash());
        }
        let mut reconciler = ReconciliationLoop::new(
            context.repo.clone(),
            speaker.clone(),
            30,
            false,
            common::authority::fence(),
        );
        if scoped {
            let state = AppState::new(
                common::test_settings(),
                common::test_inventory(),
                common::test_playbooks(),
                context.repo.clone(),
                speaker.clone(),
                ".".into(),
            )
            .unwrap();
            reconciler = reconciler.with_app_state(state);
        }
        // Deletions deliberately fail so expired and pending-delete rows remain status-active.
        assert!(reconciler.reconcile().await.is_err());
        let calls = speaker.announcements.lock().unwrap().clone();
        assert_eq!(calls.len(), expected.len());
        assert_eq!(calls.into_iter().collect::<BTreeSet<_>>(), expected);
        assert!(reconciler.reconcile().await.is_err());
        assert_eq!(speaker.announcements.lock().unwrap().len(), expected.len());
        let withdrawn: BTreeSet<_> = speaker
            .withdrawals
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect();
        assert_eq!(
            withdrawn,
            BTreeSet::from([
                mitigation_rule(&expired).unwrap().nlri_hash(),
                mitigation_rule(&deleting).unwrap().nlri_hash()
            ])
        );
        assert_eq!(
            context
                .repo
                .get_mitigation(pending.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Pending
        );
    }
}

#[tokio::test]
async fn test_reconciliation_inventory_is_strict_and_isolates_foreign_corruption() {
    use prefixd::{AppState, scheduler::ReconciliationLoop};
    use std::sync::Arc;
    let context = TestContext::new().await;
    let created_at = jiff::Timestamp::now();
    let mut good = inventory_mitigation(
        "192.0.2.1/32",
        "test-pop",
        created_at,
        MitigationStatus::Active,
    );
    good.mitigation_id = uuid::Uuid::from_u128(1);
    let mut later_bad = inventory_mitigation(
        "192.0.2.2/32",
        "test-pop",
        created_at,
        MitigationStatus::Escalated,
    );
    later_bad.mitigation_id = uuid::Uuid::from_u128(2);
    let foreign = inventory_mitigation(
        "192.0.2.3/32",
        "other-pop",
        created_at,
        MitigationStatus::Active,
    );
    for mitigation in [&good, &later_bad, &foreign] {
        context.repo.insert_mitigation(mitigation).await.unwrap();
    }
    sqlx::query("UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1")
        .bind(foreign.mitigation_id)
        .execute(&context.pool)
        .await
        .unwrap();
    assert_eq!(
        context
            .repo
            .active_mitigation_inventory(Some("test-pop"))
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        context
            .repo
            .active_mitigations_for_pop("test-pop")
            .await
            .unwrap()
            .len(),
        2
    );
    let speaker = Arc::new(InventorySpeaker::new(false));
    let state = AppState::new(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        context.repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    ReconciliationLoop::new(
        context.repo.clone(),
        speaker.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(state)
    .reconcile()
    .await
    .unwrap();
    assert_eq!(speaker.announcements.lock().unwrap().len(), 2);
    assert!(
        context
            .repo
            .active_mitigation_inventory(None)
            .await
            .is_err()
    );
    let all_pop_speaker = Arc::new(InventorySpeaker::new(false));
    assert!(
        ReconciliationLoop::new(
            context.repo.clone(),
            all_pop_speaker.clone(),
            30,
            false,
            common::authority::fence()
        )
        .reconcile()
        .await
        .is_err()
    );
    assert!(all_pop_speaker.announcements.lock().unwrap().is_empty());

    sqlx::query("UPDATE mitigations SET match_json = $2 WHERE mitigation_id = $1")
        .bind(foreign.mitigation_id)
        .bind(serde_json::to_string(&foreign.match_criteria).unwrap())
        .execute(&context.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1")
        .bind(later_bad.mitigation_id)
        .execute(&context.pool)
        .await
        .unwrap();
    assert!(
        context
            .repo
            .active_mitigation_inventory(Some("test-pop"))
            .await
            .is_err()
    );
    let speaker = Arc::new(InventorySpeaker::new(false));
    let state = AppState::new(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        context.repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    assert!(
        ReconciliationLoop::new(
            context.repo.clone(),
            speaker.clone(),
            30,
            false,
            common::authority::fence()
        )
        .with_app_state(state)
        .reconcile()
        .await
        .is_err()
    );
    assert!(
        speaker.announcements.lock().unwrap().is_empty(),
        "malformed intent must prevent partial repairs"
    );
}

#[tokio::test]
async fn test_expiry_inventory_rejects_corrupt_owned_rows() {
    let context = TestContext::new().await;
    let now = jiff::Timestamp::now();
    let mut valid =
        inventory_mitigation("192.0.2.40/32", "test-pop", now, MitigationStatus::Active);
    valid.expires_at = now - jiff::SignedDuration::from_secs(10);
    let mut corrupt = inventory_mitigation(
        "192.0.2.41/32",
        "test-pop",
        now,
        MitigationStatus::Escalated,
    );
    corrupt.expires_at = valid.expires_at;
    for mitigation in [&valid, &corrupt] {
        context.repo.insert_mitigation(mitigation).await.unwrap();
    }
    sqlx::query("UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1")
        .bind(corrupt.mitigation_id)
        .execute(&context.pool)
        .await
        .unwrap();
    let version: String = sqlx::query_scalar("SELECT version()")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    let expired_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mitigations WHERE pop = 'test-pop' AND status IN ('active', 'escalated') AND expires_at < NOW()",
    )
    .fetch_one(&context.pool)
    .await
    .unwrap();
    eprintln!("PostgreSQL: {version}; owned expired rows: {expired_rows}; corrupt owned rows: 1");
    assert_eq!(expired_rows, 2);
    let result = context.repo.find_expired_mitigations().await;
    assert!(
        result.is_err(),
        "strict expiry must reject the entire inventory, but returned {} of {expired_rows} owned rows",
        result.as_ref().map_or(0, Vec::len)
    );
    assert!(
        context
            .repo
            .expired_mitigation_inventory(Some("test-pop"), jiff::Timestamp::now())
            .await
            .is_err()
    );
    let speaker = std::sync::Arc::new(InventorySpeaker::new(false));
    let state = prefixd::AppState::new(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        context.repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    assert!(
        prefixd::scheduler::ReconciliationLoop::new(
            context.repo.clone(),
            speaker.clone(),
            30,
            false,
            common::authority::fence()
        )
        .with_app_state(state)
        .reconcile()
        .await
        .is_err()
    );
    assert!(speaker.withdrawals.lock().unwrap().is_empty());
    assert!(speaker.announcements.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_expiry_inventory_scopes_before_decoding_and_expires_owned_rows() {
    use prefixd::{
        AppState,
        db::{MockRepository, RepositoryTrait},
        domain::mitigation_rule,
        scheduler::ReconciliationLoop,
    };
    use std::{collections::BTreeSet, sync::Arc};
    let context = TestContext::new().await;
    let now = jiff::Timestamp::now();
    let mut owned =
        inventory_mitigation("192.0.2.50/32", "test-pop", now, MitigationStatus::Active);
    owned.expires_at = now - jiff::SignedDuration::from_secs(10);
    let mut escalated = inventory_mitigation(
        "192.0.2.51/32",
        "test-pop",
        now,
        MitigationStatus::Escalated,
    );
    escalated.expires_at = owned.expires_at;
    let mut foreign =
        inventory_mitigation("192.0.2.52/32", "other-pop", now, MitigationStatus::Active);
    foreign.expires_at = owned.expires_at;
    let mut pending =
        inventory_mitigation("192.0.2.53/32", "test-pop", now, MitigationStatus::Pending);
    pending.expires_at = owned.expires_at;
    let future = inventory_mitigation("192.0.2.54/32", "test-pop", now, MitigationStatus::Active);
    let mut terminal =
        inventory_mitigation("192.0.2.55/32", "test-pop", now, MitigationStatus::Expired);
    terminal.expires_at = owned.expires_at;
    let expected = BTreeSet::from([owned.mitigation_id, escalated.mitigation_id]);
    let mut all_expected = expected.clone();
    all_expected.insert(foreign.mitigation_id);
    let mock: Arc<dyn RepositoryTrait> = Arc::new(MockRepository::new());
    for repo in [&context.repo, &mock] {
        for mitigation in [&owned, &escalated, &foreign, &pending, &future, &terminal] {
            repo.insert_mitigation(mitigation).await.unwrap();
        }
        for (pop, expected) in [(Some("test-pop"), &expected), (None, &all_expected)] {
            let actual: BTreeSet<_> = repo
                .expired_mitigation_inventory(pop, jiff::Timestamp::now())
                .await
                .unwrap()
                .into_iter()
                .map(|mitigation| mitigation.mitigation_id)
                .collect();
            assert_eq!(&actual, expected);
        }
        assert_eq!(repo.find_expired_mitigations().await.unwrap().len(), 3);
    }
    sqlx::query("UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1")
        .bind(foreign.mitigation_id)
        .execute(&context.pool)
        .await
        .unwrap();
    assert_eq!(
        context
            .repo
            .expired_mitigation_inventory(Some("test-pop"), jiff::Timestamp::now())
            .await
            .unwrap()
            .len(),
        2
    );
    for pop in [Some("other-pop"), None] {
        assert!(
            context
                .repo
                .expired_mitigation_inventory(pop, jiff::Timestamp::now())
                .await
                .is_err()
        );
    }
    let speaker = Arc::new(InventorySpeaker::new(false));
    for mitigation in [&owned, &escalated, &foreign, &future] {
        speaker
            .inner
            .announce(
                &mitigation_rule(mitigation).unwrap(),
                common::authority::auth(),
            )
            .await
            .unwrap();
    }
    let state = AppState::new(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        context.repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let reconciler = ReconciliationLoop::new(
        context.repo.clone(),
        speaker.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(state);
    reconciler.reconcile().await.unwrap();
    let withdrawals = speaker.withdrawals.lock().unwrap().clone();
    assert_eq!(withdrawals.len(), 2);
    assert_eq!(
        withdrawals.into_iter().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            mitigation_rule(&owned).unwrap().nlri_hash(),
            mitigation_rule(&escalated).unwrap().nlri_hash()
        ])
    );
    for mitigation in [&owned, &escalated] {
        assert_eq!(
            context
                .repo
                .get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
    }
    let foreign_status: String =
        sqlx::query_scalar("SELECT status FROM mitigations WHERE mitigation_id = $1")
            .bind(foreign.mitigation_id)
            .fetch_one(&context.pool)
            .await
            .unwrap();
    assert_eq!(foreign_status, "active");
    assert_eq!(
        context
            .repo
            .get_mitigation(pending.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Pending
    );
    assert_eq!(
        speaker
            .list_active()
            .await
            .unwrap()
            .iter()
            .map(|rule| rule.nlri_hash())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            mitigation_rule(&foreign).unwrap().nlri_hash(),
            mitigation_rule(&future).unwrap().nlri_hash()
        ])
    );
    reconciler.reconcile().await.unwrap();
    assert_eq!(speaker.withdrawals.lock().unwrap().len(), 2);
    assert!(speaker.announcements.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_expiry_failure_keeps_pending_cleanup_and_peer_refresh() {
    use prefixd::{
        domain::{mitigation_rule, request_withdrawal},
        scheduler::ReconciliationLoop,
    };
    use std::sync::{Arc, atomic::Ordering::Relaxed};
    let context = TestContext::new().await;
    let now = jiff::Timestamp::now();
    let pending = inventory_mitigation("192.0.2.60/32", "test-pop", now, MitigationStatus::Active);
    let mut corrupt = inventory_mitigation(
        "192.0.2.61/32",
        "other-pop",
        now,
        MitigationStatus::Escalated,
    );
    corrupt.expires_at = now - jiff::SignedDuration::from_secs(10);
    for mitigation in [&pending, &corrupt] {
        context.repo.insert_mitigation(mitigation).await.unwrap();
    }
    let pending = context
        .repo
        .get_mitigation(pending.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let request = request_withdrawal(
        context.repo.as_ref(),
        &pending,
        false,
        "operator",
        "expiry-fixture",
        "pending before expiry enumeration".into(),
        true,
        None,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1")
        .bind(corrupt.mitigation_id)
        .execute(&context.pool)
        .await
        .unwrap();
    assert!(
        context
            .repo
            .expired_mitigation_inventory(None, jiff::Timestamp::now())
            .await
            .is_err()
    );
    let speaker = Arc::new(InventorySpeaker::new(false));
    for mitigation in [&pending, &corrupt] {
        speaker
            .inner
            .announce(
                &mitigation_rule(mitigation).unwrap(),
                common::authority::auth(),
            )
            .await
            .unwrap();
    }
    // Standalone enumeration spans POPs; the pending operation validates only its owner POP.
    let reconciler = ReconciliationLoop::new(
        context.repo.clone(),
        speaker.clone(),
        30,
        false,
        common::authority::fence(),
    );
    let error = reconciler.reconcile().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&corrupt.mitigation_id.to_string())
    );
    assert_eq!(
        context
            .repo
            .get_mitigation(pending.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Withdrawn
    );
    let completed: bool = sqlx::query_scalar(
        "SELECT completed_at IS NOT NULL FROM withdrawal_requests WHERE operation_id = $1",
    )
    .bind(request.operation_id)
    .fetch_one(&context.pool)
    .await
    .unwrap();
    assert!(completed);
    assert!(
        context
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        *speaker.withdrawals.lock().unwrap(),
        vec![mitigation_rule(&pending).unwrap().nlri_hash()]
    );
    assert_eq!(
        speaker
            .list_active()
            .await
            .unwrap()
            .iter()
            .map(|rule| rule.nlri_hash())
            .collect::<Vec<_>>(),
        vec![mitigation_rule(&corrupt).unwrap().nlri_hash()]
    );
    assert!(speaker.announcements.lock().unwrap().is_empty());
    assert_eq!(speaker.session_reads.load(Relaxed), 1);
    assert!(reconciler.reconcile().await.is_err());
    assert_eq!(speaker.withdrawals.lock().unwrap().len(), 1);
    assert!(speaker.announcements.lock().unwrap().is_empty());
    assert_eq!(speaker.session_reads.load(Relaxed), 2);
}

struct CreationSpeaker {
    pop: String,
    backend: &'static str,
    repo: std::sync::Arc<dyn prefixd::db::RepositoryTrait>,
    inner: prefixd::bgp::MockAnnouncer,
    mode: std::sync::atomic::AtomicUsize,
    adds: std::sync::atomic::AtomicUsize,
    deletes: std::sync::atomic::AtomicUsize,
    owners_at_rpc: std::sync::Mutex<Vec<Vec<uuid::Uuid>>>,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl CreationSpeaker {
    fn new(repo: std::sync::Arc<dyn prefixd::db::RepositoryTrait>, mode: usize) -> Self {
        Self {
            pop: "test-pop".into(),
            backend: "mock",
            repo,
            inner: prefixd::bgp::MockAnnouncer::new(),
            mode: std::sync::atomic::AtomicUsize::new(mode),
            adds: std::sync::atomic::AtomicUsize::new(0),
            deletes: std::sync::atomic::AtomicUsize::new(0),
            owners_at_rpc: std::sync::Mutex::new(Vec::new()),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        }
    }
}

impl prefixd::bgp::FlowSpecAnnouncer for CreationSpeaker {
    fn backend(&self) -> &'static str {
        self.backend
    }
    fn reader(&self) -> Option<&dyn prefixd::bgp::FlowSpecReader> {
        Some(self)
    }
    fn peer_observer(&self) -> Option<&dyn prefixd::bgp::PeerObserver> {
        Some(self)
    }
    fn blackhole(&self) -> Option<&dyn prefixd::bgp::BlackholeSpeaker> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::BlackholeSpeaker for CreationSpeaker {
    async fn announce_blackhole(
        &self,
        route: &prefixd::bgp::BlackholeRoute,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<prefixd::bgp::AddOutcome> {
        self.adds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.announce_blackhole(route, auth).await
    }

    async fn announce_leased_blackhole(
        &self,
        route: &prefixd::bgp::BlackholeRoute,
        lease_seconds: u32,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<(prefixd::bgp::LeaseGeneration, prefixd::bgp::AddOutcome)> {
        self.adds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner
            .announce_leased_blackhole(route, lease_seconds, auth)
            .await
    }

    async fn withdraw_blackhole(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        turn: &prefixd::fence::Turn,
    ) -> prefixd::error::Result<()> {
        self.deletes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.withdraw_blackhole(prefix, owner, turn).await
    }

    async fn list_blackholes(&self) -> prefixd::error::Result<prefixd::bgp::BlackholeInventory> {
        self.inner.list_blackholes().await
    }

    async fn read_blackhole(
        &self,
        route: &prefixd::bgp::BlackholeRoute,
    ) -> prefixd::error::Result<prefixd::bgp::BlackholeRouteRead> {
        self.inner.read_blackhole(route).await
    }
}

#[async_trait::async_trait]
impl FlowSpecWriter for CreationSpeaker {
    async fn announce(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        self.adds.fetch_add(1, SeqCst);
        let owners = self
            .repo
            .active_mitigations_for_pop(&self.pop)
            .await?
            .into_iter()
            .filter(|owner| {
                prefixd::domain::mitigation_rule(owner).unwrap().nlri_hash() == rule.nlri_hash()
            })
            .map(|owner| owner.mitigation_id)
            .collect();
        self.owners_at_rpc.lock().unwrap().push(owners);
        let mode = self.mode.load(SeqCst);
        if mode == 3 {
            self.entered.notify_one();
            self.release.notified().await;
        }
        if mode == 1 {
            return Err(prefixd::error::PrefixdError::BgpAnnouncementFailed(
                "rejected before acceptance".into(),
            ));
        }
        self.inner.announce(rule, auth).await?;
        if mode == 2 {
            return Err(prefixd::error::PrefixdError::BgpAnnouncementFailed(
                "timeout after acceptance".into(),
            ));
        }
        Ok(())
    }
    async fn withdraw(
        &self,
        rule: &prefixd::domain::FlowSpecRule,
        turn: &prefixd::fence::Turn,
    ) -> prefixd::error::Result<()> {
        self.deletes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Mode 4: every delete fails.
        if self.mode.load(std::sync::atomic::Ordering::SeqCst) == 4 {
            return Err(prefixd::error::PrefixdError::BgpWithdrawalFailed(
                "seeded delete failure".into(),
            ));
        }
        self.inner.withdraw(rule, turn).await
    }
}
#[async_trait::async_trait]
impl FlowSpecReader for CreationSpeaker {
    async fn list_active(&self) -> prefixd::error::Result<Vec<prefixd::domain::FlowSpecRule>> {
        self.inner.list_active().await
    }
}
#[async_trait::async_trait]
impl PeerObserver for CreationSpeaker {
    async fn session_status(&self) -> prefixd::error::Result<Vec<prefixd::bgp::PeerStatus>> {
        self.inner.session_status().await
    }
}

fn creation_state(
    context: &TestContext,
    speaker: std::sync::Arc<CreationSpeaker>,
    dry_run: bool,
) -> std::sync::Arc<prefixd::AppState> {
    let mut settings = context.state.settings.clone();
    settings.mode = if dry_run {
        prefixd::config::OperationMode::DryRun
    } else {
        prefixd::config::OperationMode::Enforced
    };
    prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        std::sync::Arc::new(prefixd::db::Repository::new(context.pool.clone())),
        speaker,
        ".".into(),
    )
    .unwrap()
}

fn creation_request(kind: &str, ip: &str, external_id: &str) -> Request<Body> {
    let (uri, payload) = if kind == "manual" {
        (
            "/v1/mitigations",
            serde_json::json!({
                "victim_ip": ip, "protocol":"udp", "dst_ports":[53], "action":"discard",
                "ttl_seconds":60, "reason":"creation safety fixture"
            }),
        )
    } else {
        (
            "/v1/events",
            serde_json::json!({
                "event_id":external_id, "timestamp":jiff::Timestamp::now(), "source":"creation-test",
                "victim_ip":ip, "vector":"udp_flood", "pps":50000, "top_dst_ports":[53], "confidence":0.9
            }),
        )
    };
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap()
}

async fn creation_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn invalid_manual_actions_never_reach_postgres_or_the_speaker() {
    use std::sync::{Arc, atomic::Ordering::SeqCst};
    let context = TestContext::new().await;
    let speaker = Arc::new(CreationSpeaker::new(context.repo.clone(), 0));
    let state = creation_state(&context, speaker.clone(), false);
    let app = prefixd::api::create_test_router(state);
    for ip in ["203.0.113.10", "2001:db8::10"] {
        for (action, rate) in [
            ("police", None),
            ("police", Some(0)),
            ("police", Some(16_777_217)),
            ("police", Some(u64::MAX)),
            ("discard", Some(0)),
            ("discard", Some(8)),
        ] {
            let payload = serde_json::json!({"victim_ip":ip, "protocol":"udp", "action":action,
                "rate_bps":rate, "ttl_seconds":60, "reason":"invalid action fixture"});
            let response = app
                .clone()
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
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = creation_json(response).await;
            assert!(
                body["error"]
                    .as_str()
                    .unwrap()
                    .starts_with("invalid request:")
            );
        }
    }
    let counts: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM mitigations), (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM audit_log), (SELECT COUNT(*) FROM flowspec_announcements)"
    ).fetch_one(&context.pool).await.unwrap();
    assert_eq!(counts, (0, 0, 0, 0));
    assert_eq!(speaker.adds.load(SeqCst), 0);
    assert_eq!(speaker.deletes.load(SeqCst), 0);

    for (ip, action, rate) in [
        ("203.0.113.10", "discard", None),
        ("2001:db8::10", "police", Some(1)),
    ] {
        let payload = serde_json::json!({"victim_ip":ip, "protocol":"udp", "action":action,
            "rate_bps":rate, "ttl_seconds":60, "reason":"valid action control"});
        let response = app
            .clone()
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
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = creation_json(response).await;
        let id = uuid::Uuid::parse_str(body["mitigation_id"].as_str().unwrap()).unwrap();
        assert_eq!(
            context
                .repo
                .get_mitigation(id)
                .await
                .unwrap()
                .unwrap()
                .action_params
                .rate_bps,
            rate
        );
    }
    assert_eq!(speaker.adds.load(SeqCst), 2);
}

/// A detector resends on `503`; an operator checks the state after `500`.
fn creation_failure_status(kind: &str) -> StatusCode {
    if kind == "detector" {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

#[tokio::test]
async fn test_creation_insert_failure_sends_no_rpc_and_retry_recovers_original_event() {
    use std::sync::{Arc, atomic::Ordering::SeqCst};
    let context = TestContext::new().await;
    let version: String = sqlx::query_scalar("SELECT version()")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    eprintln!(
        "PostgreSQL: {version}; creation preparation trigger rejects INSERT after readable preflight"
    );
    let speaker = Arc::new(CreationSpeaker::new(context.repo.clone(), 0));
    let state = creation_state(&context, speaker.clone(), false);
    let mut updates = state.ws_broadcast.subscribe();
    let app = prefixd::api::create_test_router(state);
    // Reads and canonical-owner preflight succeed; only the final INSERT fails.
    sqlx::raw_sql("CREATE FUNCTION reject_creation() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'forced creation preparation failure'; END; $$ LANGUAGE plpgsql; CREATE TRIGGER reject_creation BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION reject_creation();")
        .execute(&context.pool).await.unwrap();
    for kind in ["manual", "detector"] {
        let response = app
            .clone()
            .oneshot(creation_request(kind, "203.0.113.10", "failed-prepare"))
            .await
            .unwrap();
        assert_eq!(response.status(), creation_failure_status(kind));
        assert_eq!(speaker.adds.load(SeqCst), 0, "kind={kind}");
        assert_eq!(context.repo.count_active_global().await.unwrap(), 0);
        while let Ok(message) = updates.try_recv() {
            assert!(!matches!(
                message,
                prefixd::ws::WsMessage::MitigationCreated { .. }
            ));
        }
    }
    let original = context
        .repo
        .find_ban_event_by_external_id("creation-test", "failed-prepare")
        .await
        .unwrap()
        .unwrap();
    sqlx::query("DROP TRIGGER reject_creation ON mitigations")
        .execute(&context.pool)
        .await
        .unwrap();
    // Recovery resumes the saved event after the preparation fault is removed.
    let response = app
        .clone()
        .oneshot(creation_request(
            "detector",
            "203.0.113.10",
            "failed-prepare",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let recovered = creation_json(response).await;
    assert_eq!(recovered["event_id"], original.event_id.to_string());
    assert_eq!(speaker.adds.load(SeqCst), 1);
    assert_eq!(context.repo.count_active_global().await.unwrap(), 1);
    let completed = context
        .repo
        .find_ban_event_by_external_id("creation-test", "failed-prepare")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(completed.event_id, original.event_id);
    assert_eq!(completed.outcome.outcome_mitigation_ids.len(), 1);
    let response = app
        .clone()
        .oneshot(creation_request(
            "detector",
            "203.0.113.10",
            "failed-prepare",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(
        speaker.adds.load(SeqCst),
        1,
        "completed retry sends no additional RPC"
    );
    assert_eq!(context.repo.count_active_global().await.unwrap(), 1);
    for (kind, ip) in [("manual", "203.0.113.12"), ("detector", "203.0.113.11")] {
        let response = app
            .clone()
            .oneshot(creation_request(kind, ip, "fresh-prepare"))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if kind == "manual" {
                StatusCode::CREATED
            } else {
                StatusCode::ACCEPTED
            }
        );
        let body = creation_json(response).await;
        assert!(body.get("announcement_outcome").is_none());
        let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            speaker.owners_at_rpc.lock().unwrap().last(),
            Some(&vec![id])
        );
        assert_eq!(
            context
                .repo
                .get_mitigation(id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
    }
}

#[tokio::test]
async fn test_creation_unconfirmed_intent_recovers_and_retires_without_reinjection() {
    use prefixd::scheduler::ReconciliationLoop;
    use std::sync::{Arc, atomic::Ordering::SeqCst};
    let context = TestContext::new().await;
    let speaker = Arc::new(CreationSpeaker::new(context.repo.clone(), 1));
    let state = creation_state(&context, speaker.clone(), false);
    let app = prefixd::api::create_test_router(state.clone());
    for (index, (kind, mode)) in [
        ("manual", 1),
        ("manual", 2),
        ("detector", 1),
        ("detector", 2),
    ]
    .into_iter()
    .enumerate()
    {
        let ip = format!("203.0.113.{}", 40 + index);
        speaker.mode.store(mode, SeqCst);
        let before = speaker.adds.load(SeqCst);
        let deletes_before = speaker.deletes.load(SeqCst);
        let mut updates = state.ws_broadcast.subscribe();
        let response = app
            .clone()
            .oneshot(creation_request(kind, &ip, &format!("uncertain-{index}")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = creation_json(response).await;
        assert_eq!(body["announcement_outcome"], "unconfirmed");
        assert_eq!(
            speaker.deletes.load(SeqCst),
            deletes_before,
            "creation must not compensate by deleting uncertain intent"
        );
        if kind == "detector" {
            let message = tokio::time::timeout(EVENT_WAIT, updates.recv())
                .await
                .unwrap()
                .unwrap();
            let prefixd::ws::WsMessage::MitigationCreated { mitigation } = message else {
                panic!("committed desired intent must produce a created event");
            };
            assert_eq!(mitigation.status, "active");
            assert!(mitigation.announcement_outcome.is_none());
        }

        let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            speaker.owners_at_rpc.lock().unwrap().last(),
            Some(&vec![id])
        );
        let original = context.repo.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(original.status, MitigationStatus::Active);
        assert_eq!(
            speaker.inner.list_active().await.unwrap().len(),
            usize::from(mode == 2)
        );
        let get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/mitigations/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            creation_json(get)
                .await
                .get("announcement_outcome")
                .is_none(),
            "request-local outcome must not become persisted status"
        );
        let duplicate = app
            .clone()
            .oneshot(creation_request("manual", &ip, "ignored"))
            .await
            .unwrap();
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);
        assert_eq!(speaker.adds.load(SeqCst), before + 1);
        let after = context.repo.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(after.expires_at, original.expires_at);
        assert_eq!(after.action_type, original.action_type);
        assert_eq!(
            after.action_params.rate_bps,
            original.action_params.rate_bps
        );
        speaker.mode.store(0, SeqCst);
        let recovered = creation_state(&context, speaker.clone(), false);
        let reconciler = ReconciliationLoop::new(
            recovered.repo.clone(),
            speaker.clone(),
            30,
            false,
            common::authority::fence(),
        )
        .with_app_state(recovered.clone());
        reconciler.reconcile().await.unwrap();
        let repaired = before + 1 + usize::from(mode == 1);
        assert_eq!(speaker.adds.load(SeqCst), repaired);
        assert_eq!(speaker.inner.list_active().await.unwrap().len(), 1);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.adds.load(SeqCst), repaired);
        if mode == 1 {
            let mut expired = context.repo.get_mitigation(id).await.unwrap().unwrap();
            expired.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
            context.repo.update_mitigation(&expired).await.unwrap();
            reconciler.reconcile().await.unwrap();
            assert_eq!(
                context
                    .repo
                    .get_mitigation(id)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                MitigationStatus::Expired
            );
        } else {
            let response = prefixd::api::create_test_router(recovered)
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/v1/mitigations/{id}/withdraw"))
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"reason":"uncertain intent cleanup"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                context
                    .repo
                    .get_mitigation(id)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                MitigationStatus::Withdrawn
            );
        }
        assert!(speaker.inner.list_active().await.unwrap().is_empty());
        let deletes = speaker.deletes.load(SeqCst);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.adds.load(SeqCst), repaired);
        assert_eq!(speaker.deletes.load(SeqCst), deletes);
    }
}

#[tokio::test]
async fn test_creation_persisted_before_rpc_survives_controller_cancellation() {
    use prefixd::scheduler::ReconciliationLoop;
    use std::sync::{Arc, atomic::Ordering::SeqCst};
    let context = TestContext::new().await;
    for (index, kind) in ["manual", "detector"].into_iter().enumerate() {
        let speaker = Arc::new(CreationSpeaker::new(context.repo.clone(), 3));
        let state = creation_state(&context, speaker.clone(), false);
        let app = prefixd::api::create_test_router(state.clone());
        let ip = format!("203.0.113.{}", 60 + index);
        let task = tokio::spawn(async move {
            app.oneshot(creation_request(kind, &ip, "controller-cancel"))
                .await
        });
        tokio::time::timeout(EVENT_WAIT, speaker.entered.notified())
            .await
            .expect("creation reaches the controlled RPC handoff");
        let owners = speaker
            .owners_at_rpc
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap();
        assert_eq!(
            owners.len(),
            1,
            "durable owner must exist before entering the RPC"
        );
        let id = owners[0];
        assert_eq!(
            context
                .repo
                .get_mitigation(id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(speaker.inner.list_active().await.unwrap().is_empty());
        speaker.mode.store(0, SeqCst);
        let reconstructed = creation_state(&context, speaker.clone(), false);
        let reconciler = ReconciliationLoop::new(
            reconstructed.repo.clone(),
            speaker.clone(),
            30,
            false,
            common::authority::fence(),
        )
        .with_app_state(reconstructed.clone());
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.adds.load(SeqCst), 2);
        assert_eq!(speaker.inner.list_active().await.unwrap().len(), 1);
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.adds.load(SeqCst), 2);
        let mut expired = context.repo.get_mitigation(id).await.unwrap().unwrap();
        expired.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        context.repo.update_mitigation(&expired).await.unwrap();
        reconciler.reconcile().await.unwrap();
        assert!(speaker.inner.list_active().await.unwrap().is_empty());
        reconciler.reconcile().await.unwrap();
        assert_eq!(speaker.adds.load(SeqCst), 2);
    }
}

#[tokio::test]
async fn test_creation_batch_accepts_unconfirmed_and_dry_run_keeps_its_contract() {
    use std::sync::{Arc, atomic::Ordering::SeqCst};
    let context = TestContext::new().await;
    let speaker = Arc::new(CreationSpeaker::new(context.repo.clone(), 1));
    let app = prefixd::api::create_test_router(creation_state(&context, speaker.clone(), false));
    let events: Vec<_> = (0..2).map(|index| serde_json::json!({
        "event_id":format!("batch-unconfirmed-{index}"), "timestamp":jiff::Timestamp::now(), "source":"creation-test",
        "victim_ip":format!("203.0.113.{}", 70 + index), "vector":"udp_flood", "pps":50000, "top_dst_ports":[53], "confidence":0.9
    })).collect();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/batch")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({"events":events}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = creation_json(response).await;
    assert_eq!(body["accepted"], 2);
    assert_eq!(body["rejected"], 0);
    for result in body["results"].as_array().unwrap() {
        assert_eq!(result["announcement_outcome"], "unconfirmed");
        assert!(result["mitigation_id"].is_string());
        assert!(result.get("error").is_none());
    }
    let before = speaker.adds.load(SeqCst);
    let dry_app = prefixd::api::create_test_router(creation_state(&context, speaker.clone(), true));
    for (kind, ip) in [("manual", "203.0.113.80"), ("detector", "203.0.113.81")] {
        let response = dry_app
            .clone()
            .oneshot(creation_request(kind, ip, "dry-creation"))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if kind == "manual" {
                StatusCode::CREATED
            } else {
                StatusCode::ACCEPTED
            }
        );
        let body = creation_json(response).await;
        assert!(body.get("announcement_outcome").is_none());
        let id = body["mitigation_id"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            context
                .repo
                .get_mitigation(id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
    }
    assert_eq!(speaker.adds.load(SeqCst), before);
    assert!(speaker.inner.list_active().await.unwrap().is_empty());
}

async fn public_list_page(app: &axum::Router, uri: &str) -> serde_json::Value {
    let response = app
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn audit_filters_and_live_pages_agree_with_mock() {
    use prefixd::db::{MockRepository, RepositoryTrait};
    use prefixd::observability::{ActorType, AuditEntry};
    use serde_json::json;
    use std::sync::Arc;
    use uuid::Uuid;

    let ctx = TestContext::new().await;
    let mock = Arc::new(MockRepository::new());
    let apps = [
        ctx.router().await,
        prefixd::api::create_test_router(
            prefixd::AppState::new(
                common::test_settings(),
                common::test_inventory(),
                common::test_playbooks(),
                mock.clone(),
                Arc::new(prefixd::bgp::MockAnnouncer::new()),
                ".".into(),
            )
            .unwrap(),
        ),
    ];
    let timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
    let operation = Uuid::from_u128(0xabc);
    let insert = async |n: u128| {
        let mut entry = AuditEntry::new(
            ActorType::System,
            None,
            "announce",
            Some("event"),
            Some("other".into()),
            json!({"reason": "private-note"}),
        );
        entry.timestamp = timestamp;
        entry.audit_id = Uuid::from_u128(n);
        if n == 1 || n == 800 {
            entry.action = "create".into();
            entry.target_type = Some("mitigation".into());
            entry.actor_type = ActorType::Operator;
            entry.actor_id = Some("AL%_ice".into());
            entry.details = json!({"victim_ip": "2001:db8::1"});
        }
        if n == 1 || n == 950 {
            entry.target_id = Some("match".into());
            entry.details["operation_id"] = json!(operation);
        }
        ctx.repo.insert_audit(&entry).await.unwrap();
        mock.insert_audit(&entry).await.unwrap();
    };
    for n in 1..=1000 {
        insert(n).await;
    }
    let mut path = "/v1/audit?limit=200".to_owned();
    for page in 0..5 {
        let pg = public_list_page(&apps[0], &path).await;
        assert_eq!(pg, public_list_page(&apps[1], &path).await);
        assert!(pg.get("actions").is_none());
        let ids: Vec<_> = pg["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                Uuid::parse_str(e["audit_id"].as_str().unwrap())
                    .unwrap()
                    .as_u128()
            })
            .collect();
        let top = 1000 - page * 200;
        assert_eq!(ids, (top - 199..=top).rev().collect::<Vec<_>>());
        assert_eq!(pg["has_more"], page < 4);
        if page == 4 {
            assert!(pg["next_cursor"].is_null());
        } else {
            let cursor = pg["next_cursor"].as_str().unwrap();
            assert!(cursor.starts_with("a1."));
            path = format!("/v1/audit?limit=200&cursor={cursor}");
            insert(1001 + page).await;
        }
    }

    for (query, expected) in [
        ("action=create", vec![800, 1]),
        ("actor_type=operator", vec![800, 1]),
        ("actor_id=AL%25_ice", vec![800, 1]),
        ("target_type=mitigation", vec![800, 1]),
        ("target_id=match", vec![950, 1]),
        (
            "operation_id=00000000-0000-0000-0000-000000000ABC",
            vec![950, 1],
        ),
        ("victim_ip=2001:0DB8::1/128", vec![800, 1]),
        ("q=%25_", vec![800, 1]),
        ("q=MaTcH", vec![950, 1]),
        ("q=private-note", vec![]),
        ("action=CREATE", vec![]),
        ("actor_id=al%25_ice", vec![]),
        ("action=create&target_id=match", vec![1]),
        ("actor_type=system&q=match", vec![950]),
        (
            "victim_ip=2001:db8::1&target_id=other&actor_id=AL%25_ice",
            vec![800],
        ),
    ] {
        let path = format!("/v1/audit?include_actions=true&{query}");
        let page = public_list_page(&apps[0], &path).await;
        assert_eq!(page, public_list_page(&apps[1], &path).await, "{query}");
        assert_eq!(page["actions"], json!(["announce", "create"]));
        let ids: Vec<_> = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                Uuid::parse_str(e["audit_id"].as_str().unwrap())
                    .unwrap()
                    .as_u128()
            })
            .collect();
        assert_eq!(ids, expected, "{query}");
        assert_eq!(page["has_more"], false);
    }
}

#[tokio::test]
async fn audit_filters_follow_mitigation_history_without_changing_details() {
    use prefixd::db::{MockRepository, RepositoryTrait};
    use prefixd::observability::{ActorType, AuditEntry};
    use serde_json::json;
    use std::sync::Arc;

    let ctx = TestContext::new().await;
    let mock = Arc::new(MockRepository::new());
    let mock_app = prefixd::api::create_test_router(
        prefixd::AppState::new(
            common::test_settings(),
            common::test_inventory(),
            common::test_playbooks(),
            mock.clone(),
            Arc::new(prefixd::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap(),
    );
    let pg = ctx.router().await;
    let at = "2026-12-01T00:00:00Z".parse().unwrap();
    let actions = [
        "ingest",
        "create",
        "announce",
        "extend",
        "escalate",
        "unban_deferred",
        "unban_deferral_cleared",
        "withdraw",
        "expire",
    ];
    for (network, address) in [
        ("203.0.113.10/32", "203.0.113.10"),
        ("2001:db8::/64", "2001:db8::/64"),
        // Migration 023 preserves the original spellings in history.
        ("2001:db8:113::10/128", "2001:0db8:0113::0010"),
        ("203.0.113.11/32", "::ffff:203.0.113.11"),
    ] {
        let mut rule =
            inventory_mitigation(network, "another-pop", at, MitigationStatus::Withdrawn);
        rule.victim_ip = address.into();
        ctx.repo.insert_mitigation(&rule).await.unwrap();
        mock.insert_mitigation(&rule).await.unwrap();
        let target = rule.mitigation_id.to_string();
        for action in actions.into_iter().chain(["unrelated"]) {
            let mut entry = AuditEntry::new(
                ActorType::Operator,
                Some("alice".into()),
                action,
                Some(if matches!(action, "ingest" | "unrelated") {
                    "event"
                } else {
                    "mitigation"
                }),
                Some(target.clone()),
                if matches!(action, "create" | "ingest") {
                    json!({"victim_ip":address})
                } else {
                    json!({})
                },
            );
            entry.timestamp = at;
            ctx.repo.insert_audit(&entry).await.unwrap();
            mock.insert_audit(&entry).await.unwrap();
        }
        for key in ["q", "victim_ip"] {
            let mut found = Vec::new();
            let base = format!("/v1/audit?limit=3&{key}={network}");
            let mut path = base.clone();
            for _ in 0..3 {
                let page = public_list_page(&pg, &path).await;
                assert_eq!(page, public_list_page(&mock_app, &path).await);
                for e in page["entries"].as_array().unwrap() {
                    assert_eq!(e["victim_ip"], address);
                    assert_eq!(e["actor_id"], "alice");
                    if e["action"] == "create" || e["action"] == "ingest" {
                        assert_eq!(e["details"]["victim_ip"], address);
                    } else {
                        assert_eq!(e["details"], json!({}));
                    }
                    found.push(e["action"].as_str().unwrap().to_owned());
                }
                if !page["has_more"].as_bool().unwrap() {
                    break;
                }
                path = format!("{base}&cursor={}", page["next_cursor"].as_str().unwrap());
            }
            found.sort();
            let mut expected = actions;
            expected.sort();
            assert_eq!(found, expected);
        }
        let page = public_list_page(&pg, &format!("/v1/audit?target_id={target}")).await;
        for e in page["entries"].as_array().unwrap() {
            assert_eq!(
                e.get("victim_ip"),
                Some(&if e["action"] == "unrelated" {
                    json!(null)
                } else {
                    json!(address)
                })
            );
        }
    }
}

async fn blocked_audit_searches(
    ctx: &TestContext,
    count: usize,
) -> (
    axum::Router,
    sqlx::Transaction<'static, sqlx::Postgres>,
    tokio::task::JoinSet<axum::response::Response>,
) {
    use std::sync::Arc;
    use tokio::time::timeout;
    let state = prefixd::AppState::with_pool(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
        Some(ctx.pool.clone()),
    )
    .unwrap();
    let app = prefixd::api::create_test_router(state);
    // Only scans on the search pool wait. The view remains insertable by intake.
    sqlx::raw_sql(
        r#"
        ALTER TABLE audit_log RENAME TO audit_rows;
        INSERT INTO audit_rows (audit_id,timestamp,actor_type,action,target_type,target_id,details_json)
        VALUES (gen_random_uuid(), now(), 'system', 'hold', 'mitigation', 'rule', '{}'),
               (gen_random_uuid(), now() - interval '1 second', 'system', 'extend', 'mitigation', 'rule', '{}');
        CREATE FUNCTION hold_search() RETURNS boolean LANGUAGE plpgsql AS $$
        BEGIN
          IF current_setting('application_name') = 'prefixd-audit' THEN
            PERFORM pg_advisory_xact_lock_shared(101);
          END IF;
          RETURN true;
        END $$;
        CREATE VIEW audit_log AS SELECT * FROM audit_rows WHERE hold_search();
    "#,
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
    let mut lock = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(101)")
        .execute(&mut *lock)
        .await
        .unwrap();
    let mut searches = tokio::task::JoinSet::new();
    for _ in 0..count {
        let app = app.clone();
        searches.spawn(async move {
            app.oneshot(
                Request::get("/v1/audit?q=hold")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        });
    }
    timeout(EVENT_WAIT, async {
        loop {
            let blocked: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                WHERE datname = current_database() AND application_name = 'prefixd-audit'
                AND wait_event_type = 'Lock' AND wait_event = 'advisory'",
            )
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
            if blocked == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("two searches reached the database lock");
    (app, lock, searches)
}

#[tokio::test]
async fn audit_filters_target_trail_bypasses_both_busy_slots() {
    let ctx = TestContext::new().await;
    let (app, lock, mut searches) = blocked_audit_searches(&ctx, 2).await;
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let path = "/v1/audit?target_type=mitigation&target_id=rule&limit=1";
        let first = public_list_page(&app, path).await;
        assert_eq!(first["entries"][0]["action"], "hold");
        let cursor = first["next_cursor"].as_str().unwrap();
        let last = public_list_page(&app, &format!("{path}&cursor={cursor}")).await;
        assert_eq!(last["entries"][0]["action"], "extend");
        assert_eq!(last["has_more"], false);
    })
    .await
    .expect("an indexed trail must not wait behind searches");
    assert!(searches.try_join_next().is_none());
    lock.rollback().await.unwrap();
    searches.shutdown().await;
}

#[tokio::test]
async fn audit_filters_third_search_waits_for_a_slot() {
    let ctx = TestContext::new().await;
    let (app, lock, mut searches) = blocked_audit_searches(&ctx, 2).await;
    let mut third = Box::pin(public_list_page(&app, "/v1/audit?target_type=mitigation"));
    assert!(futures_util::poll!(&mut third).is_pending());
    lock.rollback().await.unwrap();
    let page = tokio::time::timeout(EVENT_WAIT, third).await.unwrap();
    assert_eq!(page["count"], 2);
    while let Some(response) = searches.join_next().await {
        assert_eq!(response.unwrap().status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn audit_filters_twenty_slow_searches_share_deadline_without_delaying_bans() {
    use tokio::time::{Duration, Instant, timeout, timeout_at};
    let ctx = TestContext::new().await;
    let (app, lock, mut searches) = blocked_audit_searches(&ctx, 20).await;
    let intake = Instant::now();
    timeout(Duration::from_secs(2), async {
        for host in [10, 11] {
            let event = serde_json::json!({"timestamp":"2026-01-17T10:00:00Z", "source":"integration_test",
                "victim_ip": format!("203.0.113.{host}"), "vector":"udp_flood",
                "bps":500000000, "pps":100000, "top_dst_ports":[53], "confidence":0.95});
            let response = app.clone().oneshot(Request::post("/v1/events").header("content-type","application/json")
                .body(Body::from(event.to_string())).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED);
        }
        let page = public_list_page(&app, "/v1/audit").await;
        assert_eq!(page["entries"].as_array().unwrap().iter().filter(|e| e["action"] == "create").count(), 2);
    }).await.expect("both bans and the plain first page finish while searches wait");
    println!("two accepted bans and first page: {:?}", intake.elapsed());
    assert!(searches.try_join_next().is_none());
    assert_eq!(searches.len(), 20);
    timeout_at(intake + Duration::from_secs(6), async {
        while let Some(result) = searches.join_next().await {
            let response = result.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert!(
                std::str::from_utf8(&bytes)
                    .unwrap()
                    .contains("Narrow the time range")
            );
        }
    })
    .await
    .expect("queueing must not restart the five-second deadline");
    println!("searches finished after {:?}", intake.elapsed());
    lock.rollback().await.unwrap();
    assert_eq!(public_list_page(&app, "/v1/audit?q=hold").await["count"], 1);
}

#[tokio::test]
async fn test_public_list_cursors_are_complete_filtered_and_strict() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use jiff::{SignedDuration, Timestamp};
    use std::collections::BTreeSet;
    use uuid::Uuid;

    let ctx = TestContext::new().await;
    let app = ctx.router().await;
    let endpoints = [
        ("events", "events", "event_id", "e1."),
        ("audit", "entries", "audit_id", "a1."),
        ("signal-groups", "groups", "group_id", "s1."),
    ];
    for (endpoint, _, _, _) in endpoints {
        let empty = public_list_page(&app, &format!("/v1/{endpoint}?limit=2")).await;
        assert_eq!(empty["count"], 0);
        assert_eq!(empty["has_more"], false);
        assert!(empty["next_cursor"].is_null());
    }

    let timestamp: Timestamp = "2026-10-18T12:00:00.123456Z".parse().unwrap();
    // Seven ties, two eligible neighboring timestamps, and independent date/status/vector exclusions.
    for id in [7_u128, 1, 8, 5, 9, 2, 6, 3, 4, 10, 11, 12, 13] {
        let position = match id {
            8 => timestamp + SignedDuration::from_micros(1),
            9 => timestamp - SignedDuration::from_micros(1),
            10 => timestamp - SignedDuration::from_secs(2),
            11 => timestamp + SignedDuration::from_secs(2),
            13 => timestamp - SignedDuration::from_millis(500),
            _ => timestamp,
        };
        if id <= 11 {
            sqlx::query("INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip, vector) VALUES ($1, 'cursor', $2, $2, '203.0.113.10', 'udp_flood')")
                .bind(Uuid::from_u128(id)).bind(position.to_sqlx()).execute(&ctx.pool).await.unwrap();
            sqlx::query("INSERT INTO audit_log (audit_id, timestamp, actor_type, action, details_json) VALUES ($1, $2, 'system', 'cursor', '{}')")
                .bind(Uuid::from_u128(id)).bind(position.to_sqlx()).execute(&ctx.pool).await.unwrap();
        }
        sqlx::query("INSERT INTO signal_groups (group_id, victim_ip, vector, created_at, window_expires_at, status) VALUES ($1, $2, $3, $4, $4 + interval '1 hour', $5)")
            .bind(Uuid::from_u128(id)).bind(format!("203.0.113.{id}"))
            .bind(if id == 12 { "syn_flood" } else { "udp_flood" }).bind(position.to_sqlx())
            .bind(if id == 13 { "expired" } else { "open" })
            .execute(&ctx.pool).await.unwrap();
    }
    let start = (timestamp - SignedDuration::from_secs(1)).to_string();
    let end = (timestamp + SignedDuration::from_secs(2)).to_string();
    for (endpoint, rows_key, id_key, prefix) in endpoints {
        let filters = if endpoint == "signal-groups" {
            format!("start={start}&end={end}&status=open&vector=udp_flood")
        } else {
            format!("start={start}&end={end}")
        };
        let mut cursor = None;
        let mut ordered = Vec::new();
        let mut unique = BTreeSet::new();
        for expected_count in [2, 2, 2, 2, 1] {
            let mut uri = format!("/v1/{endpoint}?limit=2&{filters}");
            if let Some(value) = &cursor {
                uri.push_str(&format!("&cursor={value}"));
            }
            let json = public_list_page(&app, &uri).await;
            assert_eq!(json["count"], expected_count, "{endpoint}");
            for row in json[rows_key].as_array().unwrap() {
                let id = Uuid::parse_str(row[id_key].as_str().unwrap()).unwrap();
                assert!(unique.insert(id), "duplicate {endpoint} row across pages");
                ordered.push(id);
            }
            cursor = json["next_cursor"].as_str().map(str::to_owned);
            assert_eq!(json["has_more"], cursor.is_some());
            if let Some(value) = &cursor {
                assert!(value.starts_with(prefix));
                assert!(value.len() <= 128);
            }
        }
        let expected = [8, 7, 6, 5, 4, 3, 2, 1, 9].map(Uuid::from_u128);
        assert_eq!(ordered, expected, "{endpoint} tuple order");
        assert_eq!(unique, expected.into_iter().collect());
        assert!(cursor.is_none());
        let terminal = format!(
            "{prefix}{}",
            URL_SAFE_NO_PAD.encode(format!("{start}\n{}", Uuid::nil()))
        );
        let empty = public_list_page(
            &app,
            &format!("/v1/{endpoint}?limit=2&{filters}&cursor={terminal}"),
        )
        .await;
        assert_eq!(empty["count"], 0);
        assert_eq!(empty["has_more"], false);
        assert!(empty["next_cursor"].is_null());
    }

    // Each date-excluded row would otherwise fall inside its own requested page.
    // Event JSONB exceeds serde_json's existing nesting limit; no schema constraints are changed.
    // Unknown group status is tested without a status filter so it is SQL-eligible.
    let corruptions = [
        (
            "events",
            "UPDATE events SET raw_details = (repeat('[', 130) || '0' || repeat(']', 130))::jsonb WHERE event_id = $1",
            "UPDATE events SET raw_details = NULL WHERE event_id = $1",
            "",
        ),
        (
            "audit",
            "UPDATE audit_log SET actor_type = 'invalid' WHERE audit_id = $1",
            "UPDATE audit_log SET actor_type = 'system' WHERE audit_id = $1",
            "",
        ),
        (
            "audit",
            "UPDATE audit_log SET schema_version = -1 WHERE audit_id = $1",
            "UPDATE audit_log SET schema_version = 1 WHERE audit_id = $1",
            "",
        ),
        (
            "audit",
            "UPDATE audit_log SET details_json = '{' WHERE audit_id = $1",
            "UPDATE audit_log SET details_json = '{}' WHERE audit_id = $1",
            "",
        ),
        (
            "signal-groups",
            "UPDATE signal_groups SET status = 'invalid' WHERE group_id = $1",
            "UPDATE signal_groups SET status = 'open' WHERE group_id = $1",
            "&vector=udp_flood",
        ),
        (
            "signal-groups",
            "UPDATE signal_groups SET primary_dimensions = '{\"customer_ids\":7}'::jsonb WHERE group_id = $1",
            "UPDATE signal_groups SET primary_dimensions = '{}'::jsonb WHERE group_id = $1",
            "&status=open&vector=udp_flood",
        ),
    ];
    for (endpoint, corrupt, restore, suffix) in corruptions {
        let ids = if corrupt.contains("SET primary_dimensions") {
            vec![8_u128, 6, 10, 12, 13]
        } else {
            vec![8_u128, 6, 10]
        };
        for id in ids {
            sqlx::query(corrupt)
                .bind(Uuid::from_u128(id))
                .execute(&ctx.pool)
                .await
                .unwrap();
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/v1/{endpoint}?limit=2&start={start}&end={end}{suffix}"
                        ))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                if id >= 10 {
                    StatusCode::OK
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                },
                "{endpoint} corrupt id {id}: {corrupt}"
            );
            if id >= 10 {
                // Removing only the applicable exclusion makes the same corrupt row fail.
                let included_uri = match id {
                    10 => format!("/v1/{endpoint}?limit=100&end={end}{suffix}"),
                    12 => format!("/v1/{endpoint}?limit=100&start={start}&end={end}&status=open"),
                    13 => {
                        format!("/v1/{endpoint}?limit=100&start={start}&end={end}&vector=udp_flood")
                    }
                    _ => unreachable!(),
                };
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri(included_uri)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            }
            sqlx::query(restore)
                .bind(Uuid::from_u128(id))
                .execute(&ctx.pool)
                .await
                .unwrap();
            public_list_page(
                &app,
                &format!("/v1/{endpoint}?limit=2&start={start}&end={end}{suffix}"),
            )
            .await;
        }
    }
}

#[tokio::test]
async fn test_public_list_cursors_reject_invalid_input() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let ctx = TestContext::new().await;
    let app = ctx.router().await;
    let timestamp = "2026-10-18T12:00:00Z";
    let id = "00000000-0000-0000-0000-000000000001";
    let encode = |value: &str| URL_SAFE_NO_PAD.encode(value.as_bytes());
    for (endpoint, prefix, kind) in [
        ("events", "e1.", "event"),
        ("audit", "a1.", "audit"),
        ("signal-groups", "s1.", "signal-group"),
    ] {
        let valid = encode(&format!("{timestamp}\n{id}"));
        let boundary = format!(
            "{prefix}{}",
            encode(&format!("{timestamp}[{}]\n{id}", "A".repeat(34)))
        );
        let oversized = format!(
            "{prefix}{}",
            encode(&format!("{timestamp}[{}]\n{id}", "A".repeat(35)))
        );
        assert_eq!(boundary.len(), 127);
        assert_eq!(oversized.len(), 129);
        public_list_page(&app, &format!("/v1/{endpoint}?cursor={boundary}")).await;
        let mut values = vec![
            String::new(),
            "garbage".into(),
            prefix.into(),
            format!("{prefix}!"),
            format!("{prefix}_w"),
            encode(timestamp),
            format!("{}2.{valid}", &prefix[..1]),
            format!("{prefix}{}", encode(timestamp)),
            format!("{prefix}{}", encode(&format!("bad-date\n{id}"))),
            format!("{prefix}{}", encode(&format!("{timestamp}\nbad-uuid"))),
            format!("{prefix}{}", encode(&format!("{timestamp}\n{id}\nextra"))),
            format!("{prefix}{valid}="),
            format!("{prefix}{valid}%0A"),
            format!("{prefix}{}", "A".repeat(125)),
            format!("{prefix}{}", "A".repeat(126)),
            format!("{prefix}%C3%A9"),
            oversized,
        ];
        for wrong in ["m1.", "e1.", "a1.", "s1."] {
            if wrong != prefix {
                values.push(format!("{wrong}{valid}"));
            }
        }
        // Alter unused trailing bits while leaving the decoded payload otherwise unchanged.
        let mut trailing = encode(&format!("2026-10-18T12:00:00+00:00\n{id}")).into_bytes();
        assert_eq!(trailing.last(), Some(&b'E'));
        *trailing.last_mut().unwrap() = b'F';
        values.push(format!("{prefix}{}", String::from_utf8(trailing).unwrap()));
        for value in values {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/v1/{endpoint}?cursor={value}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{endpoint}: {value:?}"
            );
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(
                json["error"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("invalid {kind} cursor"))
            );
            assert!(
                json["error"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("fresh {kind} listing"))
            );
        }
    }
}

#[tokio::test]
async fn test_signal_group_reads_propagate_corrupt_dimensions() {
    use prefixd::correlation::engine::{CorrelationEngine, EventDimensions};

    let ctx = TestContext::new().await;
    let group = CorrelationEngine::create_group("203.0.113.10", "udp_flood", 3600);
    ctx.repo.insert_signal_group(&group, None).await.unwrap();
    sqlx::query("UPDATE signal_groups SET primary_dimensions = 'null'::jsonb WHERE group_id = $1")
        .bind(group.group_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert!(ctx.repo.get_signal_group(group.group_id).await.is_err());
    assert!(
        ctx.repo
            .find_open_group(&group.victim_ip, &group.vector)
            .await
            .is_err()
    );
    assert!(ctx.repo.list_open_signal_groups().await.is_err());
    // SQL-selected candidates must decode before dimension matching, even if the probe is empty.
    assert!(
        ctx.repo
            .find_open_groups_by_dimensions(&None, &EventDimensions::default())
            .await
            .is_err()
    );
    // Joining a group must not manufacture dimensions.
    assert!(ctx.repo.insert_signal_group(&group, None).await.is_err());
    sqlx::query("UPDATE signal_groups SET window_expires_at = NOW() - interval '1 second' WHERE group_id = $1")
        .bind(group.group_id).execute(&ctx.pool).await.unwrap();
    assert!(ctx.repo.expire_signal_groups().await.is_err());
    sqlx::query("UPDATE signal_groups SET primary_dimensions = '{}'::jsonb WHERE group_id = $1")
        .bind(group.group_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(ctx.repo.count_open_groups().await.unwrap(), 1);
    ctx.repo.expire_signal_groups().await.unwrap();
    assert_eq!(ctx.repo.count_open_groups().await.unwrap(), 0);
}

async fn quota_state(
    context: &TestContext,
    pop: &str,
    quotas: prefixd::config::QuotasConfig,
) -> (
    std::sync::Arc<prefixd::AppState>,
    std::sync::Arc<CreationSpeaker>,
) {
    quota_state_in(
        context,
        pop,
        quotas,
        prefixd::config::OperationMode::Enforced,
    )
    .await
}

async fn quota_state_in(
    context: &TestContext,
    pop: &str,
    quotas: prefixd::config::QuotasConfig,
    mode: prefixd::config::OperationMode,
) -> (
    std::sync::Arc<prefixd::AppState>,
    std::sync::Arc<CreationSpeaker>,
) {
    let mut settings = context.state.settings.clone();
    settings.pop = pop.into();
    settings.quotas = quotas;
    settings.mode = mode;
    settings.bgp.mode = prefixd::config::BgpMode::Gobgp;
    settings.bgp.gobgp_grpc = format!("http://{pop}.example:50051");
    let binding = context
        .repo
        .register_speaker_target(
            pop,
            &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
            false,
        )
        .await
        .unwrap();
    let mut speaker = CreationSpeaker::new(context.repo.clone(), 0);
    speaker.pop = pop.into();
    speaker.backend = "gobgp";
    let speaker = std::sync::Arc::new(speaker);
    let state = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        context.repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap()
    .with_speaker_binding(binding)
    .unwrap();
    (state, speaker)
}

// Observe actual lock waiters. The admission namespace is production's fixed pair;
// the insert gate is fixture-owned and never used by production.
async fn wait_quota_lock(pool: &sqlx::PgPool, admission: bool, waiters: i64) {
    let (class, object) = if admission {
        (1886545528_i64, 1903522164_i64)
    } else {
        (7355, 2362)
    };
    tokio::time::timeout(EVENT_WAIT, async {
        loop {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pg_locks WHERE locktype = 'advisory' AND classid::bigint = $1 AND objid::bigint = $2 AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())")
                .bind(class).bind(object).fetch_one(pool).await.unwrap();
            if count == waiters { break; }
            tokio::task::yield_now().await;
        }
    }).await.expect("requests must reach the observed quota/insert lock before release");
}

// These exact counter deltas need a process-local registry, independent of parallel tests.
async fn quota_metrics_child(test_name: &str) -> Option<String> {
    const CHILD: &str = "PREFIXD_QUOTA_METRICS_CHILD";
    let completion = format!("prefixd-quota-metrics-completed:{test_name}");
    if std::env::var(CHILD).ok().as_deref() == Some(test_name) {
        return Some(completion);
    }
    // The child starts its own PostgreSQL server and may run several scenarios.
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(300),
        tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--test-threads=1", "--nocapture"])
            .env(CHILD, test_name)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("quota metrics child exceeded five minutes")
    .expect("quota metrics child output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "quota metrics child failed ({:?})\n{stdout}\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.lines().any(|line| line == completion),
        "quota metrics child must run the selected test to completion"
    );
    None
}

#[tokio::test]
async fn test_shared_quota_http_serializes_two_pop_admissions() {
    use prefixd::observability::metrics::{EVENTS_REJECTED, GUARDRAIL_REJECTIONS};
    use std::sync::atomic::Ordering::SeqCst;
    let Some(completion) =
        quota_metrics_child("test_shared_quota_http_serializes_two_pop_admissions").await
    else {
        return;
    };
    for quota in ["global", "customer"] {
        for (first_kind, second_kind, first_status) in [
            ("manual", "detector", StatusCode::CREATED),
            ("detector", "manual", StatusCode::ACCEPTED),
        ] {
            let context = TestContext::new().await;
            let mut quotas = common::test_settings().quotas;
            if quota == "global" {
                quotas.max_active_global = 1;
            } else {
                quotas.max_active_per_customer = 1;
            }
            let (a, speaker_a) = quota_state(&context, "quota-a", quotas.clone()).await;
            let (b, speaker_b) = quota_state(&context, "quota-b", quotas).await;
            let app_a = prefixd::api::create_test_router(a);
            let app_b = prefixd::api::create_test_router(b);
            let guardrails = GUARDRAIL_REJECTIONS.with_label_values(&["QuotaExceeded"]);
            let rejected_events =
                EVENTS_REJECTED.with_label_values(&["creation-test", "guardrail"]);
            let before = (guardrails.get(), rejected_events.get());
            sqlx::raw_sql("CREATE FUNCTION gate_quota_insert() RETURNS trigger AS $$ BEGIN PERFORM pg_advisory_xact_lock(7355, 2362); RETURN NEW; END; $$ LANGUAGE plpgsql; CREATE TRIGGER gate_quota_insert BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION gate_quota_insert();")
            .execute(&context.pool).await.unwrap();
            let mut gate = context.pool.begin().await.unwrap();
            sqlx::query("SELECT pg_advisory_xact_lock(7355, 2362)")
                .execute(&mut *gate)
                .await
                .unwrap();
            let rejected = common::postgres_server::with_frozen_client(async {
                let first = tokio::spawn(async move {
                    app_a
                        .oneshot(creation_request(first_kind, "203.0.113.10", "quota-a"))
                        .await
                        .unwrap()
                });
                wait_quota_lock(&context.pool, false, 1).await;
                let second = tokio::spawn(async move {
                    app_b
                        .oneshot(creation_request(second_kind, "203.0.113.11", "quota-b"))
                        .await
                        .unwrap()
                });
                // The first request holds admission through INSERT; the second has completed
                // readable preflight and is waiting for its fresh authoritative counts.
                wait_quota_lock(&context.pool, true, 1).await;
                assert_eq!(speaker_a.adds.load(SeqCst) + speaker_b.adds.load(SeqCst), 0);
                assert_eq!(
                    (guardrails.get(), rejected_events.get()),
                    before,
                    "both requests passed preflight without rejection"
                );
                gate.commit().await.unwrap();
                assert_eq!(first.await.unwrap().status(), first_status);
                second.await.unwrap()
            })
            .await;
            assert_eq!(rejected.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert!(creation_json(rejected).await.to_string().contains(quota));
            assert_eq!(context.repo.count_active_global().await.unwrap(), 1);
            assert_eq!(speaker_a.adds.load(SeqCst), 1);
            assert_eq!(speaker_b.adds.load(SeqCst), 0);
            assert_eq!(speaker_a.owners_at_rpc.lock().unwrap()[0].len(), 1);
            assert_eq!(
                guardrails.get(),
                before.0 + 1.0,
                "quota={quota}, loser={second_kind}"
            );
            assert_eq!(
                rejected_events.get(),
                before.1 + if second_kind == "detector" { 1.0 } else { 0.0 },
                "only a rejected detector request increments the event counter"
            );
        }
    }
    println!("\n{completion}");
}

#[tokio::test]
async fn test_shared_quota_sequential_and_same_controller_controls() {
    use std::sync::atomic::Ordering::SeqCst;
    let context = TestContext::new().await;
    let mut quotas = common::test_settings().quotas;
    quotas.max_active_global = 1;
    let (state, speaker) = quota_state(&context, "quota-control", quotas).await;
    let app = prefixd::api::create_test_router(state);
    let first = app
        .clone()
        .oneshot(creation_request("manual", "203.0.113.10", "first"));
    let second = app
        .clone()
        .oneshot(creation_request("manual", "203.0.113.11", "second"));
    let (first, second) = tokio::join!(first, second);
    let first = first.unwrap();
    let winning_ip = if first.status() == StatusCode::CREATED {
        "203.0.113.10"
    } else {
        "203.0.113.11"
    };
    let mut statuses = [first.status().as_u16(), second.unwrap().status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [201, 422]);
    let response = app
        .clone()
        .oneshot(creation_request("detector", "203.0.113.12", "third"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let extended = app
        .oneshot(creation_request(
            "detector",
            winning_ip,
            "extend-at-capacity",
        ))
        .await
        .unwrap();
    assert_eq!(extended.status(), StatusCode::ACCEPTED);
    assert_eq!(creation_json(extended).await["status"], "extended");
    assert_eq!(context.repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.adds.load(SeqCst), 1);
}

fn fixture_actor() -> prefixd::observability::CreationActor {
    prefixd::observability::CreationActor::Operator("fixture".into())
}

fn assert_quota_error(result: prefixd::error::Result<()>, kind: &str, current: u32, max: u32) {
    match result.unwrap_err() {
        prefixd::error::PrefixdError::GuardrailViolation(
            prefixd::error::GuardrailError::QuotaExceeded {
                quota_type,
                current: observed,
                max: limit,
            },
        ) => assert_eq!((quota_type.as_str(), observed, limit), (kind, current, max)),
        error => panic!("expected quota error, got {error}"),
    }
}

#[tokio::test]
async fn test_blackhole_global_quota_serializes_across_pop_admissions() {
    use prefixd::domain::ActionType;
    let context = TestContext::new().await;
    let mut quotas = common::test_settings().quotas;
    quotas.max_active_per_customer = 0;
    quotas.max_active_per_pop = 0;
    quotas.max_active_global = 0;
    let mut blackhole = common::test_settings().blackhole;
    blackhole.max_active_global = 1;
    let candidate = |prefix: &str, pop: &str| {
        let mut m = inventory_mitigation(
            prefix,
            pop,
            jiff::Timestamp::now(),
            MitigationStatus::Active,
        );
        m.action_type = ActionType::Blackhole;
        m.match_criteria.protocol = None;
        m.match_criteria.dst_ports.clear();
        m.scope_hash = m.match_criteria.scope_hash_for(ActionType::Blackhole);
        m
    };
    sqlx::raw_sql("CREATE FUNCTION gate_blackhole_insert() RETURNS trigger AS $$ BEGIN PERFORM pg_advisory_xact_lock(7355, 2362); RETURN NEW; END; $$ LANGUAGE plpgsql; CREATE TRIGGER gate_blackhole_insert BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION gate_blackhole_insert();")
        .execute(&context.pool).await.unwrap();
    let mut gate = context.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(7355, 2362)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let spawn = |m| {
        let repo = context.repo.clone();
        let quotas = quotas.clone();
        let blackhole = blackhole.clone();
        tokio::spawn(async move {
            repo.admit_mitigation(&m, &quotas, &blackhole, &fixture_actor(), None)
                .await
        })
    };
    let first = spawn(candidate("203.0.113.10/32", "blackhole-a"));
    wait_quota_lock(&context.pool, false, 1).await;
    let second = spawn(candidate("203.0.113.11/32", "blackhole-b"));
    wait_quota_lock(&context.pool, true, 1).await;
    gate.commit().await.unwrap();
    first.await.unwrap().unwrap();
    assert_quota_error(second.await.unwrap(), "blackhole_global", 1, 1);
    assert_eq!(context.repo.count_active_global().await.unwrap(), 1);
    assert_eq!(
        context.repo.count_active_flowspec_global().await.unwrap(),
        0
    );
    // Independent POPs share the cap; withdrawing the first row releases it.
    let admitted = context
        .repo
        .active_mitigations_for_pop("blackhole-a")
        .await
        .unwrap();
    let mut admitted = admitted[0].clone();
    admitted.withdraw(Some("release blackhole slot".into()));
    context.repo.update_mitigation(&admitted).await.unwrap();
    context
        .repo
        .admit_mitigation(
            &candidate("203.0.113.11/32", "blackhole-b"),
            &quotas,
            &blackhole,
            &fixture_actor(),
            None,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn test_quota_families_postgres_mock_separate_capacity_and_blackhole_caps() {
    use prefixd::domain::ActionType;
    let context = TestContext::new().await;
    for (quota, per_pop, global) in [("blackhole_pop", 1, 5), ("blackhole_global", 5, 1)] {
        sqlx::query("DELETE FROM mitigations")
            .execute(&context.pool)
            .await
            .unwrap();
        let mock: std::sync::Arc<dyn prefixd::db::RepositoryTrait> =
            std::sync::Arc::new(prefixd::db::MockRepository::new());
        for repo in [&context.repo, &mock] {
            let mut quotas = common::test_settings().quotas;
            quotas.max_active_per_customer = 1;
            quotas.max_active_per_pop = 1;
            quotas.max_active_global = 1;
            let mut blackhole = common::test_settings().blackhole;
            blackhole.max_active_per_pop = per_pop;
            blackhole.max_active_global = global;
            let mut flowspec = inventory_mitigation(
                "203.0.113.10/32",
                "quota-a",
                jiff::Timestamp::now(),
                MitigationStatus::Active,
            );
            flowspec.customer_id = Some("customer-a".into());
            repo.admit_mitigation(&flowspec, &quotas, &blackhole, &fixture_actor(), None)
                .await
                .unwrap();
            let mut host = inventory_mitigation(
                "203.0.113.11/32",
                "quota-a",
                jiff::Timestamp::now(),
                MitigationStatus::Active,
            );
            host.customer_id = flowspec.customer_id.clone();
            host.action_type = ActionType::Blackhole;
            host.match_criteria.protocol = None;
            host.match_criteria.dst_ports.clear();
            host.scope_hash = host.match_criteria.scope_hash_for(ActionType::Blackhole);
            // This used to fail at the full FlowSpec customer quota.
            repo.admit_mitigation(&host, &quotas, &blackhole, &fixture_actor(), None)
                .await
                .unwrap();
            assert_eq!(repo.count_active_global().await.unwrap(), 2);
            assert_eq!(
                repo.count_active_flowspec_by_customer("customer-a")
                    .await
                    .unwrap(),
                1
            );
            assert_eq!(
                repo.count_active_flowspec_by_pop("quota-a").await.unwrap(),
                1
            );
            assert_eq!(repo.count_active_flowspec_global().await.unwrap(), 1);
            // Negative controls: each family's own cap still refuses another row.
            let mut second = host.clone();
            second.mitigation_id = uuid::Uuid::new_v4();
            second.victim_ip = "203.0.113.12".into();
            second.match_criteria.dst_prefix = "203.0.113.12/32".into();
            second.scope_hash = second.match_criteria.scope_hash_for(ActionType::Blackhole);
            assert_quota_error(
                repo.admit_mitigation(&second, &quotas, &blackhole, &fixture_actor(), None)
                    .await,
                quota,
                1,
                1,
            );
            second.action_type = ActionType::Discard;
            second.match_criteria.protocol = Some(17);
            second.scope_hash = second.match_criteria.scope_hash_for(ActionType::Discard);
            assert_quota_error(
                repo.admit_mitigation(&second, &quotas, &blackhole, &fixture_actor(), None)
                    .await,
                "customer",
                1,
                1,
            );
            flowspec.withdraw(Some("release FlowSpec slot".into()));
            repo.update_mitigation(&flowspec).await.unwrap();
            // A full blackhole budget does not consume the freed FlowSpec slot.
            repo.admit_mitigation(&second, &quotas, &blackhole, &fixture_actor(), None)
                .await
                .unwrap();
            assert_eq!(repo.count_active_flowspec_global().await.unwrap(), 1);
            host.withdraw(Some("release blackhole slot".into()));
            repo.update_mitigation(&host).await.unwrap();
            // The minute-rate remains shared even with independent active quotas.
            quotas.max_new_per_minute = 3;
            second.mitigation_id = uuid::Uuid::new_v4();
            second.action_type = ActionType::Blackhole;
            second.match_criteria.protocol = None;
            second.scope_hash = second.match_criteria.scope_hash_for(ActionType::Blackhole);
            assert_rate_error(
                repo.admit_mitigation(&second, &quotas, &blackhole, &fixture_actor(), None)
                    .await,
                3,
                3,
            );
        }
    }
}

#[tokio::test]
async fn test_shared_quota_postgres_mock_status_threshold_and_scope_parity() {
    let context = TestContext::new().await;
    for status in [
        MitigationStatus::Pending,
        MitigationStatus::Active,
        MitigationStatus::Escalated,
        MitigationStatus::Expired,
        MitigationStatus::Withdrawn,
        MitigationStatus::Rejected,
    ] {
        sqlx::query("DELETE FROM mitigations")
            .execute(&context.pool)
            .await
            .unwrap();
        let mock: std::sync::Arc<dyn prefixd::db::RepositoryTrait> =
            std::sync::Arc::new(prefixd::db::MockRepository::new());
        for repo in [&context.repo, &mock] {
            let mut existing =
                inventory_mitigation("203.0.113.10/32", "quota-a", jiff::Timestamp::now(), status);
            existing.customer_id = Some("customer-a".into());
            // Clock expiry does not release an active lifecycle slot.
            existing.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
            repo.insert_mitigation(&existing).await.unwrap();
            let mut candidate = inventory_mitigation(
                "203.0.113.11/32",
                "quota-a",
                jiff::Timestamp::now(),
                MitigationStatus::Active,
            );
            candidate.customer_id = Some("customer-a".into());
            let mut quotas = common::test_settings().quotas;
            quotas.max_active_per_customer = 1;
            quotas.max_active_per_pop = 1;
            quotas.max_active_global = 1;
            if status.is_active() {
                assert_quota_error(
                    repo.admit_mitigation(
                        &candidate,
                        &quotas,
                        &Default::default(),
                        &fixture_actor(),
                        None,
                    )
                    .await,
                    "customer",
                    1,
                    1,
                );
                candidate.customer_id = None;
                assert_quota_error(
                    repo.admit_mitigation(
                        &candidate,
                        &quotas,
                        &Default::default(),
                        &fixture_actor(),
                        None,
                    )
                    .await,
                    "pop",
                    1,
                    1,
                );
                candidate.pop = "quota-b".into();
                assert_quota_error(
                    repo.admit_mitigation(
                        &candidate,
                        &quotas,
                        &Default::default(),
                        &fixture_actor(),
                        None,
                    )
                    .await,
                    "global",
                    1,
                    1,
                );
                existing.mitigation_id = uuid::Uuid::new_v4();
                existing.victim_ip = "203.0.113.13".into();
                existing.match_criteria.dst_prefix = "203.0.113.13/32".into();
                existing.scope_hash = existing.match_criteria.compute_scope_hash();
                repo.insert_mitigation(&existing).await.unwrap();
                candidate.customer_id = Some("customer-a".into());
                assert_quota_error(
                    repo.admit_mitigation(
                        &candidate,
                        &quotas,
                        &Default::default(),
                        &fixture_actor(),
                        None,
                    )
                    .await,
                    "customer",
                    2,
                    1,
                );
                candidate.customer_id = None;
                candidate.pop = "quota-a".into();
                assert_quota_error(
                    repo.admit_mitigation(
                        &candidate,
                        &quotas,
                        &Default::default(),
                        &fixture_actor(),
                        None,
                    )
                    .await,
                    "pop",
                    2,
                    1,
                );
                candidate.pop = "quota-b".into();
                assert_quota_error(
                    repo.admit_mitigation(
                        &candidate,
                        &quotas,
                        &Default::default(),
                        &fixture_actor(),
                        None,
                    )
                    .await,
                    "global",
                    2,
                    1,
                );
            } else {
                repo.admit_mitigation(
                    &candidate,
                    &quotas,
                    &Default::default(),
                    &fixture_actor(),
                    None,
                )
                .await
                .unwrap();
            }
        }
    }
    sqlx::query("DELETE FROM mitigations")
        .execute(&context.pool)
        .await
        .unwrap();
    let mock: std::sync::Arc<dyn prefixd::db::RepositoryTrait> =
        std::sync::Arc::new(prefixd::db::MockRepository::new());
    for repo in [&context.repo, &mock] {
        let mut candidate = inventory_mitigation(
            "203.0.113.12/32",
            "quota-a",
            jiff::Timestamp::now(),
            MitigationStatus::Active,
        );
        candidate.customer_id = Some("customer-a".into());
        let mut quotas = common::test_settings().quotas;
        quotas.max_active_per_customer = 0;
        assert_quota_error(
            repo.admit_mitigation(
                &candidate,
                &quotas,
                &Default::default(),
                &fixture_actor(),
                None,
            )
            .await,
            "customer",
            0,
            0,
        );
        candidate.customer_id = None;
        quotas.max_active_per_pop = 0;
        assert_quota_error(
            repo.admit_mitigation(
                &candidate,
                &quotas,
                &Default::default(),
                &fixture_actor(),
                None,
            )
            .await,
            "pop",
            0,
            0,
        );
        quotas.max_active_per_pop = 1;
        quotas.max_active_global = 0;
        assert_quota_error(
            repo.admit_mitigation(
                &candidate,
                &quotas,
                &Default::default(),
                &fixture_actor(),
                None,
            )
            .await,
            "global",
            0,
            0,
        );
        quotas.max_active_global = 10;
        repo.admit_mitigation(
            &candidate,
            &quotas,
            &Default::default(),
            &fixture_actor(),
            None,
        )
        .await
        .unwrap(); // None skips customer zero.
        candidate.mitigation_id = uuid::Uuid::new_v4();
        candidate.pop = "quota-b".into();
        candidate.customer_id = Some("customer-b".into());
        quotas.max_active_per_customer = 1;
        repo.admit_mitigation(
            &candidate,
            &quotas,
            &Default::default(),
            &fixture_actor(),
            None,
        )
        .await
        .unwrap(); // independent POP and customer.
        candidate.mitigation_id = uuid::Uuid::new_v4();
        candidate.customer_id = Some("customer-c".into());
        candidate.pop = "quota-c".into();
        repo.admit_mitigation(
            &candidate,
            &quotas,
            &Default::default(),
            &fixture_actor(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(repo.count_active_global().await.unwrap(), 3);
    }
}

fn assert_rate_error(result: prefixd::error::Result<()>, current: u32, max: u32) {
    match result.unwrap_err() {
        error @ prefixd::error::PrefixdError::GuardrailViolation(
            prefixd::error::GuardrailError::NewMitigationRateExceeded {
                current: observed,
                max: limit,
            },
        ) => {
            assert_eq!((observed, limit), (current, max));
            assert!(
                error
                    .to_string()
                    .contains(&format!("max_new_per_minute={max}"))
            );
        }
        error => panic!("expected new mitigation rate error, got {error}"),
    }
}

#[tokio::test]
async fn test_new_mitigation_rate_postgres_mock_window_scope_and_zero() {
    use MitigationStatus::{Active, Withdrawn};
    use jiff::{SignedDuration, Timestamp};
    let context = TestContext::new().await;
    let mock: std::sync::Arc<dyn prefixd::db::RepositoryTrait> =
        std::sync::Arc::new(prefixd::db::MockRepository::new());
    for repo in [&context.repo, &mock] {
        let mut quotas = common::test_settings().quotas;
        quotas.max_new_per_minute = 2;
        let now = Timestamp::now();
        for (prefix, pop, age, status) in [
            ("203.0.113.1/32", "rate-a", 61, Active), // outside the window
            ("203.0.113.2/32", "rate-b", 0, Active),  // another POP
            ("203.0.113.3/32", "rate-a", 50, Withdrawn), // counted after withdrawal
        ] {
            let fixture =
                inventory_mitigation(prefix, pop, now - SignedDuration::from_secs(age), status);
            repo.insert_mitigation(&fixture).await.unwrap();
        }
        let candidate = |prefix: &str, pop: &str| {
            inventory_mitigation(prefix, pop, Timestamp::now(), MitigationStatus::Active)
        };
        // Read-only preview shares admission's exact window, status and POP semantics.
        repo.check_new_mitigation_rate("rate-a", 2).await.unwrap();
        // Under the limit: one counted row, so the second creation is admitted.
        repo.admit_mitigation(
            &candidate("203.0.113.10/32", "rate-a"),
            &quotas,
            &Default::default(),
            &fixture_actor(),
            None,
        )
        .await
        .unwrap();
        assert_rate_error(repo.check_new_mitigation_rate("rate-a", 2).await, 2, 2);
        // At the limit, then over it: rejected without persisting or using quota.
        let active = repo.count_active_by_pop("rate-a").await.unwrap();
        for prefix in ["203.0.113.11/32", "203.0.113.12/32"] {
            let rejected = candidate(prefix, "rate-a");
            assert_rate_error(
                repo.admit_mitigation(
                    &rejected,
                    &quotas,
                    &Default::default(),
                    &fixture_actor(),
                    None,
                )
                .await,
                2,
                2,
            );
            assert!(
                repo.get_mitigation(rejected.mitigation_id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(repo.count_active_by_pop("rate-a").await.unwrap(), active);
        // Each POP has its own window.
        repo.admit_mitigation(
            &candidate("203.0.113.13/32", "rate-b"),
            &quotas,
            &Default::default(),
            &fixture_actor(),
            None,
        )
        .await
        .unwrap();
        // Zero admits no new mitigation, like the active quotas.
        quotas.max_new_per_minute = 0;
        assert_rate_error(repo.check_new_mitigation_rate("rate-c", 0).await, 0, 0);
        assert_rate_error(
            repo.admit_mitigation(
                &candidate("203.0.113.14/32", "rate-c"),
                &quotas,
                &Default::default(),
                &fixture_actor(),
                None,
            )
            .await,
            0,
            0,
        );
    }
    // Window expiry: the same rows stop counting once they are older than 60 seconds.
    let mut quotas = common::test_settings().quotas;
    quotas.max_new_per_minute = 2;
    sqlx::query("UPDATE mitigations SET created_at = created_at - interval '61 seconds'")
        .execute(&context.pool)
        .await
        .unwrap();
    for prefix in ["203.0.113.11/32", "203.0.113.12/32"] {
        context
            .repo
            .check_new_mitigation_rate("rate-a", 2)
            .await
            .unwrap();
        let admitted =
            inventory_mitigation(prefix, "rate-a", Timestamp::now(), MitigationStatus::Active);
        context
            .repo
            .admit_mitigation(
                &admitted,
                &quotas,
                &Default::default(),
                &fixture_actor(),
                None,
            )
            .await
            .unwrap();
    }
    assert_rate_error(
        context
            .repo
            .admit_mitigation(
                &inventory_mitigation("203.0.113.15/32", "rate-a", Timestamp::now(), Active),
                &quotas,
                &Default::default(),
                &fixture_actor(),
                None,
            )
            .await,
        2,
        2,
    );
}

#[tokio::test]
async fn test_new_mitigation_rate_concurrent_controllers_cannot_share_last_slot() {
    use prefixd::db::RepositoryTrait;
    let context = TestContext::new().await;
    let mut quotas = common::test_settings().quotas;
    quotas.max_new_per_minute = 1;
    // Hold the first admission inside its INSERT, after its rate count, under the lock.
    sqlx::raw_sql("CREATE FUNCTION gate_rate_insert() RETURNS trigger AS $$ BEGIN PERFORM pg_advisory_xact_lock(7355, 2362); RETURN NEW; END; $$ LANGUAGE plpgsql; CREATE TRIGGER gate_rate_insert BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION gate_rate_insert();")
        .execute(&context.pool).await.unwrap();
    let mut gate = context.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(7355, 2362)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for (index, prefix) in ["203.0.113.10/32", "203.0.113.11/32"]
        .into_iter()
        .enumerate()
    {
        // Separate pools stand in for two controllers sharing the database.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&context.state.settings.storage.connection_string)
            .await
            .unwrap();
        let repository = prefixd::db::Repository::new(pool);
        let candidate = inventory_mitigation(
            prefix,
            "rate-a",
            jiff::Timestamp::now(),
            MitigationStatus::Active,
        );
        let quotas = quotas.clone();
        tasks.push(tokio::spawn(async move {
            repository
                .admit_mitigation(
                    &candidate,
                    &quotas,
                    &Default::default(),
                    &fixture_actor(),
                    None,
                )
                .await
        }));
        if index == 0 {
            wait_quota_lock(&context.pool, false, 1).await;
        }
    }
    wait_quota_lock(&context.pool, true, 1).await;
    gate.commit().await.unwrap();
    let second = tasks.pop().unwrap().await.unwrap();
    tasks.pop().unwrap().await.unwrap().unwrap();
    assert_rate_error(second, 1, 1);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mitigations")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
}

fn blackhole_candidate(prefix: &str, pop: &str) -> prefixd::domain::Mitigation {
    use prefixd::domain::ActionType;
    let mut mitigation = inventory_mitigation(
        prefix,
        pop,
        jiff::Timestamp::now(),
        MitigationStatus::Active,
    );
    mitigation.action_type = ActionType::Blackhole;
    mitigation.match_criteria.protocol = None;
    mitigation.match_criteria.dst_ports.clear();
    mitigation.scope_hash = mitigation
        .match_criteria
        .scope_hash_for(ActionType::Blackhole);
    mitigation
}

#[tokio::test]
async fn test_blackhole_quota_postgres_mock_parity_counts_only_live_blackholes() {
    let context = TestContext::new().await;
    let quotas = common::test_settings().quotas;
    for (quota_type, per_pop, global) in [("blackhole_pop", 1, 5), ("blackhole_global", 5, 1)] {
        let blackhole = prefixd::config::BlackholeConfig {
            max_active_per_pop: per_pop,
            max_active_global: global,
            ..Default::default()
        };
        sqlx::query("DELETE FROM mitigations")
            .execute(&context.pool)
            .await
            .unwrap();
        let mock: std::sync::Arc<dyn prefixd::db::RepositoryTrait> =
            std::sync::Arc::new(prefixd::db::MockRepository::new());
        for repo in [&context.repo, &mock] {
            // Neither FlowSpec rows nor finished blackholes use a blackhole slot.
            repo.admit_mitigation(
                &inventory_mitigation(
                    "203.0.113.9/32",
                    "bh-a",
                    jiff::Timestamp::now(),
                    MitigationStatus::Active,
                ),
                &quotas,
                &blackhole,
                &fixture_actor(),
                None,
            )
            .await
            .unwrap();
            for status in [MitigationStatus::Withdrawn, MitigationStatus::Expired] {
                let mut finished = blackhole_candidate("203.0.113.8/32", "bh-a");
                finished.mitigation_id = uuid::Uuid::new_v4();
                finished.status = status;
                repo.insert_mitigation(&finished).await.unwrap();
            }
            repo.admit_mitigation(
                &blackhole_candidate("203.0.113.10/32", "bh-a"),
                &quotas,
                &blackhole,
                &fixture_actor(),
                None,
            )
            .await
            .unwrap();
            // Another POP has its own per-POP slot but shares the global one.
            let other_pop = repo
                .admit_mitigation(
                    &blackhole_candidate("203.0.113.11/32", "bh-b"),
                    &quotas,
                    &blackhole,
                    &fixture_actor(),
                    None,
                )
                .await;
            assert_eq!(other_pop.is_ok(), quota_type == "blackhole_pop");
            assert_quota_error(
                repo.admit_mitigation(
                    &blackhole_candidate("203.0.113.12/32", "bh-a"),
                    &quotas,
                    &blackhole,
                    &fixture_actor(),
                    None,
                )
                .await,
                quota_type,
                1,
                1,
            );
            // Negative control: a FlowSpec admission is not held by the blackhole quota.
            repo.admit_mitigation(
                &inventory_mitigation(
                    "203.0.113.12/32",
                    "bh-a",
                    jiff::Timestamp::now(),
                    MitigationStatus::Active,
                ),
                &quotas,
                &blackhole,
                &fixture_actor(),
                None,
            )
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn test_blackhole_quota_concurrent_controllers_cannot_overshoot() {
    use prefixd::db::RepositoryTrait;
    // max 1 shows the second admission refused; max 2 is the negative control.
    for max in [1, 2] {
        let context = TestContext::new().await;
        let quotas = common::test_settings().quotas;
        let blackhole = prefixd::config::BlackholeConfig {
            max_active_per_pop: max,
            ..Default::default()
        };
        // Hold the first admission inside its INSERT, after its blackhole count, under the lock.
        sqlx::raw_sql("CREATE FUNCTION gate_blackhole_insert() RETURNS trigger AS $$ BEGIN PERFORM pg_advisory_xact_lock(7355, 2362); RETURN NEW; END; $$ LANGUAGE plpgsql; CREATE TRIGGER gate_blackhole_insert BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION gate_blackhole_insert();")
            .execute(&context.pool).await.unwrap();
        let mut gate = context.pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(7355, 2362)")
            .execute(&mut *gate)
            .await
            .unwrap();
        let mut tasks = Vec::new();
        for (index, prefix) in ["203.0.113.10/32", "203.0.113.11/32"]
            .into_iter()
            .enumerate()
        {
            // Separate pools stand in for two controllers sharing the database.
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .connect(&context.state.settings.storage.connection_string)
                .await
                .unwrap();
            let repository = prefixd::db::Repository::new(pool);
            let candidate = blackhole_candidate(prefix, "bh-a");
            let (quotas, blackhole) = (quotas.clone(), blackhole.clone());
            tasks.push(tokio::spawn(async move {
                repository
                    .admit_mitigation(&candidate, &quotas, &blackhole, &fixture_actor(), None)
                    .await
            }));
            if index == 0 {
                wait_quota_lock(&context.pool, false, 1).await;
            }
        }
        wait_quota_lock(&context.pool, true, 1).await;
        gate.commit().await.unwrap();
        let second = tasks.pop().unwrap().await.unwrap();
        tasks.pop().unwrap().await.unwrap().unwrap();
        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM mitigations WHERE action_type = 'blackhole'")
                .fetch_one(&context.pool)
                .await
                .unwrap();
        if max == 1 {
            assert_quota_error(second, "blackhole_pop", 1, 1);
            assert_eq!(rows, 1);
        } else {
            second.unwrap();
            assert_eq!(rows, 2);
        }
    }
}

#[tokio::test]
async fn test_blackhole_admission_dry_run_sends_nothing_and_enforced_adds_the_frozen_route() {
    use prefixd::bgp::FlowSpecAnnouncer;
    let context = TestContext::new().await;
    let mut settings = context.state.settings.clone();
    settings.blackhole = prefixd::config::BlackholeConfig {
        enabled: true,
        next_hop_ipv4: Some("192.0.2.66".parse().unwrap()),
        ..Default::default()
    };
    let speaker = prefixd::bgp::MockAnnouncer::new();
    context
        .repo
        .insert_safelist("10.0.0.0/8", "config", None)
        .await
        .unwrap();
    prefixd::guardrails::check_blackhole_startup(&settings, &speaker, context.repo.as_ref())
        .await
        .unwrap();
    let inventory = context.state.inventory.read().await.clone();
    let pop = settings.pop.clone();
    let intent = |prefix: &str| prefixd::domain::MitigationIntent {
        event_id: uuid::Uuid::new_v4(),
        customer_id: None,
        service_id: None,
        pop: pop.clone(),
        match_criteria: prefixd::domain::MatchCriteria {
            dst_prefix: prefix.into(),
            ..Default::default()
        },
        action_type: prefixd::domain::ActionType::Blackhole,
        action_params: prefixd::domain::ActionParams::default(),
        ttl_seconds: 600,
        reason: "manual blackhole".into(),

        unban_hold_seconds: 0,
    };
    let admitted = prefixd::guardrails::admit_blackhole(
        context.repo.as_ref(),
        &settings,
        &inventory,
        intent("203.0.113.10/32"),
        prefixd::domain::AttackVector::Unknown,
        None,
        &fixture_actor(),
        &speaker,
        None,
        None,
        &prefixd::clock::SystemClock,
        common::authority::turn(),
    )
    .await
    .unwrap();
    assert!(!admitted.unconfirmed);
    let stored = context
        .repo
        .get_mitigation(admitted.mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.action_type, prefixd::domain::ActionType::Blackhole);
    assert_eq!(stored.status, MitigationStatus::Active);
    assert_eq!(
        stored.origin_mode,
        Some(prefixd::config::OperationMode::DryRun)
    );
    let audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'create' AND target_id = $1",
    )
    .bind(stored.mitigation_id.to_string())
    .fetch_one(&context.pool)
    .await
    .unwrap();
    assert_eq!(audit, 1);
    let announcer: &dyn FlowSpecAnnouncer = &speaker;
    let blackholes = announcer
        .blackhole()
        .unwrap()
        .list_blackholes()
        .await
        .unwrap();
    assert!(blackholes.routes.is_empty());
    assert_eq!(
        announcer
            .reader()
            .unwrap()
            .list_active()
            .await
            .unwrap()
            .len(),
        0
    );

    // Enforced mode persists the frozen route, then adds exactly it.
    settings.mode = prefixd::config::OperationMode::Enforced;
    let admitted = prefixd::guardrails::admit_blackhole(
        context.repo.as_ref(),
        &settings,
        &inventory,
        intent("203.0.113.11/32"),
        prefixd::domain::AttackVector::Unknown,
        None,
        &fixture_actor(),
        &speaker,
        None,
        None,
        &prefixd::clock::SystemClock,
        common::authority::turn(),
    )
    .await
    .unwrap();
    assert!(!admitted.unconfirmed);
    let stored = context
        .repo
        .get_mitigation(admitted.mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let frozen = prefixd::domain::blackhole_rule(&stored).unwrap();
    assert_eq!(frozen.next_hop.to_string(), "192.0.2.66");
    assert_eq!(frozen.owner, "");
    let routes = announcer
        .blackhole()
        .unwrap()
        .list_blackholes()
        .await
        .unwrap()
        .routes;
    assert_eq!(routes, [frozen.route().unwrap()]);

    // Withdrawal intent persists the blackhole kind and route, then deletes it.
    let request = prefixd::domain::request_withdrawal(
        context.repo.as_ref(),
        &stored,
        false,
        "operator",
        "admin",
        "test".into(),
        true,
        None,
    )
    .await
    .unwrap();
    let (kind, rule_json): (String, String) = sqlx::query_as(
        "SELECT rule_kind, rule_json FROM withdrawal_requests WHERE operation_id = $1",
    )
    .bind(request.operation_id)
    .fetch_one(&context.pool)
    .await
    .unwrap();
    assert_eq!(kind, "blackhole");
    assert_eq!(
        serde_json::from_str::<prefixd::domain::BlackholeRule>(&rule_json).unwrap(),
        frozen
    );
    let withdrawn = prefixd::domain::execute_withdrawal(
        context.repo.as_ref(),
        &speaker,
        false,
        &request,
        None,
        prefixd::bgp::RetryPolicy::Durable,
        common::authority::turn(),
    )
    .await
    .unwrap();
    assert_eq!(withdrawn.status, MitigationStatus::Withdrawn);
    assert!(
        announcer
            .blackhole()
            .unwrap()
            .list_blackholes()
            .await
            .unwrap()
            .routes
            .is_empty()
    );
}

#[tokio::test]
async fn test_blackhole_startup_refuses_an_empty_safelist_in_the_binary() {
    use std::time::Duration;
    let context = TestContext::new().await;
    let directory = tempfile::tempdir().unwrap();
    let listen = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let mut settings = common::test_settings();
    settings.http.listen = listen.to_string();
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    for (name, value) in [
        (
            "inventory.yaml",
            serde_saphyr::to_string(&common::test_inventory()),
        ),
        (
            "playbooks.yaml",
            serde_saphyr::to_string(&common::test_playbooks()),
        ),
    ] {
        common::write_yaml(directory.path(), name, &value.unwrap());
    }
    let command = |settings: &prefixd::config::Settings| {
        common::write_yaml(
            directory.path(),
            "prefixd.yaml",
            &serde_saphyr::to_string(settings).unwrap(),
        );
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd"));
        command
            .arg("--config")
            .arg(directory.path())
            .env(
                "DATABASE_URL",
                &context.state.settings.storage.connection_string,
            )
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        command
    };
    let output = tokio::time::timeout(EVENT_WAIT, command(&settings).output())
        .await
        .unwrap()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("blackhole.enabled requires a nonempty safelist"),
        "{stderr}"
    );
    assert!(std::net::TcpStream::connect(listen).is_err());

    // Negative control: a configured safelist lets the same controller serve.
    settings.safelist.prefixes = vec!["10.0.0.0/8".into()];
    let mut child = command(&settings)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    tokio::time::timeout(EVENT_WAIT, async {
        while tokio::net::TcpStream::connect(listen).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("controller with a safelist starts serving");
    child.kill().await.unwrap();
}

#[tokio::test]
async fn test_new_mitigation_rate_http_rejects_without_announcing() {
    use prefixd::config::OperationMode;
    use prefixd::observability::metrics::{EVENTS_REJECTED, GUARDRAIL_REJECTIONS};
    use std::sync::atomic::Ordering::SeqCst;
    let Some(completion) =
        quota_metrics_child("test_new_mitigation_rate_http_rejects_without_announcing").await
    else {
        return;
    };
    let rate = GUARDRAIL_REJECTIONS.with_label_values(&["NewMitigationRateExceeded"]);
    let quota = GUARDRAIL_REJECTIONS.with_label_values(&["QuotaExceeded"]);
    let rejected_events = EVENTS_REJECTED.with_label_values(&["creation-test", "guardrail"]);
    for mode in [OperationMode::Enforced, OperationMode::DryRun] {
        let before = (rate.get(), quota.get(), rejected_events.get());
        let context = TestContext::new().await;
        let mut quotas = common::test_settings().quotas;
        quotas.max_new_per_minute = 2;
        let (state, speaker) = quota_state_in(&context, "rate-a", quotas, mode).await;
        let app = prefixd::api::create_test_router(state);
        let send = |kind: &'static str, ip: &'static str, id: &'static str| {
            app.clone().oneshot(creation_request(kind, ip, id))
        };
        let created = send("detector", "203.0.113.10", "first").await.unwrap();
        assert!(created.status().is_success(), "{mode:?}");
        assert!(!creation_json(created).await["mitigation_id"].is_null());
        assert!(
            send("manual", "203.0.113.11", "")
                .await
                .unwrap()
                .status()
                .is_success()
        );
        for (kind, ip, id) in [
            ("detector", "203.0.113.12", "over"),
            ("manual", "203.0.113.13", ""),
        ] {
            let response = send(kind, ip, id).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let body = creation_json(response).await;
            assert!(
                body["error"]
                    .as_str()
                    .unwrap()
                    .contains("max_new_per_minute=2"),
                "{body}"
            );
        }
        // A repeat event extends its mitigation; extensions are not new creations.
        let extended = send("detector", "203.0.113.10", "repeat").await.unwrap();
        assert_eq!(extended.status(), StatusCode::ACCEPTED);
        assert_eq!(creation_json(extended).await["status"], "extended");
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mitigations")
            .fetch_one(&context.pool)
            .await
            .unwrap();
        assert_eq!(rows, 2);
        let announced = if mode == OperationMode::Enforced {
            2
        } else {
            0
        };
        assert_eq!(speaker.adds.load(SeqCst), announced);
        assert_eq!(
            (rate.get(), quota.get(), rejected_events.get()),
            (before.0 + 2.0, before.1, before.2 + 1.0),
            "both rejections count; only the detector one is a rejected event"
        );
        // Once the window passes, creation is admitted again.
        sqlx::query("UPDATE mitigations SET created_at = created_at - interval '61 seconds'")
            .execute(&context.pool)
            .await
            .unwrap();
        assert!(
            send("manual", "203.0.113.13", "")
                .await
                .unwrap()
                .status()
                .is_success()
        );
    }
    println!("\n{completion}");
}

async fn audit_entries(app: &axum::Router) -> Vec<serde_json::Value> {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/audit?limit=1000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    creation_json(response).await["entries"]
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn test_creation_audit_manual_event_and_batch_paths() {
    use prefixd::config::OperationMode;
    for mode in [OperationMode::Enforced, OperationMode::DryRun] {
        let context = TestContext::new().await;
        let mut quotas = common::test_settings().quotas;
        quotas.max_new_per_minute = 3;
        let (state, _speaker) = quota_state_in(&context, "audit-a", quotas, mode).await;
        let app = prefixd::api::create_test_router(state);
        let batch = Request::builder()
            .method("POST")
            .uri("/v1/events/batch")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"events": [{
                    "event_id":"batch-1", "timestamp":jiff::Timestamp::now(), "source":"batch-test",
                    "victim_ip":"203.0.113.12", "vector":"udp_flood", "pps":50000,
                    "top_dst_ports":[53], "confidence":0.9
                }]})
                .to_string(),
            ))
            .unwrap();
        let manual = creation_json(
            app.clone()
                .oneshot(creation_request("manual", "203.0.113.10", ""))
                .await
                .unwrap(),
        )
        .await;
        let event = creation_json(
            app.clone()
                .oneshot(creation_request("detector", "203.0.113.11", "single-1"))
                .await
                .unwrap(),
        )
        .await;
        let batched = creation_json(app.clone().oneshot(batch).await.unwrap()).await;
        let batched = &batched["results"][0];
        // Auth mode none is the anonymous Admin: it claims the detector
        // source and is the actor; the source is in the details (ADR 034 §6).
        let expected = [
            (
                &manual["mitigation_id"],
                "operator",
                "anonymous",
                None,
                None,
            ),
            (
                &event["mitigation_id"],
                "operator",
                "anonymous",
                Some(&event["event_id"]),
                Some("creation-test"),
            ),
            (
                &batched["mitigation_id"],
                "operator",
                "anonymous",
                Some(&batched["event_id"]),
                Some("batch-test"),
            ),
        ];
        // Repeat events extend TTL and rejected admissions are not creations.
        let extended = app
            .clone()
            .oneshot(creation_request("detector", "203.0.113.11", "single-2"))
            .await
            .unwrap();
        assert_eq!(creation_json(extended).await["status"], "extended");
        let rejected = app
            .clone()
            .oneshot(creation_request("manual", "203.0.113.13", ""))
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let entries = audit_entries(&app).await;
        assert_eq!(entries.len(), 3, "{mode:?}: {entries:?}");
        for (mitigation_id, actor_type, actor_id, event_id, source) in expected {
            let entry = entries
                .iter()
                .find(|entry| &entry["target_id"] == mitigation_id)
                .unwrap_or_else(|| panic!("no audit entry for {mitigation_id}"));
            assert_eq!(entry["action"], "create");
            assert_eq!(entry["target_type"], "mitigation");
            assert_eq!(entry["actor_type"], actor_type);
            assert_eq!(entry["actor_id"], actor_id);
            let details = &entry["details"];
            assert_eq!(details.get("event_id"), event_id, "{details}");
            assert_eq!(
                details.get("source").and_then(|s| s.as_str()),
                source,
                "{details}"
            );
            assert_eq!(details["pop"], "audit-a");
            assert_eq!(
                details["scope"]["dst_prefix"],
                format!("{}/32", details["victim_ip"].as_str().unwrap())
            );
            assert!(details["action_type"].is_string());
            assert!(details["action_params"].is_object());
            assert!(details["ttl_seconds"].as_i64().unwrap() > 0);
            assert_eq!(details["origin_mode"], mode.as_str());
        }
    }
}

#[tokio::test]
async fn test_creation_audit_is_atomic_with_admission() {
    use std::sync::atomic::Ordering::SeqCst;
    // Each table's insert fails in turn; the transaction must leave neither row behind.
    for table in ["audit_log", "mitigations"] {
        let context = TestContext::new().await;
        let (state, speaker) =
            quota_state(&context, "audit-a", common::test_settings().quotas).await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE FUNCTION fail_insert() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'injected failure'; END; $$ LANGUAGE plpgsql; CREATE TRIGGER fail_insert BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION fail_insert();")))
            .execute(&context.pool).await.unwrap();
        let app = prefixd::api::create_test_router(state);
        for kind in ["manual", "detector"] {
            let response = app
                .clone()
                .oneshot(creation_request(kind, "203.0.113.10", kind))
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                creation_failure_status(kind),
                "{table}/{kind}"
            );
        }
        let counts: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM mitigations), (SELECT COUNT(*) FROM audit_log)",
        )
        .fetch_one(&context.pool)
        .await
        .unwrap();
        assert_eq!(
            counts,
            (0, 0),
            "failed {table} insert left a partial admission"
        );
        assert_eq!(speaker.adds.load(SeqCst), 0);
    }
}

#[tokio::test]
async fn test_shared_quota_one_connection_overrides_repeatable_read() {
    use prefixd::db::RepositoryTrait;
    let context = TestContext::new().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET default_transaction_isolation = 'repeatable read'")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&context.state.settings.storage.connection_string)
        .await
        .unwrap();
    let repository = prefixd::db::Repository::new(pool.clone());
    let mut quotas = common::test_settings().quotas;
    quotas.max_active_global = 1;
    let candidate = inventory_mitigation(
        "203.0.113.10/32",
        "quota-b",
        jiff::Timestamp::now(),
        MitigationStatus::Active,
    );
    let mut gate = context.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(1886545528, 1903522164)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let admission = tokio::spawn(async move {
        repository
            .admit_mitigation(
                &candidate,
                &quotas,
                &Default::default(),
                &fixture_actor(),
                None,
            )
            .await
    });
    wait_quota_lock(&context.pool, true, 1).await;
    context
        .repo
        .insert_mitigation(&inventory_mitigation(
            "203.0.113.11/32",
            "quota-a",
            jiff::Timestamp::now(),
            MitigationStatus::Active,
        ))
        .await
        .unwrap();
    gate.commit().await.unwrap();
    assert_quota_error(admission.await.unwrap(), "global", 1, 1);
    sqlx::query("DELETE FROM mitigations")
        .execute(&context.pool)
        .await
        .unwrap();
    let repository = prefixd::db::Repository::new(pool.clone());
    repository
        .admit_mitigation(
            &inventory_mitigation(
                "203.0.113.12/32",
                "quota-b",
                jiff::Timestamp::now(),
                MitigationStatus::Active,
            ),
            &common::test_settings().quotas,
            &Default::default(),
            &fixture_actor(),
            None,
        )
        .await
        .unwrap();
    let default_isolation: String = sqlx::query_scalar("SHOW default_transaction_isolation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(default_isolation, "repeatable read");
    pool.close().await;
}

async fn assert_quota_cleanup(context: &TestContext, pool: &sqlx::PgPool, retained_rows: i64) {
    // Returning the HTTP result and completing SQLx's queued rollback are separate
    // events. Observe pool recovery and absence of the transaction lock/row.
    tokio::time::timeout(EVENT_WAIT, async {
        loop {
            let locks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pg_locks WHERE locktype = 'advisory' AND classid::bigint = 1886545528 AND objid::bigint = 1903522164 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())")
                .fetch_one(&context.pool).await.unwrap();
            if locks == 0 { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mut connection = pool.acquire().await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mitigations").fetch_one(&mut *connection).await.unwrap();
        assert_eq!(count, retained_rows);
    }).await.expect("cancelled admission must release its lock, connection, and uncommitted row");
}

#[tokio::test]
async fn test_shared_quota_pool_wait_uses_whole_deadline() {
    use prefixd::db::RepositoryTrait;
    let context = TestContext::new().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(30))
        .connect(&context.state.settings.storage.connection_string)
        .await
        .unwrap();
    let held = pool.acquire().await.unwrap();
    let repository = prefixd::db::Repository::new(pool.clone());
    let started = std::time::Instant::now();
    let error = repository
        .admit_mitigation(
            &inventory_mitigation(
                "203.0.113.10/32",
                "quota-a",
                jiff::Timestamp::now(),
                MitigationStatus::Active,
            ),
            &common::test_settings().quotas,
            &Default::default(),
            &fixture_actor(),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, prefixd::error::PrefixdError::Internal(ref message) if message == "mitigation admission timed out")
    );
    assert!(started.elapsed() >= std::time::Duration::from_secs(5));
    assert!(started.elapsed() < std::time::Duration::from_secs(7));
    drop(held);
    assert_quota_cleanup(&context, &pool, 0).await;
    pool.close().await;
}

#[tokio::test]
async fn test_shared_quota_deadline_does_not_fail_a_slow_commit() {
    use prefixd::db::RepositoryTrait;
    let context = TestContext::new().await;
    // A deferred trigger runs inside COMMIT, so this commit takes 4s of server work.
    sqlx::raw_sql(
        "CREATE FUNCTION slow_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(4); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER slow_commit AFTER INSERT ON mitigations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow_commit();",
    )
    .execute(&context.pool)
    .await
    .unwrap();
    let repository = prefixd::db::Repository::new(context.pool.clone());
    let candidate = inventory_mitigation(
        "203.0.113.10/32",
        "quota-a",
        jiff::Timestamp::now(),
        MitigationStatus::Active,
    );
    let id = candidate.mitigation_id;
    // Spend 2s of the 5s admission deadline waiting for the lock, so the deadline
    // passes while COMMIT is already running on the server.
    let mut gate = context.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(1886545528, 1903522164)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let quotas = common::test_settings().quotas;
    let admission = tokio::spawn(async move {
        repository
            .admit_mitigation(
                &candidate,
                &quotas,
                &Default::default(),
                &fixture_actor(),
                None,
            )
            .await
    });
    wait_quota_lock(&context.pool, true, 1).await;
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    tokio::time::resume();
    gate.commit().await.unwrap();
    let result = admission.await.unwrap();
    // The row is committed either way; the caller must not be told it failed.
    // Wait for the admission transaction to end before reading its outcome.
    assert_quota_cleanup(&context, &context.pool, 1).await;
    let stored = context.repo.get_mitigation(id).await.unwrap();
    assert_eq!(stored.map(|m| m.status), Some(MitigationStatus::Active));
    result.expect("a committed admission must not be reported as failed");
}

#[tokio::test]
async fn test_shared_quota_lock_wait_times_out_without_rpc_or_blocking_other_pop_withdrawal() {
    use prefixd::observability::metrics::{EVENTS_REJECTED, GUARDRAIL_REJECTIONS};
    use std::sync::atomic::Ordering::SeqCst;
    let Some(completion) = quota_metrics_child(
        "test_shared_quota_lock_wait_times_out_without_rpc_or_blocking_other_pop_withdrawal",
    )
    .await
    else {
        return;
    };
    let guardrails = GUARDRAIL_REJECTIONS.with_label_values(&["QuotaExceeded"]);
    let rejected_events = EVENTS_REJECTED.with_label_values(&["creation-test", "guardrail"]);
    let before = (guardrails.get(), rejected_events.get());
    let context = TestContext::new().await;
    let (a, speaker_a) = quota_state(&context, "quota-a", common::test_settings().quotas).await;
    let (b, speaker_b) = quota_state(&context, "quota-b", common::test_settings().quotas).await;
    let existing = inventory_mitigation(
        "203.0.113.11/32",
        "quota-b",
        jiff::Timestamp::now(),
        MitigationStatus::Active,
    );
    context.repo.insert_mitigation(&existing).await.unwrap();
    speaker_b
        .announce(
            &prefixd::domain::mitigation_rule(&existing).unwrap(),
            common::authority::auth(),
        )
        .await
        .unwrap();
    let mut gate = context.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(1886545528, 1903522164)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let app_a = prefixd::api::create_test_router(a.clone());
    let started = std::time::Instant::now();
    let task = tokio::spawn(async move {
        app_a
            .oneshot(creation_request("detector", "203.0.113.10", "timeout"))
            .await
            .unwrap()
    });
    wait_quota_lock(&context.pool, true, 1).await;
    // A different controller's lifecycle mutex and row update remain independent.
    let withdrawn = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        prefixd::api::create_test_router(b).oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/v1/mitigations/{}/withdraw",
                    existing.mitigation_id
                ))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"independent POP"}"#))
                .unwrap(),
        ),
    )
    .await
    .expect("independent withdrawal must complete while admission is locked")
    .unwrap();
    assert_eq!(withdrawn.status(), StatusCode::OK);
    assert_eq!(speaker_b.deletes.load(SeqCst), 1);
    let response = task.await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < std::time::Duration::from_secs(7));
    assert_eq!(speaker_a.adds.load(SeqCst), 0);
    // This controller still holds its lifecycle mutex during admission, but releases
    // it after the bounded failure. Do not claim zero local withdrawal interference.
    let _released = tokio::time::timeout(EVENT_WAIT, a.mitigation_lock.lock())
        .await
        .unwrap();
    gate.commit().await.unwrap();
    assert_eq!(
        context
            .repo
            .get_mitigation(existing.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Withdrawn
    );
    assert_quota_cleanup(&context, &context.pool, 1).await;
    assert_eq!(
        (guardrails.get(), rejected_events.get()),
        before,
        "database and timeout failures are not quota or rejected-event metrics"
    );
    println!("\n{completion}");
}

#[tokio::test]
async fn test_shared_quota_count_failure_after_preflight_sends_no_rpc() {
    use prefixd::observability::metrics::{EVENTS_REJECTED, GUARDRAIL_REJECTIONS};
    use std::sync::atomic::Ordering::SeqCst;
    let Some(completion) =
        quota_metrics_child("test_shared_quota_count_failure_after_preflight_sends_no_rpc").await
    else {
        return;
    };
    let guardrails = GUARDRAIL_REJECTIONS.with_label_values(&["QuotaExceeded"]);
    let rejected_events = EVENTS_REJECTED.with_label_values(&["creation-test", "guardrail"]);
    let before = (guardrails.get(), rejected_events.get());
    let context = TestContext::new().await;
    let (state, speaker) = quota_state(&context, "quota-a", common::test_settings().quotas).await;
    let mut gate = context.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(1886545528, 1903522164)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let app = prefixd::api::create_test_router(state);
    let task = tokio::spawn(async move {
        app.oneshot(creation_request(
            "detector",
            "203.0.113.10",
            "count-failure",
        ))
        .await
        .unwrap()
    });
    wait_quota_lock(&context.pool, true, 1).await;
    // Preflight has succeeded. Only the authoritative transaction's count fails.
    sqlx::query("ALTER TABLE mitigations RENAME TO hidden_quota_mitigations")
        .execute(&context.pool)
        .await
        .unwrap();
    gate.commit().await.unwrap();
    assert_eq!(
        task.await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query("ALTER TABLE hidden_quota_mitigations RENAME TO mitigations")
        .execute(&context.pool)
        .await
        .unwrap();
    assert_eq!(speaker.adds.load(SeqCst), 0);
    assert_quota_cleanup(&context, &context.pool, 0).await;
    assert_eq!(
        (guardrails.get(), rejected_events.get()),
        before,
        "database and timeout failures are not quota or rejected-event metrics"
    );
    println!("\n{completion}");
}

#[tokio::test]
async fn test_shared_quota_statement_timeout_and_cancellation_roll_back() {
    use std::sync::atomic::Ordering::SeqCst;
    for cancel in [false, true] {
        let mut context = TestContext::new().await;
        let admission_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&context.state.settings.storage.connection_string)
            .await
            .unwrap();
        context.repo = std::sync::Arc::new(prefixd::db::Repository::new(admission_pool.clone()));
        let (state, speaker) =
            quota_state(&context, "quota-a", common::test_settings().quotas).await;
        sqlx::raw_sql("CREATE FUNCTION slow_quota_insert() RETURNS trigger AS $$ BEGIN PERFORM pg_sleep(30); RETURN NEW; END; $$ LANGUAGE plpgsql; CREATE TRIGGER slow_quota_insert BEFORE INSERT ON mitigations FOR EACH ROW EXECUTE FUNCTION slow_quota_insert();")
            .execute(&context.pool).await.unwrap();
        let app = prefixd::api::create_test_router(state);
        let started = std::time::Instant::now();
        let task = tokio::spawn(async move {
            app.oneshot(creation_request("manual", "203.0.113.10", "slow-insert"))
                .await
                .unwrap()
        });
        tokio::time::timeout(EVENT_WAIT, async {
            loop {
                let sleeping: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep' AND query LIKE '%INSERT INTO mitigations%')")
                    .fetch_one(&context.pool).await.unwrap();
                if sleeping { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.expect("INSERT must reach server-side sleep before cancellation");
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert_eq!(
                task.await.unwrap().status(),
                StatusCode::INTERNAL_SERVER_ERROR
            );
            assert!(started.elapsed() < std::time::Duration::from_secs(7));
        }
        let cleanup_started = std::time::Instant::now();
        assert_quota_cleanup(&context, &admission_pool, 0).await;
        eprintln!(
            "cancel={cancel}: caller elapsed {:?}, observed rollback cleanup {:?}",
            started.elapsed(),
            cleanup_started.elapsed()
        );
        assert_eq!(speaker.adds.load(SeqCst), 0);
        admission_pool.close().await;
    }
}

#[tokio::test]
async fn checked_timestamps_reject_http_lookahead_corruption_without_unwinding() {
    use prefixd::domain::{AttackEvent, AttackEventInput};
    let ctx = TestContext::new().await;
    let app = ctx.router().await;
    let now = jiff::Timestamp::now();
    for id in [1, 2] {
        let input: AttackEventInput = serde_json::from_value(serde_json::json!({
            "timestamp": now, "source": "timestamp-fixture", "victim_ip": "203.0.113.10", "vector": "udp_flood",
        })).unwrap();
        let mut event = AttackEvent::from_input(input);
        event.event_id = uuid::Uuid::from_u128(id);
        event.ingested_at = now;
        ctx.repo.insert_event(&event).await.unwrap();
    }
    let page = public_list_page(&app, "/v1/events?limit=1").await;
    assert_eq!(page["count"], 1);
    assert_eq!(page["has_more"], true);
    // A later time than the reader can hold reads as the last one it can.
    for (stored, status) in [
        ("infinity", StatusCode::OK),
        ("280000-01-01 00:00:00+00", StatusCode::OK),
        ("-infinity", StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        // The older ID is the second fetched row: corruption must not be hidden by lookahead.
        sqlx::query(
            "UPDATE events SET event_timestamp = $1::text::timestamptz WHERE event_id = $2",
        )
        .bind(stored)
        .bind(uuid::Uuid::from_u128(1))
        .execute(&ctx.pool)
        .await
        .unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/events?limit=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{stored}");
    }
    sqlx::query("UPDATE events SET event_timestamp = $1")
        .bind(now.to_sqlx())
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(
        public_list_page(&app, "/v1/events?limit=1").await["count"],
        1
    );
    let response = app.oneshot(Request::builder().method("POST").uri("/v1/events")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"timestamp":"infinity","source":"test","victim_ip":"203.0.113.10","vector":"udp_flood"}"#)).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn checked_timestamp_scoped_reconciliation_returns_errors_and_recovers() {
    use prefixd::domain::{mitigation_rule, request_withdrawal};
    use prefixd::scheduler::ReconciliationLoop;
    let ctx = TestContext::new().await;
    let now = jiff::Timestamp::now();
    let pending = inventory_mitigation("192.0.2.201/32", "test-pop", now, MitigationStatus::Active);
    let mut corrupt =
        inventory_mitigation("192.0.2.202/32", "test-pop", now, MitigationStatus::Active);
    corrupt.expires_at = now - jiff::SignedDuration::from_secs(10);
    ctx.repo.insert_mitigation(&pending).await.unwrap();
    let speaker = std::sync::Arc::new(InventorySpeaker::new(false));
    speaker
        .inner
        .announce(
            &mitigation_rule(&pending).unwrap(),
            common::authority::auth(),
        )
        .await
        .unwrap();
    let mut settings = common::test_settings();
    settings.pop = "test-pop".into();
    settings.mode = prefixd::config::OperationMode::Enforced;
    let state = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let reconciler = ReconciliationLoop::new(
        ctx.repo.clone(),
        speaker.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(state);
    // A valid production-scoped poll converges before administratively corrupting an owned row.
    reconciler.reconcile().await.unwrap();
    assert!(speaker.announcements.lock().unwrap().is_empty());
    assert!(speaker.withdrawals.lock().unwrap().is_empty());
    ctx.repo.insert_mitigation(&corrupt).await.unwrap();
    speaker
        .inner
        .announce(
            &mitigation_rule(&corrupt).unwrap(),
            common::authority::auth(),
        )
        .await
        .unwrap();
    let pending = ctx
        .repo
        .get_mitigation(pending.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let request = request_withdrawal(
        ctx.repo.as_ref(),
        &pending,
        false,
        "operator",
        "timestamp-fixture",
        "owned pending withdrawal".into(),
        true,
        None,
    )
    .await
    .unwrap();
    let before: Vec<_> = speaker
        .list_active()
        .await
        .unwrap()
        .iter()
        .map(|rule| rule.nlri_hash())
        .collect();
    sqlx::query("UPDATE mitigations SET created_at='infinity'::timestamptz WHERE mitigation_id=$1")
        .bind(corrupt.mitigation_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    let error = reconciler.reconcile().await.unwrap_err();
    assert!(format!("{error:#}").contains("undecodable column"));
    // Ownership validation fails closed for this POP; no write may bypass the corrupt inventory.
    assert_eq!(
        ctx.repo
            .get_mitigation(pending.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Active
    );
    let retained = ctx
        .repo
        .pending_withdrawals(Some("test-pop"))
        .await
        .unwrap();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].operation_id, request.operation_id);
    assert!(retained[0].completed_at.is_none());
    assert_eq!(
        speaker
            .list_active()
            .await
            .unwrap()
            .iter()
            .map(|rule| rule.nlri_hash())
            .collect::<Vec<_>>(),
        before
    );
    assert!(speaker.announcements.lock().unwrap().is_empty());
    assert!(speaker.withdrawals.lock().unwrap().is_empty());
    sqlx::query("UPDATE mitigations SET created_at=$1 WHERE mitigation_id=$2")
        .bind(corrupt.created_at.to_sqlx())
        .bind(corrupt.mitigation_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    // The same loop completes the original pending operation and expiry after repair.
    reconciler.reconcile().await.unwrap();
    assert_eq!(
        ctx.repo
            .get_mitigation(pending.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Withdrawn
    );
    assert_eq!(
        ctx.repo
            .get_mitigation(corrupt.mitigation_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        MitigationStatus::Expired
    );
    assert!(speaker.list_active().await.unwrap().is_empty());
    assert!(speaker.announcements.lock().unwrap().is_empty());
    let deletes = speaker.withdrawals.lock().unwrap().clone();
    assert_eq!(deletes.len(), 2);
    assert!(deletes.contains(&mitigation_rule(&pending).unwrap().nlri_hash()));
    assert!(deletes.contains(&mitigation_rule(&corrupt).unwrap().nlri_hash()));
    let completed: Vec<(uuid::Uuid, bool)> = sqlx::query_as(
        "SELECT operation_id, completed_at IS NOT NULL FROM withdrawal_requests WHERE mitigation_id IN ($1, $2)")
        .bind(pending.mitigation_id).bind(corrupt.mitigation_id).fetch_all(&ctx.pool).await.unwrap();
    assert_eq!(completed.len(), 2);
    assert!(completed.iter().all(|(_, done)| *done));
    assert!(
        completed
            .iter()
            .any(|(operation, _)| *operation == request.operation_id)
    );
    let active = inventory_mitigation("192.0.2.203/32", "test-pop", now, MitigationStatus::Active);
    ctx.repo.insert_mitigation(&active).await.unwrap();
    reconciler.reconcile().await.unwrap();
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    assert_eq!(speaker.announcements.lock().unwrap().len(), 1);
    sqlx::query(
        "UPDATE mitigations SET created_at='-infinity'::timestamptz WHERE mitigation_id=$1",
    )
    .bind(active.mitigation_id)
    .execute(&ctx.pool)
    .await
    .unwrap();
    let error = reconciler.reconcile().await.unwrap_err();
    assert!(format!("{error:#}").contains("undecodable column"));
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    assert_eq!(speaker.announcements.lock().unwrap().len(), 1);
    assert_eq!(speaker.withdrawals.lock().unwrap().len(), 2);
    sqlx::query("UPDATE mitigations SET created_at=$1 WHERE mitigation_id=$2")
        .bind(active.created_at.to_sqlx())
        .bind(active.mitigation_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    reconciler.reconcile().await.unwrap();
    assert_eq!(speaker.announcements.lock().unwrap().len(), 1);
    assert_eq!(speaker.withdrawals.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn migrations_without_a_schema_fails_in_both_formats() {
    let ctx = TestContext::new().await;
    sqlx::query("DROP TABLE schema_migrations")
        .execute(&ctx.pool)
        .await
        .unwrap();
    for format in ["table", "json"] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args(["-f", format, "migrations"])
            .env(
                "DATABASE_URL",
                &ctx.state.settings.storage.connection_string,
            )
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{format}: {output:?}");
        assert!(output.stdout.is_empty(), "{format}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("schema_migrations"));
    }
}

#[tokio::test]
async fn checked_timestamp_cli_rows_fail_with_database_errors_after_valid_controls() {
    let ctx = TestContext::new().await;
    sqlx::query("INSERT INTO operators (username,password_hash,role) VALUES ('timestamp-cli','unused','admin')")
        .execute(&ctx.pool).await.unwrap();
    for (args, table, fields) in [
        (
            vec!["operators", "list"],
            "operators",
            vec!["created_at", "last_login_at"],
        ),
        (vec!["migrations"], "schema_migrations", vec!["applied_at"]),
    ] {
        for field in fields {
            for bad in ["infinity", "-infinity", "280000-01-01 00:00:00+00"] {
                let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                    .args(&args)
                    .env(
                        "DATABASE_URL",
                        &ctx.state.settings.storage.connection_string,
                    )
                    .output()
                    .await
                    .unwrap();
                assert!(
                    output.status.success(),
                    "valid CLI must work before corrupting {table}.{field}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                // Names come only from the fixed fixture cases above, never request input.
                let update = format!("UPDATE {table} SET {field} = $1::text::timestamptz");
                sqlx::query(sqlx::AssertSqlSafe(update))
                    .bind(bad)
                    .execute(&ctx.pool)
                    .await
                    .unwrap();
                let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                    .args(&args)
                    .env(
                        "DATABASE_URL",
                        &ctx.state.settings.storage.connection_string,
                    )
                    .output()
                    .await
                    .unwrap();
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!output.status.success());
                assert!(stderr.contains("database error"), "{stderr}");
                assert!(stderr.contains("undecodable column"), "{stderr}");
                assert!(!stderr.contains("not in the required range"), "{stderr}");
                assert!(!stderr.contains("panicked"), "{stderr}");
                let restore = format!("UPDATE {table} SET {field} = NOW()");
                sqlx::query(sqlx::AssertSqlSafe(restore))
                    .execute(&ctx.pool)
                    .await
                    .unwrap();
            }
        }
    }
}

#[tokio::test]
async fn test_authenticated_timeseries_duration_overflow_matches_postgres_bounds() {
    use argon2::{Argon2, PasswordHasher};
    use jiff::{SignedDuration, Timestamp};
    use prefixd::{
        AppState,
        auth::create_auth_layer,
        bgp::MockAnnouncer,
        config::AuthMode,
        domain::{AttackEvent, AttackEventInput, OperatorRole},
    };
    use std::{collections::BTreeMap, sync::Arc};

    async fn fetch(
        app: &axum::Router,
        cookie: &str,
        metric: &str,
        range: &str,
        bucket: &str,
    ) -> serde_json::Value {
        let uri = format!("/v1/stats/timeseries?metric={metric}&range={range}&bucket={bucket}");
        let response = app
            .clone()
            .oneshot(
                Request::get(&uri)
                    .header("cookie", cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    let ctx = TestContext::new().await;
    let salt = b"timeseries-duration-test";
    let hash = Argon2::default()
        .hash_password_with_salt(b"timeseries-test-password", salt)
        .unwrap()
        .to_string();
    ctx.repo
        .create_operator(
            "timeseries-reader",
            &hash,
            OperatorRole::Viewer,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    let mut settings = ctx.state.settings.clone();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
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
        AuthMode::Credentials,
        false,
    )
    .await;
    let app = prefixd::api::create_router(state, auth);
    for metric in ["events", "mitigations"] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!(
                    "/v1/stats/timeseries?metric={metric}&range=4294967295d&bucket=4294967295h"
                ))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"username":"timeseries-reader","password":"timeseries-test-password"}"#,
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

    let current_hour = || {
        sqlx::query_scalar::<_, jiff_sqlx::Timestamp>(
            "SELECT date_bin('1 hour'::interval, NOW(), '1970-01-01 00:00:00+00'::timestamptz)",
        )
        .fetch_one(&ctx.pool)
    };
    let anchor = current_hour().await.unwrap().to_jiff();
    let mut expected_events = BTreeMap::new();
    for (index, (age_hours, minute)) in [(2, 5), (30, 5), (30, 10), (100, 5), (192, 5)]
        .into_iter()
        .enumerate()
    {
        let bucket = anchor - SignedDuration::from_hours(age_hours);
        let created_at = bucket + SignedDuration::from_mins(minute);
        let mut event = AttackEvent::from_input(
            serde_json::from_value::<AttackEventInput>(serde_json::json!({
                "event_id": format!("timeseries-duration-{index}"),
                "timestamp": created_at,
                "source": "timeseries-test",
                "victim_ip": "203.0.113.200",
                "vector": "udp_flood",
            }))
            .unwrap(),
        );
        event.ingested_at = created_at;
        ctx.repo.insert_event(&event).await.unwrap();
        if age_hours < 168 {
            *expected_events.entry(bucket).or_insert(0_i64) += 1;
        }
    }
    let mut expected_mitigations = BTreeMap::new();
    for (index, (age_hours, minute)) in [(3, 5), (50, 5), (50, 10), (192, 5)]
        .into_iter()
        .enumerate()
    {
        let bucket = anchor - SignedDuration::from_hours(age_hours);
        let created_at = bucket + SignedDuration::from_mins(minute);
        let mut mitigation = inventory_mitigation(
            &format!("203.0.113.{}/32", 150 + index),
            "test1",
            created_at,
            MitigationStatus::Expired,
        );
        mitigation.expires_at = created_at + SignedDuration::from_hours(1);
        ctx.repo.insert_mitigation(&mitigation).await.unwrap();
        if age_hours < 168 {
            *expected_mitigations.entry(bucket).or_insert(0_i64) += 1;
        }
    }
    assert_eq!(expected_events.values().sum::<i64>(), 4);
    assert_eq!(expected_mitigations.values().sum::<i64>(), 3);

    let mut mitigation_buckets = None;
    for (metric, expected) in [
        ("events", &expected_events),
        ("mitigations", &expected_mitigations),
    ] {
        // This interval has one stable epoch bucket; equality cannot race an hourly boundary.
        let reference = fetch(&app, &cookie, metric, "168h", "4294967295m").await;
        assert_eq!(reference["metric"], metric);
        assert_eq!(
            reference["buckets"],
            serde_json::json!([{
                "bucket": Timestamp::UNIX_EPOCH,
                "count": expected.values().sum::<i64>(),
            }])
        );
        if metric == "mitigations" {
            mitigation_buckets = Some(reference["buckets"].clone());
        }
        for range in ["178956971d", "536870912d", "4294967295d"] {
            let actual = fetch(&app, &cookie, metric, range, "4294967295m").await;
            assert_eq!(actual["metric"], metric);
            assert_eq!(
                actual["buckets"], reference["buckets"],
                "metric={metric} range={range}"
            );
        }
        for bucket in ["71582789h", "1073741824h", "4294967295h"] {
            let actual = fetch(&app, &cookie, metric, "168h", bucket).await;
            assert_eq!(actual["metric"], metric);
            assert_eq!(
                actual["buckets"], reference["buckets"],
                "metric={metric} bucket={bucket}"
            );
        }
        for range in ["168h", "178956971d", "536870912d"] {
            let before = current_hour().await.unwrap().to_jiff();
            let series = fetch(&app, &cookie, metric, range, "60m").await;
            let after = current_hour().await.unwrap().to_jiff();
            let buckets = series["buckets"].as_array().unwrap();
            assert_eq!(buckets.len(), 169);
            let last: Timestamp = buckets.last().unwrap()["bucket"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!(
                before <= last && last <= after,
                "DB time must bracket the last bucket"
            );
            let first = last - SignedDuration::from_hours(168);
            let mut remaining = (*expected).clone();
            for (index, row) in buckets.iter().enumerate() {
                let timestamp: Timestamp = row["bucket"].as_str().unwrap().parse().unwrap();
                assert_eq!(
                    timestamp,
                    first + SignedDuration::from_hours(i64::try_from(index).unwrap())
                );
                assert_eq!(
                    row["count"].as_i64().unwrap(),
                    remaining.remove(&timestamp).unwrap_or(0),
                    "metric={metric} range={range} bucket={timestamp}"
                );
            }
            assert!(
                remaining.is_empty(),
                "all seeded in-range buckets must be present"
            );
        }
    }
    let unknown = fetch(&app, &cookie, "unknown", "178956971d", "71582789h").await;
    assert_eq!(unknown["metric"], "unknown");
    assert_eq!(unknown["buckets"], mitigation_buckets.unwrap());
}

#[tokio::test]
async fn duplicate_acknowledgements_count_entries_and_update_each_postgres_row_once() {
    use prefixd::config::AuthMode;
    use std::sync::{Arc, atomic::Ordering::SeqCst};
    use uuid::Uuid;

    let context = TestContext::new().await;
    let speaker = Arc::new(CreationSpeaker::new(context.repo.clone(), 0));
    let mut state = creation_state(&context, speaker.clone(), false);
    let cached = Arc::get_mut(&mut state).unwrap();
    cached.settings.http.auth.mode = AuthMode::Credentials;
    let token = common::mint_token(
        context.repo.as_ref(),
        "duplicate-ack",
        prefixd::domain::TokenScope::Operator,
        None,
    )
    .await;
    let authorization = axum::http::HeaderValue::from_str(&format!("Bearer {token}")).unwrap();
    let app = prefixd::api::create_test_router(state);
    let mut targets = Vec::new();
    for ip in ["203.0.113.10", "203.0.113.11", "203.0.113.12"] {
        let mut request = creation_request("manual", ip, "duplicate-ack-seed");
        request
            .headers_mut()
            .insert("authorization", authorization.clone());
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let json = creation_json(response).await;
        targets.push(Uuid::parse_str(json["mitigation_id"].as_str().unwrap()).unwrap());
    }
    // Count actual UPDATE executions in this fixture's disposable database, across pool connections.
    sqlx::raw_sql(
        r#"
        CREATE TABLE ack_update_receipts (mitigation_id UUID NOT NULL);
        CREATE FUNCTION record_ack_update() RETURNS TRIGGER LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO ack_update_receipts (mitigation_id) VALUES (NEW.mitigation_id);
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER capture_ack_update AFTER UPDATE OF acknowledged_at, acknowledged_by
            ON mitigations FOR EACH ROW EXECUTE FUNCTION record_ack_update();
    "#,
    )
    .execute(&context.pool)
    .await
    .unwrap();
    let original_rules = serde_json::to_value(speaker.list_active().await.unwrap()).unwrap();
    assert_eq!(original_rules.as_array().unwrap().len(), 3);
    assert_eq!(speaker.adds.load(SeqCst), 3);
    let params = prefixd::db::ListParams {
        limit: 10,
        ..Default::default()
    };
    let original_audit =
        serde_json::to_value(context.repo.list_audit(&params).await.unwrap()).unwrap();
    let mut expected_updates = [0_i64; 3];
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
            before.push(context.repo.get_mitigation(*id).await.unwrap().unwrap());
        }
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/mitigations/acknowledge")
                    .header("content-type", "application/json")
                    .header("authorization", authorization.clone())
                    .body(Body::from(
                        serde_json::json!({"mitigation_ids":ids, "operator_id":"forged-actor"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = creation_json(response).await;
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
        if let Some(index) = changed {
            expected_updates[index] += 1;
        }
        for (index, previous) in before.iter().enumerate() {
            let row = context
                .repo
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
            let updates: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM ack_update_receipts WHERE mitigation_id = $1",
            )
            .bind(previous.mitigation_id)
            .fetch_one(&context.pool)
            .await
            .unwrap();
            assert_eq!(
                updates, expected_updates[index],
                "one actual UPDATE per newly acknowledged row"
            );
        }
        assert_eq!(speaker.adds.load(SeqCst), 3);
        assert_eq!(speaker.deletes.load(SeqCst), 0);
        assert_eq!(
            serde_json::to_value(speaker.list_active().await.unwrap()).unwrap(),
            original_rules
        );
        assert_eq!(
            serde_json::to_value(context.repo.list_audit(&params).await.unwrap()).unwrap(),
            original_audit
        );
    }
}

async fn assert_history_and_incident_ids(app: &axum::Router, uris: &[String], ids: &[uuid::Uuid]) {
    for uri in uris {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "uri={uri}");
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        if uri.contains("/history") {
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let mut actual: Vec<uuid::Uuid> = value["mitigations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["mitigation_id"].as_str().unwrap().parse().unwrap())
                .collect();
            let mut expected = ids.to_vec();
            actual.sort();
            expected.sort();
            assert_eq!(actual, expected);
        } else {
            let markdown = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(markdown.contains(&format!("| Total Mitigations | {} |", ids.len())));
            for id in ids {
                assert!(
                    markdown.contains(&id.to_string()),
                    "missing mitigation {id} in {uri}"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_ip_history_and_incident_fail_on_selected_corrupt_mitigations() {
    let context = TestContext::new().await;
    let app = context.router().await;
    let ip = "203.0.113.10";
    let created_at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24);
    let mut ids = Vec::new();
    // Terminal rows allow repeated historical scopes. Distinct timestamps make
    // the unchanged SQL limit unambiguous without adding a new ordering contract.
    for offset in 0..100 {
        let mitigation = inventory_mitigation(
            "203.0.113.10/32",
            "test-pop",
            created_at + jiff::SignedDuration::from_secs(offset),
            MitigationStatus::Expired,
        );
        ids.push(mitigation.mitigation_id);
        context.repo.insert_mitigation(&mitigation).await.unwrap();
    }
    let outside_limit = inventory_mitigation(
        "203.0.113.10/32",
        "test-pop",
        created_at - jiff::SignedDuration::from_secs(1),
        MitigationStatus::Expired,
    );
    let foreign_ip = inventory_mitigation(
        "203.0.113.99/32",
        "test-pop",
        created_at + jiff::SignedDuration::from_secs(101),
        MitigationStatus::Expired,
    );
    for mitigation in [&outside_limit, &foreign_ip] {
        context.repo.insert_mitigation(mitigation).await.unwrap();
    }
    let uris = [
        format!("/v1/ip/{ip}/history?limit=100"),
        format!("/v1/reports/incident?ip={ip}"),
        format!("/v1/reports/incident?mitigation_id={}", ids[99]),
    ];
    // Valid controls include every selected ID in both public response formats.
    assert_history_and_incident_ids(&app, &uris, &ids).await;

    // The oldest selected row is still eligible; silently dropping it would
    // manufacture a successful partial history/report.
    let selected = ids[0];
    let original: (String, String, String) = sqlx::query_as(
        "SELECT match_json, action_params_json, status FROM mitigations WHERE mitigation_id = $1",
    )
    .bind(selected)
    .fetch_one(&context.pool)
    .await
    .unwrap();
    let original_row: serde_json::Value =
        sqlx::query_scalar("SELECT to_jsonb(m) FROM mitigations m WHERE mitigation_id = $1")
            .bind(selected)
            .fetch_one(&context.pool)
            .await
            .unwrap();
    for (kind, corruption) in [
        (
            "match JSON",
            "UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1",
        ),
        (
            "action JSON",
            "UPDATE mitigations SET action_params_json = '{' WHERE mitigation_id = $1",
        ),
        (
            "status",
            "UPDATE mitigations SET status = 'unknown' WHERE mitigation_id = $1",
        ),
    ] {
        sqlx::query(corruption)
            .bind(selected)
            .execute(&context.pool)
            .await
            .unwrap();
        for uri in &uris {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "corrupt {kind}, uri={uri}"
            );
        }
        sqlx::query("UPDATE mitigations SET match_json = $2, action_params_json = $3, status = $4 WHERE mitigation_id = $1")
            .bind(selected).bind(&original.0).bind(&original.1).bind(&original.2)
            .execute(&context.pool).await.unwrap();
        let restored: serde_json::Value =
            sqlx::query_scalar("SELECT to_jsonb(m) FROM mitigations m WHERE mitigation_id = $1")
                .bind(selected)
                .fetch_one(&context.pool)
                .await
                .unwrap();
        assert_eq!(restored, original_row, "exact restoration after {kind}");
        assert_history_and_incident_ids(&app, &uris, &ids).await;
    }

    for excluded in [&foreign_ip, &outside_limit] {
        sqlx::query("UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1")
            .bind(excluded.mitigation_id)
            .execute(&context.pool)
            .await
            .unwrap();
        assert_history_and_incident_ids(&app, &uris, &ids).await;
    }
    // Broadening only the requested history limit makes the same corrupt older
    // row eligible. The fixed incident-report limit remains 100.
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/ip/{ip}/history?limit=101"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn test_mitigation_search_is_literal_complete_and_matches_postgres() {
    use prefixd::db::{ListCursor, MitigationListParams, MockRepository, RepositoryTrait};
    use std::sync::Arc;
    use uuid::Uuid;

    let ctx = TestContext::new().await;
    let repositories: [Arc<dyn RepositoryTrait>; 2] =
        [ctx.repo.clone(), Arc::new(MockRepository::new())];
    let timestamp = "2026-10-27T10:00:00Z".parse().unwrap();
    for repo in repositories {
        for id in 1..=125_u128 {
            let mut mitigation = inventory_mitigation(
                "203.0.113.10/32",
                if id % 2 == 0 { "iad1" } else { "dfw1" },
                timestamp,
                MitigationStatus::Active,
            );
            mitigation.mitigation_id = Uuid::from_u128(id);
            mitigation.customer_id = Some(if id == 125 { "Literal_%\\β" } else { "Acme" }.into());
            mitigation.match_criteria.dst_ports = vec![u16::try_from(id).unwrap()];
            mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
            repo.insert_mitigation(&mitigation).await.unwrap();
        }
        for (query, expected) in [
            ("203.0.113.", 125),
            ("UDP_FLOOD", 125),
            ("acME", 124),
            ("%", 1),
            ("\\", 1),
            ("Β", 1),
            ("x%", 0),
            ("00000000-0000-0000-0000-00000000007D", 1),
            ("", 125),
        ] {
            let mut cursor = None;
            let mut ids = Vec::new();
            loop {
                let page = repo
                    .list_mitigations(
                        None,
                        None,
                        None,
                        None,
                        &MitigationListParams {
                            query: Some(query.into()),
                            limit: 20,
                            cursor,
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                assert!(page.len() <= 20);
                ids.extend(page.iter().map(|row| row.mitigation_id));
                if page.len() < 20 {
                    break;
                }
                let last = page.last().unwrap();
                cursor = Some(ListCursor {
                    timestamp: last.created_at,
                    id: last.mitigation_id,
                });
            }
            assert_eq!(ids.len(), expected, "query {query:?}");
            assert!(
                ids.windows(2).all(|pair| pair[0] > pair[1]),
                "stable unique order for {query:?}"
            );
        }
        let filtered = repo
            .list_mitigations(
                Some(&[MitigationStatus::Active]),
                Some("Acme"),
                None,
                None,
                &MitigationListParams {
                    query: Some("UDP_FLOOD".into()),
                    pop: Some("iad1".into()),
                    limit: 1000,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(filtered.len(), 62);
        assert!(
            filtered
                .iter()
                .all(|row| row.pop == "iad1" && row.customer_id.as_deref() == Some("Acme"))
        );
    }
    let response = ctx
        .router()
        .await
        .oneshot(
            Request::builder()
                .uri("/v1/mitigations?q=Literal_%25%5C%CE%B2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(result["count"], 1);
    assert_eq!(result["mitigations"][0]["customer_id"], "Literal_%\\β");
}

#[tokio::test]
async fn mitigations_can_be_listed_by_the_next_to_expire() {
    use prefixd::db::{
        ListCursor, MitigationListParams, MitigationSort, MockRepository, RepositoryTrait,
    };
    use std::sync::Arc;
    use uuid::Uuid;

    let ctx = TestContext::new().await;
    let repositories: [Arc<dyn RepositoryTrait>; 2] =
        [ctx.repo.clone(), Arc::new(MockRepository::new())];
    let now: jiff::Timestamp = "2026-10-27T10:00:00Z".parse().unwrap();
    let minutes = jiff::SignedDuration::from_mins;
    // ID, minutes since it was added, minutes that are left. 2, 5 and 6 end together, 4 is overdue.
    let live = [
        (1_u128, 5, 60),
        (2, 4, 10),
        (3, 3, 30),
        (4, 2, -3),
        (5, 1, 10),
        (6, 0, 10),
    ];
    let by_end = [4_u128, 2, 5, 6, 3, 1].map(Uuid::from_u128);
    let newest_first = [6_u128, 5, 4, 3, 2, 1].map(Uuid::from_u128);
    let statuses = [MitigationStatus::Active, MitigationStatus::Escalated];

    for repo in &repositories {
        for (id, age, left) in live.into_iter().chain([(7, 90, -80)]) {
            let mut mitigation = inventory_mitigation(
                "203.0.113.10/32",
                "iad1",
                now - minutes(age),
                if id == 7 {
                    MitigationStatus::Expired
                } else {
                    MitigationStatus::Active
                },
            );
            mitigation.mitigation_id = Uuid::from_u128(id);
            mitigation.expires_at = now + minutes(left);
            mitigation.match_criteria.dst_ports = vec![u16::try_from(id).unwrap()];
            mitigation.scope_hash = mitigation.match_criteria.compute_scope_hash();
            repo.insert_mitigation(&mitigation).await.unwrap();
        }
        for limit in 1..=7 {
            for (sort, expected) in [
                (MitigationSort::ExpiresAt, by_end),
                (MitigationSort::CreatedAt, newest_first),
            ] {
                let mut ids = Vec::new();
                let mut cursor = None;
                loop {
                    let params = MitigationListParams {
                        limit,
                        sort,
                        cursor,
                        ..Default::default()
                    };
                    let page = repo
                        .list_mitigations(Some(&statuses), None, None, None, &params)
                        .await
                        .unwrap();
                    let Some(last) = page.last() else { break };
                    cursor = Some(ListCursor {
                        timestamp: match sort {
                            MitigationSort::CreatedAt => last.created_at,
                            MitigationSort::ExpiresAt => last.expires_at,
                        },
                        id: last.mitigation_id,
                    });
                    ids.extend(page.iter().map(|row| row.mitigation_id));
                }
                assert_eq!(ids, expected, "{sort:?} with {limit} in a page");
            }
        }
    }

    let app = ctx.router().await;
    let get = async |query: String| {
        let uri = format!("/v1/mitigations?status=active&limit=2{query}");
        let request = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        )
    };
    for (sort, prefix, expected) in [
        ("&sort=expires_at", "mx1.", by_end),
        ("&sort=created_at", "m1.", newest_first),
        ("", "m1.", newest_first),
    ] {
        let mut ids = Vec::new();
        let mut next = String::new();
        loop {
            let (status, page) = get(format!("{sort}{next}")).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            for row in page["mitigations"].as_array().unwrap() {
                ids.push(
                    row["mitigation_id"]
                        .as_str()
                        .unwrap()
                        .parse::<Uuid>()
                        .unwrap(),
                );
            }
            let Some(cursor) = page["next_cursor"].as_str() else {
                break;
            };
            assert!(cursor.starts_with(prefix), "{sort}: {cursor}");
            next = format!("&cursor={cursor}");
        }
        assert_eq!(ids, expected, "{sort}");
    }

    let (_, page) = get("&sort=expires_at".into()).await;
    let by_end_cursor = page["next_cursor"].as_str().unwrap();
    let (_, page) = get(String::new()).await;
    let newest_cursor = page["next_cursor"].as_str().unwrap();
    for query in [
        "&sort=".to_string(),
        "&sort=expires".into(),
        "&sort=EXPIRES_AT".into(),
        format!("&cursor={by_end_cursor}"),
        format!("&sort=expires_at&cursor={newest_cursor}"),
    ] {
        let (status, body) = get(query.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }
}

#[tokio::test]
async fn test_event_search_is_literal_complete_and_matches_postgres() {
    use prefixd::db::{EventListParams, ListCursor, ListParams, MockRepository, RepositoryTrait};
    use prefixd::domain::{AttackEvent, AttackEventInput};
    use std::sync::Arc;
    use uuid::Uuid;

    let ctx = TestContext::new().await;
    let repositories: [Arc<dyn RepositoryTrait>; 2] =
        [ctx.repo.clone(), Arc::new(MockRepository::new())];
    let timestamp = "2026-10-27T10:00:00Z".parse().unwrap();
    for repo in repositories {
        for id in 1..=225_u128 {
            let input: AttackEventInput = serde_json::from_value(serde_json::json!({
                "timestamp": timestamp, "source": if id == 1 { "Literal_%\\β" } else if id == 2 { "All" } else { "all" },
                "victim_ip": if id == 1 { "2001:db8::abc" } else { "203.0.113.10" },
                "vector": "udp_flood"
            })).unwrap();
            let mut event = AttackEvent::from_input(input);
            event.event_id = Uuid::from_u128(id);
            event.ingested_at = timestamp;
            if id == 1 {
                event.vector = "All".into();
            } else if id == 2 {
                event.vector = "Β_%".into();
            }
            repo.insert_event(&event).await.unwrap();
        }
        for (query, expected) in [
            ("", 225),
            ("203.0.113.", 224),
            ("DB8::ABC", 1),
            ("UDP_FLOOD", 0),
            ("literal", 0),
            ("%", 0),
            ("\\", 0),
            ("Β", 0),
            ("x%", 0),
            ("00000000-0000-0000-0000-0000000000E1", 1),
        ] {
            let mut cursor = None;
            let mut ids = Vec::new();
            loop {
                let page = repo
                    .list_events_filtered(&EventListParams {
                        query: Some(query.into()),
                        pagination: ListParams {
                            limit: 20,
                            cursor,
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                assert!(page.len() <= 20);
                ids.extend(page.iter().map(|row| row.event_id));
                if page.len() < 20 {
                    break;
                }
                let last = page.last().unwrap();
                cursor = Some(ListCursor {
                    timestamp: last.ingested_at,
                    id: last.event_id,
                });
            }
            assert_eq!(ids.len(), expected, "query {query:?}");
            assert!(
                ids.windows(2).all(|pair| pair[0] > pair[1]),
                "stable unique order for {query:?}"
            );
        }
        for (source, vector, expected) in [
            (Some("All"), None, 1),
            (Some("all"), None, 223),
            (Some("ALL"), None, 0),
            (Some("Literal_%\\β"), Some("All"), 1),
            (None, Some("all"), 0),
            (None, Some("udp_flood"), 223),
            (Some("All"), Some("Β_%"), 1),
            (Some("All"), Some("β_%"), 0),
            (Some("All"), Some("All"), 0),
        ] {
            let page = repo
                .list_events_filtered(&EventListParams {
                    source: source.map(str::to_owned),
                    vector: vector.map(str::to_owned),
                    pagination: ListParams {
                        limit: 1000,
                        start: Some(timestamp),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(page.len(), expected, "{source:?} {vector:?}");
        }
        let old = repo
            .list_events(&ListParams {
                limit: 1000,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(old.len(), 225);
        assert!(
            repo.list_events_filtered(&EventListParams {
                pagination: ListParams {
                    limit: 20,
                    end: Some(timestamp),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap()
            .is_empty()
        );
    }
    let app = ctx.router().await;
    for (query, expected) in [
        ("q=DB8&source=Literal_%25%5C%CE%B2&vector=All", 1),
        ("source=All", 1),
        ("source=all", 223),
        ("vector=all", 0),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/events?limit=1000&{query}"))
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
        assert_eq!(json["count"], expected);
    }
}

#[tokio::test]
async fn test_event_mitigation_filter_pages_past_one_thousand_without_gaps() {
    use prefixd::db::{EventListParams, ListCursor, ListParams, MockRepository, RepositoryTrait};
    use prefixd::domain::{AttackEvent, AttackEventInput, EventOutcome, EventOutcomeRecord};
    use std::sync::Arc;
    use uuid::Uuid;

    let ctx = TestContext::new().await;
    let repositories: [Arc<dyn RepositoryTrait>; 2] =
        [ctx.repo.clone(), Arc::new(MockRepository::new())];
    let rule = Uuid::from_u128(0x1234_5678);
    let base = "2026-10-27T10:00:00Z".parse::<jiff::Timestamp>().unwrap();
    let event_id = |id: u128| Uuid::from_u128(0x1000_0000_0000_0000_0000_0000_0000_0000 + id);

    for repo in repositories {
        for id in 1..=1005_u128 {
            let mut event = AttackEvent::from_input(
                serde_json::from_value::<AttackEventInput>(serde_json::json!({
                    "event_id": format!("rule-{id}"),
                    "timestamp": base + jiff::SignedDuration::from_secs(id as i64),
                    "source": "rule-test",
                    "victim_ip": "203.0.113.10",
                    "vector": "udp_flood",
                }))
                .unwrap(),
            );
            event.event_id = event_id(id);
            event.ingested_at = base + jiff::SignedDuration::from_secs(id as i64);
            repo.insert_event(&event).await.unwrap();
            repo.record_event_outcome(
                event.event_id,
                &EventOutcomeRecord::new(EventOutcome::Mitigated, None, vec![rule]),
                None,
            )
            .await
            .unwrap();
        }
        let other = Uuid::from_u128(0xdead_beef);
        for id in 5000..5050_u128 {
            let mut event = AttackEvent::from_input(
                serde_json::from_value::<AttackEventInput>(serde_json::json!({
                    "event_id": format!("other-{id}"),
                    "timestamp": base + jiff::SignedDuration::from_secs(id as i64),
                    "source": "rule-test",
                    "victim_ip": "203.0.113.10",
                    "vector": "udp_flood",
                }))
                .unwrap(),
            );
            event.event_id = event_id(id);
            event.ingested_at = base + jiff::SignedDuration::from_secs(id as i64);
            repo.insert_event(&event).await.unwrap();
            repo.record_event_outcome(
                event.event_id,
                &EventOutcomeRecord::new(EventOutcome::Mitigated, None, vec![other]),
                None,
            )
            .await
            .unwrap();
        }
        for id in 6000..6005_u128 {
            let mut event = AttackEvent::from_input(
                serde_json::from_value::<AttackEventInput>(serde_json::json!({
                    "event_id": format!("unban-{id}"),
                    "action": "unban",
                    "timestamp": base + jiff::SignedDuration::from_secs(id as i64),
                    "source": "rule-test",
                    "victim_ip": "203.0.113.10",
                    "vector": "udp_flood",
                }))
                .unwrap(),
            );
            event.event_id = event_id(id);
            event.ingested_at = base + jiff::SignedDuration::from_secs(id as i64);
            repo.insert_event(&event).await.unwrap();
            repo.record_event_outcome(
                event.event_id,
                &EventOutcomeRecord::new(EventOutcome::Withdrawn, None, vec![rule]),
                None,
            )
            .await
            .unwrap();
        }

        let mut seen = Vec::new();
        let mut cursor = None;
        let mut first = true;
        for page_index in 0..=4 {
            let page = repo
                .list_events_filtered(&EventListParams {
                    pagination: ListParams {
                        limit: 400,
                        cursor,
                        ..Default::default()
                    },
                    mitigation_id: Some(rule),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(page_index < 4, "cursor did not advance the walk");
            if first {
                first = false;
                assert_eq!(page.len(), 400);
                // A report that arrives while the walk is open is newer than
                // the first page and must not disturb the continuation.
                let mut newer = AttackEvent::from_input(
                    serde_json::from_value::<AttackEventInput>(serde_json::json!({
                        "event_id": "rule-new",
                        "timestamp": base + jiff::SignedDuration::from_secs(10_000),
                        "source": "rule-test",
                        "victim_ip": "203.0.113.10",
                        "vector": "udp_flood",
                    }))
                    .unwrap(),
                );
                newer.event_id = event_id(2000);
                newer.ingested_at = base + jiff::SignedDuration::from_secs(10_000);
                repo.insert_event(&newer).await.unwrap();
                repo.record_event_outcome(
                    newer.event_id,
                    &EventOutcomeRecord::new(EventOutcome::Mitigated, None, vec![rule]),
                    None,
                )
                .await
                .unwrap();
            }
            seen.extend(page.iter().map(|event| event.event_id));
            if page.len() < 400 {
                break;
            }
            let last = page.last().unwrap();
            cursor = Some(ListCursor {
                timestamp: last.ingested_at,
                id: last.event_id,
            });
        }
        let expected: Vec<_> = (1..=1005_u128).rev().map(event_id).collect();
        assert_eq!(seen, expected, "gap, duplicate or wrong order in the walk");
        assert!(!seen.contains(&event_id(2000)));

        let fresh = repo
            .list_events_filtered(&EventListParams {
                pagination: ListParams {
                    limit: 1,
                    ..Default::default()
                },
                mitigation_id: Some(rule),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].event_id, event_id(2000));
    }
}

/// Without its own step for the rule, PostgreSQL expects the reports of a rule
/// everywhere in the time index of the source and reads all newer events first.
#[tokio::test]
async fn test_event_mitigation_filter_with_a_source_reads_the_rule_index() {
    use prefixd::db::{EventListParams, ListParams, Repository, RepositoryTrait};

    let ctx = TestContext::new().await;
    let rule = uuid::Uuid::from_u128(0x1234_5678);
    sqlx::query(
        "INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, outcome, outcome_mitigation_ids)
         SELECT gen_random_uuid(), 'plan-' || n, 'rule-test', now(),
                now() - make_interval(secs => n), '203.0.113.10', 'udp_flood', 'ban', 'extended',
                ARRAY[CASE WHEN n > 19000 THEN $1 ELSE gen_random_uuid() END]
         FROM generate_series(1, 20000) AS n",
    )
    .bind(rule)
    .execute(&ctx.pool)
    .await
    .unwrap();
    sqlx::query("ANALYZE events")
        .execute(&ctx.pool)
        .await
        .unwrap();

    // One connection, so that it reports its own reads before they are checked.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(ctx.pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let listed = Repository::new(pool.clone())
        .list_events_filtered(&EventListParams {
            pagination: ListParams {
                limit: 20,
                ..Default::default()
            },
            source: Some("rule-test".into()),
            mitigation_id: Some(rule),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(listed.len(), 20);
    assert!(
        listed
            .iter()
            .all(|event| event.outcome.outcome_mitigation_ids == [rule])
    );
    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(&pool)
        .await
        .unwrap();
    let scans: Vec<(String, i64)> = sqlx::query_as(
        "SELECT indexrelname::text, idx_scan FROM pg_stat_user_indexes
         WHERE indexrelname IN ('idx_events_outcome_mitigation_ids', 'idx_events_source')
         ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scans,
        [
            ("idx_events_outcome_mitigation_ids".to_string(), 1),
            ("idx_events_source".to_string(), 0)
        ]
    );
}

#[tokio::test]
async fn test_event_outcomes_replay_filter_and_write_once_postgres_mock_parity() {
    use prefixd::db::{EventListParams, ListParams, MockRepository, RepositoryTrait};
    use prefixd::domain::{AttackEvent, EventOutcome, EventOutcomeRecord};
    use std::sync::Arc;

    let ctx = TestContext::new().await;
    // A database from before migration 020, with a stored event.
    sqlx::raw_sql(
        "ALTER TABLE events DROP COLUMN outcome, DROP COLUMN outcome_reason,
             DROP COLUMN outcome_mitigation_ids;
         INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
             victim_ip, vector, top_dst_ports_json, action)
         VALUES (gen_random_uuid(), 'legacy', 'replay', now(), now() - interval '1 minute',
             '203.0.113.30', 'udp_flood', '[]', 'ban');
         DELETE FROM schema_migrations WHERE version = 20;",
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
    // Replay is repeatable and infers no outcome for an older event.
    for _ in 0..2 {
        prefixd::db::init_postgres_pool(&ctx.state.settings.storage.connection_string)
            .await
            .unwrap();
    }
    let raw: Vec<(Option<String>, Option<String>, Vec<uuid::Uuid>)> =
        sqlx::query_as("SELECT outcome, outcome_reason, outcome_mitigation_ids FROM events")
            .fetch_all(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(raw, [(None, None, Vec::new())]);
    // A value a newer controller wrote reads, and filters, as not_recorded.
    sqlx::raw_sql(
        "INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
             victim_ip, vector, top_dst_ports_json, action, outcome)
         VALUES (gen_random_uuid(), 'future', 'replay', now(), now() - interval '2 minutes',
             '203.0.113.30', 'udp_flood', '[]', 'ban', 'future_outcome');",
    )
    .execute(&ctx.pool)
    .await
    .unwrap();

    let mock = Arc::new(MockRepository::new());
    let older = ctx
        .repo
        .list_events(&ListParams {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(older.len(), 2);
    for event in &older {
        assert_eq!(event.outcome, EventOutcomeRecord::default());
        mock.insert_event(event).await.unwrap();
    }

    let repositories: [Arc<dyn RepositoryTrait>; 2] = [ctx.repo.clone(), mock];
    for repo in repositories {
        let input = |external: &str| -> prefixd::domain::AttackEventInput {
            serde_json::from_value(serde_json::json!({
                "event_id": external, "timestamp": "2026-11-14T00:00:00Z",
                "source": "replay", "victim_ip": "203.0.113.31", "vector": "udp_flood",
            }))
            .unwrap()
        };
        let mitigated = AttackEvent::from_input(input("mitigated"));
        let refused = AttackEvent::from_input(input("refused"));
        let mitigation_id = uuid::Uuid::new_v4();
        repo.insert_event(&mitigated).await.unwrap();
        repo.insert_event(&refused).await.unwrap();
        let record = EventOutcomeRecord::new(EventOutcome::Mitigated, None, vec![mitigation_id]);
        repo.record_event_outcome(mitigated.event_id, &record, None)
            .await
            .unwrap();
        let refusal = EventOutcomeRecord::new(
            EventOutcome::GuardrailRejected,
            Some("guardrail violation: no allowed ports for service".into()),
            Vec::new(),
        );
        repo.record_event_outcome(refused.event_id, &refusal, None)
            .await
            .unwrap();
        // Written once.
        repo.record_event_outcome(refused.event_id, &record, None)
            .await
            .unwrap();

        let list = |outcomes: Option<Vec<EventOutcome>>| {
            let repo = repo.clone();
            async move {
                repo.list_events_filtered(&EventListParams {
                    pagination: ListParams {
                        limit: 10,
                        ..Default::default()
                    },
                    outcomes,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_iter()
                .map(|event| (event.external_event_id.unwrap(), event.outcome))
                .collect::<Vec<_>>()
            }
        };
        let all = list(None).await;
        assert_eq!(all.len(), 4);
        assert!(all.contains(&("mitigated".into(), record.clone())));
        assert!(all.contains(&("refused".into(), refusal.clone())));
        assert_eq!(
            list(Some(vec![EventOutcome::NotRecorded])).await,
            [
                ("legacy".into(), EventOutcomeRecord::default()),
                ("future".into(), EventOutcomeRecord::default())
            ]
        );
        let mut refused_or_legacy = list(Some(vec![
            EventOutcome::GuardrailRejected,
            EventOutcome::NotRecorded,
        ]))
        .await
        .into_iter()
        .map(|(external, _)| external)
        .collect::<Vec<_>>();
        refused_or_legacy.sort();
        assert_eq!(refused_or_legacy, ["future", "legacy", "refused"]);
        assert!(list(Some(vec![EventOutcome::Safelisted])).await.is_empty());
    }
}

mod api_tokens {
    use super::*;
    use jiff::{SignedDuration, Timestamp};
    use prefixd::auth::token::{NewToken, RotateToken, create, hash, revoke, rotate, verify};
    use prefixd::db::{ListParams, RepositoryTrait};
    use prefixd::domain::{AccessWriter, ActingSession, NewOidcGrant, OperatorRole, TokenScope};
    use prefixd::error::PrefixdError;
    use std::sync::Arc;

    fn request(name: &str, scope: TokenScope, source: Option<&str>, pop: Option<&str>) -> NewToken {
        NewToken {
            name: name.into(),
            scope,
            source: source.map(Into::into),
            pop: pop.map(Into::into),
            expires_at: None,
        }
    }

    async fn last_used(repo: &dyn RepositoryTrait, secret: &str) -> Option<Timestamp> {
        repo.get_api_token_by_hash(&hash(secret))
            .await
            .unwrap()
            .unwrap()
            .last_used_at
    }

    async fn token_audits(repo: &dyn RepositoryTrait) -> Vec<(String, Option<String>)> {
        repo.list_audit(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.target_type.as_deref() == Some("api_token"))
        .map(|entry| (entry.action, entry.actor_id))
        .collect()
    }

    /// The PostgreSQL repository stores only the hash, writes each management
    /// audit row with its change, never reuses a name, revokes idempotently and
    /// throttles `last_used_at` in SQL.
    #[tokio::test]
    async fn tokens_round_trip_through_postgres() {
        let ctx = TestContext::new().await;
        let repo = ctx.repo.as_ref();
        let now: Timestamp = "2026-11-15T12:00:00Z".parse().unwrap();
        let (token, secret) = create(
            repo,
            request(
                "fnm-pop1",
                TokenScope::Ingest,
                Some("fastnetmon"),
                Some("pop-a"),
            ),
            "admin",
            &prefixd::domain::AccessWriter::LocalCli,
            now,
        )
        .await
        .unwrap();
        let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM api_tokens")
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
        assert_eq!(stored, hash(&secret));
        let columns: String = sqlx::query_scalar(
            "SELECT string_agg(column_name, ',') FROM information_schema.columns WHERE table_name = 'api_tokens'",
        )
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        assert!(!columns.contains("secret") && !columns.contains("plaintext"));
        assert_eq!(
            repo.get_api_token_by_hash(&hash(&secret)).await.unwrap(),
            Some(token.clone())
        );
        assert_eq!(repo.get_api_token_by_hash(&[0; 32]).await.unwrap(), None);
        create(
            repo,
            request("automation", TokenScope::Operator, None, None),
            "other",
            &prefixd::domain::AccessWriter::LocalCli,
            now,
        )
        .await
        .unwrap();
        let names = |tokens: Vec<prefixd::domain::ApiToken>| -> Vec<String> {
            tokens.into_iter().map(|token| token.name).collect()
        };
        assert_eq!(
            names(repo.list_api_tokens(None).await.unwrap()),
            ["automation", "fnm-pop1"]
        );
        assert_eq!(
            names(repo.list_api_tokens(Some("admin")).await.unwrap()),
            ["fnm-pop1"]
        );

        // The SQL throttle: a stamp within the interval is not rewritten.
        let stale = |at: Timestamp| at - SignedDuration::from_secs(60);
        repo.touch_api_token(token.token_id, now, stale(now))
            .await
            .unwrap();
        repo.touch_api_token(
            token.token_id,
            now + SignedDuration::from_secs(59),
            stale(now + SignedDuration::from_secs(59)),
        )
        .await
        .unwrap();
        assert_eq!(last_used(repo, &secret).await, Some(now));
        repo.touch_api_token(
            token.token_id,
            now + SignedDuration::from_secs(60),
            stale(now + SignedDuration::from_secs(60)),
        )
        .await
        .unwrap();
        assert_eq!(
            last_used(repo, &secret).await,
            Some(now + SignedDuration::from_secs(60))
        );

        let first = revoke(
            repo,
            "fnm-pop1",
            "admin",
            now + SignedDuration::from_secs(90),
        )
        .await
        .unwrap();
        let second = revoke(
            repo,
            "fnm-pop1",
            "other",
            now + SignedDuration::from_secs(95),
        )
        .await
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(first.revoked_by.as_deref(), Some("admin"));
        // A stamp for a request verified just before the revocation is not
        // written after it, even when the stored stamp is stale.
        let later = now + SignedDuration::from_secs(600);
        repo.touch_api_token(token.token_id, later, stale(later))
            .await
            .unwrap();
        assert_eq!(
            last_used(repo, &secret).await,
            Some(now + SignedDuration::from_secs(60)),
            "a revoked token is never stamped"
        );
        let error = create(
            repo,
            request("fnm-pop1", TokenScope::Operator, None, None),
            "admin",
            &prefixd::domain::AccessWriter::LocalCli,
            now,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, prefixd::error::PrefixdError::Conflict { .. }),
            "{error}"
        );
        let mut audits = token_audits(repo).await;
        audits.sort();
        assert_eq!(
            audits,
            [
                ("api_token.create".to_string(), Some("admin".to_string())),
                ("api_token.create".to_string(), Some("other".to_string())),
                ("api_token.revoke".to_string(), Some("admin".to_string())),
            ]
        );
        let details: String = sqlx::query_scalar(
            "SELECT string_agg(details_json, ' ') FROM audit_log WHERE target_type = 'api_token'",
        )
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        assert!(details.contains("fastnetmon") && details.contains("pop-a"));
        assert!(!details.contains(&secret[8..]) && !details.contains(&hex::encode(hash(&secret))));
    }

    async fn seed_expiry_token(
        pool: &sqlx::PgPool,
        name: &str,
        scope: TokenScope,
        pop: Option<&str>,
        expires_at: Option<Timestamp>,
        last_used_at: Option<Timestamp>,
        revoked_at: Option<Timestamp>,
    ) {
        let source = (scope == TokenScope::Ingest).then_some("fastnetmon");
        let token_hash = hash(name);
        sqlx::query(
            "INSERT INTO api_tokens
             (name, token_hash, scope, source, pop, created_by, expires_at, last_used_at, revoked_at, revoked_by)
             VALUES ($1, $2, $3, $4, $5, 'fixture', $6, $7, $8, $9)",
        )
        .bind(name)
        .bind(&token_hash[..])
        .bind(scope.as_str())
        .bind(source)
        .bind(pop)
        .bind(expires_at.map(ToSqlx::to_sqlx))
        .bind(last_used_at.map(ToSqlx::to_sqlx))
        .bind(revoked_at.map(ToSqlx::to_sqlx))
        .bind(revoked_at.map(|_| "fixture"))
        .execute(pool)
        .await
        .unwrap();
    }

    async fn assert_expiry_counts(
        repo: &dyn RepositoryTrait,
        pop: &str,
        now: Timestamp,
        soon: [i64; 3],
        recent: [i64; 3],
        other: [i64; 3],
    ) {
        let counts = repo.api_token_expiry_counts(pop, now).await.unwrap();
        assert_eq!(counts.soon, soon, "{pop} soon");
        assert_eq!(
            counts.expired_recent_use, recent,
            "{pop} expired_recent_use"
        );
        assert_eq!(counts.expired_other, other, "{pop} expired_other");
    }

    #[tokio::test]
    async fn token_expiry_counts_boundaries_scopes_and_pops_postgres() {
        use TokenScope::{Admin, Ingest, Operator};

        let ctx = TestContext::new().await;
        let now: Timestamp = "2026-11-15T12:00:00Z".parse().unwrap();
        let start = now - SignedDuration::from_hours(24 * 14);
        let end = now + SignedDuration::from_hours(24 * 14);
        let ms = SignedDuration::from_millis(1);
        let local = Some("pop-a");
        let foreign = Some("pop-b");
        assert_expiry_counts(ctx.repo.as_ref(), "pop-a", now, [0; 3], [0; 3], [0; 3]).await;
        // Scope, binding, expiry, last use, revocation. The local and shared
        // rows contribute to different buckets so missing either is visible.
        let rows = [
            (Ingest, local, Some(now + ms), None, None),
            (Operator, local, Some(end), None, None),
            (Operator, None, Some(end - ms), None, None),
            (Admin, foreign, Some(end), None, None),
            (Ingest, None, Some(now), Some(start), None),
            (Ingest, local, Some(now - ms), Some(start + ms), None),
            (Admin, local, Some(now), Some(now - ms), None),
            (Operator, local, Some(now), Some(start - ms), None),
            (Admin, None, Some(start), None, None),
            (Admin, local, Some(start + ms), None, None),
            (Ingest, foreign, Some(start), None, None),
            // Excluded even when queried from the bound POP.
            (Ingest, local, Some(end + ms), None, None),
            (Operator, local, Some(start - ms), None, None),
            (Admin, local, None, None, None),
            (Ingest, local, Some(end), None, Some(now)),
            (Ingest, None, Some(now), Some(start), Some(now)),
        ];
        for (i, (scope, pop, expiry, used, revoked)) in rows.into_iter().enumerate() {
            seed_expiry_token(
                &ctx.pool,
                &format!("fixture-{i}"),
                scope,
                pop,
                expiry,
                used,
                revoked,
            )
            .await;
        }
        let reads = ctx
            .repo
            .clone()
            .for_bounded_reads(tokio::time::Instant::now() + std::time::Duration::from_secs(10))
            .unwrap();
        let repo = reads.as_ref();
        assert_expiry_counts(repo, "pop-a", now, [1, 2, 0], [2, 0, 1], [0, 1, 2]).await;
        assert_expiry_counts(repo, "pop-b", now, [0, 1, 1], [1, 0, 0], [1, 0, 1]).await;
        assert_expiry_counts(repo, "pop-c", now, [0, 1, 0], [1, 0, 0], [0, 0, 1]).await;
    }

    #[tokio::test]
    async fn token_expiry_locked_read_recovers_after_timeout_and_cancellation() {
        use std::time::Duration as StdDuration;
        use tokio::time::{Instant, timeout};

        let ctx = TestContext::new().await;
        let now = Timestamp::now();
        seed_expiry_token(
            &ctx.pool,
            "fixture",
            TokenScope::Ingest,
            None,
            Some(now + SignedDuration::from_hours(24)),
            None,
            None,
        )
        .await;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(StdDuration::from_secs(5))
            .connect_with(ctx.pool.connect_options().as_ref().clone())
            .await
            .unwrap();
        let repo = Arc::new(prefixd::db::Repository::new(pool.clone()));
        for cancel in [false, true] {
            let mut holder = ctx.pool.begin().await.unwrap();
            let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *holder)
                .await
                .unwrap();
            sqlx::query("LOCK TABLE api_tokens IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *holder)
                .await
                .unwrap();
            let view = repo
                .clone()
                .for_bounded_reads(Instant::now() + StdDuration::from_secs(2))
                .unwrap();
            let reading =
                tokio::spawn(async move { view.api_token_expiry_counts("pop-a", now).await });
            timeout(EVENT_WAIT, async {
                loop {
                    let waiting: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                         WHERE $1 = ANY(pg_blocking_pids(pid)) AND query LIKE '%api_tokens%'
                           AND datname = current_database())",
                    )
                    .bind(blocker)
                    .fetch_one(&ctx.pool)
                    .await
                    .unwrap();
                    if waiting {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("expiry count must reach the table lock");
            if cancel {
                reading.abort();
                assert!(reading.await.unwrap_err().is_cancelled());
            } else {
                let failed = timeout(StdDuration::from_secs(3), reading)
                    .await
                    .expect("locked read must time out without unlocking")
                    .unwrap()
                    .unwrap_err();
                assert_eq!(failed.sqlstate().as_deref(), Some("57014"));
            }
            // Probe the only slot before releasing the lock. In the cancellation
            // case the server-side timeout must bound any SQL still in flight.
            let limit: String = timeout(
                StdDuration::from_secs(4),
                sqlx::query_scalar("SHOW statement_timeout").fetch_one(&pool),
            )
            .await
            .expect("locked read pinned the only connection")
            .unwrap();
            assert_eq!(limit, "0");
            holder.rollback().await.unwrap();
            let recovered = repo
                .clone()
                .for_bounded_reads(Instant::now() + StdDuration::from_secs(3))
                .unwrap();
            assert_expiry_counts(recovered.as_ref(), "pop-a", now, [1, 0, 0], [0; 3], [0; 3]).await;
        }
    }

    fn controller(ctx: &TestContext, pop: &str, active: bool) -> axum::Router {
        controller_on(ctx, ctx.pool.clone(), pop, active)
    }

    fn controller_on(
        ctx: &TestContext,
        pool: sqlx::PgPool,
        pop: &str,
        active: bool,
    ) -> axum::Router {
        let mut settings = ctx.state.settings.clone();
        settings.pop = pop.into();
        settings.http.auth.mode = prefixd::config::AuthMode::Credentials;
        let state = prefixd::AppState::new(
            settings,
            common::test_inventory(),
            common::test_playbooks(),
            Arc::new(prefixd::db::Repository::new(pool)),
            Arc::new(prefixd::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap()
        .with_fence(Arc::new(prefixd::fence::ControllerFence::new(active)))
        .unwrap();
        prefixd::api::create_test_router(state)
    }

    async fn get(app: &axum::Router, secret: &str) -> (StatusCode, String) {
        let response = app
            .clone()
            .oneshot(
                Request::get("/v1/mitigations")
                    .header("authorization", format!("Bearer {secret}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// Two POPs share one database. A POP-A token is refused on POP B's
    /// controller with 403 naming its POP, a null-POP token works on both, and
    /// only the active controller stamps `last_used_at`.
    #[tokio::test]
    async fn pop_binding_holds_across_controllers_on_a_shared_database() {
        let ctx = TestContext::new().await;
        let now = Timestamp::now();
        let (_, pop_a) = create(
            ctx.repo.as_ref(),
            request("pop-a-only", TokenScope::Operator, None, Some("pop-a")),
            "admin",
            &prefixd::domain::AccessWriter::LocalCli,
            now,
        )
        .await
        .unwrap();
        let (_, any) = create(
            ctx.repo.as_ref(),
            request("any-pop", TokenScope::Operator, None, None),
            "admin",
            &prefixd::domain::AccessWriter::LocalCli,
            now,
        )
        .await
        .unwrap();
        let a = controller(&ctx, "pop-a", true);
        // POP B's repository has one connection. A stamp spawned by a request
        // queues for it before any later query on the same pool, and the pool
        // hands connections out in order, so a query that returns after the
        // request proves no stamp is still in flight.
        let b_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&ctx.state.settings.storage.connection_string)
            .await
            .unwrap();
        let b = controller_on(&ctx, b_pool.clone(), "pop-b", false);
        assert_eq!(get(&a, &pop_a).await.0, StatusCode::OK);
        let (status, body) = get(&b, &pop_a).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            body.contains("bound to POP") && body.contains("pop-a"),
            "{body}"
        );
        assert!(!body.contains(&pop_a[8..]));
        // The standby POP B reads the null-POP token but writes nothing.
        assert_eq!(get(&b, &any).await.0, StatusCode::OK);
        let stamped = |name: &'static str| {
            let pool = ctx.pool.clone();
            async move {
                sqlx::query_scalar::<_, Option<jiff_sqlx::Timestamp>>(
                    "SELECT last_used_at FROM api_tokens WHERE name = $1",
                )
                .bind(name)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        // Handshake: let any spawned stamp start, then wait behind it.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        sqlx::query("SELECT 1").execute(&b_pool).await.unwrap();
        assert_eq!(stamped("any-pop").await, None, "a standby mutates nothing");
        // The active controller stamps in a background task.
        assert_eq!(get(&a, &any).await.0, StatusCode::OK);
        let wait = |name: &'static str| {
            let stamped = &stamped;
            async move {
                tokio::time::timeout(EVENT_WAIT, async {
                    loop {
                        if let Some(at) = stamped(name).await {
                            return at;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("the active controller stamps last_used_at")
            }
        };
        wait("any-pop").await;
        wait("pop-a-only").await;
        // Revocation takes effect on the next request on every controller.
        revoke(ctx.repo.as_ref(), "any-pop", "admin", Timestamp::now())
            .await
            .unwrap();
        for app in [&a, &b] {
            let (status, body) = get(app, &any).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(body.contains("revoked"), "{body}");
        }
    }

    /// A row lock held on a token, by a revocation in flight or an operator's
    /// open transaction, must not make stamps queue behind it. Each queued
    /// stamp would hold a pool connection, so a few requests would pin the
    /// whole pool and stall ingestion and mitigation writes while the fence
    /// stays held. The stamp skips a locked row instead.
    #[tokio::test]
    async fn a_locked_token_row_never_pins_the_pool() {
        let ctx = TestContext::new().await;
        let (token, secret) = create(
            ctx.repo.as_ref(),
            request("automation", TokenScope::Operator, None, None),
            "admin",
            &prefixd::domain::AccessWriter::LocalCli,
            Timestamp::now(),
        )
        .await
        .unwrap();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(3)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&ctx.state.settings.storage.connection_string)
            .await
            .unwrap();
        let app = controller_on(&ctx, pool.clone(), "pop-a", true);
        let mut holder = ctx.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM api_tokens WHERE token_id = $1 FOR UPDATE")
            .bind(token.token_id)
            .execute(&mut *holder)
            .await
            .unwrap();
        // last_used_at stays NULL while the row is locked, so every request
        // is due a stamp.
        for request in 0..10 {
            let (status, body) = get(&app, &secret).await;
            assert_eq!(status, StatusCode::OK, "request {request}: {body}");
            // At most one stamp runs per token, and it skips the locked row.
            // Wait for it and the handler's own connections to come back, so
            // the next token read does not find the three-slot pool full of
            // connections still being returned.
            tokio::time::timeout(EVENT_WAIT, async {
                while pool.num_idle() < pool.size() as usize {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("a stamp kept its connection");
        }
        // An unrelated read on the same pool still gets a connection.
        tokio::time::timeout(
            EVENT_WAIT,
            sqlx::query("SELECT count(*) FROM mitigations").execute(&pool),
        )
        .await
        .expect("an unrelated read waited on the pool")
        .unwrap();
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        assert_eq!(waiting, 0, "a stamp is waiting on the locked row");
        holder.rollback().await.unwrap();
        // Control: once the lock is gone, the next request stamps.
        assert_eq!(get(&app, &secret).await.0, StatusCode::OK);
        tokio::time::timeout(EVENT_WAIT, async {
            while last_used(ctx.repo.as_ref(), &secret).await.is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the stamp lands after the lock is released");
    }

    /// An operator row with a role the controller does not know is refused,
    /// never read as a default role. Migration 022 forbids such rows; this
    /// covers one written around the constraint.
    #[tokio::test]
    async fn an_unknown_operator_role_fails_closed() {
        use argon2::{Argon2, PasswordHasher};
        let ctx = TestContext::new().await;
        let hash = Argon2::default()
            .hash_password_with_salt(b"unknown-role-password", b"unknown-role-salt")
            .unwrap()
            .to_string();
        sqlx::raw_sql("ALTER TABLE operators DROP CONSTRAINT operators_role_known")
            .execute(&ctx.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO operators (username, password_hash, role) VALUES ('root-user', $1, 'root')",
        )
        .bind(&hash)
        .execute(&ctx.pool)
        .await
        .unwrap();
        assert!(
            ctx.repo
                .get_operator_by_username("root-user")
                .await
                .is_err()
        );
        let response = controller(&ctx, "pop-a", true)
            .oneshot(
                Request::post("/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"username": "root-user", "password": "unknown-role-password"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        // A corrupt row is not an outage: retrying will not fix it.
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    async fn cli(ctx: &TestContext, args: &[&str]) -> std::process::Output {
        tokio::time::timeout(
            EVENT_WAIT,
            tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                .args(args)
                .env(
                    "DATABASE_URL",
                    &ctx.state.settings.storage.connection_string,
                )
                .env_remove("PREFIXD_TOKEN")
                .env_remove("PREFIXD_API_TOKEN")
                .env_remove("PREFIXD_SESSION_COOKIE")
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("CLI completes")
        .expect("run the CLI")
    }

    /// `prefixdctl tokens verify` reads a secret from stdin or `--token-file`,
    /// never argv, and prints the matching record with its status. Unknown,
    /// malformed, noncanonical, revoked and expired secrets exit 1, and no
    /// output echoes the secret or its hash.
    #[tokio::test]
    async fn cli_verifies_a_token_secret_without_echoing_it() {
        let ctx = TestContext::new().await;
        let verify = |args: Vec<String>, stdin: String, env: Vec<(&'static str, String)>| {
            let url = ctx.state.settings.storage.connection_string.clone();
            async move {
                let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
                    .args(args)
                    .env("DATABASE_URL", url)
                    .env_remove("PREFIXD_TOKEN")
                    .env_remove("PREFIXD_TOKEN_FILE")
                    .envs(env)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap();
                let mut input = child.stdin.take().unwrap();
                tokio::io::AsyncWriteExt::write_all(&mut input, stdin.as_bytes())
                    .await
                    .unwrap();
                drop(input);
                let output = tokio::time::timeout(EVENT_WAIT, child.wait_with_output())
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
        let args = |list: &[&str]| list.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
        let mint = |name: &'static str, extra: &'static [&'static str]| {
            let ctx = &ctx;
            async move {
                let mut argv = vec!["tokens", "create", "--name", name];
                argv.extend_from_slice(extra);
                let output = cli(ctx, &argv).await;
                assert!(output.status.success(), "{name}");
                String::from_utf8(output.stdout)
                    .unwrap()
                    .trim_end()
                    .to_owned()
            }
        };
        let ingest = mint(
            "fnm-verify",
            &["--scope", "ingest", "--source", "fastnetmon"],
        )
        .await;
        let operator = mint("cli-verify", &["--scope", "operator"]).await;
        let leaks = |secret: &str, text: &str| {
            let hex: String = hash(secret).iter().map(|b| format!("{b:02x}")).collect();
            text.contains(&secret[8..]) || text.contains(&hex)
        };

        let (code, stdout, stderr) = verify(
            args(&["--format", "json", "tokens", "verify"]),
            format!("{ingest}\n"),
            vec![],
        )
        .await;
        assert_eq!(code, Some(0), "{stderr}");
        let record: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(record["name"], "fnm-verify");
        assert_eq!(record["scope"], "ingest");
        assert_eq!(record["source"], "fastnetmon");
        assert_eq!(record["status"], "active");
        assert!(!leaks(&ingest, &(stdout.clone() + &stderr)), "{stdout}");

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cli.token");
        std::fs::write(&file, format!("{operator}\n")).unwrap();
        let (code, stdout, stderr) = verify(
            args(&["tokens", "verify", "--token-file", file.to_str().unwrap()]),
            String::new(),
            vec![],
        )
        .await;
        assert_eq!(code, Some(0), "{stderr}");
        assert_eq!(
            stdout.trim(),
            "Token 'cli-verify': scope operator, source -, pop any, active"
        );
        assert!(!leaks(&operator, &(stdout + &stderr)));

        // A global API token file is not read for local commands: with
        // `/dev/stdin` it would consume the secret meant for `tokens verify`,
        // and an unreadable one must not block local management.
        let (code, stdout, stderr) = verify(
            args(&["tokens", "verify"]),
            format!("{ingest}\n"),
            vec![("PREFIXD_TOKEN_FILE", "/dev/stdin".to_owned())],
        )
        .await;
        assert_eq!(code, Some(0), "{stderr}");
        assert!(stdout.contains("Token 'fnm-verify'"), "{stdout}");
        let missing = dir.path().join("missing.token").display().to_string();
        for local in [&["tokens", "list"][..], &["operators", "list"][..]] {
            let (code, _, stderr) = verify(
                args(local),
                String::new(),
                vec![("PREFIXD_TOKEN_FILE", missing.clone())],
            )
            .await;
            assert_eq!(code, Some(0), "{local:?}: {stderr}");
            assert!(!stderr.contains("token file"), "{local:?}: {stderr}");
        }

        let (unknown, _) = prefixd::auth::token::generate().unwrap();
        let noncanonical = format!("{}B", &ingest[..ingest.len() - 1]);
        for (label, input, expected) in [
            ("unknown", unknown.as_str(), "unknown token"),
            ("malformed", "prefixd_short-canary", "malformed token"),
            ("noncanonical", noncanonical.as_str(), "malformed token"),
            ("empty", "", "one token on one line"),
        ] {
            let (code, stdout, stderr) =
                verify(args(&["tokens", "verify"]), format!("{input}\n"), vec![]).await;
            assert_eq!(code, Some(1), "{label}: {stderr}");
            assert!(stderr.contains(expected), "{label}: {stderr}");
            assert!(stdout.is_empty(), "{label}: {stdout}");
            if !input.is_empty() {
                assert!(!stderr.contains(&input[8..]), "{label}: {stderr}");
            }
        }

        let output = cli(&ctx, &["tokens", "revoke", "fnm-verify"]).await;
        assert!(output.status.success());
        sqlx::query("UPDATE api_tokens SET expires_at = now() - interval '1 hour' WHERE name = $1")
            .bind("cli-verify")
            .execute(&ctx.pool)
            .await
            .unwrap();
        for (secret, name, status) in [
            (&ingest, "fnm-verify", "revoked"),
            (&operator, "cli-verify", "expired"),
        ] {
            let (code, stdout, stderr) =
                verify(args(&["tokens", "verify"]), format!("{secret}\n"), vec![]).await;
            assert_eq!(code, Some(1), "{name}: {stderr}");
            assert!(stdout.contains(status), "{name}: {stdout}");
            assert!(
                stderr.contains(&format!("token '{name}' is {status}")),
                "{stderr}"
            );
            assert!(!leaks(secret, &(stdout + &stderr)), "{name}");
        }
    }

    /// `prefixdctl tokens` manages tokens on the local database with actor
    /// `prefixdctl`, prints the secret once, lists and revokes by name, and
    /// filters by creator for offboarding. `operators create` uses the
    /// API's username rule.
    #[tokio::test]
    async fn cli_manages_tokens_and_validates_usernames() {
        let ctx = TestContext::new().await;
        let output = cli(
            &ctx,
            &[
                "tokens",
                "create",
                "--name",
                "fnm-pop1",
                "--scope",
                "ingest",
                "--source",
                "fastnetmon",
                "--pop",
                "pop-a",
                "--expires-in",
                "90d",
            ],
        )
        .await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let secret = String::from_utf8(output.stdout)
            .unwrap()
            .trim_end()
            .to_owned();
        assert!(
            secret.starts_with("prefixd_") && secret.len() == 51,
            "{secret}"
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("fnm-pop1") && !stderr.contains(&secret),
            "{stderr}"
        );
        let token = ctx
            .repo
            .get_api_token_by_hash(&hash(&secret))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(token.created_by, "prefixdctl");
        assert_eq!(token.pop.as_deref(), Some("pop-a"));
        let lifetime = token.expires_at.unwrap() - token.created_at;
        assert_eq!(lifetime, SignedDuration::from_hours(24 * 90));

        let output = cli(
            &ctx,
            &[
                "--format",
                "json",
                "tokens",
                "create",
                "--name",
                "automation",
                "--scope",
                "operator",
            ],
        )
        .await;
        assert!(output.status.success());
        let created: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(created["name"], "automation");
        let second = created["token"].as_str().unwrap().to_owned();
        assert!(second.starts_with("prefixd_"));

        for refused in [
            vec![
                "tokens",
                "create",
                "--name",
                &"a".repeat(59),
                "--scope",
                "operator",
            ],
            vec!["tokens", "create", "--name", "x", "--scope", "ingest"],
            vec![
                "tokens", "create", "--name", "fnm-pop1", "--scope", "operator",
            ],
            vec![
                "tokens",
                "create",
                "--name",
                "y",
                "--scope",
                "operator",
                "--expires-in",
                "0d",
            ],
        ] {
            let output = cli(&ctx, &refused).await;
            assert!(!output.status.success(), "{refused:?}");
        }

        let output = cli(
            &ctx,
            &[
                "--format",
                "json",
                "tokens",
                "list",
                "--created-by",
                "prefixdctl",
            ],
        )
        .await;
        assert!(output.status.success());
        let listed = String::from_utf8(output.stdout).unwrap();
        assert!(listed.contains("fnm-pop1") && listed.contains("automation"));
        for leaked in [&secret[8..], &second[8..], "token_hash"] {
            assert!(!listed.contains(leaked), "list leaked {leaked}");
        }
        let output = cli(
            &ctx,
            &[
                "--format",
                "json",
                "tokens",
                "list",
                "--created-by",
                "nobody",
            ],
        )
        .await;
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "[]");
        let output = cli(&ctx, &["tokens", "list"]).await;
        let table = String::from_utf8(output.stdout).unwrap();
        assert!(
            table.contains("fnm-pop1") && table.contains("fastnetmon"),
            "{table}"
        );

        let output = cli(&ctx, &["tokens", "revoke", "fnm-pop1"]).await;
        assert!(output.status.success());
        let output = cli(&ctx, &["tokens", "revoke", "fnm-pop1"]).await;
        assert!(output.status.success(), "revoking twice is not an error");
        let output = cli(&ctx, &["tokens", "revoke", "missing"]).await;
        assert!(!output.status.success());
        let revoked = ctx
            .repo
            .get_api_token_by_hash(&hash(&secret))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(revoked.revoked_by.as_deref(), Some("prefixdctl"));
        let mut audits = token_audits(ctx.repo.as_ref()).await;
        audits.sort();
        let prefixdctl = Some("prefixdctl".to_string());
        assert_eq!(
            audits,
            [
                ("api_token.create".to_string(), prefixdctl.clone()),
                ("api_token.create".to_string(), prefixdctl.clone()),
                ("api_token.revoke".to_string(), prefixdctl),
            ]
        );

        // `operators create` refuses what the API and the table check refuse.
        for (username, accepted) in [
            ("bad name", false),
            ("token:x", false),
            ("ops_admin-1", true),
        ] {
            let output = cli(
                &ctx,
                &[
                    "operators",
                    "create",
                    "--username",
                    username,
                    "--password",
                    "pw-123456",
                    "--role",
                    "admin",
                ],
            )
            .await;
            assert_eq!(output.status.success(), accepted, "{username}");
            if !accepted {
                let stderr = String::from_utf8(output.stderr).unwrap();
                assert!(stderr.contains("username must be"), "{stderr}");
            }
        }
        for (label, username, role, expected) in [
            (
                "wrong role",
                "wrong-role",
                "root",
                "role must be 'admin', 'operator', or 'viewer'",
            ),
            (
                "duplicate username",
                "ops_admin-1",
                "admin",
                "operator 'ops_admin-1' already exists",
            ),
        ] {
            let output = cli(
                &ctx,
                &[
                    "operators",
                    "create",
                    "--username",
                    username,
                    "--password",
                    "pw-123456",
                    "--role",
                    role,
                ],
            )
            .await;
            assert_eq!(
                output.status.code(),
                Some(1),
                "{label}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(stderr.trim_end(), format!("error: {expected}"), "{label}");
        }

        // `operators create` enforces the API's 8 to 256 byte password rule
        // and preserves exact bytes including outer spaces.
        let pw_256 = "p".repeat(256);
        let pw_257 = "p".repeat(257);
        for (username, password, accepted) in [
            ("pw-too-long", pw_257.as_str(), false),
            ("pw-short", "short7!", false),
            ("pw-empty", "", false),
            ("pw-min8", "12345678", true),
            ("pw-max256", pw_256.as_str(), true),
        ] {
            let output = cli(
                &ctx,
                &[
                    "operators",
                    "create",
                    "--username",
                    username,
                    "--password",
                    password,
                    "--role",
                    "operator",
                ],
            )
            .await;
            assert_eq!(
                output.status.success(),
                accepted,
                "{username}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stored = ctx.repo.get_operator_by_username(username).await.unwrap();
            assert_eq!(stored.is_some(), accepted, "{username}");
            if !accepted {
                let stderr = String::from_utf8(output.stderr).unwrap();
                assert!(
                    stderr.contains("password must be 8 to 256 bytes"),
                    "{username}: {stderr}"
                );
            }
        }

        sqlx::raw_sql(
            "CREATE FUNCTION fail_operator_create() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'seeded operator create failure'; END $$",
        )
        .execute(&ctx.pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER fail_operator_create BEFORE INSERT ON operators \
             FOR EACH ROW EXECUTE FUNCTION fail_operator_create()",
        )
        .execute(&ctx.pool)
        .await
        .unwrap();
        let output = cli(
            &ctx,
            &[
                "operators",
                "create",
                "--username",
                "db-error-user",
                "--password",
                "pw-123456",
                "--role",
                "admin",
            ],
        )
        .await;
        sqlx::query("DROP TRIGGER fail_operator_create ON operators")
            .execute(&ctx.pool)
            .await
            .unwrap();
        sqlx::raw_sql("DROP FUNCTION fail_operator_create()")
            .execute(&ctx.pool)
            .await
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.starts_with("error: failed to create operator: database error:"),
            "{stderr}"
        );

        let operator = ctx
            .repo
            .get_operator_by_username("ops_admin-1")
            .await
            .unwrap()
            .unwrap();
        let operator_id = operator.operator_id.to_string();
        type AuditRow = (
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            String,
        );
        let rows: Vec<AuditRow> = sqlx::query_as(
            "SELECT actor_type, actor_id, action, target_type, target_id, details_json \
             FROM audit_log WHERE action = 'operator.create' AND target_id = $1",
        )
        .bind(&operator_id)
        .fetch_all(&ctx.pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        let row = rows.into_iter().next().unwrap();
        assert_eq!(row.0, "operator");
        assert_eq!(row.1.as_deref(), Some("prefixdctl"));
        assert_eq!(row.2, "operator.create");
        assert_eq!(row.3.as_deref(), Some("operator"));
        assert_eq!(row.4.as_deref(), Some(operator_id.as_str()));
        let details: serde_json::Value = serde_json::from_str(&row.5).unwrap();
        assert_eq!(details["username"], "ops_admin-1");
        assert_eq!(details["role"], "admin");
        for secret in [
            "pw-123456",
            "$argon2",
            operator.password_hash.expose_secret(),
        ] {
            assert!(!row.5.contains(secret), "audit leaked {secret}");
        }
    }

    async fn predecessor(ctx: &TestContext) -> String {
        let request = request(
            "original",
            TokenScope::Ingest,
            Some("detector"),
            Some("pop-a"),
        );
        create(
            ctx.repo.as_ref(),
            request,
            "admin",
            &AccessWriter::LocalCli,
            Timestamp::now(),
        )
        .await
        .unwrap()
        .1
    }

    fn replacement() -> RotateToken {
        RotateToken {
            name: "replacement".into(),
            expires_at: None,
        }
    }

    async fn admin_session(ctx: &TestContext, username: &str) -> ActingSession {
        let operator = ctx
            .repo
            .create_operator(
                username,
                &format!("hash-{username}"),
                OperatorRole::Admin,
                None,
                &AccessWriter::LocalCli,
            )
            .await
            .unwrap();
        ActingSession::Local {
            operator_id: operator.operator_id,
            password_hash: operator.password_hash,
        }
    }

    const ROTATE_CONFIG: [u8; 32] = [7; 32];

    async fn directory_session(ctx: &TestContext) -> ActingSession {
        let grant = ctx
            .repo
            .create_oidc_grant(&NewOidcGrant {
                issuer: "https://sso.example.org",
                subject: "rotator",
                display_name: Some("Rotator"),
                role: OperatorRole::Admin,
                config_hash: ROTATE_CONFIG,
                lifetime: std::time::Duration::from_secs(600),
                start_order: 1,
            })
            .await
            .unwrap()
            .unwrap();
        ActingSession::Directory {
            identity_id: grant.identity_id,
            grant_id: grant.grant_id,
            config_hash: ROTATE_CONFIG,
        }
    }

    async fn blocked(pool: &sqlx::PgPool, count: i64) {
        let wait = async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_stat_activity \
                     WHERE datname = current_database() AND wait_event_type = 'Lock'",
                )
                .fetch_one(pool)
                .await
                .unwrap();
                if waiting == count {
                    return;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(EVENT_WAIT, wait)
            .await
            .unwrap_or_else(|_| panic!("never saw {count} blocked sessions"));
    }

    async fn done<T>(task: tokio::task::JoinHandle<T>) -> T {
        tokio::time::timeout(EVENT_WAIT, task)
            .await
            .expect("rotation task completes")
            .expect("rotation task does not panic")
    }

    async fn lock_token_row(
        pool: &sqlx::PgPool,
        name: &str,
    ) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut gate = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM api_tokens WHERE name = $1 FOR UPDATE")
            .bind(name)
            .execute(&mut *gate)
            .await
            .unwrap();
        gate
    }

    #[tokio::test]
    async fn rotate_token_duplicate_race_commits_one_lineage() {
        let ctx = TestContext::new().await;
        let old = predecessor(&ctx).await;
        let first = admin_session(&ctx, "one").await;
        let second = admin_session(&ctx, "two").await;
        let gate = lock_token_row(&ctx.pool, "original").await;
        let start = |session| {
            let repo = ctx.repo.clone();
            tokio::spawn(
                async move { rotate(repo.as_ref(), "original", replacement(), session).await },
            )
        };
        let a = start(first);
        let b = start(second);
        blocked(&ctx.pool, 2).await;
        gate.commit().await.unwrap();
        let (winner, conflict) = match (done(a).await, done(b).await) {
            (Ok(ok), Err(err)) | (Err(err), Ok(ok)) => (ok, err),
            _ => panic!("exactly one replacement must commit"),
        };
        assert_eq!(conflict.status_code(), StatusCode::CONFLICT);
        let (new, secret) = winner;
        let repo = ctx.repo.as_ref();
        let live = verify(repo, secret.as_bytes(), "pop-a", Timestamp::now())
            .await
            .unwrap();
        assert_eq!(live.token_id, new.token_id);
        assert_eq!(live.scope, TokenScope::Ingest);
        assert_eq!(live.source.as_deref(), Some("detector"));
        assert_eq!(live.pop.as_deref(), Some("pop-a"));
        assert_eq!(
            verify(repo, secret.as_bytes(), "pop-b", Timestamp::now())
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
        );
        let previous = verify(repo, old.as_bytes(), "pop-a", Timestamp::now())
            .await
            .unwrap();
        assert_ne!(previous.token_id, live.token_id);
        assert_eq!(repo.list_api_tokens(None).await.unwrap().len(), 2);

        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT actor_id, details_json FROM audit_log WHERE action = 'api_token.create'
             AND target_type = 'api_token' AND target_id = 'replacement'",
        )
        .fetch_all(&ctx.pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, live.created_by);
        let details: serde_json::Value = serde_json::from_str(&rows[0].1).unwrap();
        assert_eq!(
            details,
            serde_json::json!({
                "rotated_from": "original", "scope": "ingest", "source": "detector",
                "pop": "pop-a", "expires_at": null
            })
        );
        let audit: String =
            sqlx::query_scalar("SELECT string_agg(row_to_json(a)::text, ' ') FROM audit_log a")
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        for value in [old, secret] {
            assert!(!audit.contains(&value[8..]) && !audit.contains(&hex::encode(hash(&value))));
        }
    }

    #[tokio::test]
    async fn rotate_token_and_revoke_are_ordered_by_the_original_row() {
        for rotate_first in [true, false] {
            let ctx = TestContext::new().await;
            let old = predecessor(&ctx).await;
            let writer = admin_session(&ctx, "rotator").await;
            let gate = lock_token_row(&ctx.pool, "original").await;
            let repo = ctx.repo.clone();
            let issue =
                async move { rotate(repo.as_ref(), "original", replacement(), writer).await };
            let repo = ctx.repo.clone();
            let retire =
                async move { revoke(repo.as_ref(), "original", "admin", Timestamp::now()).await };
            // Queue both requests behind the same locked row, in a known order.
            let (rotating, revoking) = if rotate_first {
                let first = tokio::spawn(issue);
                blocked(&ctx.pool, 1).await;
                (first, tokio::spawn(retire))
            } else {
                let first = tokio::spawn(retire);
                blocked(&ctx.pool, 1).await;
                (tokio::spawn(issue), first)
            };
            blocked(&ctx.pool, 2).await;
            gate.commit().await.unwrap();
            done(revoking).await.unwrap();
            let result = done(rotating).await;
            let repo = ctx.repo.as_ref();
            assert_eq!(
                verify(repo, old.as_bytes(), "pop-a", Timestamp::now())
                    .await
                    .unwrap_err()
                    .status_code(),
                StatusCode::UNAUTHORIZED
            );
            if rotate_first {
                let (_, secret) = result.unwrap();
                assert!(
                    verify(repo, secret.as_bytes(), "pop-a", Timestamp::now())
                        .await
                        .is_ok()
                );
            } else {
                assert!(matches!(result, Err(PrefixdError::InvalidRequest(_))));
            }
            let expected = 1 + usize::from(rotate_first);
            assert_eq!(repo.list_api_tokens(None).await.unwrap().len(), expected);
            assert_eq!(token_audits(repo).await.len(), expected + 1);
        }
    }

    #[tokio::test]
    async fn rotate_token_audit_failure_and_final_writer_expiry_roll_back_issuance() {
        let ctx = TestContext::new().await;
        let old = predecessor(&ctx).await;
        let writer = directory_session(&ctx).await;
        let repo = ctx.repo.as_ref();
        // Expire the grant in the same transaction, after locking the writer
        // and inserting the token. A rollback restores the grant for the retry.
        for (fault, status) in [
            (
                "RAISE EXCEPTION 'injected audit failure';",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                "UPDATE oidc_grants SET created_at = clock_timestamp() - interval '2 hours',
              expires_at = clock_timestamp() - interval '1 hour';",
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "CREATE OR REPLACE FUNCTION fail_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN {fault} RETURN NEW; END $$;
                 CREATE TRIGGER fail_rotation BEFORE INSERT ON audit_log
                 FOR EACH ROW EXECUTE FUNCTION fail_rotation();"
            )))
            .execute(&ctx.pool)
            .await
            .unwrap();
            let result = rotate(repo, "original", replacement(), writer.clone()).await;
            let Err(error) = result else {
                panic!("issuance must fail");
            };
            assert_eq!(error.status_code(), status);
            assert_eq!(repo.list_api_tokens(None).await.unwrap().len(), 1);
            assert_eq!(token_audits(repo).await.len(), 1);
            assert!(
                verify(repo, old.as_bytes(), "pop-a", Timestamp::now())
                    .await
                    .is_ok()
            );
            sqlx::query("DROP TRIGGER fail_rotation ON audit_log")
                .execute(&ctx.pool)
                .await
                .unwrap();
        }
        rotate(repo, "original", replacement(), writer)
            .await
            .unwrap();
        assert_eq!(token_audits(repo).await.len(), 2);
    }

    #[tokio::test]
    async fn rotate_token_rechecks_replacement_expiry_after_waiting_for_the_original() {
        let ctx = TestContext::new().await;
        predecessor(&ctx).await;
        let writer = admin_session(&ctx, "rotator").await;
        let gate = lock_token_row(&ctx.pool, "original").await;
        let repo = ctx.repo.clone();
        let expiry = Timestamp::now() + SignedDuration::from_secs(1);
        let request = RotateToken {
            expires_at: Some(expiry),
            ..replacement()
        };
        let rotating =
            tokio::spawn(async move { rotate(repo.as_ref(), "original", request, writer).await });
        blocked(&ctx.pool, 1).await;
        // Wait for the actual deadline, not a guessed scheduling delay.
        let remaining =
            std::time::Duration::try_from(expiry - Timestamp::now()).unwrap_or_default();
        tokio::time::sleep_until(tokio::time::Instant::now() + remaining).await;
        gate.commit().await.unwrap();
        assert!(matches!(
            done(rotating).await,
            Err(PrefixdError::InvalidRequest(_))
        ));
        assert_eq!(token_audits(ctx.repo.as_ref()).await.len(), 1);
        assert_eq!(ctx.repo.list_api_tokens(None).await.unwrap().len(), 1);
    }
}

/// History keeps the spelling a detector sent, so IP history, incident reports
/// and the `victim_ip` filter compare addresses, not text: zero-padded,
/// canonical and IPv4-mapped spellings of one address all match, in
/// PostgreSQL and the mock alike. A migrated mitigation's report still lists
/// its pre-upgrade events, and a non-address target still matches as text.
#[tokio::test]
async fn history_lookups_match_every_spelling_of_a_victim() {
    use prefixd::db::{MitigationListParams, MockRepository, RepositoryTrait};
    use prefixd::domain::{
        ActionParams, ActionType, AttackEvent, AttackEventInput, AttackVector, MatchCriteria,
        Mitigation, MitigationIntent,
    };
    use std::sync::Arc;

    let ctx = TestContext::new().await;
    let event = |victim: &str, id: &str| {
        let input: AttackEventInput = serde_json::from_value(serde_json::json!({
            "event_id": id, "timestamp": jiff::Timestamp::now(), "source": "history",
            "victim_ip": victim, "vector": "udp_flood",
        }))
        .unwrap();
        let mut event = AttackEvent::from_input(input);
        // As an earlier release stored it.
        event.victim_ip = victim.into();
        event
    };
    let mitigation = |victim: &str, prefix: &str, trigger: uuid::Uuid, live: bool| {
        let mut m = Mitigation::from_intent(
            MitigationIntent {
                event_id: trigger,
                customer_id: None,
                service_id: None,
                pop: "test-pop".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.into(),
                    protocol: Some(17),
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 600,
                reason: "history".into(),

                unban_hold_seconds: 0,
            },
            victim.into(),
            AttackVector::UdpFlood,
        );
        if live {
            m.activate();
        } else {
            m.status = MitigationStatus::Withdrawn;
        }
        m
    };
    let repositories: [Arc<dyn RepositoryTrait>; 2] =
        [ctx.repo.clone(), Arc::new(MockRepository::new())];
    let mut live_id = None;
    for repo in repositories {
        let padded = event("2001:0db8:0113::0010", "padded");
        for e in [
            padded.clone(),
            event("2001:db8:113::10", "canonical"),
            event("2001:db8:113::11", "neighbor"),
            event("::ffff:203.0.113.10", "mapped"),
            event("203.0.113.10", "ipv4"),
        ] {
            repo.insert_event(&e).await.unwrap();
        }
        // Migrated: live and canonical, created by the padded event. Ended
        // and still spelled as sent. A source-only target is not an address.
        let live = mitigation(
            "2001:db8:113::10",
            "2001:db8:113::10/128",
            padded.event_id,
            true,
        );
        // PostgreSQL is first; the report below reads it.
        live_id.get_or_insert(live.mitigation_id);
        for m in [
            live,
            mitigation(
                "2001:0DB8:113::10",
                "2001:db8:113::10/128",
                uuid::Uuid::new_v4(),
                false,
            ),
            mitigation("any", "203.0.113.99/32", uuid::Uuid::new_v4(), false),
        ] {
            repo.insert_mitigation(&m).await.unwrap();
        }

        for (ip, events, mitigations) in [
            ("2001:db8:113::10", 2, 2),
            ("2001:0db8:0113::0010", 2, 2),
            ("203.0.113.10", 2, 0),
        ] {
            assert_eq!(
                repo.list_events_by_ip(ip, 100).await.unwrap().len(),
                events,
                "{ip}"
            );
            assert_eq!(
                repo.list_mitigations_by_ip(ip, 100).await.unwrap().len(),
                mitigations,
                "{ip}"
            );
        }
        for (victim, expected) in [("2001:db8:113::10", 2), ("any", 1)] {
            let found = repo
                .list_mitigations(
                    None,
                    None,
                    Some(victim),
                    None,
                    &MitigationListParams {
                        limit: 100,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(found.len(), expected, "{victim}");
        }
    }

    // The incident report on PostgreSQL, by a padded selector and by the
    // migrated mitigation, includes the pre-upgrade events.
    let app = ctx.router().await;
    for query in [
        "ip=2001:0db8:0113::0010".to_string(),
        format!("mitigation_id={}", live_id.unwrap()),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/v1/reports/incident?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{query}");
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let report = String::from_utf8_lossy(&body);
        assert!(report.contains("| Total Events | 2 |"), "{query}: {report}");
        assert!(
            report.contains("| Total Mitigations | 2 |"),
            "{query}: {report}"
        );
        assert!(
            report.contains("# Incident Report — 2001:db8:113::10"),
            "{report}"
        );
    }
}

/// On PostgreSQL, the triggering event's source owns a mitigation: a source
/// that only extended it gets `no_active_mitigation` on unban, a token bound
/// to another source cannot unban as the creator, and the creator's unban
/// withdraws it. Negative control: joining on `last_event_id` as well lets the
/// extender withdraw it.
#[tokio::test]
async fn an_extending_source_cannot_unban_the_creators_mitigation_on_postgres() {
    use prefixd::domain::TokenScope;
    use std::sync::Arc;

    let ctx = TestContext::new().await;
    let app = ctx.router().await;
    let send = |app: axum::Router, body: serde_json::Value, token: Option<String>| async move {
        let mut request = Request::post("/v1/events").header("content-type", "application/json");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
        )
    };
    let event = |source: &str, id: &str, action: &str| {
        serde_json::json!({
            "event_id": id, "timestamp": jiff::Timestamp::now(), "source": source,
            "victim_ip": "203.0.113.10", "vector": "udp_flood", "confidence": 0.9,
            "action": action,
        })
    };

    // Auth mode none: the anonymous Admin claims each source.
    let (_, created) = send(app.clone(), event("fastnetmon", "a-1", "ban"), None).await;
    let id: uuid::Uuid = created["mitigation_id"].as_str().unwrap().parse().unwrap();
    let (_, extended) = send(app.clone(), event("radware", "b-1", "ban"), None).await;
    assert_eq!(extended["status"], "extended", "{extended}");
    assert_eq!(extended["mitigation_id"], created["mitigation_id"]);
    let (status, body) = send(app.clone(), event("radware", "b-2", "unban"), None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "no_active_mitigation", "{body}");

    // A token bound to the extender cannot unban as the creator.
    let mut settings = ctx.state.settings.clone();
    settings.http.auth.mode = prefixd::config::AuthMode::Credentials;
    let credentials = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let (_, token) = prefixd::auth::token::create(
        ctx.repo.as_ref(),
        prefixd::auth::token::NewToken {
            name: "radware-pop".into(),
            scope: TokenScope::Ingest,
            source: Some("radware".into()),
            pop: None,
            expires_at: None,
        },
        "admin",
        &prefixd::domain::AccessWriter::LocalCli,
        jiff::Timestamp::now(),
    )
    .await
    .unwrap();
    let tokens = prefixd::api::create_test_router(credentials);
    let (status, body) = send(
        tokens.clone(),
        event("fastnetmon", "b-3", "unban"),
        Some(token.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = send(tokens, event("radware", "b-4", "unban"), Some(token)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "no_active_mitigation", "{body}");
    assert!(
        ctx.repo
            .get_mitigation(id)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );

    let (_, body) = send(app, event("fastnetmon", "a-2", "unban"), None).await;
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(body["mitigation_ids"], serde_json::json!([id]));
}

/// On PostgreSQL, a detector unban whose delete fails leaves one pending
/// withdrawal row with `detector_source`, a resend of the same unban leaves
/// exactly one row, and the reconciliation that completes it audits the
/// source.
#[tokio::test]
async fn a_pending_detector_withdrawal_keeps_its_source_on_postgres() {
    use std::sync::atomic::Ordering::SeqCst;

    let ctx = TestContext::new().await;
    // A registered speaker target, as reconciliation requires.
    let (state, speaker) = quota_state_in(
        &ctx,
        "source-pop",
        common::test_settings().quotas,
        prefixd::config::OperationMode::Enforced,
    )
    .await;
    let app = prefixd::api::create_test_router(state.clone());
    let post = |body: serde_json::Value| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::post("/v1/events")
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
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
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
            )
        }
    };
    let event = |id: &str, action: &str| {
        serde_json::json!({
            "event_id": id, "timestamp": jiff::Timestamp::now(), "source": "fastnetmon",
            "victim_ip": "203.0.113.10", "vector": "udp_flood", "confidence": 0.9,
            "action": action,
        })
    };
    let (status, body) = post(event("pg-ban", "ban")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();

    speaker.mode.store(4, SeqCst);
    let rows = || async {
        sqlx::query_as::<_, (Option<String>, bool)>(
            "SELECT detector_source, completed_at IS NULL FROM withdrawal_requests WHERE mitigation_id = $1",
        )
        .bind(id)
        .fetch_all(&ctx.pool)
        .await
        .unwrap()
    };
    for attempt in 0..2 {
        let (status, body) = post(event("pg-unban", "unban")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{attempt}: {body}");
        assert_eq!(
            rows().await,
            [(Some("fastnetmon".to_string()), true)],
            "{attempt}"
        );
    }

    speaker.mode.store(0, SeqCst);
    let reconciler = prefixd::scheduler::ReconciliationLoop::new(
        ctx.repo.clone(),
        speaker.clone(),
        30,
        false,
        common::authority::fence(),
    )
    .with_app_state(state.clone());
    reconciler.reconcile().await.unwrap();
    assert_eq!(rows().await, [(Some("fastnetmon".to_string()), false)]);
    let audit = ctx
        .repo
        .list_audit(&prefixd::db::ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let withdraw = audit
        .iter()
        .find(|entry| {
            entry.action == "withdraw"
                && entry.target_id.as_deref() == Some(id.to_string().as_str())
        })
        .unwrap_or_else(|| panic!("{audit:?}"));
    assert_eq!(withdraw.details["source"], "fastnetmon");
}

/// A detector unban's replay record is keyed by POP, source and event ID, in
/// PostgreSQL and the mock alike: two POPs sharing a database each find only
/// their own, an unban stored without a record (before migration 025) is not
/// found, so a resend selects afresh. Historical replay targets stay unchanged.
/// Negative control: a lookup without the POP returns POP A's record on POP B.
#[cfg(feature = "test-utils")]
#[tokio::test]
async fn unban_replay_is_keyed_by_pop_postgres_mock_parity() {
    use prefixd::db::{MockRepository, RepositoryTrait, UnbanReplay};
    use prefixd::domain::AttackEvent;
    use std::sync::Arc;

    let ctx = TestContext::new().await;
    let repositories: [Arc<dyn RepositoryTrait>; 2] =
        [ctx.repo.clone(), Arc::new(MockRepository::new())];
    for repo in repositories {
        let unban = |victim: &str| {
            AttackEvent::from_input(
                serde_json::from_value(serde_json::json!({
                    "event_id": "u-1", "timestamp": "2026-11-16T00:00:00Z",
                    "source": "fastnetmon", "victim_ip": victim, "vector": "unknown",
                    "action": "unban",
                }))
                .unwrap(),
            )
        };
        let legacy = unban("203.0.113.90");
        repo.insert_event(&legacy).await.unwrap();
        assert_eq!(
            repo.find_unban_replay("pop-a", "fastnetmon", "u-1")
                .await
                .unwrap(),
            None
        );

        let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let on_a = unban("203.0.113.90");
        repo.insert_legacy_unban_for_test(&on_a, "pop-a", &[a, b])
            .await
            .unwrap();
        let on_b = unban("203.0.113.91");
        repo.insert_legacy_unban_for_test(&on_b, "pop-b", &[])
            .await
            .unwrap();

        assert_eq!(
            repo.find_unban_replay("pop-a", "fastnetmon", "u-1")
                .await
                .unwrap(),
            Some(UnbanReplay {
                event_id: on_a.event_id,
                external_event_id: Some("u-1".into()),
                victim_ip: "203.0.113.90".into(),
                target_ids: vec![a, b],
                ..Default::default()
            })
        );
        let found_b = repo
            .find_unban_replay("pop-b", "fastnetmon", "u-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (found_b.event_id, found_b.target_ids),
            (on_b.event_id, vec![])
        );
        assert_eq!(
            repo.find_unban_replay("pop-c", "fastnetmon", "u-1")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            repo.find_unban_replay("pop-a", "other", "u-1")
                .await
                .unwrap(),
            None
        );
    }
}

fn atomic_unban_event(id: &str) -> prefixd::domain::AttackEvent {
    prefixd::domain::AttackEvent::from_input(
        serde_json::from_value(serde_json::json!({
            "event_id": id, "timestamp": "2026-11-16T00:00:00Z", "source": "alertmanager",
            "victim_ip": "203.0.113.90", "vector": "unknown", "action": "unban"
        }))
        .unwrap(),
    )
}

/// Two live rules for the victim of `atomic_unban_event`, from the same detector.
async fn atomic_unban_targets(ctx: &TestContext) -> Vec<prefixd::domain::Mitigation> {
    let mut targets = Vec::new();
    for port in [53, 123] {
        let mut ban = atomic_unban_event(&format!("ban-{port}"));
        ban.action = "ban".into();
        ctx.repo.insert_event(&ban).await.unwrap();
        let mut m = inventory_mitigation(
            "203.0.113.90/32",
            "atomic-pop",
            jiff::Timestamp::now(),
            MitigationStatus::Active,
        );
        m.match_criteria.dst_ports = vec![port];
        m.scope_hash = m.match_criteria.scope_hash_for(m.action_type);
        m.triggering_event_id = ban.event_id;
        m.last_event_id = ban.event_id;
        ctx.repo.insert_mitigation(&m).await.unwrap();
        // PostgreSQL timestamps have microsecond precision: use the stored revision.
        let stored = ctx.repo.get_mitigation(m.mitigation_id).await.unwrap();
        targets.push(stored.unwrap());
    }
    targets
}

async fn begin_atomic_unban(
    repo: &dyn prefixd::db::RepositoryTrait,
    event: &prefixd::domain::AttackEvent,
) -> prefixd::error::Result<prefixd::domain::UnbanCommit> {
    let clock = prefixd::clock::SystemClock;
    let terms = prefixd::domain::UnbanTerms {
        ends: prefixd::domain::ObservedUnban {
            pop: "atomic-pop".into(),
            source: event.source.clone(),
            victim_ip: event.victim_ip.clone(),
            vector: event.attack_vector(),
            episode: None,
            fingerprint_end: None,
            outgoing: false,
            at: jiff::Timestamp::now(),
        },
        actor_type: "detector",
        actor: "token:original",
        speaker_delete_required: false,
        binding: None,
        attacks: None,
        clock: &clock,
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
    };
    match repo.begin_unban_plan(event, &terms, None).await? {
        prefixd::domain::UnbanPlanOutcome::Committed(commit) => Ok(commit),
        outcome => panic!("the event was stored before: {outcome:?}"),
    }
}

fn assert_atomic_intent(
    request: &prefixd::domain::WithdrawalRequest,
    rule: &prefixd::domain::Mitigation,
) {
    let route = prefixd::domain::mitigation_rule(rule).unwrap();
    assert_eq!(request.mitigation_id, rule.mitigation_id);
    assert_eq!(request.rule_json, serde_json::to_string(&route).unwrap());
    assert_eq!(request.actor, "token:original");
    assert_eq!(request.reason, "Detector unban: alertmanager");
    assert_eq!(request.detector_source.as_deref(), Some("alertmanager"));
}

async fn wait_for_unban_sql_wait(ctx: &TestContext, query: &str) {
    tokio::time::timeout(EVENT_WAIT, async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE $1)",
            ).bind(query).fetch_one(&ctx.pool).await.unwrap();
            if waiting { break; }
            tokio::task::yield_now().await;
        }
    }).await.expect("database reached the explicit lock barrier");
}

#[tokio::test]
async fn atomic_unban_empty_targets_keep_replay_lock_and_skip_inventory_postgres() {
    let ctx = TestContext::new().await;
    atomic_unban_targets(&ctx).await;
    let unrelated = inventory_mitigation(
        "203.0.113.92/32",
        "atomic-pop",
        jiff::Timestamp::now(),
        MitigationStatus::Active,
    );
    ctx.repo.insert_mitigation(&unrelated).await.unwrap();
    sqlx::query("UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1")
        .bind(unrelated.mitigation_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert!(
        ctx.repo
            .active_mitigations_for_pop("atomic-pop")
            .await
            .is_err()
    );
    let before: serde_json::Value =
        sqlx::query_scalar("SELECT to_jsonb(m) FROM mitigations m WHERE mitigation_id = $1")
            .bind(unrelated.mitigation_id)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();

    // A populated withdrawal must still validate the entire ownership inventory.
    let refused = atomic_unban_event("populated-corrupt-inventory");
    assert!(
        begin_atomic_unban(ctx.repo.as_ref(), &refused)
            .await
            .is_err()
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE event_id = $1")
        .bind(refused.event_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    assert!(ctx.repo.pending_withdrawals(None).await.unwrap().is_empty());

    let mut event = atomic_unban_event("empty-corrupt-inventory");
    event.victim_ip = "203.0.113.99".into();
    let key = serde_json::to_string(&(
        "prefixd:unban",
        "atomic-pop",
        event.source.as_str(),
        event.external_event_id.as_deref().unwrap(),
    ))
    .unwrap();
    let mut blocker = ctx.pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(hashtextextended($1, 0))")
        .bind(&key)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let write = {
        let repo = ctx.repo.clone();
        let event = event.clone();
        tokio::spawn(async move { begin_atomic_unban(repo.as_ref(), &event).await })
    };
    tokio::time::timeout(EVENT_WAIT, async {
        loop {
            assert!(!write.is_finished(), "empty unban must wait for its replay key before committing");
            let waiting: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query = 'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))')")
                .fetch_one(&ctx.pool).await.unwrap();
            if waiting { break; }
            tokio::task::yield_now().await;
        }
    }).await.expect("empty unban reached the explicit replay-lock barrier");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE event_id = $1")
        .bind(event.event_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(&key)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let commit = tokio::time::timeout(EVENT_WAIT, write)
        .await
        .unwrap()
        .unwrap()
        .expect("empty unban does not decode unrelated inventory");
    assert!(commit.requests.is_empty() && commit.targets.is_empty());
    let replay = ctx
        .repo
        .find_unban_replay("atomic-pop", "alertmanager", "empty-corrupt-inventory")
        .await
        .unwrap()
        .expect("empty replay record committed");
    assert_eq!(replay.event_id, event.event_id);
    assert_eq!(replay.external_event_id, event.external_event_id);
    assert_eq!(replay.victim_ip, event.victim_ip);
    assert!(replay.target_ids.is_empty());
    let stored: (String, Vec<uuid::Uuid>) =
        sqlx::query_as("SELECT unban_pop, unban_target_ids FROM events WHERE event_id = $1")
            .bind(event.event_id)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(stored, ("atomic-pop".into(), vec![]));
    assert!(ctx.repo.pending_withdrawals(None).await.unwrap().is_empty());
    let after: serde_json::Value =
        sqlx::query_scalar("SELECT to_jsonb(m) FROM mitigations m WHERE mitigation_id = $1")
            .bind(unrelated.mitigation_id)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(after, before);
}

#[tokio::test]
async fn atomic_unban_empty_http_replay_preserves_a_later_matching_mitigation_postgres() {
    use std::sync::atomic::Ordering::SeqCst;
    let ctx = TestContext::new().await;
    let (state, speaker) = quota_state_in(
        &ctx,
        "empty-unban-pop",
        common::test_settings().quotas,
        prefixd::config::OperationMode::Enforced,
    )
    .await;
    let app = prefixd::api::create_test_router(state.clone());
    let unrelated = inventory_mitigation(
        "203.0.113.91/32",
        "empty-unban-pop",
        jiff::Timestamp::now(),
        MitigationStatus::Active,
    );
    ctx.repo.insert_mitigation(&unrelated).await.unwrap();
    sqlx::query("UPDATE mitigations SET match_json = '{' WHERE mitigation_id = $1")
        .bind(unrelated.mitigation_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert!(
        ctx.repo
            .active_mitigations_for_pop("empty-unban-pop")
            .await
            .is_err()
    );
    let post = |id: &str| {
        let app = app.clone();
        let body = serde_json::json!({
            "event_id":id, "timestamp":jiff::Timestamp::now(), "source":"alertmanager",
            "victim_ip":"203.0.113.90", "vector":"unknown", "action":"unban",
        })
        .to_string();
        async move {
            let response = app
                .oneshot(
                    Request::post("/v1/events")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            (status, creation_json(response).await)
        }
    };
    let (status, first) = post("empty-http").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");
    assert_eq!(first["status"], "no_active_mitigation");
    let original_id: uuid::Uuid = first["event_id"].as_str().unwrap().parse().unwrap();
    let replay = ctx
        .repo
        .find_unban_replay("empty-unban-pop", "alertmanager", "empty-http")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay.event_id, original_id);
    assert!(replay.target_ids.is_empty());

    let later_event = prefixd::domain::AttackEvent::from_input(
        serde_json::from_value(serde_json::json!({
            "event_id":"later-ban", "timestamp":jiff::Timestamp::now(), "source":"alertmanager",
            "victim_ip":"203.0.113.90", "vector":"udp_flood", "action":"ban",
        }))
        .unwrap(),
    );
    ctx.repo.insert_event(&later_event).await.unwrap();
    let mut later = inventory_mitigation(
        "203.0.113.90/32",
        "empty-unban-pop",
        jiff::Timestamp::now(),
        MitigationStatus::Active,
    );
    later.triggering_event_id = later_event.event_id;
    later.last_event_id = later_event.event_id;
    ctx.repo.insert_mitigation(&later).await.unwrap();
    let later = ctx
        .repo
        .get_mitigation(later.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    speaker
        .inner
        .announce(
            &prefixd::domain::mitigation_rule(&later).unwrap(),
            common::authority::auth(),
        )
        .await
        .unwrap();
    assert_eq!(
        ctx.repo
            .list_live_by_victim_and_source(
                "203.0.113.90/32",
                "empty-unban-pop",
                "alertmanager",
                prefixd::db::LiveRules::All
            )
            .await
            .unwrap()
            .len(),
        1
    );
    let (status, repeated) = post("empty-http").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{repeated}");
    assert_eq!(repeated["event_id"], first["event_id"]);
    assert_eq!(repeated["status"], "no_active_mitigation");
    assert_eq!(
        ctx.repo
            .get_mitigation(later.mitigation_id)
            .await
            .unwrap()
            .unwrap(),
        later
    );
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    assert_eq!(speaker.adds.load(SeqCst), 0);
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    assert!(ctx.repo.pending_withdrawals(None).await.unwrap().is_empty());
    let unbans: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE source = 'alertmanager' AND action = 'unban'",
    )
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(unbans, 1);

    // A fresh unban with an actual target must still fail closed on that inventory.
    let (status, failed) = post("populated-http").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{failed}");
    assert!(
        ctx.repo
            .find_unban_replay("empty-unban-pop", "alertmanager", "populated-http")
            .await
            .unwrap()
            .is_none()
    );
    assert!(ctx.repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert_eq!(
        ctx.repo
            .get_mitigation(later.mitigation_id)
            .await
            .unwrap()
            .unwrap(),
        later
    );
    assert_eq!(speaker.deletes.load(SeqCst), 0);
}

#[tokio::test]
async fn atomic_unban_storage_failure_rolls_back_every_target_postgres() {
    let ctx = TestContext::new().await;
    let targets = atomic_unban_targets(&ctx).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION reject_unban_target() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.mitigation_id = '{}'::uuid THEN RAISE EXCEPTION 'seeded intent failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_unban_target BEFORE INSERT ON withdrawal_requests FOR EACH ROW EXECUTE FUNCTION reject_unban_target();",
        targets[1].mitigation_id
    ))).execute(&ctx.pool).await.unwrap();
    let event = atomic_unban_event("atomic-failure");
    assert!(begin_atomic_unban(ctx.repo.as_ref(), &event).await.is_err());
    assert!(
        ctx.repo
            .find_unban_replay("atomic-pop", "alertmanager", "atomic-failure")
            .await
            .unwrap()
            .is_none()
    );
    assert!(ctx.repo.pending_withdrawals(None).await.unwrap().is_empty());
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE action = 'unban'")
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(events, 0);
    sqlx::query("DROP TRIGGER reject_unban_target ON withdrawal_requests")
        .execute(&ctx.pool)
        .await
        .unwrap();
    let commit = begin_atomic_unban(ctx.repo.as_ref(), &event).await.unwrap();
    assert_eq!(commit.requests.len(), 2);
    for (request, rule) in commit.requests.iter().zip(&targets) {
        assert_atomic_intent(request, rule);
    }
}

#[tokio::test]
async fn atomic_unban_cancel_before_commit_rolls_back_postgres() {
    let ctx = TestContext::new().await;
    let targets = atomic_unban_targets(&ctx).await;
    let mut blocker = ctx.pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(1886545528, 337301)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION block_unban_target() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.mitigation_id = '{}'::uuid THEN PERFORM pg_advisory_xact_lock(1886545528, 337301); END IF; RETURN NEW; END $$; CREATE TRIGGER block_unban_target BEFORE INSERT ON withdrawal_requests FOR EACH ROW EXECUTE FUNCTION block_unban_target();",
        targets[1].mitigation_id
    ))).execute(&ctx.pool).await.unwrap();
    let write = {
        let repo = ctx.repo.clone();
        tokio::spawn(async move {
            begin_atomic_unban(repo.as_ref(), &atomic_unban_event("cancel-before")).await
        })
    };
    wait_for_unban_sql_wait(&ctx, "INSERT INTO withdrawal_requests%").await;
    write.abort();
    assert!(write.await.unwrap_err().is_cancelled());
    sqlx::query("SELECT pg_advisory_unlock(1886545528, 337301)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    assert!(
        ctx.repo
            .find_unban_replay("atomic-pop", "alertmanager", "cancel-before")
            .await
            .unwrap()
            .is_none()
    );
    assert!(ctx.repo.pending_withdrawals(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn atomic_unban_cancel_during_commit_keeps_complete_intent_postgres() {
    let ctx = TestContext::new().await;
    let targets = atomic_unban_targets(&ctx).await;
    let mut blocker = ctx.pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(1886545528, 337302)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION block_unban_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(1886545528, 337302); RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER block_unban_commit AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION block_unban_commit();"
    ).execute(&ctx.pool).await.unwrap();
    let write = {
        let repo = ctx.repo.clone();
        tokio::spawn(async move {
            begin_atomic_unban(repo.as_ref(), &atomic_unban_event("cancel-commit")).await
        })
    };
    wait_for_unban_sql_wait(&ctx, "COMMIT%").await;
    write.abort();
    assert!(write.await.unwrap_err().is_cancelled());
    let mut replay = {
        let repo = ctx.repo.clone();
        tokio::spawn(async move {
            repo.find_unban_replay("atomic-pop", "alertmanager", "cancel-commit")
                .await
        })
    };
    tokio::select! {
        () = wait_for_unban_sql_wait(&ctx, "SELECT pg_advisory_xact_lock(hashtextextended%") => (),
        result = &mut replay => panic!("replay returned before the blocked COMMIT: {result:?}"),
    }
    sqlx::query("SELECT pg_advisory_unlock(1886545528, 337302)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let replay = replay
        .await
        .unwrap()
        .unwrap()
        .expect("committed replay must be visible");
    assert_eq!(replay.target_ids.len(), 2);
    let pending = ctx.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 2);
    for rule in &targets {
        let stored = pending
            .iter()
            .find(|p| p.mitigation_id == rule.mitigation_id)
            .unwrap();
        assert_atomic_intent(stored, rule);
    }
}

#[tokio::test]
async fn cancelled_http_unban_commit_blocks_a_newer_ban_without_replacing_intent() {
    use std::sync::atomic::Ordering::SeqCst;

    let ctx = TestContext::new().await;
    let (state, speaker) = quota_state_in(
        &ctx,
        "commit-race-pop",
        common::test_settings().quotas,
        prefixd::config::OperationMode::Enforced,
    )
    .await;
    let target_id = state
        .verified_speaker_binding()
        .unwrap()
        .unwrap()
        .target_id();
    let app = prefixd::api::create_test_router(state.clone());
    let event = |id: &str, action: &str| {
        Request::post("/v1/events")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "event_id": id, "timestamp": jiff::Timestamp::now(),
                    "source": "commit-race", "victim_ip": "203.0.113.10",
                    "vector": "udp_flood", "confidence": 0.9, "pps": 50000,
                    "top_dst_ports": [53], "action": action,
                })
                .to_string(),
            ))
            .unwrap()
    };
    let response = app
        .clone()
        .oneshot(event("original-ban", "ban"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = creation_json(response).await;
    let id = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    // Compare PostgreSQL's captured row, including its timestamp precision.
    let original = ctx.repo.get_mitigation(id).await.unwrap().unwrap();
    let rule = prefixd::domain::mitigation_rule(&original).unwrap();
    assert_eq!(speaker.adds.load(SeqCst), 1);
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);

    let mut blocker = ctx.pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(1886545528, 337305)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION block_http_unban_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(1886545528, 337305); RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER block_http_unban_commit AFTER INSERT ON withdrawal_requests DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION block_http_unban_commit();",
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
    let unban = tokio::spawn(app.clone().oneshot(event("original-unban", "unban")));
    wait_for_unban_sql_wait(&ctx, "COMMIT%").await;
    assert!(ctx.repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert_eq!(speaker.adds.load(SeqCst), 1);
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    unban.abort();
    assert!(unban.await.unwrap_err().is_cancelled());
    // The detached commit keeps this process's lifecycle lock. A second state
    // has its own lock, as after the commit's deadline releases the first, so
    // only PostgreSQL's row lock orders the newer ban.
    assert!(state.mitigation_lock.try_lock().is_err());
    let (other, other_speaker) = quota_state_in(
        &ctx,
        "commit-race-pop",
        common::test_settings().quotas,
        prefixd::config::OperationMode::Enforced,
    )
    .await;
    let other_app = prefixd::api::create_test_router(other);
    let waiting = tokio::spawn(app.clone().oneshot(event("waiting-ban", "ban")));

    let mut newer = tokio::spawn(other_app.oneshot(event("newer-ban", "ban")));
    tokio::select! {
        () = wait_for_unban_sql_wait(&ctx, "%mitigations%") => (),
        result = &mut newer => panic!("newer ban returned before the unban COMMIT: {result:?}"),
    }
    assert_eq!(speaker.adds.load(SeqCst), 1);
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    // A ban on the first state never reached the database: it waits for the
    // lifecycle lock that the commit task still holds.
    assert!(!waiting.is_finished());
    assert!(
        ctx.repo
            .find_ban_event_by_external_id("commit-race", "waiting-ban")
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query("SELECT pg_advisory_unlock(1886545528, 337305)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let response = tokio::time::timeout(EVENT_WAIT, newer)
        .await
        .expect("newer ban finishes once the unban COMMIT is released")
        .unwrap()
        .unwrap();
    let status = response.status();
    let body = creation_json(response).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(other_speaker.adds.load(SeqCst), 0);
    assert_eq!(other_speaker.deletes.load(SeqCst), 0);
    // It then finds the committed intent, so it cannot re-add or replace it.
    let response = tokio::time::timeout(EVENT_WAIT, waiting)
        .await
        .expect("the waiting ban finishes after the unban COMMIT")
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let newer_event = ctx
        .repo
        .find_ban_event_by_external_id("commit-race", "newer-ban")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        newer_event.outcome.outcome,
        prefixd::domain::EventOutcome::Failed
    );
    assert!(newer_event.outcome.outcome_mitigation_ids.is_empty());
    assert_eq!(
        newer_event.outcome.port_coverage.as_ref().unwrap().unknown,
        [53]
    );
    // A retry replaces the failed outcome, never the original detector payload.
    let payload = "SELECT to_jsonb(e) - 'outcome' - 'outcome_reason' - 'outcome_mitigation_ids' - 'port_coverage' FROM events e WHERE event_id = $1";
    let original_event_payload: serde_json::Value = sqlx::query_scalar(payload)
        .bind(newer_event.event_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(
        ctx.repo.get_mitigation(id).await.unwrap().unwrap(),
        original
    );
    assert_eq!(speaker.adds.load(SeqCst), 1);
    assert_eq!(speaker.deletes.load(SeqCst), 0);

    let pending = ctx.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 1);
    let request = &pending[0];
    assert!(!request.operation_id.is_nil());
    assert_eq!(request.mitigation_id, id);
    assert_eq!(request.pop, "commit-race-pop");
    assert_eq!(request.target_id, Some(target_id));
    assert_eq!(request.nlri_hash, rule.nlri_hash());
    assert_eq!(request.rule_kind, "flowspec");
    assert_eq!(request.rule_json, serde_json::to_string(&rule).unwrap());
    assert_eq!(request.mitigation_updated_at, original.updated_at);
    assert_eq!(request.actor_type, "operator");
    assert_eq!(request.actor, "anonymous");
    assert_eq!(request.reason, "Detector unban: commit-race");
    assert_eq!(request.detector_source.as_deref(), Some("commit-race"));
    assert_eq!(request.terminal_status, "withdrawn");
    assert!(request.speaker_delete_required);
    assert!(request.completed_at.is_none());
    let immutable_before: serde_json::Value = sqlx::query_scalar(
        "SELECT to_jsonb(w) - 'completed_at' FROM withdrawal_requests w WHERE operation_id = $1",
    )
    .bind(request.operation_id)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();

    let response = app
        .clone()
        .oneshot(event("newer-ban", "ban"))
        .await
        .unwrap();
    let status = response.status();
    let body = creation_json(response).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let still_waiting = ctx
        .repo
        .find_ban_event_by_external_id("commit-race", "newer-ban")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_waiting.event_id, newer_event.event_id);
    assert_eq!(
        still_waiting.outcome.outcome,
        prefixd::domain::EventOutcome::Failed
    );
    assert!(still_waiting.outcome.outcome_mitigation_ids.is_empty());
    assert_eq!(
        ctx.repo.get_mitigation(id).await.unwrap().unwrap(),
        original
    );
    assert_eq!(speaker.adds.load(SeqCst), 1);
    assert_eq!(speaker.deletes.load(SeqCst), 0);
    let still_pending: serde_json::Value = sqlx::query_scalar(
        "SELECT to_jsonb(w) - 'completed_at' FROM withdrawal_requests w WHERE operation_id = $1 AND completed_at IS NULL",
    )
    .bind(request.operation_id)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(still_pending, immutable_before);

    let response = app
        .clone()
        .oneshot(event("original-unban", "unban"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = creation_json(response).await;
    assert_eq!(body["mitigation_ids"], serde_json::json!([id]));
    assert_eq!(speaker.adds.load(SeqCst), 1);
    assert_eq!(speaker.deletes.load(SeqCst), 1);
    assert!(speaker.list_active().await.unwrap().is_empty());
    assert!(ctx.repo.pending_withdrawals(None).await.unwrap().is_empty());
    let saved: Vec<(serde_json::Value, bool)> = sqlx::query_as(
        "SELECT to_jsonb(w) - 'completed_at', completed_at IS NOT NULL FROM withdrawal_requests w WHERE mitigation_id = $1",
    )
    .bind(id)
    .fetch_all(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(saved, [(immutable_before, true)]);
    assert_eq!(
        ctx.repo.get_mitigation(id).await.unwrap().unwrap().status,
        MitigationStatus::Withdrawn
    );

    // Recovery keeps the saved event's destination and ports, not the resend's.
    let changed_payload = Request::post("/v1/events")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "event_id": "newer-ban", "timestamp": jiff::Timestamp::now(),
                "source": "commit-race", "victim_ip": "203.0.113.11",
                "vector": "udp_flood", "confidence": 0.9, "pps": 90000,
                "top_dst_ports": [123], "action": "ban",
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(changed_payload).await.unwrap();
    let status = response.status();
    let body = creation_json(response).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["event_id"], newer_event.event_id.to_string());
    let recovered_id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    assert_ne!(recovered_id, id);
    let recovered = ctx
        .repo
        .get_mitigation(recovered_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.last_event_id, newer_event.event_id);
    assert_eq!(recovered.victim_ip, newer_event.victim_ip);
    assert_eq!(recovered.match_criteria, original.match_criteria);
    assert_eq!(speaker.adds.load(SeqCst), 2);
    assert_eq!(speaker.deletes.load(SeqCst), 1);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    assert_eq!(ctx.repo.count_active_global().await.unwrap(), 1);

    let response = app.oneshot(event("newer-ban", "ban")).await.unwrap();
    let status = response.status();
    let body = creation_json(response).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["event_outcome"]["outcome"], "mitigated");
    assert_eq!(
        body["event_outcome"]["outcome_mitigation_ids"],
        serde_json::json!([recovered_id])
    );
    let completed = ctx
        .repo
        .find_ban_event_by_external_id("commit-race", "newer-ban")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(completed.event_id, newer_event.event_id);
    assert_eq!(
        completed.outcome.outcome,
        prefixd::domain::EventOutcome::Mitigated
    );
    assert_eq!(completed.outcome.outcome_mitigation_ids, [recovered_id]);
    assert_eq!(speaker.adds.load(SeqCst), 2);
    assert_eq!(speaker.deletes.load(SeqCst), 1);
    assert_eq!(ctx.repo.count_active_global().await.unwrap(), 1);
    assert_eq!(
        body["event_outcome"]["port_coverage"],
        serde_json::json!({"omitted": [], "refused": [], "unknown": []})
    );
    let completed_event_payload: serde_json::Value = sqlx::query_scalar(payload)
        .bind(newer_event.event_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(completed_event_payload, original_event_payload);
}

#[tokio::test]
async fn generic_withdrawal_holds_the_mitigation_lock_until_commit() {
    let ctx = TestContext::new().await;
    let targets = atomic_unban_targets(&ctx).await;
    let request = prefixd::domain::WithdrawalRequest::new(
        &targets[0],
        false,
        "operator",
        "operator-original",
        "operator review".into(),
        false,
    )
    .unwrap();
    let id = request.mitigation_id;
    let operation = request.operation_id;
    let mut blocker = ctx.pool.acquire().await.unwrap();
    for key in [337303, 337304] {
        sqlx::query("SELECT pg_advisory_lock(1886545528, $1)")
            .bind(key)
            .execute(&mut *blocker)
            .await
            .unwrap();
    }
    sqlx::raw_sql(
        "CREATE FUNCTION block_generic_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(1886545528, 337303); RETURN NEW; END $$; CREATE TRIGGER block_generic_insert BEFORE INSERT ON withdrawal_requests FOR EACH ROW EXECUTE FUNCTION block_generic_insert();
         CREATE FUNCTION block_generic_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(1886545528, 337304); RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER block_generic_commit AFTER INSERT ON withdrawal_requests DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION block_generic_commit();"
    ).execute(&ctx.pool).await.unwrap();
    let write = {
        let repo = ctx.repo.clone();
        tokio::spawn(async move { repo.begin_withdrawal(&request, None).await })
    };
    // Before INSERT, the foreign key has not taken its own key-share lock.
    // Blocking here proves the explicit mitigation lock, not the FK side effect.
    wait_for_unban_sql_wait(&ctx, "INSERT INTO withdrawal_requests%").await;
    let mut next = {
        let pool = ctx.pool.clone();
        tokio::spawn(async move {
            sqlx::query_scalar::<_, uuid::Uuid>("SELECT mitigation_id FROM mitigations /* extension barrier */ WHERE mitigation_id = $1 FOR UPDATE")
                .bind(id).fetch_one(&pool).await.unwrap()
        })
    };
    tokio::select! {
        () = wait_for_unban_sql_wait(&ctx, "%extension barrier%") => (),
        result = &mut next => panic!("mitigation was not locked before intent INSERT: {result:?}"),
    }
    sqlx::query("SELECT pg_advisory_unlock(1886545528, 337303)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    wait_for_unban_sql_wait(&ctx, "COMMIT%").await;
    write.abort();
    assert!(write.await.unwrap_err().is_cancelled());
    tokio::select! {
        () = wait_for_unban_sql_wait(&ctx, "%extension barrier%") => (),
        result = &mut next => panic!("mitigation lock was released before COMMIT: {result:?}"),
    }
    sqlx::query("SELECT pg_advisory_unlock(1886545528, 337304)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    assert_eq!(next.await.unwrap(), id);
    assert!(
        ctx.repo
            .pending_withdrawal(operation, "atomic-pop")
            .await
            .unwrap()
            .is_some()
    );
}

// ADR 036 hold deferral through real PostgreSQL: the unban, its deferral
// columns, the replay record and the operator extension all commit against the
// same rows. Time is the injected manual clock; the operator path keeps the
// database clock, as the ADR requires.
struct HoldFixture {
    context: TestContext,
    state: std::sync::Arc<prefixd::AppState>,
    app: axum::Router,
    speaker: std::sync::Arc<CreationSpeaker>,
    clock: std::sync::Arc<prefixd::clock::ManualClock>,
    start: jiff::Timestamp,
}

fn hold_playbooks(ttl_seconds: u32) -> prefixd::config::Playbooks {
    let mut playbooks = common::test_playbooks();
    for playbook in &mut playbooks.playbooks {
        if playbook.name == "udp_flood" {
            playbook.steps[0].ttl_seconds = ttl_seconds;
        }
    }
    playbooks
}

async fn hold_fixture(hold_seconds: u32, ttl_seconds: u32) -> HoldFixture {
    hold_fixture_with(hold_seconds, ttl_seconds, None).await
}

async fn hold_fixture_with(
    hold_seconds: u32,
    ttl_seconds: u32,
    lease: Option<std::sync::Arc<prefixd::domain::LeaseKeeper>>,
) -> HoldFixture {
    let context = TestContext::new().await;
    let mut settings = context.state.settings.clone();
    settings.mode = prefixd::config::OperationMode::Enforced;
    settings.bgp.mode = prefixd::config::BgpMode::Mock;
    settings.timers.unban_hold_seconds = hold_seconds;
    let start = jiff::Timestamp::now();
    let clock = std::sync::Arc::new(prefixd::clock::ManualClock::new(start));
    let speaker = std::sync::Arc::new(CreationSpeaker::new(context.repo.clone(), 0));
    let state = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        hold_playbooks(ttl_seconds),
        std::sync::Arc::new(prefixd::db::Repository::new(context.pool.clone())),
        speaker.clone(),
        ".".into(),
    )
    .unwrap()
    .with_clock(clock.clone())
    .unwrap();
    let state = match lease {
        Some(lease) => state.with_lease(lease).unwrap(),
        None => state,
    };
    let app = prefixd::api::create_test_router(state.clone());
    HoldFixture {
        context,
        state,
        app,
        speaker,
        clock,
        start,
    }
}

fn hold_event_request(
    action: &str,
    external_id: &str,
    timestamp: jiff::Timestamp,
) -> Request<Body> {
    let payload = serde_json::json!({
        "event_id": external_id,
        "timestamp": timestamp,
        "source": "hold-test",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "pps": 50_000,
        "top_dst_ports": [53],
        "confidence": 0.9,
        "action": action,
    });
    Request::builder()
        .method("POST")
        .uri("/v1/events")
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap()
}

async fn hold_send_at(
    f: &HoldFixture,
    action: &str,
    external_id: &str,
    timestamp: jiff::Timestamp,
) -> serde_json::Value {
    let response = f
        .app
        .clone()
        .oneshot(hold_event_request(action, external_id, timestamp))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    creation_json(response).await
}

/// PostgreSQL timestamptz keeps microseconds; the injected clock has ns.
fn db_time(time: jiff::Timestamp) -> jiff::Timestamp {
    jiff::Timestamp::from_microsecond(time.as_microsecond()).unwrap()
}

async fn hold_row(f: &HoldFixture, id: uuid::Uuid) -> prefixd::domain::Mitigation {
    f.context
        .repo
        .get_mitigation(id)
        .await
        .unwrap()
        .expect("mitigation row")
}

#[tokio::test]
async fn unban_hold_defers_commits_persists_and_replay_reads_stored_targets_postgres() {
    use std::sync::atomic::Ordering::SeqCst;

    let f = hold_fixture(300, 600).await;
    let ban = hold_send_at(&f, "ban", "b1", f.start).await;
    assert_eq!(ban["status"], "accepted", "{ban}");
    let mitigation_id = uuid::Uuid::parse_str(ban["mitigation_id"].as_str().unwrap()).unwrap();
    let hold_deadline = f.start + jiff::SignedDuration::from_secs(300);
    let ttl_deadline = f.start + jiff::SignedDuration::from_secs(600);

    let ban_row = hold_row(&f, mitigation_id).await;
    assert_eq!(
        ban_row.unban_hold_requested_until,
        Some(db_time(hold_deadline))
    );
    assert_eq!(ban_row.expires_at, db_time(ttl_deadline));
    assert!(ban_row.deferred_by.is_none());
    assert_eq!(f.speaker.adds.load(SeqCst), 1);
    assert_eq!(f.speaker.deletes.load(SeqCst), 0);

    f.clock.advance(jiff::SignedDuration::from_secs(10));
    let unban_at = f.clock.now();
    let unban = hold_send_at(&f, "unban", "u1", unban_at).await;
    assert_eq!(unban["status"], "unban_deferred", "{unban}");
    assert_eq!(unban["mitigation_ids"], serde_json::json!([mitigation_id]));
    let unban_event_id = uuid::Uuid::parse_str(unban["event_id"].as_str().unwrap()).unwrap();
    assert_eq!(unban["external_event_id"], "u1");
    // A deferred unban sends nothing to the speaker; expiry completes it.
    assert_eq!(f.speaker.adds.load(SeqCst), 1);
    assert_eq!(f.speaker.deletes.load(SeqCst), 0);

    // The deferral commit lowered expiry and persisted the complete identity.
    let row = hold_row(&f, mitigation_id).await;
    assert_eq!(row.status, MitigationStatus::Active);
    assert_eq!(row.expires_at, db_time(hold_deadline));
    let deferred = row.deferred_by.clone().expect("deferral persisted");
    assert_eq!(deferred.event_id, unban_event_id);
    assert_eq!(deferred.source, "hold-test");
    assert_eq!(deferred.actor_type, "operator");
    assert_eq!(deferred.actor, "anonymous");
    assert_eq!(deferred.deferred_at, db_time(unban_at));
    assert_eq!(deferred.reason, "Detector unban: hold-test");

    let stored: (uuid::Uuid, uuid::Uuid, String, String, String, String, jiff_sqlx::Timestamp) =
        sqlx::query_as(
            "SELECT deferred_unban_operation_id, deferred_unban_event_id, deferred_unban_source, \
             deferred_unban_actor_type, deferred_unban_actor, deferred_unban_reason, deferred_unban_at \
             FROM mitigations WHERE mitigation_id = $1",
        )
        .bind(mitigation_id)
        .fetch_one(&f.context.pool)
        .await
        .unwrap();
    assert_eq!(stored.0, deferred.operation_id);
    assert_eq!(stored.1, unban_event_id);
    assert_eq!(stored.2, "hold-test");
    assert_eq!(stored.3, "operator");
    assert_eq!(stored.4, "anonymous");
    assert_eq!(stored.5, "Detector unban: hold-test");
    assert_eq!(stored.6.to_jiff(), db_time(unban_at));

    // The same transaction wrote the event's replay record and outcome.
    let (external, targets, deferred_ids, outcome, action): (
        Option<String>,
        Vec<uuid::Uuid>,
        Vec<uuid::Uuid>,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT external_event_id, unban_target_ids, COALESCE(unban_deferred_ids, '{}'), \
         outcome, action FROM events WHERE event_id = $1",
    )
    .bind(unban_event_id)
    .fetch_one(&f.context.pool)
    .await
    .unwrap();
    assert_eq!(external.as_deref(), Some("u1"));
    assert_eq!(targets, vec![mitigation_id]);
    assert_eq!(deferred_ids, vec![mitigation_id]);
    assert_eq!(outcome.as_deref(), Some("unban_deferred"));
    assert_eq!(action, "unban");

    let audit = f
        .context
        .repo
        .list_audit(&prefixd::db::ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.action == "unban_deferred")
        .expect("unban_deferred audit entry");
    // Ignore-auth mode is the anonymous Admin, so the credential's kind is
    // recorded as an operator even though the event came from a detector.
    assert_eq!(
        audit.actor_type,
        prefixd::observability::ActorType::Operator
    );
    assert_eq!(
        audit.details["operation_id"],
        deferred.operation_id.to_string()
    );
    assert_eq!(audit.details["unban_event_id"], unban_event_id.to_string());
    assert_eq!(
        audit.details["hold_until"],
        serde_json::to_value(db_time(hold_deadline)).unwrap()
    );
    assert_eq!(audit.details["source"], "hold-test");

    // Replaying the same external ID reads only the stored decision: no fresh
    // selection, no second event row, and the first operation ID is kept.
    let replay = hold_send_at(&f, "unban", "u1", unban_at).await;
    assert_eq!(replay["status"], "unban_deferred", "{replay}");
    assert_eq!(replay["event_id"], unban["event_id"]);
    assert_eq!(replay["external_event_id"], "u1");
    let replayed_row = hold_row(&f, mitigation_id).await;
    assert_eq!(replayed_row.expires_at, db_time(hold_deadline));
    assert_eq!(
        replayed_row.deferred_by.as_ref().map(|d| d.operation_id),
        Some(deferred.operation_id)
    );
    assert_eq!(
        replayed_row.deferred_by.as_ref().map(|d| d.deferred_at),
        Some(db_time(unban_at))
    );
    let unban_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM events WHERE action = 'unban' AND source = 'hold-test' \
         AND external_event_id = 'u1'",
    )
    .fetch_one(&f.context.pool)
    .await
    .unwrap();
    assert_eq!(unban_events, 1, "a replay inserts no second unban event");
    assert_eq!(f.speaker.deletes.load(SeqCst), 0);

    // A second unban with a different event ID is still inside the hold. It
    // keeps the first deferral and stores its own deferred target set.
    let second = hold_send_at(&f, "unban", "u2", unban_at).await;
    assert_eq!(second["status"], "unban_deferred", "{second}");
    let second_row = hold_row(&f, mitigation_id).await;
    assert_eq!(
        second_row.deferred_by.as_ref().map(|d| d.operation_id),
        Some(deferred.operation_id)
    );
    let stored_replay = f
        .context
        .repo
        .find_unban_replay("test-pop", "hold-test", "u2")
        .await
        .unwrap()
        .expect("u2 replay record");
    assert_eq!(stored_replay.target_ids, vec![mitigation_id]);
    assert_eq!(stored_replay.deferred_ids, vec![mitigation_id]);
    assert_eq!(f.speaker.deletes.load(SeqCst), 0);
}

/// An unban stored before migration 028 has no deferral set, and one that
/// withdrew at once has an empty set. A later unban's deferral answers neither.
#[cfg(feature = "test-utils")]
#[tokio::test]
async fn a_replay_without_its_own_deferral_is_a_conflict_postgres() {
    let f = hold_fixture(300, 600).await;
    let ban = hold_send_at(&f, "ban", "b1", f.start).await;
    let id = uuid::Uuid::parse_str(ban["mitigation_id"].as_str().unwrap()).unwrap();
    for external_id in ["legacy", "immediate"] {
        let event = prefixd::domain::AttackEvent::from_input(
            serde_json::from_value(serde_json::json!({
                "event_id": external_id, "timestamp": f.start, "source": "hold-test",
                "victim_ip": "203.0.113.10", "vector": "udp_flood", "action": "unban",
            }))
            .unwrap(),
        );
        f.context
            .repo
            .insert_legacy_unban_for_test(&event, &f.state.settings.pop, &[id])
            .await
            .unwrap();
    }
    sqlx::query("UPDATE events SET unban_deferred_ids = NULL WHERE external_event_id = 'legacy'")
        .execute(&f.context.pool)
        .await
        .unwrap();
    let deferred = hold_send_at(&f, "unban", "u1", f.start).await;
    assert_eq!(deferred["status"], "unban_deferred", "{deferred}");
    let row = hold_row(&f, id).await;
    for external_id in ["legacy", "immediate"] {
        let response = f
            .app
            .clone()
            .oneshot(hold_event_request("unban", external_id, f.start))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT, "{external_id}");
    }
    assert_eq!(hold_row(&f, id).await, row);
}

/// A table lock stalls the unban's selection read. The shared read deadline
/// answers 503, frees the lifecycle lock and leaves no statement waiting.
#[tokio::test]
async fn a_blocked_unban_selection_is_bounded_postgres() {
    let f = hold_fixture(300, 600).await;
    let ban = hold_send_at(&f, "ban", "b1", f.start).await;
    let id = uuid::Uuid::parse_str(ban["mitigation_id"].as_str().unwrap()).unwrap();
    let row = hold_row(&f, id).await;
    let mut barrier = f.context.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let request = tokio::spawn(
        f.app
            .clone()
            .oneshot(hold_event_request("unban", "u1", f.start)),
    );
    wait_for_unban_sql_wait(&f.context, "%JOIN events e%").await;
    assert!(f.state.mitigation_lock.try_lock().is_err());
    let response = tokio::time::timeout(std::time::Duration::from_secs(6), request)
        .await
        .expect("the reads share one five-second deadline")
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(f.state.mitigation_lock.try_lock().is_ok());
    let waiting: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'",
    )
    .fetch_one(&f.context.pool)
    .await
    .unwrap();
    assert_eq!(waiting, 0);
    barrier.rollback().await.unwrap();
    assert_eq!(hold_row(&f, id).await, row);
}

/// A client that disconnects while PostgreSQL is inside the deferral's COMMIT
/// cannot release the lifecycle lock or lose the lower renewal bound.
#[tokio::test]
async fn cancelled_deferral_commit_publishes_its_bound_under_the_lifecycle_lock_postgres() {
    let owner = "prefixd.test-pop.0123456789abcdef";
    let lease = std::sync::Arc::new(prefixd::domain::LeaseKeeper::new(owner.into(), 60));
    let f = hold_fixture_with(300, 600, Some(lease.clone())).await;
    let ban = hold_send_at(&f, "ban", "b1", f.start).await;
    let id = uuid::Uuid::parse_str(ban["mitigation_id"].as_str().unwrap()).unwrap();
    let mut row = hold_row(&f, id).await;
    row.action_params.injection_owner = owner.into();
    f.context.repo.update_mitigation(&row).await.unwrap();
    lease.observe_leased_write(&row);
    assert_eq!(lease.health().renew_until, Some(row.expires_at));

    let mut blocker = f.context.pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(1886545528, 337306)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION block_deferral_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(1886545528, 337306); RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER block_deferral_commit AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION block_deferral_commit();",
    )
    .execute(&f.context.pool)
    .await
    .unwrap();
    let unban = tokio::spawn(f.app.clone().oneshot(hold_event_request(
        "unban",
        "u1",
        f.clock.now(),
    )));
    wait_for_unban_sql_wait(&f.context, "COMMIT%").await;
    unban.abort();
    assert!(unban.await.unwrap_err().is_cancelled());
    assert!(
        f.state.mitigation_lock.try_lock().is_err(),
        "the commit still owns the lifecycle lock"
    );
    sqlx::query("SELECT pg_advisory_unlock(1886545528, 337306)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let _next_writer = tokio::time::timeout(EVENT_WAIT, f.state.mitigation_lock.lock())
        .await
        .expect("the lock is released after the bounded commit");
    let deferred = hold_row(&f, id).await;
    assert!(deferred.deferred_by.is_some());
    assert_eq!(Some(deferred.expires_at), row.unban_hold_requested_until);
    assert_eq!(lease.health().renew_until, row.unban_hold_requested_until);
}

#[tokio::test]
async fn operator_extend_clears_the_hold_deferral_postgres() {
    use std::sync::atomic::Ordering::SeqCst;

    let f = hold_fixture(300, 600).await;
    let ban = hold_send_at(&f, "ban", "b1", f.start).await;
    assert_eq!(ban["status"], "accepted", "{ban}");
    let mitigation_id = uuid::Uuid::parse_str(ban["mitigation_id"].as_str().unwrap()).unwrap();

    f.clock.advance(jiff::SignedDuration::from_secs(10));
    let unban = hold_send_at(&f, "unban", "u1", f.clock.now()).await;
    assert_eq!(unban["status"], "unban_deferred", "{unban}");
    let deferred_row = hold_row(&f, mitigation_id).await;
    let hold_deadline = deferred_row
        .unban_hold_requested_until
        .expect("hold deadline");
    let deferred = deferred_row.deferred_by.clone().expect("deferral");
    let unban_event_id = deferred.event_id;

    // The operator path keeps the database clock; its TTL must beat the hold.
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/mitigations/{mitigation_id}/extend"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "ttl_seconds": 1200,
                        "reason": "hold fixture operator extension"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let extended = creation_json(response).await;
    assert_eq!(extended["extended"], true, "{extended}");
    assert_eq!(
        extended["mitigation"]["deferred_by"],
        serde_json::Value::Null
    );
    assert_eq!(
        extended["mitigation"]["unban_hold_until"],
        prefixd::time::rfc3339(hold_deadline),
        "an extension is not a ban and leaves the hold deadline alone"
    );

    let cleared = hold_row(&f, mitigation_id).await;
    assert!(cleared.deferred_by.is_none());
    assert_eq!(cleared.unban_hold_requested_until, Some(hold_deadline));
    assert!(
        cleared.expires_at > hold_deadline,
        "operator extension raised expiry above the deferral deadline"
    );
    let partial: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mitigations WHERE mitigation_id = $1 AND ( \
         deferred_unban_operation_id IS NOT NULL OR deferred_unban_event_id IS NOT NULL OR \
         deferred_unban_source IS NOT NULL OR deferred_unban_actor_type IS NOT NULL OR \
         deferred_unban_actor IS NOT NULL OR deferred_unban_reason IS NOT NULL OR \
         deferred_unban_at IS NOT NULL)",
    )
    .bind(mitigation_id)
    .fetch_one(&f.context.pool)
    .await
    .unwrap();
    assert_eq!(partial, 0, "the extension cleared every deferral column");

    let audit = f
        .context
        .repo
        .list_audit(&prefixd::db::ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let cleared_audit = audit
        .iter()
        .find(|entry| entry.action == "unban_deferral_cleared")
        .expect("unban_deferral_cleared audit entry");
    assert_eq!(
        cleared_audit.actor_type,
        prefixd::observability::ActorType::Operator
    );
    assert_eq!(cleared_audit.actor_id.as_deref(), Some("anonymous"));
    assert_eq!(
        cleared_audit.details["operation_id"],
        deferred.operation_id.to_string()
    );
    assert_eq!(
        cleared_audit.details["unban_event_id"],
        unban_event_id.to_string()
    );
    assert_eq!(cleared_audit.details["cleared_by"], "operator_extend");

    let replay_record = f
        .context
        .repo
        .find_unban_replay("test-pop", "hold-test", "u1")
        .await
        .unwrap();
    assert!(
        replay_record.is_some(),
        "the first unban's replay record must survive the operator extension"
    );
    // Replaying the unban after the reclamation skips the target without a
    // 409 or a speaker delete. The response keeps the stored target list, so
    // its status is the ordinary non-deferred answer.
    let replay = hold_send_at(&f, "unban", "u1", f.clock.now()).await;
    assert_eq!(replay["status"], "withdrawn", "{replay}");
    assert_eq!(replay["mitigation_ids"], serde_json::json!([mitigation_id]));
    // Neither the extension nor the replay mutated the speaker.
    assert_eq!(f.speaker.adds.load(SeqCst), 1);
    assert_eq!(f.speaker.deletes.load(SeqCst), 0);
}

#[tokio::test]
async fn without_hold_ban_unban_ban_causes_three_speaker_mutations_postgres() {
    use std::sync::atomic::Ordering::SeqCst;

    // Negative control: with dampening off, the same sequence mutates the
    // speaker for every step instead of deferring the unban.
    let f = hold_fixture(0, 600).await;
    let ban = hold_send_at(&f, "ban", "b1", f.start).await;
    assert_eq!(ban["status"], "accepted", "{ban}");
    let first = uuid::Uuid::parse_str(ban["mitigation_id"].as_str().unwrap()).unwrap();
    let first_row = hold_row(&f, first).await;
    assert!(
        first_row.unban_hold_requested_until.is_none(),
        "hold off stores no deadline"
    );
    assert_eq!(f.speaker.adds.load(SeqCst), 1);

    f.clock.advance(jiff::SignedDuration::from_secs(10));
    let unban = hold_send_at(&f, "unban", "u1", f.clock.now()).await;
    assert_eq!(unban["status"], "withdrawn", "{unban}");
    let withdrawn = hold_row(&f, first).await;
    assert_eq!(withdrawn.status, MitigationStatus::Withdrawn);
    assert!(withdrawn.deferred_by.is_none());
    assert_eq!(f.speaker.deletes.load(SeqCst), 1);

    f.clock.advance(jiff::SignedDuration::from_secs(5));
    let second_ban = hold_send_at(&f, "ban", "b2", f.clock.now()).await;
    assert_eq!(second_ban["status"], "accepted", "{second_ban}");
    assert_ne!(second_ban["mitigation_id"], ban["mitigation_id"]);
    assert_eq!(f.speaker.adds.load(SeqCst), 2);
    assert_eq!(f.speaker.deletes.load(SeqCst), 1);
    assert_eq!(
        f.speaker.adds.load(SeqCst) + f.speaker.deletes.load(SeqCst),
        3,
        "without the hold the ban/unban/ban is three speaker mutations"
    );
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mitigations")
        .fetch_one(&f.context.pool)
        .await
        .unwrap();
    assert_eq!(rows, 2, "the withdrawn row plus the fresh ban");
}

#[tokio::test]
async fn unban_hold_is_capped_by_ttl_and_never_raises_expiry_postgres() {
    // A global hold above the playbook step's TTL holds until expiry, never
    // past it (ADR 036 §5).
    let f = hold_fixture(900, 600).await;
    let ban = hold_send_at(&f, "ban", "b1", f.start).await;
    assert_eq!(ban["status"], "accepted", "{ban}");
    let mitigation_id = uuid::Uuid::parse_str(ban["mitigation_id"].as_str().unwrap()).unwrap();
    let ttl_deadline = db_time(f.start + jiff::SignedDuration::from_secs(600));
    let ban_row = hold_row(&f, mitigation_id).await;
    assert_eq!(ban_row.expires_at, ttl_deadline);
    assert_eq!(
        ban_row.effective_unban_hold_until(),
        Some(ttl_deadline),
        "the hold is capped at the ban's own expiry"
    );

    f.clock.advance(jiff::SignedDuration::from_secs(10));
    let unban = hold_send_at(&f, "unban", "u1", f.clock.now()).await;
    assert_eq!(unban["status"], "unban_deferred", "{unban}");
    let row = hold_row(&f, mitigation_id).await;
    assert_eq!(row.expires_at, ttl_deadline, "the hold never raises expiry");
    assert_eq!(row.effective_unban_hold_until(), Some(ttl_deadline));
    assert!(row.deferred_by.is_some());
}

mod admission_retirement_tests {
    use super::*;
    use prefixd::config::{AuthMode, BgpMode, OperationMode, Playbooks};
    use prefixd::db::RepositoryTrait;
    use prefixd::domain::{
        ActionParams, ActionType, AttackVector, LeaseKeeper, MatchCriteria, Mitigation,
        MitigationIntent, MitigationStatus,
    };
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;

    const START: &str = "2030-01-01T00:00:00.123456789Z";
    const LEASE_OWNER: &str = "prefixd.test-pop.0123456789abcdef";

    fn start() -> jiff::Timestamp {
        START.parse().unwrap()
    }

    fn retirement_state(
        context: &TestContext,
        speaker: Arc<CreationSpeaker>,
        blackhole: bool,
    ) -> Arc<prefixd::AppState> {
        let mut settings = context.state.settings.clone();
        settings.pop = "test-pop".into();
        settings.mode = OperationMode::Enforced;
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = AuthMode::None;
        settings.correlation.enabled = false;
        settings.safelist.prefixes.clear();
        settings.blackhole.enabled = true;
        settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
        settings.blackhole.next_hop_ipv6 = Some("2001:db8:ffff::66".parse().unwrap());
        settings.blackhole.communities = vec!["64512:1".into()];
        settings.blackhole.detector_sources = vec!["creation-test".into()];
        settings.blackhole.leased = blackhole;
        settings.blackhole.lease_seconds = 60;
        let yaml = if blackhole {
            "playbooks:\n  - name: rtbh\n    match: {vector: udp_flood}\n    steps:\n      - {action: blackhole, ttl_seconds: 60}\n"
        } else {
            "playbooks:\n  - name: drop\n    match: {vector: udp_flood}\n    steps:\n      - {action: discard, ttl_seconds: 60}\n"
        };
        let playbooks = Playbooks::from_yaml(yaml).unwrap();
        let start = start();
        assert_ne!(
            start.subsec_nanosecond() % 1000,
            0,
            "the in-memory timestamp must carry nanoseconds PostgreSQL drops"
        );
        let state = prefixd::AppState::new(
            settings,
            common::test_inventory(),
            playbooks,
            Arc::new(prefixd::db::Repository::new(context.pool.clone())),
            speaker,
            ".".into(),
        )
        .unwrap()
        .with_clock(Arc::new(prefixd::clock::ManualClock::new(start)))
        .unwrap();
        if blackhole {
            state
                .with_lease(Arc::new(LeaseKeeper::new(LEASE_OWNER.into(), 60)))
                .unwrap()
        } else {
            state
        }
    }

    fn foreign_flowspec(ip: &str) -> prefixd::domain::FlowSpecRule {
        let intent = MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: Some("cust_integration".into()),
            service_id: None,
            pop: "test-pop".into(),
            match_criteria: MatchCriteria {
                dst_prefix: format!("{ip}/32"),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 60,
            unban_hold_seconds: 0,
            reason: "other owner".into(),
        };
        let row = Mitigation::from_intent(intent, ip.into(), AttackVector::UdpFlood);
        prefixd::domain::mitigation_rule(&row)
            .unwrap()
            .with_owner("other")
    }

    fn foreign_blackhole(ip: &str) -> prefixd::bgp::BlackholeRoute {
        prefixd::bgp::BlackholeRoute::new(
            format!("{ip}/32").parse().unwrap(),
            "192.0.2.99".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap()
        .with_owner("other")
    }

    fn manual_request(ip: &str, blackhole: bool) -> Request<Body> {
        let payload = if blackhole {
            json!({
                "victim_ip": ip,
                "action": "blackhole",
                "confirm_victim_ip": ip,
                "ttl_seconds": 60,
                "reason": "admission retirement fixture"
            })
        } else {
            json!({
                "victim_ip": ip,
                "protocol": "udp",
                "dst_ports": [53],
                "action": "discard",
                "ttl_seconds": 60,
                "reason": "admission retirement fixture"
            })
        };
        Request::builder()
            .method("POST")
            .uri("/v1/mitigations")
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap()
    }

    fn detector_request(event_id: &str, ip: &str) -> Request<Body> {
        let payload = json!({
            "event_id": event_id,
            "timestamp": jiff::Timestamp::now(),
            "source": "creation-test",
            "victim_ip": ip,
            "vector": "udp_flood",
            "pps": 50_000,
            "top_dst_ports": [53],
            "confidence": 0.9
        });
        Request::builder()
            .method("POST")
            .uri("/v1/events")
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap()
    }

    async fn assert_owner_refusal_retires(kind: &str, detector: bool, ip: &str, event_id: &str) {
        let context = TestContext::new().await;
        let speaker = Arc::new(CreationSpeaker::new(context.repo.clone(), 0));
        let blackhole = kind == "blackhole";
        let foreign_rule = if blackhole {
            None
        } else {
            let rule = foreign_flowspec(ip);
            speaker
                .inner
                .announce_leased(&rule, 60, common::authority::auth())
                .await
                .unwrap();
            Some(rule)
        };
        let foreign_route = if blackhole {
            let route = foreign_blackhole(ip);
            speaker
                .inner
                .announce_leased_blackhole(&route, 60, common::authority::auth())
                .await
                .unwrap();
            Some(route)
        } else {
            None
        };
        let app = prefixd::api::create_test_router(retirement_state(
            &context,
            speaker.clone(),
            blackhole,
        ));
        let request = if detector {
            detector_request(event_id, ip)
        } else {
            manual_request(ip, blackhole)
        };
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = creation_json(response).await;
        assert_eq!(status, StatusCode::CONFLICT, "{kind}/{detector}: {body}");
        let expected = if blackhole {
            format!("untracked local route for {ip}/32 (owner_mismatch); nothing was added")
        } else {
            format!("untracked local FlowSpec rule for {ip}/32 (owner_mismatch); nothing was added")
        };
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|message| message.contains(&expected)),
            "{kind}/{detector}: {body}"
        );

        let (id, row_status, created_at, updated_at): (
            uuid::Uuid,
            String,
            jiff_sqlx::Timestamp,
            jiff_sqlx::Timestamp,
        ) = sqlx::query_as(
            "SELECT mitigation_id, status, created_at, updated_at
             FROM mitigations WHERE victim_ip = $1",
        )
        .bind(ip)
        .fetch_one(&context.pool)
        .await
        .unwrap();
        let (created_at, updated_at) = (created_at.to_jiff(), updated_at.to_jiff());
        assert_eq!(row_status, "withdrawn", "{kind}/{detector}");
        let inserted = start();
        assert_eq!(
            created_at.as_microsecond(),
            inserted.as_microsecond(),
            "{kind}/{detector}"
        );
        assert_ne!(created_at, inserted, "{kind}/{detector}");
        assert_eq!(created_at.subsec_nanosecond() % 1000, 0);
        assert_eq!(
            updated_at.subsec_nanosecond() % 1000,
            0,
            "{kind}/{detector}"
        );

        let pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM withdrawal_requests
             WHERE mitigation_id = $1 AND completed_at IS NULL",
        )
        .bind(id)
        .fetch_one(&context.pool)
        .await
        .unwrap();
        assert_eq!(pending, 0, "{kind}/{detector}: pending withdrawal");
        let operations: (i64, i64, bool) = sqlx::query_as(
            "SELECT COUNT(*), COUNT(*) FILTER (WHERE completed_at IS NOT NULL),
                    COALESCE(BOOL_AND(speaker_delete_required), false)
             FROM withdrawal_requests WHERE mitigation_id = $1",
        )
        .bind(id)
        .fetch_one(&context.pool)
        .await
        .unwrap();
        assert_eq!(operations, (1, 1, false), "{kind}/{detector}");
        let request_updated: jiff_sqlx::Timestamp = sqlx::query_scalar(
            "SELECT mitigation_updated_at FROM withdrawal_requests
             WHERE mitigation_id = $1 AND completed_at IS NOT NULL",
        )
        .bind(id)
        .fetch_one(&context.pool)
        .await
        .unwrap();
        let request_updated = request_updated.to_jiff();
        assert_eq!(
            request_updated.as_microsecond(),
            inserted.as_microsecond(),
            "{kind}/{detector}: updated_at did not use the lifecycle clock"
        );
        assert_ne!(request_updated, inserted, "{kind}/{detector}");
        assert_eq!(request_updated.subsec_nanosecond() % 1000, 0);

        let withdraw_audits: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT actor_type, actor_id, details_json FROM audit_log
             WHERE target_id = $1 AND action = 'withdraw'",
        )
        .bind(id.to_string())
        .fetch_all(&context.pool)
        .await
        .unwrap();
        assert_eq!(withdraw_audits.len(), 1, "{kind}/{detector}");
        assert_eq!(withdraw_audits[0].0, "system");
        assert_eq!(withdraw_audits[0].1, "admission");
        let details: serde_json::Value = serde_json::from_str(&withdraw_audits[0].2).unwrap();
        assert_eq!(
            details["reason"], "untracked local route at admission (owner_mismatch)",
            "{kind}/{detector}"
        );

        assert_eq!(speaker.deletes.load(SeqCst), 0, "{kind}/{detector}");
        if let Some(rule) = foreign_rule {
            let rules = speaker.inner.list_active().await.unwrap();
            assert_eq!(rules.len(), 1, "{kind}/{detector}");
            assert_eq!(
                serde_json::to_string(&rules[0]).unwrap(),
                serde_json::to_string(&rule).unwrap(),
                "{kind}/{detector}: the other owner's FlowSpec rule changed"
            );
        }
        if let Some(route) = foreign_route {
            assert_eq!(
                speaker.inner.list_blackholes().await.unwrap().routes,
                vec![route],
                "{kind}/{detector}: the other owner's blackhole route changed"
            );
        }
    }

    #[tokio::test]
    async fn manual_flowspec_owner_refusal_retires_nanosecond_row() {
        assert_owner_refusal_retires("flowspec", false, "203.0.113.10", "manual-fs").await;
    }

    #[tokio::test]
    async fn detector_flowspec_owner_refusal_retires_nanosecond_row() {
        assert_owner_refusal_retires("flowspec", true, "203.0.113.11", "detector-fs").await;
    }

    #[tokio::test]
    async fn manual_blackhole_owner_refusal_retires_nanosecond_row() {
        assert_owner_refusal_retires("blackhole", false, "203.0.113.20", "manual-bh").await;
    }

    #[tokio::test]
    async fn detector_blackhole_owner_refusal_retires_nanosecond_row() {
        assert_owner_refusal_retires("blackhole", true, "203.0.113.21", "detector-bh").await;
    }

    #[tokio::test]
    async fn detector_retirement_database_error_logs_driver_text_once() {
        for (kind, ip, event_id) in [
            ("flowspec", "203.0.113.31", "detector-retire-log-fs"),
            ("blackhole", "203.0.113.32", "detector-retire-log-bh"),
        ] {
            let context = TestContext::new().await;
            let speaker = Arc::new(CreationSpeaker::new(context.repo.clone(), 0));
            let blackhole = kind == "blackhole";
            let marker = format!("detector-retirement-driver-{kind}");
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "CREATE FUNCTION reject_detector_retirement() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '{marker}'; END $$; \
                 CREATE TRIGGER reject_detector_retirement BEFORE INSERT ON withdrawal_requests FOR EACH ROW EXECUTE FUNCTION reject_detector_retirement();"
            )))
            .execute(&context.pool)
            .await
            .unwrap();
            if blackhole {
                let route = foreign_blackhole(ip);
                speaker
                    .inner
                    .announce_leased_blackhole(&route, 60, common::authority::auth())
                    .await
                    .unwrap();
            } else {
                let rule = foreign_flowspec(ip);
                speaker
                    .inner
                    .announce_leased(&rule, 60, common::authority::auth())
                    .await
                    .unwrap();
            }
            let app = prefixd::api::create_test_router(retirement_state(
                &context,
                speaker.clone(),
                blackhole,
            ));
            let logs = common::log_capture::CapturedLogs::default();
            let _capture = common::log_capture::capture(
                tracing_subscriber::fmt()
                    .with_writer(logs.clone())
                    .with_ansi(false)
                    .finish(),
            );
            let response = app.oneshot(detector_request(event_id, ip)).await.unwrap();
            let status = response.status();
            let body = creation_json(response).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{kind}: {body}");
            assert_eq!(
                body["error"],
                "The database could not complete the request; check the current state before retrying.",
                "{kind}: {body}"
            );
            assert!(!body.to_string().contains(&marker), "{kind}: {body}");
            let (id, row_status): (uuid::Uuid, String) = sqlx::query_as(
                "SELECT mitigation_id, status FROM mitigations WHERE victim_ip = $1",
            )
            .bind(ip)
            .fetch_one(&context.pool)
            .await
            .unwrap();
            assert_eq!(row_status, "active", "{kind}");
            let text = logs.text();
            let lines: Vec<_> = text.lines().filter(|line| line.contains(&marker)).collect();
            assert_eq!(lines.len(), 1, "{kind}: {text}");
            let withdrawals: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM withdrawal_requests WHERE mitigation_id = $1",
            )
            .bind(id)
            .fetch_one(&context.pool)
            .await
            .unwrap();
            assert_eq!(withdrawals, 0, "{kind}");
        }
    }

    #[tokio::test]
    async fn withdrawal_intent_conflicts_when_the_row_changes_later() {
        let context = TestContext::new().await;
        let repo = prefixd::db::Repository::new(context.pool.clone());
        let start = start();
        let mut mitigation = Mitigation::from_intent_at(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: Some("cust_integration".into()),
                service_id: None,
                pop: "test-pop".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: "203.0.113.30/32".into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 60,
                unban_hold_seconds: 0,
                reason: "later change fixture".into(),
            },
            "203.0.113.30".into(),
            AttackVector::UdpFlood,
            start,
        );
        mitigation.activate_at(start);
        mitigation.origin_mode = Some(OperationMode::Enforced);
        repo.insert_mitigation(&mitigation).await.unwrap();
        let stored = repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.updated_at.as_microsecond(), start.as_microsecond());
        assert_eq!(stored.updated_at.subsec_nanosecond() % 1000, 0);
        assert_ne!(stored.updated_at, start);
        sqlx::query(
            "UPDATE mitigations SET updated_at = updated_at + interval '1 microsecond'
             WHERE mitigation_id = $1",
        )
        .bind(stored.mitigation_id)
        .execute(&context.pool)
        .await
        .unwrap();
        let error = prefixd::domain::request_withdrawal_at(
            &repo,
            &stored,
            false,
            "operator",
            "alice",
            "withdraw".into(),
            false,
            None,
            jiff::Timestamp::now(),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &error,
                prefixd::error::PrefixdError::Conflict { message, .. }
                    if message == "withdrawal intent no longer matches mitigation"
            ),
            "{error}"
        );
        assert!(
            repo.pending_withdrawals(Some("test-pop"))
                .await
                .unwrap()
                .is_empty()
        );
        let current = repo
            .get_mitigation(stored.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.status, MitigationStatus::Active);
    }
}

mod destination_chunks {
    use super::*;
    use prefixd::{AppState, bgp::MockAnnouncer, clock::ManualClock, config::OperationMode};
    use serde_json::{Value, json};
    use std::sync::Arc;
    use uuid::Uuid;

    struct Fixture {
        db: TestContext,
        app: axum::Router,
        speaker: Arc<MockAnnouncer>,
        clock: Arc<ManualClock>,
    }

    impl Fixture {
        async fn new(slots: u32) -> Self {
            let db = TestContext::new().await;
            let mut settings = db.state.settings.clone();
            settings.mode = OperationMode::Enforced;
            settings.guardrails.max_ports = 5;
            settings.quotas.max_active_per_pop = slots;
            let clock = Arc::new(ManualClock::new("2026-12-20T00:00:00Z".parse().unwrap()));
            let speaker = Arc::new(MockAnnouncer::new());
            let state = AppState::new(
                settings,
                common::test_inventory(),
                common::test_playbooks(),
                db.repo.clone(),
                speaker.clone(),
                ".".into(),
            )
            .unwrap()
            .with_clock(clock.clone())
            .unwrap();
            Self {
                db,
                app: prefixd::api::create_test_router(state),
                speaker,
                clock,
            }
        }

        async fn event(&self, id: &str, action: &str, ports: &[u16]) -> Value {
            let (status, answer) = self.post_event(id, action, ports).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
            answer
        }

        async fn assert_coverage(&self, id: &str, expected: Value) {
            let response = self
                .app
                .clone()
                .oneshot(Request::get("/v1/events").body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = creation_json(response).await;
            let event = body["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| event["external_event_id"] == id)
                .unwrap();
            let response = self
                .app
                .clone()
                .oneshot(
                    Request::get("/v1/ip/203.0.113.10/history")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let history = creation_json(response).await;
            let row = history["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["event_id"] == event["event_id"])
                .unwrap();
            assert_eq!(row.get("port_coverage"), Some(&expected), "{row}");
            assert_eq!(event.get("port_coverage"), Some(&expected), "{event}");
            let stored: Option<Value> =
                sqlx::query_scalar("SELECT port_coverage FROM events WHERE external_event_id = $1")
                    .bind(id)
                    .fetch_one(&self.db.pool)
                    .await
                    .unwrap();
            assert_eq!(stored, (!expected.is_null()).then_some(expected));
        }

        async fn post_event(&self, id: &str, action: &str, ports: &[u16]) -> (StatusCode, Value) {
            self.post_event_on("203.0.113.10", id, action, ports).await
        }

        async fn post_event_on(
            &self,
            victim: &str,
            id: &str,
            action: &str,
            ports: &[u16],
        ) -> (StatusCode, Value) {
            let body = json!({"event_id":id,"timestamp":self.clock.now(),"source":"fastnetmon",
                "victim_ip":victim,"vector":"udp_flood","action":action,
                "top_dst_ports":ports,"confidence":0.99});
            let response = self
                .app
                .clone()
                .oneshot(
                    Request::post("/v1/events")
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, serde_json::from_slice(&bytes).unwrap())
        }
    }

    #[tokio::test]
    async fn port_coverage_full_and_policy_cap() {
        let f = Fixture::new(4).await;
        f.event("covered", "ban", &[53, 123]).await;
        f.assert_coverage("covered", json!({"omitted":[],"refused":[],"unknown":[]}))
            .await;
        f.event("cap", "ban", &[1, 2, 3, 4, 5, 6, 7, 8, 10, 10, 9])
            .await;
        f.assert_coverage("cap", json!({"omitted":[10,9],"refused":[],"unknown":[]}))
            .await;
    }

    #[tokio::test]
    async fn port_coverage_without_destinations_is_null() {
        let f = Fixture::new(1).await;
        f.event("none", "ban", &[]).await;
        f.assert_coverage("none", Value::Null).await;
    }
    #[tokio::test]
    async fn port_zero_is_filtered_and_stored_as_a_port_zero_gap() {
        let f = Fixture::new(2).await;
        let portless = f
            .post_event_on("203.0.113.12", "zero-only", "ban", &[0])
            .await;
        assert_eq!(portless.0, StatusCode::ACCEPTED, "{}", portless.1);
        assert_eq!(portless.1["rules"][0]["scope"]["dst_ports"], json!([]));
        assert!(portless.1["warning"].is_null(), "{}", portless.1);
        let (reported, coverage): (String, Option<Value>) = sqlx::query_as(
            "SELECT top_dst_ports_json, port_coverage FROM events WHERE external_event_id = 'zero-only'",
        )
        .fetch_one(&f.db.pool)
        .await
        .unwrap();
        assert_eq!(reported, "[0]");
        assert_eq!(coverage, None);
        let empty = f
            .post_event_on("203.0.113.12", "no-ports", "ban", &[])
            .await;
        assert_eq!(empty.0, StatusCode::ACCEPTED, "{}", empty.1);
        assert_eq!(
            portless.1["rules"][0]["scope"],
            empty.1["rules"][0]["scope"]
        );

        let fragments = f
            .post_event_on("203.0.113.12", "fragments", "ban", &[0, 4500])
            .await;
        assert_eq!(fragments.0, StatusCode::ACCEPTED, "{}", fragments.1);
        assert_eq!(fragments.1["rules"][0]["scope"]["dst_ports"], json!([4500]));
        assert!(
            fragments.1["warning"]
                .as_str()
                .unwrap()
                .contains("Port 0 was reported (fragments or unknown ports)"),
            "{}",
            fragments.1
        );
        let expected = json!({
            "omitted": [], "refused": [], "unknown": [], "port_zero_reported": true
        });
        let (reported, outcome, reason, coverage): (String, String, String, Option<Value>) =
            sqlx::query_as(
                "SELECT top_dst_ports_json, outcome, outcome_reason, port_coverage
                 FROM events WHERE external_event_id = 'fragments'",
            )
            .fetch_one(&f.db.pool)
            .await
            .unwrap();
        assert_eq!(reported, "[0,4500]");
        assert_eq!(outcome, "mitigated");
        assert!(
            reason.contains("Port 0 was reported (fragments or unknown ports)"),
            "{reason}"
        );
        assert!(
            reason.contains("do not cover non-first fragments"),
            "{reason}"
        );
        assert_eq!(coverage, Some(expected.clone()));
        let listed = f
            .app
            .clone()
            .oneshot(Request::get("/v1/events").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = creation_json(listed).await;
        let event = body["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["external_event_id"] == "fragments")
            .unwrap();
        assert_eq!(event["top_dst_ports_json"], "[0,4500]");
        assert_eq!(event["port_coverage"], expected);
        let rules = f.speaker.list_active().await.unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().all(|rule| !rule.nlri.dst_ports.contains(&0)));
    }

    #[tokio::test]
    async fn legacy_port_zero_rules_still_expire_and_withdraw_unchanged() {
        use prefixd::domain::{Mitigation, MitigationIntent, mitigation_rule};
        use prefixd::scheduler::ReconciliationLoop;

        let f = Fixture::new(4).await;
        let now = f.clock.now();
        let intent = |prefix: &str, ttl_seconds: u32| MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: Some("cust_integration".into()),
            service_id: None,
            pop: "test-pop".into(),
            match_criteria: prefixd::domain::MatchCriteria {
                dst_prefix: prefix.into(),
                protocol: Some(17),
                dst_ports: vec![0],
                ..Default::default()
            },
            action_type: prefixd::domain::ActionType::Police,
            action_params: prefixd::domain::ActionParams {
                rate_bps: Some(10_000_000),
                ..Default::default()
            },
            ttl_seconds,
            unban_hold_seconds: 0,
            reason: "legacy port zero rule".into(),
        };
        let start = now - jiff::SignedDuration::from_secs(120);
        let mut expired = Mitigation::from_intent_at(
            intent("203.0.113.12/32", 60),
            "203.0.113.12".into(),
            prefixd::domain::AttackVector::UdpFlood,
            start,
        );
        expired.activate_at(start);
        expired.origin_mode = Some(OperationMode::Enforced);
        f.db.repo.insert_mitigation(&expired).await.unwrap();
        f.speaker
            .announce(
                &mitigation_rule(&expired).unwrap(),
                common::authority::auth(),
            )
            .await
            .unwrap();
        let reconciler = ReconciliationLoop::new(
            f.db.repo.clone(),
            f.speaker.clone(),
            30,
            false,
            common::authority::fence(),
        )
        .with_clock(f.clock.clone());
        reconciler.reconcile().await.unwrap();
        let stored =
            f.db.repo
                .get_mitigation(expired.mitigation_id)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(stored.status, MitigationStatus::Expired);
        assert_eq!(stored.match_criteria.dst_ports, [0]);
        assert!(
            !f.speaker
                .list_active()
                .await
                .unwrap()
                .iter()
                .any(|rule| rule.nlri.dst_prefix == "203.0.113.12/32")
        );

        let mut active = Mitigation::from_intent_at(
            intent("203.0.113.13/32", 600),
            "203.0.113.13".into(),
            prefixd::domain::AttackVector::UdpFlood,
            now,
        );
        active.activate_at(now);
        active.origin_mode = Some(OperationMode::Enforced);
        f.db.repo.insert_mitigation(&active).await.unwrap();
        let rule = mitigation_rule(&active).unwrap();
        f.speaker
            .announce(&rule, common::authority::auth())
            .await
            .unwrap();
        let response = f
            .app
            .clone()
            .oneshot(
                Request::post(format!("/v1/mitigations/{}/withdraw", active.mitigation_id))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"operator_id":"operator","reason":"withdraw legacy port zero"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let stored =
            f.db.repo
                .get_mitigation(active.mitigation_id)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(stored.status, MitigationStatus::Withdrawn);
        assert_eq!(stored.match_criteria.dst_ports, [0]);
        assert!(
            !f.speaker
                .list_active()
                .await
                .unwrap()
                .iter()
                .any(|active_rule| active_rule.nlri_hash() == rule.nlri_hash())
        );
    }

    #[tokio::test]
    async fn legacy_port_zero_rule_restores_and_coexists_with_a_new_rule() {
        use prefixd::domain::{Mitigation, MitigationIntent, mitigation_rule};
        use prefixd::scheduler::ReconciliationLoop;

        let f = Fixture::new(2).await;
        let mut settings = f.db.state.settings.clone();
        settings.mode = OperationMode::Enforced;
        settings.guardrails.max_ports = 5;
        settings.quotas.max_active_per_pop = 2;
        let binding =
            f.db.repo
                .register_speaker_target(
                    &settings.pop,
                    &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
                    false,
                )
                .await
                .unwrap();
        let state = AppState::new(
            settings,
            common::test_inventory(),
            common::test_playbooks(),
            f.db.repo.clone(),
            f.speaker.clone(),
            ".".into(),
        )
        .unwrap()
        .with_clock(f.clock.clone())
        .unwrap()
        .with_speaker_binding(binding)
        .unwrap();
        let now = f.clock.now();
        let mut legacy = Mitigation::from_intent_at(
            MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: Some("cust_integration".into()),
                service_id: None,
                pop: "test-pop".into(),
                match_criteria: prefixd::domain::MatchCriteria {
                    dst_prefix: "203.0.113.12/32".into(),
                    protocol: Some(17),
                    dst_ports: vec![0, 4500],
                    ..Default::default()
                },
                action_type: prefixd::domain::ActionType::Police,
                action_params: prefixd::domain::ActionParams {
                    rate_bps: Some(10_000_000),
                    ..Default::default()
                },
                ttl_seconds: 600,
                unban_hold_seconds: 0,
                reason: "legacy port zero rule".into(),
            },
            "203.0.113.12".into(),
            prefixd::domain::AttackVector::UdpFlood,
            now,
        );
        legacy.activate_at(now);
        legacy.origin_mode = Some(OperationMode::Enforced);
        f.db.repo.insert_mitigation(&legacy).await.unwrap();
        assert!(f.speaker.list_active().await.unwrap().is_empty());

        let reconciler = ReconciliationLoop::new(
            f.db.repo.clone(),
            f.speaker.clone(),
            30,
            false,
            common::authority::fence(),
        )
        .with_app_state(state);
        reconciler.reconcile().await.unwrap();
        let active = f.speaker.list_active().await.unwrap();
        assert_eq!(active.len(), 1);
        let expected = mitigation_rule(&legacy).unwrap();
        assert_eq!(
            serde_json::to_value(&active[0].nlri).unwrap(),
            serde_json::to_value(&expected.nlri).unwrap()
        );
        assert_eq!(active[0].nlri.dst_ports, [0, 4500]);
        assert_eq!(
            serde_json::to_value(&active[0].actions).unwrap(),
            serde_json::to_value(&expected.actions).unwrap()
        );
        let stored =
            f.db.repo
                .get_mitigation(legacy.mitigation_id)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(stored.status, MitigationStatus::Active);
        assert_eq!(stored.match_criteria.dst_ports, [0, 4500]);

        let (status, answer) = f
            .post_event_on("203.0.113.12", "new-port-zero", "ban", &[0, 4500])
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(answer["rules"].as_array().unwrap().len(), 1, "{answer}");
        assert_eq!(answer["rules"][0]["scope"]["dst_ports"], json!([4500]));
        let new_id: Uuid = answer["rules"][0]["mitigation_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_ne!(new_id, legacy.mitigation_id);
        let fresh = f.db.repo.get_mitigation(new_id).await.unwrap().unwrap();
        assert_eq!(fresh.match_criteria.dst_ports, [4500]);
        let active = f.speaker.list_active().await.unwrap();
        assert_eq!(active.len(), 2);
        assert!(active.iter().any(|rule| rule.nlri.dst_ports == [0, 4500]));
        assert!(active.iter().any(|rule| rule.nlri.dst_ports == [4500]));
        assert_eq!(f.db.repo.count_active_global().await.unwrap(), 2);
        assert_eq!(f.db.repo.count_active_by_pop("test-pop").await.unwrap(), 2);
    }

    #[tokio::test]
    async fn port_coverage_storage_error_is_unknown_not_refused() {
        let f = Fixture::new(2).await;
        sqlx::raw_sql(
            "CREATE FUNCTION fail_chunk() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF NEW.match_json::jsonb->'dst_ports' = '[6,7,8]'::jsonb THEN
                 RAISE EXCEPTION 'injected chunk failure';
               END IF;
               RETURN NEW;
             END $$;
             CREATE TRIGGER fail_chunk BEFORE INSERT ON mitigations
             FOR EACH ROW EXECUTE FUNCTION fail_chunk();",
        )
        .execute(&f.db.pool)
        .await
        .unwrap();
        let answer = f
            .event("storage", "ban", &[8, 1, 6, 8, 2, 7, 3, 4, 5])
            .await;
        assert!(
            answer["warning"]
                .as_str()
                .unwrap()
                .contains("unconfirmed [6, 7, 8]"),
            "{answer}"
        );
        f.assert_coverage(
            "storage",
            json!({"omitted":[],"refused":[],"unknown":[8,6,7]}),
        )
        .await;
    }

    #[tokio::test]
    async fn all_refused_chunks_retain_quota_reason_and_eligible_omissions() {
        let f = Fixture::new(1).await;
        f.event("fill-slot", "ban", &[53]).await;
        let (status, answer) = f
            .post_event("full", "ban", &[1, 2, 3, 4, 5, 6, 7, 8, 11, 11, 10])
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(
            answer["error"].as_str().unwrap().contains("quota exceeded"),
            "{answer}"
        );
        let (outcome, reason, ids): (String, String, Vec<Uuid>) = sqlx::query_as(
            "SELECT outcome, outcome_reason, outcome_mitigation_ids FROM events WHERE external_event_id = 'full'"
        ).fetch_one(&f.db.pool).await.unwrap();
        assert_eq!(outcome, "guardrail_rejected");
        assert!(reason.contains("quota exceeded: pop"), "{reason}");
        assert!(
            reason.contains("omitted by policy") && reason.ends_with("[11, 10]"),
            "{reason}"
        );
        assert!(ids.is_empty());
        assert_eq!(f.speaker.announced_count().await, 1);
        f.assert_coverage(
            "full",
            json!({"omitted":[11,10],"refused":[1,2,3,4,5,6,7,8],"unknown":[]}),
        )
        .await;
    }

    #[tokio::test]
    async fn extension_preserves_original_rate_links_and_scope_across_a_split() {
        let f = Fixture::new(2).await;
        let original = f.event("old", "ban", &[5, 4, 3, 2, 1]).await;
        let id: Uuid = serde_json::from_value(original["mitigation_id"].clone()).unwrap();
        let owner = f.db.repo.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(owner.action_params.rate_bps, Some(10_000_000));
        f.clock.advance(jiff::SignedDuration::from_secs(30));
        let split = f.event("split", "ban", &[1, 2, 3, 4, 5, 6]).await;
        let rules = &split["rules"];
        assert_eq!(rules[0]["mitigation_id"], original["mitigation_id"]);
        assert_eq!(rules[0]["outcome"], "extended");
        assert_eq!(rules[0]["rate_bps"], 10_000_000);
        assert_eq!(rules[1]["scope"]["dst_ports"], json!([6]));
        assert_eq!(rules[1]["rate_bps"], 5_000_000);
        let again = f.event("again", "ban", &[6, 6, 3, 2, 1, 4, 5]).await;
        assert_eq!(again["status"], "extended");
        assert_eq!(
            again["mitigation_ids"],
            json!([rules[1]["mitigation_id"], original["mitigation_id"]])
        );
        let extended = f.db.repo.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(
            extended.expires_at,
            owner.expires_at + jiff::SignedDuration::from_secs(30)
        );
        assert_eq!(extended.triggering_event_id, owner.triggering_event_id);
        assert_eq!(extended.last_event_id.to_string(), again["event_id"]);
        assert_eq!(
            extended.action_params.rate_bps,
            owner.action_params.rate_bps
        );
        assert_eq!(f.speaker.announced_count().await, 2);
        let unban = f.event("again", "unban", &[]).await;
        assert_eq!(unban["status"], "withdrawn", "{unban}");
        let ids = unban["mitigation_ids"].as_array().unwrap();
        assert_eq!(ids.len(), 2);
        assert!(
            ids.contains(&original["mitigation_id"]) && ids.contains(&rules[1]["mitigation_id"])
        );
        assert_eq!(f.speaker.announced_count().await, 0);
    }

    #[tokio::test]
    async fn quota_and_policy_omissions_are_distinct_in_response_and_storage() {
        let f = Fixture::new(1).await;
        let ports = [90, 5, 20, 1, 8, 15, 3, 7, 9, 9];
        let answer = f.event("partial", "ban", &ports).await;
        let rules = &answer["rules"];
        assert_eq!(rules.as_array().unwrap().len(), 2, "{answer}");
        assert_eq!(rules[0]["scope"]["dst_ports"], json!([15, 20, 90]));
        assert_eq!(rules[0]["rate_bps"], 5_000_000);
        assert_eq!(rules[1]["scope"]["dst_ports"], json!([1, 3, 5, 7, 8]));
        assert_eq!(rules[1]["quota_type"], "pop");
        assert!(rules[1].get("mitigation_id").is_none() && rules[1].get("rate_bps").is_none());
        let warning = answer["warning"].as_str().unwrap();
        for part in [
            "created [15, 20, 90]",
            "refused [1, 3, 5, 7, 8]",
            "omitted by policy",
            "[9]",
        ] {
            assert!(warning.contains(part), "{warning}");
        }
        assert!(!warning.contains("resend"));
        let (reported, outcome, reason, ids): (String,String,String,Vec<Uuid>) = sqlx::query_as(
            "SELECT top_dst_ports_json, outcome, outcome_reason, outcome_mitigation_ids FROM events WHERE external_event_id = 'partial'"
        ).fetch_one(&f.db.pool).await.unwrap();
        assert_eq!(reported, serde_json::to_string(&ports).unwrap());
        assert_eq!(outcome, "mitigated");
        assert!(
            reason.contains(warning) && reason.contains("quota"),
            "{reason}"
        );
        assert_eq!(json!(ids), json!([rules[0]["mitigation_id"]]));
        assert_eq!(f.speaker.announced_count().await, 1);
        f.assert_coverage(
            "partial",
            json!({"omitted":[9],"refused":[5,1,8,3,7],"unknown":[]}),
        )
        .await;
    }
}

/// A decision this binary cannot read never fails a row: detail and list
/// show it as unreadable, and withdrawal keeps the stored value.
#[tokio::test]
async fn unreadable_policy_decision_never_fails_reads_or_withdrawal() {
    use serde_json::{Value, json};
    let ctx = TestContext::new().await;
    let app = ctx.router().await;
    let send = |request: Request<Body>| {
        let app = app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };
    let get = |path: String| Request::get(path).body(Body::empty()).unwrap();
    for (victim, stored) in [
        (
            "203.0.113.20",
            json!({"version": "v2", "selection": {"playbook": "future"}}),
        ),
        ("203.0.113.21", json!("damaged")),
    ] {
        let event = json!({
            "timestamp": "2026-01-17T10:00:00Z",
            "source": "integration_test",
            "victim_ip": victim,
            "vector": "udp_flood",
            "bps": 500000000,
            "pps": 100000,
            "top_dst_ports": [53],
            "confidence": 0.95
        });
        let (status, _) = send(
            Request::post("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(event.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let id: uuid::Uuid =
            sqlx::query_scalar("SELECT mitigation_id FROM mitigations WHERE victim_ip = $1")
                .bind(victim)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        let (_, before) = send(get(format!("/v1/mitigations/{id}"))).await;
        assert_eq!(before["policy_decision"]["status"], "recorded", "{before}");
        sqlx::query("UPDATE mitigations SET policy_decision = $2 WHERE mitigation_id = $1")
            .bind(id)
            .bind(&stored)
            .execute(&ctx.pool)
            .await
            .unwrap();

        let (status, detail) = send(get(format!("/v1/mitigations/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["policy_decision"], json!({"status": "unreadable"}));
        assert!(detail.get("correlation").is_none(), "{detail}");
        let (status, list) = send(get("/v1/mitigations".into())).await;
        assert_eq!(status, StatusCode::OK, "{list}");
        let listed = list["mitigations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["mitigation_id"] == id.to_string())
            .unwrap();
        assert_eq!(listed["policy_decision"]["status"], "unreadable");

        let (status, withdrawn) = send(
            Request::post(format!("/v1/mitigations/{id}/withdraw"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"operator_id": "test_operator", "reason": "unreadable decision"}"#,
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{withdrawn}");
        assert_eq!(withdrawn["status"], "withdrawn", "{withdrawn}");
        let kept: Value =
            sqlx::query_scalar("SELECT policy_decision FROM mitigations WHERE mitigation_id = $1")
                .bind(id)
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        assert_eq!(kept, stored);
    }
}
