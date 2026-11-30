//! Migration 027 from the released schema: what it keeps, what it changes and
//! how it fails.

use prefixd::bgp::MockAnnouncer;
use prefixd::config::AuthMode;
use prefixd::db::migrate::{LATEST_VERSION, MIGRATIONS};
use prefixd::db::{Repository, RepositoryTrait, init_postgres_pool};
use prefixd::error::PrefixdError;
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres;

use crate::common;
use crate::sessions::released_session;

/// The schema v0.28.0 released.
const RELEASED: usize = 26;

/// An empty database with the released migrations applied by their own SQL, so
/// nothing later can be in it.
async fn released() -> (ContainerAsync<Postgres>, String, PgPool) {
    let container = Postgres::default()
        .with_tag("16-alpine")
        .with_host_config_modifier(|config| {
            config.cpuset_cpus = std::env::var("PREFIXD_TEST_CPUSET").ok();
        })
        .start()
        .await
        .unwrap();
    let host = container.get_host().await.unwrap();
    let port = container.get_host_port_ipv4(5432).await.unwrap();
    let url = format!("postgres://postgres:postgres@{host}:{port}/postgres");
    let pool = PgPool::connect(&url).await.unwrap();
    let history = &MIGRATIONS[..RELEASED];
    assert_eq!(history.last().unwrap().0 as usize, RELEASED);
    for (_, _, sql) in history {
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }
    for (version, name, _) in history {
        sqlx::query("INSERT INTO schema_migrations (version, name) VALUES ($1, $2)")
            .bind(version)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
    }
    (container, url, pool)
}

async fn rows(pool: &PgPool, query: &str) -> Vec<String> {
    sqlx::query_scalar(&format!("SELECT row_to_json(r)::text FROM ({query}) r"))
        .fetch_all(pool)
        .await
        .unwrap()
}

const VERSIONS: &str = "SELECT * FROM schema_migrations ORDER BY version";
/// Every column and constraint of `operators`.
const OPERATORS_SCHEMA: &str = "
    SELECT column_name AS name, data_type || is_nullable || coalesce(column_default, '') AS value
        FROM information_schema.columns WHERE table_name = 'operators'
    UNION ALL SELECT conname, pg_get_constraintdef(oid)
        FROM pg_constraint WHERE conrelid = 'operators'::regclass
    ORDER BY 1, 2";
const FOREIGN_KEYS: &str = "SELECT conname FROM pg_constraint
    WHERE conrelid = 'notification_preferences'::regclass AND contype = 'f'";
const OIDC_TABLES: &str = "SELECT tablename FROM pg_tables WHERE tablename LIKE 'oidc%' ORDER BY 1";

#[tokio::test]
async fn the_released_schema_upgrades_and_keeps_accounts_preferences_and_sessions() {
    let (_container, url, setup) = released().await;
    sqlx::raw_sql(
        "INSERT INTO operators (username, password_hash, role, created_by) VALUES
             ('ann', '$argon2id$ann', 'admin', NULL), ('bob', '$argon2id$bob', 'viewer', 'ann');
         INSERT INTO notification_preferences (operator_id, muted_events, quiet_hours_start, quiet_hours_end)
             SELECT operator_id, '{mitigation.created}', 22, 6 FROM operators WHERE username = 'bob'",
    )
    .execute(&setup)
    .await
    .unwrap();
    let bob: uuid::Uuid =
        sqlx::query_scalar("SELECT operator_id FROM operators WHERE username = 'bob'")
            .fetch_one(&setup)
            .await
            .unwrap();
    let mut browser = released_session(&setup, bob, "$argon2id$bob").await;
    let data = [
        "SELECT * FROM operators ORDER BY username",
        "SELECT * FROM notification_preferences",
        "SELECT * FROM tower_sessions.session",
        OPERATORS_SCHEMA,
    ];
    let mut before = Vec::new();
    for query in data {
        before.push(rows(&setup, query).await);
        assert!(!before.last().unwrap().is_empty(), "{query}");
    }
    assert_eq!(rows(&setup, FOREIGN_KEYS).await.len(), 1, "precondition");
    assert!(rows(&setup, OIDC_TABLES).await.is_empty(), "precondition");

    let pool = init_postgres_pool(&url).await.unwrap();
    for (query, expected) in data.into_iter().zip(&before) {
        assert_eq!(&rows(&setup, query).await, expected, "{query}");
    }
    assert!(rows(&setup, FOREIGN_KEYS).await.is_empty());
    assert_eq!(rows(&setup, OIDC_TABLES).await.len(), 3);
    let versions = rows(&setup, VERSIONS).await;
    assert_eq!(versions.len(), LATEST_VERSION as usize);

    // A second start changes nothing, including when 027 was applied.
    init_postgres_pool(&url).await.unwrap();
    assert_eq!(rows(&setup, VERSIONS).await, versions);

    // The stored session, preferences and deletion all still work.
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool.clone()));
    let mut settings = common::test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let layer =
        prefixd::auth::create_auth_layer(pool, repo.clone(), AuthMode::Credentials, true).await;
    let app = prefixd::api::create_router(state, layer);
    let me = browser.me(&app).await.expect("the stored session loads");
    assert_eq!(
        (&me["username"], &me["role"]),
        (&json!("bob"), &json!("viewer"))
    );
    let prefs = browser.get(&app, "/v1/preferences").await.json();
    assert_eq!(prefs["muted_events"], json!(["mitigation.created"]));
    assert!(repo.delete_operator(bob).await.unwrap());
    assert!(
        rows(&setup, "SELECT 1 FROM notification_preferences")
            .await
            .is_empty()
    );
    assert!(browser.me(&app).await.is_none());

    // A fresh database ends with the same schema.
    let fresh = common::TestContext::new().await;
    for query in [OPERATORS_SCHEMA, FOREIGN_KEYS, OIDC_TABLES] {
        assert_eq!(
            rows(&fresh.pool, query).await,
            rows(&setup, query).await,
            "{query}"
        );
    }
    init_postgres_pool(&fresh.state.settings.storage.connection_string)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_failed_migration_027_rolls_back_completely() {
    let (_container, url, setup) = released().await;
    // 027 creates this table last, after two others.
    sqlx::raw_sql("CREATE TABLE oidc_grants (conflict INT)")
        .execute(&setup)
        .await
        .unwrap();
    let versions = rows(&setup, VERSIONS).await;
    let error = init_postgres_pool(&url).await.unwrap_err();
    assert!(
        matches!(
            error,
            PrefixdError::MigrationFailed {
                version: 27,
                name: "oidc_sign_in",
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(rows(&setup, VERSIONS).await, versions);
    assert_eq!(
        rows(&setup, OIDC_TABLES).await.len(),
        1,
        "only the conflicting table"
    );
    assert_eq!(rows(&setup, FOREIGN_KEYS).await.len(), 1);

    sqlx::raw_sql("DROP TABLE oidc_grants")
        .execute(&setup)
        .await
        .unwrap();
    init_postgres_pool(&url).await.unwrap();
    assert_eq!(rows(&setup, OIDC_TABLES).await.len(), 3);
    assert!(rows(&setup, FOREIGN_KEYS).await.is_empty());
}
