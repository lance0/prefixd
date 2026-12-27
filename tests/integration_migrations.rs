//! Startup migration bootstrap: what a start applies, what it replays, what it
//! retries and what it refuses. These tests use disposable PostgreSQL containers.

use std::time::{Duration, Instant};

mod common;

use prefixd::db::migrate::{LATEST_VERSION, MIGRATIONS};
use prefixd::error::PrefixdError;
use sqlx::PgPool;
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres;

struct Fixture {
    _container: ContainerAsync<Postgres>,
    url: String,
}

async fn start_postgres() -> Fixture {
    let container = Postgres::default()
        .with_tag(common::postgres_tag())
        .with_host_config_modifier(|config| {
            config.cpuset_cpus = std::env::var("PREFIXD_TEST_CPUSET").ok();
        })
        .start()
        .await
        .expect("start the PostgreSQL container");
    let host = container.get_host().await.expect("container host");
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("container port");
    Fixture {
        _container: container,
        url: format!("postgres://postgres:postgres@{host}:{port}/postgres"),
    }
}

async fn connect(fixture: &Fixture) -> PgPool {
    PgPool::connect(&fixture.url)
        .await
        .expect("connect to the test database")
}

/// Record every DDL command server-side, so a test can prove what ran instead
/// of inferring it from the resulting catalog.
async fn install_ddl_probe(pool: &PgPool) {
    sqlx::raw_sql(
        r#"
        CREATE TABLE ddl_probe (
            tag TEXT NOT NULL,
            statement TEXT NOT NULL,
            backend_pid INTEGER NOT NULL
        );
        CREATE FUNCTION record_ddl() RETURNS event_trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO ddl_probe (tag, statement, backend_pid)
            VALUES (tg_tag, current_query(), pg_backend_pid());
        END;
        $$;
        CREATE EVENT TRIGGER ddl_probe ON ddl_command_end EXECUTE FUNCTION record_ddl();
        "#,
    )
    .execute(pool)
    .await
    .expect("install the DDL probe");
}

async fn recorded(pool: &PgPool) -> Vec<(i32, String, String)> {
    sqlx::query_as("SELECT version, name, applied_at::text FROM schema_migrations ORDER BY version")
        .fetch_all(pool)
        .await
        .expect("read schema_migrations")
}

async fn ddl_statements(pool: &PgPool) -> Vec<(String, i32)> {
    sqlx::query_as("SELECT statement, backend_pid FROM ddl_probe")
        .fetch_all(pool)
        .await
        .expect("read the DDL probe")
}

async fn ddl_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ddl_probe")
        .fetch_one(pool)
        .await
        .expect("count the DDL probe")
}

fn embedded() -> Vec<(i32, String)> {
    MIGRATIONS
        .iter()
        .map(|(version, name, _)| (*version, (*name).to_string()))
        .collect()
}

#[tokio::test]
async fn fresh_database_records_every_embedded_migration() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    install_ddl_probe(&setup).await;

    let pool = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a fresh database");

    assert_eq!(token_schema(&pool).await, (true, true));
    let rows = recorded(&pool).await;
    assert_eq!(
        rows.iter()
            .map(|(version, name, _)| (*version, name.clone()))
            .collect::<Vec<_>>(),
        embedded(),
        "every embedded migration is recorded once, in order"
    );
    assert_eq!(
        rows.last().map(|(version, _, _)| *version),
        Some(LATEST_VERSION)
    );

    // Control for the no-DDL assertions below: a real run does execute DDL, so
    // an empty probe means "nothing ran", not "the probe never fired".
    let statements = ddl_statements(&pool).await;
    assert!(
        statements
            .iter()
            .any(|(statement, _)| statement.contains("CREATE TABLE IF NOT EXISTS events")),
        "the probe missed the initial migration"
    );
    assert!(
        statements.iter().any(
            |(statement, _)| statement.contains("CREATE TABLE IF NOT EXISTS schema_migrations")
        ),
        "the probe missed the tracking table"
    );
    let mut pids: Vec<i32> = statements.iter().map(|(_, pid)| *pid).collect();
    pids.sort_unstable();
    pids.dedup();
    assert_eq!(pids.len(), 1, "one session applies the whole bootstrap");
}

#[tokio::test]
async fn up_to_date_database_replays_nothing() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    install_ddl_probe(&setup).await;
    let first = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("first start");
    let rows_before = recorded(&first).await;
    let ddl_before = ddl_count(&first).await;
    assert!(ddl_before > 0, "the first start applies the schema");

    // Operator state that a replay must not rewrite: a pending withdrawal, its
    // mitigation and the audit entry that requested it.
    sqlx::raw_sql(
        r#"
        INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip, vector,
            match_json, action_type, status, created_at, updated_at, expires_at,
            triggering_event_id, last_event_id, reason)
        VALUES ('11111111-1111-4111-8111-111111111111', 'scope-pending', 'test-pop',
            '203.0.113.77', 'udp_flood', '{}', 'discard', 'pending', now(), now(),
            now() + interval '30 minutes', gen_random_uuid(), gen_random_uuid(),
            'pending deletion under test');
        INSERT INTO withdrawal_requests (operation_id, mitigation_id, pop, nlri_hash,
            rule_json, mitigation_updated_at, terminal_status, actor_type, actor,
            reason, requested_at)
        VALUES ('22222222-2222-4222-8222-222222222222',
            '11111111-1111-4111-8111-111111111111', 'test-pop', 'nlri-hash', '{}',
            now(), 'withdrawn', 'operator', 'operator-under-test',
            'operator requested deletion', now());
        INSERT INTO audit_log (audit_id, timestamp, actor_type, actor_id, action,
            details_json)
        VALUES ('33333333-3333-4333-8333-333333333333', now(), 'operator',
            'operator-under-test', 'withdrawal_requested',
            '{"reason":"operator requested deletion"}');
        "#,
    )
    .execute(&first)
    .await
    .expect("seed operator state");

    let second = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("restart against an up-to-date database");

    assert_eq!(
        ddl_count(&second).await,
        ddl_before,
        "a restart ran migration DDL"
    );
    assert_eq!(
        recorded(&second).await,
        rows_before,
        "a restart rewrote schema_migrations"
    );

    let pending: (String, bool) =
        sqlx::query_as("SELECT reason, completed_at IS NULL FROM withdrawal_requests")
            .fetch_one(&second)
            .await
            .expect("read the pending withdrawal");
    assert_eq!(
        pending,
        ("operator requested deletion".to_string(), true),
        "a restart changed the pending withdrawal"
    );
    let mitigation: (String, String) = sqlx::query_as("SELECT status, reason FROM mitigations")
        .fetch_one(&second)
        .await
        .expect("read the mitigation");
    assert_eq!(
        mitigation,
        (
            "pending".to_string(),
            "pending deletion under test".to_string()
        ),
        "a restart changed the mitigation"
    );
    let audit: (String, String) = sqlx::query_as("SELECT action, details_json FROM audit_log")
        .fetch_one(&second)
        .await
        .expect("read the audit entry");
    assert_eq!(audit.0, "withdrawal_requested");
    assert!(audit.1.contains("operator requested deletion"));

    // Negative control: the probe does observe DDL on this database, so the
    // equality above means "nothing ran", not "nothing is observed".
    sqlx::raw_sql("CREATE TABLE ddl_control (id INTEGER)")
        .execute(&second)
        .await
        .expect("run control DDL");
    assert!(
        ddl_count(&second).await > ddl_before,
        "the DDL probe missed the control statement"
    );
}

#[tokio::test]
async fn concurrent_starts_apply_migrations_once() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    install_ddl_probe(&setup).await;

    let (first, second) = tokio::time::timeout(Duration::from_secs(180), async {
        tokio::join!(
            prefixd::db::init_postgres_pool(&fixture.url),
            prefixd::db::init_postgres_pool(&fixture.url),
        )
    })
    .await
    .expect("two concurrent starts finish within 180 seconds");
    let first = first.expect("the first controller migrates");
    second.expect("the second controller waits and reuses the applied schema");

    let versions: Vec<i32> = recorded(&first)
        .await
        .into_iter()
        .map(|(v, _, _)| v)
        .collect();
    assert_eq!(
        versions,
        embedded().into_iter().map(|(v, _)| v).collect::<Vec<_>>()
    );

    // Both pools use different sessions. Two sessions in the probe mean both
    // controllers ran DDL, so the lock did not serialize them.
    let mut pids: Vec<i32> = ddl_statements(&first)
        .await
        .into_iter()
        .map(|(_, pid)| pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    assert_eq!(pids.len(), 1, "both starts ran migration DDL: {pids:?}");
}

#[tokio::test]
async fn newer_database_schema_refuses_the_older_binary() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    install_ddl_probe(&setup).await;
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("bring the database to this binary's schema");
    let future = LATEST_VERSION + 7;
    sqlx::query("INSERT INTO schema_migrations (version, name) VALUES ($1, $2)")
        .bind(future)
        .bind("from_a_newer_release")
        .execute(&setup)
        .await
        .expect("record a newer migration version");
    let ddl_before = ddl_count(&setup).await;

    let error = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect_err("an older binary must refuse a newer schema");
    match &error {
        PrefixdError::SchemaNewerThanBinary { found, known } => {
            assert_eq!(*found, future);
            assert_eq!(*known, LATEST_VERSION);
        }
        other => panic!("expected a newer-schema refusal, got {other}"),
    }
    let message = error.to_string();
    assert!(
        message.contains(&format!("records migration {future}")),
        "{message}"
    );
    assert!(
        message.contains(&format!("knows up to {LATEST_VERSION}")),
        "{message}"
    );
    assert_eq!(
        ddl_count(&setup).await,
        ddl_before,
        "the refusal ran migration DDL"
    );
}

/// A database last started before version tracking existed: 001..003 applied,
/// operator state in place and no recorded version. `tracking_table` also
/// creates the empty table, as a start interrupted right after 004 leaves it.
async fn seed_pre_tracking(fixture: &Fixture, tracking_table: bool) {
    let pool = connect(fixture).await;
    for sql in [
        include_str!("../migrations/001_initial.sql"),
        include_str!("../migrations/002_operators_sessions.sql"),
        include_str!("../migrations/003_raw_details.sql"),
    ] {
        sqlx::raw_sql(sql)
            .execute(&pool)
            .await
            .expect("seed a pre-tracking migration");
    }
    if tracking_table {
        sqlx::raw_sql(include_str!("../migrations/004_schema_migrations.sql"))
            .execute(&pool)
            .await
            .expect("seed the empty tracking table");
    }
    sqlx::raw_sql(
        r#"
        INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip,
            vector)
        VALUES (gen_random_uuid(), 'detector', '2026-01-01T00:00:00Z',
            '2026-01-01T00:00:00Z', '203.0.113.9', 'udp_flood');
        INSERT INTO audit_log (audit_id, timestamp, actor_type, action, details_json)
        VALUES (gen_random_uuid(), '2026-01-01T00:00:00Z', 'system',
            'withdrawal_requested', '{}');
        "#,
    )
    .execute(&pool)
    .await
    .expect("seed operator state");
}

async fn assert_replayed(fixture: &Fixture) {
    let pool = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a database that predates version tracking");

    let rows = recorded(&pool).await;
    assert_eq!(
        rows.iter()
            .map(|(version, name, _)| (*version, name.clone()))
            .collect::<Vec<_>>(),
        embedded(),
        "every version is recorded, including the replayed pre-tracking ones"
    );

    let victims: Vec<String> = sqlx::query_scalar("SELECT victim_ip FROM events")
        .fetch_all(&pool)
        .await
        .expect("read the seeded event");
    assert_eq!(victims, ["203.0.113.9"], "the replay dropped stored events");
    let coverage: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT port_coverage FROM events")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(coverage, None, "replay must not infer historical coverage");
    let audits: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log")
        .fetch_all(&pool)
        .await
        .expect("read the seeded audit entry");
    assert_eq!(
        audits,
        ["withdrawal_requested"],
        "the replay dropped audit history"
    );
}

#[tokio::test]
async fn pre_tracking_database_replays_idempotent_history() {
    let fixture = start_postgres().await;
    seed_pre_tracking(&fixture, false).await;
    assert_replayed(&fixture).await;
}

#[tokio::test]
async fn empty_tracking_table_replays_idempotent_history() {
    let fixture = start_postgres().await;
    seed_pre_tracking(&fixture, true).await;
    assert_replayed(&fixture).await;
}

/// Migration 020, made pending again: its columns dropped and its row removed,
/// as on a database that has not applied it.
const PENDING: i32 = 20;

async fn make_latest_pending(pool: &PgPool) {
    sqlx::raw_sql(
        "ALTER TABLE events DROP COLUMN outcome, DROP COLUMN outcome_reason,
             DROP COLUMN outcome_mitigation_ids;
         DELETE FROM schema_migrations WHERE version = 20;",
    )
    .execute(pool)
    .await
    .expect("make the newest migration pending");
}

async fn pending_state(pool: &PgPool) -> (bool, bool) {
    sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1),
                EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_name = 'events' AND column_name = 'outcome')",
    )
    .bind(PENDING)
    .fetch_one(pool)
    .await
    .expect("read the pending migration's state")
}

async fn advisory_locks(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'")
        .fetch_one(pool)
        .await
        .expect("count advisory locks")
}

/// Every attempt waits `LOCK_TIMEOUT`; the backoff between them adds at most
/// twice the base per gap. Allow generous headroom for a loaded CI host.
fn retry_bound() -> Duration {
    prefixd::db::migrate::LOCK_TIMEOUT * prefixd::db::migrate::LOCK_ATTEMPTS
        + Duration::from_secs(30)
}

#[tokio::test]
async fn blocked_migration_rolls_back_and_releases_the_bootstrap_lock() {
    use prefixd::db::migrate::{LOCK_ATTEMPTS, LOCK_TIMEOUT};

    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("bring the database to this binary's schema");
    make_latest_pending(&setup).await;

    // A long reader: ACCESS SHARE conflicts with the ACCESS EXCLUSIVE that
    // ALTER TABLE needs, for as long as this transaction stays open.
    let mut reader = setup.begin().await.expect("open the reader");
    sqlx::query("LOCK TABLE events IN ACCESS SHARE MODE")
        .execute(&mut *reader)
        .await
        .expect("hold ACCESS SHARE on events");

    let started = Instant::now();
    let error = tokio::time::timeout(retry_bound(), prefixd::db::init_postgres_pool(&fixture.url))
        .await
        .expect("a blocked start fails within its retry bound")
        .expect_err("a migration blocked on every attempt fails the start");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= LOCK_TIMEOUT * LOCK_ATTEMPTS,
        "the start gave up before retrying: {elapsed:?}"
    );
    match &error {
        PrefixdError::MigrationFailed { version, name, .. } => {
            assert_eq!(*version, PENDING);
            assert_eq!(*name, "event_outcomes");
        }
        other => panic!("expected a migration failure, got {other}"),
    }
    let message = error.to_string();
    assert!(
        message.contains("migration 20 (event_outcomes)"),
        "{message}"
    );
    assert!(message.contains("pg_blocking_pids"), "{message}");
    assert!(message.contains("pg_locks"), "{message}");
    // The PostgreSQL error is the source, not repeated in the message.
    assert!(!message.contains("lock timeout"), "{message}");
    let source = std::error::Error::source(&error).map(ToString::to_string);
    assert!(
        source
            .as_deref()
            .is_some_and(|cause| cause.contains("lock timeout")),
        "{source:?}"
    );

    assert_eq!(
        pending_state(&setup).await,
        (false, false),
        "the failed migration left its row or its columns behind"
    );
    assert_eq!(
        advisory_locks(&setup).await,
        0,
        "the failed start leaked the bootstrap lock"
    );

    reader.rollback().await.expect("release the reader");
    // A leaked bootstrap lock would park this start for minutes.
    tokio::time::timeout(
        Duration::from_secs(30),
        prefixd::db::init_postgres_pool(&fixture.url),
    )
    .await
    .expect("the next start does not wait on a leaked bootstrap lock")
    .expect("the next start applies the migration");
    assert_eq!(pending_state(&setup).await, (true, true));
}

/// The runner's bound covers its own transaction and nothing after it on the
/// same connection, as `SET LOCAL` would.
#[tokio::test]
async fn migration_lock_timeout_ends_with_its_transaction() {
    use prefixd::db::migrate::{LOCK_TIMEOUT, set_local_lock_timeout};
    use sqlx::Connection;

    async fn show(connection: &mut sqlx::PgConnection) -> String {
        sqlx::query_scalar("SHOW lock_timeout")
            .fetch_one(connection)
            .await
            .expect("read lock_timeout")
    }

    let fixture = start_postgres().await;
    let mut connection = sqlx::PgConnection::connect(&fixture.url)
        .await
        .expect("connect to the test database");
    let default = show(&mut connection).await;

    let mut transaction = connection.begin().await.expect("open a transaction");
    set_local_lock_timeout(&mut transaction)
        .await
        .expect("set the migration bound");
    let bound: i64 =
        sqlx::query_scalar("SELECT setting::bigint FROM pg_settings WHERE name = 'lock_timeout'")
            .fetch_one(&mut *transaction)
            .await
            .expect("read the bound in milliseconds");
    assert_eq!(
        u128::try_from(bound).ok(),
        Some(LOCK_TIMEOUT.as_millis()),
        "the transaction runs under the runner's bound"
    );
    let inside = show(&mut transaction).await;
    assert_ne!(inside, default, "the bound differs from the server default");
    transaction.commit().await.expect("commit");

    assert_eq!(
        show(&mut connection).await,
        default,
        "the bound outlived its transaction"
    );
}

#[tokio::test]
async fn transient_blocker_released_mid_retry_lets_the_start_succeed() {
    use prefixd::db::migrate::LOCK_TIMEOUT;

    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("bring the database to this binary's schema");
    make_latest_pending(&setup).await;

    let mut reader = setup.begin().await.expect("open the reader");
    sqlx::query("LOCK TABLE events IN ACCESS SHARE MODE")
        .execute(&mut *reader)
        .await
        .expect("hold ACCESS SHARE on events");

    let started = Instant::now();
    // Past the first attempt's lock_timeout, so only a retry can succeed.
    let hold = LOCK_TIMEOUT + Duration::from_millis(500);
    let (result, ()) = tokio::time::timeout(retry_bound(), async {
        tokio::join!(prefixd::db::init_postgres_pool(&fixture.url), async {
            tokio::time::sleep(hold).await;
            reader.rollback().await.expect("release the reader");
        })
    })
    .await
    .expect("the start finishes within its retry bound");
    result.expect("a retry after the blocker ends applies the migration");
    assert!(
        started.elapsed() >= hold,
        "the start finished while the blocker was held"
    );
    assert_eq!(pending_state(&setup).await, (true, true));
}

async fn scope_index(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_mitigations_active_scope'",
    )
    .fetch_one(pool)
    .await
    .expect("read the scope index")
}

fn assert_live_scope_index(definition: &str) {
    assert!(
        definition.starts_with("CREATE UNIQUE INDEX"),
        "{definition}"
    );
    assert!(definition.contains("(scope_hash, pop)"), "{definition}");
    assert!(definition.contains("'active'"), "{definition}");
    assert!(definition.contains("'escalated'"), "{definition}");
    assert!(!definition.contains("'pending'"), "{definition}");
}

#[tokio::test]
async fn scope_index_covers_only_live_statuses_after_fresh_and_020_starts() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a fresh database");
    assert_live_scope_index(&scope_index(&setup).await);

    // A database at 020: the index from migration 001 and no row for 021.
    sqlx::raw_sql(
        "DROP INDEX idx_mitigations_active_scope;
         CREATE UNIQUE INDEX idx_mitigations_active_scope ON mitigations(scope_hash, pop)
             WHERE status IN ('pending', 'active', 'escalated');
         DELETE FROM schema_migrations WHERE version = 21;",
    )
    .execute(&setup)
    .await
    .expect("put the database at 020");
    // Control: the 020 definition is the one the assertion refuses.
    assert!(scope_index(&setup).await.contains("'pending'"));
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a database at 020");
    assert_live_scope_index(&scope_index(&setup).await);
    // 021 is recorded again; later migrations were never removed.
    assert!(
        recorded(&setup)
            .await
            .iter()
            .any(|(version, name, _)| (*version, name.as_str()) == (21, "live_scope_index"))
    );

    // 0.27.0 replays 001-020 on every start. Migration 001's IF NOT EXISTS
    // keeps the narrowed index, so starting it again is unaffected.
    for (version, _, sql) in MIGRATIONS.iter().filter(|(version, _, _)| *version <= 20) {
        sqlx::raw_sql(*sql)
            .execute(&setup)
            .await
            .unwrap_or_else(|error| panic!("replay migration {version}: {error}"));
    }
    assert_live_scope_index(&scope_index(&setup).await);
}

/// Whether the API token table and both operator constraints exist. One
/// transaction adds all three, so the constraints count as one.
async fn token_schema(pool: &PgPool) -> (bool, bool) {
    let (table, constraints): (bool, i64) = sqlx::query_as(
        "SELECT to_regclass('api_tokens') IS NOT NULL,
                (SELECT count(*) FROM pg_constraint
                 WHERE conname IN ('operators_username_format', 'operators_role_known'))",
    )
    .fetch_one(pool)
    .await
    .expect("read the token schema");
    assert!(constraints == 0 || constraints == 2, "{constraints}");
    (table, constraints == 2)
}

/// The `sql` blocks of an upgrade-guide section, so the tests run the exact
/// pre-check queries operators are told to run.
fn guide_queries(heading: &str) -> Vec<String> {
    let guide = include_str!("../docs/how-to/upgrading.md");
    let start = guide
        .find(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("upgrade guide lacks {heading}"));
    let section = &guide[start + heading.len() + 2..];
    let section = &section[..section.find("\n### ").unwrap_or(section.len())];
    let queries: Vec<String> = section
        .split("```sql\n")
        .skip(1)
        .map(|block| block.split("```").next().unwrap().trim().to_owned())
        .collect();
    assert!(!queries.is_empty(), "{heading} has no sql block");
    queries
}

/// Build the historical schema from the embedded SQL so later migrations
/// cannot leave columns, constraints or data in this upgrade fixture.
async fn initialize_at(pool: &PgPool, latest: i32) {
    let history = &MIGRATIONS[..usize::try_from(latest).unwrap()];
    assert_eq!(history.last().unwrap().0, latest);
    for (_, _, sql) in history {
        sqlx::raw_sql(*sql).execute(pool).await.unwrap();
    }
    for (version, name, _) in history {
        sqlx::query("INSERT INTO schema_migrations (version, name) VALUES ($1, $2)")
            .bind(version)
            .bind(name)
            .execute(pool)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn migration_033_preserves_history_but_requires_fresh_corroboration() {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 32).await;
    let id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO signal_groups
         (group_id, victim_ip, vector, window_expires_at, playbook_name, corroboration_met)
         VALUES (gen_random_uuid(), '203.0.113.10', 'udp_flood', now() + interval '5 minutes',
                 'udp_flood', true) RETURNING group_id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let ctx = common::TestContext::connect(fixture.url).await;
    let group = ctx.repo.get_signal_group(id).await.unwrap().unwrap();
    assert!(group.corroboration_met);
    assert!(group.pass_stamp.is_none());
    {
        let mut config = ctx.state.correlation_config.write().await;
        config.enabled = true;
        config.min_sources = 2;
        config.confidence_threshold = 0.5;
    }
    let app = ctx.router().await;
    for (source, expected) in [("a", "awaiting_corroboration"), ("b", "accepted")] {
        let event = serde_json::json!({
            "source": source, "event_id": source, "timestamp": jiff::Timestamp::now(),
            "victim_ip": "203.0.113.10", "vector": "udp_flood", "confidence": 0.9,
            "pps": 50000, "top_dst_ports": [53]
        });
        let request = Request::post("/v1/events")
            .header("content-type", "application/json")
            .body(Body::from(event.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = to_bytes(response.into_body(), 65536).await.unwrap();
        let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(result["status"], expected, "{result}");
        let stored = ctx.repo.get_signal_group(id).await.unwrap().unwrap();
        assert_eq!(stored.pass_stamp.is_some(), expected == "accepted");
    }
}

/// The bans of a filled 034 database become no attacks, also with the setting on.
#[tokio::test]
async fn migration_035_leaves_stored_events_without_an_attack() {
    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 34).await;
    sqlx::query(
        "INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, ban_admission_pop)
         SELECT gen_random_uuid(), n::text, 'fastnetmon', now(), now(), '203.0.113.10',
                'udp_flood', 'ban', 'iad1' FROM generate_series(1, 1000) AS n",
    )
    .execute(&pool)
    .await
    .unwrap();
    let rows = "SELECT md5(string_agg(to_jsonb(e)::text, '' ORDER BY event_id))
                FROM (SELECT event_id, external_event_id, source, ingested_at, victim_ip, vector,
                             action, outcome, ban_admission_pop FROM events) AS e";
    let before: String = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();

    let ctx = common::TestContext::connect(fixture.url).await;
    let migrations = recorded(&pool).await;
    assert_eq!(migrations[34].1, "open_attacks");
    assert_eq!(migrations[35].1, "observed_direction");
    let (_, _, sql) = MIGRATIONS[34];
    sqlx::raw_sql(sql).execute(&pool).await.expect("replay 035");
    let after: String = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();
    assert_eq!(after, before);
    let opened = "SELECT count(*) FROM events WHERE num_nonnulls(attack_mode,
                  attack_rules_refused) > 0";
    let opened: i64 = sqlx::query_scalar(opened).fetch_one(&pool).await.unwrap();
    assert_eq!(opened, 0);
    let all = prefixd::domain::AttackScope::OpenAfter(jiff::Timestamp::UNIX_EPOCH);
    let open = ctx.repo.attacks("iad1", all, jiff::Timestamp::now()).await;
    assert_eq!(open.unwrap(), []);
}

/// The incidents of a filled 037 database keep their rows, IDs and the one open
/// incident per POP. Only the two detector causes become valid. A blocked table
/// leaves the old check and no version row.
#[tokio::test]
async fn migration_038_adds_only_the_detector_causes() {
    use prefixd::db::RepositoryTrait;
    use prefixd::domain::{CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE};

    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 37).await;
    sqlx::raw_sql(
        "INSERT INTO operations_incidents (pop, causes, opened_at, updated_at, resolved_at)
         SELECT 'pop-' || n % 5, ARRAY['withdrawal_pending', 'speaker_observation'],
                now() - interval '2 hours', now() - interval '1 hour', now() - interval '1 hour'
         FROM generate_series(1, 20000) AS n;
         INSERT INTO operations_incidents (incident_id, pop, causes)
         VALUES ('00000000-0000-4000-8000-000000000001', 'pop-1',
                 ARRAY['reconciliation_failing']);",
    )
    .execute(&pool)
    .await
    .unwrap();
    let insert = |pop: &'static str, causes: &'static str| {
        sqlx::query(
            "INSERT INTO operations_incidents (pop, causes)
             VALUES ($1, string_to_array($2, ','))",
        )
        .bind(pop)
        .bind(causes)
        .execute(&pool)
    };
    assert!(insert("pop-2", "detector_silent").await.is_err());
    let rows =
        "SELECT md5(string_agg((to_jsonb(i) - 'kind' - 'detail')::text, '' ORDER BY incident_id))
                FROM operations_incidents AS i";
    let before: String = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();
    let check = "SELECT pg_get_constraintdef(oid) FROM pg_constraint
                 WHERE conname = 'operations_incidents_causes_check'";
    let old_check: String = sqlx::query_scalar(check).fetch_one(&pool).await.unwrap();

    let (version, name, sql) = MIGRATIONS[37];
    assert_eq!((version, name), (38, "detector_incident_causes"));
    let mut reader = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE operations_incidents IN ACCESS SHARE MODE")
        .execute(&mut *reader)
        .await
        .unwrap();
    let mut blocked = pool.begin().await.unwrap();
    prefixd::db::migrate::set_local_lock_timeout(&mut blocked)
        .await
        .unwrap();
    let error = sqlx::raw_sql(sql).execute(&mut *blocked).await.unwrap_err();
    let code = error.as_database_error().and_then(|error| error.code());
    assert_eq!(code.as_deref(), Some("55P03"), "{error}");
    blocked.rollback().await.unwrap();
    reader.rollback().await.unwrap();
    let kept: String = sqlx::query_scalar(check).fetch_one(&pool).await.unwrap();
    assert_eq!(kept, old_check);

    let started = Instant::now();
    let migrated = prefixd::db::init_postgres_pool(&fixture.url).await.unwrap();
    println!(
        "start with migration 038, 20001 rows: {:?}",
        started.elapsed()
    );
    assert_eq!(recorded(&pool).await[37].1, name);
    let started = Instant::now();
    sqlx::raw_sql(sql).execute(&pool).await.expect("replay 038");
    println!("038 alone, 20001 rows: {:?}", started.elapsed());
    let after: String = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();
    assert_eq!(after, before);

    for causes in ["", "bogus", "detector_silent,bogus"] {
        assert!(insert("pop-2", causes).await.is_err(), "{causes:?}");
    }
    assert!(
        insert("pop-1", "reconciliation_failing").await.is_err(),
        "a second open controller incident for one POP"
    );
    let repo = prefixd::db::Repository::new(migrated);
    let open = repo.open_operations_incidents("pop-1").await.unwrap();
    assert_eq!(open.len(), 1, "the old open incident survives");
    let open = &open[0];
    assert_eq!(
        open.incident_id,
        uuid::Uuid::from_u128(0x4000_8000_0000_0000_0001)
    );
    assert_eq!(
        open.kind,
        prefixd::domain::OperationsIncidentKind::Controller
    );
    let detector = [
        CAUSE_DETECTOR_SILENT.to_string(),
        CAUSE_DETECTOR_TRAFFIC_STALE.to_string(),
    ];
    let opened = repo
        .record_operations_degraded(
            "pop-1",
            prefixd::domain::OperationsIncidentKind::Detector,
            &detector,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(opened.opened && !opened.updated);
    assert_ne!(opened.incident.incident_id, open.incident_id);
    assert_eq!(opened.incident.causes, detector);
}

/// The unbans of a filled 036 database keep their rows and their replay, and
/// carry no marker of the new way of deciding.
#[tokio::test]
async fn migration_037_leaves_stored_unbans_as_they_were() {
    use prefixd::db::{RepositoryTrait, UnbanReplay};

    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 36).await;
    sqlx::raw_sql(
        "INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, outcome, ban_admission_pop, attack_mode)
         SELECT gen_random_uuid(), 'ban-' || n, 'fastnetmon', now(), now(), '203.0.113.10',
                'udp_flood', 'ban', 'mitigated', 'iad1', 'enforced'
         FROM generate_series(1, 1000) AS n;
         INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, unban_pop, unban_target_ids,
                             unban_deferred_ids, outcome)
         VALUES
            ('00000000-0000-4000-8000-000000000001', 'before-028', 'fastnetmon', now(), now(),
             '203.0.113.10', 'udp_flood', 'unban', 'iad1',
             ARRAY['00000000-0000-4000-8000-000000000011'::uuid], NULL, 'withdrawn'),
            ('00000000-0000-4000-8000-000000000002', 'deferred', 'fastnetmon', now(), now(),
             '203.0.113.10', 'udp_flood', 'unban', 'iad1',
             ARRAY['00000000-0000-4000-8000-000000000011',
                   '00000000-0000-4000-8000-000000000012']::uuid[],
             ARRAY['00000000-0000-4000-8000-000000000012'::uuid], 'unban_deferred');",
    )
    .execute(&pool)
    .await
    .unwrap();
    let rows = "SELECT md5(string_agg((to_jsonb(e) - 'unban_kept_ids'
                       - 'unban_deferred_operation_ids'
                       - '{customer_id,sent_bps,sent_pps}'::text[])::text, '' ORDER BY event_id))
                FROM events AS e";
    let before: String = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();

    let migrated = prefixd::db::init_postgres_pool(&fixture.url).await.unwrap();
    assert_eq!(recorded(&pool).await[36].1, "unban_decisions");
    let (_, _, sql) = MIGRATIONS[36];
    sqlx::raw_sql(sql).execute(&pool).await.expect("replay 037");
    let after: String = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();
    assert_eq!(after, before);
    let marked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events
         WHERE num_nonnulls(unban_kept_ids, unban_deferred_operation_ids) > 0",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(marked, 0);

    let repo = prefixd::db::Repository::new(migrated);
    let id = |n: u128| uuid::Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0000 + n);
    for (event, external, targets, deferred) in [
        (1, "before-028", vec![id(0x11)], vec![]),
        (2, "deferred", vec![id(0x11), id(0x12)], vec![id(0x12)]),
    ] {
        let replay = repo.find_unban_replay("iad1", "fastnetmon", external).await;
        assert_eq!(
            replay.unwrap(),
            Some(UnbanReplay {
                event_id: id(event),
                external_event_id: Some(external.into()),
                victim_ip: "203.0.113.10".into(),
                target_ids: targets,
                deferred_ids: deferred,
                kept_ids: None,
                deferred_operation_ids: vec![],
            })
        );
    }
}

async fn initialize_at_021(pool: &PgPool) {
    initialize_at(pool, 21).await;
    assert_eq!(token_schema(pool).await, (false, false));
}

const TOKEN_MIGRATION: &str = include_str!("../migrations/022_api_tokens.sql");

#[tokio::test]
async fn api_token_migration_upgrades_021_and_replays_cleanly() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    initialize_at_021(&setup).await;
    sqlx::raw_sql(
        "INSERT INTO operators (username, password_hash, role) VALUES ('ops_admin-1', 'x', 'admin');
         INSERT INTO audit_log (audit_id, timestamp, actor_type, action, details_json)
         VALUES (gen_random_uuid(), now(), 'system', 'withdrawal_requested', '{}');",
    )
    .execute(&setup)
    .await
    .expect("seed state at 021");
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a database at 021");
    assert_eq!(token_schema(&setup).await, (true, true));
    assert!(
        recorded(&setup)
            .await
            .iter()
            .any(|(version, name, _)| (*version, name.as_str()) == (22, "api_tokens"))
    );
    let kept: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM operators WHERE username = 'ops_admin-1'),
                (SELECT count(*) FROM audit_log)",
    )
    .fetch_one(&setup)
    .await
    .unwrap();
    assert_eq!(
        kept,
        (1, 1),
        "the migration rewrote no operator or audit row"
    );

    // Replaying the file on the migrated database changes nothing.
    sqlx::raw_sql(TOKEN_MIGRATION)
        .execute(&setup)
        .await
        .expect("replay migration 022");
    assert_eq!(token_schema(&setup).await, (true, true));

    // The constraints hold the storage rules the application also checks.
    let hash = vec![7u8; 32];
    for (name, scope, source, accepted) in [
        ("a".repeat(58), "ingest", Some("fastnetmon"), true),
        ("a".repeat(59), "operator", None, false),
        ("Upper".to_string(), "operator", None, false),
        ("ingest-without-source".to_string(), "ingest", None, false),
        (
            "operator-with-source".to_string(),
            "operator",
            Some("fastnetmon"),
            false,
        ),
        ("bad-scope".to_string(), "viewer", None, false),
        ("bad-source".to_string(), "ingest", Some("Fast.Net"), false),
    ] {
        let inserted = sqlx::query(
            "INSERT INTO api_tokens (name, token_hash, scope, source, created_by)
             VALUES ($1, $2, $3, $4, 'test')",
        )
        .bind(&name)
        .bind(if accepted {
            hash.clone()
        } else {
            vec![8u8; 32]
        })
        .bind(scope)
        .bind(source)
        .execute(&setup)
        .await;
        assert_eq!(inserted.is_ok(), accepted, "{name} {scope} {source:?}");
    }
    let short_hash = sqlx::query(
        "INSERT INTO api_tokens (name, token_hash, scope, created_by) VALUES ('short', $1, 'admin', 't')",
    )
    .bind(vec![1u8; 31])
    .execute(&setup)
    .await;
    assert!(short_hash.is_err(), "a hash must be 32 bytes");
    let bad_username = sqlx::query(
        "INSERT INTO operators (username, password_hash, role) VALUES ('token:admin', 'x', 'admin')",
    )
    .execute(&setup)
    .await;
    assert!(
        bad_username.is_err(),
        "the username check refuses token: actors"
    );
}

/// Migration 022 refuses to add the username check over usernames outside the
/// pattern. It names the count and the upgrade guide, rolls back without
/// rewriting anything, and applies once the operators are renamed.
#[tokio::test]
async fn api_token_migration_refuses_invalid_usernames_without_rewriting_them() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    initialize_at_021(&setup).await;
    sqlx::raw_sql(
        "INSERT INTO operators (username, password_hash, role) VALUES
             ('ops admin', 'x', 'admin'), ('ops@example', 'x', 'operator'), ('fine', 'x', 'viewer');",
    )
    .execute(&setup)
    .await
    .expect("seed invalid usernames");

    let error = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect_err("invalid usernames must refuse the migration");
    assert!(
        matches!(
            error,
            PrefixdError::MigrationFailed {
                version: 22,
                name: "api_tokens",
                ..
            }
        ),
        "{error}"
    );
    let cause = std::error::Error::source(&error)
        .map(ToString::to_string)
        .unwrap_or_default();
    assert!(cause.contains("2 operator username(s)"), "{cause}");
    assert!(cause.contains("upgrading.md#operator-usernames"), "{cause}");
    // Rolled back: no table, no check, no row for 022, usernames unchanged.
    assert_eq!(token_schema(&setup).await, (false, false));
    assert!(
        recorded(&setup)
            .await
            .iter()
            .all(|(version, _, _)| *version < 22)
    );
    let mut usernames: Vec<String> =
        sqlx::query_scalar("SELECT username FROM operators ORDER BY username")
            .fetch_all(&setup)
            .await
            .unwrap();
    usernames.sort();
    assert_eq!(usernames, ["fine", "ops admin", "ops@example"]);

    // The upgrade guide's pre-check query finds exactly these rows.
    let [query] = &guide_queries("### Operator usernames")[..] else {
        panic!("one username query");
    };
    let mut flagged: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(query.as_str()))
        .fetch_all(&setup)
        .await
        .unwrap();
    flagged.sort();
    assert_eq!(flagged, ["ops admin", "ops@example"]);

    sqlx::raw_sql(
        "UPDATE operators SET username = 'ops_admin' WHERE username = 'ops admin';
         UPDATE operators SET username = 'ops-example' WHERE username = 'ops@example';",
    )
    .execute(&setup)
    .await
    .unwrap();
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate after renaming");
    assert_eq!(token_schema(&setup).await, (true, true));
}

/// Usernames prefixd records for other principals are reserved in any case,
/// and roles must be known. Migration 022 refuses each over existing rows with
/// its own message, and the upgrade guide's queries find exactly those rows.
#[tokio::test]
async fn api_token_migration_refuses_reserved_usernames_and_unknown_roles() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    initialize_at_021(&setup).await;
    sqlx::raw_sql(
        "INSERT INTO operators (username, password_hash, role) VALUES
             ('prefixdctl', 'x', 'admin'), ('Anonymous', 'x', 'operator'),
             ('mtls-client', 'x', 'viewer'), ('root-user', 'x', 'root'), ('fine', 'x', 'admin');",
    )
    .execute(&setup)
    .await
    .unwrap();
    let cause = |error: PrefixdError| {
        std::error::Error::source(&error)
            .map(ToString::to_string)
            .unwrap_or_default()
    };

    let error = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect_err("reserved usernames refuse the migration");
    let message = cause(error);
    assert!(message.contains("3 operator username(s)"), "{message}");
    assert!(message.contains("reserved name"), "{message}");
    assert_eq!(token_schema(&setup).await, (false, false));
    let [query] = &guide_queries("### Operator usernames")[..] else {
        panic!("one username query");
    };
    let mut flagged: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(query.as_str()))
        .fetch_all(&setup)
        .await
        .unwrap();
    flagged.sort();
    assert_eq!(flagged, ["Anonymous", "mtls-client", "prefixdctl"]);

    sqlx::raw_sql(
        "UPDATE operators SET username = 'cli-admin' WHERE username = 'prefixdctl';
         UPDATE operators SET username = 'anon-ops' WHERE username = 'Anonymous';
         UPDATE operators SET username = 'cert-viewer' WHERE username = 'mtls-client';",
    )
    .execute(&setup)
    .await
    .unwrap();
    let error = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect_err("an unknown role refuses the migration");
    let message = cause(error);
    assert!(
        message.contains("1 operator(s) have a role other than"),
        "{message}"
    );
    assert!(message.contains("upgrading.md#operator-roles"), "{message}");
    assert_eq!(token_schema(&setup).await, (false, false));
    let [query] = &guide_queries("### Operator roles")[..] else {
        panic!("one role query");
    };
    let flagged: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(query.as_str()))
        .fetch_all(&setup)
        .await
        .unwrap();
    assert_eq!(flagged, [("root-user".to_string(), "root".to_string())]);

    sqlx::raw_sql("UPDATE operators SET role = 'operator' WHERE username = 'root-user';")
        .execute(&setup)
        .await
        .unwrap();
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate after correcting the rows");
    assert_eq!(token_schema(&setup).await, (true, true));
    for (username, role) in [("ANONYMOUS", "admin"), ("ok-name", "superuser")] {
        let inserted = sqlx::query(
            "INSERT INTO operators (username, password_hash, role) VALUES ($1, 'x', $2)",
        )
        .bind(username)
        .bind(role)
        .execute(&setup)
        .await;
        assert!(inserted.is_err(), "{username} {role}");
    }
}

const VICTIM_MIGRATION: &str = include_str!("../migrations/023_canonical_live_victims.sql");

async fn victims_with_status(pool: &PgPool, status: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT victim_ip FROM mitigations WHERE status = $1 ORDER BY victim_ip")
        .bind(status)
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn group_victims(pool: &PgPool) -> Vec<(String, String)> {
    let mut groups: Vec<(String, String)> =
        sqlx::query_as("SELECT victim_ip, status FROM signal_groups")
            .fetch_all(pool)
            .await
            .unwrap();
    groups.sort();
    groups
}

/// Migration 023 gives live mitigations and open signal groups the IPv6 victim
/// spelling ingestion now stores, the same text Rust's canonical form produces,
/// and leaves history, prefixes, embedded-IPv4 hosts and non-addresses alone. It never trips the
/// open-group unique index, and replaying it changes nothing.
#[tokio::test]
async fn canonical_victim_migration_rewrites_only_live_rows_to_the_rust_spelling() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a fresh database");
    sqlx::raw_sql("DELETE FROM schema_migrations WHERE version = 23;")
        .execute(&setup)
        .await
        .unwrap();

    let addresses = [
        "2001:0db8:0113::0010",
        "2001:0DB8:0113:0000:0000:0000:0000:0011",
        "2001:db8:0:1:1:1:1:1",
        "2001:0:0:1:0:0:0:1",
        "FE80::",
        "::1",
        "2001:0:0:1:0:0:1:1",
        "::",
        "2001:db8::192.0.2.1",
        // IPv4-compatible: PostgreSQL prints `::192.0.2.1`, so it is skipped.
        "::C000:201",
        "::ffff:203.0.113.10",
        "::FFFF:CB00:710B",
    ];
    let untouched = ["2001:0db8::/32", "any", ""];
    for (victim, status) in addresses
        .iter()
        .flat_map(|victim| [(*victim, "active"), (*victim, "withdrawn")])
        .chain(untouched.iter().map(|victim| (*victim, "active")))
    {
        sqlx::query(
            "INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip, vector,
                 match_json, action_type, status, created_at, updated_at, expires_at,
                 triggering_event_id, last_event_id)
             VALUES (gen_random_uuid(), gen_random_uuid()::text, 'pop1', $1, 'udp_flood', '{}',
                 'discard', $2, now(), now(), now() + interval '1 hour',
                 gen_random_uuid(), gen_random_uuid())",
        )
        .bind(victim)
        .bind(status)
        .execute(&setup)
        .await
        .unwrap();
    }
    // The second pair is one victim in two spellings, one canonical already.
    for (victim, status) in [
        ("2001:0db8:0113::0020", "open"),
        ("2001:0db8:0113::0020", "resolved"),
        ("2001:db8:113::30", "open"),
        ("2001:0db8:0113::0030", "open"),
    ] {
        sqlx::query(
            "INSERT INTO signal_groups (group_id, victim_ip, vector, window_expires_at, status)
             VALUES (gen_random_uuid(), $1, 'udp_flood', now() + interval '5 minutes', $2)",
        )
        .bind(victim)
        .bind(status)
        .execute(&setup)
        .await
        .unwrap();
    }

    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("apply migration 023");

    // An IPv4-mapped victim keeps the IPv6 rule it was created with, so its
    // text is left alone rather than split from that rule; an IPv4-compatible
    // one is left alone because PostgreSQL spells it differently.
    let mut expected: Vec<String> = addresses
        .iter()
        .map(|victim| {
            match victim.to_ascii_lowercase().starts_with("::ffff:") || *victim == "::C000:201" {
                true => victim.to_string(),
                false => prefixd::domain::canonical_destination(victim).unwrap(),
            }
        })
        .chain(untouched.map(String::from))
        .collect();
    expected.sort();
    let mut active = victims_with_status(&setup, "active").await;
    active.sort();
    assert_eq!(active, expected);
    let mut history = victims_with_status(&setup, "withdrawn").await;
    history.sort();
    let mut sent = addresses.map(String::from).to_vec();
    sent.sort();
    assert_eq!(
        history, sent,
        "history keeps the spelling the detector sent"
    );

    let migrated = group_victims(&setup).await;
    assert_eq!(
        migrated,
        [
            ("2001:0db8:0113::0020", "resolved"),
            ("2001:0db8:0113::0030", "open"),
            ("2001:db8:113::20", "open"),
            ("2001:db8:113::30", "open"),
        ]
        .map(|(victim, status)| (victim.to_string(), status.to_string()))
    );

    sqlx::raw_sql(VICTIM_MIGRATION)
        .execute(&setup)
        .await
        .expect("replay migration 023");
    assert_eq!(group_victims(&setup).await, migrated);
    let mut replayed = victims_with_status(&setup, "active").await;
    replayed.sort();
    assert_eq!(replayed, expected);
}

/// Force every eligible query onto a parallel worker, on whichever setting the
/// server has: `debug_parallel_query` from PostgreSQL 16, `force_parallel_mode`
/// before it.
async fn force_parallel(connection: &mut sqlx::PgConnection) {
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let setting = if version >= 160000 {
        "debug_parallel_query"
    } else {
        "force_parallel_mode"
    };
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET {setting} = on; SET parallel_setup_cost = 0; SET parallel_tuple_cost = 0;"
    )))
    .execute(&mut *connection)
    .await
    .unwrap();
}

/// `prefixd_victim_inet` runs in parallel queries and index builds. The catalog
/// check pins the declaration; the real lookups run in
/// `scheduler::attacks::tests::parallel_plans`.
#[tokio::test]
async fn victim_inet_function_runs_under_forced_parallelism() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a fresh database");
    sqlx::raw_sql(
        "INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip, vector,
             top_dst_ports_json, action)
         SELECT gen_random_uuid(), 'parallel', now(), now(), v, 'udp_flood', '[]', 'ban'
         FROM unnest(ARRAY['2001:0db8::10', '203.0.113.10', 'any']) AS v;",
    )
    .execute(&setup)
    .await
    .expect("seed events");
    let query = "SELECT count(*) FROM events
                 WHERE prefixd_victim_inet(victim_ip) = ANY('{2001:db8::10,203.0.113.10}'::inet[])";

    let mut connection = setup.acquire().await.unwrap();
    force_parallel(&mut connection).await;
    let found: i64 = sqlx::query_scalar(query)
        .fetch_one(&mut *connection)
        .await
        .expect("the shipped function runs under forced parallelism");
    assert_eq!(found, 2);
    // A parallel build of the same expression index succeeds too.
    sqlx::raw_sql(
        "SET max_parallel_maintenance_workers = 4; SET min_parallel_table_scan_size = 0;
         DROP INDEX idx_events_victim_inet;
         CREATE INDEX idx_events_victim_inet ON events (prefixd_victim_inet(victim_ip), ingested_at);",
    )
    .execute(&mut *connection)
    .await
    .expect("rebuild the index with parallel workers allowed");

    assert_eq!(victim_inet_label(&setup).await, "s");
}

async fn victim_inet_label(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT proparallel::text FROM pg_proc WHERE proname = 'prefixd_victim_inet'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Migration 043 replaces the function of an upgraded database, also after an
/// operator relabeled it by hand. It returns what the old one did for every text,
/// needs no table lock and keeps both indexes, whose stored values stay right.
#[tokio::test]
async fn migration_043_replaces_the_address_function_and_locks_no_table() {
    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a fresh database");
    sqlx::raw_sql(
        r#"CREATE TABLE texts AS
           SELECT DISTINCT a || b || c AS t FROM
             unnest(ARRAY['', ' ', E'\t', '0', '::', '::ffff:', 'fe80::1', '2001:DB8::1',
                 '2001:0db8:0:0::1', '203.0.113.10', '203.0.113.010', '203.0.113', '203.0.113.256',
                 '0x7f.1', '1.2.3.4.5', 'any', 'host.example', '1:2:3:4:5:6:7:8',
                 '1:2:3:4:5:6:7:8:9', ':::', '\x', 'ä', '"', '-1', '4294967296']) a,
             unnest(ARRAY['', '203.0.113.10', '%eth0', ' ', E'\n', '.', ':', '/', ',']) b,
             unnest(ARRAY['', '/0', '/24', '/32', '/33', '/64', '/128', '/129', '/-1', '/08',
                 '/ 8', '/x', '/255.255.255.0', '/24/24', ' ']) c
           UNION SELECT repeat('1', 100000) UNION SELECT repeat('203.0.113.10', 20000)
           UNION SELECT '203.0.113.10/' || repeat('0', 5000) || '8' UNION SELECT NULL"#,
    )
    .execute(&setup)
    .await
    .unwrap();
    let indexes = async || -> Vec<(String, bool, i64)> {
        sqlx::query_as(
            "SELECT indexrelid::regclass::text, indisvalid,
                    pg_relation_filenode(indexrelid)::bigint
             FROM pg_index WHERE pg_get_indexdef(indexrelid) LIKE '%prefixd_victim_inet%'
             ORDER BY 1",
        )
        .fetch_all(&setup)
        .await
        .unwrap()
    };
    let before = indexes().await;
    assert_eq!(before.len(), 2, "{before:?}");

    for by_hand in [false, true] {
        // Back at 042, with the definition that migration 023 stored.
        sqlx::raw_sql(VICTIM_MIGRATION)
            .execute(&setup)
            .await
            .unwrap();
        assert_eq!(victim_inet_label(&setup).await, "r");
        sqlx::raw_sql(
            "DROP TABLE IF EXISTS old;
             CREATE TABLE old AS SELECT t, prefixd_victim_inet(t) AS value FROM texts;
             DELETE FROM events;
             INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip, vector,
                 top_dst_ports_json, action)
             SELECT gen_random_uuid(), 'texts', now(), now(), t, 'udp_flood', '[]', 'ban'
             FROM texts WHERE length(t) < 1000",
        )
        .execute(&setup)
        .await
        .unwrap();
        if by_hand {
            sqlx::raw_sql("ALTER FUNCTION prefixd_victim_inet(text) PARALLEL UNSAFE")
                .execute(&setup)
                .await
                .expect("the workaround of the troubleshooting guide");
        }
        sqlx::raw_sql("DELETE FROM schema_migrations WHERE version = 43")
            .execute(&setup)
            .await
            .unwrap();
        // A migration that locks one of these tables gives up instead.
        let mut busy = setup.begin().await.unwrap();
        sqlx::raw_sql("LOCK TABLE events, mitigations IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *busy)
            .await
            .unwrap();
        prefixd::db::init_postgres_pool(&fixture.url)
            .await
            .expect("migrate while both tables are locked");
        busy.rollback().await.unwrap();
        for replay in 0..3 {
            let (texts, addresses, different): (i64, i64, i64) = sqlx::query_as(
                "SELECT count(*), count(value), count(*) FILTER (
                     WHERE prefixd_victim_inet(t)::text IS DISTINCT FROM value::text) FROM old",
            )
            .fetch_one(&setup)
            .await
            .unwrap();
            assert!(texts > 2000 && addresses > 50, "{texts} {addresses}");
            assert_eq!(different, 0, "by hand: {by_hand}, replay {replay}");
            assert_eq!(victim_inet_label(&setup).await, "s", "by hand: {by_hand}");
            assert_eq!(indexes().await, before, "by hand: {by_hand}");
            sqlx::raw_sql(MIGRATIONS[42].2)
                .execute(&setup)
                .await
                .expect("replay 043");
        }
        // The index holds what the old function returned, the scan asks the new one.
        let query = "SELECT (SELECT count(*) FROM events e
                             WHERE prefixd_victim_inet(e.victim_ip) = o.value)
                     FROM (SELECT DISTINCT value FROM old WHERE value IS NOT NULL) o
                     ORDER BY o.value";
        let mut found = Vec::new();
        for (disabled, node) in [
            ("seqscan", "idx_events_victim_inet"),
            ("indexscan", "Seq Scan on events"),
        ] {
            let mut session = setup.begin().await.unwrap();
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "SET LOCAL enable_bitmapscan = off; SET LOCAL enable_{disabled} = off"
            )))
            .execute(&mut *session)
            .await
            .unwrap();
            let explain = sqlx::AssertSqlSafe(format!("EXPLAIN {query}"));
            let plan: Vec<String> = sqlx::query_scalar(explain)
                .fetch_all(&mut *session)
                .await
                .unwrap();
            assert!(plan.iter().any(|line| line.contains(node)), "{plan:?}");
            let rows: Vec<i64> = sqlx::query_scalar(query)
                .fetch_all(&mut *session)
                .await
                .unwrap();
            assert!(rows.len() > 20 && !rows.contains(&0), "{rows:?}");
            found.push(rows);
        }
        assert_eq!(found[0], found[1], "by hand: {by_hand}");
    }
}

/// The upgrade guide's pre-window build is the migration's own function and
/// index, so running it first makes migration 023 a no-op for both, and the
/// concurrent build can run while the old controller does.
#[tokio::test]
async fn the_guides_concurrent_index_build_matches_migration_023() {
    let [size, function, index, validation] = &guide_queries("### Event index build time")[..]
    else {
        panic!("the size query, the function, the index and its validation");
    };
    assert!(VICTIM_MIGRATION.contains(function.as_str()), "{function}");
    assert!(
        VICTIM_MIGRATION.contains(&index.replace("CONCURRENTLY ", "")),
        "{index}"
    );

    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a fresh database");
    // Back at 022, as before the window.
    sqlx::raw_sql(
        "DROP INDEX idx_events_victim_inet; DROP INDEX idx_mitigations_victim_inet;
         DROP FUNCTION prefixd_victim_inet(text);
         DELETE FROM schema_migrations WHERE version = 23;",
    )
    .execute(&setup)
    .await
    .unwrap();
    sqlx::raw_sql(
        "INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip, vector,
             top_dst_ports_json, action)
         SELECT gen_random_uuid(), 'prebuild', now(), now(), '203.0.113.10', 'udp_flood', '[]', 'ban'
         FROM generate_series(1, 2);",
    )
    .execute(&setup)
    .await
    .expect("seed duplicate victim history");
    let (_, count): (String, i64) = sqlx::query_as(sqlx::AssertSqlSafe(size.as_str()))
        .fetch_one(&setup)
        .await
        .expect("the guide's size query");
    assert_eq!(count, 2);
    sqlx::raw_sql(sqlx::AssertSqlSafe(function.as_str()))
        .execute(&setup)
        .await
        .expect("the guide's function");

    // A failed concurrent build leaves a real invalid index with the same name.
    let error = sqlx::raw_sql(sqlx::AssertSqlSafe(
        index.replace("CREATE INDEX", "CREATE UNIQUE INDEX"),
    ))
    .execute(&setup)
    .await
    .expect_err("duplicate history refuses the unique concurrent index");
    assert_eq!(
        error.as_database_error().unwrap().code().as_deref(),
        Some("23505"),
        "{error}"
    );
    let invalid: Vec<(bool, String)> = sqlx::query_as(sqlx::AssertSqlSafe(validation.as_str()))
        .fetch_all(&setup)
        .await
        .expect("the guide's validation of the failed build");
    assert_eq!(invalid.len(), 1, "the failed build left an index");
    assert!(!invalid[0].0, "the guide must detect the invalid index");
    sqlx::raw_sql("DROP INDEX CONCURRENTLY idx_events_victim_inet")
        .execute(&setup)
        .await
        .expect("drop the invalid index before rebuilding");
    sqlx::raw_sql(sqlx::AssertSqlSafe(index.as_str()))
        .execute(&setup)
        .await
        .expect("the guide's index");
    let valid: Vec<(bool, String)> = sqlx::query_as(sqlx::AssertSqlSafe(validation.as_str()))
        .fetch_all(&setup)
        .await
        .expect("the guide's validation of the rebuilt index");
    assert_eq!(
        valid,
        vec![(
            true,
            "CREATE INDEX idx_events_victim_inet ON public.events USING btree (prefixd_victim_inet(victim_ip), ingested_at)".to_owned(),
        )],
        "the guide must confirm the valid expression and columns"
    );
    let oid = || async {
        sqlx::query_scalar::<_, i64>("SELECT 'idx_events_victim_inet'::regclass::oid::bigint")
            .fetch_one(&setup)
            .await
            .unwrap()
    };
    let before = oid().await;
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("apply migration 023 after the guide's build");
    assert_eq!(oid().await, before, "023 kept the prebuilt index");
}

/// Live rules, an ended one and stored unbans keep their values and behavior
/// across the hold migration. None of them has a hold or a deferral afterward.
#[tokio::test]
async fn unban_hold_migration_upgrades_027_with_live_rules_and_stored_unbans() {
    use prefixd::db::RepositoryTrait;

    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    initialize_at(&setup, 27).await;
    sqlx::raw_sql(
        r#"INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at, victim_ip, vector, action, unban_pop, unban_target_ids)
         VALUES ('00000000-0000-4000-8000-000000000001', 'b1', 'fastnetmon', now(), now(), '203.0.113.10', 'udp_flood', 'ban', NULL, NULL),
                ('00000000-0000-4000-8000-000000000002', 'u1', 'fastnetmon', now(), now(), '203.0.113.11', 'udp_flood', 'unban', 'pop-a', ARRAY['00000000-0000-4000-8000-000000000012'::uuid]);
         INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type, action_params_json, status, created_at, updated_at, expires_at, triggering_event_id, last_event_id, reason)
         SELECT id::uuid, 'scope-' || victim, 'pop-a', victim, 'udp_flood',
                '{"dst_prefix":"' || victim || '/32","protocol":17,"dst_ports":[53]}', 'discard', '{}', status,
                now(), now(), now() + interval '10 minutes',
                '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000001', 'ban'
         FROM (VALUES ('00000000-0000-4000-8000-000000000010', '203.0.113.10', 'active'),
                      ('00000000-0000-4000-8000-000000000011', '203.0.113.12', 'escalated'),
                      ('00000000-0000-4000-8000-000000000012', '203.0.113.11', 'withdrawn')) AS rows(id, victim, status);"#,
    )
    .execute(&setup)
    .await
    .expect("seed live rules and unbans at 027");
    let snapshot =
        "SELECT (SELECT jsonb_agg(to_jsonb(m) ORDER BY mitigation_id) FROM mitigations m),
                           (SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM events e)";
    let before: (serde_json::Value, serde_json::Value) =
        sqlx::query_as(snapshot).fetch_one(&setup).await.unwrap();

    let pool = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a database at 027");
    let after: (serde_json::Value, serde_json::Value) =
        sqlx::query_as(snapshot).fetch_one(&setup).await.unwrap();
    for (old, new, added) in [
        (
            before.0,
            after.0,
            &[
                "unban_hold_requested_until",
                "deferred_unban_",
                "policy_decision",
                "upstreams",
            ][..],
        ),
        (
            before.1,
            after.1,
            &[
                "unban_deferred_",
                "unban_kept_ids",
                "port_coverage",
                "attack_",
                "customer_id",
                "sent_",
            ][..],
        ),
    ] {
        for (old, new) in old
            .as_array()
            .unwrap()
            .iter()
            .zip(new.as_array().unwrap().iter())
        {
            for (key, value) in new.as_object().unwrap() {
                match old.get(key) {
                    Some(old) => assert_eq!(old, value, "{key}"),
                    None => {
                        assert!(added.iter().any(|prefix| key.starts_with(prefix)), "{key}");
                        assert!(value.is_null(), "{key}: {value}");
                    }
                }
            }
        }
    }

    let repo = prefixd::db::Repository::new(pool);
    let live = repo.active_mitigations_for_pop("pop-a").await.unwrap();
    assert_eq!(live.len(), 2);
    assert!(
        live.iter()
            .all(|row| row.unban_hold_requested_until.is_none() && row.deferred_by.is_none())
    );
    let replay = repo
        .find_unban_replay("pop-a", "fastnetmon", "u1")
        .await
        .unwrap()
        .expect("a stored unban still replays");
    assert_eq!(replay.target_ids.len(), 1);
    assert!(replay.deferred_ids.is_empty());
    let partial = sqlx::query("UPDATE mitigations SET deferred_unban_source = 'fastnetmon'")
        .execute(&setup)
        .await;
    assert!(partial.is_err(), "a deferral is stored whole or not at all");
}

/// 029 runs while other sessions hold and wait for `events` and `mitigations`,
/// keeps every row, gives each bound POP an active control row, and a replay
/// never ends a pause.
#[tokio::test]
async fn automation_migration_upgrades_a_busy_028_and_a_replay_keeps_the_pause() {
    use prefixd::db::RepositoryTrait;

    let fixture = start_postgres().await;
    let setup = connect(&fixture).await;
    initialize_at(&setup, 28).await;
    sqlx::raw_sql(
        r#"INSERT INTO speaker_targets (target_id, backend, endpoint, routing_namespace)
         VALUES ('00000000-0000-4000-8000-0000000000a1', 'gobgp', 'speaker-a:50051', 'GLOBAL'),
                ('00000000-0000-4000-8000-0000000000b1', 'gobgp', 'speaker-b:50051', 'GLOBAL');
         INSERT INTO speaker_pop_bindings (pop, target_id)
         VALUES ('pop-a', '00000000-0000-4000-8000-0000000000a1'), ('pop-b', '00000000-0000-4000-8000-0000000000b1');
         INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at, victim_ip, vector, action, outcome)
         VALUES ('00000000-0000-4000-8000-000000000001', 'b1', 'fastnetmon', now(), now(), '203.0.113.10', 'udp_flood', 'ban', 'mitigated');
         INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type, action_params_json, status, created_at, updated_at, expires_at, triggering_event_id, last_event_id, reason)
         VALUES ('00000000-0000-4000-8000-000000000010', 'scope', 'pop-a', '203.0.113.10', 'udp_flood',
                '{"dst_prefix":"203.0.113.10/32","protocol":17,"dst_ports":[53]}', 'discard', '{}', 'active',
                now(), now(), now() + interval '10 minutes',
                '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000001', 'ban');"#,
    )
    .execute(&setup)
    .await
    .expect("seed a live 028 database");
    let snapshot =
        "SELECT (SELECT jsonb_agg(to_jsonb(m) ORDER BY mitigation_id) FROM mitigations m),
                           (SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM events e)";
    let before: (serde_json::Value, serde_json::Value) =
        sqlx::query_as(snapshot).fetch_one(&setup).await.unwrap();

    // Admissions in flight for the whole migration.
    let mut busy = setup.begin().await.unwrap();
    sqlx::raw_sql(
        "LOCK TABLE events, mitigations IN ROW EXCLUSIVE MODE;
         SELECT 1 FROM mitigations FOR UPDATE; SELECT 1 FROM events FOR UPDATE;
         SELECT 1 FROM speaker_pop_bindings FOR SHARE;",
    )
    .execute(&mut *busy)
    .await
    .expect("hold the busy rows");
    // Only 029 promises not to wait on admissions. 030 needs ACCESS EXCLUSIVE
    // on events, so run later migrations after checking 029's exact snapshot.
    let (version, name, sql) = MIGRATIONS[28];
    assert_eq!((version, name), (29, "automation_controls"));
    let mut migration = setup.begin().await.unwrap();
    prefixd::db::migrate::set_local_lock_timeout(&mut migration)
        .await
        .unwrap();
    sqlx::raw_sql(sql)
        .execute(&mut *migration)
        .await
        .expect("029 waits for no running admission");
    sqlx::query("INSERT INTO schema_migrations (version, name) VALUES ($1, $2)")
        .bind(version)
        .bind(name)
        .execute(&mut *migration)
        .await
        .unwrap();
    migration.commit().await.unwrap();
    busy.rollback().await.unwrap();

    let after: (serde_json::Value, serde_json::Value) =
        sqlx::query_as(snapshot).fetch_one(&setup).await.unwrap();
    assert_eq!(after, before, "029 changed no event and no mitigation");
    let seeded: Vec<(String, bool, i64)> =
        sqlx::query_as("SELECT pop, paused, revision FROM automation_controls ORDER BY pop")
            .fetch_all(&setup)
            .await
            .unwrap();
    assert_eq!(
        seeded,
        [("pop-a".into(), false, 0), ("pop-b".into(), false, 0)]
    );

    let pool = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("upgrade from 029 after admissions finish");
    let repo = prefixd::db::Repository::new(pool);
    let (paused, changed) = repo
        .set_automation("pop-a", true, "noc", Some("bad detector"), None, None)
        .await
        .unwrap();
    assert!(changed && paused.paused);
    sqlx::raw_sql(sql)
        .execute(&setup)
        .await
        .expect("replay migration 029");
    assert_eq!(repo.automation_control("pop-a").await.unwrap(), paused);
    assert!(!repo.automation_control("pop-b").await.unwrap().paused);

    // A half-written pause cannot exist.
    assert!(
        sqlx::query("UPDATE automation_controls SET reason = NULL WHERE pop = 'pop-a'")
            .execute(&setup)
            .await
            .is_err()
    );
}

/// A filled 038 database keeps every event row when the rule-report index is
/// added, and replaying the migration changes nothing.
#[tokio::test]
async fn migration_039_adds_the_rule_report_index_without_rewriting_events() {
    use prefixd::db::RepositoryTrait;

    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 38).await;
    sqlx::raw_sql(
        "INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, outcome, outcome_mitigation_ids)
         SELECT gen_random_uuid(), 'ban-' || n, 'fastnetmon', now(), now() - make_interval(secs => n),
                '203.0.113.10', 'udp_flood', 'ban', 'mitigated',
                ARRAY['00000000-0000-4000-8000-000000000001'::uuid]
         FROM generate_series(1, 500) AS n;
         INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
                             victim_ip, vector, action, outcome, outcome_mitigation_ids)
         SELECT gen_random_uuid(), 'unban-' || n, 'fastnetmon', now(), now() - make_interval(secs => n),
                '203.0.113.10', 'udp_flood', 'unban', 'withdrawn',
                ARRAY['00000000-0000-4000-8000-000000000001'::uuid]
         FROM generate_series(1, 50) AS n;",
    )
    .execute(&pool)
    .await
    .unwrap();
    let rows = "SELECT md5(string_agg((to_jsonb(e)
                       - '{customer_id,sent_bps,sent_pps}'::text[])::text, '' ORDER BY event_id))
                FROM events AS e";
    let before: String = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();

    let migrated = prefixd::db::init_postgres_pool(&fixture.url).await.unwrap();
    assert_eq!(recorded(&pool).await[38].1, "event_rule_reports");
    let (_, _, sql) = MIGRATIONS[38];
    sqlx::raw_sql(sql).execute(&pool).await.expect("replay 039");
    let after: String = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();
    assert_eq!(after, before, "039 changed stored events");

    let definition: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes
         WHERE schemaname = 'public' AND tablename = 'events'
           AND indexname = 'idx_events_outcome_mitigation_ids'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        definition.contains("USING gin (outcome_mitigation_ids)"),
        "{definition}"
    );
    assert!(
        definition.contains(
            "WHERE ((action = 'ban'::text) AND (cardinality(outcome_mitigation_ids) > 0))"
        ),
        "{definition}"
    );
    let valid: bool = sqlx::query_scalar(
        "SELECT indisvalid FROM pg_index
         WHERE indexrelid = 'idx_events_outcome_mitigation_ids'::regclass",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(valid);
    let listed = prefixd::db::Repository::new(migrated)
        .list_events_filtered(&prefixd::db::EventListParams {
            pagination: prefixd::db::ListParams {
                limit: 20,
                ..Default::default()
            },
            mitigation_id: Some("00000000-0000-4000-8000-000000000001".parse().unwrap()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(listed.len(), 20);
    assert!(listed.iter().all(|event| event.action == "ban"));
}

/// A filled 039 database keeps every hold as it was written: cut at the ban's
/// expiry, off, deferred, with a pending delete and finished. The controller
/// caps each with the expiry it reads, and a renewal gives a cut one no more.
#[tokio::test]
async fn migration_040_renames_the_hold_and_changes_no_row() {
    use prefixd::db::RepositoryTrait;

    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 39).await;
    // Host, expiry and hold in minutes from now, deferred, status.
    sqlx::raw_sql(
        r#"INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip, vector, match_json,
               action_type, action_params_json, status, created_at, updated_at, expires_at,
               withdrawn_at, triggering_event_id, last_event_id, reason, origin_mode,
               unban_hold_until, deferred_unban_operation_id, deferred_unban_event_id,
               deferred_unban_source, deferred_unban_actor_type, deferred_unban_actor,
               deferred_unban_reason, deferred_unban_at)
         SELECT ('00000000-0000-4000-8000-0000000000' || host)::uuid, 'scope-' || host, 'pop-a',
               '203.0.113.' || host, 'udp_flood',
               '{"dst_prefix":"203.0.113.' || host || '/32","protocol":17,"dst_ports":[53]}',
               'discard', '{}', status, now(), now(), now() + expires * interval '1 minute',
               CASE WHEN status = 'withdrawn' THEN now() END, gen_random_uuid(), gen_random_uuid(),
               'ban', 'enforced', now() + hold * interval '1 minute',
               CASE WHEN deferred THEN gen_random_uuid() END,
               CASE WHEN deferred THEN gen_random_uuid() END,
               CASE WHEN deferred THEN 'fastnetmon' END, CASE WHEN deferred THEN 'detector' END,
               CASE WHEN deferred THEN 'fastnetmon' END, CASE WHEN deferred THEN 'unban' END,
               CASE WHEN deferred THEN now() END
         FROM (VALUES (10, 10, 10, false, 'active'), (11, 10, NULL, false, 'active'),
                      (12, 5, 5, true, 'active'), (13, 10, 5, false, 'active'),
                      (14, -5, -5, true, 'withdrawn')) AS rows(host, expires, hold, deferred, status);
         INSERT INTO withdrawal_requests (operation_id, mitigation_id, pop, nlri_hash, rule_json,
               mitigation_updated_at, terminal_status, actor_type, actor, reason, requested_at)
         SELECT gen_random_uuid(), mitigation_id, pop, 'hash', '{}', updated_at, 'withdrawn',
               'operator', 'alice', 'review', now()
         FROM mitigations WHERE victim_ip = '203.0.113.13';
         INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
               victim_ip, vector, action, unban_pop, unban_target_ids, unban_deferred_ids)
         SELECT deferred_unban_event_id, 'u1', 'fastnetmon', now(), now(), victim_ip, vector,
               'unban', pop, ARRAY[mitigation_id], ARRAY[mitigation_id]
         FROM mitigations WHERE victim_ip = '203.0.113.12';
         INSERT INTO audit_log (audit_id, timestamp, actor_type, action, details_json)
         SELECT gen_random_uuid(), now(), 'detector', 'unban_deferred',
               json_build_object('hold_until', unban_hold_until)::text
         FROM mitigations WHERE victim_ip = '203.0.113.12';"#,
    )
    .execute(&pool)
    .await
    .expect("seed holds at 039");
    let stored = async |hold: &str| -> serde_json::Value {
        let sql = format!(
            "SELECT jsonb_build_array(
                 (SELECT jsonb_agg(to_jsonb(m) - '{hold}' - 'upstreams' || jsonb_build_object('hold', m.{hold})
                      ORDER BY mitigation_id) FROM mitigations m),
                 (SELECT jsonb_agg(to_jsonb(w) ORDER BY operation_id) FROM withdrawal_requests w),
                 (SELECT jsonb_agg(to_jsonb(e) - '{{customer_id,sent_bps,sent_pps}}'::text[]
                      ORDER BY event_id) FROM events e),
                 (SELECT jsonb_agg(to_jsonb(a) ORDER BY audit_id) FROM audit_log a))"
        );
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = stored("unban_hold_until").await;

    let migrated = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a database at 039");
    assert_eq!(recorded(&pool).await[39].1, "unban_hold_requested");
    assert_eq!(stored("unban_hold_requested_until").await, before);

    let repo = prefixd::db::Repository::new(migrated);
    let mut rules = repo.active_mitigations_for_pop("pop-a").await.unwrap();
    rules.sort_by_key(|rule| rule.mitigation_id);
    let [cut, off, deferred, pending] = &rules[..] else {
        panic!("{rules:?}")
    };
    assert_eq!(cut.effective_unban_hold_until(), Some(cut.expires_at));
    assert_eq!(off.effective_unban_hold_until(), None);
    assert!(deferred.deferred_by.is_some());
    assert_eq!(
        deferred.effective_unban_hold_until(),
        Some(deferred.expires_at)
    );
    assert!(pending.effective_unban_hold_until() < Some(pending.expires_at));
    assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);
    let mut later = cut.clone();
    later.expires_at += jiff::SignedDuration::from_mins(10);
    assert_eq!(later.effective_unban_hold_until(), Some(cut.expires_at));
}

/// Filled schema 40 database -> migration 041:
/// - open controller-only row keeps incident_id and causes on `controller`;
/// - open detector-only row keeps incident_id and causes on `detector`;
/// - open mixed row becomes `controller` with detector causes stripped, keeping
///   its incident_id;
/// - closed rows (controller-only, detector-only, mixed) keep their original
///   causes as history;
/// - audit_log is untouched;
/// - open-row CHECK constraint and per-(pop, kind) unique index reject invalid
///   writes;
/// - lock_timeout bounds the exclusive lock wait (55P03);
/// - an older binary refuses schema 41 (`SchemaNewerThanBinary`).
#[tokio::test]
async fn migration_041_splits_operations_incidents_by_kind() {
    use prefixd::db::RepositoryTrait;
    use prefixd::domain::{
        CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE, CAUSE_RECONCILIATION_FAILING,
        CAUSE_SPEAKER_OBSERVATION, CAUSE_WITHDRAWAL_PENDING, OperationsIncidentKind,
    };

    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 40).await;

    let id = |n: u128| uuid::Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0000 + n);
    sqlx::raw_sql(
        r#"INSERT INTO operations_incidents (incident_id, pop, causes, opened_at, updated_at, resolved_at)
         VALUES
           ('00000000-0000-4000-8000-000000000001', 'pop-ctrl',
            ARRAY['speaker_observation', 'withdrawal_pending'],
            now() - interval '20 minutes', now() - interval '10 minutes', NULL),
           ('00000000-0000-4000-8000-000000000002', 'pop-det',
            ARRAY['detector_silent', 'detector_traffic_stale'],
            now() - interval '20 minutes', now() - interval '10 minutes', NULL),
           ('00000000-0000-4000-8000-000000000003', 'pop-mix',
            ARRAY['detector_silent', 'reconciliation_failing', 'withdrawal_pending'],
            now() - interval '20 minutes', now() - interval '10 minutes', NULL),
           ('00000000-0000-4000-8000-000000000011', 'pop-ctrl',
            ARRAY['withdrawal_pending'],
            now() - interval '3 hours', now() - interval '2 hours', now() - interval '2 hours'),
           ('00000000-0000-4000-8000-000000000012', 'pop-det',
            ARRAY['detector_silent'],
            now() - interval '3 hours', now() - interval '2 hours', now() - interval '2 hours'),
           ('00000000-0000-4000-8000-000000000013', 'pop-mix',
            ARRAY['detector_silent', 'speaker_observation'],
            now() - interval '3 hours', now() - interval '2 hours', now() - interval '2 hours');
         INSERT INTO audit_log (audit_id, timestamp, actor_type, action, details_json)
         VALUES ('00000000-0000-4000-8000-000000000099', now(), 'system', 'test', '{"keep":true}');"#,
    )
    .execute(&pool)
    .await
    .expect("seed schema 40 incidents");

    let audit_before: serde_json::Value =
        sqlx::query_scalar("SELECT jsonb_agg(to_jsonb(a) ORDER BY audit_id) FROM audit_log a")
            .fetch_one(&pool)
            .await
            .unwrap();

    // Verify bounded lock wait under a concurrent reader.
    let (version, name, sql) = MIGRATIONS[40];
    assert_eq!((version, name), (41, "operations_incident_kind"));
    let mut reader = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE operations_incidents IN ACCESS SHARE MODE")
        .execute(&mut *reader)
        .await
        .unwrap();
    let mut blocked = pool.begin().await.unwrap();
    prefixd::db::migrate::set_local_lock_timeout(&mut blocked)
        .await
        .unwrap();
    let err = sqlx::raw_sql(sql).execute(&mut *blocked).await.unwrap_err();
    let code = err.as_database_error().and_then(|e| e.code());
    assert_eq!(code.as_deref(), Some("55P03"), "{err}");
    blocked.rollback().await.unwrap();
    reader.rollback().await.unwrap();

    let migrated = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate 40 -> 41");
    assert_eq!(recorded(&pool).await[40].1, "operations_incident_kind");

    // Audit history is unchanged.
    let audit_after: serde_json::Value =
        sqlx::query_scalar("SELECT jsonb_agg(to_jsonb(a) ORDER BY audit_id) FROM audit_log a")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audit_after, audit_before);

    let repo = prefixd::db::Repository::new(migrated);

    // Open controller-only row kept its ID and causes.
    let ctrl_open = repo.open_operations_incidents("pop-ctrl").await.unwrap();
    assert_eq!(ctrl_open.len(), 1);
    assert_eq!(ctrl_open[0].incident_id, id(1));
    assert_eq!(ctrl_open[0].kind, OperationsIncidentKind::Controller);
    assert_eq!(
        ctrl_open[0].causes,
        [CAUSE_SPEAKER_OBSERVATION, CAUSE_WITHDRAWAL_PENDING]
    );

    // Open detector-only row moved to `detector`, keeping its ID and causes,
    // and now allows a controller incident to open alongside it immediately.
    let det_open = repo.open_operations_incidents("pop-det").await.unwrap();
    assert_eq!(det_open.len(), 1);
    assert_eq!(det_open[0].incident_id, id(2));
    assert_eq!(det_open[0].kind, OperationsIncidentKind::Detector);
    assert_eq!(
        det_open[0].causes,
        [CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE]
    );
    let new_ctrl = repo
        .record_operations_degraded(
            "pop-det",
            OperationsIncidentKind::Controller,
            &[CAUSE_WITHDRAWAL_PENDING.into()],
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(new_ctrl.opened);
    assert_ne!(new_ctrl.incident.incident_id, id(2));
    let both = repo.open_operations_incidents("pop-det").await.unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(both[0].kind, OperationsIncidentKind::Controller);
    assert_eq!(both[1].kind, OperationsIncidentKind::Detector);

    // Open mixed row became `controller` with detector causes removed, keeping its ID.
    let mix_open = repo.open_operations_incidents("pop-mix").await.unwrap();
    assert_eq!(mix_open.len(), 1);
    assert_eq!(mix_open[0].incident_id, id(3));
    assert_eq!(mix_open[0].kind, OperationsIncidentKind::Controller);
    assert_eq!(
        mix_open[0].causes,
        [CAUSE_RECONCILIATION_FAILING, CAUSE_WITHDRAWAL_PENDING]
    );

    // Closed rows keep their original causes (including pre-upgrade mixed history).
    let closed: Vec<(uuid::Uuid, String, Vec<String>)> = sqlx::query_as(
        "SELECT incident_id, kind, causes FROM operations_incidents
         WHERE resolved_at IS NOT NULL ORDER BY incident_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        closed,
        vec![
            (
                id(0x11),
                "controller".into(),
                vec![CAUSE_WITHDRAWAL_PENDING.into()]
            ),
            (
                id(0x12),
                "detector".into(),
                vec![CAUSE_DETECTOR_SILENT.into()]
            ),
            (
                id(0x13),
                "controller".into(),
                vec![
                    CAUSE_DETECTOR_SILENT.into(),
                    CAUSE_SPEAKER_OBSERVATION.into(),
                ],
            ),
        ]
    );

    // Open-row CHECK constraint refuses mixed or wrong-class open rows.
    for (pop, kind, causes) in [
        ("pop-bad", "controller", &["detector_silent"][..]),
        ("pop-bad", "detector", &["withdrawal_pending"][..]),
        (
            "pop-bad",
            "controller",
            &["withdrawal_pending", "detector_silent"][..],
        ),
        ("pop-bad", "bogus", &["withdrawal_pending"][..]),
    ] {
        assert!(
            sqlx::query(
                "INSERT INTO operations_incidents (pop, kind, causes) VALUES ($1, $2, $3)",
            )
            .bind(pop)
            .bind(kind)
            .bind(causes)
            .execute(&pool)
            .await
            .is_err(),
            "constraint should refuse ({kind}, {causes:?})"
        );
    }

    // Per-(pop, kind) partial unique index refuses a second open row of the same kind.
    assert!(
        sqlx::query(
            "INSERT INTO operations_incidents (pop, kind, causes)
             VALUES ('pop-ctrl', 'controller', ARRAY['reconciliation_failing'])",
        )
        .execute(&pool)
        .await
        .is_err()
    );

    // A schema newer than this binary is refused by the startup version guard.
    sqlx::query("INSERT INTO schema_migrations (version, name) VALUES ($1, 'future_after_41')")
        .bind(LATEST_VERSION + 1)
        .execute(&pool)
        .await
        .unwrap();
    let refused = prefixd::db::migrate::run(&pool).await.unwrap_err();
    assert!(
        matches!(
            refused,
            prefixd::error::PrefixdError::SchemaNewerThanBinary { found, known }
                if (found, known) == (LATEST_VERSION + 1, LATEST_VERSION)
        ),
        "startup guard must refuse schema newer than binary: {refused:?}"
    );
}

/// A filled schema 41 database. Old rows stay as they are and readable, none
/// becomes an attack that the address sent, and a second run changes nothing.
#[tokio::test]
async fn migration_042_leaves_old_reports_without_sent_rates() {
    use prefixd::db::RepositoryTrait;

    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 41).await;
    sqlx::raw_sql(
        r#"INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
               victim_ip, vector, action, bps, pps, outcome, raw_details, schema_version)
         SELECT gen_random_uuid(), name, 'fastnetmon', now(), now(), '203.0.113.10', 'udp_flood',
               action, 300, 3, outcome, raw::jsonb, 2
         FROM (VALUES
             ('sent', 'ban', 'outgoing_only',
              '{"_prefixd":{"direction":"outgoing","outgoing_bps":9000000000,"outgoing_pps":200000}}'),
             ('paused', 'ban', 'paused',
              '{"_prefixd":{"direction":"outgoing","outgoing_bps":9000000000,"outgoing_pps":200000}}'),
             ('plain', 'ban', NULL, NULL), ('end', 'unban', 'no_active_mitigation', NULL)
         ) AS rows(name, action, outcome, raw)"#,
    )
    .execute(&pool)
    .await
    .expect("seed reports at 041");
    let others = "SELECT jsonb_agg(to_jsonb(e) - '{customer_id,sent_bps,sent_pps}'::text[]
                      ORDER BY event_id) FROM events e";
    let before: serde_json::Value = sqlx::query_scalar(others).fetch_one(&pool).await.unwrap();

    let migrated = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a database at 041");
    let (_, name, sql) = MIGRATIONS[41];
    assert_eq!(recorded(&pool).await[41].1, name);
    sqlx::raw_sql(sql).execute(&pool).await.expect("replay 042");
    let after: serde_json::Value = sqlx::query_scalar(others).fetch_one(&pool).await.unwrap();
    assert_eq!(after, before);
    let filled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE num_nonnulls(customer_id, sent_bps, sent_pps) > 0",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(filled, 0);

    let repo = prefixd::db::Repository::new(migrated);
    for (id, outcome) in [
        ("sent", "outgoing_only"),
        ("paused", "paused"),
        ("plain", "not_recorded"),
    ] {
        let row = repo.find_ban_event_by_external_id("fastnetmon", id).await;
        let row = row.unwrap().unwrap();
        assert_eq!(row.outcome.outcome.as_str(), outcome, "{id}");
        assert_eq!((row.pps, row.sent_pps, row.sent_bps), (Some(3), None, None));
        assert_eq!(row.customer_id, None, "{id}");
    }
}

/// Migration 044 replaces the index of a database at 043, and a second run
/// changes nothing.
#[tokio::test]
async fn migration_044_replaces_the_index_of_sent_attacks() {
    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 43).await;
    sqlx::raw_sql(
        "INSERT INTO events (event_id, source, event_timestamp, ingested_at, victim_ip, vector,
             action, sent_bps, sent_pps)
         SELECT gen_random_uuid(), 'fastnetmon', now(), now(), '203.0.113.10', 'udp_flood', 'ban',
             sent, sent FROM (VALUES (1), (2), (NULL)) AS rows(sent)",
    )
    .execute(&pool)
    .await
    .expect("seed reports at 043");
    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a database at 043");
    let (_, name, sql) = MIGRATIONS[43];
    assert_eq!(recorded(&pool).await[43].1, name);
    sqlx::raw_sql(sql).execute(&pool).await.expect("replay 044");
    let (valid, entries): (bool, f32) = sqlx::query_as(
        "SELECT indisvalid, reltuples FROM pg_index JOIN pg_class ON oid = indexrelid
         WHERE relname = 'idx_events_sent_attacks' AND indnatts = 9",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((valid, entries), (true, 2.0));
    // Autovacuum keeps the part that the index cannot answer alone small.
    let options: Vec<String> =
        sqlx::query_scalar("SELECT unnest(reloptions) FROM pg_class WHERE relname = 'events'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        options,
        [
            "autovacuum_vacuum_insert_scale_factor=0",
            "autovacuum_vacuum_insert_threshold=10000"
        ]
    );
}

/// A filled database at the schema before 045. Live and pending rules stay as
/// they are and local, and a second run changes nothing.
#[tokio::test]
async fn migration_045_leaves_live_and_pending_rules_local() {
    use prefixd::db::RepositoryTrait;

    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    let index = MIGRATIONS
        .iter()
        .position(|(version, _, _)| *version == 45)
        .unwrap();
    initialize_at(&pool, MIGRATIONS[index - 1].0).await;
    sqlx::raw_sql(
        r#"INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip, vector, match_json,
               action_type, action_params_json, status, created_at, updated_at, expires_at,
               triggering_event_id, last_event_id, reason, origin_mode)
         SELECT ('00000000-0000-4000-8000-0000000000' || host)::uuid, 'scope-' || host, 'pop-a',
               '203.0.113.' || host, 'unknown',
               '{"dst_prefix":"203.0.113.' || host || '/32","protocol":null,"dst_ports":[]}',
               action, CASE action WHEN 'blackhole' THEN
                   '{"blackhole":{"prefix":"203.0.113.' || host || '/32","next_hop":"192.0.2.66",'
                   '"communities":[4294902426],"large_communities":[[64500,1,1]],"owner":"o"}}'
                   ELSE '{}' END,
               'active', now(), now(), now() + interval '10 minutes', gen_random_uuid(),
               gen_random_uuid(), 'test', 'enforced'
         FROM (VALUES (10, 'blackhole'), (11, 'blackhole'), (12, 'discard')) AS rows(host, action);
         INSERT INTO withdrawal_requests (operation_id, mitigation_id, pop, nlri_hash, rule_kind,
               rule_json, mitigation_updated_at, terminal_status, actor_type, actor, reason,
               requested_at)
         SELECT gen_random_uuid(), mitigation_id, pop, 'hash', 'blackhole',
               action_params_json::jsonb->>'blackhole', updated_at, 'withdrawn', 'operator',
               'alice', 'review', now()
         FROM mitigations WHERE victim_ip = '203.0.113.11';
         INSERT INTO observed_rules (observation_id, pop, event_id, source, victim_ip, vector,
               observed_at, playbook, playbook_hash, scope_hash, ttl_seconds, unban_hold_seconds,
               result, effect, event_outcome, event_mitigation_ids)
         SELECT gen_random_uuid(), 'pop-a', gen_random_uuid(), 'fastnetmon', '203.0.113.10',
               'udp_flood', now(), 'p', 'h', '', 60, 0, 'would_apply', effect, 'mitigated', '{}'
         FROM unnest(ARRAY['create', 'extend', NULL]) AS effect;"#,
    )
    .execute(&pool)
    .await
    .expect("seed rules before 045");
    let stored = "SELECT jsonb_build_array(
        (SELECT jsonb_agg(to_jsonb(m) - 'upstreams' ORDER BY mitigation_id) FROM mitigations m),
        (SELECT jsonb_agg(to_jsonb(w) ORDER BY operation_id) FROM withdrawal_requests w),
        (SELECT jsonb_agg(to_jsonb(o) ORDER BY sequence) FROM observed_rules o))";
    let before: serde_json::Value = sqlx::query_scalar(stored).fetch_one(&pool).await.unwrap();
    let observe = "INSERT INTO observed_rules OVERRIDING USER VALUE
        SELECT (jsonb_populate_record(o, jsonb_build_object('observation_id', gen_random_uuid(),
            'effect', $1::text))).* FROM observed_rules o ORDER BY sequence LIMIT 1";
    // Control: the earlier schema does not know the effect.
    assert!(
        sqlx::query(observe)
            .bind("covered")
            .execute(&pool)
            .await
            .is_err()
    );

    let migrated = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate a database before 045");
    let (_, name, sql) = MIGRATIONS[index];
    assert_eq!(recorded(&pool).await[index].1, name);
    sqlx::raw_sql(sql).execute(&pool).await.expect("replay 045");
    let after: serde_json::Value = sqlx::query_scalar(stored).fetch_one(&pool).await.unwrap();
    assert_eq!(after, before);

    let repo = prefixd::db::Repository::new(migrated);
    let live = repo.active_mitigations_for_pop("pop-a").await.unwrap();
    assert_eq!(live.len(), 3);
    assert!(live.iter().all(|rule| rule.upstreams.is_none()));
    assert_eq!(repo.pending_withdrawals(None).await.unwrap().len(), 1);

    sqlx::query(observe)
        .bind("covered")
        .execute(&pool)
        .await
        .expect("the new effect");
    let refused = sqlx::query(observe)
        .bind("other")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(
        refused.as_database_error().unwrap().constraint(),
        Some("observed_rules_effect_check")
    );
}

/// Migration 046 only adds an empty table: it waits for no lock of a busy
/// database, and a second run keeps the record.
#[tokio::test]
async fn migration_046_adds_the_ready_record_and_locks_no_table() {
    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 45).await;
    let mut busy = pool.begin().await.unwrap();
    sqlx::raw_sql(
        "DO $$ DECLARE t regclass; BEGIN
             FOR t IN SELECT format('%I.%I', schemaname, tablename)::regclass FROM pg_tables
                      WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
                        AND tablename <> 'schema_migrations'
             LOOP EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', t); END LOOP;
         END $$",
    )
    .execute(&mut *busy)
    .await
    .expect("lock every table");
    let (version, name, sql) = MIGRATIONS[45];
    assert_eq!((version, name), (46, "controller_ready"));
    let mut tx = pool.begin().await.unwrap();
    prefixd::db::migrate::set_local_lock_timeout(&mut tx)
        .await
        .unwrap();
    sqlx::raw_sql(sql)
        .execute(&mut *tx)
        .await
        .expect("apply 046 while every existing table is locked");
    tx.commit().await.unwrap();
    busy.rollback().await.unwrap();

    prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("complete bootstrap after 046");
    assert_eq!(recorded(&pool).await[45].1, name);
    sqlx::query("INSERT INTO controller_ready VALUES ('owner', '0.0.0', now())")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(sql).execute(&pool).await.expect("replay 046");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM controller_ready")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
}

#[tokio::test]
async fn migration_047_adds_router_session_cause_detail_and_peers() {
    use prefixd::db::RepositoryTrait;
    use prefixd::domain::{
        CAUSE_ROUTER_SESSION_DOWN, CAUSE_WITHDRAWAL_PENDING, OperationsIncidentKind, SpeakerTarget,
    };

    let fixture = start_postgres().await;
    let pool = connect(&fixture).await;
    initialize_at(&pool, 46).await;

    sqlx::raw_sql(
        r#"INSERT INTO operations_incidents (incident_id, pop, kind, causes, opened_at, updated_at, resolved_at)
         VALUES
           ('00000000-0000-4000-8000-000000000047', 'pop-a', 'controller',
            ARRAY['withdrawal_pending'], now() - interval '10 minutes', now() - interval '5 minutes', NULL),
           ('00000000-0000-4000-8000-000000000048', 'pop-a', 'controller',
            ARRAY['withdrawal_pending'], now() - interval '2 hours', now() - interval '1 hour', now() - interval '1 hour');
         INSERT INTO audit_log (audit_id, timestamp, actor_type, action, details_json)
         VALUES ('00000000-0000-4000-8000-000000000097', now(), 'system', 'test', '{"keep":47}');"#,
    )
    .execute(&pool)
    .await
    .expect("seed schema 46");

    let audit_before: serde_json::Value =
        sqlx::query_scalar("SELECT jsonb_agg(to_jsonb(a) ORDER BY audit_id) FROM audit_log a")
            .fetch_one(&pool)
            .await
            .unwrap();

    // Bounded lock wait under a concurrent reader on operations_incidents.
    let (version, name, sql) = MIGRATIONS[46];
    assert_eq!((version, name), (47, "router_session_incidents"));
    let mut reader = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE operations_incidents IN ACCESS SHARE MODE")
        .execute(&mut *reader)
        .await
        .unwrap();
    let mut blocked = pool.begin().await.unwrap();
    prefixd::db::migrate::set_local_lock_timeout(&mut blocked)
        .await
        .unwrap();
    let err = sqlx::raw_sql(sql).execute(&mut *blocked).await.unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55P03"),
        "{err}"
    );
    blocked.rollback().await.unwrap();
    reader.rollback().await.unwrap();

    let migrated = prefixd::db::init_postgres_pool(&fixture.url)
        .await
        .expect("migrate 46 -> 47");
    assert_eq!(recorded(&pool).await[46].1, "router_session_incidents");

    // Existing rows and audit log stay intact; detail starts NULL.
    let audit_after: serde_json::Value =
        sqlx::query_scalar("SELECT jsonb_agg(to_jsonb(a) ORDER BY audit_id) FROM audit_log a")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audit_after, audit_before);

    let repo = prefixd::db::Repository::new(migrated);
    let open = repo.open_operations_incidents("pop-a").await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].causes, vec![CAUSE_WITHDRAWAL_PENDING]);
    assert!(open[0].detail.is_none());

    // router_session_down accepted in controller class, refused in detector or mixed open rows.
    let opened = repo
        .record_operations_degraded(
            "pop-b",
            OperationsIncidentKind::Controller,
            &[CAUSE_ROUTER_SESSION_DOWN.into()],
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(opened.opened);
    assert_eq!(opened.incident.causes, vec![CAUSE_ROUTER_SESSION_DOWN]);

    for (kind, causes) in [
        ("detector", &["router_session_down"][..]),
        (
            "controller",
            &["router_session_down", "detector_silent"][..],
        ),
        ("controller", &["bogus"][..]),
    ] {
        assert!(
            sqlx::query(
                "INSERT INTO operations_incidents (pop, kind, causes) VALUES ('pop-bad', $1, $2)",
            )
            .bind(kind)
            .bind(causes)
            .execute(&pool)
            .await
            .is_err(),
            "constraint must refuse ({kind}, {causes:?})"
        );
    }

    // router_session_peers enforces foreign key to speaker_targets and state invariants.
    let settings = common::test_settings();
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    let binding = repo
        .register_speaker_target("pop-b", &target, false)
        .await
        .unwrap();
    let target_id = binding.target_id();

    for (addr, confirmed, state) in [
        ("192.0.2.1", false, None),
        ("192.0.2.4", true, None),
        ("192.0.2.6", true, Some("max_prefix_latched")),
    ] {
        sqlx::query(
            "INSERT INTO router_session_peers (pop, target_id, peer_address, confirmed_down, down_state)
             VALUES ('pop-b', $1, $2, $3, $4)",
        )
        .bind(target_id)
        .bind(addr)
        .bind(confirmed)
        .bind(state)
        .execute(&pool)
        .await
        .expect("valid router_session_peers row");
    }

    // Negative controls on router_session_peers CHECK and FK constraints.
    for (tid, addr, confirmed, state) in [
        (uuid::Uuid::new_v4(), "192.0.2.2", false, None),
        (target_id, "", false, None),
        (target_id, "192.0.2.3", false, Some("max_prefix_latched")),
        (target_id, "192.0.2.5", true, Some("")),
    ] {
        assert!(
            sqlx::query(
                "INSERT INTO router_session_peers (pop, target_id, peer_address, confirmed_down, down_state)
                 VALUES ('pop-b', $1, $2, $3, $4)",
            )
            .bind(tid)
            .bind(addr)
            .bind(confirmed)
            .bind(state)
            .execute(&pool)
            .await
            .is_err(),
            "router_session_peers must refuse ({tid}, {addr:?}, {confirmed}, {state:?})"
        );
    }

    // Startup guard refuses a schema newer than this binary.
    sqlx::query("INSERT INTO schema_migrations (version, name) VALUES ($1, 'future_after_47')")
        .bind(LATEST_VERSION + 1)
        .execute(&pool)
        .await
        .unwrap();
    let refused = prefixd::db::migrate::run(&pool).await.unwrap_err();
    assert!(matches!(
        refused,
        prefixd::error::PrefixdError::SchemaNewerThanBinary { found, known }
            if (found, known) == (LATEST_VERSION + 1, LATEST_VERSION)
    ));
}
