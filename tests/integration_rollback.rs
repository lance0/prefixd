#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::TcpListener;
use std::process::Stdio;
use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;

use prefixd::db::migrate::{LOCK_KEY, MIGRATIONS};
use prefixd::domain::{MitigationStatus, WithdrawalRequest, controller_owner};
use prefixd::fence::fence_lock_key;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection, PgPool};
use testcontainers::core::ExecCommand;
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres;
use uuid::Uuid;

mod common;

#[path = "rollback/access.rs"]
mod access;
#[path = "rollback/apply.rs"]
mod apply;
#[path = "rollback/routes.rs"]
mod routes;

// Requires the separately built controller from scripts/test-rollback-old.sh.
#[path = "rollback/old.rs"]
mod old;

pub const ADMIN_ID: &str = "33333333-3333-4333-8333-333333333333";
pub const ADMIN_USERNAME: &str = "admin";
pub const ADMIN_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$N/4Gj/pDAxnEtUjPcbLPbA$1gHQ75OVU8khVxoFuPx5ZqcLP5BSvN1XrQwm9IwgFz8";
pub const EDGE_TARGET_ID: &str = "11111111-1111-4111-8111-111111111111";
pub const WEST_TARGET_ID: &str = "22222222-2222-4222-8222-222222222222";
pub const EDGE_POP: &str = "edge";
pub const WEST_POP: &str = "west";
const BASELINE_TIME: &str = "2026-01-01T00:00:00Z";
const CLI_TIMEOUT: Duration = Duration::from_secs(160);
const EXEC_TIMEOUT: Duration = Duration::from_secs(60);
const COMMON_DUMP: &str = "/tmp/prefixd-common.dump";
const BASELINE_DUMP: &str = "/tmp/prefixd-baseline.dump";
const CANARY_TOKEN_HASH: &str = "CANARY-TOKEN-HASH-0123456789abcd";
const CANARY_ENDPOINT: &str = "canary-endpoint.invalid:6553";
const CANARY_REASON: &str = "CANARY-REASON-mitigation-withdrawal-free-text";

fn fixed_time(value: &str) -> Timestamp {
    value.parse().expect("fixed timestamp")
}

fn fixed_uuid(value: &str) -> Uuid {
    Uuid::parse_str(value).expect("fixed UUID")
}

struct Server {
    container: ContainerAsync<Postgres>,
    url: String,
}

pub struct Fixture {
    pub s: PgPool,
    pub t: PgPool,
    pub s_url: String,
    pub t_url: String,
    s_server: Server,
    t_server: Server,
}

#[derive(Debug, PartialEq, Eq)]
struct DbSnapshot {
    tables: Vec<(String, String)>,
    sequences: Vec<(String, i64, bool)>,
}

#[derive(Debug)]
struct CliOutput {
    code: i32,
    stdout: String,
    stderr: String,
}

async fn start_server() -> Server {
    let container = tokio::time::timeout(
        Duration::from_secs(120),
        Postgres::default()
            .with_tag(common::postgres_tag())
            .with_host_config_modifier(|config| {
                config.cpuset_cpus = std::env::var("PREFIXD_TEST_CPUSET").ok();
            })
            .start(),
    )
    .await
    .expect("start container timed out")
    .expect("start PostgreSQL");
    let host = tokio::time::timeout(Duration::from_secs(10), container.get_host())
        .await
        .expect("container host timed out")
        .expect("container host")
        .to_string();
    let port = tokio::time::timeout(Duration::from_secs(10), container.get_host_port_ipv4(5432))
        .await
        .expect("container port timed out")
        .expect("container port");
    let url = format!("postgres://postgres:postgres@{host}:{port}/postgres");
    Server { container, url }
}

async fn connect_pool(url: &str) -> PgPool {
    tokio::time::timeout(
        Duration::from_secs(15),
        PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(10))
            .connect(url),
    )
    .await
    .expect("connect timed out")
    .expect("connect database")
}

async fn container_exec(server: &Server, script: &str) -> Vec<u8> {
    let (stdout, stderr, status) = tokio::time::timeout(EXEC_TIMEOUT, async {
        let mut result = server
            .container
            .exec(ExecCommand::new(["sh", "-c", script]))
            .await
            .expect("container exec");
        let stdout = result.stdout_to_vec().await.expect("container stdout");
        let stderr = result.stderr_to_vec().await.expect("container stderr");
        let status = result.exit_code().await.expect("container exit");
        (stdout, stderr, status)
    })
    .await
    .expect("container command timed out");
    assert_eq!(
        status,
        Some(0),
        "container command failed: {}",
        String::from_utf8_lossy(&stderr)
    );
    stdout
}

async fn write_container_file(server: &Server, remote: &str, bytes: &[u8]) {
    container_exec(server, &format!("rm -f {remote}")).await;
    for chunk in bytes.chunks(48_000) {
        let chunk = std::str::from_utf8(chunk).expect("base64 chunk");
        container_exec(
            server,
            &format!("printf %s '{chunk}' | base64 -d >> {remote}"),
        )
        .await;
    }
}

async fn apply_migration(pool: &PgPool, entry: &(i32, &'static str, &'static str)) {
    let (version, name, sql) = *entry;
    let mut transaction = pool.begin().await.expect("begin migration");
    sqlx::raw_sql(sql)
        .execute(&mut *transaction)
        .await
        .unwrap_or_else(|error| panic!("migration {version}: {error}"));
    sqlx::query("INSERT INTO public.schema_migrations (version, name) VALUES ($1, $2)")
        .bind(version)
        .bind(name)
        .execute(&mut *transaction)
        .await
        .expect("record migration");
    transaction.commit().await.expect("commit migration");
}

async fn seed_baseline(pool: &PgPool) {
    let created_at = fixed_time(BASELINE_TIME);
    sqlx::query(
        "INSERT INTO public.operators (operator_id, username, password_hash, role, created_at) \
         VALUES ($1, $2, $3, 'admin', $4)",
    )
    .bind(fixed_uuid(ADMIN_ID))
    .bind(ADMIN_USERNAME)
    .bind(ADMIN_PASSWORD_HASH)
    .bind(created_at.to_sqlx())
    .execute(pool)
    .await
    .expect("seed admin");
    for (target_id, endpoint) in [
        (EDGE_TARGET_ID, CANARY_ENDPOINT),
        (WEST_TARGET_ID, "192.0.2.2:50052"),
    ] {
        sqlx::query(
            "INSERT INTO public.speaker_targets \
             (target_id, backend, endpoint, routing_namespace, created_at) \
             VALUES ($1, 'rustbgpd', $2, 'GLOBAL', $3)",
        )
        .bind(fixed_uuid(target_id))
        .bind(endpoint)
        .bind(created_at.to_sqlx())
        .execute(pool)
        .await
        .expect("seed target");
    }
    for (pop, target_id) in [(EDGE_POP, EDGE_TARGET_ID), (WEST_POP, WEST_TARGET_ID)] {
        sqlx::query(
            "INSERT INTO public.speaker_pop_bindings (pop, target_id, created_at) \
             VALUES ($1, $2, $3)",
        )
        .bind(pop)
        .bind(fixed_uuid(target_id))
        .bind(created_at.to_sqlx())
        .execute(pool)
        .await
        .expect("seed binding");
    }
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

async fn snapshot(pool: &PgPool) -> DbSnapshot {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut transaction = pool.begin().await.expect("begin snapshot");
        sqlx::query("SET LOCAL TIME ZONE 'UTC'")
            .execute(&mut *transaction)
            .await
            .expect("snapshot timezone");
        let tables: Vec<(String, String)> = sqlx::query_as(
            "SELECT n.nspname::text, c.relname::text \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE c.relkind IN ('r', 'p') AND n.nspname IN ('public', 'tower_sessions') \
             ORDER BY 1, 2",
        )
        .fetch_all(&mut *transaction)
        .await
        .expect("snapshot tables");
        let mut hashes = Vec::with_capacity(tables.len());
        for (schema, table) in tables {
            let sql = format!(
                "SELECT coalesce(md5(string_agg(x::text, chr(10) ORDER BY x::text)), '') \
                 FROM {}.{} x",
                quote_ident(&schema),
                quote_ident(&table)
            );
            let hash: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .fetch_one(&mut *transaction)
                .await
                .expect("snapshot table");
            hashes.push((format!("{schema}.{table}"), hash));
        }
        let sequences: Vec<(String, i64, bool)> = sqlx::query_as(
            "SELECT 'public.oidc_sign_in_order'::text, last_value, is_called \
               FROM public.oidc_sign_in_order \
             UNION ALL \
             SELECT 'public.scrubber_admission_revision'::text, last_value, is_called \
               FROM public.scrubber_admission_revision \
             ORDER BY 1",
        )
        .fetch_all(&mut *transaction)
        .await
        .expect("snapshot sequences");
        transaction.rollback().await.expect("rollback snapshot");
        DbSnapshot {
            tables: hashes,
            sequences,
        }
    })
    .await
    .expect("snapshot timed out")
}

async fn run_cli(
    source: Option<&str>,
    target: Option<&str>,
    format: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> CliOutput {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"));
    command
        .env("TOKIO_WORKER_THREADS", "2")
        .arg("--format")
        .arg(format)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    for name in [
        "PREFIXD_API",
        "PREFIXD_TOKEN",
        "PREFIXD_API_TOKEN",
        "PREFIXD_TOKEN_FILE",
        "PREFIXD_SESSION_COOKIE",
        "PREFIXD_ROLLBACK_SOURCE_URL",
        "DATABASE_URL",
    ] {
        command.env_remove(name);
    }
    if let Some(source) = source {
        command.env("PREFIXD_ROLLBACK_SOURCE_URL", source);
    }
    if let Some(target) = target {
        command.env("DATABASE_URL", target);
    }
    for (name, value) in envs {
        command.env(name, value);
    }
    let output = tokio::time::timeout(CLI_TIMEOUT, command.output())
        .await
        .expect("prefixdctl timed out")
        .expect("run prefixdctl");
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(
            !text.contains("CANARY") && !text.contains(ADMIN_PASSWORD_HASH),
            "rollback emitted fixture secrets"
        );
    }
    CliOutput {
        code: output.status.code().expect("prefixdctl exit"),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn parse_json(output: &CliOutput) -> serde_json::Value {
    serde_json::from_str(output.stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "preview did not print JSON ({error}); stdout: {}; stderr: {}",
            output.stdout, output.stderr
        )
    })
}

fn assert_blocker(json: &serde_json::Value, message: &str) {
    let blockers = json
        .get("blockers")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("no blockers array: {json}"));
    assert!(
        blockers.iter().any(|blocker| {
            blocker
                .get("message")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|found| found == message || found.starts_with(message))
        }),
        "expected blocker {message:?}, got {blockers:?}"
    );
}

fn assert_report_shape(json: &serde_json::Value) {
    assert!(json["counts"].is_object(), "{json}");
    assert!(json["blockers"].is_array(), "{json}");
    assert!(json["may_be_withdrawn_early"].is_array(), "{json}");
    assert!(json["sequence_floors"].is_object(), "{json}");
}

fn assert_blocked_output(output: &CliOutput, message: &str) -> serde_json::Value {
    assert_eq!(
        output.code, 1,
        "expected exit 1; stdout: {}; stderr: {}",
        output.stdout, output.stderr
    );
    let json = parse_json(output);
    assert_blocker(&json, message);
    json
}

fn with_credentials(url: &str, user: &str, password: &str) -> String {
    let (_, rest) = url.split_once("://").expect("URL scheme");
    let (_, authority) = rest.split_once('@').expect("URL credentials");
    format!("postgres://{user}:{password}@{authority}")
}

fn with_database(url: &str, database: &str) -> String {
    let (prefix, _) = url.rsplit_once('/').expect("URL database");
    format!("{prefix}/{database}")
}

async fn connect_connection(url: &str) -> PgConnection {
    tokio::time::timeout(Duration::from_secs(10), PgConnection::connect(url))
        .await
        .expect("connect lock timed out")
        .expect("connect lock")
}

async fn hold_advisory_lock(url: &str, key: i64) -> PgConnection {
    let mut connection = connect_connection(url).await;
    tokio::time::timeout(
        Duration::from_secs(10),
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(key)
            .execute(&mut connection),
    )
    .await
    .expect("lock timed out")
    .expect("take advisory lock");
    connection
}

impl Fixture {
    async fn start() -> Self {
        Self::restore(false).await
    }
    async fn empty() -> Self {
        let s_server = start_server().await;
        let t_server = start_server().await;
        Self {
            s: connect_pool(&s_server.url).await,
            t: connect_pool(&t_server.url).await,
            s_url: s_server.url.clone(),
            t_url: t_server.url.clone(),
            s_server,
            t_server,
        }
    }
    async fn restore(alerts: bool) -> Self {
        let fixture = Self::empty().await;
        let Self {
            s_server,
            t_server,
            s,
            ..
        } = &fixture;

        // Dump 027 before upgrading the source. Restore that dump on another server.
        let tracking = MIGRATIONS
            .iter()
            .find(|(version, _, _)| *version == 4)
            .expect("tracking migration");
        tokio::time::timeout(EXEC_TIMEOUT, apply_migration(s, tracking))
            .await
            .expect("tracking migration timed out");
        for entry in &MIGRATIONS[..27] {
            if entry.0 != 4 {
                tokio::time::timeout(EXEC_TIMEOUT, apply_migration(s, entry))
                    .await
                    .expect("migration timed out");
            }
        }
        tokio::time::timeout(Duration::from_secs(15), seed_baseline(s))
            .await
            .expect("seed timed out");
        if alerts {
            routes::before_dump(s).await;
        }
        let dump = container_exec(
            s_server,
            "pg_dump -U postgres -d postgres --format=custom --no-owner --no-privileges \
             | base64 | tr -d '\\n'",
        )
        .await;
        let source_028 = MIGRATIONS
            .iter()
            .find(|(version, _, _)| *version == 28)
            .expect("028 migration");
        tokio::time::timeout(EXEC_TIMEOUT, apply_migration(s, source_028))
            .await
            .expect("028 migration timed out");
        if alerts {
            routes::after_upgrade(s).await;
        }
        write_container_file(t_server, COMMON_DUMP, &dump).await;
        container_exec(
            t_server,
            &format!(
                "pg_restore -U postgres -d postgres --no-owner --no-privileges \
                 --single-transaction --exit-on-error {COMMON_DUMP} && rm -f {COMMON_DUMP}"
            ),
        )
        .await;

        let dump_command = format!(
            "pg_dump -U postgres -d postgres --format=custom --no-owner --no-privileges \
             -f {BASELINE_DUMP}"
        );
        container_exec(s_server, &dump_command).await;
        container_exec(t_server, &dump_command).await;
        fixture
    }

    async fn snapshot_all(&self) -> (DbSnapshot, DbSnapshot) {
        tokio::join!(snapshot(&self.s), snapshot(&self.t))
    }

    pub async fn reset(&self) {
        let restore = format!(
            "pg_restore -U postgres -d postgres --clean --if-exists --no-owner --no-privileges --single-transaction --exit-on-error {BASELINE_DUMP}"
        );
        tokio::join!(
            container_exec(&self.s_server, &restore),
            container_exec(&self.t_server, &restore)
        );
    }

    async fn cli(
        &self,
        source: Option<&str>,
        target: Option<&str>,
        format: &str,
        args: &[&str],
        envs: &[(&str, &str)],
    ) -> CliOutput {
        let before = self.snapshot_all().await;
        let output = run_cli(source, target, format, args, envs).await;
        let after = self.snapshot_all().await;
        assert_eq!(
            before, after,
            "CLI changed database state; stdout: {}; stderr: {}",
            output.stdout, output.stderr
        );
        output
    }

    async fn commit(&self, code: i32) -> serde_json::Value {
        let before = self.snapshot_all().await;
        let output = run_cli(
            Some(&self.s_url),
            Some(&self.t_url),
            "json",
            &["rollback", "--commit"],
            &[],
        )
        .await;
        assert_eq!(output.code, code, "{output:?}");
        let report = parse_json(&output);
        assert_eq!(report["mode"], "commit");
        assert_eq!(snapshot(&self.s).await, before.0);
        if code != 0 || report["result"] == "already applied; 0 changes" {
            assert_eq!(snapshot(&self.t).await, before.1);
        }
        report
    }

    async fn verify(&self, code: i32) -> serde_json::Value {
        let bindings: Vec<(String, Uuid)> =
            sqlx::query_as("SELECT pop,target_id FROM public.speaker_pop_bindings")
                .fetch_all(&self.t)
                .await
                .unwrap();
        let mut fences = Vec::new();
        for (pop, id) in bindings {
            fences.push(
                hold_advisory_lock(&self.t_url, fence_lock_key(&controller_owner(&pop, id))).await,
            );
        }
        let output = self
            .cli(
                Some(&self.s_url),
                Some(&self.t_url),
                "json",
                &["rollback", "verify"],
                &[],
            )
            .await;
        for fence in fences {
            fence.close().await.unwrap();
        }
        assert_eq!(output.code, code, "{output:?}");
        let report = parse_json(&output);
        assert_eq!(report["mode"], "verify");
        report
    }

    pub async fn preview(&self, code: i32) -> serde_json::Value {
        self.preview_urls(&self.s_url, &self.t_url, code).await
    }

    pub async fn preview_urls(&self, source: &str, target: &str, code: i32) -> serde_json::Value {
        let output = self
            .cli(Some(source), Some(target), "json", &["rollback"], &[])
            .await;
        assert_eq!(
            output.code, code,
            "unexpected exit code; stdout: {}; stderr: {}",
            output.stdout, output.stderr
        );
        parse_json(&output)
    }

    pub async fn blocked(&self, message: &str) -> serde_json::Value {
        let json = self.preview(1).await;
        assert_blocker(&json, message);
        json
    }

    pub async fn blocked_urls(
        &self,
        source: &str,
        target: &str,
        message: &str,
    ) -> serde_json::Value {
        let json = self.preview_urls(source, target, 1).await;
        assert_blocker(&json, message);
        json
    }

    pub async fn preview_table(&self) -> (i32, String, String) {
        let output = self
            .cli(
                Some(&self.s_url),
                Some(&self.t_url),
                "table",
                &["rollback"],
                &[],
            )
            .await;
        (output.code, output.stdout, output.stderr)
    }
}

async fn seed_canaries(f: &Fixture) {
    assert_eq!(CANARY_TOKEN_HASH.len(), 32);
    let created = fixed_time(BASELINE_TIME);
    for pool in [&f.s, &f.t] {
        sqlx::query(
            "INSERT INTO public.api_tokens \
             (token_id, name, token_hash, scope, created_at, created_by) \
             VALUES ($1, 'canary-token', $2, 'operator', $3, 'fixture')",
        )
        .bind(fixed_uuid("44444444-4444-4444-8444-444444444444"))
        .bind(CANARY_TOKEN_HASH.as_bytes())
        .bind(created.to_sqlx())
        .execute(pool)
        .await
        .expect("seed token canary");

        sqlx::query(
            "INSERT INTO public.oidc_identities \
             (identity_id, issuer, subject, created_at, last_login_at, sign_in_cutoff) \
             VALUES ($1, 'CANARY-IDENTITY-issuer-subject', 'CANARY-IDENTITY-issuer-subject', \
                     $2, $2, 0)",
        )
        .bind(fixed_uuid("55555555-5555-4555-8555-555555555555"))
        .bind(created.to_sqlx())
        .execute(pool)
        .await
        .expect("seed identity canary");
    }
    let hash = vec![9u8; 32];
    sqlx::query(
        "INSERT INTO public.oidc_logins \
         (state_hash, browser_hash, config_hash, nonce, pkce_verifier, start_order, expires_at) \
         VALUES ($1, $2, $3, 'CANARY-LOGIN-pkce-verifier-nonce', \
                 'CANARY-LOGIN-pkce-verifier-nonce', 5, $4)",
    )
    .bind(vec![7u8; 32])
    .bind(vec![8u8; 32])
    .bind(&hash)
    .bind(fixed_time("2027-01-01T00:00:00Z").to_sqlx())
    .execute(&f.t)
    .await
    .expect("seed login canary");
    sqlx::query(
        "INSERT INTO public.oidc_grants \
         (grant_id, identity_id, role, config_hash, created_at, expires_at) \
         VALUES ($1, $2, 'viewer', $3, $4, $5)",
    )
    .bind(fixed_uuid("66666666-6666-4666-8666-666666666666"))
    .bind(fixed_uuid("55555555-5555-4555-8555-555555555555"))
    .bind(&hash)
    .bind(created.to_sqlx())
    .bind(fixed_time("2026-01-01T01:00:00Z").to_sqlx())
    .execute(&f.t)
    .await
    .expect("seed grant canary");
    sqlx::query(
        "INSERT INTO tower_sessions.session (id, data, expiry_date) \
         VALUES ('canary-session', $1, $2)",
    )
    .bind(b"CANARY-SESSION-bytes-0123456789".to_vec())
    .bind(fixed_time("2027-01-01T00:00:00Z").to_sqlx())
    .execute(&f.t)
    .await
    .expect("seed session canary");
    sqlx::query(
        "INSERT INTO public.audit_log \
         (audit_id, timestamp, schema_version, actor_type, actor_id, action, details_json) \
         VALUES ($1, $2, 1, 'system', 'CANARY-AUDIT-details-actor-reason', 'event', $3)",
    )
    .bind(fixed_uuid("77777777-7777-4777-8777-777777777777"))
    .bind(created.to_sqlx())
    .bind("{\"reason\":\"CANARY-AUDIT-details-actor-reason\"}")
    .execute(&f.t)
    .await
    .expect("seed audit canary");

    let mut row = routes::live(
        Uuid::from_u128(711),
        EDGE_POP,
        "203.0.113.99/32",
        created,
        created,
    );
    row.status = MitigationStatus::Withdrawn;
    row.reason = CANARY_REASON.into();
    row.action_params.injection_owner = "CANARY-rule-body".into();
    routes::insert_source(&f.s, &row).await;
    let mut request =
        WithdrawalRequest::new(&row, false, "operator", "admin", CANARY_REASON.into(), true)
            .unwrap();
    request.target_id = Some(fixed_uuid(EDGE_TARGET_ID));
    request.completed_at = Some(created);
    routes::insert_withdrawal(&f.s, &request).await;
}

#[tokio::test]
async fn rollback_preview_contract_and_cli_usage() {
    let case = async {
        let f = Fixture::start().await;
        f.reset().await;
        let json = f.preview(0).await;
        assert_report_shape(&json);
        assert_eq!(json["blockers"], serde_json::json!([]));
        assert_eq!(json["may_be_withdrawn_early"], serde_json::json!([]));
        assert!(json["times"]["target_latest_activity"].is_null());
        assert!(json["times"]["source_028_applied_at"].is_string());
        let (code, stdout, stderr) = f.preview_table().await;
        assert_eq!(code, 0, "{stdout}{stderr}");
        assert!(stdout.contains("preview only; nothing changed"), "{stdout}");

        for (source, target) in [
            (None, Some(f.t_url.as_str())),
            (Some(f.s_url.as_str()), None),
        ] {
            let out = f.cli(source, target, "json", &["rollback"], &[]).await;
            assert_blocked_output(&out, "both rollback database URLs are required");
        }
        let table = f
            .cli(None, Some(&f.t_url), "table", &["rollback"], &[])
            .await;
        assert_eq!(table.code, 1);
        assert!(
            format!("{}{}", table.stdout, table.stderr)
                .contains("both rollback database URLs are required")
        );
        let out = f
            .cli(
                Some("not-a-postgres-url"),
                Some(&f.t_url),
                "json",
                &["rollback"],
                &[],
            )
            .await;
        assert_blocked_output(&out, "invalid rollback database URL");
        let help = f
            .cli(None, None, "table", &["rollback", "--help"], &[])
            .await;
        assert_eq!(help.code, 0);
        assert!(help.stdout.contains("Preview only"));
        for args in [
            &["rollback", "--source-url", "postgres://CANARY"][..],
            &["rollback", "--commit", "verify"],
            &["rollback", "postgres://CANARY"][..],
            &["rollback", "verify", "--commit"],
        ] {
            let out = f
                .cli(Some(&f.s_url), Some(&f.t_url), "json", args, &[])
                .await;
            assert_eq!(out.code, 2, "{} {}", out.stdout, out.stderr);
            assert!(!out.stderr.contains("CANARY"));
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        // Accept TCP but never answer PostgreSQL startup. The connect deadline
        // must fire independently of statement_timeout and the HTTP exit map.
        let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "postgres://postgres@{}/postgres",
            stalled.local_addr().unwrap()
        );
        f.blocked_urls(&url, &f.t_url, "cannot connect to rollback database")
            .await;
        let readonly = format!(
            "{}?options=-c%20default_transaction_read_only%3Don",
            f.s_url
        );
        f.blocked_urls(
            &readonly,
            &f.t_url,
            "database is not an authoritative primary",
        )
        .await;
        let api = format!("http://{}", listener.local_addr().expect("listener addr"));
        let missing_file = format!("/nonexistent/CANARY-token-file-{}", std::process::id());
        let out = f
            .cli(
                Some(&f.s_url),
                Some(&f.t_url),
                "json",
                &["rollback"],
                &[
                    ("PREFIXD_API", api.as_str()),
                    ("PREFIXD_TOKEN_FILE", missing_file.as_str()),
                ],
            )
            .await;
        assert_eq!(out.code, 0, "{} {}", out.stdout, out.stderr);
        assert!(
            listener.accept().is_err(),
            "rollback preview opened an HTTP connection"
        );
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_locks_are_checked_on_both_databases() {
    let case = async {
        let f = Fixture::start().await;
        let keys: Vec<i64> = BTreeSet::from([
            fence_lock_key(&controller_owner(EDGE_POP, fixed_uuid(EDGE_TARGET_ID))),
            fence_lock_key(&controller_owner(WEST_POP, fixed_uuid(WEST_TARGET_ID))),
        ])
        .into_iter()
        .collect();
        let nonfirst = keys[1];

        for (url, key, message) in [
            (&f.s_url, LOCK_KEY, "migration or rollback lock busy"),
            (&f.t_url, LOCK_KEY, "migration or rollback lock busy"),
            (&f.s_url, nonfirst, "controller fence held"),
            (&f.t_url, nonfirst, "controller fence held"),
        ] {
            f.reset().await;
            let before = f.snapshot_all().await;
            let mut hold = hold_advisory_lock(url, key).await;
            let out = run_cli(Some(&f.s_url), Some(&f.t_url), "json", &["rollback"], &[]).await;
            assert_blocker(&f.commit(1).await, message);
            sqlx::query("SELECT pg_advisory_unlock($1)")
                .bind(key)
                .execute(&mut hold)
                .await
                .expect("unlock");
            hold.close().await.expect("close lock");
            assert_blocked_output(&out, message);
            assert_eq!(f.snapshot_all().await, before);
        }

        f.reset().await;
        let before = f.snapshot_all().await;
        let mut writer = connect_connection(&f.s_url).await;
        tokio::time::timeout(
            Duration::from_secs(10),
            sqlx::raw_sql("BEGIN; LOCK TABLE public.events IN ROW EXCLUSIVE MODE;")
                .execute(&mut writer),
        )
        .await
        .expect("writer lock timed out")
        .expect("writer lock");
        let out = run_cli(Some(&f.s_url), Some(&f.t_url), "json", &["rollback"], &[]).await;
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut writer)
            .await
            .expect("rollback");
        writer.close().await.expect("close writer");
        assert_blocked_output(&out, "rollback table lock timed out");
        assert_eq!(f.snapshot_all().await, before);

        // A writer that commits while SHARE is waiting must be seen. Use the
        // actual wait graph as the barrier, not elapsed wall time.
        for db in [&f.s, &f.t] {
            f.reset().await;
            let mut writer = db.begin().await.unwrap();
            sqlx::query("DELETE FROM public.operators")
                .execute(&mut *writer)
                .await
                .unwrap();
            let release = async {
                sqlx::raw_sql("SET LOCAL statement_timeout='5s';
            DO $$ BEGIN LOOP
              EXIT WHEN EXISTS (SELECT FROM pg_locks WHERE NOT granted AND relation='public.operators'::regclass
                AND pg_backend_pid()=ANY(pg_blocking_pids(pid)));
            END LOOP; END $$").execute(&mut *writer).await.unwrap();
                writer.commit().await.unwrap();
            };
            let (out, ()) = tokio::join!(
                run_cli(
                    Some(&f.s_url),
                    Some(&f.t_url),
                    "json",
                    &["rollback", "--commit"],
                    &[]
                ),
                release
            );
            assert_blocked_output(&out, "rollback would leave no usable local Admin");
        }
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_schema_migration_binding_and_safelist_refusals() {
    let case = async {
        let f = Fixture::start().await;
        let pair = "unsupported rollback schema; expected source 028 and target 027";
        let layout = "rollback schema layout differs";

        f.reset().await;
        f.blocked_urls(&f.t_url, &f.s_url, pair).await;

        // A newer source, with a pause in force: refused in both modes, and
        // neither database changes.
        f.reset().await;
        let newer = MIGRATIONS
            .iter()
            .find(|(version, _, _)| *version == 29)
            .expect("029 migration");
        apply_migration(&f.s, newer).await;
        sqlx::query(
            "INSERT INTO automation_controls (pop, paused, revision, paused_at, paused_by, reason)
             VALUES ('test-pop', true, 1, now(), 'noc', 'bad detector')
             ON CONFLICT (pop) DO UPDATE SET paused = true, revision = 1, paused_at = now(),
                 paused_by = 'noc', reason = 'bad detector'",
        )
        .execute(&f.s)
        .await
        .expect("pause the newer source");
        let before = f.snapshot_all().await;
        for args in [&["rollback"][..], &["rollback", "--commit"]] {
            let out = f
                .cli(Some(&f.s_url), Some(&f.t_url), "json", args, &[])
                .await;
            assert_blocked_output(&out, pair);
        }
        assert_eq!(f.snapshot_all().await, before);
        sqlx::raw_sql("DROP TABLE automation_controls, automation_paused_events")
            .execute(&f.s)
            .await
            .expect("drop what the baseline restore does not know");

        f.reset().await;
        let before = f.snapshot_all().await;
        let out = f
            .cli(Some(&f.s_url), Some(&f.s_url), "json", &["rollback"], &[])
            .await;
        assert_blocked_output(&out, "migration or rollback lock busy");
        assert_eq!(f.snapshot_all().await, before);

        f.reset().await;
        sqlx::query("UPDATE public.schema_migrations SET applied_at = applied_at + interval '1 second' WHERE version = 10")
        .execute(&f.t)
        .await
        .expect("change stamp");
        f.blocked("migration history differs").await;

        f.reset().await;
        sqlx::query("UPDATE public.schema_migrations SET name = 'drifted' WHERE version = 27")
            .execute(&f.t)
            .await
            .expect("rename migration");
        f.blocked(pair).await;

        f.reset().await;
        sqlx::query("DELETE FROM public.schema_migrations WHERE version = 26")
            .execute(&f.t)
            .await
            .expect("delete migration");
        f.blocked(pair).await;

        f.reset().await;
        sqlx::query("ALTER TABLE public.mitigations ADD COLUMN unban_hold_until TIMESTAMPTZ")
            .execute(&f.t)
            .await
            .expect("stray target column");
        f.blocked(layout).await;

        f.reset().await;
        sqlx::query("ALTER TABLE public.operators DROP CONSTRAINT operators_role_known")
            .execute(&f.t)
            .await
            .expect("drop target constraint");
        f.blocked(layout).await;

        f.reset().await;
        sqlx::query(
            "ALTER TABLE public.mitigations DROP CONSTRAINT mitigations_deferred_unban_all_or_none",
        )
        .execute(&f.s)
        .await
        .expect("drop source constraint");
        f.blocked(layout).await;

        f.reset().await;
        sqlx::query("DELETE FROM public.speaker_pop_bindings")
            .execute(&f.t)
            .await
            .expect("clear bindings");
        for (pop, target) in [(EDGE_POP, WEST_TARGET_ID), (WEST_POP, EDGE_TARGET_ID)] {
            sqlx::query(
                "INSERT INTO public.speaker_pop_bindings (pop, target_id, created_at) \
             VALUES ($1, $2, $3)",
            )
            .bind(pop)
            .bind(fixed_uuid(target))
            .bind(fixed_time(BASELINE_TIME).to_sqlx())
            .execute(&f.t)
            .await
            .expect("swapped binding");
        }
        f.blocked("speaker bindings differ").await;

        for sql in [
            "ALTER TABLE public.operators ALTER COLUMN role DROP DEFAULT",
            "CREATE UNIQUE INDEX unexpected_key ON public.operators(created_at)",
            "ALTER TABLE public.events ALTER COLUMN source DROP NOT NULL",
            "ALTER TABLE public.mitigations ALTER COLUMN reason TYPE varchar",
            "DROP INDEX public.idx_mitigations_active_scope",
            "ALTER TABLE public.safelist DROP CONSTRAINT safelist_pkey",
            "CREATE TRIGGER unexpected BEFORE UPDATE ON public.mitigations FOR EACH ROW EXECUTE FUNCTION public.preserve_speaker_target_identity()",
        ] {
            f.reset().await;
            sqlx::query(sql).execute(&f.t).await.unwrap();
            f.blocked(layout).await;
        }
        for db in [&f.s, &f.t] {
            f.reset().await;
            sqlx::query("INSERT INTO public.speaker_targets(target_id,backend,endpoint,routing_namespace) VALUES(gen_random_uuid(),'rustbgpd','192.0.2.3:50053','GLOBAL')").execute(db).await.unwrap();
            f.blocked("speaker bindings differ").await;
            f.reset().await;
            for sql in [
                "ALTER TABLE public.operators ENABLE ROW LEVEL SECURITY",
                "ALTER TABLE public.speaker_pop_bindings ENABLE ROW LEVEL SECURITY",
            ] {
                sqlx::query(sql).execute(db).await.unwrap();
                f.blocked(
                    "rollback requires complete database visibility and target sequence ownership",
                )
                .await;
                f.reset().await;
            }
            sqlx::query("DELETE FROM public.speaker_pop_bindings WHERE pop='west'")
                .execute(db)
                .await
                .unwrap();
            f.blocked("speaker bindings differ").await;
        }
        f.reset().await;
        sqlx::query("INSERT INTO public.audit_log(audit_id,timestamp,actor_type,actor_id,action,target_type,target_id,details_json)
        VALUES (gen_random_uuid(),now(),'system','prefixdctl','rollback.apply','rollback','damaged','CANARY-receipt')")
        .execute(&f.t).await.unwrap();
        let invalid = f.blocked("rollback receipt missing or invalid").await;
        assert!(!invalid.to_string().contains("CANARY"));
        for (pool, prefix) in [(&f.t, "198.51.100.0/24"), (&f.s, "203.0.113.0/24")] {
            f.reset().await;
            sqlx::query(
            "INSERT INTO public.safelist (prefix, added_at, added_by, reason) VALUES ($1, $2, 'fixture', 'block')",
        )
        .bind(prefix)
        .bind(fixed_time(BASELINE_TIME).to_sqlx())
        .execute(pool)
        .await
        .expect("safelist entry");
            f.blocked("safelist differs").await;
        }

        f.reset().await;
        sqlx::query(
        "INSERT INTO public.audit_log \
         (audit_id, timestamp, schema_version, actor_type, actor_id, action, details_json) \
         VALUES ('88888888-8888-4888-8888-888888888888', $1, 1, 'system', 'source-only', 'event', '{}')",
    )
    .bind(fixed_time("2026-06-01T00:00:00Z").to_sqlx())
    .execute(&f.s)
    .await
    .expect("older clone activity");
        f.preview(0).await;
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_requires_complete_visibility_and_sequence_ownership() {
    let case = async {
        let f = Fixture::start().await;
        f.reset().await;
        for pool in [&f.s, &f.t] {
            sqlx::raw_sql(
                "CREATE ROLE rollback_limited LOGIN PASSWORD 'rollback-limited-password'; \
             GRANT CONNECT ON DATABASE postgres TO rollback_limited; \
             GRANT USAGE ON SCHEMA public, tower_sessions TO rollback_limited; \
             GRANT SELECT ON ALL TABLES IN SCHEMA public TO rollback_limited; \
             GRANT SELECT ON ALL TABLES IN SCHEMA tower_sessions TO rollback_limited;",
            )
            .execute(pool)
            .await
            .expect("limited role");
        }
        let source = with_credentials(&f.s_url, "rollback_limited", "rollback-limited-password");
        let target = with_credentials(&f.t_url, "rollback_limited", "rollback-limited-password");
        f.blocked_urls(
            &source,
            &target,
            "rollback requires complete database visibility and target sequence ownership",
        )
        .await;
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_uses_real_migrations_and_resets_baseline() {
    let case = async {
        let f = Fixture::start().await;
        for (pool, count) in [(&f.s, 28usize), (&f.t, 27usize)] {
            let rows: Vec<(i32, String)> = sqlx::query_as(
                "SELECT version, name FROM public.schema_migrations ORDER BY version",
            )
            .fetch_all(pool)
            .await
            .expect("migrations");
            let expected: Vec<(i32, String)> = MIGRATIONS[..count]
                .iter()
                .map(|(version, name, _)| (*version, (*name).to_string()))
                .collect();
            assert_eq!(rows, expected);
        }
        let column = |pool: PgPool| async move {
            sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'public.mitigations'::regclass \
             AND attname = 'unban_hold_until' AND NOT attisdropped)",
        )
        .fetch_one(&pool)
        .await
        .expect("column")
        };
        assert!(column(f.s.clone()).await);
        assert!(!column(f.t.clone()).await);

        let before = f.snapshot_all().await;
        assert_eq!(
            before.0.sequences,
            vec![
                ("public.oidc_sign_in_order".to_string(), 1, false),
                ("public.scrubber_admission_revision".to_string(), 1, false),
            ]
        );
        assert_eq!(before.0.sequences, before.1.sequences);
        f.preview(0).await;
        sqlx::query("ALTER TABLE public.operators ADD COLUMN stray_column TEXT")
            .execute(&f.t)
            .await
            .expect("stray column");
        f.reset().await;
        assert_eq!(f.snapshot_all().await, before);
        f.preview(0).await;
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_canaries_never_reach_output() {
    let case = async {
        let f = Fixture::start().await;
        f.reset().await;
        seed_canaries(&f).await;
        let json = f.preview(0).await;
        assert_eq!(
            json["times"]["target_latest_activity"],
            "2026-01-01T00:00:00.000000Z"
        );
        assert_eq!(json["blockers"], serde_json::json!([]));
        let (code, stdout, stderr) = f.preview_table().await;
        assert_eq!(code, 0, "{stdout}{stderr}");
        let mut canaries = vec![
            CANARY_TOKEN_HASH.to_string(),
            hex::encode(CANARY_TOKEN_HASH.as_bytes()),
            CANARY_ENDPOINT.to_string(),
            "CANARY-IDENTITY-issuer-subject".to_string(),
            "CANARY-LOGIN-pkce-verifier-nonce".to_string(),
            "CANARY-SESSION-bytes-0123456789".to_string(),
            "CANARY-AUDIT-details-actor-reason".to_string(),
            CANARY_REASON.to_string(),
            "CANARY-rule-body".into(),
            ADMIN_PASSWORD_HASH.to_owned(),
        ];
        let serialized = serde_json::to_string(&json).expect("serialize preview");
        let applied = f.commit(0).await.to_string();
        let receipt: String = sqlx::query_scalar(
            "SELECT details_json FROM public.audit_log WHERE action='rollback.apply'",
        )
        .fetch_one(&f.t)
        .await
        .unwrap();
        for canary in canaries.drain(..) {
            assert!(!applied.contains(&canary) && !receipt.contains(&canary));
            assert!(!stdout.contains(&canary), "table leaked {canary}: {stdout}");
            assert!(!stderr.contains(&canary), "table leaked {canary}: {stderr}");
            assert!(
                !serialized.contains(&canary),
                "JSON leaked {canary}: {json}"
            );
        }

        f.reset().await;
        let invalid = "CANARY-INVALID-URL-value";
        let out = f
            .cli(
                Some(&format!("mysql://{invalid}")),
                Some(&f.t_url),
                "json",
                &["rollback"],
                &[],
            )
            .await;
        assert_blocked_output(&out, "invalid rollback database URL");
        assert!(!out.stdout.contains(invalid) && !out.stderr.contains(invalid));

        let database = "CANARY_SQL_DATABASE_NAME";
        let out = f
            .cli(
                Some(&with_database(&f.s_url, database)),
                Some(&f.t_url),
                "json",
                &["rollback"],
                &[],
            )
            .await;
        assert_blocked_output(&out, "cannot connect to rollback database");
        assert!(!out.stdout.contains(database) && !out.stderr.contains(database));

        let password = "CANARY-URL-PASSWORD-value";
        let out = f
            .cli(
                Some(&with_credentials(&f.s_url, "postgres", password)),
                Some(&f.t_url),
                "json",
                &["rollback"],
                &[],
            )
            .await;
        assert_blocked_output(&out, "cannot connect to rollback database");
        assert!(!out.stdout.contains(password) && !out.stderr.contains(password));

        f.reset().await;
        let verifier = "CANARY-VERIFIER-password-hash-value";
        let hash = format!("$argon2id$v=19$m=19456,t=2,p=1$salt${verifier}");
        for pool in [&f.s, &f.t] {
            sqlx::query(
            "INSERT INTO public.operators (operator_id, username, password_hash, role, created_at) \
             VALUES ('99999999-9999-4999-8999-999999999999', 'bad-hash', $1, 'operator', $2)",
        )
        .bind(&hash)
        .bind(fixed_time(BASELINE_TIME).to_sqlx())
        .execute(pool)
        .await
        .expect("malformed verifier");
        }
        let out = f
            .cli(Some(&f.s_url), Some(&f.t_url), "json", &["rollback"], &[])
            .await;
        let json = assert_blocked_output(&out, "unsupported local password verifier");
        assert!(!out.stdout.contains(verifier) && !out.stderr.contains(verifier));
        assert!(!json.to_string().contains(verifier));
        let table = f
            .cli(Some(&f.s_url), Some(&f.t_url), "table", &["rollback"], &[])
            .await;
        assert_eq!(table.code, 1);
        assert!(!table.stdout.contains(verifier) && !table.stderr.contains(verifier));
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_apply_access() {
    tokio::time::timeout(Duration::from_secs(240), async {
        access::apply_cases(&Fixture::start().await).await;
    })
    .await
    .expect("access deadline");
}

#[tokio::test]
async fn rollback_access_module_cases() {
    let case = async {
        let f = Fixture::start().await;
        f.reset().await;
        access::cases(&f).await;
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_requires_complete_application_schema() {
    let case = async {
        let f = Fixture::start().await;
        let layout = "rollback schema layout differs";
        for (pool, sql) in [
            (
                &f.s,
                "ALTER TABLE public.signal_groups DROP COLUMN source_count",
            ),
            (
                &f.t,
                "ALTER TABLE public.signal_group_events ALTER COLUMN source_weight DROP DEFAULT",
            ),
            (
                &f.s,
                "CREATE OR REPLACE TRIGGER speaker_target_identity_immutable
                BEFORE UPDATE ON public.speaker_targets FOR EACH ROW WHEN (false)
                EXECUTE FUNCTION public.preserve_speaker_target_identity()",
            ),
            (
                &f.t,
                "CREATE OR REPLACE TRIGGER withdrawal_target_immutable
                BEFORE UPDATE OF target_id ON public.withdrawal_requests FOR EACH ROW WHEN (false)
                EXECUTE FUNCTION public.preserve_withdrawal_target()",
            ),
            (&f.t, "DROP INDEX public.idx_corr_signals_dims"),
            (&f.s, "DROP TABLE public.flowspec_announcements"),
            (&f.t, "DROP TABLE public.config_snapshots"),
        ] {
            sqlx::query(sql).execute(pool).await.unwrap();
            f.blocked(layout).await;
            f.reset().await;
        }
        for db in [&f.s, &f.t] {
            sqlx::query("DROP TABLE public.corroborating_signals")
                .execute(db)
                .await
                .unwrap();
        }
        f.blocked(layout).await;
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_diversion_snapshots() {
    tokio::time::timeout(Duration::from_secs(240), async {
        let f = Fixture::start().await;
        routes::diversion_snapshots(&f).await;
    })
    .await
    .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_live_admission() {
    tokio::time::timeout(Duration::from_secs(240), async {
        let f = Fixture::start().await;
        routes::live_admission(&f).await;
    })
    .await
    .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_acknowledgments() {
    tokio::time::timeout(Duration::from_secs(240), async {
        let f = Fixture::start().await;
        routes::acknowledgments(&f).await;
    })
    .await
    .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_finished_history() {
    tokio::time::timeout(Duration::from_secs(240), async {
        let f = Fixture::start().await;
        routes::finished_history(&f).await;
    })
    .await
    .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_routes_module_cases() {
    let case = async {
        let f = Fixture::start().await;
        f.reset().await;
        routes::cases(&f).await;
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
async fn rollback_apply_routes() {
    tokio::time::timeout(Duration::from_secs(240), async {
        routes::apply_cases(&Fixture::start().await).await;
    })
    .await
    .expect("route deadline");
}

#[tokio::test]
async fn rollback_restored_alert_ownership() {
    let case = async {
        let f = Fixture::restore(true).await;
        routes::warnings(&f).await;
        let applied = f.commit(0).await;
        let warnings = &applied["may_be_withdrawn_early"];
        let expected: BTreeSet<_> = [1302, 1303, 1305]
            .map(Uuid::from_u128)
            .into_iter()
            .collect();
        let details: String = sqlx::query_scalar(
            "SELECT details_json FROM public.audit_log WHERE action='rollback.apply'",
        )
        .fetch_one(&f.t)
        .await
        .unwrap();
        let receipt: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(
            receipt["may_be_withdrawn_early"],
            serde_json::json!(expected)
        );
        for report in [f.commit(0).await, f.verify(0).await] {
            assert_eq!(&report["may_be_withdrawn_early"], warnings);
            assert_eq!(report["receipt_id"], applied["receipt_id"]);
        }
        sqlx::query("UPDATE public.events SET source='fastnetmon' WHERE event_id=(SELECT last_event_id FROM public.mitigations WHERE mitigation_id=$1)")
            .bind(Uuid::from_u128(1302)).execute(&f.t).await.unwrap();
        assert_blocker(&f.commit(1).await, "rollback state differs from receipt");
    };
    tokio::time::timeout(Duration::from_secs(240), case)
        .await
        .expect("rollback fixture deadline");
}

#[tokio::test]
#[ignore = "requires v0.29.1 binary from scripts/test-rollback-old.sh"]
async fn rollback_old() {
    tokio::time::timeout(Duration::from_secs(300), old::cases())
        .await
        .expect("old controller deadline");
}
