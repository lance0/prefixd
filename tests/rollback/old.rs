//! Exercise the actual v0.29.1 controller against a rollback-prepared target:
//! real old-tag migrations and dump/restore, old expiry and reconciliation,
//! old session/token/API behavior, and the old authenticated audit reader.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use argon2::PasswordHasher;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use prefixd::db::migrate::MIGRATIONS;
use prefixd::domain::{Mitigation, MitigationStatus, WithdrawalRequest, controller_owner};
use prefixd::fence::fence_lock_key;
use prefixd::scrubber::DiversionStatus;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgPool};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::Fixture;
use super::routes;

const OLD_BINARY_ENV: &str = "PREFIXD_ROLLBACK_OLD_BIN";
const MOCK_TARGET_ID: Uuid = Uuid::from_u128(0xaaaa_0000_0000_4000_8000_0000_0000_0001);
const ADMIN_PLAINTEXT: &str = "correct horse battery";
const OLD_ROTATED_PASSWORD: &str = "old-rollback-password";
const NEW_ROTATED_PASSWORD: &str = "new-rollback-password";
const RECEIPT_CANARY: &str = "CANARY-OLD-ROLLBACK-receipt-reason";
const OLD_DUMP: &str = "/tmp/prefixd-rollback-old-tag.dump";

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn now() -> Timestamp {
    Timestamp::from_microsecond(Timestamp::now().as_microsecond()).expect("valid timestamp")
}

fn parse_instant(value: &Value) -> Timestamp {
    let text = value
        .as_str()
        .unwrap_or_else(|| panic!("expected RFC3339 time string, got {value}"));
    text.parse()
        .unwrap_or_else(|error| panic!("invalid RFC3339 time {text}: {error}"))
}

fn assert_digest(value: &Value, label: &str) {
    let text = value
        .as_str()
        .unwrap_or_else(|| panic!("{label} is not a string: {value}"));
    assert!(
        text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "{label} is not a lowercase SHA-256 digest: {text}"
    );
}

fn assert_blocker_message(json: &Value, message: &str) {
    let blockers = json["blockers"]
        .as_array()
        .unwrap_or_else(|| panic!("no blocker array: {json}"));
    assert!(
        blockers.iter().any(|blocker| {
            blocker["message"]
                .as_str()
                .is_some_and(|found| found == message || found.starts_with(message))
        }),
        "missing blocker {message:?}: {blockers:?}"
    );
}

#[derive(sqlx::FromRow)]
struct MitigationState {
    mitigation_id: Uuid,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    created_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    expires_at: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    updated_at: Timestamp,
    status: String,
    #[sqlx(try_from = "prefixd::time::NullableColumn")]
    withdrawn_at: Option<Timestamp>,
    reason: Option<String>,
}

async fn mitigation_state(pool: &PgPool, mitigation_id: Uuid) -> MitigationState {
    sqlx::query_as(
        "SELECT mitigation_id, created_at, expires_at, updated_at, status, withdrawn_at, reason \
         FROM public.mitigations WHERE mitigation_id = $1",
    )
    .bind(mitigation_id)
    .fetch_one(pool)
    .await
    .expect("read mitigation state")
}

async fn all_mitigation_states(pool: &PgPool) -> BTreeMap<Uuid, MitigationState> {
    let rows: Vec<MitigationState> = sqlx::query_as(
        "SELECT mitigation_id, created_at, expires_at, updated_at, status, withdrawn_at, reason \
         FROM public.mitigations ORDER BY mitigation_id",
    )
    .fetch_all(pool)
    .await
    .expect("read mitigation states");
    rows.into_iter()
        .map(|row| (row.mitigation_id, row))
        .collect()
}

#[derive(sqlx::FromRow)]
struct WithdrawalState {
    operation_id: Uuid,
    terminal_status: String,
    actor_type: String,
    actor: String,
    reason: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    mitigation_updated_at: Timestamp,
    #[sqlx(try_from = "prefixd::time::NullableColumn")]
    completed_at: Option<Timestamp>,
}

async fn withdrawal_states(pool: &PgPool, mitigation_id: Uuid) -> Vec<WithdrawalState> {
    sqlx::query_as(
        "SELECT operation_id, terminal_status, actor_type, actor, reason, \
                mitigation_updated_at, completed_at \
         FROM public.withdrawal_requests WHERE mitigation_id = $1 ORDER BY operation_id",
    )
    .bind(mitigation_id)
    .fetch_all(pool)
    .await
    .expect("read withdrawals")
}

#[derive(sqlx::FromRow)]
struct AuditState {
    actor_type: String,
    actor_id: Option<String>,
    action: String,
    details_json: String,
}

async fn mitigation_audits(pool: &PgPool, mitigation_id: Uuid) -> Vec<AuditState> {
    sqlx::query_as(
        "SELECT actor_type, actor_id, action, details_json FROM public.audit_log \
         WHERE target_type = 'mitigation' AND target_id = $1 ORDER BY timestamp, audit_id",
    )
    .bind(mitigation_id.to_string())
    .fetch_all(pool)
    .await
    .expect("read mitigation audits")
}

async fn receipt_details(pool: &PgPool, receipt_id: &str) -> Value {
    let id = Uuid::parse_str(receipt_id).expect("receipt UUID");
    let details_json: String =
        sqlx::query_scalar("SELECT details_json FROM public.audit_log WHERE audit_id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read receipt details");
    serde_json::from_str(&details_json).expect("receipt details JSON")
}

fn assert_receipt_details(details: &Value, commit: &Value, forbidden: &[&str]) {
    assert_eq!(details["version"], 1, "{details}");
    assert_eq!(details["source_version"], 28, "{details}");
    assert_eq!(details["target_version"], 27, "{details}");
    let comparison = parse_instant(&details["comparison_time"]);
    let transaction = parse_instant(&details["transaction_time"]);
    assert_eq!(
        parse_instant(&commit["times"]["comparison"]),
        comparison,
        "comparison time"
    );
    assert_eq!(
        parse_instant(&commit["times"]["target_transaction"]),
        transaction,
        "transaction time"
    );
    assert_eq!(details["counts"], commit["counts"], "receipt counts");
    assert_eq!(
        details["sequence_floors"], commit["sequence_floors"],
        "sequence floors"
    );
    let latest = &details["latest_forced_deadline"];
    let latest_time = if latest.is_null() {
        assert!(
            commit["times"]["latest_forced_deadline"].is_null(),
            "{commit}"
        );
        None
    } else {
        let parsed = parse_instant(latest);
        assert_eq!(
            parse_instant(&commit["times"]["latest_forced_deadline"]),
            parsed,
            "latest forced deadline"
        );
        assert!(
            parsed < transaction,
            "latest forced deadline must be past the target transaction time"
        );
        Some(parsed)
    };
    let deadlines = details["deadlines"]
        .as_object()
        .unwrap_or_else(|| panic!("deadlines is not an object: {details}"));
    let forced = details["counts"]["forced"].as_u64().expect("forced count");
    let shortened = details["counts"]["shortened"]
        .as_u64()
        .expect("shortened count");
    assert_eq!(deadlines.len() as u64, forced + shortened, "{details}");
    let mut forced_latest = None;
    for (id, value) in deadlines {
        let deadline = parse_instant(value);
        assert_ne!(
            deadline, comparison,
            "deadline equals comparison time for {id}"
        );
        if deadline < comparison {
            forced_latest = forced_latest.max(Some(deadline));
        }
    }
    assert_eq!(forced_latest, latest_time, "latest forced deadline");
    let pending = details["pending_operations"]
        .as_object()
        .unwrap_or_else(|| panic!("pending_operations is not an object: {details}"));
    assert_eq!(
        pending.len() as u64,
        details["counts"]["pending"]
            .as_u64()
            .expect("pending count"),
        "{details}"
    );
    for (mitigation_id, value) in pending {
        Uuid::parse_str(mitigation_id).expect("pending mitigation UUID");
        let deadline = deadlines
            .get(mitigation_id)
            .unwrap_or_else(|| panic!("pending mitigation {mitigation_id} has no deadline"));
        assert!(
            parse_instant(deadline) < comparison,
            "pending mitigation {mitigation_id} is not forced"
        );
        Uuid::parse_str(value.as_str().expect("operation UUID")).expect("pending operation UUID");
    }
    let warnings = details["may_be_withdrawn_early"]
        .as_array()
        .unwrap_or_else(|| panic!("warning set is not an array: {details}"));
    assert_eq!(
        warnings.len(),
        commit["may_be_withdrawn_early"]
            .as_array()
            .expect("commit warning array")
            .len(),
        "warning count"
    );
    for key in [
        "source_fingerprint",
        "target_before",
        "target_after",
        "access_after",
        "routes_after",
        "checksum",
    ] {
        assert_digest(&details[key], key);
    }
    assert_ne!(
        details["target_before"], details["target_after"],
        "receipt target fingerprints"
    );
    let text = details.to_string();
    for value in forbidden {
        assert!(
            !text.contains(value),
            "receipt details leaked forbidden value"
        );
    }
}

fn assert_receipt_entry(entry: &Value, receipt_id: &str, details: &Value) {
    assert_eq!(entry["audit_id"], receipt_id);
    assert_eq!(entry["schema_version"], 1);
    assert_eq!(entry["actor_type"], "system");
    assert_eq!(entry["actor_id"], "prefixdctl");
    assert_eq!(entry["action"], "rollback.apply");
    assert_eq!(entry["target_type"], "rollback");
    let target = entry["target_id"]
        .as_str()
        .unwrap_or_else(|| panic!("receipt target id missing: {entry}"));
    let digest = target.strip_prefix("v1:").expect("versioned target id");
    assert_digest(&Value::String(digest.to_owned()), "target_id");
    assert_eq!(
        parse_instant(&entry["timestamp"]),
        parse_instant(&details["transaction_time"]),
        "receipt audit timestamp"
    );
    assert_eq!(entry["details"], *details, "old audit reader details");
}

fn old_binary() -> PathBuf {
    let path = std::env::var_os(OLD_BINARY_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            panic!(
                "{OLD_BINARY_ENV} is not set; build and select v0.29.1 with scripts/test-rollback-old.sh"
            )
        });
    assert!(
        path.is_file(),
        "{} is not a file; run scripts/test-rollback-old.sh",
        path.display()
    );
    path
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local address").port()
}

fn write_config(dir: &Path, listen: u16) {
    let prefixd = format!(
        r#"pop: edge
mode: enforced
http:
  listen: "127.0.0.1:{listen}"
  auth:
    mode: credentials
  secure_cookies: false
bgp:
  mode: mock
  gobgp_grpc: "localhost:50051"
  local_asn: 64500
  router_id: "192.0.2.1"
  neighbors: []
guardrails:
  require_ttl: true
  dst_prefix_minlen: 32
  dst_prefix_maxlen: 32
  max_ports: 8
  allow_src_prefix_match: false
quotas:
  max_active_per_customer: 100
  max_active_per_pop: 500
  max_active_global: 1000
  max_new_per_minute: 60
timers:
  default_ttl_seconds: 120
  min_ttl_seconds: 30
  max_ttl_seconds: 1800
  reconciliation_interval_seconds: 1
storage:
  connection_string: "postgres://rollback:rollback@127.0.0.1/prefixd"
observability:
  log_format: json
  log_level: info
shutdown:
  drain_timeout_seconds: 0
"#
    );
    std::fs::write(dir.join("prefixd.yaml"), prefixd).expect("write prefixd.yaml");
    std::fs::write(
        dir.join("inventory.yaml"),
        r#"customers:
  - customer_id: cust_rollback
    name: "Rollback fixture"
    prefixes:
      - "203.0.113.0/24"
    services: []
"#,
    )
    .expect("write inventory.yaml");
    std::fs::write(
        dir.join("playbooks.yaml"),
        r#"playbooks:
  - name: udp_flood
    match:
      vector: udp_flood
      require_top_ports: false
    steps:
      - action: discard
        ttl_seconds: 120
"#,
    )
    .expect("write playbooks.yaml");
}

struct OldProcess {
    child: Option<Child>,
    logs: Arc<Mutex<Vec<String>>>,
    log_rx: watch::Receiver<u64>,
    stdout: Option<JoinHandle<()>>,
    stderr: Option<JoinHandle<()>>,
    base: String,
    client: reqwest::Client,
    _config: tempfile::TempDir,
}

#[derive(Debug)]
enum OldStartup {
    Started,
    Exited(Option<std::process::ExitStatus>),
    TimedOut,
}

impl OldProcess {
    async fn start(database_url: &str) -> Self {
        for attempt in 1..=5 {
            let port = free_port();
            let config = tempfile::tempdir().expect("temp config directory");
            write_config(config.path(), port);
            let mut process = Self::spawn(database_url, port, config);
            let mut receiver = process.log_rx.clone();
            let outcome = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    if process
                        .logs()
                        .iter()
                        .any(|line| line.contains("HTTP server starting"))
                    {
                        break OldStartup::Started;
                    }
                    if let Some(child) = process.child.as_mut()
                        && let Ok(Some(status)) = child.try_wait()
                    {
                        break OldStartup::Exited(Some(status));
                    }
                    if receiver.changed().await.is_err() {
                        break OldStartup::Exited(None);
                    }
                }
            })
            .await
            .unwrap_or(OldStartup::TimedOut);
            let reason = match &outcome {
                OldStartup::Started => unreachable!(),
                OldStartup::Exited(status) => format!("exited: {status:?}"),
                OldStartup::TimedOut => "timed out".to_owned(),
            };
            match outcome {
                OldStartup::Started => return process,
                _ => {
                    process.stop().await;
                    let logs = process.logs_text();
                    if logs.contains("Address already in use") && attempt < 5 {
                        continue;
                    }
                    panic!(
                        "v0.29.1 prefixd did not start on port {port} \
                         (attempt {attempt}, {reason}):\n{logs}"
                    );
                }
            }
        }
        unreachable!("the old controller start retried five times");
    }

    fn spawn(database_url: &str, port: u16, config: tempfile::TempDir) -> Self {
        let mut command = Command::new(old_binary());
        command
            .arg("--config")
            .arg(config.path())
            .env("DATABASE_URL", database_url)
            .env_remove("RUST_LOG")
            .env_remove("PREFIXD_API")
            .env_remove("PREFIXD_API_TOKEN")
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .env_remove("PREFIXD_ROLLBACK_SOURCE_URL")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().expect("start v0.29.1 prefixd");
        let stdout = child.stdout.take().expect("stdout pipe");
        let stderr = child.stderr.take().expect("stderr pipe");
        let logs = Arc::new(Mutex::new(Vec::new()));
        let (log_tx, log_rx) = watch::channel(0u64);
        let stdout_logs = logs.clone();
        let stdout_tx = log_tx.clone();
        let stdout_task = tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                stdout_logs.lock().unwrap().push(line);
                stdout_tx.send_modify(|value| *value = value.wrapping_add(1));
            }
        });
        let stderr_logs = logs.clone();
        let stderr_task = tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                stderr_logs.lock().unwrap().push(format!("stderr: {line}"));
                log_tx.send_modify(|value| *value = value.wrapping_add(1));
            }
        });
        Self {
            child: Some(child),
            logs,
            log_rx,
            stdout: Some(stdout_task),
            stderr: Some(stderr_task),
            base: format!("http://127.0.0.1:{port}"),
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("HTTP client"),
            _config: config,
        }
    }

    fn logs(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }

    fn logs_text(&self) -> String {
        self.logs.lock().unwrap().join("\n")
    }

    async fn wait_log(&self, needles: &[&str]) -> String {
        let wanted: Vec<String> = needles.iter().map(|needle| (*needle).to_owned()).collect();
        let mut receiver = self.log_rx.clone();
        let found = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let line = {
                    let logs = self.logs.lock().unwrap();
                    logs.iter()
                        .find(|line| wanted.iter().all(|needle| line.contains(needle.as_str())))
                        .cloned()
                };
                if let Some(line) = line {
                    return Some(line);
                }
                if receiver.changed().await.is_err() {
                    return None;
                }
            }
        })
        .await;
        match found {
            Ok(Some(line)) => line,
            _ => panic!(
                "v0.29.1 prefixd did not log {needles:?}; logs:\n{}",
                self.logs_text()
            ),
        }
    }

    async fn wait_ready(&self) {
        self.wait_log(&["HTTP server starting"]).await;
    }

    async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
        }
        if let Some(task) = self.stdout.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        if let Some(task) = self.stderr.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }

    async fn get_status(
        &self,
        path: &str,
        cookie: Option<&str>,
        token: Option<&str>,
    ) -> (reqwest::StatusCode, String) {
        let base = &self.base;
        let mut request = self.client.get(format!("{base}{path}"));
        if let Some(cookie) = cookie {
            request = request.header(reqwest::header::COOKIE, cookie);
        }
        if let Some(token) = token {
            request = request.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = request.send().await.expect("v0.29.1 GET");
        let status = response.status();
        let body = response.text().await.expect("v0.29.1 response body");
        (status, body)
    }

    async fn login_response(
        &self,
        username: &str,
        password: &str,
    ) -> (reqwest::StatusCode, Option<String>, String) {
        let base = &self.base;
        let response = self
            .client
            .post(format!("{base}/v1/auth/login"))
            .json(&json!({"username": username, "password": password}))
            .send()
            .await
            .expect("v0.29.1 login");
        let status = response.status();
        let cookie = response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|raw| {
                raw.split(';')
                    .next()
                    .filter(|pair| pair.starts_with("id="))
                    .map(str::to_owned)
            });
        let body = response.text().await.expect("login response body");
        (status, cookie, body)
    }

    async fn login_ok(&self, username: &str, password: &str) -> String {
        let (status, cookie, body) = self.login_response(username, password).await;
        assert_eq!(
            status,
            reqwest::StatusCode::OK,
            "login {username} failed: {body}"
        );
        cookie.unwrap_or_else(|| panic!("login {username} set no session cookie"))
    }

    async fn logout(&self, cookie: &str) {
        let base = &self.base;
        let response = self
            .client
            .post(format!("{base}/v1/auth/logout"))
            .header(reqwest::header::COOKIE, cookie)
            .send()
            .await
            .expect("v0.29.1 logout");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let _ = response.bytes().await;
    }
}

async fn insert_operator(
    pool: &PgPool,
    operator_id: Uuid,
    username: &str,
    role: &str,
    password_hash: &str,
) {
    sqlx::query(
        "INSERT INTO public.operators (operator_id, username, password_hash, role, created_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(operator_id)
    .bind(username)
    .bind(password_hash)
    .bind(role)
    .bind(super::fixed_time("2026-01-01T00:00:00Z").to_sqlx())
    .execute(pool)
    .await
    .expect("insert operator");
}

async fn insert_token(
    pool: &PgPool,
    token_id: Uuid,
    name: &str,
    hash: &[u8],
    revoked_at: Option<Timestamp>,
    revoked_by: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO public.api_tokens \
         (token_id, name, token_hash, scope, created_at, created_by, revoked_at, revoked_by) \
         VALUES ($1, $2, $3, 'operator', $4, 'fixture', $5, $6)",
    )
    .bind(token_id)
    .bind(name)
    .bind(hash)
    .bind(super::fixed_time("2026-01-01T00:00:00Z").to_sqlx())
    .bind(revoked_at.map(ToSqlx::to_sqlx))
    .bind(revoked_by)
    .execute(pool)
    .await
    .expect("insert token");
}

fn token_secret(byte: u8) -> (String, Vec<u8>) {
    let encoded = URL_SAFE_NO_PAD.encode([byte; 32]);
    let secret = format!("prefixd_{encoded}");
    let hash = Sha256::digest(secret.as_bytes()).to_vec();
    (secret, hash)
}

fn withdrawal_for(
    row: &Mitigation,
    target: Uuid,
    operation: Uuid,
    requested_at: Timestamp,
    completed_at: Option<Timestamp>,
) -> WithdrawalRequest {
    let mut request = WithdrawalRequest::new(
        row,
        false,
        "operator",
        "alice",
        "operator drained".into(),
        true,
    )
    .expect("withdrawal request");
    request.operation_id = operation;
    request.target_id = Some(target);
    request.requested_at = requested_at;
    request.completed_at = completed_at;
    request
}

async fn insert_admin(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO public.operators (operator_id, username, password_hash, role, created_at) \
         VALUES ($1, $2, $3, 'admin', $4)",
    )
    .bind(super::fixed_uuid(super::ADMIN_ID))
    .bind(super::ADMIN_USERNAME)
    .bind(super::ADMIN_PASSWORD_HASH)
    .bind(super::fixed_time(super::BASELINE_TIME).to_sqlx())
    .execute(pool)
    .await
    .expect("seed admin");
}

async fn install_mock_pair(f: &Fixture) {
    for pool in [&f.s, &f.t] {
        sqlx::query("DELETE FROM public.speaker_pop_bindings")
            .execute(pool)
            .await
            .expect("clear bindings");
        sqlx::query("DELETE FROM public.speaker_targets")
            .execute(pool)
            .await
            .expect("clear targets");
        sqlx::query(
            "INSERT INTO public.speaker_targets \
             (target_id, backend, endpoint, routing_namespace, created_at) \
             VALUES ($1, 'mock', 'in-process', 'GLOBAL', $2)",
        )
        .bind(MOCK_TARGET_ID)
        .bind(super::fixed_time(super::BASELINE_TIME).to_sqlx())
        .execute(pool)
        .await
        .expect("insert mock target");
        sqlx::query(
            "INSERT INTO public.speaker_pop_bindings (pop, target_id, created_at) \
             VALUES ($1, $2, $3)",
        )
        .bind(super::EDGE_POP)
        .bind(MOCK_TARGET_ID)
        .bind(super::fixed_time(super::BASELINE_TIME).to_sqlx())
        .execute(pool)
        .await
        .expect("bind mock target");
    }
}

async fn wait_fence_released(url: &str, pop: &str, target: Uuid) {
    let key = fence_lock_key(&controller_owner(pop, target));
    let mut connection = super::connect_connection(url).await;
    tokio::time::timeout(
        Duration::from_secs(15),
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(key)
            .execute(&mut connection),
    )
    .await
    .expect("old controller did not release its fence")
    .expect("take released fence");
    connection.close().await.expect("close probe connection");
}

async fn verify_with_old_controller(f: &Fixture) -> Value {
    let output = super::run_cli(
        Some(&f.s_url),
        Some(&f.t_url),
        "json",
        &["rollback", "verify"],
        &[],
    )
    .await;
    assert_eq!(
        output.code, 0,
        "verify stdout: {} stderr: {}",
        output.stdout, output.stderr
    );
    let verify: Value = serde_json::from_str(output.stdout.trim()).expect("verify JSON output");
    assert_eq!(verify["mode"], "verify");
    assert_eq!(verify["result"], "rollback verified");
    assert_eq!(verify["blockers"], json!([]));
    assert_eq!(verify["outstanding"], json!({}));
    verify
}

async fn old_rollback_audit(old: &OldProcess, cookie: &str) -> (String, Value) {
    let (status, body) = old
        .get_status(
            "/v1/audit?target_type=rollback&limit=100",
            Some(cookie),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let audit: Value = serde_json::from_str(&body).expect("audit JSON");
    assert_eq!(audit["count"], 1, "{audit}");
    let entry = audit["entries"][0].clone();
    (body, entry)
}

async fn assert_schema_027(pool: &PgPool) {
    let version: i32 = sqlx::query_scalar("SELECT max(version) FROM public.schema_migrations")
        .fetch_one(pool)
        .await
        .expect("schema version");
    assert_eq!(
        version, 27,
        "old binary must not migrate the restored target"
    );
    let column: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_attribute \
         WHERE attrelid = 'public.mitigations'::regclass \
           AND attname = 'unban_hold_until' AND NOT attisdropped)",
    )
    .fetch_one(pool)
    .await
    .expect("check 028 column");
    assert!(!column, "restored target must keep schema 027");
}

async fn initialize_old_source(f: &Fixture) -> Uuid {
    let mut old = OldProcess::start(&f.s_url).await;
    old.wait_ready().await;
    old.stop().await;
    let mock_target: Uuid = sqlx::query_scalar(
        "SELECT target_id FROM public.speaker_targets \
         WHERE backend = 'mock' AND endpoint = 'in-process' \
           AND routing_namespace = 'GLOBAL'",
    )
    .fetch_one(&f.s)
    .await
    .expect("v0.29.1 registered its mock target");
    wait_fence_released(&f.s_url, super::EDGE_POP, mock_target).await;
    insert_admin(&f.s).await;
    mock_target
}

async fn assert_system_expiry(
    pool: &PgPool,
    mitigation_id: Uuid,
    expected_updated_at: Timestamp,
    expected_deadline: Timestamp,
) {
    let row = mitigation_state(pool, mitigation_id).await;
    assert_eq!(row.status, "expired", "{mitigation_id}");
    assert!(row.withdrawn_at.is_some(), "{mitigation_id}");
    assert_eq!(row.expires_at, expected_deadline, "{mitigation_id}");
    let requests = withdrawal_states(pool, mitigation_id).await;
    assert_eq!(requests.len(), 1, "{mitigation_id} requests");
    let request = &requests[0];
    assert_eq!(request.terminal_status, "expired");
    assert_eq!(request.actor_type, "system");
    assert_eq!(request.actor, "scheduler");
    assert_eq!(request.reason, "TTL expired");
    assert_eq!(request.mitigation_updated_at, expected_updated_at);
    assert!(request.completed_at.is_some());
    let audits = mitigation_audits(pool, mitigation_id).await;
    assert_eq!(audits.len(), 1, "{mitigation_id} audits");
    assert_eq!(audits[0].action, "expire");
    assert_eq!(audits[0].actor_type, "system");
    assert_eq!(audits[0].actor_id.as_deref(), Some("scheduler"));
    let details: Value =
        serde_json::from_str(&audits[0].details_json).expect("expiry audit details");
    assert_eq!(details["reason"], "TTL expired");
    assert_eq!(details["operation_id"], request.operation_id.to_string());
    assert_eq!(
        parse_instant(&details["previous_expires_at"]),
        expected_deadline
    );
    assert_eq!(
        parse_instant(&details["ended_at"]),
        row.withdrawn_at.expect("withdrawn_at")
    );
}

fn assert_repair_observed(logs: &[String], mitigation_id: Uuid) {
    let text = mitigation_id.to_string();
    assert!(
        logs.iter()
            .any(|line| line.contains(text.as_str())
                && line.contains("repairing local announcement")),
        "old controller did not repair survivor {mitigation_id}; logs: {}",
        logs.join("\n")
    );
}

fn assert_no_repairs(logs: &[String], mitigation_ids: &[Uuid]) {
    for mitigation_id in mitigation_ids {
        let text = mitigation_id.to_string();
        assert!(
            !logs.iter().any(|line| line.contains(text.as_str())
                && (line.contains("repairing local announcement")
                    || line.contains("re-adding leased FlowSpec rule"))),
            "old controller repaired forced mitigation {mitigation_id}"
        );
    }
}

async fn old_tag_restore_and_expiry(f: &Fixture) {
    let mock_target = initialize_old_source(f).await;
    let at = now();
    let future = at + SignedDuration::from_mins(30);
    let revision_at = at - SignedDuration::from_mins(60);
    let completed_at = at - SignedDuration::from_mins(15);

    let forced_id = id(0x9001);
    let pending_id = id(0x9002);
    let escalated_id = id(0x9003);
    let survivor_id = id(0x9004);
    let due_id = id(0x9005);
    let pending_operation = id(0x9102);
    let survivor_text = survivor_id.to_string();
    let escalated_text = escalated_id.to_string();

    // S withdrew after the backup; T restored the live row and no request.
    let mut target = routes::live(forced_id, "edge", "203.0.113.31/32", at, future);
    target.updated_at = revision_at;
    routes::insert_target(&f.s, &target).await;
    let request = withdrawal_for(
        &target,
        mock_target,
        id(0x9101),
        completed_at,
        Some(completed_at),
    );

    // T restored a pending request that S completed with the original intent.
    let mut target = routes::live(pending_id, "edge", "203.0.113.32/32", at, future);
    target.updated_at = revision_at;
    let pending = withdrawal_for(&target, mock_target, pending_operation, completed_at, None);
    routes::insert_target(&f.s, &target).await;
    routes::insert_withdrawal(&f.s, &pending).await;

    // Escalated row whose deadline S shortened after the backup.
    let escalated_deadline = at + SignedDuration::from_mins(15);
    let mut escalated = routes::live(
        escalated_id,
        "edge",
        "203.0.113.33/32",
        at,
        at + SignedDuration::from_mins(45),
    );
    escalated.status = MitigationStatus::Escalated;
    routes::insert_target(&f.s, &escalated).await;

    // Unchanged live sibling; its reason must not leak into the receipt.
    let mut survivor = routes::live(survivor_id, "edge", "203.0.113.34/32", at, future);
    survivor.reason = RECEIPT_CANARY.to_owned();
    routes::insert_target(&f.s, &survivor).await;

    // Already due in both databases without a sweep.
    let due = routes::live(
        due_id,
        "edge",
        "203.0.113.35/32",
        at,
        at - SignedDuration::from_mins(5),
    );
    routes::insert_target(&f.s, &due).await;

    let dump = super::container_exec(&f.s_server,
        "pg_dump -U postgres -d postgres --format=custom --no-owner --no-privileges | base64 | tr -d '\\n'").await;
    let migration = MIGRATIONS
        .iter()
        .find(|entry| entry.0 == 28)
        .expect("028 migration");
    super::apply_migration(&f.s, migration).await;
    routes::insert_withdrawal(&f.s, &request).await;
    sqlx::query(
        "UPDATE public.mitigations SET status='withdrawn',withdrawn_at=$1,updated_at=$1
        WHERE mitigation_id=$2 OR mitigation_id=$3",
    )
    .bind(completed_at.to_sqlx())
    .bind(forced_id)
    .bind(pending_id)
    .execute(&f.s)
    .await
    .unwrap();
    sqlx::query("UPDATE public.mitigations SET expires_at=$1,unban_hold_until=$1,updated_at=$2 WHERE mitigation_id=$3")
        .bind(escalated_deadline.to_sqlx()).bind(at.to_sqlx()).bind(escalated_id).execute(&f.s).await.unwrap();
    sqlx::query("UPDATE public.mitigations SET deferred_unban_operation_id=gen_random_uuid(),
        deferred_unban_event_id=gen_random_uuid(),deferred_unban_source='alertmanager',
        deferred_unban_actor_type='detector',deferred_unban_actor='alertmanager',
        deferred_unban_reason='resolve',deferred_unban_at=$1 WHERE mitigation_id=$2 OR mitigation_id=$3")
        .bind(at.to_sqlx()).bind(escalated_id).bind(forced_id).execute(&f.s).await.unwrap();
    sqlx::query("UPDATE public.withdrawal_requests SET speaker_delete_required=false WHERE mitigation_id=$1")
        .bind(forced_id).execute(&f.s).await.unwrap();
    let extra = routes::live(id(0x9010), "edge", "203.0.113.36/32", at, future);
    routes::insert_source(&f.s, &extra).await;
    let diversion = routes::diversion(id(0x9011), "edge", 71, DiversionStatus::Active, at, 37);
    routes::insert_diversion(&f.s, &diversion, 71).await;

    super::write_container_file(&f.t_server, OLD_DUMP, &dump).await;
    super::container_exec(&f.t_server,&format!(
        "pg_restore -U postgres -d postgres --no-owner --no-privileges --single-transaction --exit-on-error {OLD_DUMP} && rm -f {OLD_DUMP}"
    )).await;
    let blocked = f.commit(1).await;
    for message in [
        "source has live mitigations absent from restored live intent",
        "source withdrawals are pending",
        "source unbans are still deferred",
        "source diversions have not drained",
        "enforced mitigation retired without speaker deletion",
    ] {
        assert_blocker_message(&blocked, message);
    }

    // Remove only the seeded defects on S. The terminal deferral is history;
    // the cleared live deferral leaves its shortened deadline in place.
    sqlx::query("DELETE FROM public.mitigations WHERE mitigation_id=$1")
        .bind(extra.mitigation_id)
        .execute(&f.s)
        .await
        .unwrap();
    sqlx::query("DELETE FROM public.scrubber_diversions WHERE id=$1")
        .bind(id(0x9011))
        .execute(&f.s)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE public.withdrawal_requests SET speaker_delete_required=true,completed_at=$1",
    )
    .bind(completed_at.to_sqlx())
    .execute(&f.s)
    .await
    .unwrap();
    sqlx::query("UPDATE public.mitigations SET deferred_unban_operation_id=NULL,deferred_unban_event_id=NULL,
        deferred_unban_source=NULL,deferred_unban_actor_type=NULL,deferred_unban_actor=NULL,
        deferred_unban_reason=NULL,deferred_unban_at=NULL WHERE mitigation_id=$1")
        .bind(escalated_id).execute(&f.s).await.unwrap();

    let before = all_mitigation_states(&f.t).await;
    let commit = f.commit(0).await;
    assert_eq!(commit["mode"], "commit");
    assert_eq!(commit["result"], "rollback applied");
    assert_eq!(commit["counts"]["forced"], 3, "{commit}");
    assert_eq!(commit["counts"]["shortened"], 1, "{commit}");
    assert_eq!(commit["counts"]["unchanged"], 1, "{commit}");
    assert_eq!(commit["counts"]["pending"], 1, "{commit}");
    assert_eq!(commit["counts"]["absent_on_restore"], 0, "{commit}");
    let receipt_id = commit["receipt_id"]
        .as_str()
        .expect("receipt id")
        .to_owned();
    let details = receipt_details(&f.t, &receipt_id).await;
    assert_receipt_details(
        &details,
        &commit,
        &[RECEIPT_CANARY, super::ADMIN_PASSWORD_HASH],
    );
    assert_eq!(details["may_be_withdrawn_early"], json!([]));
    let deadlines = details["deadlines"].as_object().expect("deadlines");
    let transaction = parse_instant(&details["transaction_time"]);
    let mut stored_deadlines = BTreeMap::new();
    for (mitigation_id, expected_updated_at) in [
        (forced_id, before[&forced_id].updated_at),
        (pending_id, before[&pending_id].updated_at),
        (due_id, before[&due_id].updated_at),
    ] {
        let old = &before[&mitigation_id];
        let expected = old
            .expires_at
            .min(old.created_at)
            .min(transaction - SignedDuration::from_hours(1));
        let actual = parse_instant(
            deadlines
                .get(&mitigation_id.to_string())
                .unwrap_or_else(|| panic!("missing deadline for {mitigation_id}")),
        );
        assert_eq!(actual, expected, "forced deadline for {mitigation_id}");
        assert_eq!(
            mitigation_state(&f.t, mitigation_id).await.expires_at,
            expected
        );
        stored_deadlines.insert(mitigation_id, (expected, expected_updated_at));
    }
    let escalated_actual = parse_instant(
        deadlines
            .get(&escalated_id.to_string())
            .expect("escalated deadline"),
    );
    assert_eq!(escalated_actual, escalated_deadline);
    assert_eq!(
        mitigation_state(&f.t, escalated_id).await.expires_at,
        escalated_deadline
    );
    assert!(!deadlines.contains_key(&survivor_id.to_string()));
    assert_eq!(
        details["pending_operations"][pending_id.to_string()],
        pending_operation.to_string()
    );

    let mut old = OldProcess::start(&f.t_url).await;
    old.wait_ready().await;
    assert_schema_027(&f.t).await;
    old.wait_log(&["repairing local announcement", survivor_text.as_str()])
        .await;
    old.wait_log(&["repairing local announcement", escalated_text.as_str()])
        .await;

    for mitigation_id in [forced_id, due_id] {
        let (expiry, revision) = stored_deadlines[&mitigation_id];
        assert_system_expiry(&f.t, mitigation_id, revision, expiry).await;
    }
    let row = mitigation_state(&f.t, pending_id).await;
    assert_eq!(row.status, "withdrawn");
    assert_eq!(row.reason.as_deref(), Some("operator drained"));
    assert_eq!(row.expires_at, stored_deadlines[&pending_id].0);
    let requests = withdrawal_states(&f.t, pending_id).await;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].operation_id, pending_operation);
    assert_eq!(requests[0].terminal_status, "withdrawn");
    assert_eq!(requests[0].actor_type, "operator");
    assert_eq!(requests[0].actor, "alice");
    assert_eq!(requests[0].reason, "operator drained");
    assert!(requests[0].completed_at.is_some());
    assert_eq!(
        requests[0].mitigation_updated_at,
        before[&pending_id].updated_at
    );
    let audits = mitigation_audits(&f.t, pending_id).await;
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].action, "withdraw");
    assert_eq!(audits[0].actor_type, "operator");
    assert_eq!(audits[0].actor_id.as_deref(), Some("alice"));
    let details_json: Value =
        serde_json::from_str(&audits[0].details_json).expect("withdraw audit details");
    assert_eq!(details_json["reason"], "operator drained");
    assert_eq!(details_json["operation_id"], pending_operation.to_string());
    assert_eq!(
        parse_instant(&details_json["previous_expires_at"]),
        stored_deadlines[&pending_id].0
    );
    assert_eq!(
        parse_instant(&details_json["ended_at"]),
        row.withdrawn_at.expect("withdrawn_at")
    );

    let survivor_row = mitigation_state(&f.t, survivor_id).await;
    assert_eq!(survivor_row.status, "active");
    assert_eq!(survivor_row.expires_at, before[&survivor_id].expires_at);
    assert_eq!(survivor_row.updated_at, before[&survivor_id].updated_at);
    assert!(survivor_row.withdrawn_at.is_none());
    assert!(withdrawal_states(&f.t, survivor_id).await.is_empty());
    assert!(mitigation_audits(&f.t, survivor_id).await.is_empty());

    let escalated_row = mitigation_state(&f.t, escalated_id).await;
    assert_eq!(escalated_row.status, "escalated");
    assert_eq!(escalated_row.expires_at, escalated_deadline);
    assert_eq!(escalated_row.updated_at, before[&escalated_id].updated_at);
    assert!(withdrawal_states(&f.t, escalated_id).await.is_empty());
    assert!(mitigation_audits(&f.t, escalated_id).await.is_empty());

    let logs = old.logs();
    assert_repair_observed(&logs, survivor_id);
    assert_repair_observed(&logs, escalated_id);
    assert_no_repairs(&logs, &[forced_id, pending_id, due_id]);

    let verify = verify_with_old_controller(f).await;
    let desired = verify["desired"]["edge"]
        .as_array()
        .unwrap_or_else(|| panic!("verify desired edge: {verify}"));
    assert_eq!(desired.len(), 2, "{verify}");
    assert!(
        desired
            .iter()
            .any(|value| value.as_str() == Some(survivor_text.as_str()))
    );
    assert!(
        desired
            .iter()
            .any(|value| value.as_str() == Some(escalated_text.as_str()))
    );
    assert_eq!(verify["counts"]["sessions_remaining"], 0);

    let (health_status, health_body) = old.get_status("/v1/health", None, None).await;
    assert_eq!(health_status, reqwest::StatusCode::OK, "{health_body}");
    let health: Value = serde_json::from_str(&health_body).expect("health JSON");
    assert_eq!(health["version"], "0.29.1");

    let cookie = old.login_ok(super::ADMIN_USERNAME, ADMIN_PLAINTEXT).await;
    let (body, entry) = old_rollback_audit(&old, cookie.as_str()).await;
    for forbidden in [RECEIPT_CANARY, super::ADMIN_PASSWORD_HASH] {
        assert!(!body.contains(forbidden), "old audit response leaked data");
    }
    assert_receipt_entry(&entry, &receipt_id, &details);

    for (mitigation_id, expected_status, expected_expiry) in [
        (forced_id, "expired", stored_deadlines[&forced_id].0),
        (survivor_id, "active", before[&survivor_id].expires_at),
    ] {
        let path = format!("/v1/mitigations/{mitigation_id}");
        let (status, body) = old.get_status(&path, Some(cookie.as_str()), None).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{body}");
        let mitigation: Value = serde_json::from_str(&body).expect("mitigation JSON");
        assert_eq!(mitigation["status"], expected_status);
        assert_eq!(parse_instant(&mitigation["expires_at"]), expected_expiry);
    }

    old.stop().await;
    wait_fence_released(&f.t_url, super::EDGE_POP, mock_target).await;
    let before_restart = super::snapshot(&f.t).await;
    let mut second = OldProcess::start(&f.t_url).await;
    second.wait_ready().await;
    assert_schema_027(&f.t).await;
    second
        .wait_log(&["repairing local announcement", survivor_text.as_str()])
        .await;
    second
        .wait_log(&["repairing local announcement", escalated_text.as_str()])
        .await;
    assert_eq!(
        before_restart,
        super::snapshot(&f.t).await,
        "a repeated old start wrote database state"
    );
    let second_logs = second.logs();
    assert_repair_observed(&second_logs, survivor_id);
    assert_repair_observed(&second_logs, escalated_id);
    assert_no_repairs(&second_logs, &[forced_id, pending_id, due_id]);
    second.stop().await;
    wait_fence_released(&f.t_url, super::EDGE_POP, mock_target).await;

    let no_controller = super::run_cli(
        Some(&f.s_url),
        Some(&f.t_url),
        "json",
        &["rollback", "verify"],
        &[],
    )
    .await;
    assert_eq!(
        no_controller.code, 1,
        "stdout: {} stderr: {}",
        no_controller.stdout, no_controller.stderr
    );
    let json: Value =
        serde_json::from_str(no_controller.stdout.trim()).expect("verify refusal JSON");
    assert_ne!(json["result"], "rollback verified");
    assert_blocker_message(&json, "rollback verification pending");
    assert_blocker_message(&json, "rollback verification failed");
    assert!(json["counts"]["sessions_remaining"].as_u64().unwrap() > 0);
    let advice = json["next_action"].as_str().expect("next action");
    assert!(advice.contains("access"));
    assert!(advice.contains("controllers") && advice.contains(super::EDGE_POP));
    assert!(!advice.contains("--commit"));
}

async fn access_cookie_token_and_receipt(f: &Fixture) {
    install_mock_pair(f).await;
    let revoked_at = super::fixed_time("2026-01-01T00:01:00Z");

    let rotated_id = id(0xa101);
    let reused_old = id(0xa102);
    let reused_new = id(0xa103);
    let source_admin = id(0xa104);
    let old_hash = argon2::Argon2::default()
        .hash_password(OLD_ROTATED_PASSWORD.as_bytes())
        .expect("old password hash")
        .to_string();
    let new_hash = argon2::Argon2::default()
        .hash_password(NEW_ROTATED_PASSWORD.as_bytes())
        .expect("new password hash")
        .to_string();
    insert_operator(&f.s, rotated_id, "rotated", "operator", &new_hash).await;
    insert_operator(&f.t, rotated_id, "rotated", "operator", &old_hash).await;
    insert_operator(
        &f.t,
        reused_old,
        "reused",
        "admin",
        super::ADMIN_PASSWORD_HASH,
    )
    .await;
    insert_operator(
        &f.s,
        reused_new,
        "reused",
        "viewer",
        super::ADMIN_PASSWORD_HASH,
    )
    .await;
    insert_operator(
        &f.s,
        source_admin,
        "source-admin",
        "admin",
        super::ADMIN_PASSWORD_HASH,
    )
    .await;

    let token_live_id = id(0xa201);
    let token_revoked_id = id(0xa202);
    let token_target_only_id = id(0xa203);
    let token_source_only_id = id(0xa204);
    let (live_secret, live_hash) = token_secret(0x11);
    insert_token(&f.s, token_live_id, "shared-live", &live_hash, None, None).await;
    insert_token(&f.t, token_live_id, "shared-live", &live_hash, None, None).await;
    let (revoked_secret, revoked_hash) = token_secret(0x22);
    insert_token(
        &f.s,
        token_revoked_id,
        "shared-revoked",
        &revoked_hash,
        Some(revoked_at),
        Some("admin"),
    )
    .await;
    insert_token(
        &f.t,
        token_revoked_id,
        "shared-revoked",
        &revoked_hash,
        None,
        None,
    )
    .await;
    let (target_secret, target_hash) = token_secret(0x33);
    insert_token(
        &f.t,
        token_target_only_id,
        "target-only",
        &target_hash,
        None,
        None,
    )
    .await;
    let (source_secret, source_hash) = token_secret(0x44);
    insert_token(
        &f.s,
        token_source_only_id,
        "source-only",
        &source_hash,
        None,
        None,
    )
    .await;
    let (missing_secret, _) = token_secret(0x55);

    let mut pre = OldProcess::start(&f.t_url).await;
    pre.wait_ready().await;
    assert_schema_027(&f.t).await;
    let admin_old_cookie = pre.login_ok(super::ADMIN_USERNAME, ADMIN_PLAINTEXT).await;
    let reused_cookie = pre.login_ok("reused", ADMIN_PLAINTEXT).await;
    let rotated_old_cookie = pre.login_ok("rotated", OLD_ROTATED_PASSWORD).await;
    let signed_out_cookie = pre.login_ok("reused", ADMIN_PLAINTEXT).await;
    pre.logout(&signed_out_cookie).await;
    for token in [
        live_secret.as_str(),
        revoked_secret.as_str(),
        target_secret.as_str(),
    ] {
        assert_eq!(
            pre.get_status("/v1/mitigations?limit=1", None, Some(token))
                .await
                .0,
            reqwest::StatusCode::OK,
            "pre-rollback token control"
        );
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let stamped: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM public.api_tokens WHERE last_used_at IS NOT NULL",
            )
            .fetch_one(&f.t)
            .await
            .expect("token use stamps");
            if stamped == 3 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("per-token use stamps settled before the stop");
    pre.stop().await;
    wait_fence_released(&f.t_url, super::EDGE_POP, MOCK_TARGET_ID).await;

    let commit = f.commit(0).await;
    assert_eq!(commit["mode"], "commit");
    assert_eq!(commit["result"], "rollback applied");
    for (key, expected) in [
        ("operators_deleted", 1),
        ("operators_source_only", 2),
        ("operators_password_updated", 1),
        ("admins_surviving", 1),
        ("tokens_revoked", 2),
        ("tokens_source_only", 1),
        ("sessions_deleted", 3),
        ("oidc_grants_deleted", 0),
        ("oidc_logins_deleted", 0),
    ] {
        assert_eq!(commit["counts"][key], expected, "{key}: {commit}");
    }
    let receipt_id = commit["receipt_id"]
        .as_str()
        .expect("receipt id")
        .to_owned();
    let details = receipt_details(&f.t, &receipt_id).await;
    assert_receipt_details(
        &details,
        &commit,
        &[
            live_secret.as_str(),
            revoked_secret.as_str(),
            target_secret.as_str(),
            source_secret.as_str(),
            missing_secret.as_str(),
            super::ADMIN_PASSWORD_HASH,
            old_hash.as_str(),
            new_hash.as_str(),
            OLD_ROTATED_PASSWORD,
            NEW_ROTATED_PASSWORD,
            ADMIN_PLAINTEXT,
        ],
    );
    assert_eq!(details["deadlines"], json!({}));
    assert_eq!(details["pending_operations"], json!({}));
    assert_eq!(details["may_be_withdrawn_early"], json!([]));
    assert!(details["latest_forced_deadline"].is_null());

    let rotated_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM public.operators WHERE operator_id = $1")
            .bind(rotated_id)
            .fetch_one(&f.t)
            .await
            .expect("rotated verifier");
    assert_eq!(rotated_hash, new_hash);
    for removed in [reused_old, reused_new, source_admin] {
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.operators WHERE operator_id = $1")
                .bind(removed)
                .fetch_one(&f.t)
                .await
                .expect("removed operator count");
        assert_eq!(count, 0, "{removed} must not survive");
    }
    let (revoked_at_t, revoked_by_t): (Option<jiff_sqlx::Timestamp>, Option<String>) =
        sqlx::query_as("SELECT revoked_at, revoked_by FROM public.api_tokens WHERE token_id = $1")
            .bind(token_revoked_id)
            .fetch_one(&f.t)
            .await
            .expect("shared revoked token");
    assert_eq!(revoked_at_t, Some(revoked_at.to_sqlx()));
    assert_eq!(revoked_by_t.as_deref(), Some("prefixdctl"));
    let (target_revoked_at, target_revoked_by): (Option<jiff_sqlx::Timestamp>, Option<String>) =
        sqlx::query_as("SELECT revoked_at, revoked_by FROM public.api_tokens WHERE token_id = $1")
            .bind(token_target_only_id)
            .fetch_one(&f.t)
            .await
            .expect("target-only token");
    assert_eq!(
        target_revoked_at,
        Some(parse_instant(&details["transaction_time"]).to_sqlx())
    );
    assert_eq!(target_revoked_by.as_deref(), Some("prefixdctl"));
    let live_revoked: (Option<jiff_sqlx::Timestamp>,) =
        sqlx::query_as("SELECT revoked_at FROM public.api_tokens WHERE token_id = $1")
            .bind(token_live_id)
            .fetch_one(&f.t)
            .await
            .expect("live token");
    assert!(live_revoked.0.is_none());
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM tower_sessions.session")
        .fetch_one(&f.t)
        .await
        .expect("session count");
    assert_eq!(sessions, 0);

    let mut old = OldProcess::start(&f.t_url).await;
    old.wait_ready().await;
    assert_schema_027(&f.t).await;
    let verify = verify_with_old_controller(f).await;
    assert_eq!(verify["desired"], json!({}));
    assert_eq!(verify["counts"]["sessions_remaining"], 0);

    for cookie in [
        &admin_old_cookie,
        &reused_cookie,
        &rotated_old_cookie,
        &signed_out_cookie,
    ] {
        let (status, _) = old
            .get_status("/v1/auth/me", Some(cookie.as_str()), None)
            .await;
        assert_eq!(
            status,
            reqwest::StatusCode::UNAUTHORIZED,
            "pre-rollback session cookie must fail"
        );
    }
    let (status, _, _) = old.login_response("rotated", OLD_ROTATED_PASSWORD).await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    let rotated_cookie = old.login_ok("rotated", NEW_ROTATED_PASSWORD).await;
    let (status, body) = old
        .get_status("/v1/auth/me", Some(rotated_cookie.as_str()), None)
        .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let me: Value = serde_json::from_str(&body).expect("me JSON");
    assert_eq!(me["username"], "rotated");
    assert_eq!(me["role"], "operator");
    assert_eq!(me["operator_id"], rotated_id.to_string());

    for username in ["reused", "source-admin"] {
        let (status, _, _) = old.login_response(username, ADMIN_PLAINTEXT).await;
        assert_eq!(
            status,
            reqwest::StatusCode::UNAUTHORIZED,
            "{username} must not authenticate"
        );
    }
    let admin_cookie = old.login_ok(super::ADMIN_USERNAME, ADMIN_PLAINTEXT).await;
    let (status, body) = old
        .get_status("/v1/auth/me", Some(admin_cookie.as_str()), None)
        .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let me: Value = serde_json::from_str(&body).expect("admin me JSON");
    assert_eq!(me["username"], "admin");
    assert_eq!(me["role"], "admin");

    assert_eq!(
        old.get_status(
            "/v1/audit?target_type=rollback&limit=100",
            None,
            Some(live_secret.as_str())
        )
        .await
        .0,
        reqwest::StatusCode::OK
    );
    for token in [
        revoked_secret.as_str(),
        target_secret.as_str(),
        source_secret.as_str(),
        missing_secret.as_str(),
    ] {
        assert_eq!(
            old.get_status("/v1/mitigations?limit=1", None, Some(token))
                .await
                .0,
            reqwest::StatusCode::UNAUTHORIZED,
            "rolled-back token must fail"
        );
    }
    let (body, entry) = old_rollback_audit(&old, admin_cookie.as_str()).await;
    for forbidden in [
        live_secret.as_str(),
        revoked_secret.as_str(),
        target_secret.as_str(),
        source_secret.as_str(),
        missing_secret.as_str(),
        super::ADMIN_PASSWORD_HASH,
        old_hash.as_str(),
        new_hash.as_str(),
        OLD_ROTATED_PASSWORD,
        NEW_ROTATED_PASSWORD,
        ADMIN_PLAINTEXT,
    ] {
        assert!(!body.contains(forbidden), "old audit response leaked data");
    }
    assert_receipt_entry(&entry, &receipt_id, &details);

    old.stop().await;
    wait_fence_released(&f.t_url, super::EDGE_POP, MOCK_TARGET_ID).await;
}

pub(super) async fn cases() {
    old_tag_restore_and_expiry(&Fixture::empty().await).await;
    access_cookie_token_and_receipt(&Fixture::start().await).await;
}
