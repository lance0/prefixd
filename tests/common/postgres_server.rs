//! One PostgreSQL container per test program. The first test migrates a
//! template database; each test copies it and drops its copy afterwards.
#![allow(
    dead_code,
    reason = "Shared fixture module is compiled into the lib and each integration crate; not every helper is used in each."
)]

use sqlx::{AssertSqlSafe, Connection, PgConnection};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres;
use tokio::sync::Mutex;
use tokio::time::timeout;

/// Hang guard for positive observations, never a deadline under test.
pub(crate) const EVENT_WAIT: Duration = Duration::from_secs(30);

/// Spend client time only through explicit advances. PostgreSQL timers still
/// run in real time. The blocking task prevents Tokio from auto-advancing on
/// socket I/O and doubles as a wall-clock guard if the exchange stalls.
pub(crate) async fn with_frozen_client<T>(work: impl Future<Output = T>) -> T {
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let watchdog = tokio::task::spawn_blocking(move || parked.recv_timeout(EVENT_WAIT));
    tokio::time::pause();
    let result = tokio::select! {
        result = work => result,
        _ = watchdog => panic!("database exchange stalled for {EVENT_WAIT:?}"),
    };
    tokio::time::resume();
    drop(release);
    result
}

/// Image tag for disposable PostgreSQL fixtures. An empty value counts as unset.
pub fn postgres_tag() -> String {
    std::env::var("PREFIXD_TEST_POSTGRES_TAG")
        .ok()
        .filter(|tag| !tag.is_empty())
        .unwrap_or_else(|| "16-alpine".to_string())
}

const TEMPLATE_DATABASE: &str = "prefixd_template";
// Allow for slow template copies and serialized cleanup on loaded CI runners.
const DATABASE_COMMAND_WAIT: Duration = Duration::from_secs(60);

fn max_connections() -> u64 {
    let threads = std::env::var("RUST_TEST_THREADS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|threads| *threads > 0)
        .or_else(|| {
            std::thread::available_parallelism()
                .ok()
                .map(|count| count.get() as u64)
        })
        .unwrap_or(4);
    threads.saturating_mul(32).clamp(256, 4096)
}

pub type MigrateTemplate = fn(&str) -> Pin<Box<dyn Future<Output = ()> + Send>>;

struct SharedServer {
    _container: ContainerAsync<Postgres>,
    _watch: Option<Child>,
    base_url: String,
    copy_lock: Mutex<()>,
}

static SERVER: tokio::sync::OnceCell<SharedServer> = tokio::sync::OnceCell::const_new();
static NEXT_DATABASE: AtomicU64 = AtomicU64::new(0);
/// DROP DATABASE emits a ProcSignalBarrier; concurrent drops can wait on each
/// other for 60 s, so serialize them.
static DROP_LOCK: Mutex<()> = Mutex::const_new(());

fn image_request(trust_auth: bool) -> testcontainers::ContainerRequest<Postgres> {
    let image = if trust_auth {
        Postgres::default().with_host_auth()
    } else {
        Postgres::default()
    };
    image
        .with_tag(postgres_tag())
        .with_startup_timeout(Duration::from_secs(60))
        .with_host_config_modifier(|config| {
            config.cpuset_cpus = std::env::var("PREFIXD_TEST_CPUSET").ok();
        })
}

async fn start_shared_server(migrate: MigrateTemplate) -> SharedServer {
    // Trust authentication avoids a password wait on a connection left in
    // flight when a test drops its database.
    let request = image_request(true).with_cmd([
        "-c".to_string(),
        "fsync=off".to_string(),
        "-c".to_string(),
        format!("max_connections={}", max_connections()),
    ]);
    let container = request
        .start()
        .await
        .expect("Failed to start Postgres container");
    let container_id = container.id().to_string();
    let watch = watch_container(&container_id);
    let host = container.get_host().await.expect("Failed to get host");
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("Failed to get port");
    let base_url = format!("postgres://postgres:postgres@{host}:{port}");
    let copy_lock = Mutex::new(());
    database_command(
        &base_url,
        &copy_lock,
        format!("CREATE DATABASE \"{TEMPLATE_DATABASE}\""),
        DATABASE_COMMAND_WAIT,
    )
    .await
    .unwrap_or_else(|error| panic!("{error}"));
    migrate(&format!("{base_url}/{TEMPLATE_DATABASE}")).await;
    SharedServer {
        _container: container,
        _watch: watch,
        base_url,
        copy_lock,
    }
}

// Bound the queue as well as the SQL. A DROP waiting for a server-wide
// ProcSignalBarrier must not strand every test thread joining its cleanup.
async fn database_command(
    base_url: &str,
    lock: &Mutex<()>,
    sql: String,
    limit: Duration,
) -> Result<(), String> {
    let url = format!("{base_url}/postgres");
    let mut phase = "waiting for fixture lock";
    let command = async {
        let _guard = lock.lock().await;
        phase = "connecting";
        let mut admin = PgConnection::connect(&url).await?;
        phase = "executing";
        sqlx::query(AssertSqlSafe(sql.as_str()))
            .execute(&mut admin)
            .await
    };
    match timeout(limit, command).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(format!("{sql} failed while {phase}: {error}")),
        Err(_) => {
            let activity = client_activity(&url).await;
            Err(format!(
                "{sql} timed out after {limit:?} while {phase}\npg_stat_activity:\n{activity}"
            ))
        }
    }
}

async fn client_activity(url: &str) -> String {
    // A backend in any database can delay DROP's server-wide barrier.
    // Use a separate, bounded connection so the stalled session can't hide it.
    let snapshot = async {
        let mut admin = PgConnection::connect(url).await?;
        sqlx::query_scalar::<_, String>(
            r#"WITH clients AS (
                   SELECT pid, datname, state, state_change, wait_event_type, wait_event, query
                   FROM pg_stat_activity
                   WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()
               ), oldest AS (
                   SELECT * FROM clients WHERE state <> 'idle'
                   ORDER BY state_change, pid LIMIT 40
               )
               SELECT coalesce(
                   string_agg(format(
                       'pid=%s db=%s state=%s age=%s wait_event_type=%s wait_event=%s blockers=%s query=%s',
                       pid, datname, state, clock_timestamp() - state_change,
                       wait_event_type, wait_event, pg_blocking_pids(pid), left(query, 256)
                   ), E'\n' ORDER BY state_change, pid),
                   (SELECT format('idle client sessions: %s', count(*)) FROM clients WHERE state = 'idle')
               ) FROM oldest"#,
        )
        .fetch_one(&mut admin)
        .await
    };
    match timeout(Duration::from_secs(3), snapshot).await {
        Ok(Ok(report)) => report,
        Ok(Err(error)) => format!("snapshot failed: {error}"),
        Err(_) => "snapshot timed out after 3s".into(),
    }
}

fn keep_containers() -> bool {
    std::env::var("TESTCONTAINERS_COMMAND")
        .ok()
        .is_some_and(|command| command.eq_ignore_ascii_case("keep"))
}

/// Remove the static server when the test program exits, including a panic,
/// Ctrl-C or SIGKILL, since Rust does not run Drop for statics. The pipe stays
/// open until this process exits; its EOF releases the detached shell.
fn watch_container(container_id: &str) -> Option<Child> {
    if keep_containers() {
        return None;
    }
    let inspect = Command::new("docker")
        .args(["inspect", "--format", "{{.Id}}", container_id])
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "failed to run docker inspect for PostgreSQL container {container_id} before starting cleanup watcher: {error}"
            )
        });
    if !inspect.status.success() {
        panic!(
            "docker cannot inspect PostgreSQL container {container_id} before starting cleanup watcher: {}",
            String::from_utf8_lossy(&inspect.stderr).trim()
        );
    }
    if String::from_utf8_lossy(&inspect.stdout).trim() != container_id {
        panic!(
            "docker inspect returned an unexpected container id for {container_id}: {}",
            String::from_utf8_lossy(&inspect.stdout).trim()
        );
    }
    let script = "id=$1; cat >/dev/null; docker rm -fv \"$id\" >/dev/null 2>&1 || true";
    let mut command = Command::new("sh");
    command
        .args(["-c", script, "sh", container_id])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let child = command.spawn().unwrap_or_else(|error| {
        panic!("failed to start PostgreSQL container cleanup watcher for {container_id}: {error}")
    });
    Some(child)
}

pub struct SharedDatabase {
    name: String,
    url: String,
    base_url: String,
}

impl SharedDatabase {
    pub fn connection_string(&self) -> &str {
        &self.url
    }
}

impl Drop for SharedDatabase {
    fn drop(&mut self) {
        if keep_containers() {
            return;
        }
        let base_url = self.base_url.clone();
        let name = self.name.clone();
        let dropped = std::thread::Builder::new()
            .name("postgres-drop".to_string())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build database drop runtime");
                let sql = format!("DROP DATABASE \"{name}\" WITH (FORCE)");
                if let Err(error) = runtime.block_on(database_command(
                    &base_url,
                    &DROP_LOCK,
                    sql,
                    DATABASE_COMMAND_WAIT,
                )) {
                    // libtest hides captured stderr for otherwise passing tests.
                    let _ = writeln!(std::io::stderr().lock(), "{error}");
                }
            });
        if let Ok(handle) = dropped {
            let _ = handle.join();
        }
    }
}

/// Create a fresh database copied from the migrated template.
pub async fn database(migrate: MigrateTemplate) -> SharedDatabase {
    let server = SERVER
        .get_or_init(|| async { start_shared_server(migrate).await })
        .await;
    let sequence = NEXT_DATABASE.fetch_add(1, Ordering::Relaxed);
    let name = format!("prefixd_test_{}_{sequence}", std::process::id());
    database_command(
        &server.base_url,
        &server.copy_lock,
        format!("CREATE DATABASE \"{name}\" TEMPLATE \"{TEMPLATE_DATABASE}\""),
        DATABASE_COMMAND_WAIT,
    )
    .await
    .unwrap_or_else(|error| panic!("{error}"));
    SharedDatabase {
        url: format!("{}/{}", server.base_url, name),
        base_url: server.base_url.clone(),
        name,
    }
}

/// Start a container that a single test owns and drops.
pub async fn own_container() -> (ContainerAsync<Postgres>, String) {
    let container = image_request(false)
        .with_cmd(["-c", "fsync=off"])
        .start()
        .await
        .expect("Failed to start Postgres container");
    let host = container.get_host().await.expect("Failed to get host");
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("Failed to get port");
    let url = format!("postgres://postgres:postgres@{host}:{port}/postgres");
    (container, url)
}
