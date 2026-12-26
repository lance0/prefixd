//! PostgreSQL state for going back after a failed controller start.
//!
//! Every value that comes from the database is classified here and never
//! printed. Public functions return only fixed, safe reasons. All statements
//! run through `docker exec` against the bundled PostgreSQL container; the
//! caller stops the controller first.

use super::compose;
use serde::Deserialize;
use std::{fmt::Write as _, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout},
    time::timeout,
};

const ROLE: &str = "prefixd";
const LIVE: &str = "prefixd";
const STATUS_LIMIT: Duration = Duration::from_secs(20);
const QUERY_LIMIT: Duration = Duration::from_secs(120);
const TRANSACTION_LIMIT: Duration = Duration::from_secs(30);
// Reading the compared tables is bounded apart from the rename.
const CHECK_LIMIT: Duration = Duration::from_secs(10);
const SWAP_LIMIT: Duration = Duration::from_secs(10);
const ARCHIVED_MARK: &str = "prefixd_upgrade_archive:";
const FAILED_MARK: &str = "prefixd_upgrade_failed:";

// `prefixdm`, the migration bootstrap advisory lock. Holding it means a
// migration session is working or waiting, including between migration files.
const MIGRATION_LOCK_KEY: i64 = 0x7072_6566_6978_646d;
// Single-bigint advisory key reserved for rollback swaps and archives.
const SWAP_LOCK_KEY: i64 = 0x7072_6566_7377_6170;
const SESSION_MARKER: &str = "PREFIXDCTL_UPDATE_SESSION_7f3a9c2e";

const SESSION_SETUP: &str = "SET search_path = pg_catalog; \
    SET TimeZone = 'UTC'; SET DateStyle = 'ISO, YMD'; \
    SET IntervalStyle = 'iso_8601'; SET bytea_output = 'hex';";

const SERVER: &str =
    "PostgreSQL state could not be read; check that PostgreSQL is running and reachable";
const CLUSTER: &str = "PostgreSQL cluster identity changed or could not be read";
const SCHEMA: &str = "The database schema or migration state is not eligible for going back";
const STATE: &str = "PostgreSQL database state differs from the recorded upgrade state";
const BUSY: &str = "A database migration or another database session is active";
const READY: &str = "The new controller recorded that it became ready; do not go back";
const RECOVERING: &str = "PostgreSQL is recovering or read-only; do not go back or swap databases";
const UNSAFE_NAME: &str = "Invalid database or container name for going back";
const SWAP_FAILED: &str = "The database swap failed or its outcome is unknown; inspect the recorded database OIDs before continuing";
const ARCHIVE_FAILED: &str = "The copy archive rename failed or its outcome is unknown; inspect the database names before continuing";

type Result<T, E = &'static str> = std::result::Result<T, E>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Status {
    pub(super) cluster: String,
    pub(super) live: u32,
    pub(super) copy: Option<u32>,
    pub(super) failed: Option<u32>,
    pub(super) schema: u32,
    pub(super) ready: bool,
    pub(super) migrating: bool,
}

#[derive(Deserialize)]
struct Catalog {
    cluster: String,
    recovering: bool,
    live: Option<String>,
    copy: Option<String>,
    failed: Option<String>,
}

#[derive(Deserialize, Clone, PartialEq, Eq)]
struct ReadyRow {
    owner: String,
    version: String,
    ready_at: String,
}

#[derive(Deserialize)]
struct State {
    recovering: bool,
    schema: u32,
    ready_table: bool,
    #[serde(skip)]
    ready: Vec<ReadyRow>,
    migrating: bool,
}

struct PgSession {
    child: Child,
    stdin: ChildStdin,
    lines: Lines<BufReader<ChildStdout>>,
}

impl PgSession {
    async fn open(pg: &str, database: &str) -> Result<Self> {
        if !valid_container(pg) || !valid_session_database(database) {
            return Err(UNSAFE_NAME);
        }
        let mut cmd = compose::docker();
        cmd.args([
            "exec",
            "-i",
            pg,
            "psql",
            "-X",
            "-q",
            "-A",
            "-t",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            ROLE,
            "-d",
            database,
        ]);
        #[cfg(unix)]
        cmd.process_group(0);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|_| SERVER)?;
        let stdin = child.stdin.take().ok_or(SERVER)?;
        let stdout = child.stdout.take().ok_or(SERVER)?;
        Ok(Self {
            child,
            stdin,
            lines: BufReader::new(stdout).lines(),
        })
    }

    async fn pid(&mut self) -> Result<u32> {
        self.query("SELECT pg_backend_pid();")
            .await?
            .trim()
            .parse()
            .map_err(|_| SERVER)
    }

    async fn send(&mut self, script: &str) -> Result<()> {
        let mut input = String::with_capacity(script.len() + SESSION_MARKER.len() + 16);
        input.push_str(script);
        if !script.ends_with('\n') {
            input.push('\n');
        }
        let _ = writeln!(input, "\\echo {SESSION_MARKER}");
        match timeout(QUERY_LIMIT, async {
            self.stdin
                .write_all(input.as_bytes())
                .await
                .map_err(|_| SERVER)?;
            self.stdin.flush().await.map_err(|_| SERVER)
        })
        .await
        {
            Ok(result) => result,
            Err(_) => Err(SERVER),
        }
    }

    async fn query(&mut self, script: &str) -> Result<String> {
        self.send(script).await?;
        let mut output = String::new();
        loop {
            let line = match timeout(QUERY_LIMIT, self.lines.next_line()).await {
                Ok(Ok(Some(line))) => line,
                _ => return Err(SERVER),
            };
            if line == SESSION_MARKER {
                return Ok(output);
            }
            if !output.is_empty() {
                output.push('\n');
            }
            output.push_str(&line);
        }
    }

    async fn close(mut self) -> Result<()> {
        let _ = timeout(TRANSACTION_LIMIT, self.stdin.write_all(b"\\q\n")).await;
        drop(self.stdin);
        match timeout(TRANSACTION_LIMIT, self.child.wait()).await {
            Ok(Ok(status)) if status.success() => Ok(()),
            _ => Err(SERVER),
        }
    }
}

fn valid_container(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn valid_database(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !matches!(name, "postgres" | "template0" | "template1")
}

fn valid_session_database(name: &str) -> bool {
    name == "postgres" || valid_database(name)
}

fn valid_cluster(cluster: &str) -> bool {
    !cluster.is_empty() && cluster.len() <= 20 && cluster.bytes().all(|b| b.is_ascii_digit())
}

fn valid_failed_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("prefixd_failed_") else {
        return false;
    };
    let Some((date, time)) = rest.split_once('_') else {
        return false;
    };
    date.len() == 8
        && date.bytes().all(|b| b.is_ascii_digit())
        && matches!(time.len(), 4 | 6)
        && time.bytes().all(|b| b.is_ascii_digit())
}

fn valid_archive_name(copy: &str, archive: &str) -> bool {
    let Some(rest) = archive.strip_prefix(copy) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('_') else {
        return false;
    };
    let mut parts = rest.split('_');
    let (Some(date), Some(time), Some(hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    date.len() == 8
        && date.bytes().all(|b| b.is_ascii_digit())
        && time.len() == 6
        && time.bytes().all(|b| b.is_ascii_digit())
        && hex.len() == 8
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn parse_oid(value: Option<String>) -> Result<Option<u32>> {
    match value {
        Some(text) => text.parse::<u32>().map(Some).map_err(|_| SERVER),
        None => Ok(None),
    }
}

async fn run_psql(pg: &str, database: &str, script: &str, limit: Duration) -> Result<String> {
    if !valid_container(pg) || !valid_session_database(database) {
        return Err(UNSAFE_NAME);
    }
    let mut cmd = compose::docker();
    cmd.args([
        "exec",
        "-i",
        pg,
        "psql",
        "-X",
        "-q",
        "-A",
        "-t",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        ROLE,
        "-d",
        database,
    ]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|_| SERVER)?;
    let mut stdin = child.stdin.take().ok_or(SERVER)?;
    match timeout(limit, async move {
        stdin
            .write_all(script.as_bytes())
            .await
            .map_err(|_| SERVER)?;
        drop(stdin);
        let output = child.wait_with_output().await.map_err(|_| SERVER)?;
        if !output.status.success() {
            return Err(SERVER);
        }
        String::from_utf8(output.stdout).map_err(|_| SERVER)
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(SERVER),
    }
}

fn catalog_sql(copy: &str, other: &str) -> String {
    format!(
        "{SESSION_SETUP} SELECT json_build_object(\
         'cluster', (SELECT system_identifier::text FROM pg_control_system()), \
         'recovering', pg_is_in_recovery(), \
         'live', (SELECT oid::text FROM pg_database WHERE datname = {}), \
         'copy', (SELECT oid::text FROM pg_database WHERE datname = {}), \
         'failed', (SELECT oid::text FROM pg_database WHERE datname = {}))::text;",
        literal(LIVE),
        literal(copy),
        literal(other)
    )
}

async fn read_catalog(pg: &str, copy: &str, other: &str) -> Result<Catalog> {
    let output = run_psql(pg, "postgres", &catalog_sql(copy, other), STATUS_LIMIT).await?;
    serde_json::from_str(output.trim()).map_err(|_| SERVER)
}

fn state_sql() -> String {
    // Comparison sessions run under an exclusive pg_database lock. A parallel
    // scan would wait for workers that need that same catalog to attach.
    format!(
        "SET lock_timeout = '2s'; SET statement_timeout = '10s'; {SESSION_SETUP} \
         SET max_parallel_workers_per_gather = 0; \
         SELECT json_build_object(\
         'recovering', pg_is_in_recovery(), \
         'schema', (SELECT max(version) FROM public.schema_migrations), \
         'ready_table', to_regclass('public.controller_ready') IS NOT NULL, \
         'migrating', EXISTS(SELECT 1 FROM pg_locks l \
             WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1 \
               AND l.database = (SELECT datid FROM pg_stat_get_activity(pg_backend_pid())) \
               AND ((l.classid::bigint << 32) | l.objid::bigint) = {MIGRATION_LOCK_KEY}))::text;"
    )
}

async fn session_state(session: &mut PgSession) -> Result<State> {
    let mut state: State =
        serde_json::from_str(session.query(&state_sql()).await?.trim()).map_err(|_| SCHEMA)?;
    if state.ready_table != (state.schema >= 46) {
        return Err(SCHEMA);
    }
    if state.ready_table {
        let rows = session
            .query(
                "SELECT coalesce(json_agg(json_build_object(
            'owner', owner, 'version', version, 'ready_at', ready_at::text)), '[]'::json)
            FROM public.controller_ready;",
            )
            .await?;
        state.ready = serde_json::from_str(rows.trim()).map_err(|_| SCHEMA)?;
    }
    Ok(state)
}

async fn read_state(pg: &str, database: &str) -> Result<State> {
    timeout(STATUS_LIMIT, async {
        let mut session = PgSession::open(pg, database).await?;
        let state = session_state(&mut session).await?;
        session.close().await?;
        Ok(state)
    })
    .await
    .map_err(|_| SERVER)?
}

const COMPARE_PREFIX: &str = "Cannot confirm the copy matches live data in ";
const COMPARE_SUFFIX: &str = ". No swap.";

/// True only for a definite post-copy write found by `nothing_newer`.
pub(super) fn newer_work(reason: &str) -> bool {
    reason
        .strip_prefix(COMPARE_PREFIX)
        .and_then(|rest| rest.strip_suffix(COMPARE_SUFFIX))
        .is_some_and(|table| !table.is_empty())
}

fn ready_proof(live: &State, copy: Option<&State>) -> Result<bool> {
    if copy.is_some_and(|c| c.schema > live.schema) {
        return Err(SCHEMA);
    }
    let copy_rows: &[ReadyRow] = copy
        .filter(|copy| copy.ready_table)
        .map(|copy| copy.ready.as_slice())
        .unwrap_or(&[]);
    Ok(live.ready.iter().any(|row| !copy_rows.contains(row)))
}

// Compare only promised state: receipts, rules, acks, operator settings, audit.
// Derived/short-lived tables (signals, observed rules, incidents, pause events,
// attack ends) are rebuilt or expire; safelist, scrubber, and speaker writes are
// audited in the same transaction or repeat from the same files at startup.
async fn nothing_newer(copy: &mut PgSession, live: &mut PgSession) -> Result<()> {
    macro_rules! compare {
        ($table:literal, $sql:expr) => {{
            let reason = concat!(
                "Cannot confirm the copy matches live data in ",
                $table,
                ". No swap."
            );
            let unreadable = concat!(
                "Cannot read the copy or live data in ",
                $table,
                ". No swap."
            );
            let sql = $sql;
            let (a, b) =
                tokio::try_join!(copy.query(sql), live.query(sql)).map_err(|_| unreadable)?;
            if a.is_empty() || b.is_empty() {
                return Err(unreadable);
            }
            if a != b {
                return Err(reason);
            }
        }};
    }
    macro_rules! check {
        ($table:literal, $expression:literal $(, $filter:literal)?) => {
            compare!($table, concat!("SELECT ", $expression, " FROM public.", $table, $(" WHERE ", $filter,)? ";"))
        };
    }
    macro_rules! exact {
        ($table:literal, $fields:literal $(, $filter:literal)?) => {
            compare!($table, concat!("SELECT count(*), encode(sha256(convert_to(
                coalesce(string_agg(record, ',' ORDER BY record COLLATE \"C\"), ''), 'UTF8')), 'hex')
                FROM (SELECT json_build_array(", $fields, ")::text AS record FROM public.",
                $table, $(" WHERE ", $filter,)? ") entries;"))
        };
    }
    check!("events", "coalesce(max(ingested_at)::text, 'none')");
    check!(
        "mitigations",
        "max(updated_at), max(acknowledged_at), count(acknowledged_at)"
    );
    check!(
        "withdrawal_requests",
        "max(requested_at), max(completed_at)"
    );
    check!(
        "audit_log",
        "coalesce(max(timestamp)::text, 'none')",
        "(actor_type,actor_id,action) IS DISTINCT FROM ('system','startup','tag_origin_mode')"
    );
    exact!("operators", "operator_id, username, password_hash, role");
    exact!("api_tokens", "token_id, revoked_at");
    exact!("automation_controls", "pop, revision", "revision > 0");
    exact!(
        "notification_preferences",
        "operator_id, muted_events, quiet_hours_start, quiet_hours_end"
    );
    exact!(
        "oidc_identities",
        "identity_id, display_name, deleted_at, sign_in_cutoff"
    );
    Ok(())
}

fn swap_guard_sql(
    copy: &str,
    failed: &str,
    expected: &Status,
    live_pid: u32,
    copy_pid: u32,
    maintenance_pid: u32,
) -> Result<String> {
    let copy_oid = expected.copy.ok_or(STATE)?;
    let live_oid = expected.live;
    let cluster = &expected.cluster;
    if !valid_cluster(cluster) {
        return Err(CLUSTER);
    }
    Ok(format!(
        "SET search_path = pg_catalog; \
         BEGIN; \
         SET LOCAL lock_timeout = '2s'; \
         SET LOCAL statement_timeout = '0'; \
         LOCK TABLE pg_catalog.pg_database IN ACCESS EXCLUSIVE MODE; \
         DO $check$ \
         DECLARE \
           cluster text; live_oid oid; copy_oid oid; failed_oid oid; busy bigint; \
         BEGIN \
           IF pg_is_in_recovery() THEN RAISE EXCEPTION 'recovering'; END IF; \
           SELECT system_identifier::text INTO cluster FROM pg_control_system(); \
           IF cluster IS DISTINCT FROM {} THEN RAISE EXCEPTION 'cluster'; END IF; \
           IF NOT pg_try_advisory_xact_lock({SWAP_LOCK_KEY}) THEN RAISE EXCEPTION 'lock'; END IF; \
           IF EXISTS (SELECT 1 FROM pg_catalog.pg_locks l \
             WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1 \
               AND l.database = {live_oid}::oid \
               AND ((l.classid::bigint << 32) | l.objid::bigint) = {MIGRATION_LOCK_KEY}) \
           THEN RAISE EXCEPTION 'migrating'; END IF; \
           SELECT oid INTO live_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF live_oid IS DISTINCT FROM {}::oid THEN RAISE EXCEPTION 'live'; END IF; \
           SELECT oid INTO copy_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF copy_oid IS DISTINCT FROM {}::oid THEN RAISE EXCEPTION 'copy'; END IF; \
           SELECT oid INTO failed_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF failed_oid IS NOT NULL THEN RAISE EXCEPTION 'failed'; END IF; \
           PERFORM pg_stat_clear_snapshot(); \
           SELECT count(*) INTO busy FROM pg_catalog.pg_stat_activity \
             WHERE datname IN ({}, {}) AND backend_type = 'client backend' \
               AND pid NOT IN ({live_pid}, {copy_pid}, {maintenance_pid}); \
           IF busy > 0 THEN RAISE EXCEPTION 'busy'; END IF; \
         END \
         $check$;",
        literal(cluster),
        literal(LIVE),
        expected.live,
        literal(copy),
        copy_oid,
        literal(failed),
        literal(LIVE),
        literal(copy),
    ))
}

fn swap_finish_sql(copy: &str, failed: &str, expected: &Status) -> Result<String> {
    let copy_oid = expected.copy.ok_or(STATE)?;
    let mark = format!("{FAILED_MARK}{failed}");
    Ok(format!(
        "SET search_path = pg_catalog; \
         DO $check$ \
         DECLARE busy bigint; \
         BEGIN \
           FOR i IN 1..40 LOOP \
             PERFORM pg_stat_clear_snapshot(); \
             SELECT count(*) INTO busy FROM pg_catalog.pg_stat_activity \
               WHERE datname IN ({}, {}) AND backend_type = 'client backend'; \
             EXIT WHEN busy = 0; \
             PERFORM pg_sleep(0.05); \
           END LOOP; \
           IF busy > 0 THEN RAISE EXCEPTION 'busy'; END IF; \
         END \
         $check$; \
         ALTER DATABASE {} RENAME TO {}; \
         ALTER DATABASE {} RENAME TO {}; \
         COMMENT ON DATABASE {} IS {}; \
         DO $verify$ \
         DECLARE live_oid oid; failed_oid oid; old_copy_oid oid; \
         BEGIN \
           SELECT oid INTO live_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           SELECT oid INTO failed_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           SELECT oid INTO old_copy_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF live_oid IS DISTINCT FROM {}::oid \
              OR failed_oid IS DISTINCT FROM {}::oid \
              OR old_copy_oid IS NOT NULL \
           THEN RAISE EXCEPTION 'verify'; END IF; \
         END \
         $verify$; \
         COMMIT; \
         SELECT 'SWAPPED';",
        literal(LIVE),
        literal(copy),
        ident(LIVE),
        ident(failed),
        ident(copy),
        ident(LIVE),
        ident(failed),
        literal(&mark),
        literal(LIVE),
        literal(failed),
        literal(copy),
        copy_oid,
        expected.live,
    ))
}

fn archive_transaction_sql(copy: &str, archive: &str, expected: &Status) -> Result<String> {
    let copy_oid = expected.copy.ok_or(STATE)?;
    let cluster = &expected.cluster;
    if !valid_cluster(cluster) {
        return Err(CLUSTER);
    }
    let mark = format!("{ARCHIVED_MARK}{archive}");
    Ok(format!(
        "SET search_path = pg_catalog; \
         BEGIN; \
         SET LOCAL lock_timeout = '2s'; \
         SET LOCAL statement_timeout = '0'; \
         LOCK TABLE pg_catalog.pg_database IN ACCESS EXCLUSIVE MODE; \
         DO $check$ \
         DECLARE \
           cluster text; live_oid oid; copy_oid oid; archive_oid oid; busy bigint; \
         BEGIN \
           IF pg_is_in_recovery() THEN RAISE EXCEPTION 'recovering'; END IF; \
           SELECT system_identifier::text INTO cluster FROM pg_control_system(); \
           IF cluster IS DISTINCT FROM {} THEN RAISE EXCEPTION 'cluster'; END IF; \
           IF NOT pg_try_advisory_xact_lock({SWAP_LOCK_KEY}) THEN RAISE EXCEPTION 'lock'; END IF; \
           SELECT oid INTO live_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF live_oid IS DISTINCT FROM {}::oid THEN RAISE EXCEPTION 'live'; END IF; \
           SELECT oid INTO copy_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF copy_oid IS DISTINCT FROM {}::oid THEN RAISE EXCEPTION 'copy'; END IF; \
           SELECT oid INTO archive_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF archive_oid IS NOT NULL THEN RAISE EXCEPTION 'archive'; END IF; \
           FOR i IN 1..40 LOOP \
             PERFORM pg_stat_clear_snapshot(); \
             SELECT count(*) INTO busy FROM pg_catalog.pg_stat_activity \
               WHERE datname = {} AND pid <> pg_backend_pid() \
                 AND backend_type = 'client backend'; \
             EXIT WHEN busy = 0; \
             PERFORM pg_sleep(0.05); \
           END LOOP; \
           IF busy > 0 THEN RAISE EXCEPTION 'busy'; END IF; \
         END \
         $check$; \
         ALTER DATABASE {} RENAME TO {}; \
         COMMENT ON DATABASE {} IS {}; \
         DO $verify$ \
         DECLARE archive_oid oid; old_copy_oid oid; \
         BEGIN \
           SELECT oid INTO archive_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           SELECT oid INTO old_copy_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF archive_oid IS DISTINCT FROM {}::oid OR old_copy_oid IS NOT NULL \
           THEN RAISE EXCEPTION 'verify'; END IF; \
         END \
         $verify$; \
         COMMIT; \
         SELECT 'ARCHIVED';",
        literal(cluster),
        literal(LIVE),
        expected.live,
        literal(copy),
        copy_oid,
        literal(archive),
        literal(copy),
        ident(copy),
        ident(archive),
        ident(archive),
        literal(&mark),
        literal(archive),
        literal(copy),
        copy_oid,
    ))
}

async fn archive_transaction(pg: &str, copy: &str, archive: &str, expected: &Status) -> Result<()> {
    let script = archive_transaction_sql(copy, archive, expected)?;
    let output = run_psql(pg, "postgres", &script, TRANSACTION_LIMIT).await;
    match output {
        Ok(text) if text.lines().any(|line| line.trim() == "ARCHIVED") => Ok(()),
        _ => Err(ARCHIVE_FAILED),
    }
}

pub(super) async fn status(pg: &str, copy: &str, failed: &str) -> Result<Status> {
    if !valid_container(pg) {
        return Err(UNSAFE_NAME);
    }
    if !valid_database(copy)
        || !valid_database(failed)
        || copy == LIVE
        || failed == LIVE
        || copy == failed
    {
        return Err(UNSAFE_NAME);
    }
    let catalog = read_catalog(pg, copy, failed).await?;
    if catalog.recovering {
        return Err(RECOVERING);
    }
    if !valid_cluster(&catalog.cluster) {
        return Err(CLUSTER);
    }
    let live = parse_oid(catalog.live)?.ok_or(SERVER)?;
    let copy_oid = parse_oid(catalog.copy)?;
    let failed_oid = parse_oid(catalog.failed)?;
    let live_state = read_state(pg, LIVE).await?;
    if live_state.recovering {
        return Err(RECOVERING);
    }
    let schema = live_state.schema;
    if schema == 0 {
        return Err(SCHEMA);
    }
    let copy_state = match copy_oid {
        Some(_) => {
            let state = read_state(pg, copy).await?;
            if state.recovering {
                return Err(RECOVERING);
            }
            Some(state)
        }
        None => None,
    };
    let ready = ready_proof(&live_state, copy_state.as_ref())?;
    Ok(Status {
        cluster: catalog.cluster,
        live,
        copy: copy_oid,
        failed: failed_oid,
        schema,
        ready,
        migrating: live_state.migrating,
    })
}

pub(super) async fn swap(pg: &str, copy: &str, failed: &str, expected: &Status) -> Result<()> {
    if !valid_container(pg) {
        return Err(UNSAFE_NAME);
    }
    if !valid_database(copy)
        || !valid_database(failed)
        || copy == LIVE
        || failed == LIVE
        || copy == failed
        || !valid_failed_name(failed)
    {
        return Err(UNSAFE_NAME);
    }
    if !valid_cluster(&expected.cluster) {
        return Err(CLUSTER);
    }
    if expected.ready {
        return Err(READY);
    }
    if expected.copy.is_none() || expected.failed.is_some() {
        return Err(STATE);
    }
    if expected.migrating {
        return Err(BUSY);
    }
    let mut maintenance = timeout(CHECK_LIMIT, async {
        let (mut maintenance, mut live, mut copy_session) = tokio::try_join!(
            PgSession::open(pg, "postgres"),
            PgSession::open(pg, LIVE),
            PgSession::open(pg, copy)
        )?;
        let (maintenance_pid, live_pid, copy_pid) =
            tokio::try_join!(maintenance.pid(), live.pid(), copy_session.pid())?;
        let guard = swap_guard_sql(copy, failed, expected, live_pid, copy_pid, maintenance_pid)?;
        maintenance.query(&guard).await.map_err(|_| SWAP_FAILED)?;
        let (live_state, copy_state) =
            tokio::try_join!(session_state(&mut live), session_state(&mut copy_session))?;
        if live_state.recovering || copy_state.recovering {
            return Err(RECOVERING);
        }
        if live_state.migrating || copy_state.migrating {
            return Err(BUSY);
        }
        if live_state.schema != expected.schema || copy_state.schema >= live_state.schema {
            return Err(STATE);
        }
        if ready_proof(&live_state, Some(&copy_state))? {
            return Err(READY);
        }
        nothing_newer(&mut copy_session, &mut live).await?;
        tokio::try_join!(copy_session.close(), live.close())?;
        Ok::<_, &'static str>(maintenance)
    })
    .await
    .map_err(|_| "Checking for newer work timed out. No swap.")??;
    timeout(SWAP_LIMIT, async {
        let finish = swap_finish_sql(copy, failed, expected)?;
        let output = maintenance.query(&finish).await.map_err(|_| SWAP_FAILED)?;
        if !output.lines().any(|line| line.trim() == "SWAPPED") {
            return Err(SWAP_FAILED);
        }
        let _ = maintenance.close().await;
        Ok(())
    })
    .await
    .map_err(|_| SWAP_FAILED)?
}

pub(super) async fn archive(pg: &str, copy: &str, archive: &str, expected: &Status) -> Result<()> {
    if !valid_container(pg) {
        return Err(UNSAFE_NAME);
    }
    if !valid_database(copy)
        || !valid_database(archive)
        || copy == LIVE
        || archive == LIVE
        || copy == archive
        || !valid_archive_name(copy, archive)
    {
        return Err(UNSAFE_NAME);
    }
    archive_transaction(pg, copy, archive, expected).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn released_copy_matches_real_migrations_and_pre_ready_startup() {
        use prefixd::{
            config::{BgpConfig, Inventory, OperationMode},
            db::{Repository, RepositoryTrait, migrate},
            domain::SpeakerTarget,
        };
        use std::sync::Arc;
        use testcontainers::{ImageExt, runners::AsyncRunner};
        use testcontainers_modules::postgres::Postgres;

        let policy: serde_json::Value =
            serde_json::from_str(include_str!("../../../../../release/upgrades.json")).unwrap();
        let before = policy["releases"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|r| r["upgrades"].as_array().unwrap())
            .filter_map(|u| u["migration"]["schema_before"].as_i64())
            .max()
            .unwrap();
        let pg = timeout(
            QUERY_LIMIT,
            Postgres::default()
                .with_user(ROLE)
                .with_password(ROLE)
                .with_db_name(LIVE)
                .with_tag(
                    std::env::var("PREFIXD_TEST_POSTGRES_TAG")
                        .unwrap_or_else(|_| "16-alpine".into()),
                )
                .start(),
        )
        .await
        .unwrap()
        .unwrap();
        let url = format!(
            "postgres://prefixd:prefixd@{}:{}/prefixd",
            pg.get_host().await.unwrap(),
            pg.get_host_port_ipv4(5432).await.unwrap()
        );
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        for &(version, _, sql) in migrate::MIGRATIONS {
            if i64::from(version) > before {
                break;
            }
            sqlx::raw_sql(sql).execute(&pool).await.unwrap();
        }
        for &(version, name, _) in migrate::MIGRATIONS {
            if i64::from(version) > before {
                break;
            }
            sqlx::query("INSERT INTO schema_migrations(version,name) VALUES ($1,$2)")
                .bind(version)
                .bind(name)
                .execute(&pool)
                .await
                .unwrap();
        }
        let bgp: BgpConfig = serde_json::from_str(r#"{"mode":"gobgp","gobgp_grpc":"127.0.0.1:50051","local_asn":64500,"router_id":"192.0.2.1"}"#).unwrap();
        let target = SpeakerTarget::from_config(&bgp).unwrap();
        Repository::new(pool.clone())
            .register_speaker_target("test", &target, false)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO mitigations (mitigation_id,scope_hash,pop,victim_ip,vector,match_json,
            action_type,status,created_at,updated_at,expires_at,triggering_event_id,last_event_id)
            VALUES (gen_random_uuid(),'test','test','192.0.2.2','udp','{}','discard','active',
                    now(),now(),now()+interval '1 hour',gen_random_uuid(),gen_random_uuid())",
        )
        .execute(&pool)
        .await
        .unwrap();
        let million = std::env::var_os("PREFIXD_TEST_MILLION_EVENTS").is_some();
        let seed_events: i64 = if million { 1_000_000 } else { 1_000 };
        sqlx::query("INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at, victim_ip, vector, top_dst_ports_json) SELECT gen_random_uuid(), 'seed-' || g, 'seed', now() - (g || ' seconds')::interval, now() - (g || ' seconds')::interval, '192.0.2.' || ((g % 250) + 1), 'udp_flood', '[]' FROM generate_series(1, $1::bigint) AS g")
            .bind(seed_events)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        run_psql(
            pg.id(),
            "postgres",
            "CREATE DATABASE prefixd_before_test TEMPLATE prefixd;",
            QUERY_LIMIT,
        )
        .await
        .unwrap();
        let pool = prefixd::db::init_postgres_pool(&url).await.unwrap();
        let repo = Arc::new(Repository::new(pool.clone()));
        let binding = repo
            .register_speaker_target("test", &target, false)
            .await
            .unwrap();
        assert_eq!(
            repo.tag_unknown_origin("test", OperationMode::Enforced)
                .await
                .unwrap(),
            1
        );
        let (_fence, _starting) = prefixd::fence::start_controller(
            url.parse().unwrap(),
            &binding.owner(),
            &["192.0.2.7/32".into()],
            repo,
            Arc::new(Inventory::new(vec![])),
            Duration::from_secs(5),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let mut live = PgSession::open(pg.id(), LIVE).await.unwrap();
        let mut copy = PgSession::open(pg.id(), "prefixd_before_test")
            .await
            .unwrap();
        assert_eq!(
            i64::from(session_state(&mut copy).await.unwrap().schema),
            before
        );
        assert_eq!(
            i64::from(session_state(&mut live).await.unwrap().schema),
            i64::from(migrate::LATEST_VERSION)
        );
        for session in [&mut live, &mut copy] {
            let count = session
                .query("SELECT count(*) FROM public.events;")
                .await
                .unwrap();
            assert_eq!(count.trim(), seed_events.to_string());
        }
        // Reproduce the connection guard, including on tables large enough
        // for PostgreSQL to choose a parallel scan.
        let mut guard = PgSession::open(pg.id(), "postgres").await.unwrap();
        guard
            .query("BEGIN; LOCK pg_catalog.pg_database IN ACCESS EXCLUSIVE MODE;")
            .await
            .unwrap();
        let started = std::time::Instant::now();
        timeout(CHECK_LIMIT, nothing_newer(&mut copy, &mut live))
            .await
            .unwrap()
            .unwrap();
        let elapsed = started.elapsed();
        guard.query("ROLLBACK;").await.unwrap();
        if million {
            eprintln!("nothing_newer with 1,000,000 events: {elapsed:?}");
            assert!(
                elapsed < Duration::from_secs(1),
                "nothing_newer with 1,000,000 events took {elapsed:?}"
            );
        }

        // Derived and background rows pass; receipts and promises still refuse.
        for (sql, table) in [
            (
                "INSERT INTO signal_groups (group_id, victim_ip, vector, window_expires_at,
                    derived_confidence)
                 VALUES (gen_random_uuid(), '192.0.2.90', 'udp_flood',
                    now() + interval '1 hour', 0.1)",
                "",
            ),
            (
                "UPDATE events SET outcome = 'failed'
                 WHERE event_id = (SELECT event_id FROM events LIMIT 1)",
                "",
            ),
            (
                "INSERT INTO automation_controls (pop) VALUES ('harmless-pop')",
                "",
            ),
            (
                "UPDATE automation_controls SET revision = 1 WHERE pop = 'harmless-pop'",
                "automation_controls",
            ),
            (
                "UPDATE audit_log SET actor_type = 'operator' WHERE action = 'tag_origin_mode'",
                "audit_log",
            ),
            (
                "UPDATE mitigations SET acknowledged_at = now()",
                "mitigations",
            ),
            (
                "INSERT INTO events (event_id, external_event_id, source, event_timestamp,
                    ingested_at, victim_ip, vector, top_dst_ports_json)
                 VALUES (gen_random_uuid(), 'future-event', 'seed',
                    now() + interval '1 hour', now() + interval '1 hour',
                    '192.0.2.91', 'udp_flood', '[]')",
                "events",
            ),
            (
                "ALTER TABLE events RENAME COLUMN ingested_at TO missing",
                "events",
            ),
        ] {
            // Keep the harmless rows. Roll each conflicting write back so
            // that it cannot mask the next one. A failed query ends psql.
            if table.is_empty() {
                sqlx::query(sql).execute(&pool).await.unwrap();
                nothing_newer(&mut copy, &mut live).await.unwrap();
            } else {
                live.query(&format!("BEGIN; SET LOCAL search_path = public; {sql};"))
                    .await
                    .unwrap();
                let reason = nothing_newer(&mut copy, &mut live).await.unwrap_err();
                assert!(reason.contains(table), "{table}: {reason}");
                assert_eq!(newer_work(reason), !sql.starts_with("ALTER"));
                if !sql.starts_with("ALTER") {
                    live.query("ROLLBACK;").await.unwrap();
                }
            }
        }
    }

    #[test]
    fn names_are_strict_and_match_rollback_allowlist() {
        assert!(valid_database("prefixd_before_0_32_0"));
        assert!(!valid_database("postgres"));
        assert!(!valid_database("bad-name"));
        assert!(!valid_database("bad'name"));
        assert!(valid_container("prefixd-postgres-1"));
        assert!(!valid_container("--privileged"));
        assert!(valid_failed_name("prefixd_failed_20261226_211530"));
        assert!(valid_failed_name("prefixd_failed_20261226_2115"));
        assert!(!valid_failed_name("prefixd_failed_20261226"));
        assert!(!valid_failed_name("prefixd_failed_20261226_211530_extra"));
        assert!(valid_archive_name(
            "prefixd_before_0_32_0",
            "prefixd_before_0_32_0_20261226_211530_abcdef12"
        ));
        assert!(!valid_archive_name(
            "prefixd_before_0_32_0",
            "prefixd_before_0_32_1_20261226_211530_abcdef12"
        ));
        assert!(!valid_archive_name(
            "prefixd_before_0_32_0",
            "prefixd_before_0_32_0_20261226_211530_ABCDEF12"
        ));
    }
}
