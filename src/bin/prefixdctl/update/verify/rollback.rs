//! PostgreSQL state for going back after a failed controller start.
//!
//! Every value that comes from the database is classified here and never
//! printed. Public functions return only fixed, safe reasons. All statements
//! run through `docker exec` against the bundled PostgreSQL container; the
//! caller stops the controller first.

use super::compose;
use serde::Deserialize;
use serde_json::Value;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    process::Stdio,
    time::Duration,
};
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
const SWAP_LIMIT: Duration = Duration::from_secs(10);
const MAX_SCHEMA: u32 = 46;
const ARCHIVED_MARK: &str = "prefixd_upgrade_archive:";
const FAILED_MARK: &str = "prefixd_upgrade_failed:";

// `prefixdm`, the migration bootstrap advisory lock. Holding it means a
// migration session is working or waiting, including between migration files.
const MIGRATION_LOCK_KEY: i64 = 0x7072_6566_6978_646d;
// Single-bigint advisory key reserved for rollback swaps and archives.
const SWAP_LOCK_KEY: i64 = 0x7072_6566_7377_6170;
const SESSION_MARKER: &str = "PREFIXDCTL_UPDATE_SESSION_7f3a9c2e";

const KNOWN_MIGRATIONS: &[(u32, &str)] = &[
    (40, "unban_hold_requested"),
    (41, "operations_incident_kind"),
    (42, "outgoing_attacks"),
    (43, "victim_lookup_parallel_safe"),
    (44, "outgoing_report_index"),
    (45, "provider_blackholes"),
    (46, "controller_ready"),
];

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
const EQUIV: &str = "The live database contains or changed data that the copy does not have";
const NO_SWAP: &str =
    "The live database has no migration that the old version does not know; no swap is needed";
const NO_ARCHIVE: &str =
    "The copy database cannot be archived while the live database schema differs from it";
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

#[derive(Deserialize, Clone)]
struct Migration {
    version: u32,
    name: String,
    applied_at: String,
}

#[derive(Deserialize, Clone, PartialEq, Eq)]
struct ReadyRow {
    owner: String,
    version: String,
    ready_at: String,
}

#[derive(Deserialize)]
struct StateWire {
    recovering: bool,
    migrations: Vec<Migration>,
    ready_table: bool,
    migrating: bool,
}

struct State {
    recovering: bool,
    migrations: Vec<Migration>,
    ready_table: bool,
    ready: Vec<ReadyRow>,
    migrating: bool,
}

#[derive(Deserialize, Clone)]
struct Column {
    name: String,
    #[serde(rename = "type")]
    data_type: String,
}

#[derive(Deserialize, Clone)]
struct TableInfo {
    schema: String,
    table: String,
    columns: Vec<Column>,
}

#[derive(Deserialize)]
struct MetaWire {
    recovering: bool,
    migrations: Vec<Migration>,
    tables: Vec<TableInfo>,
}

struct Meta {
    recovering: bool,
    migrations: BTreeMap<u32, Migration>,
    tables: BTreeMap<(String, String), TableInfo>,
    max: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Exact,
    Mitigations,
    Incidents,
    Safelist,
    AttackEnds,
    Audit,
    Targets,
    Bindings,
    Ready,
    Skip,
}

struct ColumnMap {
    out_name: String,
    copy_name: String,
    live_name: String,
}

struct Mapping {
    schema: String,
    table: String,
    columns: Vec<ColumnMap>,
    live_extras: Vec<String>,
    kind: Kind,
}

struct Plan {
    mappings: Vec<Mapping>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Copy,
    Live,
}

#[derive(Deserialize)]
struct ExactWire {
    digests: BTreeMap<String, Value>,
    violations: BTreeMap<String, u64>,
}

struct PgSession {
    child: Child,
    stdin: ChildStdin,
    lines: Lines<BufReader<ChildStdout>>,
}

struct SessionRows<'a> {
    session: &'a mut PgSession,
    done: bool,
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

    async fn stream<'a>(&'a mut self, script: &str) -> Result<SessionRows<'a>> {
        self.send(script).await?;
        Ok(SessionRows {
            session: self,
            done: false,
        })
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

impl SessionRows<'_> {
    async fn next(&mut self) -> Result<Option<String>> {
        if self.done {
            return Ok(None);
        }
        match timeout(QUERY_LIMIT, self.session.lines.next_line()).await {
            Ok(Ok(Some(line))) if line == SESSION_MARKER => {
                self.done = true;
                Ok(None)
            }
            Ok(Ok(Some(line))) => Ok(Some(line)),
            _ => Err(SERVER),
        }
    }

    async fn finish(mut self) -> Result<()> {
        while self.next().await?.is_some() {}
        Ok(())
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

fn qualified(m: &Mapping) -> String {
    format!("{}.{}", ident(&m.schema), ident(&m.table))
}

fn table_key(m: &Mapping) -> String {
    format!("{}.{}", m.schema, m.table)
}

fn json_object(entries: Vec<String>) -> String {
    if entries.is_empty() {
        "'{}'::jsonb".to_string()
    } else {
        format!("jsonb_build_object({})", entries.join(", "))
    }
}

fn json_expr(m: &Mapping, side: Side, include_extras: bool) -> String {
    let mut fields = Vec::with_capacity(m.columns.len() + m.live_extras.len());
    for column in &m.columns {
        let source = match side {
            Side::Copy => &column.copy_name,
            Side::Live => &column.live_name,
        };
        fields.push(format!("{}, {}", literal(&column.out_name), ident(source)));
    }
    if side == Side::Live && include_extras {
        for extra in &m.live_extras {
            fields.push(format!("{}, {}", literal(extra), ident(extra)));
        }
    }
    json_object(fields)
}

fn fingerprint_sql(m: &Mapping, side: Side, filter: Option<&str>) -> String {
    let expr = json_expr(m, side, false);
    let filter = filter
        .map(|clause| format!(" WHERE {clause}"))
        .unwrap_or_default();
    format!(
        "(SELECT json_build_array(count(*), \
         coalesce(sum(('x'||substr(h,1,15))::bit(60)::bigint::numeric),0)::text, \
         coalesce(sum(('x'||substr(h,16,15))::bit(60)::bigint::numeric),0)::text, \
         coalesce(sum(('x'||substr(h,31,15))::bit(60)::bigint::numeric),0)::text, \
         coalesce(sum(('x'||substr(h,46,15))::bit(60)::bigint::numeric),0)::text, \
         coalesce(sum(('x'||substr(h,61,4))::bit(16)::bigint::numeric),0)::text) \
         FROM (SELECT encode(sha256(convert_to(({expr})::text, 'UTF8')), 'hex') AS h FROM {}{filter}) AS rows)",
        qualified(m)
    )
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
    format!(
        "SET lock_timeout = '2s'; SET statement_timeout = '10s'; {SESSION_SETUP} \
         SELECT json_build_object(\
         'recovering', pg_is_in_recovery(), \
         'migrations', (SELECT coalesce(json_agg(json_build_object(\
             'version', version, 'name', name, 'applied_at', applied_at::text) \
             ORDER BY version), '[]'::json) FROM public.schema_migrations), \
         'ready_table', to_regclass('public.controller_ready') IS NOT NULL, \
         'migrating', EXISTS(SELECT 1 FROM pg_locks l \
             WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1 \
               AND l.database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database()) \
               AND ((l.classid::bigint << 32) | l.objid::bigint) = {MIGRATION_LOCK_KEY}))::text;"
    )
}

async fn read_state(pg: &str, database: &str) -> Result<State> {
    let output = run_psql(pg, database, &state_sql(), STATUS_LIMIT).await?;
    let wire: StateWire = serde_json::from_str(output.trim()).map_err(|_| SERVER)?;
    let ready = if wire.ready_table {
        let script = format!(
            "{SESSION_SETUP} SET lock_timeout = '2s'; SET statement_timeout = '10s'; \
             SELECT coalesce(json_agg(json_build_object(\
                 'owner', owner, 'version', version, 'ready_at', ready_at::text) \
                 ORDER BY owner), '[]'::json)::text FROM public.controller_ready;"
        );
        let rows = run_psql(pg, database, &script, STATUS_LIMIT).await?;
        serde_json::from_str(rows.trim()).map_err(|_| SERVER)?
    } else {
        Vec::new()
    };
    Ok(State {
        recovering: wire.recovering,
        migrations: wire.migrations,
        ready_table: wire.ready_table,
        ready,
        migrating: wire.migrating,
    })
}

fn state_max(state: &State) -> u32 {
    state
        .migrations
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(0)
}

fn migration_present(state: &State, version: u32) -> bool {
    state.migrations.iter().any(|m| m.version == version)
}

fn ready_proof(live: &State, copy: Option<&State>) -> Result<bool> {
    let live_46 = migration_present(live, 46);
    if live_46 != live.ready_table {
        return Err(SCHEMA);
    }
    if let Some(copy) = copy {
        let copy_46 = migration_present(copy, 46);
        if copy_46 != copy.ready_table {
            return Err(SCHEMA);
        }
        if state_max(live) < state_max(copy) {
            return Err(SCHEMA);
        }
    }
    if !live_46 {
        return Ok(false);
    }
    let copy_rows: &[ReadyRow] = copy
        .filter(|copy| copy.ready_table)
        .map(|copy| copy.ready.as_slice())
        .unwrap_or(&[]);
    Ok(live.ready.iter().any(|row| !copy_rows.contains(row)))
}

fn meta_sql() -> String {
    format!(
        "{SESSION_SETUP} SELECT json_build_object(\
         'recovering', pg_is_in_recovery(), \
         'migrations', (SELECT coalesce(json_agg(json_build_object(\
             'version', version, 'name', name, 'applied_at', applied_at::text) \
             ORDER BY version), '[]'::json) FROM public.schema_migrations), \
         'tables', (SELECT coalesce(json_agg(json_build_object(\
             'schema', n.nspname, 'table', c.relname, \
             'columns', (SELECT coalesce(json_agg(json_build_object(\
                 'name', a.attname, \
                 'type', format_type(a.atttypid, a.atttypmod)) ORDER BY a.attnum), '[]'::json) \
                 FROM pg_catalog.pg_attribute a \
                 WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped)) \
             ORDER BY n.nspname, c.relname), '[]'::json) \
           FROM pg_catalog.pg_class c \
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
           WHERE c.relkind IN ('r', 'p') AND c.relpersistence <> 't' \
             AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
             AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\' \
             AND n.nspname NOT LIKE 'pg\\_temp\\_%' ESCAPE '\\'))::text;"
    )
}

fn parse_meta(output: &str) -> Result<Meta> {
    let wire: MetaWire = serde_json::from_str(output.trim()).map_err(|_| SERVER)?;
    let mut migrations = BTreeMap::new();
    for migration in wire.migrations {
        if migrations.insert(migration.version, migration).is_some() {
            return Err(SCHEMA);
        }
    }
    let max = migrations.keys().next_back().copied().unwrap_or(0);
    let mut tables = BTreeMap::new();
    for table in wire.tables {
        let key = (table.schema.clone(), table.table.clone());
        if tables.insert(key, table).is_some() {
            return Err(SCHEMA);
        }
    }
    Ok(Meta {
        recovering: wire.recovering,
        migrations,
        tables,
        max,
    })
}

async fn read_meta_session(session: &mut PgSession) -> Result<Meta> {
    let output = session.query(&meta_sql()).await?;
    parse_meta(&output)
}

fn classify(schema: &str, table: &str) -> Kind {
    if schema != "public" {
        return Kind::Exact;
    }
    match table {
        "schema_migrations" => Kind::Skip,
        "controller_ready" => Kind::Ready,
        "mitigations" => Kind::Mitigations,
        "operations_incidents" => Kind::Incidents,
        "safelist" => Kind::Safelist,
        "attack_ends" => Kind::AttackEnds,
        "audit_log" => Kind::Audit,
        "speaker_targets" => Kind::Targets,
        "speaker_pop_bindings" => Kind::Bindings,
        _ => Kind::Exact,
    }
}

fn validate_special_columns(kind: Kind, columns: &[ColumnMap]) -> Result<()> {
    let names: BTreeSet<&str> = columns.iter().map(|c| c.out_name.as_str()).collect();
    let required: &[&str] = match kind {
        Kind::Mitigations => &["mitigation_id", "origin_mode", "status", "pop"],
        Kind::Incidents => &["incident_id", "causes", "resolved_at"],
        Kind::Safelist => &["prefix", "added_at", "added_by", "reason", "expires_at"],
        Kind::AttackEnds => &["event_id", "ended_at", "ended_by"],
        Kind::Audit => &[
            "audit_id",
            "timestamp",
            "schema_version",
            "actor_type",
            "actor_id",
            "action",
            "target_type",
            "target_id",
            "details_json",
        ],
        Kind::Targets => &[
            "target_id",
            "backend",
            "endpoint",
            "routing_namespace",
            "created_at",
        ],
        Kind::Bindings => &["pop", "target_id", "created_at"],
        Kind::Ready => &["owner", "version", "ready_at"],
        Kind::Exact | Kind::Skip => &[],
    };
    if required.iter().any(|name| !names.contains(name)) {
        return Err(SCHEMA);
    }
    Ok(())
}

fn plan_equivalence(copy: &Meta, live: &Meta) -> Result<Plan> {
    if copy.recovering || live.recovering {
        return Err(RECOVERING);
    }
    let copy_max = copy.max;
    let live_max = live.max;
    if copy_max == 0 || live_max == 0 {
        return Err(SCHEMA);
    }
    if copy_max > MAX_SCHEMA || live_max > MAX_SCHEMA {
        return Err(SCHEMA);
    }
    if live_max < copy_max {
        return Err(SCHEMA);
    }
    if live_max == copy_max {
        return Err(NO_SWAP);
    }
    for (version, recorded) in &copy.migrations {
        match live.migrations.get(version) {
            Some(live_recorded)
                if live_recorded.name == recorded.name
                    && live_recorded.applied_at == recorded.applied_at => {}
            _ => return Err(SCHEMA),
        }
    }
    let mut extra = BTreeSet::new();
    for version in copy_max + 1..=live_max {
        let Some(recorded) = live.migrations.get(&version) else {
            return Err(SCHEMA);
        };
        let Some((_, name)) = KNOWN_MIGRATIONS
            .iter()
            .find(|(known_version, _)| *known_version == version)
        else {
            return Err(SCHEMA);
        };
        if recorded.name != *name {
            return Err(SCHEMA);
        }
        extra.insert(version);
    }
    for version in live.migrations.keys() {
        if !copy.migrations.contains_key(version) && !extra.contains(version) {
            return Err(SCHEMA);
        }
    }

    let mut mappings = Vec::new();
    for ((schema, table), copy_table) in &copy.tables {
        let key = (schema.clone(), table.clone());
        let live_table = live.tables.get(&key).ok_or(SCHEMA)?;
        let mut live_columns: BTreeMap<&str, &Column> = BTreeMap::new();
        for column in &live_table.columns {
            if live_columns.insert(column.name.as_str(), column).is_some() {
                return Err(SCHEMA);
            }
        }
        let mut used_live = BTreeSet::new();
        let mut columns = Vec::new();
        for copy_column in &copy_table.columns {
            let live_name = if live_columns.contains_key(copy_column.name.as_str()) {
                copy_column.name.clone()
            } else if schema == "public"
                && table == "mitigations"
                && copy_column.name == "unban_hold_until"
                && live_columns.contains_key("unban_hold_requested_until")
            {
                if !extra.contains(&40) {
                    return Err(SCHEMA);
                }
                "unban_hold_requested_until".to_string()
            } else {
                return Err(SCHEMA);
            };
            let live_column = live_columns.get(live_name.as_str()).ok_or(SCHEMA)?;
            if live_column.data_type != copy_column.data_type {
                return Err(SCHEMA);
            }
            if !used_live.insert(live_name.clone()) {
                return Err(SCHEMA);
            }
            columns.push(ColumnMap {
                out_name: copy_column.name.clone(),
                copy_name: copy_column.name.clone(),
                live_name,
            });
        }
        let live_extras: Vec<String> = live_table
            .columns
            .iter()
            .filter(|column| !used_live.contains(&column.name))
            .map(|column| column.name.clone())
            .collect();
        let (allowed, required): (&[&str], Option<u32>) = match (schema.as_str(), table.as_str()) {
            ("public", "events") => (&["customer_id", "sent_bps", "sent_pps"], Some(42)),
            ("public", "mitigations") => (&["upstreams"], Some(45)),
            ("public", "operations_incidents") => (&["kind"], Some(41)),
            _ => (&[], None),
        };
        if live_extras
            .iter()
            .any(|name| !allowed.contains(&name.as_str()))
        {
            return Err(SCHEMA);
        }
        match required {
            Some(version) if extra.contains(&version) => {
                for name in allowed {
                    if !live_extras.iter().any(|extra_name| extra_name == name) {
                        return Err(SCHEMA);
                    }
                    let column = live_columns.get(*name).ok_or(SCHEMA)?;
                    let expected_type = match (table.as_str(), *name) {
                        ("events", "customer_id") => "text",
                        ("events", "sent_bps" | "sent_pps") => "bigint",
                        ("mitigations", "upstreams") => "jsonb",
                        ("operations_incidents", "kind") => "text",
                        _ => return Err(SCHEMA),
                    };
                    if column.data_type != expected_type {
                        return Err(SCHEMA);
                    }
                }
            }
            _ => {
                if !live_extras.is_empty() {
                    return Err(SCHEMA);
                }
            }
        }
        let kind = classify(schema, table);
        validate_special_columns(kind, &columns)?;
        mappings.push(Mapping {
            schema: schema.clone(),
            table: table.clone(),
            columns,
            live_extras,
            kind,
        });
    }

    for ((schema, table), live_table) in &live.tables {
        if copy.tables.contains_key(&(schema.clone(), table.clone())) {
            continue;
        }
        if schema == "public" && table == "controller_ready" && extra.contains(&46) {
            let names: BTreeSet<&str> = live_table
                .columns
                .iter()
                .map(|column| column.name.as_str())
                .collect();
            let expected: BTreeSet<&str> = ["owner", "version", "ready_at"].into_iter().collect();
            if names != expected {
                return Err(SCHEMA);
            }
        } else {
            return Err(SCHEMA);
        }
    }

    let live_column_names = |schema: &str, table: &str| -> Option<BTreeSet<&str>> {
        live.tables
            .get(&(schema.to_string(), table.to_string()))
            .map(|info| info.columns.iter().map(|c| c.name.as_str()).collect())
    };
    if extra.contains(&40) {
        let columns = live_column_names("public", "mitigations").ok_or(SCHEMA)?;
        if !columns.contains("unban_hold_requested_until") || columns.contains("unban_hold_until") {
            return Err(SCHEMA);
        }
    }
    if extra.contains(&41) {
        let columns = live_column_names("public", "operations_incidents").ok_or(SCHEMA)?;
        if !columns.contains("kind") {
            return Err(SCHEMA);
        }
    }
    if extra.contains(&42) {
        let columns = live_column_names("public", "events").ok_or(SCHEMA)?;
        if ["customer_id", "sent_bps", "sent_pps"]
            .iter()
            .any(|name| !columns.contains(name))
        {
            return Err(SCHEMA);
        }
    }
    if extra.contains(&45) {
        let columns = live_column_names("public", "mitigations").ok_or(SCHEMA)?;
        if !columns.contains("upstreams") {
            return Err(SCHEMA);
        }
    }
    if extra.contains(&46)
        && !live
            .tables
            .contains_key(&("public".to_string(), "controller_ready".to_string()))
    {
        return Err(SCHEMA);
    }
    Ok(Plan { mappings })
}

fn object_map(rows: Vec<Value>, key: &str) -> Result<BTreeMap<String, Value>> {
    let mut map = BTreeMap::new();
    for row in rows {
        let id = row
            .get(key)
            .and_then(Value::as_str)
            .ok_or(EQUIV)?
            .to_string();
        if map.insert(id, row).is_some() {
            return Err(EQUIV);
        }
    }
    Ok(map)
}

fn get_str<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value.get(key).and_then(Value::as_str).ok_or(EQUIV)
}

async fn fetch_objects(
    session: &mut PgSession,
    mapping: &Mapping,
    side: Side,
    filter: Option<&str>,
) -> Result<Vec<Value>> {
    let expr = json_expr(mapping, side, side == Side::Live);
    let filter = filter
        .map(|clause| format!(" WHERE {clause}"))
        .unwrap_or_default();
    let script = format!(
        "{SESSION_SETUP} SELECT coalesce(jsonb_agg(row), '[]'::jsonb)::text \
         FROM (SELECT {expr} AS row FROM {}{filter}) AS rows;",
        qualified(mapping)
    );
    let output = session.query(&script).await?;
    serde_json::from_str(output.trim()).map_err(|_| SERVER)
}

fn fingerprint_value(output: &str) -> Result<Value> {
    serde_json::from_str(output.trim()).map_err(|_| SERVER)
}

async fn compare_exact(
    copy_session: &mut PgSession,
    live_session: &mut PgSession,
    exact: &[&Mapping],
) -> Result<()> {
    let mut copy_entries = Vec::new();
    let mut live_entries = Vec::new();
    let mut violation_entries = Vec::new();
    for mapping in exact {
        let key = literal(&table_key(mapping));
        copy_entries.push(format!(
            "{key}, {}",
            fingerprint_sql(mapping, Side::Copy, None)
        ));
        live_entries.push(format!(
            "{key}, {}",
            fingerprint_sql(mapping, Side::Live, None)
        ));
        if !mapping.live_extras.is_empty() {
            let condition = mapping
                .live_extras
                .iter()
                .map(|name| format!("{} IS NOT NULL", ident(name)))
                .collect::<Vec<_>>()
                .join(" OR ");
            violation_entries.push(format!(
                "{key}, (SELECT count(*) FROM {} WHERE {condition})",
                qualified(mapping)
            ));
        }
    }
    let copy_script = format!(
        "{SESSION_SETUP} SELECT json_build_object('digests', {}, 'violations', {})::text;",
        json_object(copy_entries),
        json_object(Vec::new())
    );
    let live_script = format!(
        "{SESSION_SETUP} SELECT json_build_object('digests', {}, 'violations', {})::text;",
        json_object(live_entries),
        json_object(violation_entries)
    );
    let copy_out = copy_session.query(&copy_script).await?;
    let live_out = live_session.query(&live_script).await?;
    let copy_wire: ExactWire = serde_json::from_str(copy_out.trim()).map_err(|_| SERVER)?;
    let live_wire: ExactWire = serde_json::from_str(live_out.trim()).map_err(|_| SERVER)?;
    for mapping in exact {
        let key = table_key(mapping);
        if !copy_wire.digests.contains_key(&key)
            || copy_wire.digests.get(&key) != live_wire.digests.get(&key)
        {
            return Err(match mapping.table.as_str() {
                "withdrawal_requests" => "Withdrawal requests differ. No swap.",
                "events" => "Events differ. No swap.",
                "operators" => "Operators differ. No swap.",
                "api_tokens" => "API tokens differ. No swap.",
                "automation_controls" | "automation_paused_events" => "Pauses differ. No swap.",
                _ => "Application data differs. No swap.",
            });
        }
    }
    if live_wire.violations.values().any(|count| *count != 0)
        || copy_wire.violations.values().any(|count| *count != 0)
    {
        return Err(EQUIV);
    }
    Ok(())
}

fn split_key(line: &str) -> Result<(&str, &str)> {
    line.split_once('\t').ok_or(SERVER)
}

async fn merge_keyed(
    copy_session: &mut PgSession,
    live_session: &mut PgSession,
    copy_script: &str,
    live_script: &str,
    mut compare: impl FnMut(&str, &str, &str) -> Result<()>,
) -> Result<()> {
    let mut copy = copy_session.stream(copy_script).await?;
    let mut live = live_session.stream(live_script).await?;
    let mut copy_line = copy.next().await?;
    let mut live_line = live.next().await?;
    loop {
        let advance = match (&copy_line, &live_line) {
            (None, None) => break,
            (Some(_), None) | (None, Some(_)) => return Err(EQUIV),
            (Some(copy_text), Some(live_text)) => {
                let (copy_key, copy_payload) = split_key(copy_text)?;
                let (live_key, live_payload) = split_key(live_text)?;
                match copy_key.cmp(live_key) {
                    Ordering::Equal => {
                        compare(copy_key, copy_payload, live_payload)?;
                        true
                    }
                    Ordering::Less | Ordering::Greater => return Err(EQUIV),
                }
            }
        };
        if advance {
            copy_line = copy.next().await?;
            live_line = live.next().await?;
        }
    }
    copy.finish().await?;
    live.finish().await?;
    Ok(())
}

fn stream_script(mapping: &Mapping, side: Side, key_name: &str) -> Result<String> {
    let key = mapping
        .columns
        .iter()
        .find(|column| column.out_name == key_name)
        .ok_or(SCHEMA)?;
    let source = match side {
        Side::Copy => &key.copy_name,
        Side::Live => &key.live_name,
    };
    let expr = json_expr(mapping, side, side == Side::Live);
    Ok(format!(
        "{SESSION_SETUP} SELECT ({})::text || chr(9) || ({expr})::text \
         FROM {} ORDER BY ({})::text COLLATE \"C\";",
        ident(source),
        qualified(mapping),
        ident(source)
    ))
}

fn attack_script(mapping: &Mapping, side: Side) -> String {
    let expr = json_expr(mapping, side, false);
    format!(
        "{SESSION_SETUP} SELECT ({expr})::text FROM {} \
         ORDER BY ({expr})::text COLLATE \"C\";",
        qualified(mapping)
    )
}

fn attack_row_allowed(line: &str) -> Result<()> {
    let value: Value = serde_json::from_str(line).map_err(|_| SERVER)?;
    if get_str(&value, "ended_by")? == "safelist" {
        Ok(())
    } else {
        Err(EQUIV)
    }
}

async fn compare_attack_ends(
    copy_session: &mut PgSession,
    live_session: &mut PgSession,
    mapping: &Mapping,
) -> Result<()> {
    let copy_script = attack_script(mapping, Side::Copy);
    let live_script = attack_script(mapping, Side::Live);
    let mut copy = copy_session.stream(&copy_script).await?;
    let mut live = live_session.stream(&live_script).await?;
    let mut copy_line = copy.next().await?;
    let mut live_line = live.next().await?;
    loop {
        enum Step {
            Done,
            AdvanceLive,
            AdvanceBoth,
        }
        let step = match (&copy_line, &live_line) {
            (None, None) => Step::Done,
            (Some(_), None) => return Err(EQUIV),
            (None, Some(_)) => {
                attack_row_allowed(live_line.as_deref().ok_or(SERVER)?)?;
                Step::AdvanceLive
            }
            (Some(copy_text), Some(live_text)) => match copy_text.cmp(live_text) {
                Ordering::Equal => Step::AdvanceBoth,
                Ordering::Less => return Err(EQUIV),
                Ordering::Greater => {
                    attack_row_allowed(live_text)?;
                    Step::AdvanceLive
                }
            },
        };
        match step {
            Step::Done => break,
            Step::AdvanceLive => live_line = live.next().await?,
            Step::AdvanceBoth => {
                copy_line = copy.next().await?;
                live_line = live.next().await?;
            }
        }
    }
    copy.finish().await?;
    live.finish().await?;
    Ok(())
}

fn compare_mitigation_row(
    copy: &Value,
    live: &Value,
    changes: &mut BTreeMap<(String, String), u64>,
) -> Result<()> {
    let copy_map = copy.as_object().ok_or(EQUIV)?;
    let live_map = live.as_object().ok_or(EQUIV)?;
    for (key, value) in copy_map {
        if key == "origin_mode" {
            continue;
        }
        if live_map.get(key) != Some(value) {
            return Err(EQUIV);
        }
    }
    let copy_origin = copy_map.get("origin_mode").ok_or(EQUIV)?;
    let live_origin = live_map.get("origin_mode").ok_or(EQUIV)?;
    if copy_origin != live_origin {
        if !copy_origin.is_null() {
            return Err(EQUIV);
        }
        let Some(mode) = live_origin.as_str() else {
            return Err(EQUIV);
        };
        if !matches!(mode, "dry-run" | "enforced") {
            return Err(EQUIV);
        }
        if !matches!(get_str(copy, "status")?, "active" | "escalated") {
            return Err(EQUIV);
        }
        let pop = get_str(copy, "pop")?;
        if pop.is_empty() {
            return Err(EQUIV);
        }
        *changes
            .entry((pop.to_string(), mode.to_string()))
            .or_insert(0) += 1;
    }
    for (key, value) in live_map {
        if copy_map.contains_key(key) {
            continue;
        }
        if key == "upstreams" {
            if !value.is_null() {
                return Err(EQUIV);
            }
        } else {
            return Err(EQUIV);
        }
    }
    Ok(())
}

async fn compare_mitigations(
    copy_session: &mut PgSession,
    live_session: &mut PgSession,
    mapping: &Mapping,
) -> Result<BTreeMap<(String, String), u64>> {
    let copy_script = stream_script(mapping, Side::Copy, "mitigation_id")?;
    let live_script = stream_script(mapping, Side::Live, "mitigation_id")?;
    let mut changes = BTreeMap::new();
    merge_keyed(
        copy_session,
        live_session,
        &copy_script,
        &live_script,
        |_key, copy_payload, live_payload| {
            let copy: Value = serde_json::from_str(copy_payload).map_err(|_| SERVER)?;
            let live: Value = serde_json::from_str(live_payload).map_err(|_| SERVER)?;
            compare_mitigation_row(&copy, &live, &mut changes)
        },
    )
    .await?;
    Ok(changes)
}

fn compare_incident_row(
    copy: &Value,
    live: &Value,
    copy_has_kind: bool,
    live_has_kind: bool,
) -> Result<()> {
    let copy_map = copy.as_object().ok_or(EQUIV)?;
    let live_map = live.as_object().ok_or(EQUIV)?;
    if copy_has_kind || !live_has_kind {
        return if copy == live { Ok(()) } else { Err(EQUIV) };
    }
    for (key, value) in copy_map {
        if key == "causes" || key == "kind" {
            continue;
        }
        if live_map.get(key) != Some(value) {
            return Err(EQUIV);
        }
    }
    for key in live_map.keys() {
        if !copy_map.contains_key(key) && key != "kind" {
            return Err(EQUIV);
        }
    }
    let kind = get_str(live, "kind")?;
    let causes = |value: &Value| -> Result<Vec<String>> {
        value
            .get("causes")
            .and_then(Value::as_array)
            .ok_or(EQUIV)?
            .iter()
            .map(|cause| cause.as_str().map(str::to_owned).ok_or(EQUIV))
            .collect()
    };
    let copy_causes = causes(copy)?;
    let live_causes = causes(live)?;
    if copy_causes.is_empty() {
        return Err(EQUIV);
    }
    const DETECTOR: [&str; 2] = ["detector_silent", "detector_traffic_stale"];
    const CONTROLLER: [&str; 3] = [
        "withdrawal_pending",
        "speaker_observation",
        "reconciliation_failing",
    ];
    if copy_causes
        .iter()
        .any(|cause| !DETECTOR.contains(&cause.as_str()) && !CONTROLLER.contains(&cause.as_str()))
    {
        return Err(EQUIV);
    }
    let all_detector = copy_causes
        .iter()
        .all(|cause| DETECTOR.contains(&cause.as_str()));
    let expected_kind = if all_detector {
        "detector"
    } else {
        "controller"
    };
    if kind != expected_kind {
        return Err(EQUIV);
    }
    let resolved = !copy.get("resolved_at").is_some_and(Value::is_null);
    if resolved || all_detector {
        if live_causes != copy_causes {
            return Err(EQUIV);
        }
    } else {
        let mut expected: Vec<String> = copy_causes
            .iter()
            .filter(|cause| !DETECTOR.contains(&cause.as_str()))
            .cloned()
            .collect();
        expected.sort();
        let mut actual = live_causes;
        actual.sort();
        if actual != expected {
            return Err(EQUIV);
        }
    }
    Ok(())
}

async fn compare_incidents(
    copy_session: &mut PgSession,
    live_session: &mut PgSession,
    mapping: &Mapping,
) -> Result<()> {
    let copy_script = stream_script(mapping, Side::Copy, "incident_id")?;
    let live_script = stream_script(mapping, Side::Live, "incident_id")?;
    let copy_has_kind = mapping
        .columns
        .iter()
        .any(|column| column.out_name == "kind");
    let live_has_kind = copy_has_kind || mapping.live_extras.iter().any(|name| name == "kind");
    merge_keyed(
        copy_session,
        live_session,
        &copy_script,
        &live_script,
        |_key, copy_payload, live_payload| {
            let copy: Value = serde_json::from_str(copy_payload).map_err(|_| SERVER)?;
            let live: Value = serde_json::from_str(live_payload).map_err(|_| SERVER)?;
            compare_incident_row(&copy, &live, copy_has_kind, live_has_kind)
        },
    )
    .await
}

fn differs_outside(copy: &Value, live: &Value, allowed: &[&str]) -> bool {
    let (Some(copy_map), Some(live_map)) = (copy.as_object(), live.as_object()) else {
        return true;
    };
    if copy_map.len() != live_map.len() {
        return true;
    }
    for (key, value) in copy_map {
        if allowed.contains(&key.as_str()) {
            continue;
        }
        if live_map.get(key) != Some(value) {
            return true;
        }
    }
    false
}

fn compare_safelist_rows(copy_rows: Vec<Value>, live_rows: Vec<Value>) -> Result<()> {
    let copy = object_map(copy_rows, "prefix")?;
    let live = object_map(live_rows, "prefix")?;
    for (prefix, copy_row) in &copy {
        match live.get(prefix) {
            Some(live_row) if live_row == copy_row => {}
            Some(live_row) => {
                if get_str(live_row, "added_by")? != "config"
                    || get_str(live_row, "reason")? != "from prefixd.yaml"
                    || differs_outside(copy_row, live_row, &["added_at", "added_by", "reason"])
                {
                    return Err(EQUIV);
                }
            }
            None => return Err(EQUIV),
        }
    }
    for (prefix, live_row) in &live {
        if copy.contains_key(prefix) {
            continue;
        }
        if get_str(live_row, "added_by")? != "config"
            || get_str(live_row, "reason")? != "from prefixd.yaml"
            || !live_row.get("expires_at").is_some_and(Value::is_null)
        {
            return Err(EQUIV);
        }
    }
    Ok(())
}

fn compare_target_rows(copy_rows: Vec<Value>, live_rows: Vec<Value>) -> Result<BTreeSet<String>> {
    let copy = object_map(copy_rows, "target_id")?;
    let live = object_map(live_rows, "target_id")?;
    for (target_id, copy_row) in &copy {
        if live.get(target_id) != Some(copy_row) {
            return Err(EQUIV);
        }
    }
    let extras: Vec<&Value> = live
        .iter()
        .filter(|(target_id, _)| !copy.contains_key(*target_id))
        .map(|(_, row)| row)
        .collect();
    if extras.len() > 1 {
        return Err(EQUIV);
    }
    for row in extras {
        let backend = get_str(row, "backend")?;
        if !matches!(backend, "gobgp" | "rustbgpd" | "mock")
            || get_str(row, "endpoint")?.is_empty()
            || get_str(row, "routing_namespace")? != "GLOBAL"
            || !row.get("created_at").is_some_and(|value| !value.is_null())
        {
            return Err(EQUIV);
        }
    }
    Ok(live.keys().cloned().collect())
}

fn compare_binding_rows(
    copy_rows: Vec<Value>,
    live_rows: Vec<Value>,
    targets: &BTreeSet<String>,
) -> Result<()> {
    let copy = object_map(copy_rows, "pop")?;
    let live = object_map(live_rows, "pop")?;
    for (pop, copy_row) in &copy {
        if live.get(pop) != Some(copy_row) {
            return Err(EQUIV);
        }
    }
    let extras: Vec<(&String, &Value)> = live
        .iter()
        .filter(|(pop, _)| !copy.contains_key(*pop))
        .collect();
    if extras.len() > 1 {
        return Err(EQUIV);
    }
    for (pop, row) in extras {
        if get_str(row, "pop")? != pop
            || !targets.contains(get_str(row, "target_id")?)
            || !row.get("created_at").is_some_and(|value| !value.is_null())
        {
            return Err(EQUIV);
        }
    }
    Ok(())
}

fn compare_ready_rows(copy_rows: Vec<Value>, live_rows: Vec<Value>) -> Result<()> {
    if object_map(copy_rows, "owner")? != object_map(live_rows, "owner")? {
        return Err(EQUIV);
    }
    Ok(())
}

fn compare_audit_rows(
    copy_rows: Vec<Value>,
    live_rows: Vec<Value>,
    changes: &mut BTreeMap<(String, String), u64>,
) -> Result<()> {
    let copy = object_map(copy_rows, "audit_id")?;
    let live = object_map(live_rows, "audit_id")?;
    for (audit_id, copy_row) in &copy {
        match live.get(audit_id) {
            Some(live_row) if live_row == copy_row => {}
            _ => return Err(EQUIV),
        }
    }
    for (audit_id, live_row) in &live {
        if copy.contains_key(audit_id) {
            continue;
        }
        if get_str(live_row, "actor_type")? != "system"
            || get_str(live_row, "actor_id")? != "startup"
            || get_str(live_row, "action")? != "tag_origin_mode"
            || get_str(live_row, "target_type")? != "pop"
            || live_row.get("schema_version").and_then(Value::as_u64) != Some(1)
        {
            return Err(EQUIV);
        }
        let pop = get_str(live_row, "target_id")?;
        if pop.is_empty() {
            return Err(EQUIV);
        }
        let _timestamp = get_str(live_row, "timestamp")?;
        let details = get_str(live_row, "details_json")?;
        let parsed: Value = serde_json::from_str(details).map_err(|_| EQUIV)?;
        let object = parsed.as_object().ok_or(EQUIV)?;
        if object.len() != 2 {
            return Err(EQUIV);
        }
        let mode = object
            .get("origin_mode")
            .and_then(Value::as_str)
            .ok_or(EQUIV)?;
        if !matches!(mode, "dry-run" | "enforced") {
            return Err(EQUIV);
        }
        let tagged = object
            .get("tagged_mitigations")
            .and_then(Value::as_u64)
            .ok_or(EQUIV)?;
        if tagged == 0 {
            return Err(EQUIV);
        }
        let key = (pop.to_string(), mode.to_string());
        if !changes
            .get(&key)
            .is_some_and(|expected| *expected == tagged)
        {
            return Err(EQUIV);
        }
        changes.remove(&key);
    }
    if !changes.is_empty() {
        return Err(EQUIV);
    }
    Ok(())
}

async fn compare_audit(
    copy_session: &mut PgSession,
    live_session: &mut PgSession,
    mapping: &Mapping,
    mut changes: BTreeMap<(String, String), u64>,
) -> Result<()> {
    let filter = format!("{} IS DISTINCT FROM 'tag_origin_mode'", ident("action"));
    let copy_script = format!(
        "{SESSION_SETUP} SELECT {}::text;",
        fingerprint_sql(mapping, Side::Copy, Some(&filter))
    );
    let live_script = format!(
        "{SESSION_SETUP} SELECT {}::text;",
        fingerprint_sql(mapping, Side::Live, Some(&filter))
    );
    let copy_output = copy_session.query(&copy_script).await?;
    let live_output = live_session.query(&live_script).await?;
    let copy_value = fingerprint_value(&copy_output)?;
    let live_value = fingerprint_value(&live_output)?;
    if copy_value != live_value {
        return Err(EQUIV);
    }
    let tag_filter = format!("{} = 'tag_origin_mode'", ident("action"));
    let copy_rows = fetch_objects(copy_session, mapping, Side::Copy, Some(&tag_filter)).await?;
    let live_rows = fetch_objects(live_session, mapping, Side::Live, Some(&tag_filter)).await?;
    compare_audit_rows(copy_rows, live_rows, &mut changes)
}

async fn equivalent(
    copy_session: &mut PgSession,
    live_session: &mut PgSession,
    plan: &Plan,
) -> Result<()> {
    let find = |kind: Kind| plan.mappings.iter().find(|mapping| mapping.kind == kind);

    let changes = match find(Kind::Mitigations) {
        Some(mapping) => compare_mitigations(copy_session, live_session, mapping)
            .await
            .map_err(|_| "Cannot verify mitigation data against the copy. No swap.")?,
        None => BTreeMap::new(),
    };
    if let Some(mapping) = find(Kind::Incidents) {
        compare_incidents(copy_session, live_session, mapping)
            .await
            .map_err(|_| "Incident data could not be verified. No swap.")?;
    }
    if let Some(mapping) = find(Kind::Safelist) {
        let copy_rows = fetch_objects(copy_session, mapping, Side::Copy, None).await?;
        let live_rows = fetch_objects(live_session, mapping, Side::Live, None).await?;
        compare_safelist_rows(copy_rows, live_rows)
            .map_err(|_| "Safelist data differs. No swap.")?;
    }
    if let Some(mapping) = find(Kind::AttackEnds) {
        compare_attack_ends(copy_session, live_session, mapping)
            .await
            .map_err(|_| "Attack ends could not be verified. No swap.")?;
    }
    let targets = match find(Kind::Targets) {
        Some(mapping) => {
            let copy_rows = fetch_objects(copy_session, mapping, Side::Copy, None).await?;
            let live_rows = fetch_objects(live_session, mapping, Side::Live, None).await?;
            compare_target_rows(copy_rows, live_rows)
                .map_err(|_| "Speaker targets differ. No swap.")?
        }
        None => BTreeSet::new(),
    };
    if let Some(mapping) = find(Kind::Bindings) {
        let copy_rows = fetch_objects(copy_session, mapping, Side::Copy, None).await?;
        let live_rows = fetch_objects(live_session, mapping, Side::Live, None).await?;
        compare_binding_rows(copy_rows, live_rows, &targets)
            .map_err(|_| "Speaker bindings differ. No swap.")?;
    }
    if let Some(mapping) = find(Kind::Ready) {
        let copy_rows = fetch_objects(copy_session, mapping, Side::Copy, None).await?;
        let live_rows = fetch_objects(live_session, mapping, Side::Live, None).await?;
        compare_ready_rows(copy_rows, live_rows)?;
    }
    if let Some(mapping) = find(Kind::Audit) {
        compare_audit(copy_session, live_session, mapping, changes)
            .await
            .map_err(|_| "Cannot verify audit entries against the copy. No swap.")?;
    } else if !changes.is_empty() {
        return Err(EQUIV);
    }
    let exact: Vec<&Mapping> = plan
        .mappings
        .iter()
        .filter(|mapping| mapping.kind == Kind::Exact)
        .collect();
    compare_exact(copy_session, live_session, &exact).await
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
    let cluster = &expected.cluster;
    if !valid_cluster(cluster) {
        return Err(CLUSTER);
    }
    let mark = format!("{FAILED_MARK}{failed}");
    Ok(format!(
        "SET search_path = pg_catalog; \
         DO $check$ \
         DECLARE \
           cluster text; live_oid oid; copy_oid oid; failed_oid oid; busy bigint; \
         BEGIN \
           SELECT system_identifier::text INTO cluster FROM pg_control_system(); \
           IF cluster IS DISTINCT FROM {} THEN RAISE EXCEPTION 'cluster'; END IF; \
           SELECT oid INTO live_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF live_oid IS DISTINCT FROM {}::oid THEN RAISE EXCEPTION 'live'; END IF; \
           SELECT oid INTO copy_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF copy_oid IS DISTINCT FROM {}::oid THEN RAISE EXCEPTION 'copy'; END IF; \
           SELECT oid INTO failed_oid FROM pg_catalog.pg_database WHERE datname = {}; \
           IF failed_oid IS NOT NULL THEN RAISE EXCEPTION 'failed'; END IF; \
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
        literal(cluster),
        literal(LIVE),
        expected.live,
        literal(copy),
        copy_oid,
        literal(failed),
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
    let schema = state_max(&live_state);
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
    let attempt = timeout(SWAP_LIMIT, async {
        let mut maintenance = PgSession::open(pg, "postgres").await?;
        let mut live = PgSession::open(pg, LIVE).await?;
        let mut copy_session = PgSession::open(pg, copy).await?;
        let maintenance_pid: u32 = maintenance
            .query("SELECT pg_backend_pid();")
            .await?
            .trim()
            .parse()
            .map_err(|_| SERVER)?;
        let live_pid: u32 = live
            .query("SELECT pg_backend_pid();")
            .await?
            .trim()
            .parse()
            .map_err(|_| SERVER)?;
        let copy_pid: u32 = copy_session
            .query("SELECT pg_backend_pid();")
            .await?
            .trim()
            .parse()
            .map_err(|_| SERVER)?;
        let guard = swap_guard_sql(copy, failed, expected, live_pid, copy_pid, maintenance_pid)?;
        maintenance.query(&guard).await.map_err(|_| SWAP_FAILED)?;
        let live_meta = read_meta_session(&mut live).await?;
        let copy_meta = read_meta_session(&mut copy_session).await?;
        if live_meta.recovering || copy_meta.recovering {
            return Err(RECOVERING);
        }
        if live_meta.max != expected.schema {
            return Err(STATE);
        }
        let plan = plan_equivalence(&copy_meta, &live_meta)?;
        equivalent(&mut copy_session, &mut live, &plan).await?;
        let copy_has_ready = copy_meta
            .tables
            .contains_key(&("public".to_string(), "controller_ready".to_string()));
        let live_has_ready = live_meta
            .tables
            .contains_key(&("public".to_string(), "controller_ready".to_string()));
        if !copy_has_ready && live_has_ready {
            let count = live
                .query("SELECT count(*) FROM public.controller_ready;")
                .await?;
            if count.trim() != "0" {
                return Err(READY);
            }
        }
        copy_session.close().await?;
        live.close().await?;
        let finish = swap_finish_sql(copy, failed, expected)?;
        let output = maintenance.query(&finish).await.map_err(|_| SWAP_FAILED)?;
        if !output.lines().any(|line| line.trim() == "SWAPPED") {
            return Err(SWAP_FAILED);
        }
        let _ = maintenance.close().await;
        Ok::<(), &'static str>(())
    })
    .await;
    match attempt {
        Ok(result) => result,
        Err(_) => Err(SWAP_FAILED),
    }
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
    if !valid_cluster(&expected.cluster) {
        return Err(CLUSTER);
    }
    if expected.ready {
        return Err(READY);
    }
    let expected_copy = expected.copy.ok_or(STATE)?;
    if expected.live == expected_copy {
        return Err(STATE);
    }
    let catalog = read_catalog(pg, copy, archive).await?;
    if catalog.recovering {
        return Err(RECOVERING);
    }
    if catalog.cluster != expected.cluster {
        return Err(CLUSTER);
    }
    let live = parse_oid(catalog.live)?.ok_or(SERVER)?;
    let copy_oid = parse_oid(catalog.copy)?.ok_or(STATE)?;
    if parse_oid(catalog.failed)?.is_some() {
        return Err(STATE);
    }
    if live != expected.live || copy_oid != expected_copy {
        return Err(STATE);
    }
    let live_state = read_state(pg, LIVE).await?;
    let copy_state = read_state(pg, copy).await?;
    if live_state.recovering || copy_state.recovering {
        return Err(RECOVERING);
    }
    if live_state.migrating || copy_state.migrating {
        return Err(BUSY);
    }
    let live_schema = state_max(&live_state);
    let copy_schema = state_max(&copy_state);
    if live_schema == 0 || copy_schema == 0 || live_schema != copy_schema {
        return Err(NO_ARCHIVE);
    }
    if live_schema != expected.schema {
        return Err(STATE);
    }
    if ready_proof(&live_state, Some(&copy_state))? {
        return Err(READY);
    }
    archive_transaction(pg, copy, archive, expected).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn migration(version: u32, name: &str) -> Migration {
        Migration {
            version,
            name: name.to_string(),
            applied_at: format!("2026-12-26 00:00:{version:02}+00"),
        }
    }

    fn meta(migrations: Vec<Migration>, tables: Vec<TableInfo>) -> Meta {
        let mut map = BTreeMap::new();
        for migration in migrations {
            map.insert(migration.version, migration);
        }
        let max = map.keys().next_back().copied().unwrap_or(0);
        let mut table_map = BTreeMap::new();
        for table in tables {
            table_map.insert((table.schema.clone(), table.table.clone()), table);
        }
        Meta {
            recovering: false,
            migrations: map,
            tables: table_map,
            max,
        }
    }

    fn columns(names: &[(&str, &str)]) -> Vec<Column> {
        names
            .iter()
            .map(|(name, data_type)| Column {
                name: name.to_string(),
                data_type: data_type.to_string(),
            })
            .collect()
    }

    fn table(schema: &str, name: &str, cols: Vec<Column>) -> TableInfo {
        TableInfo {
            schema: schema.to_string(),
            table: name.to_string(),
            columns: cols,
        }
    }

    fn base_tables() -> Vec<TableInfo> {
        vec![
            table(
                "public",
                "events",
                columns(&[("event_id", "uuid"), ("action", "text")]),
            ),
            table(
                "public",
                "mitigations",
                columns(&[
                    ("mitigation_id", "uuid"),
                    ("pop", "text"),
                    ("status", "text"),
                    ("origin_mode", "text"),
                    ("unban_hold_until", "timestamp with time zone"),
                    ("action", "text"),
                ]),
            ),
            table(
                "public",
                "schema_migrations",
                columns(&[("version", "integer")]),
            ),
            table(
                "public",
                "operations_incidents",
                columns(&[
                    ("incident_id", "uuid"),
                    ("causes", "text[]"),
                    ("resolved_at", "timestamp with time zone"),
                ]),
            ),
        ]
    }

    fn upgraded_tables(extra: u32) -> Vec<TableInfo> {
        let mut tables = base_tables();
        for table in &mut tables {
            if table.table == "events" && extra >= 42 {
                table.columns.extend(columns(&[
                    ("customer_id", "text"),
                    ("sent_bps", "bigint"),
                    ("sent_pps", "bigint"),
                ]));
            }
            if table.table == "mitigations" && extra >= 40 {
                for column in &mut table.columns {
                    if column.name == "unban_hold_until" {
                        column.name = "unban_hold_requested_until".to_string();
                    }
                }
                if extra >= 45 {
                    table.columns.push(Column {
                        name: "upstreams".to_string(),
                        data_type: "jsonb".to_string(),
                    });
                }
            }
            if table.table == "operations_incidents" && extra >= 41 {
                table.columns.push(Column {
                    name: "kind".to_string(),
                    data_type: "text".to_string(),
                });
            }
        }
        if extra >= 46 {
            tables.push(table(
                "public",
                "controller_ready",
                columns(&[
                    ("owner", "text"),
                    ("version", "text"),
                    ("ready_at", "timestamp with time zone"),
                ]),
            ));
        }
        tables
    }

    fn plan_for_copy39_live(extra: u32) -> Result<Plan> {
        let copy = meta(vec![migration(39, "event_rule_reports")], base_tables());
        let mut live_migrations = vec![migration(39, "event_rule_reports")];
        live_migrations.extend((40..=extra).map(|version| {
            let name = KNOWN_MIGRATIONS
                .iter()
                .find(|(known, _)| *known == version)
                .unwrap()
                .1;
            migration(version, name)
        }));
        let live = meta(live_migrations, upgraded_tables(extra));
        plan_equivalence(&copy, &live)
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

    #[test]
    fn ready_proof_fails_closed_on_inconsistent_tables() {
        let state = |migrations: Vec<Migration>, ready_table: bool, ready: Vec<ReadyRow>| State {
            recovering: false,
            migrations,
            ready_table,
            ready,
            migrating: false,
        };
        let no46 = state(vec![migration(39, "event_rule_reports")], false, vec![]);
        assert_eq!(ready_proof(&no46, None), Ok(false));
        assert_eq!(
            ready_proof(
                &state(vec![migration(39, "event_rule_reports")], true, vec![]),
                None
            ),
            Err(SCHEMA)
        );
        let with46 = state(vec![migration(46, "controller_ready")], true, vec![]);
        assert_eq!(ready_proof(&with46, None), Ok(false));
        assert_eq!(
            ready_proof(
                &state(vec![migration(46, "controller_ready")], false, vec![]),
                None
            ),
            Err(SCHEMA)
        );
        let row = ReadyRow {
            owner: "prefixd.fra1.00000000-0000-4000-8000-000000000001".to_string(),
            version: "0.32.0".to_string(),
            ready_at: "2026-12-26 00:00:00+00".to_string(),
        };
        let live = state(
            vec![migration(46, "controller_ready")],
            true,
            vec![row.clone()],
        );
        assert_eq!(ready_proof(&live, None), Ok(true));
        assert_eq!(
            ready_proof(
                &live,
                Some(&state(
                    vec![migration(46, "controller_ready")],
                    true,
                    vec![row.clone()]
                ))
            ),
            Ok(false)
        );
        assert_eq!(
            ready_proof(
                &live,
                Some(&state(
                    vec![migration(46, "controller_ready")],
                    true,
                    vec![]
                ))
            ),
            Ok(true)
        );
    }

    #[test]
    fn migration_plan_normalizes_known_changes_and_rejects_unknown_ones() {
        let plan = plan_for_copy39_live(46).unwrap();
        assert!(plan.mappings.iter().any(|mapping| mapping.table == "events"
            && mapping.live_extras
                == vec![
                    "customer_id".to_string(),
                    "sent_bps".to_string(),
                    "sent_pps".to_string()
                ]));
        let mitigations = plan
            .mappings
            .iter()
            .find(|mapping| mapping.table == "mitigations")
            .unwrap();
        assert!(mitigations.columns.iter().any(|column| {
            column.out_name == "unban_hold_until"
                && column.live_name == "unban_hold_requested_until"
        }));
        assert_eq!(plan_for_copy39_live(39).err(), Some(NO_SWAP));

        let copy = meta(vec![migration(39, "event_rule_reports")], base_tables());
        let mut live_tables = upgraded_tables(46);
        live_tables[0].columns.push(Column {
            name: "unexpected".to_string(),
            data_type: "text".to_string(),
        });
        let mut migrations = vec![migration(39, "event_rule_reports")];
        migrations.extend(
            KNOWN_MIGRATIONS
                .iter()
                .map(|(version, name)| migration(*version, name)),
        );
        let live = meta(migrations.clone(), live_tables);
        assert_eq!(plan_equivalence(&copy, &live).err(), Some(SCHEMA));

        let mut live = meta(migrations, upgraded_tables(46));
        live.migrations.get_mut(&44).unwrap().name = "renamed".to_string();
        assert_eq!(plan_equivalence(&copy, &live).err(), Some(SCHEMA));
    }

    #[test]
    fn mitigation_changes_only_tag_active_unknown_origins() {
        let mut changes = BTreeMap::new();
        let copy = json!({
            "mitigation_id": "a",
            "pop": "fra1",
            "status": "active",
            "origin_mode": null,
            "upstreams": null
        });
        let mut live = copy.clone();
        live["origin_mode"] = json!("enforced");
        assert_eq!(compare_mitigation_row(&copy, &live, &mut changes), Ok(()));
        assert_eq!(
            changes.get(&("fra1".to_string(), "enforced".to_string())),
            Some(&1)
        );

        let mut bad = copy.clone();
        bad["status"] = json!("withdrawn");
        bad["origin_mode"] = json!("enforced");
        assert_eq!(
            compare_mitigation_row(&copy, &bad, &mut changes),
            Err(EQUIV)
        );

        let mut changed_existing = copy.clone();
        changed_existing["origin_mode"] = json!("enforced");
        let mut switched = changed_existing.clone();
        switched["origin_mode"] = json!("dry-run");
        let mut changes = BTreeMap::new();
        assert_eq!(
            compare_mitigation_row(&changed_existing, &switched, &mut changes),
            Err(EQUIV)
        );

        let mut upstream = live.clone();
        upstream["upstreams"] = json!({"providers": []});
        assert_eq!(
            compare_mitigation_row(&copy, &upstream, &mut changes),
            Err(EQUIV)
        );
    }

    #[test]
    fn incident_kind_and_causes_follow_migration_041() {
        let copy = json!({
            "incident_id": "a",
            "causes": ["detector_silent", "withdrawal_pending"],
            "resolved_at": null
        });
        let live = json!({
            "incident_id": "a",
            "causes": ["withdrawal_pending"],
            "resolved_at": null,
            "kind": "controller"
        });
        assert_eq!(compare_incident_row(&copy, &live, false, true), Ok(()));

        let detector_live = json!({
            "incident_id": "a",
            "causes": ["detector_silent"],
            "resolved_at": null,
            "kind": "detector"
        });
        let detector_copy = json!({
            "incident_id": "a",
            "causes": ["detector_silent"],
            "resolved_at": null
        });
        assert_eq!(
            compare_incident_row(&detector_copy, &detector_live, false, true),
            Ok(())
        );
        assert_eq!(
            compare_incident_row(&copy, &detector_live, false, true),
            Err(EQUIV)
        );
        assert_eq!(compare_incident_row(&copy, &copy, false, false), Ok(()));
    }

    #[test]
    fn safelist_allows_only_configured_startup_writes() {
        let copy = vec![json!({
            "prefix": "192.0.2.0/24",
            "added_at": "2026-12-25 00:00:00+00",
            "added_by": "operator",
            "reason": "manual",
            "expires_at": null
        })];
        let mut live = copy.clone();
        live[0]["added_at"] = json!("2026-12-26 00:00:00+00");
        live[0]["added_by"] = json!("config");
        live[0]["reason"] = json!("from prefixd.yaml");
        assert_eq!(compare_safelist_rows(copy.clone(), live), Ok(()));

        let mut bad = copy.clone();
        bad[0]["expires_at"] = json!("2026-12-27 00:00:00+00");
        assert_eq!(compare_safelist_rows(copy.clone(), bad), Err(EQUIV));

        let extra = vec![json!({
            "prefix": "198.51.100.0/24",
            "added_at": "2026-12-26 00:00:00+00",
            "added_by": "config",
            "reason": "from prefixd.yaml",
            "expires_at": null
        })];
        assert_eq!(
            compare_safelist_rows(copy.clone(), extra.clone()),
            Err(EQUIV)
        );
        assert_eq!(compare_safelist_rows(Vec::new(), extra), Ok(()));
    }

    #[test]
    fn startup_audit_must_match_origin_changes() {
        let copy_rows = vec![json!({
            "audit_id": "old",
            "timestamp": "2026-12-25 00:00:00+00",
            "schema_version": 1,
            "actor_type": "system",
            "actor_id": "startup",
            "action": "tag_origin_mode",
            "target_type": "pop",
            "target_id": "fra1",
            "details_json": "{\"origin_mode\": \"enforced\", \"tagged_mitigations\": 1}"
        })];
        let extra = json!({
            "audit_id": "new",
            "timestamp": "2026-12-26 00:00:00+00",
            "schema_version": 1,
            "actor_type": "system",
            "actor_id": "startup",
            "action": "tag_origin_mode",
            "target_type": "pop",
            "target_id": "fra1",
            "details_json": "{\"origin_mode\": \"enforced\", \"tagged_mitigations\": 1}"
        });
        let mut changes = BTreeMap::from([(("fra1".to_string(), "enforced".to_string()), 1)]);
        assert_eq!(
            compare_audit_rows(
                copy_rows.clone(),
                vec![copy_rows[0].clone(), extra.clone()],
                &mut changes
            ),
            Ok(())
        );
        assert!(changes.is_empty());

        let mut changes = BTreeMap::from([(("fra1".to_string(), "enforced".to_string()), 2)]);
        assert_eq!(
            compare_audit_rows(
                copy_rows.clone(),
                vec![copy_rows[0].clone(), extra.clone()],
                &mut changes
            ),
            Err(EQUIV)
        );

        let mut changes = BTreeMap::from([(("fra1".to_string(), "enforced".to_string()), 1)]);
        let mut forged = extra;
        forged["details_json"] =
            json!("{\"origin_mode\": \"enforced\", \"tagged_mitigations\": 1, \"x\": 1}");
        assert_eq!(
            compare_audit_rows(
                copy_rows.clone(),
                vec![copy_rows[0].clone(), forged],
                &mut changes
            ),
            Err(EQUIV)
        );

        let mut changes = BTreeMap::from([(("fra1".to_string(), "enforced".to_string()), 1)]);
        assert_eq!(
            compare_audit_rows(copy_rows.clone(), copy_rows, &mut changes),
            Err(EQUIV)
        );
    }

    #[test]
    fn targets_and_bindings_allow_one_startup_insert() {
        let target = json!({
            "target_id": "t1",
            "backend": "rustbgpd",
            "endpoint": "http://speaker:50051",
            "routing_namespace": "GLOBAL",
            "created_at": "2026-12-26 00:00:00+00"
        });
        let live_target = json!({
            "target_id": "t2",
            "backend": "rustbgpd",
            "endpoint": "http://second-speaker:50051",
            "routing_namespace": "GLOBAL",
            "created_at": "2026-12-26 00:00:00+00"
        });
        let ids = compare_target_rows(vec![target.clone()], vec![target, live_target]).unwrap();
        assert_eq!(ids.len(), 2);

        let copy_bind =
            json!({"pop": "fra1", "target_id": "t1", "created_at": "2026-12-25 00:00:00+00"});
        let live_bind =
            json!({"pop": "fra1", "target_id": "t2", "created_at": "2026-12-26 00:00:00+00"});
        assert_eq!(
            compare_binding_rows(vec![copy_bind], vec![live_bind.clone()], &ids),
            Err(EQUIV)
        );
        assert_eq!(
            compare_binding_rows(Vec::new(), vec![live_bind.clone()], &ids),
            Ok(())
        );
        let unknown = BTreeSet::from(["t1".to_string()]);
        assert_eq!(
            compare_binding_rows(Vec::new(), vec![live_bind], &unknown),
            Err(EQUIV)
        );
    }
}
