//! Read-only checks of the deployment database, its sessions and free space.
//!
//! Every query runs inside the bundled PostgreSQL container with a read-only
//! default transaction. Values read from the database are classified in Rust
//! and never printed; only the fixed reasons below leave this module.
use super::capture;
use super::compose::{self, Deployment};
use super::plan::Plan;
use serde_json::Value;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const READ_ONLY: &str = "SET default_transaction_read_only = on; \
    SET search_path = pg_catalog; \
    SET lock_timeout = '2s'; SET statement_timeout = '15s';";

// The guide's PostgreSQL 16 to 18 query plus the connection limit, together
// with the schema, target binding, sessions, route intent and database size.
// Tables are qualified so a non-default search path cannot change the read.
const READ: &str = r#"
SELECT json_build_object(
  'major', current_setting('server_version_num')::int / 10000,
  'extras', (
    SELECT coalesce(json_agg(line ORDER BY line), '[]'::json)
    FROM (
      SELECT 'database ' || datname AS line
      FROM pg_database
      WHERE datname NOT IN ('prefixd', 'postgres', 'template0', 'template1')
      UNION ALL
      SELECT 'role ' || rolname
      FROM pg_roles
      WHERE rolname <> 'prefixd' AND rolname NOT LIKE 'pg\_%' ESCAPE '\'
      UNION ALL
      SELECT DISTINCT 'ALTER SYSTEM '
      FROM regexp_split_to_table(
             coalesce(pg_read_file('postgresql.auto.conf', 0, 100000, true), ''), E'\n') AS line
      WHERE trim(line) <> '' AND trim(line) NOT LIKE '#%'
      UNION ALL
      SELECT DISTINCT 'setting '
      FROM pg_db_role_setting s
      WHERE s.setdatabase <> 0 OR s.setrole <> 0
      UNION ALL
      SELECT 'extension ' || extname
      FROM pg_extension
      WHERE extname <> 'plpgsql'
      UNION ALL
      SELECT 'schema ' || nspname
      FROM pg_namespace
      WHERE nspname NOT IN ('public', 'tower_sessions', 'pg_catalog', 'information_schema', 'pg_toast')
        AND nspname NOT LIKE 'pg\_%' ESCAPE '\'
      UNION ALL
      SELECT 'tablespace ' || spcname
      FROM pg_tablespace
      WHERE spcname NOT IN ('pg_default', 'pg_global')
      UNION ALL
      SELECT 'replication slot ' || slot_name
      FROM pg_replication_slots
      UNION ALL
      SELECT 'database comment '
      FROM pg_database
      WHERE datname = 'prefixd'
        AND shobj_description(oid, 'pg_database') IS NOT NULL
      UNION ALL
      SELECT 'database owner ' || datname || ' = ' || pg_get_userbyid(datdba)
      FROM pg_database
      WHERE datname = 'prefixd'
        AND datdba <> (SELECT oid FROM pg_roles WHERE rolname = 'prefixd')
      UNION ALL
      SELECT 'database privilege ' || datname || ' = ' || datacl::text
      FROM pg_database
      WHERE datname IN ('prefixd', 'postgres') AND datacl IS NOT NULL
      UNION ALL
      SELECT 'database connection limit ' || datname || ' = ' || datconnlimit
      FROM pg_database
      WHERE datname = 'prefixd' AND datconnlimit <> -1
    ) found
  ),
  'schema', (SELECT max(version) FROM public.schema_migrations),
  'bindings', (
    SELECT coalesce(json_agg(json_build_object(
      'pop', pop,
      'target_id', target_id::text
    ) ORDER BY pop), '[]'::json)
    FROM public.speaker_pop_bindings
  ),
  'sessions', (
    SELECT coalesce(json_agg(json_build_object(
      'user', usename,
      'db', datname,
      'addr', host(client_addr)
    ) ORDER BY pid), '[]'::json)
    FROM pg_stat_activity
    WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'
  ),
  'routes', (
    SELECT json_build_object(
      'pending_withdrawal', EXISTS(
        SELECT 1 FROM public.withdrawal_requests WHERE completed_at IS NULL
      ),
      'enforced_diversion', EXISTS(
        SELECT 1 FROM public.scrubber_diversions d
        WHERE d.status IN ('pending', 'active', 'withdrawing')
          AND coalesce(d.snapshot_json::jsonb ->> 'dry_run', 'false') <> 'true'
      ),
      'leased', count(*) FILTER (WHERE
        coalesce(CASE WHEN m.action_type = 'blackhole'
          THEN m.action_params_json::jsonb -> 'blackhole' ->> 'owner'
          ELSE m.action_params_json::jsonb ->> 'injection_owner' END, '') <> ''),
      'unleased', count(*) FILTER (WHERE
        coalesce(CASE WHEN m.action_type = 'blackhole'
          THEN m.action_params_json::jsonb -> 'blackhole' ->> 'owner'
          ELSE m.action_params_json::jsonb ->> 'injection_owner' END, '') = '')
    )
    FROM public.mitigations m
    WHERE m.status IN ('active', 'escalated')
      AND m.origin_mode IS DISTINCT FROM 'dry-run'
  ),
  'database_bytes', pg_database_size(current_database()),
  'data_directory', current_setting('data_directory')
)::text
"#;

const DB_UNREADABLE: &str = "The database state could not be read, so check that PostgreSQL is running and reachable before upgrading.";
const SETTINGS: &str = "Database or role settings other than the shipped defaults are present, so remove them or move them by hand as the PostgreSQL 16 to 18 guide describes before upgrading.";
const ALTER_SYSTEM: &str = "Server settings in postgresql.auto.conf are present, so move them into the server configuration by hand as the PostgreSQL 16 to 18 guide describes before upgrading.";
const EXTRAS: &str = "The PostgreSQL cluster contains databases, roles, extensions, schemas, tablespaces or replication slots beyond the shipped prefixd setup, so remove or move them as the PostgreSQL 16 to 18 guide describes before upgrading.";
const COMMENT: &str = "The prefixd database has a comment, so remove the comment before upgrading.";
const OWNER: &str = "The prefixd database has an owner other than prefixd, so change its owner to prefixd before upgrading.";
const PRIVILEGE: &str = "The prefixd database has non-default privileges, so reset its privileges to the shipped defaults before upgrading.";
const LIMIT: &str = "The prefixd database has a non-default connection limit, so reset its connection limit before upgrading.";
const SESSION: &str = "A database session that is not the running controller is connected, so stop every other session before upgrading.";
const SESSION_UNREADABLE: &str = "The database session list could not be read, so check database access for the calling user by hand before upgrading.";
const PENDING_WITHDRAWAL: &str =
    "A withdrawal is still pending, so wait for it to complete before upgrading.";
const ENFORCED_DIVERSION: &str = "An enforced scrubber diversion has not ended, so withdraw it and wait until it is gone before upgrading.";
const NO_BINDING: &str = "The database has no speaker POP binding, so start the running controller once to register its speaker target before upgrading.";
const MULTIPLE_BINDINGS: &str = "The database has more than one speaker POP binding, so keep only this deployment's POP in its database before upgrading.";
const BINDING_UNREADABLE: &str = "The speaker POP binding could not be read from the database, so check the speaker_pop_bindings table before upgrading.";
const ROUTES_UNREADABLE: &str = "The pending routes could not be read from the database, so check the withdrawal and diversion tables before upgrading.";
const SCHEMA_UNREADABLE: &str = "The database schema version could not be read, so check the schema_migrations table before upgrading.";
const SIZE_UNREADABLE: &str = "The database size could not be read, so check the database connection and permissions before upgrading.";
const VOLUME_UNREADABLE: &str = "Free space on the database volume could not be read, so check the PostgreSQL data directory and container by hand before upgrading.";
const BACKUP_UNREADABLE: &str = "The backup folder could not be read, so check that the home directory is readable before upgrading.";
const VOLUME_SPACE: &str = "The database volume has too little free space for the database copy, the rehearsal WAL and the reserve, so free space on it by hand before upgrading.";
const BACKUP_SPACE: &str = "The backup folder has too little free space for the database dump, so free space there by hand before upgrading.";

const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Default)]
struct Extras {
    settings: bool,
    alter_system: bool,
    extras: bool,
    comment: bool,
    owner: bool,
    privilege: bool,
    limit: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Session {
    user: String,
    db: String,
    addr: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Routes {
    pending_withdrawal: bool,
    enforced_diversion: bool,
    leased: u64,
    unleased: u64,
}

fn apply_extras(lines: &[String], plan: &mut Plan) {
    let mut found = Extras::default();
    for line in lines {
        if line.starts_with("database connection limit ") {
            found.limit = true;
        } else if line.starts_with("database comment ") {
            found.comment = true;
        } else if line.starts_with("database owner ") {
            found.owner = true;
        } else if line.starts_with("database privilege ") {
            found.privilege = true;
        } else if line.starts_with("setting ") {
            found.settings = true;
        } else if line.starts_with("ALTER SYSTEM ") {
            found.alter_system = true;
        } else {
            found.extras = true;
        }
    }
    for (present, reason) in [
        (found.settings, SETTINGS),
        (found.alter_system, ALTER_SYSTEM),
        (found.extras, EXTRAS),
        (found.comment, COMMENT),
        (found.owner, OWNER),
        (found.privilege, PRIVILEGE),
        (found.limit, LIMIT),
    ] {
        if present {
            plan.refuse(reason);
        }
    }
}

fn parse_strings(value: Option<&Value>) -> Option<Vec<String>> {
    value?
        .as_array()?
        .iter()
        .map(|value| value.as_str().map(str::to_owned))
        .collect()
}

fn parse_bindings(value: Option<&Value>) -> Option<Vec<(String, Uuid)>> {
    value?
        .as_array()?
        .iter()
        .map(|row| {
            let pop = row.get("pop")?.as_str()?.to_owned();
            let target = Uuid::parse_str(row.get("target_id")?.as_str()?).ok()?;
            Some((pop, target))
        })
        .collect()
}

fn apply_bindings(bindings: &[(String, Uuid)], plan: &mut Plan) {
    match bindings {
        [] => plan.refuse(NO_BINDING),
        [(pop, target)] => {
            plan.target_id = Some(*target);
            plan.database_owner = Some(prefixd::domain::controller_owner(pop, *target));
        }
        _ => plan.refuse(MULTIPLE_BINDINGS),
    }
}

fn parse_sessions(value: Option<&Value>) -> Option<Vec<Session>> {
    value?
        .as_array()?
        .iter()
        .map(|row| {
            let user = row.get("user")?.as_str()?.to_owned();
            let db = row.get("db")?.as_str()?.to_owned();
            let addr = match row.get("addr")? {
                Value::Null => None,
                Value::String(addr) => Some(addr.clone()),
                _ => return None,
            };
            Some(Session { user, db, addr })
        })
        .collect()
}

fn apply_sessions(sessions: &[Session], controller_ip: &str, plan: &mut Plan) {
    if sessions.is_empty() {
        return;
    }
    let Ok(expected) = controller_ip.parse::<IpAddr>() else {
        plan.unknown(SESSION_UNREADABLE);
        return;
    };
    let unexpected = sessions.iter().any(|session| {
        if session.user != "prefixd" || session.db != "prefixd" {
            return true;
        }
        match session.addr.as_deref() {
            Some(addr) => addr.parse::<IpAddr>().ok() != Some(expected),
            None => true,
        }
    });
    if unexpected {
        plan.refuse(SESSION);
    }
}

fn parse_routes(value: Option<&Value>) -> Option<Routes> {
    Some(Routes {
        pending_withdrawal: value?.get("pending_withdrawal")?.as_bool()?,
        enforced_diversion: value?.get("enforced_diversion")?.as_bool()?,
        leased: value?.get("leased")?.as_u64()?,
        unleased: value?.get("unleased")?.as_u64()?,
    })
}

fn apply_routes(routes: Routes, plan: &mut Plan) {
    plan.leased = Some(routes.leased);
    plan.unleased = Some(routes.unleased);
    if routes.pending_withdrawal {
        plan.refuse(PENDING_WITHDRAWAL);
    }
    if routes.enforced_diversion {
        plan.refuse(ENFORCED_DIVERSION);
    }
}

fn apply_schema(value: Option<&Value>, plan: &mut Plan) {
    let parsed = value
        .and_then(Value::as_u64)
        .and_then(|version| u32::try_from(version).ok())
        .filter(|version| *version > 0);
    match parsed {
        Some(version) => plan.schema = Some(version),
        None => plan.unknown(SCHEMA_UNREADABLE),
    }
}

fn parse_size(value: Option<&Value>) -> Option<u64> {
    value?.as_u64()
}

fn parse_data_directory(value: Option<&Value>) -> Option<String> {
    value?
        .as_str()
        .filter(|directory| !directory.is_empty())
        .map(str::to_owned)
}

fn parse_df(output: &str) -> Option<u64> {
    let mut lines = output.lines().filter(|line| !line.trim().is_empty());
    lines.next()?;
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let available = line.split_whitespace().nth(3)?;
    available.parse::<u64>().ok()?.checked_mul(1024)
}

fn resolve_backup_parent(home: &Path) -> Option<PathBuf> {
    let candidate = home.join("prefixd-backup");
    if candidate.is_dir() {
        return Some(candidate);
    }
    candidate
        .ancestors()
        .skip(1)
        .find(|path| path.is_dir())
        .map(Path::to_path_buf)
}

#[cfg(unix)]
fn free_bytes(path: &Path) -> Option<u64> {
    let stat = rustix::fs::statvfs(path).ok()?;
    let block = if stat.f_frsize == 0 {
        stat.f_bsize
    } else {
        stat.f_frsize
    };
    stat.f_bavail.checked_mul(block)
}

#[cfg(not(unix))]
fn free_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(unix)]
fn host_device(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|metadata| metadata.dev())
}

#[cfg(not(unix))]
fn host_device(_path: &Path) -> Option<u64> {
    None
}

// The rehearsal writes WAL when it restores the scratch database, and the
// dump is estimated at least as large as the database; the plan labels both
// as estimates and the rehearsal measures the real values.
fn estimated_wal(database_bytes: u64) -> u64 {
    database_bytes
}

fn estimated_dump(database_bytes: u64) -> u64 {
    database_bytes
}

fn required_volume(database_bytes: u64, same_disk: bool) -> Option<u64> {
    let mut required = database_bytes
        .checked_mul(2)?
        .checked_add(estimated_wal(database_bytes))?
        .checked_add(2 * GIB)?;
    if same_disk {
        required = required.checked_add(estimated_dump(database_bytes))?;
    }
    Some(required)
}

fn apply_space(
    database_bytes: u64,
    volume_free: Option<u64>,
    backup_free: Option<u64>,
    same_disk: bool,
    plan: &mut Plan,
) {
    if let Some(volume_free) = volume_free {
        match required_volume(database_bytes, same_disk) {
            Some(required) if volume_free >= required => {}
            _ => plan.refuse(VOLUME_SPACE),
        }
    }
    if let Some(backup_free) = backup_free
        && backup_free < estimated_dump(database_bytes)
    {
        plan.refuse(BACKUP_SPACE);
    }
}

async fn psql(postgres_id: &str) -> Result<String, ()> {
    let mut cmd = compose::docker();
    cmd.args([
        "exec",
        postgres_id,
        "psql",
        "-X",
        "-q",
        "-A",
        "-t",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "prefixd",
        "-d",
        "prefixd",
        "-c",
        READ_ONLY,
        "-c",
        READ,
    ]);
    let bytes = capture(cmd).await.map_err(|_| ())?;
    String::from_utf8(bytes).map_err(|_| ())
}

async fn container_free(postgres_id: &str, data_directory: &str) -> Option<u64> {
    let mut cmd = compose::docker();
    cmd.args(["exec", postgres_id, "df", "-Pk", data_directory]);
    let bytes = capture(cmd).await.ok()?;
    parse_df(std::str::from_utf8(&bytes).ok()?)
}

async fn container_device(postgres_id: &str, data_directory: &str) -> Option<u64> {
    let mut cmd = compose::docker();
    cmd.args(["exec", postgres_id, "stat", "-c", "%d", data_directory]);
    let bytes = capture(cmd).await.ok()?;
    std::str::from_utf8(&bytes).ok()?.trim().parse().ok()
}

fn check_server(plan: &mut Plan, directory: Option<&str>) {
    match (plan.postgres_major, directory) {
        (Some(16), Some("/var/lib/postgresql/data"))
        | (Some(18), Some("/var/lib/postgresql/18/docker")) => {}
        (Some(16 | 18), _) => plan.refuse(
            "PostgreSQL uses an unexpected data directory; restore the shipped volume layout.",
        ),
        (Some(_), _) => plan.refuse(
            "The database server is not PostgreSQL 16 or 18; follow the database upgrade guide.",
        ),
        (None, _) => {
            plan.unknown("The PostgreSQL version is unavailable; check the bundled server.")
        }
    }
}

pub(super) async fn inspect(deployment: &Deployment, plan: &mut Plan) {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let backup_parent = home.as_deref().and_then(resolve_backup_parent);
    let backup_free = backup_parent.as_deref().and_then(free_bytes);
    match backup_free {
        Some(bytes) => plan.backup_free_bytes = Some(bytes),
        None => plan.unknown(BACKUP_UNREADABLE),
    }

    let Ok(text) = psql(&deployment.postgres_id).await else {
        plan.unknown(DB_UNREADABLE);
        return;
    };
    let Ok(value) = serde_json::from_str::<Value>(text.trim()) else {
        plan.unknown(DB_UNREADABLE);
        return;
    };
    let Some(object) = value.as_object() else {
        plan.unknown(DB_UNREADABLE);
        return;
    };

    match parse_strings(object.get("extras")) {
        Some(lines) => apply_extras(&lines, plan),
        None => plan.unknown(DB_UNREADABLE),
    }
    apply_schema(object.get("schema"), plan);
    match parse_bindings(object.get("bindings")) {
        Some(bindings) => apply_bindings(&bindings, plan),
        None => plan.unknown(BINDING_UNREADABLE),
    }
    match parse_sessions(object.get("sessions")) {
        Some(sessions) => apply_sessions(&sessions, &deployment.controller_ip, plan),
        None => plan.unknown(SESSION_UNREADABLE),
    }
    match parse_routes(object.get("routes")) {
        Some(routes) => apply_routes(routes, plan),
        None => plan.unknown(ROUTES_UNREADABLE),
    }

    let database_bytes = parse_size(object.get("database_bytes"));
    if database_bytes.is_none() {
        plan.unknown(SIZE_UNREADABLE);
    }
    let data_directory = parse_data_directory(object.get("data_directory"));
    plan.postgres_major = object.get("major").and_then(Value::as_u64);
    check_server(plan, data_directory.as_deref());
    let volume_free = match data_directory.as_deref() {
        Some(directory) => match container_free(&deployment.postgres_id, directory).await {
            Some(bytes) => {
                plan.volume_free_bytes = Some(bytes);
                Some(bytes)
            }
            None => {
                plan.unknown(VOLUME_UNREADABLE);
                None
            }
        },
        None => {
            plan.unknown(VOLUME_UNREADABLE);
            None
        }
    };
    plan.database_bytes = database_bytes;

    let Some(database_bytes) = database_bytes else {
        return;
    };
    let same_disk = match (data_directory.as_deref(), backup_parent.as_deref()) {
        (Some(directory), Some(parent)) => {
            match (
                container_device(&deployment.postgres_id, directory).await,
                host_device(parent),
            ) {
                (Some(container), Some(host)) => container == host,
                _ => true,
            }
        }
        _ => true,
    };
    apply_space(database_bytes, volume_free, backup_free, same_disk, plan);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn refusals(plan: &Plan) -> Vec<&'static str> {
        plan.refusals.clone()
    }

    #[test]
    fn server_major_must_match_the_mounted_data_directory() {
        let pg16 = "/var/lib/postgresql/data";
        let pg18 = "/var/lib/postgresql/18/docker";
        for (major, path, allowed) in [
            (16, pg16, true),
            (18, pg18, true),
            (18, pg16, false),
            (16, pg18, false),
            (17, pg16, false),
        ] {
            let mut plan = Plan::default();
            plan.postgres_major = Some(major);
            check_server(&mut plan, Some(path));
            assert_eq!(plan.refusals.is_empty(), allowed, "{major} {path}");
        }
        let mut plan = Plan::default();
        check_server(&mut plan, Some(pg16));
        assert!(!plan.unverified.is_empty());
    }

    #[test]
    fn clean_extras_add_nothing() {
        let mut plan = Plan::default();
        apply_extras(&[], &mut plan);
        assert!(refusals(&plan).is_empty());
    }

    #[test]
    fn each_database_extra_has_its_own_refusal() {
        let cases = [
            ("setting database prefixd = work_mem", SETTINGS),
            ("ALTER SYSTEM SET max_connections = 100", ALTER_SYSTEM),
            ("database prefixd_old", EXTRAS),
            ("role app_reader", EXTRAS),
            ("extension pg_stat_statements", EXTRAS),
            ("schema reporting", EXTRAS),
            ("tablespace fast", EXTRAS),
            ("replication slot standby", EXTRAS),
            ("database comment prefixd: copy", COMMENT),
            ("database owner prefixd = postgres", OWNER),
            ("database privilege prefixd = {owner=postgres}", PRIVILEGE),
            ("database connection limit prefixd = 50", LIMIT),
        ];
        for (line, expected) in cases {
            let mut plan = Plan::default();
            apply_extras(&[line.to_owned()], &mut plan);
            assert_eq!(refusals(&plan), vec![expected], "{line}");
        }
    }

    #[test]
    fn all_database_extras_are_reported_together() {
        let lines = [
            "setting database prefixd = work_mem",
            "ALTER SYSTEM SET max_connections = 100",
            "database prefixd_old",
            "database comment prefixd: copy",
            "database owner prefixd = postgres",
            "database privilege prefixd = {owner=postgres}",
            "database connection limit prefixd = 50",
        ]
        .map(str::to_owned);
        let mut plan = Plan::default();
        apply_extras(&lines, &mut plan);
        assert_eq!(
            refusals(&plan),
            vec![
                SETTINGS,
                ALTER_SYSTEM,
                EXTRAS,
                COMMENT,
                OWNER,
                PRIVILEGE,
                LIMIT
            ]
        );
    }

    #[test]
    fn one_binding_sets_target_and_controller_owner() {
        let target = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        let mut plan = Plan::default();
        apply_bindings(&[("fra1".into(), target)], &mut plan);
        assert_eq!(plan.target_id, Some(target));
        assert_eq!(
            plan.database_owner.as_deref(),
            Some(prefixd::domain::controller_owner("fra1", target).as_str())
        );
        assert!(refusals(&plan).is_empty());
    }

    #[test]
    fn missing_or_multiple_bindings_refuse_without_owner() {
        let target = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        let mut empty = Plan::default();
        apply_bindings(&[], &mut empty);
        assert_eq!(refusals(&empty), vec![NO_BINDING]);
        assert!(empty.database_owner.is_none());

        let mut many = Plan::default();
        apply_bindings(
            &[("fra1".into(), target), ("ams1".into(), target)],
            &mut many,
        );
        assert_eq!(refusals(&many), vec![MULTIPLE_BINDINGS]);
        assert!(many.database_owner.is_none());
    }

    #[test]
    fn every_non_controller_session_refuses() {
        let cases = [
            Session {
                user: "prefixd".into(),
                db: "prefixd".into(),
                addr: Some("10.0.0.3".into()),
            },
            Session {
                user: "prefixd".into(),
                db: "postgres".into(),
                addr: Some("10.0.0.2".into()),
            },
            Session {
                user: "postgres".into(),
                db: "prefixd".into(),
                addr: Some("10.0.0.2".into()),
            },
            Session {
                user: "prefixd".into(),
                db: "prefixd".into(),
                addr: None,
            },
        ];
        for session in cases {
            let mut plan = Plan::default();
            apply_sessions(std::slice::from_ref(&session), "10.0.0.2", &mut plan);
            assert_eq!(refusals(&plan), vec![SESSION], "{session:?}");
        }
    }

    #[test]
    fn controller_sessions_and_no_sessions_do_not_refuse() {
        let session = Session {
            user: "prefixd".into(),
            db: "prefixd".into(),
            addr: Some("10.0.0.2".into()),
        };
        let mut plan = Plan::default();
        apply_sessions(&[session.clone(), session], "10.0.0.2", &mut plan);
        assert!(refusals(&plan).is_empty());

        let mut empty = Plan::default();
        apply_sessions(&[], "not-an-address", &mut empty);
        assert!(refusals(&empty).is_empty());
    }

    #[test]
    fn unparseable_controller_address_with_sessions_is_unknown() {
        let session = Session {
            user: "prefixd".into(),
            db: "prefixd".into(),
            addr: Some("10.0.0.2".into()),
        };
        let mut plan = Plan::default();
        apply_sessions(&[session], "not-an-address", &mut plan);
        assert!(refusals(&plan).is_empty());
        assert_eq!(plan.unverified, vec![SESSION_UNREADABLE]);
    }

    #[test]
    fn routes_refuse_pending_withdrawal_and_enforced_diversion_together() {
        let mut plan = Plan::default();
        apply_routes(
            Routes {
                pending_withdrawal: true,
                enforced_diversion: true,
                leased: 3,
                unleased: 1,
            },
            &mut plan,
        );
        assert_eq!(
            refusals(&plan),
            vec![PENDING_WITHDRAWAL, ENFORCED_DIVERSION]
        );
        assert_eq!(plan.leased, Some(3));
        assert_eq!(plan.unleased, Some(1));
    }

    #[test]
    fn routes_negative_controls_set_counts_without_refusals() {
        let mut plan = Plan::default();
        apply_routes(
            Routes {
                pending_withdrawal: false,
                enforced_diversion: false,
                leased: 0,
                unleased: 2,
            },
            &mut plan,
        );
        assert!(refusals(&plan).is_empty());
        assert_eq!(plan.leased, Some(0));
        assert_eq!(plan.unleased, Some(2));
    }

    #[test]
    fn schema_is_read_and_implausible_versions_are_unknown() {
        let mut plan = Plan::default();
        apply_schema(Some(&json!(39)), &mut plan);
        assert_eq!(plan.schema, Some(39));
        assert!(plan.unverified.is_empty());

        for value in [json!(null), json!(0), json!(-1), json!("39")] {
            let mut plan = Plan::default();
            apply_schema(Some(&value), &mut plan);
            assert!(plan.schema.is_none());
            assert_eq!(plan.unverified, vec![SCHEMA_UNREADABLE], "{value}");
        }
    }

    #[test]
    fn space_refuses_each_shortfall_and_accepts_exact_limits() {
        let database = 10 * GIB;
        let required = 2 * database + estimated_wal(database) + 2 * GIB;

        let mut plan = Plan::default();
        apply_space(database, Some(required), Some(database), false, &mut plan);
        assert!(refusals(&plan).is_empty());

        let mut plan = Plan::default();
        apply_space(
            database,
            Some(required - 1),
            Some(database),
            false,
            &mut plan,
        );
        assert_eq!(refusals(&plan), vec![VOLUME_SPACE]);

        let mut plan = Plan::default();
        apply_space(
            database,
            Some(required),
            Some(database - 1),
            false,
            &mut plan,
        );
        assert_eq!(refusals(&plan), vec![BACKUP_SPACE]);

        let mut plan = Plan::default();
        apply_space(
            database,
            Some(required - 1),
            Some(database - 1),
            false,
            &mut plan,
        );
        assert_eq!(refusals(&plan), vec![VOLUME_SPACE, BACKUP_SPACE]);
    }

    #[test]
    fn same_disk_adds_the_estimated_dump_to_the_volume_requirement() {
        let database = 10 * GIB;
        let separate = 2 * database + estimated_wal(database) + 2 * GIB;
        let together = separate + estimated_dump(database);

        let mut plan = Plan::default();
        apply_space(database, Some(separate), Some(database), true, &mut plan);
        assert_eq!(refusals(&plan), vec![VOLUME_SPACE]);

        let mut plan = Plan::default();
        apply_space(database, Some(together), Some(database), true, &mut plan);
        assert!(refusals(&plan).is_empty());
    }

    #[test]
    fn overflowing_space_requirement_refuses() {
        let mut plan = Plan::default();
        apply_space(u64::MAX, Some(u64::MAX), Some(u64::MAX), false, &mut plan);
        assert_eq!(refusals(&plan), vec![VOLUME_SPACE]);
    }

    #[test]
    fn df_output_is_parsed_strictly() {
        assert_eq!(
            parse_df(
                "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda2 100 20 80 21% /var/lib/postgresql/data\n"
            ),
            Some(80 * 1024)
        );
        assert_eq!(
            parse_df("Filesystem 1024-blocks Used Available Capacity Mounted on\n"),
            None
        );
        assert_eq!(
            parse_df(
                "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda2 100 20 80 21% /data\nextra\n"
            ),
            None
        );
    }

    #[test]
    fn backup_parent_uses_existing_folder_or_nearest_ancestor() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(
            resolve_backup_parent(home.path()),
            Some(home.path().to_path_buf())
        );
        let folder = home.path().join("prefixd-backup");
        std::fs::create_dir(&folder).unwrap();
        assert_eq!(resolve_backup_parent(home.path()), Some(folder));
    }

    #[test]
    fn output_parsers_reject_malformed_values() {
        assert!(parse_bindings(Some(&json!([{"pop": 1, "target_id": ""}]))).is_none());
        assert!(parse_sessions(Some(&json!([{"user": "prefixd"}]))).is_none());
        assert!(parse_routes(Some(&json!({"pending_withdrawal": true}))).is_none());
        assert_eq!(parse_size(Some(&json!(123))), Some(123));
        assert_eq!(parse_size(Some(&json!(null))), None);
        assert_eq!(
            parse_data_directory(Some(&json!("/var/lib/postgresql/data"))),
            Some("/var/lib/postgresql/data".into())
        );
        assert_eq!(parse_data_directory(Some(&json!(""))), None);
        assert_eq!(
            parse_strings(Some(&json!(["one", "two"]))),
            Some(vec!["one".into(), "two".into()])
        );
    }
}
