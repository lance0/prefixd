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
const READ_SQL: &str = r#"
SELECT json_build_object(
  'major', current_setting('server_version_num')::int / 10000,
  'extras', (
    SELECT coalesce(json_agg(DISTINCT reason), '[]'::json)
    FROM (
      SELECT 'extra' AS reason
      FROM pg_database
      WHERE datname NOT IN ('prefixd', 'postgres', 'template0', 'template1')
        AND NOT (datname ~ '^prefixd_before_[A-Za-z0-9_]+_[0-9]{8}_[0-9]{6}_[0-9a-f]{8}$'
          AND coalesce(shobj_description(oid, 'pg_database'), '') = 'prefixd_upgrade_archive:' || datname)
        AND NOT (datname ~ '^prefixd_failed_[0-9]{8}_[0-9]{4,6}$'
          AND coalesce(shobj_description(oid, 'pg_database'), '') = 'prefixd_upgrade_failed:' || datname)
      UNION ALL
      SELECT 'extra'
      FROM pg_roles
      WHERE rolname <> 'prefixd' AND rolname NOT LIKE 'pg\_%' ESCAPE '\'
      UNION ALL
      SELECT 'alter_system'
      FROM regexp_split_to_table(
             coalesce(pg_read_file('postgresql.auto.conf', 0, 100000, true), ''), E'\n') AS line
      WHERE trim(line) <> '' AND trim(line) NOT LIKE '#%'
      UNION ALL
      SELECT 'setting'
      FROM pg_db_role_setting s
      WHERE s.setdatabase <> 0 OR s.setrole <> 0
      UNION ALL
      SELECT 'extra'
      FROM pg_extension
      WHERE extname <> 'plpgsql'
      UNION ALL
      SELECT 'extra'
      FROM pg_namespace
      WHERE nspname NOT IN ('public', 'tower_sessions', 'pg_catalog', 'information_schema', 'pg_toast')
        AND nspname NOT LIKE 'pg\_%' ESCAPE '\'
      UNION ALL
      SELECT 'extra'
      FROM pg_tablespace
      WHERE spcname NOT IN ('pg_default', 'pg_global')
      UNION ALL
      SELECT 'extra'
      FROM pg_replication_slots
      UNION ALL
      SELECT 'comment'
      FROM pg_database
      WHERE datname = 'prefixd'
        AND shobj_description(oid, 'pg_database') IS NOT NULL
      UNION ALL
      SELECT 'owner'
      FROM pg_database
      WHERE datname = 'prefixd'
        AND datdba <> (SELECT oid FROM pg_roles WHERE rolname = 'prefixd')
      UNION ALL
      SELECT 'privilege'
      FROM pg_database
      WHERE datname IN ('prefixd', 'postgres') AND datacl IS NOT NULL
      UNION ALL
      SELECT 'limit'
      FROM pg_database
      WHERE datname = 'prefixd' AND datconnlimit <> -1
    ) found
  ),
  'schema', (SELECT max(version) FROM public.schema_migrations),
  'bindings', (
    SELECT coalesce(json_agg(json_build_array(pop, target_id,
      json_build_array(backend, endpoint, routing_namespace))), '[]'::json)
    FROM (SELECT * FROM public.speaker_pop_bindings LIMIT 2) bindings
    LEFT JOIN public.speaker_targets USING (target_id)
  ),
  'sessions', (
    SELECT coalesce(json_agg(json_build_object(
      'user', usename,
      'addr', host(client_addr)
    )), '[]'::json)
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
      'leased', count(owner),
      'first_owner', min(owner),
      'last_owner', max(owner),
      'last_end_seconds', floor(extract(epoch FROM (
          max(expires_at) FILTER (WHERE owner IS NOT NULL) - statement_timestamp()
      )))::bigint,
      'unleased', count(*) - count(owner)
    )
    FROM (
      SELECT expires_at, nullif(CASE WHEN action_type = 'blackhole'
        THEN action_params_json::jsonb -> 'blackhole' ->> 'owner'
        ELSE action_params_json::jsonb ->> 'injection_owner' END, '') AS owner
      FROM public.mitigations
      WHERE status IN ('active', 'escalated') AND origin_mode IS DISTINCT FROM 'dry-run'
    ) active
  ),
  'database_bytes', pg_database_size(current_database()),
  'data_directory', current_setting('data_directory')
)::text
"#;

pub(super) fn read() -> &'static str {
    READ_SQL
}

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
const LEASE_ENDING: &str =
    "The active leased rules end within about a minute; wait until they have ended or extend them.";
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
const BACKUP_INVALID: &str = "The backup location is unusable; set HOME to an existing directory and make prefixd-backup or its parent writable.";
const BACKUP_UNREADABLE: &str =
    "Free space in the backup folder is unknown; check its filesystem before upgrading.";
const VOLUME_SPACE: &str = "The database volume has too little free space for the database copy, the rehearsal WAL and the reserve, so free space on it by hand before upgrading.";
const BACKUP_SPACE: &str = "The backup folder has too little free space for the database dump, so free space there by hand before upgrading.";

const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, serde::Deserialize)]
struct Session {
    user: String,
    // A local socket reports null. A missing column is not a session observation.
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    addr: Option<String>,
}

#[derive(serde::Deserialize)]
struct Routes {
    pending_withdrawal: bool,
    enforced_diversion: bool,
    leased: u64,
    unleased: u64,
    last_end_seconds: Option<i64>,
}

fn apply_extras(extras: &Value, plan: &mut Plan) {
    let Some(reasons) = extras.as_array() else {
        return plan.unknown(DB_UNREADABLE);
    };
    for reason in reasons {
        match reason.as_str() {
            Some("setting") => plan.refuse(SETTINGS),
            Some("alter_system") => plan.refuse(ALTER_SYSTEM),
            Some("extra") => plan.refuse(EXTRAS),
            Some("comment") => plan.refuse(COMMENT),
            Some("owner") => plan.refuse(OWNER),
            Some("privilege") => plan.refuse(PRIVILEGE),
            Some("limit") => plan.refuse(LIMIT),
            _ => plan.unknown(DB_UNREADABLE),
        }
    }
}

/// POP, target ID, and the target's backend, endpoint and namespace.
pub(super) type Binding = (String, Uuid, [String; 3]);

fn apply_bindings(bindings: &[Binding], plan: &mut Plan) {
    match bindings {
        [] => plan.refuse(NO_BINDING),
        [(pop, target, speaker)] => {
            plan.target_id = Some(*target);
            plan.bound_speaker = Some(speaker.clone());
            plan.database_owner = Some(prefixd::domain::controller_owner(pop, *target));
        }
        _ => plan.refuse(MULTIPLE_BINDINGS),
    }
}

fn apply_sessions(sessions: &[Session], controller_ip: &str, plan: &mut Plan) {
    // The active controller keeps a dedicated fence connection open.
    if sessions.is_empty() {
        return plan.unknown(SESSION_UNREADABLE);
    }
    let Ok(expected) = controller_ip.parse::<IpAddr>() else {
        plan.unknown(SESSION_UNREADABLE);
        return;
    };
    if sessions.iter().any(|session| {
        session.user != "prefixd"
            || session.addr.as_deref().and_then(|addr| addr.parse().ok()) != Some(expected)
    }) {
        plan.refuse(SESSION);
    }
}

pub(super) async fn current_rules(pg: &str) -> Result<(u64, u64), &'static str> {
    let mut snapshot = psql(pg).await.ok_or(DB_UNREADABLE)?;
    let routes: Routes =
        serde_json::from_value(snapshot["routes"].take()).map_err(|_| ROUTES_UNREADABLE)?;
    let mut plan = Plan::default();
    let counts = (routes.leased, routes.unleased);
    apply_routes(routes, &mut plan);
    if let Some(reason) = plan.refusals.first().or(plan.unverified.first()) {
        return Err(reason);
    }
    Ok(counts)
}

fn apply_routes(routes: Routes, plan: &mut Plan) {
    plan.leased = Some(routes.leased);
    plan.unleased = Some(routes.unleased);
    if routes.leased > 0 {
        match routes.last_end_seconds {
            Some(remaining) if remaining < 65 => plan.refuse(LEASE_ENDING),
            Some(_) => {}
            None => plan.unknown(ROUTES_UNREADABLE),
        }
    }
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

pub(crate) fn resolve_backup_parent(home: &Path) -> Option<PathBuf> {
    if !home.is_dir() {
        return None;
    }
    let candidate = home.join("prefixd-backup");
    let parent = match candidate.symlink_metadata() {
        Ok(_) if candidate.is_dir() => candidate,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => home.to_owned(),
        _ => return None,
    };
    #[cfg(unix)]
    {
        use rustix::fs::{Access, access};
        access(&parent, Access::WRITE_OK | Access::EXEC_OK).ok()?;
    }
    Some(parent)
}

pub(crate) fn ensure_backup_parent() -> Result<PathBuf, &'static str> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or(BACKUP_INVALID)?;
    if !home.is_dir() {
        return Err(BACKUP_INVALID);
    }
    let parent = home.join("prefixd-backup");
    match std::fs::symlink_metadata(&parent) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                let mut builder = std::fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(&parent).map_err(|_| BACKUP_INVALID)?;
                std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))
                    .map_err(|_| BACKUP_INVALID)?;
            }
            #[cfg(not(unix))]
            std::fs::create_dir(&parent).map_err(|_| BACKUP_INVALID)?;
        }
        _ => return Err(BACKUP_INVALID),
    }
    resolve_backup_parent(&home).ok_or(BACKUP_INVALID)
}

pub(crate) fn data_directory(major: u64) -> Option<&'static str> {
    match major {
        16 => Some("/var/lib/postgresql/data"),
        18 => Some("/var/lib/postgresql/18/docker"),
        _ => None,
    }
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

// Until rehearsal measures them, budget one database each for WAL and dump.
fn required_volume(database_bytes: u64, same_disk: bool) -> Option<u64> {
    database_bytes
        .checked_mul(if same_disk { 4 } else { 3 })?
        .checked_add(2 * GIB)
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
        && backup_free < database_bytes
    {
        plan.refuse(BACKUP_SPACE);
    }
}

pub(super) async fn psql(postgres_id: &str) -> Option<Value> {
    let read_sql = read();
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
        read_sql,
    ]);
    serde_json::from_slice(&capture(cmd).await.ok()?).ok()
}

pub(crate) async fn container_free(postgres_id: &str, data_directory: &str) -> Option<u64> {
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
        None if backup_parent.is_none() => plan.refuse(BACKUP_INVALID),
        None => plan.unknown(BACKUP_UNREADABLE),
    }

    let Some(Value::Object(mut object)) = psql(&deployment.postgres_id).await else {
        plan.unknown(DB_UNREADABLE);
        return;
    };
    apply_state(&mut object, &deployment.controller_ip, plan);
    let directory = object
        .get("data_directory")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    plan.postgres_major = object.get("major").and_then(Value::as_u64);
    check_server(plan, directory);
    if let (Some(volume), Some(server)) = (deployment.postgres_volume_major, plan.postgres_major)
        && volume != server
    {
        plan.refuse("The PostgreSQL volume does not match the running server major; restore its named data volume.");
    }
    plan.volume_free_bytes = match directory {
        Some(path) => container_free(&deployment.postgres_id, path).await,
        None => None,
    };
    if plan.volume_free_bytes.is_none() {
        plan.unknown(VOLUME_UNREADABLE);
    }
    plan.database_bytes = object.get("database_bytes").and_then(Value::as_u64);
    let Some(bytes) = plan.database_bytes else {
        return plan.unknown(SIZE_UNREADABLE);
    };
    // Budget the dump on the volume unless we can prove the devices differ.
    let same_disk = match (directory, backup_parent.as_deref().and_then(host_device)) {
        (Some(path), Some(host)) => container_device(&deployment.postgres_id, path)
            .await
            .is_none_or(|dev| dev == host),
        _ => true,
    };
    apply_space(bytes, plan.volume_free_bytes, backup_free, same_disk, plan);
}

fn apply_state(object: &mut serde_json::Map<String, Value>, controller_ip: &str, plan: &mut Plan) {
    apply_extras(object.get("extras").unwrap_or(&Value::Null), plan);
    apply_schema(object.get("schema"), plan);
    match serde_json::from_value::<Vec<Binding>>(object.remove("bindings").unwrap_or_default()) {
        Ok(bindings) => apply_bindings(&bindings, plan),
        Err(_) => plan.unknown(BINDING_UNREADABLE),
    }
    match serde_json::from_value::<Vec<Session>>(object.remove("sessions").unwrap_or_default()) {
        Ok(sessions) => apply_sessions(&sessions, controller_ip, plan),
        Err(_) => plan.unknown(SESSION_UNREADABLE),
    }
    match serde_json::from_value(object.remove("routes").unwrap_or_default()) {
        Ok(routes) => apply_routes(routes, plan),
        Err(_) => plan.unknown(ROUTES_UNREADABLE),
    }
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
        apply_extras(&json!([]), &mut plan);
        assert!(refusals(&plan).is_empty());
    }

    #[test]
    fn each_database_extra_has_its_own_refusal() {
        for (line, expected) in [
            ("setting", SETTINGS),
            ("alter_system", ALTER_SYSTEM),
            ("extra", EXTRAS),
            ("comment", COMMENT),
            ("owner", OWNER),
            ("privilege", PRIVILEGE),
            ("limit", LIMIT),
        ] {
            let mut plan = Plan::default();
            apply_extras(&json!([line]), &mut plan);
            assert_eq!(refusals(&plan), vec![expected], "{line}");
        }
    }

    #[test]
    fn all_database_extras_are_reported_together() {
        let lines = json!([
            "setting",
            "alter_system",
            "extra",
            "comment",
            "owner",
            "privilege",
            "limit"
        ]);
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

    fn speaker() -> [String; 3] {
        ["rustbgpd", "unix:///run/rustbgpd/grpc.sock", "GLOBAL"].map(str::to_owned)
    }

    #[test]
    fn one_binding_sets_target_and_controller_owner() {
        let target = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        let mut plan = Plan::default();
        apply_bindings(&[("fra1".into(), target, speaker())], &mut plan);
        assert_eq!(plan.target_id, Some(target));
        assert_eq!(plan.bound_speaker, Some(speaker()));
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
            &[
                ("fra1".into(), target, speaker()),
                ("ams1".into(), target, speaker()),
            ],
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
                addr: Some("10.0.0.3".into()),
            },
            Session {
                user: "postgres".into(),
                addr: Some("10.0.0.2".into()),
            },
            Session {
                user: "prefixd".into(),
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
    fn only_controller_sessions_confirm_database_connectivity() {
        let session = Session {
            user: "prefixd".into(),
            addr: Some("10.0.0.2".into()),
        };
        let mut plan = Plan::default();
        apply_sessions(&[session.clone(), session], "10.0.0.2", &mut plan);
        assert!(refusals(&plan).is_empty());

        let mut empty = Plan::default();
        apply_sessions(&[], "10.0.0.2", &mut empty);
        assert_eq!(empty.unverified, [SESSION_UNREADABLE]);
    }

    #[test]
    fn unparseable_controller_address_with_sessions_is_unknown() {
        let session = Session {
            user: "prefixd".into(),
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
                last_end_seconds: Some(65),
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
    fn last_leased_expiry_must_cover_the_stop() {
        for (seconds, refuse) in [(-1, true), (0, true), (64, true), (65, false), (66, false)] {
            let mut plan = Plan::default();
            apply_routes(
                Routes {
                    pending_withdrawal: false,
                    enforced_diversion: false,
                    leased: 2,
                    unleased: 1,
                    last_end_seconds: Some(seconds),
                },
                &mut plan,
            );
            assert_eq!(plan.refusals.contains(&LEASE_ENDING), refuse, "{seconds}");
            assert!(plan.unverified.is_empty());
        }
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
                last_end_seconds: None,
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
        let required = 3 * database + 2 * GIB;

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
        let separate = 3 * database + 2 * GIB;
        let together = separate + database;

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
    fn backup_parent_never_falls_back_past_home_or_creates_a_folder() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(
            resolve_backup_parent(home.path()),
            Some(home.path().to_path_buf())
        );
        let folder = home.path().join("prefixd-backup");
        assert!(!folder.exists());
        assert_eq!(resolve_backup_parent(&folder), None);
        std::fs::write(&folder, b"not a directory").unwrap();
        assert_eq!(resolve_backup_parent(home.path()), None);
        std::fs::remove_file(&folder).unwrap();
        std::fs::create_dir(&folder).unwrap();
        assert_eq!(resolve_backup_parent(home.path()).as_ref(), Some(&folder));
        #[cfg(unix)]
        if !rustix::process::getuid().is_root() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500)).unwrap();
            assert_eq!(resolve_backup_parent(home.path()), None);
        }
    }

    #[test]
    fn output_parsers_reject_malformed_values() {
        let mut state = json!({
            "extras": ["comment", "unexpected"], "schema": 39,
            "bindings": [["pop", "not-a-uuid"]], "sessions": [{"user":"prefixd"}],
            "routes": {"pending_withdrawal":true}
        });
        let mut plan = Plan::default();
        apply_state(state.as_object_mut().unwrap(), "10.0.0.2", &mut plan);
        assert_eq!(plan.schema, Some(39));
        assert_eq!(plan.refusals, [COMMENT]);
        assert_eq!(
            plan.unverified,
            [
                DB_UNREADABLE,
                BINDING_UNREADABLE,
                SESSION_UNREADABLE,
                ROUTES_UNREADABLE
            ]
        );
    }
}
