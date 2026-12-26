//! Private rehearsal: dump, restore, copy and migrate without touching the real
//! database. Scratch databases are named from a random run ID and owned through
//! an exclusive journal written before any database is created, so the next run
//! can remove exactly what an interrupted run left behind.
use super::super::{
    bridge::valid_container,
    compose::docker,
    rollback::{run_psql, valid_cluster},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    str::FromStr,
    time::{Duration, Instant},
};
use tokio::time::timeout;

const JOURNAL_PREFIX: &str = ".prefixd-rehearsal-";
const JOURNAL_SUFFIX: &str = ".journal";
const FOLDER_PREFIX: &str = "prefixd-rehearsal-";
const SCRATCH_PREFIX: &str = "prefixd_rehearsal_";
const DUMP_FILE: &str = "prefixd.dump";
const DUMP_PARTIAL: &str = "prefixd.dump.partial";
const SOURCE_DATABASE: &str = "prefixd";
const ROLE: &str = "prefixd";
const CLUSTER_ENV: &str = "PREFIXD_REHEARSAL_CLUSTER_ID";
const COMMAND_LIMIT: Duration = Duration::from_secs(1800);

#[cfg(test)]
const CHILD_ENV: &str = "PREFIXD_REHEARSAL_TEST_CHILD";
#[cfg(test)]
const TEST_POSTGRES_ENV: &str = "PREFIXD_REHEARSAL_TEST_POSTGRES";
#[cfg(test)]
const TEST_PARENT_ENV: &str = "PREFIXD_REHEARSAL_TEST_PARENT";
#[cfg(test)]
const TEST_URL_ENV: &str = "PREFIXD_REHEARSAL_TEST_URL";
#[cfg(test)]
const TEST_PAUSE_ENV: &str = "PREFIXD_REHEARSAL_TEST_PAUSE";
#[cfg(test)]
const TEST_RELEASE_ENV: &str = "PREFIXD_REHEARSAL_TEST_RELEASE";

const REHEARSAL_FOLDER: &str = "The backup folder for the rehearsal is unavailable; check that it exists and is writable, then retry.";
const REHEARSAL_BUSY: &str =
    "Another rehearsal is using this backup folder; wait for it to finish and retry.";
const REHEARSAL_STATE: &str =
    "The rehearsal state could not be written; check free space in the backup folder and retry.";
const REHEARSAL_SERVER: &str =
    "The database server identity could not be read; check PostgreSQL and retry.";
const REHEARSAL_OTHER_SERVER: &str = "A previous rehearsal belongs to another database server; keep its backup folder with the matching deployment before upgrading.";
const REHEARSAL_SOURCE: &str = "The prefixd database ownership could not be confirmed; restore it to the shipped owner before upgrading.";
const REHEARSAL_DATABASE: &str = "The prefixd database has settings, rights or another owner beyond the shipped setup; run update verify and restore the shipped database state before upgrading.";
const REHEARSAL_COLLISION: &str = "A database with the rehearsal name already exists; leave it in place and inspect the database server.";
const REHEARSAL_FOREIGN_DB: &str = "A rehearsal scratch database has another owner; leave it and check the database server before upgrading.";
const REHEARSAL_UNMARKED: &str = "A rehearsal scratch database has no rehearsal mark; check its name above and remove it by hand before upgrading.";
const REHEARSAL_JOURNAL: &str = "The rehearsal journal does not match this database server or role; leave it and check the backup folder before upgrading.";
const REHEARSAL_DUMP: &str =
    "The database dump failed; check PostgreSQL and free space in the backup folder, then retry.";
const REHEARSAL_RESTORE: &str = "The dump could not be restored into the scratch database; check PostgreSQL and free space, then retry.";
const REHEARSAL_COPY: &str =
    "The scratch database could not be copied; check PostgreSQL and free space, then retry.";
const REHEARSAL_MIGRATE: &str = "The new version could not migrate the scratch database; check the new controller image and PostgreSQL, then retry.";
const REHEARSAL_CLEANUP: &str =
    "The scratch databases could not be removed; check PostgreSQL sessions and retry.";

const MIGRATE_NAME: &str = "The migration database name is not a rehearsal scratch database; run the rehearsal from prefixdctl.";
const MIGRATE_URL: &str = "The database address is missing or invalid for the scratch migration.";
const MIGRATE_BINDING: &str = "The migration server binding is missing or does not match this database server; run the rehearsal from prefixdctl.";
const MIGRATE_SERVER: &str =
    "The scratch database server could not be reached for migration; check PostgreSQL and retry.";
const MIGRATE_FAILED: &str = "The scratch database migration failed.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Timings {
    pub copy_ms: u64,
    pub migrate_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Rehearsal {
    pub backup: String,
    pub copy_ms: u64,
    pub migrate_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    run: String,
    cluster: String,
    owner: String,
    restore: String,
    copy: String,
    folder: String,
    restore_attempted: bool,
    copy_attempted: bool,
}

fn valid_run(run: &str) -> bool {
    run.len() == 32
        && run
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 63
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'$'))
}

fn journal_key(run: &str) -> i64 {
    run.get(..15)
        .and_then(|prefix| i64::from_str_radix(prefix, 16).ok())
        .unwrap_or(0)
}

fn journal_name(run: &str) -> String {
    format!("{JOURNAL_PREFIX}{run}{JOURNAL_SUFFIX}")
}

fn folder_name(run: &str) -> String {
    format!("{FOLDER_PREFIX}{run}")
}

fn restore_name(run: &str) -> String {
    format!("{SCRATCH_PREFIX}{run}_restore")
}

fn copy_name(run: &str) -> String {
    format!("{SCRATCH_PREFIX}{run}_copy")
}

fn scratch_mark(run: &str) -> String {
    format!("prefixd_rehearsal:{run}")
}

fn valid_journal_shape(journal: &Journal) -> bool {
    valid_run(&journal.run)
        && valid_cluster(&journal.cluster)
        && valid_owner(&journal.owner)
        && journal.restore == restore_name(&journal.run)
        && journal.copy == copy_name(&journal.run)
        && journal.folder == folder_name(&journal.run)
}

fn journal_run(file_name: &str) -> Option<&str> {
    let run = file_name
        .strip_prefix(JOURNAL_PREFIX)?
        .strip_suffix(JOURNAL_SUFFIX)?;
    valid_run(run).then_some(run)
}

fn scratch_run<'a>(database: &'a str, suffix: &str) -> Option<&'a str> {
    let run = database
        .strip_prefix(SCRATCH_PREFIX)?
        .strip_suffix(suffix)?;
    valid_run(run).then_some(run)
}

fn parse_journal(path: &Path) -> Option<Journal> {
    let name = path.file_name()?.to_str()?;
    let run = journal_run(name)?;
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > 8192 {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(8193)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 8192 {
        return None;
    }
    let journal: Journal = serde_json::from_slice(&bytes).ok()?;
    let valid = journal.run == run && valid_journal_shape(&journal);
    valid.then_some(journal)
}

fn write_journal(parent: &Path, journal: &Journal) -> Result<(), &'static str> {
    if !valid_journal_shape(journal) {
        return Err(REHEARSAL_STATE);
    }
    let path = parent.join(journal_name(&journal.run));
    let metadata = fs::symlink_metadata(&path).map_err(|_| REHEARSAL_STATE)?;
    if !metadata.file_type().is_file() {
        return Err(REHEARSAL_STATE);
    }
    let bytes = serde_json::to_vec(journal).map_err(|_| REHEARSAL_STATE)?;
    let temp = parent.join(format!(
        "{JOURNAL_PREFIX}{}{JOURNAL_SUFFIX}.tmp-{}",
        journal.run,
        uuid::Uuid::new_v4().simple()
    ));
    let mut file = create_private_file(&temp)?;
    if file.write_all(&bytes).is_err() || file.sync_all().is_err() {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(REHEARSAL_STATE);
    }
    drop(file);
    if fs::rename(&temp, &path).is_err() {
        let _ = fs::remove_file(&temp);
        return Err(REHEARSAL_STATE);
    }
    if fsync_dir(parent).is_err() {
        return Err(REHEARSAL_STATE);
    }
    Ok(())
}

fn create_journal(parent: &Path, journal: &Journal) -> Result<PathBuf, &'static str> {
    let path = parent.join(journal_name(&journal.run));
    let bytes = serde_json::to_vec(journal).map_err(|_| REHEARSAL_STATE)?;
    let mut file = create_private_file(&path)?;
    if file.write_all(&bytes).is_err() || file.sync_all().is_err() {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(REHEARSAL_STATE);
    }
    drop(file);
    if fsync_dir(parent).is_err() {
        let _ = fs::remove_file(&path);
        return Err(REHEARSAL_STATE);
    }
    Ok(path)
}

fn create_private_file(path: &Path) -> Result<fs::File, &'static str> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|_| REHEARSAL_STATE)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .is_err()
        {
            let _ = fs::remove_file(path);
            return Err(REHEARSAL_STATE);
        }
    }
    Ok(file)
}

fn create_folder(path: &Path) -> Result<(), &'static str> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path).map_err(|_| REHEARSAL_FOLDER)?;
        if fs::set_permissions(path, fs::Permissions::from_mode(0o700)).is_err() {
            let _ = fs::remove_dir(path);
            return Err(REHEARSAL_FOLDER);
        }
    }
    #[cfg(not(unix))]
    fs::create_dir(path).map_err(|_| REHEARSAL_FOLDER)?;
    if fsync_dir(path).is_err() {
        let _ = fs::remove_dir(path);
        return Err(REHEARSAL_FOLDER);
    }
    Ok(())
}

fn fsync_dir(path: &Path) -> Result<(), &'static str> {
    #[cfg(unix)]
    {
        let dir = fs::File::open(path).map_err(|_| REHEARSAL_STATE)?;
        dir.sync_all().map_err(|_| REHEARSAL_STATE)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn remove_journal_file(path: &Path) -> Result<(), &'static str> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(REHEARSAL_CLEANUP),
    }
}

// Only remove regular files this tool creates and an empty real directory.
// Symlinks and unexpected entries are left untouched and stop directory removal.
fn remove_regular_file(path: &Path) -> Result<(), &'static str> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(REHEARSAL_CLEANUP),
        Ok(metadata) if metadata.file_type().is_file() => {
            fs::remove_file(path).map_err(|_| REHEARSAL_CLEANUP)
        }
        Ok(_) => Ok(()),
    }
}

fn remove_own_folder(folder: &Path, keep_dump: bool) -> Result<(), &'static str> {
    match fs::symlink_metadata(folder) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(REHEARSAL_CLEANUP),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() => {
            return Err(REHEARSAL_CLEANUP);
        }
        Ok(_) => {}
    }
    remove_regular_file(&folder.join(DUMP_PARTIAL))?;
    if keep_dump {
        return Ok(());
    }
    remove_regular_file(&folder.join(DUMP_FILE))?;
    let _ = fs::remove_dir(folder);
    Ok(())
}

async fn psql(postgres: &str, database: &str, script: &str) -> std::result::Result<String, ()> {
    run_psql(postgres, database, script, COMMAND_LIMIT)
        .await
        .map_err(|_| ())
}

// Persist intent before dispatch. A definite CREATE rejection gives us no
// claim on that name, even if a conflicting database has a matching comment.
async fn create_marked_database(
    postgres: &str,
    parent: &Path,
    journal: &mut Journal,
    copy: bool,
) -> Result<(), &'static str> {
    let (name, statement, reason) = if copy {
        journal.copy_attempted = true;
        (
            &journal.copy,
            super::copy_sql(&journal.copy, &journal.restore),
            REHEARSAL_COPY,
        )
    } else {
        journal.restore_attempted = true;
        (
            &journal.restore,
            format!("CREATE DATABASE \"{}\"", journal.restore),
            REHEARSAL_RESTORE,
        )
    };
    write_journal(parent, journal)?;
    let key = journal_key(&journal.run);
    let mark = scratch_mark(&journal.run);
    let script = format!(
        "SELECT pg_advisory_lock({key});\n\
         \\set ON_ERROR_STOP off\n\
         {statement};\n\
         \\if :ERROR\n\
         \\echo REJECTED :SQLSTATE\n\
         \\else\n\
         \\set ON_ERROR_STOP on\n\
         COMMENT ON DATABASE \"{name}\" IS '{mark}';\n\
         \\echo MARKED\n\
         \\endif\n"
    );
    let out = psql(postgres, "postgres", &script)
        .await
        .map_err(|_| reason)?;
    if let Some(code) = out.lines().find_map(|line| line.strip_prefix("REJECTED ")) {
        if copy {
            journal.copy_attempted = false;
        } else {
            journal.restore_attempted = false;
        }
        write_journal(parent, journal)?;
        return Err(if code == "42P04" {
            REHEARSAL_COLLISION
        } else {
            reason
        });
    }
    if !out.lines().any(|line| line == "MARKED") {
        return Err(reason);
    }
    Ok(())
}

async fn check_preview_state(postgres: &str) -> Result<(), &'static str> {
    let value = super::super::database::psql(postgres)
        .await
        .ok_or(REHEARSAL_SERVER)?;
    match value.get("extras").and_then(serde_json::Value::as_array) {
        Some(extras) if extras.is_empty() => Ok(()),
        _ => Err(REHEARSAL_DATABASE),
    }
}

async fn server_identity(postgres: &str) -> Result<(String, String), &'static str> {
    let out = psql(
        postgres,
        "postgres",
        "SELECT system_identifier::text, current_user FROM pg_control_system()",
    )
    .await
    .map_err(|_| REHEARSAL_SERVER)?;
    let line = out.lines().next().ok_or(REHEARSAL_SERVER)?;
    let (cluster, owner) = line.split_once('\t').ok_or(REHEARSAL_SERVER)?;
    if !valid_cluster(cluster) || !valid_owner(owner) {
        return Err(REHEARSAL_SERVER);
    }
    Ok((cluster.to_string(), owner.to_string()))
}

async fn check_source(
    postgres: &str,
    current_user: &str,
    restore: &str,
    copy: &str,
) -> Result<(), &'static str> {
    let owner = psql(
        postgres,
        "postgres",
        "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'prefixd'",
    )
    .await
    .map_err(|_| REHEARSAL_SERVER)?;
    if owner.trim() != current_user {
        return Err(REHEARSAL_SOURCE);
    }
    let collision = psql(
        postgres,
        "postgres",
        &format!("SELECT count(*) FROM pg_database WHERE datname IN ('{restore}', '{copy}')"),
    )
    .await
    .map_err(|_| REHEARSAL_SERVER)?;
    if collision.trim() != "0" {
        return Err(REHEARSAL_COLLISION);
    }
    Ok(())
}

pub(super) fn has_rehearsal(parent: &Path) -> Result<bool, &'static str> {
    if !parent.is_dir() {
        return Ok(false);
    }
    Ok(!journal_entries(parent)?.is_empty())
}

fn journal_entries(parent: &Path) -> Result<Vec<PathBuf>, &'static str> {
    let entries = fs::read_dir(parent).map_err(|_| REHEARSAL_FOLDER)?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| REHEARSAL_FOLDER)?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if journal_run(name).is_none() {
            continue;
        }
        match entry.file_type() {
            Ok(kind) if kind.is_file() => paths.push(entry.path()),
            _ => {}
        }
    }
    paths.sort();
    Ok(paths)
}

async fn cleanup_stale(postgres: &str, parent: &Path, cluster: &str) -> Result<(), &'static str> {
    for path in journal_entries(parent)? {
        let Some(journal) = parse_journal(&path) else {
            continue;
        };
        if journal.cluster != cluster {
            return Err(REHEARSAL_OTHER_SERVER);
        }
        cleanup_journal(postgres, parent, &journal).await?;
    }
    Ok(())
}

fn report_foreign_database(name: &str, current_user: &str) {
    eprintln!(
        "The rehearsal scratch database \"{name}\" is owned by another role, not {current_user}; leave it and check the database server before upgrading."
    );
}

fn report_unmarked_database(name: &str, current_user: &str) {
    eprintln!(
        "The rehearsal scratch database \"{name}\" has no rehearsal mark. It may be empty or a copy left by an interrupted rehearsal; leave it unless no other deployment uses it, then remove it by hand as {current_user} with: DROP DATABASE \"{name}\";"
    );
}

async fn drop_scratch_databases(postgres: &str, journal: &Journal) -> Result<(), &'static str> {
    if !valid_journal_shape(journal) {
        return Err(REHEARSAL_JOURNAL);
    }
    let (cluster, current_user) = server_identity(postgres)
        .await
        .map_err(|_| REHEARSAL_CLEANUP)?;
    if cluster != journal.cluster {
        return Err(REHEARSAL_OTHER_SERVER);
    }
    if journal.owner != current_user {
        return Err(REHEARSAL_JOURNAL);
    }
    if !journal.restore_attempted && !journal.copy_attempted {
        return Ok(());
    }
    let mark = scratch_mark(&journal.run);
    let key = journal_key(&journal.run);
    // Check both objects under the creator's lock. Never issue a DROP for
    // a missing database: another session could create that name later.
    let candidates = format!(
        "FROM pg_database WHERE (datname = '{}' AND {}) OR (datname = '{}' AND {})",
        journal.copy, journal.copy_attempted, journal.restore, journal.restore_attempted
    );
    let script = format!(
        "SELECT pg_advisory_lock({key});\n\
         SELECT count(*) = 0 AS safe FROM (\n\
           SELECT datname, pg_get_userbyid(datdba) = current_user AS owned,\n\
                  shobj_description(oid, 'pg_database') AS mark {candidates}\n\
         ) db WHERE NOT owned OR mark IS DISTINCT FROM '{mark}' \\gset\n\
         \\if :safe\n\
         SELECT format('DROP DATABASE %I WITH (FORCE)', datname) FROM (\n\
           SELECT datname, datdba, oid {candidates}\n\
         ) db WHERE pg_get_userbyid(datdba) = current_user\n\
           AND shobj_description(oid, 'pg_database') = '{mark}' ORDER BY datname \\gexec\n\
         SELECT NOT EXISTS (SELECT 1 {candidates}) AS gone \\gset\n\
         \\if :gone\n\
         \\echo CLEAN\n\
         \\endif\n\
         \\else\n\
         SELECT datname, pg_get_userbyid(datdba) = current_user, coalesce(shobj_description(oid, 'pg_database') = '{mark}', false) {candidates};\n\
         \\endif\n"
    );
    let output = psql(postgres, "postgres", &script)
        .await
        .map_err(|_| REHEARSAL_CLEANUP)?;
    if output.lines().any(|line| line == "CLEAN") {
        return Ok(());
    }
    for line in output.lines() {
        let Some((name, flags)) = line.split_once('\t') else {
            continue;
        };
        if name != journal.restore && name != journal.copy {
            continue;
        }
        match flags {
            "f\tt" | "f\tf" => {
                report_foreign_database(name, &current_user);
                return Err(REHEARSAL_FOREIGN_DB);
            }
            "t\tf" => {
                report_unmarked_database(name, &current_user);
                return Err(REHEARSAL_UNMARKED);
            }
            _ => {}
        }
    }
    Err(REHEARSAL_CLEANUP)
}

async fn cleanup_journal(
    postgres: &str,
    parent: &Path,
    journal: &Journal,
) -> Result<(), &'static str> {
    if !valid_journal_shape(journal) {
        return Err(REHEARSAL_JOURNAL);
    }
    let folder = parent.join(folder_name(&journal.run));
    if let Err(error) = drop_scratch_databases(postgres, journal).await {
        let _ = remove_own_folder(&folder, false);
        return Err(error);
    }
    remove_own_folder(&folder, false)?;
    remove_journal_file(&parent.join(journal_name(&journal.run)))?;
    fsync_dir(parent)?;
    Ok(())
}

#[cfg(test)]
async fn pause(phase: &str) {
    if std::env::var(TEST_PAUSE_ENV).ok().as_deref() == Some(phase) {
        super::emit(format_args!("phase {phase}")).unwrap();
        if let Ok(release) = std::env::var(TEST_RELEASE_ENV) {
            let release = PathBuf::from(release);
            timeout(Duration::from_secs(120), async {
                while !release.exists() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            return;
        }
        timeout(Duration::from_secs(120), std::future::pending::<()>())
            .await
            .unwrap();
    }
}

async fn dump_database(
    postgres: &str,
    file: fs::File,
    partial: &Path,
    destination: &Path,
    folder: &Path,
) -> Result<(), &'static str> {
    let mut out = tokio::fs::File::from_std(file);
    let mut cmd = docker();
    cmd.args([
        "exec",
        postgres,
        "pg_dump",
        "-U",
        ROLE,
        "-d",
        SOURCE_DATABASE,
        "--format=custom",
        "--no-password",
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|_| REHEARSAL_DUMP)?;
    let mut stdout = child.stdout.take().ok_or(REHEARSAL_DUMP)?;
    let outcome = timeout(COMMAND_LIMIT, async move {
        tokio::io::copy(&mut stdout, &mut out)
            .await
            .map_err(|_| ())?;
        out.sync_all().await.map_err(|_| ())?;
        drop(out);
        let status = child.wait().await.map_err(|_| ())?;
        if status.success() {
            Ok::<(), ()>(())
        } else {
            Err(())
        }
    })
    .await;
    if !matches!(outcome, Ok(Ok(()))) {
        let _ = tokio::fs::remove_file(partial).await;
        return Err(REHEARSAL_DUMP);
    }
    fs::rename(partial, destination).map_err(|_| REHEARSAL_DUMP)?;
    fsync_dir(folder)?;
    Ok(())
}

async fn restore_database(postgres: &str, dump: &Path, database: &str) -> Result<(), &'static str> {
    let mut input = tokio::fs::File::open(dump)
        .await
        .map_err(|_| REHEARSAL_RESTORE)?;
    let mut cmd = docker();
    cmd.args([
        "exec",
        "-i",
        postgres,
        "pg_restore",
        "-U",
        ROLE,
        "-d",
        database,
        "--exit-on-error",
        "--no-password",
    ]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|_| REHEARSAL_RESTORE)?;
    let mut stdin = child.stdin.take().ok_or(REHEARSAL_RESTORE)?;
    let outcome = timeout(COMMAND_LIMIT, async move {
        tokio::io::copy(&mut input, &mut stdin)
            .await
            .map_err(|_| ())?;
        drop(stdin);
        let status = child.wait().await.map_err(|_| ())?;
        if status.success() {
            Ok::<(), ()>(())
        } else {
            Err(())
        }
    })
    .await;
    match outcome {
        Ok(Ok(())) => Ok(()),
        _ => Err(REHEARSAL_RESTORE),
    }
}

async fn invoke_migration(
    controller: &str,
    database: &str,
    cluster: &str,
) -> Result<(), &'static str> {
    #[cfg(test)]
    if let Ok(url) = std::env::var(TEST_URL_ENV) {
        return migrate_with(&url, database, cluster).await;
    }
    let binding = format!("{CLUSTER_ENV}={cluster}");
    let mut cmd = docker();
    cmd.args([
        "exec",
        "-e",
        &binding,
        controller,
        "prefixdctl",
        "upgrade-helper",
        "migrate",
        database,
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let outcome = timeout(COMMAND_LIMIT, cmd.status()).await;
    match outcome {
        Ok(Ok(status)) if status.success() => Ok(()),
        _ => Err(REHEARSAL_MIGRATE),
    }
}

async fn rehearsal_inner(
    postgres: &str,
    controller: &str,
    journal: &mut Journal,
    folder: &Path,
    parent: &Path,
) -> Result<Timings, &'static str> {
    let dump = folder.join(DUMP_FILE);
    let partial = folder.join(DUMP_PARTIAL);
    let file = create_private_file(&partial)?;
    #[cfg(test)]
    pause("dump").await;
    dump_database(postgres, file, &partial, &dump, folder).await?;
    check_source(postgres, &journal.owner, &journal.restore, &journal.copy).await?;
    create_marked_database(postgres, parent, journal, false).await?;
    #[cfg(test)]
    pause("restore").await;
    restore_database(postgres, &dump, &journal.restore).await?;
    #[cfg(test)]
    pause("copy").await;
    let started = Instant::now();
    create_marked_database(postgres, parent, journal, true).await?;
    let copy_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    #[cfg(test)]
    pause("migrate").await;
    let started = Instant::now();
    invoke_migration(controller, &journal.copy, &journal.cluster).await?;
    let migrate_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    #[cfg(test)]
    pause("cleanup").await;
    Ok(Timings {
        copy_ms,
        migrate_ms,
    })
}

pub(super) async fn execute(
    postgres: &str,
    parent: &Path,
    controller: &str,
) -> Result<Rehearsal, &'static str> {
    if !valid_container(postgres) || !valid_container(controller) || !parent.is_dir() {
        return Err(REHEARSAL_FOLDER);
    }
    let parent_lock = fs::File::open(parent).map_err(|_| REHEARSAL_FOLDER)?;
    if parent_lock.try_lock().is_err() {
        return Err(REHEARSAL_BUSY);
    }
    let (cluster, current_user) = server_identity(postgres).await?;
    cleanup_stale(postgres, parent, &cluster).await?;
    check_preview_state(postgres).await?;
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let restore = restore_name(&run_id);
    let copy = copy_name(&run_id);
    check_source(postgres, &current_user, &restore, &copy).await?;
    let mut journal = Journal {
        run: run_id.clone(),
        cluster,
        owner: current_user,
        restore,
        copy,
        folder: folder_name(&run_id),
        restore_attempted: false,
        copy_attempted: false,
    };
    let journal_path = create_journal(parent, &journal)?;
    let folder = parent.join(&journal.folder);
    if create_folder(&folder).is_err() {
        let _ = remove_journal_file(&journal_path);
        let _ = fsync_dir(parent);
        return Err(REHEARSAL_FOLDER);
    }
    let timings = match rehearsal_inner(postgres, controller, &mut journal, &folder, parent).await {
        Ok(timings) => timings,
        Err(error) => {
            let _ = cleanup_journal(postgres, parent, &journal).await;
            return Err(error);
        }
    };
    if let Err(error) = drop_scratch_databases(postgres, &journal).await {
        let _ = remove_own_folder(&folder, false);
        return Err(error);
    }
    if let Err(error) = remove_own_folder(&folder, true) {
        let _ = remove_own_folder(&folder, false);
        return Err(error);
    }
    let backup = format!("{}/{}", journal.folder, DUMP_FILE);
    if let Err(error) = remove_journal_file(&journal_path).and_then(|()| fsync_dir(parent)) {
        remove_own_folder(&folder, false)?;
        return Err(error);
    }
    drop(parent_lock);
    Ok(Rehearsal {
        backup,
        copy_ms: timings.copy_ms,
        migrate_ms: timings.migrate_ms,
    })
}

pub(super) async fn cleanup(postgres: &str, parent: &Path) -> Result<(), &'static str> {
    if !valid_container(postgres) || !parent.is_dir() {
        return Err(REHEARSAL_FOLDER);
    }
    if journal_entries(parent)?.is_empty() {
        return Ok(());
    }
    let parent_lock = fs::File::open(parent).map_err(|_| REHEARSAL_FOLDER)?;
    if parent_lock.try_lock().is_err() {
        return Err(REHEARSAL_BUSY);
    }
    if journal_entries(parent)?.is_empty() {
        return Ok(());
    }
    let (cluster, _) = server_identity(postgres).await?;
    cleanup_stale(postgres, parent, &cluster).await?;
    drop(parent_lock);
    Ok(())
}

async fn migrate_with(
    url: &str,
    database: &str,
    expected_cluster: &str,
) -> Result<(), &'static str> {
    if scratch_run(database, "_copy").is_none() || !valid_cluster(expected_cluster) {
        return Err(MIGRATE_BINDING);
    }
    let options = sqlx::postgres::PgConnectOptions::from_str(url)
        .map_err(|_| MIGRATE_URL)?
        .database(database);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .map_err(|_| MIGRATE_SERVER)?;
    let result = async {
        let cluster: String =
            sqlx::query_scalar("SELECT system_identifier::text FROM pg_control_system()")
                .fetch_one(&pool)
                .await
                .map_err(|_| MIGRATE_SERVER)?;
        if cluster != expected_cluster {
            return Err(MIGRATE_BINDING);
        }
        let current: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&pool)
            .await
            .map_err(|_| MIGRATE_SERVER)?;
        if current != database {
            return Err(MIGRATE_BINDING);
        }
        prefixd::db::migrate::run(&pool)
            .await
            .map_err(|_| MIGRATE_FAILED)
    }
    .await;
    pool.close().await;
    result
}

/// Hidden helper command: migrate one rehearsal scratch copy, bound to the
/// server identity the host read and passed through the container environment.
pub(super) async fn migrate(database: &str) -> Result<(), &'static str> {
    if scratch_run(database, "_copy").is_none() {
        return Err(MIGRATE_NAME);
    }
    let cluster = std::env::var(CLUSTER_ENV).map_err(|_| MIGRATE_BINDING)?;
    let url = std::env::var("DATABASE_URL").map_err(|_| MIGRATE_URL)?;
    migrate_with(&url, database, &cluster).await
}

#[cfg(test)]
#[path = "rehearse/tests.rs"]
mod tests;
